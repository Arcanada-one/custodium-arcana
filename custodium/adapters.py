"""Portable adapters: an in-memory fixture provider and a registered-endpoint HTTP reader.

Adapter contract for effect certainty. ``invoke`` returns the target's answer, or raises:
- ``OutcomeUnknown`` when the call may have reached the target and its outcome is not known;
- ``CustodiumError`` only when the target did not apply this attempt (a refusal before or at the target);
- anything else is treated by the gateway as ``OutcomeUnknown``.
A refusal covers the attempt that raised it, never an earlier attempt under the same call key; only a
successful answer, or ``reconcile`` finding the original key, settles an earlier unknown attempt.
``reconcile`` returns ``(found, result)`` for the original call key.

The fixture provider keeps its records and its idempotency keys in process memory. Deduplication by
call key therefore holds within one gateway process only; after a restart the fixture starts from the
bundled datasets again, and no restart-safe recovery is claimed for it.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import threading
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import httpx

from .errors import AUTHZ_DENIED, INVALID_REQUEST, UNAVAILABLE, UPSTREAM_ERROR, CustodiumError, OutcomeUnknown
from .ports import Actor, CallContext


MAX_IDENTITY = 256

PATH_TEMPLATE = re.compile(r"(/([A-Za-z0-9_~!$&'()*+,;=:@.-]|\{[A-Za-z_][A-Za-z0-9_]*\})*)*")


def check_path_template(path: object, where: str, code: str = INVALID_REQUEST) -> str:
    """A registered path is empty or a slash-led route of plain segments (C61, C207, C71).

    Refused: a missing leading slash (it can change the host), an empty segment, '?', '#', '%', '\\', whitespace or any
    other character outside the plain set, and a '.' or '..' segment. Query parameters belong in the declared mapping."""
    if not isinstance(path, str) or not PATH_TEMPLATE.fullmatch(path) or "//" in path \
            or any(seg in (".", "..") for seg in path.split("/")):
        raise CustodiumError(code, f"{where}: path must be empty or a slash-led route of plain segments "
                                   "(no '.', '..', empty segment, query, fragment or escape)")
    return path


def contained_target(base: str, path: str, code: str) -> httpx.URL:
    """The URL that will be dispatched, checked before any secret is resolved: same origin as the base, the base's path
    segments as a whole-segment prefix, no dot segment, no query or fragment, and no rewrite by URL normalization."""
    want = base + path
    url = httpx.URL(want)
    b = httpx.URL(base)
    base_segs = [x for x in b.raw_path.split(b"/") if x]
    segs = url.raw_path.split(b"/")[1:]
    if (url.scheme, url.host, url.port) != (b.scheme, b.host, b.port) or url.query or url.fragment \
            or any(unquote(x.decode()) in (".", "..") for x in segs) or segs[:len(base_segs)] != base_segs \
            or url.raw_path != (urlsplit(want).path or "/").encode():
        raise CustodiumError(code, "the composed request path leaves the registered route")
    return url


LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def check_base_url(base: object, where: str, code: str = INVALID_REQUEST) -> str:
    """A registered HTTP base is the only target its credential is meant for (Agent-SWE target probe, 2026-12-03).

    Refused: a non-string, a scheme other than https (http only for a loopback host), an empty host, userinfo,
    a query or a fragment. Called at registration and again before any secret is resolved."""
    try:
        u = urlsplit(base) if isinstance(base, str) else None
        port_ok = u is not None and (u.port is None or u.port > 0)
    except ValueError:
        u, port_ok = None, False
    if (u is None or not port_ok or not u.hostname or u.username is not None or u.password is not None
            or "@" in u.netloc or u.query or u.fragment or "?" in base or "#" in base
            or not (u.scheme == "https" or (u.scheme == "http" and u.hostname in LOOPBACK_HOSTS))):
        raise CustodiumError(code, f"{where}: base_url must be https (http only on loopback) with a host "
                                              "and no userinfo, query or fragment")
    return base.rstrip("/")


MAX_FIXED_QUERY = 8


def check_fixed_query(cfg: dict, where: str, code: str = INVALID_REQUEST) -> dict[str, str]:
    """Query members the registration fixes for every request (MAIL-01: a mailbox read that must stay a peek).

    The caller supplies none of them and cannot drop or change one: a name that is also an argument slot in
    "query" is refused, so nothing a caller sends can reach that name. Names and values are short non-empty
    strings, sent as written. Called at registration and again before any secret is resolved."""
    if "fixed_query" not in cfg:
        return {}
    fixed = cfg["fixed_query"]   # a key that is present but null is refused: the card expected a flag
    slots = cfg.get("query") or {}
    ok = (isinstance(fixed, dict) and 0 < len(fixed) <= MAX_FIXED_QUERY and isinstance(slots, dict)
          and all(isinstance(k, str) and isinstance(v, str) and 0 < len(k) <= 64 and 0 < len(v) <= 64
                  for k, v in fixed.items()))
    if ok:
        # names are compared without case: whether a target reads Peek as peek is the target's property, so two
        # names that differ only by case are treated as one name
        folded = [k.casefold() for k in fixed]
        ok = len(set(folded)) == len(folded) and not set(folded) & {str(s).casefold() for s in slots}
    if not ok:
        raise CustodiumError(code, f"{where}: fixed_query must map 1-{MAX_FIXED_QUERY} names to non-empty strings "
                                   "of at most 64 characters; no name may also be an argument slot in query, and "
                                   "names that differ only by case count as the same name")
    return dict(fixed)


def check_personal_auth(auth: dict, where: str) -> None:
    """Registration-time shape check of an auth block that binds credentials per caller (auth.callers)."""
    callers = auth.get("callers")
    if callers is None:
        return
    if auth.get("secret_ref") is not None:
        raise CustodiumError(INVALID_REQUEST, f"{where}: auth may not carry both callers and a shared secret_ref")
    if not isinstance(callers, dict) or not callers:
        raise CustodiumError(INVALID_REQUEST, f"{where}: auth.callers must map principals to bindings")
    if not isinstance(auth.get("identity_field", "name"), str):
        raise CustodiumError(INVALID_REQUEST, f"{where}: auth.identity_field must be a string")
    for principal, e in callers.items():
        ok = (isinstance(principal, str) and principal.count("/") == 1 and all(principal.split("/"))
              and isinstance(e, dict) and set(e) <= {"secret_ref", "identity", "epoch"}
              and isinstance(e.get("secret_ref"), str) and e["secret_ref"]
              and isinstance(e.get("identity"), str) and 0 < len(e["identity"]) <= MAX_IDENTITY
              and type(e.get("epoch", 0)) is int and e.get("epoch", 0) >= 0)
        if not ok:
            raise CustodiumError(INVALID_REQUEST, f"{where}: auth.callers entry for {principal!r} needs secret_ref, "
                                 f"identity (1-{MAX_IDENTITY} chars) and a non-negative integer epoch")


def is_personal(operation: dict | None) -> bool:
    """The operation binds credentials per caller (auth.callers), so effect permission alone does not admit a caller."""
    cfg = (((operation or {}).get("exec") or {}).get("adapter") or {}).get("config") or {}
    return isinstance(cfg, dict) and (cfg.get("auth") or {}).get("callers") is not None


def has_caller_binding(operation: dict, actor: Actor) -> bool:
    """Discovery-time check: a shared operation, or a personal one with an entry for this caller. Resolves no secret."""
    try:
        caller_binding(operation, actor)
    except CustodiumError:
        return False
    return True


def caller_binding(operation: dict, actor: Actor) -> dict | None:
    """The personal credential binding of the verified caller for this operation, or None for a shared binding.

    A personal binding (auth.callers) maps each caller principal to its own secret reference, the identity the
    target must report for it, and an epoch the operator raises on every remap. A caller without an entry is
    refused: there is no shared fallback credential. The fingerprint covers the target authority (project,
    operation, base URL), the principal, the expected identity and the epoch, never the secret reference, so
    rotating the credential of the same principal keeps earlier invocations; a remap or a new target does not.
    """
    cfg = ((operation.get("exec") or {}).get("adapter") or {}).get("config") or {}
    auth = cfg.get("auth") or {}
    callers = auth.get("callers")
    if callers is None:
        return None
    entry = callers.get(actor.principal) if isinstance(callers, dict) else None
    if not isinstance(entry, dict) or not entry.get("secret_ref") or not entry.get("identity"):
        raise CustodiumError(AUTHZ_DENIED, "no personal credential binding exists for this caller")
    fp = hashlib.sha256(json.dumps([operation.get("project_id"), operation.get("operation_id"),
                                    str(cfg.get("base_url", "")).rstrip("/"), actor.principal, entry["identity"],
                                    entry.get("epoch", 0)]).encode()).hexdigest()
    return {"secret_ref": entry["secret_ref"], "identity": entry["identity"], "fingerprint": fp,
            "identity_field": auth.get("identity_field", "name")}


class FixtureAdapter:
    """Synthetic records per dataset, with list and create actions.

    Operation exec.adapter: {"kind": "fixture", "config": {"dataset": "<name>", "action": "list"|"create",
    "fault": "lose_first_reply" (optional, create only)}}. The fault applies the write and then
    reports no answer, which is how the safe-retry path is tested.
    """

    def __init__(self, datasets: dict[str, list[dict]]) -> None:
        self._data = {k: copy.deepcopy(v) for k, v in datasets.items()}
        self._by_key: dict[tuple[str, str], dict] = {}
        self._faulted: set[str] = set()
        self._lock = threading.Lock()

    @classmethod
    def from_dir(cls, path: str | Path) -> "FixtureAdapter":
        datasets = {}
        for f in sorted(Path(path).glob("*.json")):
            datasets[f.stem] = json.loads(f.read_text())
        return cls(datasets)

    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any:
        cfg = operation["exec"]["adapter"].get("config", {})
        ds = cfg["dataset"]
        action = cfg["action"]
        with self._lock:
            records = self._data.setdefault(ds, [])
            if action == "list":
                rows = [r for r in records if args.get("state") in (None, r.get("state"))]
                rows.sort(key=lambda r: r["id"])
                start = int(args.get("cursor") or 0)
                limit = int(args.get("limit", 50))
                page = rows[start:start + limit]
                nxt = start + limit if start + limit < len(rows) else None
                return {"items": [{"id": r["id"], "title": r["title"], "state": r["state"]} for r in page],
                        "next_cursor": None if nxt is None else str(nxt)}
            if action == "create":
                existing = self._by_key.get((ds, ctx.call_key))
                if existing is not None:
                    return existing
                rec = {"id": f"{ds}-{len(records) + 1:04d}", "title": args["title"], "state": "open"}
                records.append(rec)
                self._by_key[(ds, ctx.call_key)] = rec
                if cfg.get("fault") == "lose_first_reply" and ds not in self._faulted:
                    self._faulted.add(ds)
                    raise OutcomeUnknown("the fixture applied the write and dropped the reply")
                return rec
        raise CustodiumError(UPSTREAM_ERROR, f"fixture action {action!r} is not defined")

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        ds = operation["exec"]["adapter"]["config"]["dataset"]
        with self._lock:
            rec = self._by_key.get((ds, ctx.call_key))
        return (rec is not None, rec)


class HttpReadAdapter:
    """GET from the base URL fixed at registration. Arguments fill only declared path and query slots.

    exec.adapter: {"kind": "http", "config": {"base_url": "https://host", "path": "/v1/items/{id}",
    "query": {"q": "query", "limit": "limit"}, "result": "items" (optional top-level key),
    "fixed_query": {"peek": "true"} (optional; sent on every request, never taken from arguments),
    "auth": {"header": "Authorization", "scheme": "Bearer", "secret_ref": "..."} (optional, shared), or
    "auth": {"header": ..., "identity_field": "name", "callers": {"<namespace>/<actor>": {"secret_ref": "...",
             "identity": "<expected target identity>", "epoch": 1}}} (personal; see caller_binding),
    "timeout_s": 10}}
    """

    def __init__(self, client: httpx.Client | None = None) -> None:
        self._client = client or httpx.Client(follow_redirects=False)

    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any:
        ex = operation["exec"]
        if ex["risk_class"] != "read":
            raise CustodiumError(UPSTREAM_ERROR, "the HTTP adapter performs reads only")
        cfg = ex["adapter"]["config"]
        base = check_base_url(cfg.get("base_url"), "registered operation", UPSTREAM_ERROR)  # before any secret is resolved
        path = check_path_template(cfg.get("path", ""), "registered operation", UPSTREAM_ERROR)
        for name in list(args):
            token = "{" + name + "}"
            if token in path:
                value = quote(str(args[name]), safe="")
                if value in (".", "..", ""):
                    raise CustodiumError(UPSTREAM_ERROR, f"argument {name} cannot fill a path segment")
                path = path.replace(token, value)
        if "{" in path:
            raise CustodiumError(UPSTREAM_ERROR, "a path parameter has no argument")
        target = contained_target(base, path, UPSTREAM_ERROR)  # before any secret is resolved
        fixed = check_fixed_query(cfg, "registered operation", UPSTREAM_ERROR)  # before any secret is resolved
        params = {}
        for qname, arg in (cfg.get("query") or {}).items():
            if arg in args and args[arg] is not None:
                v = args[arg]
                params[qname] = json.dumps(v) if isinstance(v, (dict, list)) else (str(v).lower() if isinstance(v, bool) else str(v))
        params.update(fixed)  # last, and disjoint from the argument slots by registration
        headers = {"Accept": "application/json", "User-Agent": "custodium/0.1"}
        auth = cfg.get("auth")
        personal = caller_binding(operation, ctx.actor) if auth else None
        if auth:
            try:
                secret = ctx.secrets.resolve(personal["secret_ref"] if personal else auth["secret_ref"])
            except KeyError:
                raise CustodiumError(UNAVAILABLE, "the binding's secret reference could not be resolved") from None
            scheme = auth.get("scheme")
            headers[auth.get("header", "Authorization")] = f"{scheme} {secret}" if scheme else secret
        try:
            # never follow a redirect, whatever client was injected: the registered URL is the only target the
            # binding's credential is meant for
            resp = self._client.get(target, params=params, headers=headers, timeout=cfg.get("timeout_s", 10),
                                    follow_redirects=False)
        except httpx.HTTPError as exc:
            raise CustodiumError(UPSTREAM_ERROR, f"upstream request failed: {type(exc).__name__}") from None
        # only a 2xx answer is a result; a 1xx/3xx answer carrying JSON is not one (its body is never read)
        if not 200 <= resp.status_code < 300:
            raise CustodiumError(UPSTREAM_ERROR, f"upstream returned HTTP {resp.status_code}", status=resp.status_code)
        try:
            body = resp.json()
        except ValueError:
            raise CustodiumError(UPSTREAM_ERROR, "upstream returned non-JSON") from None
        if personal is not None:
            # the target must answer as the identity bound to this caller before anything is kept or released
            seen = body.get(personal["identity_field"]) if isinstance(body, dict) else None
            if not isinstance(seen, str) or len(seen) > MAX_IDENTITY or seen != personal["identity"]:
                raise CustodiumError(UPSTREAM_ERROR, "the target answered as a different identity than the one bound "
                                     "to this caller; the answer was discarded")
        key = cfg.get("result")
        if key is not None:
            if not isinstance(body, dict) or key not in body:
                raise CustodiumError(UPSTREAM_ERROR, f"upstream response has no {key!r} member")
            body = body[key]
        return body

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)
