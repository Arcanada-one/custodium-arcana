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
HTTP_WRITE_ADAPTER_KIND = "http_write"
DEFAULT_MAX_RESPONSE_BYTES = 512 * 1024
MAX_CONFIGURED_RESPONSE_BYTES = 4 * 1024 * 1024
HTTP_WRITE_METHODS = frozenset({"GET", "POST", "PATCH", "PUT"})
FORBIDDEN_SENDER_BODY_FIELDS = frozenset({"from_agent", "agent", "sender", "author", "created_by", "actor"})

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


def check_max_response_bytes(cfg: dict, where: str, code: str = INVALID_REQUEST) -> int:
    """Validate optional pre-parse response byte cap (default 512 KiB, hard max 4 MiB)."""
    if "max_response_bytes" not in cfg:
        return DEFAULT_MAX_RESPONSE_BYTES
    val = cfg["max_response_bytes"]
    if type(val) is not int or not (1 <= val <= MAX_CONFIGURED_RESPONSE_BYTES):
        raise CustodiumError(
            code,
            f"{where}: max_response_bytes must be an integer from 1 to {MAX_CONFIGURED_RESPONSE_BYTES}",
        )
    return val


def check_http_write_config(cfg: dict, where: str, code: str = INVALID_REQUEST) -> None:
    """Validate http_write adapter configuration at registration and dispatch time."""
    method = cfg.get("method", "POST")
    if not isinstance(method, str) or method.upper() not in HTTP_WRITE_METHODS:
        raise CustodiumError(code, f"{where}: method must be one of {sorted(HTTP_WRITE_METHODS)}")
    check_max_response_bytes(cfg, where, code)
    fwd = cfg.get("forward_idempotency_key", True)
    if not isinstance(fwd, bool):
        raise CustodiumError(code, f"{where}: forward_idempotency_key must be a boolean")
    if "body_fields" in cfg:
        bf = cfg["body_fields"]
        if (
            not isinstance(bf, list)
            or any(not isinstance(k, str) or not k.strip() or k.strip() != k for k in bf)
            or len(set(bf)) != len(bf)
        ):
            raise CustodiumError(code, f"{where}: body_fields must be a list of unique non-empty field names")
        auth = cfg.get("auth")
        if isinstance(auth, dict) and auth.get("callers") is not None:
            bad = sorted(k for k in bf if k.casefold() in FORBIDDEN_SENDER_BODY_FIELDS)
            if bad:
                raise CustodiumError(
                    code,
                    f"{where}: personal-binding http_write body_fields must not expose caller-supplied sender keys: {bad}",
                )
    if "fixed_body" in cfg:
        fb = cfg["fixed_body"]
        if not isinstance(fb, dict) or any(not isinstance(k, str) or not k.strip() or k.strip() != k for k in fb):
            raise CustodiumError(code, f"{where}: fixed_body must be an object with non-empty string keys")
        bf_set = set(cfg.get("body_fields") or [])
        overlap = sorted(bf_set & set(fb.keys()))
        if overlap:
            raise CustodiumError(code, f"{where}: fixed_body keys must be disjoint from body_fields: {overlap}")
        auth = cfg.get("auth")
        if isinstance(auth, dict) and auth.get("callers") is not None:
            bad_fb = sorted(k for k in fb if k.casefold() in FORBIDDEN_SENDER_BODY_FIELDS)
            if bad_fb:
                raise CustodiumError(
                    code,
                    f"{where}: personal-binding http_write fixed_body must not set sender keys: {bad_fb}",
                )


def check_personal_auth(auth: dict, where: str) -> None:
    """Registration-time shape check of an auth block that binds credentials per caller (auth.callers)."""
    callers = auth.get("callers")
    if callers is None:
        return
    if auth.get("secret_ref") is not None:
        raise CustodiumError(INVALID_REQUEST, f"{where}: auth may not carry both callers and a shared secret_ref")
    if not isinstance(callers, dict) or not callers:
        raise CustodiumError(INVALID_REQUEST, f"{where}: auth.callers must map principals to bindings")
    if not isinstance(auth.get("identity_field", "name"), str) or not auth.get("identity_field", "name"):
        raise CustodiumError(INVALID_REQUEST, f"{where}: auth.identity_field must be a non-empty string")
    if "identity_check_path" in auth:
        icp = auth["identity_check_path"]
        if not isinstance(icp, str) or not icp:
            raise CustodiumError(INVALID_REQUEST, f"{where}: auth.identity_check_path must be a non-empty path")
        check_path_template(icp, f"{where}: auth.identity_check_path")
    if "response_identity_field" in auth:
        rif = auth["response_identity_field"]
        if not isinstance(rif, str) or not rif:
            raise CustodiumError(INVALID_REQUEST, f"{where}: auth.response_identity_field must be a non-empty string")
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
    out: dict[str, Any] = {
        "secret_ref": entry["secret_ref"],
        "identity": entry["identity"],
        "fingerprint": fp,
        "identity_field": auth.get("identity_field", "name"),
    }
    if auth.get("identity_check_path"):
        out["identity_check_path"] = auth["identity_check_path"]
    if auth.get("response_identity_field"):
        out["response_identity_field"] = auth["response_identity_field"]
    return out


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


def _extract_dotted_field(body: Any, dotted: str) -> Any:
    """Extract a top-level or dotted field (e.g. ``task.assignee``) from a JSON object."""
    cur = body
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _verify_identity(body: Any, *, field: str, expected: str) -> None:
    seen = _extract_dotted_field(body, field)
    if not isinstance(seen, str) or len(seen) > MAX_IDENTITY or seen != expected:
        raise CustodiumError(
            UPSTREAM_ERROR,
            "the target answered as a different identity than the one bound to this caller; the answer was discarded",
        )


def _stream_bounded_json(
    client: httpx.Client,
    method: str,
    target: httpx.URL,
    *,
    params: dict[str, str] | None,
    headers: dict[str, str],
    json_body: dict[str, Any] | None,
    timeout_s: float,
    max_response_bytes: int,
    uncertain_on_post_failure: bool = False,
) -> Any:
    """Dispatch an HTTP request with follow_redirects=False, pre-parse response byte cap, and redacted errors."""
    req_kwargs: dict[str, Any] = {
        "params": params or None,
        "headers": headers,
        "timeout": timeout_s,
        "follow_redirects": False,
    }
    if json_body is not None:
        req_kwargs["json"] = json_body

    try:
        with client.stream(method, target, **req_kwargs) as resp:
            status = resp.status_code
            # Only 2xx is a result; never read or echo error/redirect response bodies (redacted error bodies).
            if not 200 <= status < 300:
                if uncertain_on_post_failure and status >= 500:
                    raise OutcomeUnknown(f"upstream returned HTTP {status}; write outcome is unknown")
                raise CustodiumError(UPSTREAM_ERROR, f"upstream returned HTTP {status}", status=status)
            cl_raw = resp.headers.get("content-length")
            if cl_raw is not None:
                try:
                    cl_val = int(cl_raw.strip())
                except ValueError:
                    cl_val = -1
                if cl_val > max_response_bytes:
                    if uncertain_on_post_failure:
                        raise OutcomeUnknown(f"upstream response exceeded {max_response_bytes}-byte cap")
                    raise CustodiumError(
                        UPSTREAM_ERROR,
                        f"upstream response exceeded {max_response_bytes}-byte cap",
                        max_response_bytes=max_response_bytes,
                    )
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > max_response_bytes:
                    if uncertain_on_post_failure:
                        raise OutcomeUnknown(f"upstream response exceeded {max_response_bytes}-byte cap")
                    raise CustodiumError(
                        UPSTREAM_ERROR,
                        f"upstream response exceeded {max_response_bytes}-byte cap",
                        max_response_bytes=max_response_bytes,
                    )
    except (CustodiumError, OutcomeUnknown):
        raise
    except httpx.HTTPError as exc:
        if uncertain_on_post_failure:
            raise OutcomeUnknown(f"upstream request failed after dispatch: {type(exc).__name__}") from None
        raise CustodiumError(UPSTREAM_ERROR, f"upstream request failed: {type(exc).__name__}") from None

    try:
        return json.loads(bytes(buf).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        if uncertain_on_post_failure:
            raise OutcomeUnknown("upstream returned non-JSON after write dispatch") from None
        raise CustodiumError(UPSTREAM_ERROR, "upstream returned non-JSON") from None


def _resolve_path_and_query(cfg: dict, args: dict) -> tuple[str, httpx.URL, dict[str, str]]:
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
    params: dict[str, str] = {}
    for qname, arg in (cfg.get("query") or {}).items():
        if arg in args and args[arg] is not None:
            v = args[arg]
            params[qname] = (
                json.dumps(v) if isinstance(v, (dict, list)) else (str(v).lower() if isinstance(v, bool) else str(v))
            )
    params.update(fixed)  # last, and disjoint from the argument slots by registration
    return base, target, params


def _build_auth_headers(
    operation: dict,
    cfg: dict,
    ctx: CallContext,
) -> tuple[dict[str, str], dict[str, Any] | None]:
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
    return headers, personal


def _preflight_personal_identity(
    client: httpx.Client,
    base: str,
    headers: dict[str, str],
    personal: dict[str, Any] | None,
    *,
    timeout_s: float,
    max_response_bytes: int,
) -> None:
    """When ``auth.identity_check_path`` is set (e.g. ``/api/whoami``), verify bound identity BEFORE dispatch."""
    if personal is None or not personal.get("identity_check_path"):
        return
    check_path = check_path_template(personal["identity_check_path"], "auth.identity_check_path", UPSTREAM_ERROR)
    check_target = contained_target(base, check_path, UPSTREAM_ERROR)
    check_body = _stream_bounded_json(
        client,
        "GET",
        check_target,
        params=None,
        headers=headers,
        json_body=None,
        timeout_s=timeout_s,
        max_response_bytes=min(max_response_bytes, 65536),
        uncertain_on_post_failure=False,
    )
    _verify_identity(check_body, field=personal["identity_field"], expected=personal["identity"])


class HttpReadAdapter:
    """GET from the base URL fixed at registration. Arguments fill only declared path and query slots.

    exec.adapter: {"kind": "http", "config": {"base_url": "https://host", "path": "/v1/items/{id}",
    "query": {"q": "query", "limit": "limit"}, "result": "items" (optional top-level key),
    "fixed_query": {"peek": "true"} (optional; sent on every request, never taken from arguments),
    "max_response_bytes": 524288 (optional pre-parse response byte cap),
    "auth": {"header": "Authorization", "scheme": "Bearer", "secret_ref": "..."} (optional, shared), or
    "auth": {"header": ..., "identity_field": "name", "identity_check_path": "/api/whoami" (optional),
             "callers": {"<namespace>/<actor>": {"secret_ref": "...",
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
        max_bytes = check_max_response_bytes(cfg, "registered operation", UPSTREAM_ERROR)
        base, target, params = _resolve_path_and_query(cfg, args)
        headers, personal = _build_auth_headers(operation, cfg, ctx)
        timeout_s = cfg.get("timeout_s", 10)
        _preflight_personal_identity(
            self._client,
            base,
            headers,
            personal,
            timeout_s=timeout_s,
            max_response_bytes=max_bytes,
        )
        body = _stream_bounded_json(
            self._client,
            "GET",
            target,
            params=params,
            headers=headers,
            json_body=None,
            timeout_s=timeout_s,
            max_response_bytes=max_bytes,
            uncertain_on_post_failure=False,
        )
        if personal is not None:
            resp_id_field = personal.get("response_identity_field") or (
                None if personal.get("identity_check_path") else personal["identity_field"]
            )
            if resp_id_field:
                _verify_identity(body, field=resp_id_field, expected=personal["identity"])
        key = cfg.get("result")
        if key is not None:
            if not isinstance(body, dict) or key not in body:
                raise CustodiumError(UPSTREAM_ERROR, f"upstream response has no {key!r} member")
            body = body[key]
        return body

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)


class HttpWriteAdapter:
    """Scoped reversible-write HTTP adapter (``kind: "http_write"``) with pre-dispatch identity verification,
    closed JSON body field allowlist (zero caller-supplied sender fields), ``X-Idempotency-Key`` forwarding,
    pre-parse response byte cap, and redacted error bodies.
    """

    def __init__(self, client: httpx.Client | None = None) -> None:
        self._client = client or httpx.Client(follow_redirects=False)

    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any:
        ex = operation["exec"]
        if ex["risk_class"] != "write_reversible":
            raise CustodiumError(UPSTREAM_ERROR, "the HTTP write adapter handles write_reversible operations only")
        cfg = ex["adapter"]["config"]
        check_http_write_config(cfg, "registered operation", UPSTREAM_ERROR)
        max_bytes = check_max_response_bytes(cfg, "registered operation", UPSTREAM_ERROR)
        method = str(cfg.get("method", "POST")).upper()
        base, target, params = _resolve_path_and_query(cfg, args)
        headers, personal = _build_auth_headers(operation, cfg, ctx)
        timeout_s = cfg.get("timeout_s", 10)

        # Always verify bound identity BEFORE any side-effecting write when identity_check_path is configured.
        _preflight_personal_identity(
            self._client,
            base,
            headers,
            personal,
            timeout_s=timeout_s,
            max_response_bytes=max_bytes,
        )

        json_body: dict[str, Any] | None = None
        if method in {"POST", "PATCH", "PUT"}:
            allowed_fields = cfg.get("body_fields", [])
            json_body = {}
            for field_name in allowed_fields:
                if personal is not None and field_name.casefold() in FORBIDDEN_SENDER_BODY_FIELDS:
                    raise CustodiumError(
                        UPSTREAM_ERROR,
                        f"caller-supplied sender field {field_name!r} is forbidden on personal writes",
                    )
                if field_name in args and args[field_name] is not None:
                    json_body[field_name] = args[field_name]
            for fk, fv in (cfg.get("fixed_body") or {}).items():
                json_body[fk] = fv
            if cfg.get("forward_idempotency_key", True) and ctx.call_key:
                headers["X-Idempotency-Key"] = ctx.call_key

        body = _stream_bounded_json(
            self._client,
            method,
            target,
            params=params,
            headers=headers,
            json_body=json_body,
            timeout_s=timeout_s,
            max_response_bytes=max_bytes,
            uncertain_on_post_failure=(method in {"POST", "PATCH", "PUT"}),
        )
        if personal is not None:
            resp_id_field = personal.get("response_identity_field") or (
                None if personal.get("identity_check_path") else personal["identity_field"]
            )
            if resp_id_field:
                _verify_identity(body, field=resp_id_field, expected=personal["identity"])
        key = cfg.get("result")
        if key is not None:
            if not isinstance(body, dict) or key not in body:
                raise CustodiumError(UPSTREAM_ERROR, f"upstream response has no {key!r} member")
            body = body[key]
        return body

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)
