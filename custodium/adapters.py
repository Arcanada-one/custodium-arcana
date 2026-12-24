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
import ipaddress
import json
import math
import os
import re
import threading
from collections.abc import Collection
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
DEFAULT_HTTP_TIMEOUT_S = 10.0
MAX_HTTP_TIMEOUT_S = 120.0
HTTP_READ_METHODS = frozenset({"GET", "POST"})
HTTP_WRITE_METHODS = frozenset({"GET", "POST", "PATCH", "PUT", "DELETE"})
FORBIDDEN_SENDER_BODY_FIELDS = frozenset({"from_agent", "agent", "sender", "author", "created_by", "actor"})
PRIVATE_MESH_ALLOWLIST_ENV = "CUSTODIUM_PRIVATE_MESH_HTTP_ALLOWLIST"
_PRIVATE_MESH_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),  # Tailscale / RFC 6598 CGNAT
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_PRIVATE_MESH_HOSTNAMES = frozenset({"host.docker.internal"})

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


def _is_private_mesh_host(host: str) -> bool:
    """True only for Tailscale CGNAT (100.64.0.0/10), RFC 1918 private IPs, or Docker host-gateway."""
    h = host.strip().lower()
    if not h:
        return False
    if h in _PRIVATE_MESH_HOSTNAMES:
        return True
    try:
        addr = ipaddress.ip_address(h)
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in _PRIVATE_MESH_NETWORKS)


def parse_private_mesh_allowlist(raw: Collection[str] | str | None) -> frozenset[tuple[str, int]]:
    """Parse an explicit operator-configured private-mesh HTTP allowlist of exact ``host:port`` entries.

    Fail-closed: wildcards, schemes, paths, bare hosts without ports, invalid ports, and any public IP or
    public hostname are silently refused (never admitted into the allowlist).
    """
    if raw is None:
        raw_str = os.environ.get(PRIVATE_MESH_ALLOWLIST_ENV, "")
        entries = [part.strip() for part in raw_str.split(",") if part.strip()]
    elif isinstance(raw, str):
        entries = [part.strip() for part in raw.split(",") if part.strip()]
    else:
        entries = [str(part).strip() for part in raw if isinstance(part, str) and part.strip()]

    allowed: set[tuple[str, int]] = set()
    for entry in entries:
        if any(ch in entry for ch in ("/", "?", "#", "@", "*", " ", "\t", "\n", "\r")):
            continue
        if entry.count(":") != 1:
            continue
        host, port_s = entry.split(":", 1)
        host_l = host.strip().lower()
        if not host_l or not port_s.isdigit():
            continue
        port = int(port_s)
        if not (1 <= port <= 65535):
            continue
        if not _is_private_mesh_host(host_l):
            continue
        allowed.add((host_l, port))
    return frozenset(allowed)


def check_base_url(
    base: object,
    where: str,
    code: str = INVALID_REQUEST,
    *,
    private_mesh_allowlist: Collection[str] | None = None,
) -> str:
    """A registered HTTP base is the only target its credential is meant for (Agent-SWE target probe, 2026-12-03).

    Refused: a non-string, a scheme other than https (http only for a loopback host, or an exact ``host:port``
    present in the operator-configured private-mesh allowlist), an empty host, userinfo, a query or a fragment.
    Called at registration and again before any secret is resolved."""
    try:
        u = urlsplit(base) if isinstance(base, str) else None
        port_ok = u is not None and (u.port is None or u.port > 0)
    except ValueError:
        u, port_ok = None, False
    scheme_ok = False
    if u is not None and port_ok and u.hostname:
        if u.scheme == "https":
            scheme_ok = True
        elif u.scheme == "http":
            if u.hostname in LOOPBACK_HOSTS:
                scheme_ok = True
            elif u.port is not None:
                mesh_allowed = parse_private_mesh_allowlist(private_mesh_allowlist)
                scheme_ok = (u.hostname.lower(), u.port) in mesh_allowed
    if (u is None or not port_ok or not u.hostname or u.username is not None or u.password is not None
            or "@" in u.netloc or u.query or u.fragment or "?" in base or "#" in base
            or not scheme_ok):
        raise CustodiumError(code, f"{where}: base_url must be https (http only on loopback or an explicitly "
                                              "allowlisted private-mesh host:port) with a host and no userinfo, "
                                              "query or fragment")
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


def check_timeout_s(cfg: dict, where: str, code: str = INVALID_REQUEST) -> float:
    """Validate optional per-operation HTTP timeout_s (default 10s, hard max 120s)."""
    if "timeout_s" not in cfg:
        return DEFAULT_HTTP_TIMEOUT_S
    val = cfg["timeout_s"]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise CustodiumError(code, f"{where}: timeout_s must be a positive number up to {MAX_HTTP_TIMEOUT_S}")
    fval = float(val)
    if not math.isfinite(fval) or not (0.0 < fval <= MAX_HTTP_TIMEOUT_S):
        raise CustodiumError(code, f"{where}: timeout_s must be a positive number up to {MAX_HTTP_TIMEOUT_S}")
    return fval


def _check_body_allowlist(cfg: dict, where: str, code: str, *, check_personal_sender: bool = False) -> None:
    if "body_fields" in cfg:
        bf = cfg["body_fields"]
        if (
            not isinstance(bf, list)
            or any(not isinstance(k, str) or not k.strip() or k.strip() != k for k in bf)
            or len(set(bf)) != len(bf)
        ):
            raise CustodiumError(code, f"{where}: body_fields must be a list of unique non-empty field names")
        if check_personal_sender:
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
        if check_personal_sender:
            auth = cfg.get("auth")
            if isinstance(auth, dict) and auth.get("callers") is not None:
                bad_fb = sorted(k for k in fb if k.casefold() in FORBIDDEN_SENDER_BODY_FIELDS)
                if bad_fb:
                    raise CustodiumError(
                        code,
                        f"{where}: personal-binding http_write fixed_body must not set sender keys: {bad_fb}",
                    )


def check_response_presence(cfg: dict, where: str, code: str = INVALID_REQUEST) -> dict[str, str]:
    """Validate the optional map of answer fields that are released only as "is it set": {"field": "name of the flag"}."""
    if "response_presence" not in cfg:
        return {}
    rp = cfg["response_presence"]
    if (
        not isinstance(rp, dict)
        or not rp
        or any(not isinstance(n, str) or not n.strip() or n.strip() != n for pair in rp.items() for n in pair)
        or len(set(rp.values())) != len(rp)
        or set(rp) & set(rp.values())
    ):
        raise CustodiumError(code, f"{where}: response_presence must map field names to different, unique flag names")
    return rp


def _presence_only(value: Any, presence: dict[str, str]) -> Any:
    """Replace each named field, at any depth, by a flag that says whether it holds anything. The value goes no further.
    No recursion: an answer must not be lost for its depth after the call went out."""
    if not presence:
        return value
    out = [None]
    todo = [(value, out, 0)]
    while todo:
        item, holder, key = todo.pop()
        if isinstance(item, list):
            copy = holder[key] = [None] * len(item)
            todo.extend((v, copy, i) for i, v in enumerate(item))
        elif isinstance(item, dict):
            copy = holder[key] = dict.fromkeys(k for k in item if k not in presence)
            todo.extend((item[k], copy, k) for k in copy)
            copy.update({flag: bool(item[k]) for k, flag in presence.items() if k in item})
        else:
            holder[key] = item
    return out[0]


def check_http_read_config(
    cfg: dict,
    where: str,
    code: str = INVALID_REQUEST,
    *,
    risk_class: str | None = None,
    idempotency: str | None = None,
) -> str:
    """Validate http read adapter configuration (GET or read-only POST)."""
    method = cfg.get("method", "GET")
    if not isinstance(method, str) or method.upper() not in HTTP_READ_METHODS:
        raise CustodiumError(code, f"{where}: http read method must be one of {sorted(HTTP_READ_METHODS)}")
    method_u = method.upper()
    check_max_response_bytes(cfg, where, code)
    check_timeout_s(cfg, where, code)
    if method_u == "POST":
        if risk_class is not None and risk_class != "read":
            raise CustodiumError(code, f"{where}: HTTP POST-read requires risk_class == 'read'")
        if idempotency != "read_only":
            raise CustodiumError(code, f"{where}: HTTP POST-read requires idempotency == 'read_only'")
    _check_body_allowlist(cfg, where, code, check_personal_sender=False)
    check_response_presence(cfg, where, code)
    return method_u


def check_reconcile_config(cfg: dict, where: str, code: str = INVALID_REQUEST) -> dict[str, Any] | None:
    """Validate optional declarative readback reconciliation block on an http_write adapter."""
    if "reconcile" not in cfg:
        return None
    rec = cfg["reconcile"]
    if not isinstance(rec, dict):
        raise CustodiumError(code, f"{where}: reconcile must be an object")
    method = rec.get("method", "GET")
    if not isinstance(method, str) or method.upper() not in HTTP_READ_METHODS:
        raise CustodiumError(code, f"{where}: reconcile.method must be one of {sorted(HTTP_READ_METHODS)}")
    path_tpl = rec.get("path_template", rec.get("path"))
    if not isinstance(path_tpl, str) or not path_tpl:
        raise CustodiumError(code, f"{where}: reconcile.path_template must be a non-empty path")
    check_path_template(path_tpl, f"{where}.reconcile.path_template", code)
    for map_name in ("query_map", "body_map"):
        if map_name in rec:
            m = rec[map_name]
            if not isinstance(m, dict) or any(
                not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip()
                for k, v in m.items()
            ):
                raise CustodiumError(code, f"{where}: reconcile.{map_name} must map non-empty strings to non-empty expressions")
    if "fixed_query" in rec:
        check_fixed_query({"fixed_query": rec["fixed_query"], "query": rec.get("query_map") or {}},
                          f"{where}.reconcile", code)
    if "fixed_body" in rec:
        fb = rec["fixed_body"]
        if not isinstance(fb, dict) or any(not isinstance(k, str) or not k.strip() or k.strip() != k for k in fb):
            raise CustodiumError(code, f"{where}: reconcile.fixed_body must be an object with non-empty string keys")
    mf = rec.get("match_fields")
    if not isinstance(mf, dict) or not mf or any(
        not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip()
        for k, v in mf.items()
    ):
        raise CustodiumError(code, f"{where}: reconcile.match_fields must be a non-empty map of field -> expression")
    if "items_path" in rec and rec["items_path"] is not None:
        if not isinstance(rec["items_path"], str) or (rec["items_path"] != "" and not rec["items_path"].strip()):
            raise CustodiumError(code, f"{where}: reconcile.items_path must be a string (empty for top-level list) or null")
    if "expect_absent" in rec and not isinstance(rec["expect_absent"], bool):
        raise CustodiumError(code, f"{where}: reconcile.expect_absent must be a boolean")
    if "timeout_s" in rec:
        check_timeout_s(rec, f"{where}.reconcile", code)
    if "max_response_bytes" in rec:
        check_max_response_bytes(rec, f"{where}.reconcile", code)
    if "auth" in rec and rec["auth"] is not None:
        if not isinstance(rec["auth"], dict):
            raise CustodiumError(code, f"{where}: reconcile.auth must be an object")
        check_personal_auth(rec["auth"], f"{where}.reconcile")
    return rec


def check_http_write_config(cfg: dict, where: str, code: str = INVALID_REQUEST) -> None:
    """Validate http_write adapter configuration at registration and dispatch time."""
    method = cfg.get("method", "POST")
    if not isinstance(method, str) or method.upper() not in HTTP_WRITE_METHODS:
        raise CustodiumError(code, f"{where}: method must be one of {sorted(HTTP_WRITE_METHODS)}")
    check_max_response_bytes(cfg, where, code)
    check_timeout_s(cfg, where, code)
    fwd = cfg.get("forward_idempotency_key", True)
    if not isinstance(fwd, bool):
        raise CustodiumError(code, f"{where}: forward_idempotency_key must be a boolean")
    _check_body_allowlist(cfg, where, code, check_personal_sender=True)
    check_response_presence(cfg, where, code)
    check_reconcile_config(cfg, where, code)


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
    """Extract a top-level or dotted field (e.g. ``task.assignee`` or ``documents.0.source_path``)."""
    cur = body
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        else:
            return None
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

    raw_bytes = bytes(buf)
    if not raw_bytes.strip() and (status == 204 or (uncertain_on_post_failure and status in (200, 201, 202))):
        return {"ok": True, "http_status": status}
    try:
        return json.loads(raw_bytes.decode("utf-8"))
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


def _resolve_reconcile_value(expr: str, args: dict[str, Any], ctx: CallContext) -> Any:
    """Resolve a declarative reconciliation expression against args / CallContext.

    Supports:
    - ``=literal``: literal string value
    - ``$call_key`` / ``ctx.call_key``: invocation call key
    - ``$scrutator_doc_id`` / ``$doc_id``: ``sha256(f"{namespace}|{source_path}")[:16]`` (kb_projector.py:781)
    - ``$scrutator_content_hash`` / ``$content_hash``: ``"sha256:" + sha256(content)`` (kb_projector.py:786)
    - ``args.<dotted>`` or ``<dotted>``: dotted lookup in ``args``
    """
    if expr.startswith("="):
        return expr[1:]
    if expr in ("$call_key", "ctx.call_key"):
        return ctx.call_key
    if expr in ("$scrutator_doc_id", "$doc_id"):
        ns = args.get("namespace")
        sp = args.get("source_path")
        if isinstance(ns, str) and isinstance(sp, str) and ns and sp:
            return hashlib.sha256(f"{ns}|{sp}".encode("utf-8")).hexdigest()[:16]
        return args.get("doc_id")
    if expr in ("$scrutator_content_hash", "$content_hash"):
        content = args.get("content")
        if isinstance(content, str):
            return "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()
        existing = args.get("content_hash")
        if existing is not None:
            return existing
        return _extract_dotted_field(args, "manifest.content_sha256")
    lookup = expr[5:] if expr.startswith("args.") else expr
    return _extract_dotted_field(args, lookup)


def _record_matches(record: Any, expected_fields: dict[str, Any]) -> bool:
    if not isinstance(record, dict):
        return False
    for field_path, expected in expected_fields.items():
        if expected is None:
            return False
        actual = _extract_dotted_field(record, field_path)
        if actual != expected:
            return False
    return True


def _serialize_query_value(v: Any) -> str:
    if isinstance(v, (dict, list)):
        return json.dumps(v)
    if isinstance(v, bool):
        return str(v).lower()
    return str(v)


class HttpReadAdapter:
    """GET or read-only POST to the base URL fixed at registration. Arguments fill only declared path, query, and
    (for POST) allowlisted JSON body slots.

    exec.adapter: {"kind": "http", "config": {"base_url": "https://host", "method": "GET"|"POST" (default "GET"),
    "path": "/v1/items/{id}",
    "query": {"q": "query", "limit": "limit"}, "body_fields": ["query", "namespace"] (POST only),
    "fixed_body": {"include_telemetry": true} (POST only), "result": "items" (optional top-level key),
    "fixed_query": {"peek": "true"} (optional; sent on every request, never taken from arguments),
    "max_response_bytes": 524288 (optional pre-parse response byte cap, up to 4 MiB),
    "response_presence": {"webhook_url": "webhook_set"} (optional; the answer says only whether the field is set),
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
        if ex.get("risk_class") != "read":
            raise CustodiumError(UPSTREAM_ERROR, "the HTTP adapter performs reads only")
        cfg = ex["adapter"]["config"]
        method = check_http_read_config(
            cfg,
            "registered operation",
            UPSTREAM_ERROR,
            risk_class=ex.get("risk_class"),
            idempotency=ex.get("idempotency"),
        )
        max_bytes = check_max_response_bytes(cfg, "registered operation", UPSTREAM_ERROR)
        timeout_s = check_timeout_s(cfg, "registered operation", UPSTREAM_ERROR)
        base, target, params = _resolve_path_and_query(cfg, args)
        headers, personal = _build_auth_headers(operation, cfg, ctx)
        _preflight_personal_identity(
            self._client,
            base,
            headers,
            personal,
            timeout_s=timeout_s,
            max_response_bytes=max_bytes,
        )
        json_body: dict[str, Any] | None = None
        if method == "POST":
            json_body = {}
            for field_name in cfg.get("body_fields", []):
                if field_name in args and args[field_name] is not None:
                    json_body[field_name] = args[field_name]
            for fk, fv in (cfg.get("fixed_body") or {}).items():
                json_body[fk] = fv
        body = _stream_bounded_json(
            self._client,
            method,
            target,
            params=params,
            headers=headers,
            json_body=json_body,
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
        return _presence_only(body, check_response_presence(cfg, "registered operation", UPSTREAM_ERROR))

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)


class HttpWriteAdapter:
    """Scoped reversible-write HTTP adapter (``kind: "http_write"``) with pre-dispatch identity verification,
    closed JSON body field allowlist (zero caller-supplied sender fields), ``X-Idempotency-Key`` forwarding,
    pre-parse response byte cap, redacted error bodies, DELETE query+body support, and declarative readback
    reconciliation.
    """

    def __init__(self, client: httpx.Client | None = None) -> None:
        self._client = client or httpx.Client(follow_redirects=False)

    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any:
        ex = operation["exec"]
        if ex.get("risk_class") != "write_reversible":
            raise CustodiumError(UPSTREAM_ERROR, "the HTTP write adapter handles write_reversible operations only")
        cfg = ex["adapter"]["config"]
        check_http_write_config(cfg, "registered operation", UPSTREAM_ERROR)
        max_bytes = check_max_response_bytes(cfg, "registered operation", UPSTREAM_ERROR)
        timeout_s = check_timeout_s(cfg, "registered operation", UPSTREAM_ERROR)
        method = str(cfg.get("method", "POST")).upper()
        base, target, params = _resolve_path_and_query(cfg, args)
        headers, personal = _build_auth_headers(operation, cfg, ctx)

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
        if method in {"POST", "PATCH", "PUT", "DELETE"}:
            has_body_cfg = ("body_fields" in cfg) or ("fixed_body" in cfg)
            if method != "DELETE" or has_body_cfg:
                allowed_fields = cfg.get("body_fields", [])
                built_body: dict[str, Any] = {}
                for field_name in allowed_fields:
                    if personal is not None and field_name.casefold() in FORBIDDEN_SENDER_BODY_FIELDS:
                        raise CustodiumError(
                            UPSTREAM_ERROR,
                            f"caller-supplied sender field {field_name!r} is forbidden on personal writes",
                        )
                    if field_name in args and args[field_name] is not None:
                        built_body[field_name] = args[field_name]
                for fk, fv in (cfg.get("fixed_body") or {}).items():
                    built_body[fk] = fv
                json_body = built_body if (method != "DELETE" or built_body) else None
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
            uncertain_on_post_failure=(method in {"POST", "PATCH", "PUT", "DELETE"}),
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
        return _presence_only(body, check_response_presence(cfg, "registered operation", UPSTREAM_ERROR))

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        cfg = ((operation.get("exec") or {}).get("adapter") or {}).get("config") or {}
        rec = check_reconcile_config(cfg, "registered operation", UPSTREAM_ERROR)
        if rec is None:
            return (False, None)

        base = check_base_url(cfg.get("base_url"), "registered operation", UPSTREAM_ERROR)
        path = check_path_template(
            rec.get("path_template", rec.get("path", "")),
            "registered operation.reconcile.path_template",
            UPSTREAM_ERROR,
        )
        # Fill any {placeholder} segments from args or reconcile expressions before containment check.
        for match in re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", path):
            val = _resolve_reconcile_value(match, args, ctx)
            if val is None:
                raise CustodiumError(UPSTREAM_ERROR, f"reconcile path parameter {match!r} has no value")
            quoted = quote(str(val), safe="")
            if quoted in (".", "..", ""):
                raise CustodiumError(UPSTREAM_ERROR, f"reconcile path parameter {match!r} cannot fill a path segment")
            path = path.replace("{" + match + "}", quoted)
        if "{" in path:
            raise CustodiumError(UPSTREAM_ERROR, "a reconcile path parameter has no value")

        target = contained_target(base, path, UPSTREAM_ERROR)
        fixed_q = check_fixed_query(
            {"fixed_query": rec["fixed_query"], "query": rec.get("query_map") or {}},
            "registered operation.reconcile",
            UPSTREAM_ERROR,
        ) if "fixed_query" in rec else {}

        params: dict[str, str] = {}
        for qname, expr in (rec.get("query_map") or {}).items():
            val = _resolve_reconcile_value(expr, args, ctx)
            if val is not None:
                params[qname] = _serialize_query_value(val)
        params.update(fixed_q)

        method = str(rec.get("method", "GET")).upper()
        json_body: dict[str, Any] | None = None
        if method == "POST":
            json_body = {}
            for bname, expr in (rec.get("body_map") or {}).items():
                val = _resolve_reconcile_value(expr, args, ctx)
                if val is not None:
                    json_body[bname] = val
            for fk, fv in (rec.get("fixed_body") or {}).items():
                json_body[fk] = fv

        auth_cfg = {"auth": rec["auth"]} if rec.get("auth") is not None else cfg
        headers, personal = _build_auth_headers(operation, auth_cfg, ctx)
        timeout_s = check_timeout_s(rec, "registered operation.reconcile", UPSTREAM_ERROR) if "timeout_s" in rec else check_timeout_s(cfg, "registered operation", UPSTREAM_ERROR)
        max_bytes = check_max_response_bytes(rec, "registered operation.reconcile", UPSTREAM_ERROR) if "max_response_bytes" in rec else check_max_response_bytes(cfg, "registered operation", UPSTREAM_ERROR)

        _preflight_personal_identity(
            self._client,
            base,
            headers,
            personal,
            timeout_s=timeout_s,
            max_response_bytes=max_bytes,
        )

        expect_absent = bool(rec.get("expect_absent", False))
        try:
            body = _stream_bounded_json(
                self._client,
                method,
                target,
                params=params,
                headers=headers,
                json_body=json_body,
                timeout_s=timeout_s,
                max_response_bytes=max_bytes,
                uncertain_on_post_failure=False,
            )
        except CustodiumError as exc:
            if exc.details.get("status") == 404:
                if expect_absent:
                    return (True, {"reconciled": True, "absent": True})
                return (False, None)
            raise

        expected_fields = {
            field_path: _resolve_reconcile_value(expr, args, ctx)
            for field_path, expr in rec["match_fields"].items()
        }
        if any(v is None for v in expected_fields.values()):
            return (False, None)

        matched_record: Any = None
        items_path = rec.get("items_path")
        if items_path:
            container = _extract_dotted_field(body, items_path)
            if isinstance(container, list):
                for item in container:
                    if _record_matches(item, expected_fields):
                        matched_record = item
                        break
            elif isinstance(container, dict) and _record_matches(container, expected_fields):
                matched_record = container
        else:
            if isinstance(body, list):
                for item in body:
                    if _record_matches(item, expected_fields):
                        matched_record = item
                        break
            elif isinstance(body, dict) and _record_matches(body, expected_fields):
                matched_record = body
            elif isinstance(body, dict):
                for fallback_key in ("chunks", "items", "documents"):
                    cand = body.get(fallback_key)
                    if isinstance(cand, list):
                        for item in cand:
                            if _record_matches(item, expected_fields):
                                matched_record = item
                                break
                        if matched_record is not None:
                            break

        if expect_absent:
            if matched_record is None:
                return (True, {"reconciled": True, "absent": True})
            return (False, None)

        if matched_record is None:
            return (False, None)

        result_key = rec.get("result")
        if result_key is not None:
            if not isinstance(body, dict) or result_key not in body:
                raise CustodiumError(UPSTREAM_ERROR, f"reconcile response has no {result_key!r} member")
            matched_record = body[result_key]
        return (True, _presence_only(matched_record, check_response_presence(cfg, "registered operation", UPSTREAM_ERROR)))
