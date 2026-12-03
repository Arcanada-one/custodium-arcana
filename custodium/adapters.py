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
import json
import threading
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from .errors import UNAVAILABLE, UPSTREAM_ERROR, CustodiumError, OutcomeUnknown
from .ports import CallContext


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
    "auth": {"header": "Authorization", "scheme": "Bearer", "secret_ref": "..."} (optional),
    "timeout_s": 10}}
    """

    def __init__(self, client: httpx.Client | None = None) -> None:
        self._client = client or httpx.Client(follow_redirects=False)

    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any:
        ex = operation["exec"]
        if ex["risk_class"] != "read":
            raise CustodiumError(UPSTREAM_ERROR, "the HTTP adapter performs reads only")
        cfg = ex["adapter"]["config"]
        base = cfg["base_url"].rstrip("/")
        if urlsplit(base).scheme not in ("http", "https"):
            raise CustodiumError(UPSTREAM_ERROR, "registered base_url must be http or https")
        path = cfg.get("path", "")
        for name in list(args):
            token = "{" + name + "}"
            if token in path:
                path = path.replace(token, quote(str(args[name]), safe=""))
        if "{" in path:
            raise CustodiumError(UPSTREAM_ERROR, "a path parameter has no argument")
        params = {}
        for qname, arg in (cfg.get("query") or {}).items():
            if arg in args and args[arg] is not None:
                v = args[arg]
                params[qname] = json.dumps(v) if isinstance(v, (dict, list)) else (str(v).lower() if isinstance(v, bool) else str(v))
        headers = {"Accept": "application/json", "User-Agent": "custodium/0.1"}
        auth = cfg.get("auth")
        if auth:
            try:
                secret = ctx.secrets.resolve(auth["secret_ref"])
            except KeyError:
                raise CustodiumError(UNAVAILABLE, "the binding's secret reference could not be resolved") from None
            scheme = auth.get("scheme")
            headers[auth.get("header", "Authorization")] = f"{scheme} {secret}" if scheme else secret
        try:
            # never follow a redirect, whatever client was injected: the registered URL is the only target the
            # binding's credential is meant for
            resp = self._client.get(base + path, params=params, headers=headers, timeout=cfg.get("timeout_s", 10),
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
        key = cfg.get("result")
        if key is not None:
            if not isinstance(body, dict) or key not in body:
                raise CustodiumError(UPSTREAM_ERROR, f"upstream response has no {key!r} member")
            body = body[key]
        return body

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)
