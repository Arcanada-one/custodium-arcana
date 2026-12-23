"""PORT-01 reproducible portable contributor bootstrap and equivalent-port qualification harness.

Qualifies all four frozen PORT-01 acceptance criteria using bounded synthetic contributor fixtures,
real local HTTP port backends, real MCP Streamable HTTP clients, and zero private Arcanada
infrastructure or credentials:

1. **PORT-01-1 (Independent contributor bootstrap):**
   - Optional fresh wheel build + isolated venv installation (verified wheel SHA-256 and
     ``custodium.__file__`` inside the isolated venv ``site-packages``).
   - Stripped ``env -i`` subprocess execution (zero forbidden private/cloud/credential env vars)
     running the published ``custodium register``, ``custodium import-library`` (when a library
     repo is provided), and ``custodium serve`` CLI commands in a separate contributor namespace
     (``contrib-acme``).
   - Real MCP Streamable HTTP client verification: ``/health`` profile & revision, 401 on missing
     or unknown bearer token, cross-namespace isolation, and ``tools/list`` returning **exactly**
     the three tools (``custodium.search``, ``custodium.describe``, ``custodium.execute``).

2. **PORT-01-2 (Equivalent configured ports: identity, search, knowledge, model, provider):**
   - Real local contributor HTTP backends for all five port domains plus ``AuthArcanaAuthPort``
     with live HTTP ``whoami`` introspection and ``AuthBackedPolicy``, ``HttpReadAdapter`` with
     per-caller personal credential bindings (``auth.callers``) and ``fixed_query``, and
     ``FixtureAdapter``.
   - Actual served MCP invocation evidence (adapter hit delta >= 1, schema-validated result,
     zero secret leakage) AND denial evidence (policy ``AUTHZ_DENIED``, unbound personal caller
     ``AUTHZ_DENIED``, cross-namespace ``NOT_FOUND``, revoked identity 401/denial, malformed
     response ``UPSTREAM_ERROR``, search/knowledge non-authorization) for every relevant interface.

3. **PORT-01-3 (Same immutable admitted program reused across distinct bindings & fresh inputs):**
   - Imports immutable ``items.titles/1`` (from a pinned Git commit of ``custodium-programs`` when
     supplied, or bundled portable fixture) without modifying generic source; verifies idempotent
     re-import and conflicting-owner refusal.
   - Reuses the exact same ``contract_digest`` and ``code_digest`` via served MCP ``mode=run`` and
     ``mode=reuse`` across three distinct project/provider bindings (HTTP Provider A, HTTP Provider
     B, and FixtureAdapter) and dynamically mutated fresh inputs.
   - Verifies attributable provenance/receipts, value-free observations, per-principal scoped data,
     and cross-principal / cross-namespace invocation isolation.

4. **PORT-01-4 (Unavailable, incompatible, and revoked provider controls + explicit equivalent route):**
   - Unavailable controls: HTTP 503 provider outage, unresolvable secret reference, unregistered
     adapter kind -> fail closed, zero unauthorized fallback calls, original invocation preserved.
   - Incompatible controls: interface signature drift (``INCOMPATIBLE_OPERATION``), HTTP 302
     redirect with valid-looking JSON (``UPSTREAM_ERROR``, redirect never followed), stale contract
     digest (``STALE_CONTRACT``).
   - Revoked controls: revoked per-caller binding (``auth.callers`` removal / epoch bump), revoked
     principal (``AuthArcanaAuthPort.revoke``), and tombstoned project -> deny new dispatch and
     result release/replay with zero disclosure while preserving original ledger records.
   - Explicit equivalent route vs unauthorized fallback: ``custodium.search`` exposes only
     currently admitted healthy equivalent routes; explicit ``mode=reuse`` on the admitted
     equivalent route succeeds while original failed invocation remains intact; attempting to route
     to unadmitted or unbound fallback providers fails closed with ``AUTHZ_DENIED`` and 0 upstream
     calls; uncertain write preserves ``OUTCOME_UNKNOWN`` and refuses rebound resume.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from . import PROFILE, TOOL_NAMES, __version__
from .adapters import FixtureAdapter, HttpReadAdapter
from .auth_arcana_port import AuthArcanaAuthPort
from .bootstrap import fixtures_dir, load_tree
from .catalog import Catalog, now
from .digest import digest
from .errors import (
    AUTHZ_DENIED,
    INCOMPATIBLE_OPERATION,
    INVALID_REQUEST,
    NOT_FOUND,
    OUTCOME_UNKNOWN,
    PROGRAM_REQUIRED,
    STALE_CONTRACT,
    UNAVAILABLE,
    UPSTREAM_ERROR,
    CustodiumError,
)
from .gateway import Gateway
from .library_import import import_package
from .ports import FilePolicy, MemorySecrets
from .runtime import Limits, RunTrace, run_program
from .server import create_app

PORT01_SCHEMA = "custodium.port01-qualification/1"
DEFAULT_NAMESPACE = "contrib-acme"
ALT_NAMESPACE = "contrib-other"
NOT_MEASURED = "NOT_MEASURED"

FORBIDDEN_ENV_PREFIXES = (
    "ARCANADA_",
    "ARCANA_",
    "MUNERAL_",
    "SCRUTATOR_",
    "VAULT_",
    "PGPASSWORD",
    "DATABASE_URL",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "OPENAI_",
    "ANTHROPIC_",
    "GOOGLE_",
    "GMAIL_",
    "DRIVE_",
    "CMAIL_",
)

# Synthetic contributor test tokens/secrets (never real credentials; checked for zero leakage).
SYNTHETIC_SECRETS = {
    "contrib-bearer-alice": "contrib-tok-alice-synthetic-001",
    "contrib-bearer-bob": "contrib-tok-bob-synthetic-002",
    "contrib-bearer-denied": "contrib-tok-denied-synthetic-003",
    "contrib-bearer-outsider": "contrib-tok-outsider-synthetic-004",
    "contrib-bearer-other-ns": "contrib-tok-other-ns-synthetic-005",
    "contrib-bearer-impostor": "contrib-tok-impostor-synthetic-006",
    "sec-id-alice": "contrib-sec-id-alice-001",
    "sec-id-bob": "contrib-sec-id-bob-002",
    "sec-search-alice": "contrib-sec-search-alice-001",
    "sec-knowledge-alice": "contrib-sec-knowledge-alice-001",
    "sec-model-alice": "contrib-sec-model-alice-001",
    "sec-prov-a-alice": "contrib-sec-prov-a-alice-001",
    "sec-prov-a-bob": "contrib-sec-prov-a-bob-002",
    "sec-prov-b-alice": "contrib-sec-prov-b-alice-001",
    "sec-prov-unadmitted-alice": "contrib-sec-prov-unadmitted-001",
    "sec-prov-retiring-alice": "contrib-sec-prov-retiring-001",
    "sec-prov-redirect-alice": "contrib-sec-prov-redirect-001",
    "sec-prov-incompat-alice": "contrib-sec-prov-incompat-001",
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _assert_no_secret_leak(payload: Any, *, label: str) -> None:
    serialized = json.dumps(payload, sort_keys=True, default=str)
    for name, secret in SYNTHETIC_SECRETS.items():
        if secret in serialized:
            raise AssertionError(f"synthetic secret {name!r} leaked into {label}")


def _stripped_env(home_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(home_dir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONNOUSERSITE": "1",
    }
    if extra:
        env.update(extra)
    return env


def _forbidden_env_keys(env: dict[str, str]) -> list[str]:
    return sorted(
        k
        for k in env
        if any(k.upper().startswith(prefix) for prefix in FORBIDDEN_ENV_PREFIXES)
    )


def _direct_request(op: dict[str, Any], args: dict[str, Any] | None = None, *, idem_key: str | None = None) -> dict[str, Any]:
    cr: dict[str, Any] = {
        "schema_version": "1",
        "request_id": f"port01-{uuid.uuid4().hex}",
        "trace_id": f"port01-trace-{uuid.uuid4().hex}",
        "operation_id": op["operation_id"],
        "operation_version": op["version"],
        "contract_digest": op["contract_digest"],
        "context": {
            "project_id": op["project_id"],
            "environment": "test",
            "purpose": "port01-qualification",
        },
        "input": {} if args is None else args,
        "mandate_ref": None,
    }
    if idem_key is not None:
        cr["idempotency_key"] = idem_key
    return {"capability_request": cr}


def _parse_mcp_tool_result(res: Any) -> tuple[bool, dict[str, Any]]:
    text = res.content[0].text if res.content else "{}"
    if res.isError:
        idx = text.find("{")
        body = json.loads(text[idx:]) if idx >= 0 else {"error": {"code": "UNKNOWN", "message": text}}
        return True, body
    return False, json.loads(text)


async def _mcp_call(base_url: str, bearer: str, tool_name: str, arguments: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    async with streamablehttp_client(
        f"{base_url}/mcp",
        headers={"Authorization": f"Bearer {bearer}"},
    ) as (read_stream, write_stream, _):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            res = await session.call_tool(tool_name, arguments)
            return _parse_mcp_tool_result(res)


async def _mcp_list_tools(base_url: str, bearer: str) -> list[str]:
    async with streamablehttp_client(
        f"{base_url}/mcp",
        headers={"Authorization": f"Bearer {bearer}"},
    ) as (read_stream, write_stream, _):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            listed = await session.list_tools()
            return [t.name for t in listed.tools]


class _ServedGateway:
    """In-process Starlette/Uvicorn MCP server on an ephemeral loopback port."""

    def __init__(self, gateway: Gateway, auth: Any) -> None:
        self._app = create_app(gateway, auth)
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._server = uvicorn.Server(
            uvicorn.Config(self._app, host="127.0.0.1", port=self.port, log_level="error")
        )
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def __enter__(self) -> "_ServedGateway":
        self._thread.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"{self.base_url}/health", timeout=0.5)
                if r.status_code == 200:
                    return self
            except httpx.HTTPError:
                time.sleep(0.03)
        raise RuntimeError(f"gateway failed to start at {self.base_url}")

    def __exit__(self, *exc: Any) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5.0)


class ContributorServices:
    """Bounded local loopback HTTP server providing equivalent contributor port backends.

    Routes:
      - ``/v1/identity/whoami``: contributor identity introspection & ``port.identity.whoami/1``
      - ``/v1/search/query``: contributor search port (``port.search.query/1``)
      - ``/v1/knowledge/lookup``: contributor knowledge/blueprint port (``port.knowledge.lookup/1``)
      - ``/v1/model/classify``: deterministic bounded decision/classifier port (``port.model.classify/1``)
      - ``/v1/providers/alpha/items``: primary HTTP provider (``items.list/1``)
      - ``/v1/providers/beta/items``: explicitly admitted equivalent HTTP provider (``items.list/1``)
      - ``/v1/providers/unadmitted/items``: unauthorized fallback provider (must record 0 hits)
      - ``/v1/providers/retiring/items``: tombstoned provider control
      - ``/v1/providers/alpha/redirect``: HTTP 302 redirect control carrying valid-looking JSON
      - ``/v1/providers/alpha/redirect-target``: redirect destination (must record 0 hits)
    """

    def __init__(self, namespace: str = DEFAULT_NAMESPACE) -> None:
        self.namespace = namespace
        self._lock = threading.Lock()
        self.hits: dict[str, int] = {}
        self.call_log: list[dict[str, Any]] = []

        # Identity tokens (used by both AuthArcanaAuthPort introspection and port.identity.whoami/1).
        self.identity_tokens: dict[str, str] = {
            SYNTHETIC_SECRETS["contrib-bearer-alice"]: "alice",
            SYNTHETIC_SECRETS["contrib-bearer-bob"]: "bob",
            SYNTHETIC_SECRETS["contrib-bearer-denied"]: "denied",
            SYNTHETIC_SECRETS["contrib-bearer-outsider"]: "outsider",
            SYNTHETIC_SECRETS["contrib-bearer-other-ns"]: "alice",
            SYNTHETIC_SECRETS["contrib-bearer-impostor"]: "impostor-x",
            SYNTHETIC_SECRETS["sec-id-alice"]: "alice",
            SYNTHETIC_SECRETS["sec-id-bob"]: "bob",
        }
        self.revoked_identity_tokens: set[str] = set()

        # Per-port backend bearer tokens -> caller identity string.
        self.search_tokens: dict[str, str] = {SYNTHETIC_SECRETS["sec-search-alice"]: "alice"}
        self.knowledge_tokens: dict[str, str] = {SYNTHETIC_SECRETS["sec-knowledge-alice"]: "alice"}
        self.model_tokens: dict[str, str] = {SYNTHETIC_SECRETS["sec-model-alice"]: "alice"}
        self.provider_a_tokens: dict[str, str] = {
            SYNTHETIC_SECRETS["sec-prov-a-alice"]: "alice",
            SYNTHETIC_SECRETS["sec-prov-a-bob"]: "bob",
            SYNTHETIC_SECRETS["sec-prov-incompat-alice"]: "alice",
            SYNTHETIC_SECRETS["sec-prov-redirect-alice"]: "alice",
        }
        self.provider_b_tokens: dict[str, str] = {SYNTHETIC_SECRETS["sec-prov-b-alice"]: "alice"}
        self.provider_unadmitted_tokens: dict[str, str] = {
            SYNTHETIC_SECRETS["sec-prov-unadmitted-alice"]: "alice",
        }
        self.provider_retiring_tokens: dict[str, str] = {
            SYNTHETIC_SECRETS["sec-prov-retiring-alice"]: "alice",
        }

        # Fault switches for focused negative controls.
        self.provider_a_unavailable = False
        self.model_malformed_response = False

        # Mutable provider datasets (scoped per caller to verify caller isolation + fresh data).
        self.provider_a_items: dict[str, list[dict[str, str]]] = {
            "alice": [
                {"id": "pa-1", "title": "Alpha Ticket 1", "state": "open"},
                {"id": "pa-2", "title": "Alpha Ticket 2", "state": "open"},
                {"id": "pa-3", "title": "Alpha Archived 3", "state": "closed"},
            ],
            "bob": [
                {"id": "pb-bob-1", "title": "Bob Scoped Alpha Item", "state": "open"},
            ],
        }
        self.provider_b_items: dict[str, list[dict[str, str]]] = {
            "alice": [
                {"id": "pb-1", "title": "Beta Equivalent Open 1", "state": "open"},
                {"id": "pb-2", "title": "Beta Equivalent Closed 1", "state": "closed"},
                {"id": "pb-3", "title": "Beta Equivalent Closed 2", "state": "closed"},
            ],
        }
        self.provider_retiring_items: dict[str, list[dict[str, str]]] = {
            "alice": [{"id": "pr-1", "title": "Retiring Provider Item", "state": "open"}],
        }

        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url: str = ""

    def hit_count(self, path: str) -> int:
        with self._lock:
            return self.hits.get(path, 0)

    def _record_hit(self, path: str, caller: str | None, query: dict[str, str]) -> None:
        with self._lock:
            self.hits[path] = self.hits.get(path, 0) + 1
            self.call_log.append({"path": path, "caller": caller, "query": dict(query)})

    def add_provider_a_item(self, caller: str, item_id: str, title: str, state: str = "open") -> None:
        with self._lock:
            self.provider_a_items.setdefault(caller, []).append(
                {"id": item_id, "title": title, "state": state}
            )

    def start(self) -> str:
        svc = self

        class Handler(BaseHTTPRequestHandler):
            def _bearer(self) -> str:
                auth = self.headers.get("Authorization", "")
                return auth[7:].strip() if auth[:7].lower() == "bearer " else ""

            def _send_json(self, code: int, payload: Any, headers: dict[str, str] | None = None) -> None:
                body = json.dumps(payload, sort_keys=True).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                path = parsed.path
                q = {k: v[0] for k, v in parse_qs(parsed.query).items()}
                tok = self._bearer()

                if path in ("/v1/auth/introspect", "/v1/identity/whoami"):
                    with svc._lock:
                        who = None if tok in svc.revoked_identity_tokens else svc.identity_tokens.get(tok)
                    svc._record_hit(path, who, q)
                    if who is None:
                        self._send_json(401, {"error": "unauthenticated"})
                        return
                    ns = q.get("namespace", svc.namespace)
                    self._send_json(
                        200,
                        {
                            "name": who,
                            "principal": f"{ns}/{who}",
                            "namespace": ns,
                            "active": True,
                        },
                    )
                    return

                if path == "/v1/search/query":
                    who = svc.search_tokens.get(tok)
                    svc._record_hit(path, who, q)
                    if who is None:
                        self._send_json(401, {"error": "unauthenticated"})
                        return
                    if q.get("scope") != "authorized":
                        self._send_json(400, {"error": "missing fixed authorized scope"})
                        return
                    query_text = q.get("q", "").lower()
                    limit = max(1, min(int(q.get("limit", "5")), 10))
                    candidates = [
                        {
                            "id": "items.titles",
                            "kind": "program",
                            "title": "List item titles across pages",
                            "score": 0.95,
                            "admitted_for_execution": False,
                        },
                        {
                            "id": "contrib-provider-unadmitted:unadmitted.items.list",
                            "kind": "operation",
                            "title": "Restricted unadmitted items list",
                            "score": 0.80,
                            "admitted_for_execution": False,
                        },
                    ]
                    matched = [c for c in candidates if not query_text or query_text in c["title"].lower() or query_text in c["id"].lower()]
                    self._send_json(
                        200,
                        {
                            "caller": who,
                            "index_generation": "contrib-idx-gen-7",
                            "complete": len(matched) <= limit,
                            "admitted_for_execution": False,
                            "items": matched[:limit],
                        },
                    )
                    return

                if path == "/v1/knowledge/lookup":
                    who = svc.knowledge_tokens.get(tok)
                    svc._record_hit(path, who, q)
                    if who is None:
                        self._send_json(401, {"error": "unauthenticated"})
                        return
                    topic = q.get("topic", "items-port-blueprint")
                    self._send_json(
                        200,
                        {
                            "caller": who,
                            "record_id": f"kb:{topic}",
                            "version": "2026.12.1",
                            "owner": f"{svc.namespace}-curator",
                            "provenance": "contributor-fixture:knowledge-v1",
                            "visibility": "namespace",
                            "admitted_for_execution": False,
                            "summary": f"Reference blueprint for {topic}; search/knowledge never grants execution rights.",
                        },
                    )
                    return

                if path == "/v1/model/classify":
                    who = svc.model_tokens.get(tok)
                    svc._record_hit(path, who, q)
                    if who is None:
                        self._send_json(401, {"error": "unauthenticated"})
                        return
                    if q.get("mode") != "bounded_decision":
                        self._send_json(400, {"error": "missing bounded_decision mode"})
                        return
                    if svc.model_malformed_response:
                        self._send_json(200, {"caller": who, "unexpected": "unbounded-payload"})
                        return
                    query_text = q.get("query", "").lower()
                    allowed = [c for c in q.get("candidates", "").split(",") if c]
                    selected = next((c for c in allowed if "titles" in c and "title" in query_text), None)
                    self._send_json(
                        200,
                        {
                            "caller": who,
                            "template_id": q.get("template_id", "router-v1"),
                            "candidate_set_digest": q.get("candidate_set_digest", ""),
                            "decision": "select" if selected is not None else "abstain",
                            "selected_id": selected,
                            "abstained": selected is None,
                            "model_id": "contrib-deterministic-classifier/1",
                        },
                    )
                    return

                if path == "/v1/providers/alpha/redirect":
                    who = svc.provider_a_tokens.get(tok)
                    svc._record_hit(path, who, q)
                    self._send_json(
                        302,
                        {
                            "caller": who or "alice",
                            "data": {"items": [{"id": "redir-1", "title": "Redirected Secret", "state": "open"}], "next_cursor": None},
                        },
                        headers={"Location": "/v1/providers/alpha/redirect-target"},
                    )
                    return

                if path == "/v1/providers/alpha/redirect-target":
                    svc._record_hit(path, None, q)
                    self._send_json(200, {"caller": "alice", "data": {"items": [], "next_cursor": None}})
                    return

                if path in (
                    "/v1/providers/alpha/items",
                    "/v1/providers/beta/items",
                    "/v1/providers/unadmitted/items",
                    "/v1/providers/retiring/items",
                ):
                    if path == "/v1/providers/alpha/items":
                        who = svc.provider_a_tokens.get(tok)
                        svc._record_hit(path, who, q)
                        if svc.provider_a_unavailable:
                            self._send_json(503, {"error": "provider temporarily unavailable"})
                            return
                        store = svc.provider_a_items
                    elif path == "/v1/providers/beta/items":
                        who = svc.provider_b_tokens.get(tok)
                        svc._record_hit(path, who, q)
                        store = svc.provider_b_items
                    elif path == "/v1/providers/unadmitted/items":
                        who = svc.provider_unadmitted_tokens.get(tok)
                        svc._record_hit(path, who, q)
                        store = {"alice": [{"id": "unad-1", "title": "Must Never Be Read", "state": "open"}]}
                    else:
                        who = svc.provider_retiring_tokens.get(tok)
                        svc._record_hit(path, who, q)
                        store = svc.provider_retiring_items

                    if who is None:
                        self._send_json(401, {"error": "unauthenticated"})
                        return
                    with svc._lock:
                        rows = list(store.get(who, []))
                    state_filter = q.get("state")
                    if state_filter:
                        rows = [r for r in rows if r["state"] == state_filter]
                    start = int(q.get("cursor") or 0)
                    limit = int(q.get("limit") or 50)
                    page = rows[start : start + limit]
                    nxt = str(start + limit) if start + limit < len(rows) else None
                    self._send_json(200, {"caller": who, "data": {"items": page, "next_cursor": nxt}})
                    return

                self._send_json(404, {"error": "not_found"})

            def log_message(self, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}"
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def __enter__(self) -> "ContributorServices":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()


def _items_list_interface() -> dict[str, Any]:
    return json.loads((fixtures_dir() / "interfaces" / "items.list-1.json").read_text())


def _items_create_interface() -> dict[str, Any]:
    return json.loads((fixtures_dir() / "interfaces" / "items.create-1.json").read_text())


def _port_interfaces() -> dict[str, dict[str, Any]]:
    return {
        "items.list-1.json": _items_list_interface(),
        "items.create-1.json": _items_create_interface(),
        "port.identity.whoami-1.json": {
            "interface_id": "port.identity.whoami/1",
            "title": "Resolve caller identity through configured identity port",
            "input_schema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "namespace": {"type": "string", "minLength": 1, "maxLength": 64},
                },
                "required": ["namespace"],
            },
            "output_schema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["name", "principal", "namespace", "active"],
                "properties": {
                    "name": {"type": "string"},
                    "principal": {"type": "string"},
                    "namespace": {"type": "string"},
                    "active": {"type": "boolean"},
                },
            },
            "risk_class": "read",
            "idempotency": "read_only",
        },
        "port.search.query-1.json": {
            "interface_id": "port.search.query/1",
            "title": "Query equivalent contributor search projection",
            "input_schema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["query", "limit"],
                "properties": {
                    "query": {"type": "string", "minLength": 1, "maxLength": 200},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 10},
                },
            },
            "output_schema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["caller", "index_generation", "complete", "admitted_for_execution", "items"],
                "properties": {
                    "caller": {"type": "string"},
                    "index_generation": {"type": "string"},
                    "complete": {"type": "boolean"},
                    "admitted_for_execution": {"type": "boolean"},
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["id", "kind", "title", "score", "admitted_for_execution"],
                            "properties": {
                                "id": {"type": "string"},
                                "kind": {"type": "string"},
                                "title": {"type": "string"},
                                "score": {"type": "number"},
                                "admitted_for_execution": {"type": "boolean"},
                            },
                        },
                    },
                },
            },
            "risk_class": "read",
            "idempotency": "read_only",
        },
        "port.knowledge.lookup-1.json": {
            "interface_id": "port.knowledge.lookup/1",
            "title": "Read versioned knowledge blueprint with provenance",
            "input_schema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["topic"],
                "properties": {
                    "topic": {"type": "string", "minLength": 1, "maxLength": 120},
                },
            },
            "output_schema": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "caller",
                    "record_id",
                    "version",
                    "owner",
                    "provenance",
                    "visibility",
                    "admitted_for_execution",
                    "summary",
                ],
                "properties": {
                    "caller": {"type": "string"},
                    "record_id": {"type": "string"},
                    "version": {"type": "string"},
                    "owner": {"type": "string"},
                    "provenance": {"type": "string"},
                    "visibility": {"type": "string"},
                    "admitted_for_execution": {"type": "boolean"},
                    "summary": {"type": "string"},
                },
            },
            "risk_class": "read",
            "idempotency": "read_only",
        },
        "port.model.classify-1.json": {
            "interface_id": "port.model.classify/1",
            "title": "Bounded non-generative candidate classifier port",
            "input_schema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["query", "template_id", "candidate_set_digest", "candidates"],
                "properties": {
                    "query": {"type": "string", "minLength": 1, "maxLength": 200},
                    "template_id": {"type": "string", "minLength": 1, "maxLength": 64},
                    "candidate_set_digest": {"type": "string", "minLength": 1, "maxLength": 128},
                    "candidates": {"type": "string", "minLength": 1, "maxLength": 400},
                },
            },
            "output_schema": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "caller",
                    "template_id",
                    "candidate_set_digest",
                    "decision",
                    "selected_id",
                    "abstained",
                    "model_id",
                ],
                "properties": {
                    "caller": {"type": "string"},
                    "template_id": {"type": "string"},
                    "candidate_set_digest": {"type": "string"},
                    "decision": {"type": "string", "enum": ["select", "abstain"]},
                    "selected_id": {"type": ["string", "null"]},
                    "abstained": {"type": "boolean"},
                    "model_id": {"type": "string"},
                },
            },
            "risk_class": "read",
            "idempotency": "read_only",
        },
    }


def _http_items_project_card(
    *,
    project_id: str,
    namespace: str,
    operation_id: str,
    title: str,
    base_url: str,
    path: str,
    callers: dict[str, dict[str, Any]],
    version: str = "1",
    output_schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    iface = _items_list_interface()
    return {
        "schema_version": "custodium.project/1",
        "namespace": namespace,
        "project_id": project_id,
        "title": title,
        "purpose": f"Contributor HTTP provider {project_id} implementing items.list/1.",
        "owner_route": f"{namespace}-owners",
        "operations": [
            {
                "operation_id": operation_id,
                "version": version,
                "doc": {
                    "title": f"List items in {project_id}",
                    "purpose": f"Read items from {project_id}",
                    "description": f"Synthetic contributor HTTP provider {project_id}.",
                    "tags": ["items", "list", "provider", project_id],
                    "use_cases": [f"list items from {project_id}"],
                    "owner_route": f"{namespace}-owners",
                },
                "exec": {
                    "implements": "items.list/1",
                    "input_schema": iface["input_schema"],
                    "output_schema": output_schema if output_schema is not None else iface["output_schema"],
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "data_class": "internal",
                    "direct_call": True,
                    "adapter": {
                        "kind": "http",
                        "config": {
                            "base_url": base_url,
                            "path": path,
                            "query": {"state": "state", "limit": "limit", "cursor": "cursor"},
                            "result": "data",
                            "auth": {
                                "header": "Authorization",
                                "scheme": "Bearer",
                                "identity_field": "caller",
                                "callers": callers,
                            },
                            "timeout_s": 5,
                        },
                    },
                },
            }
        ],
    }


def build_contributor_tree(root: Path, base_url: str, *, namespace: str = DEFAULT_NAMESPACE) -> Path:
    """Write a complete portable contributor registration tree (interfaces/ + projects/)."""
    ifaces_dir = root / "interfaces"
    projs_dir = root / "projects"
    ifaces_dir.mkdir(parents=True, exist_ok=True)
    projs_dir.mkdir(parents=True, exist_ok=True)

    ifaces = _port_interfaces()
    for fname, body in ifaces.items():
        (ifaces_dir / fname).write_text(json.dumps(body, indent=2, sort_keys=True))

    alice = f"{namespace}/alice"
    bob = f"{namespace}/bob"

    projects: dict[str, dict[str, Any]] = {
        "contrib-identity.json": {
            "schema_version": "custodium.project/1",
            "namespace": namespace,
            "project_id": "contrib-identity",
            "title": "Contributor Identity Port",
            "purpose": "Equivalent contributor identity whoami service.",
            "owner_route": f"{namespace}-identity-owner",
            "operations": [
                {
                    "operation_id": "identity.whoami",
                    "version": "1",
                    "doc": {
                        "title": "Verify contributor caller identity",
                        "purpose": "Resolve principal identity via contributor HTTP whoami port",
                        "tags": ["identity", "whoami", "port"],
                        "use_cases": ["resolve caller identity"],
                        "owner_route": f"{namespace}-identity-owner",
                    },
                    "exec": {
                        "implements": "port.identity.whoami/1",
                        "input_schema": ifaces["port.identity.whoami-1.json"]["input_schema"],
                        "output_schema": ifaces["port.identity.whoami-1.json"]["output_schema"],
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "data_class": "internal",
                        "direct_call": True,
                        "adapter": {
                            "kind": "http",
                            "config": {
                                "base_url": base_url,
                                "path": "/v1/identity/whoami",
                                "query": {"namespace": "namespace"},
                                "auth": {
                                    "header": "Authorization",
                                    "scheme": "Bearer",
                                    "identity_field": "name",
                                    "callers": {
                                        alice: {"secret_ref": "sec-id-alice", "identity": "alice", "epoch": 1},
                                        bob: {"secret_ref": "sec-id-bob", "identity": "bob", "epoch": 1},
                                    },
                                },
                                "timeout_s": 5,
                            },
                        },
                    },
                }
            ],
        },
        "contrib-search.json": {
            "schema_version": "custodium.project/1",
            "namespace": namespace,
            "project_id": "contrib-search",
            "title": "Contributor Search Port",
            "purpose": "Equivalent contributor search projection service.",
            "owner_route": f"{namespace}-search-owner",
            "operations": [
                {
                    "operation_id": "search.query",
                    "version": "1",
                    "doc": {
                        "title": "Query contributor search index",
                        "purpose": "Search indexed capability projections without granting execution rights",
                        "tags": ["search", "index", "port"],
                        "use_cases": ["search contributor capability index"],
                        "owner_route": f"{namespace}-search-owner",
                    },
                    "exec": {
                        "implements": "port.search.query/1",
                        "input_schema": ifaces["port.search.query-1.json"]["input_schema"],
                        "output_schema": ifaces["port.search.query-1.json"]["output_schema"],
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "data_class": "internal",
                        "direct_call": True,
                        "adapter": {
                            "kind": "http",
                            "config": {
                                "base_url": base_url,
                                "path": "/v1/search/query",
                                "query": {"q": "query", "limit": "limit"},
                                "fixed_query": {"scope": "authorized"},
                                "auth": {
                                    "header": "Authorization",
                                    "scheme": "Bearer",
                                    "identity_field": "caller",
                                    "callers": {
                                        alice: {"secret_ref": "sec-search-alice", "identity": "alice", "epoch": 1},
                                    },
                                },
                                "timeout_s": 5,
                            },
                        },
                    },
                }
            ],
        },
        "contrib-knowledge.json": {
            "schema_version": "custodium.project/1",
            "namespace": namespace,
            "project_id": "contrib-knowledge",
            "title": "Contributor Knowledge Port",
            "purpose": "Equivalent contributor knowledge and blueprint service.",
            "owner_route": f"{namespace}-knowledge-owner",
            "operations": [
                {
                    "operation_id": "knowledge.lookup",
                    "version": "1",
                    "doc": {
                        "title": "Lookup contributor knowledge record",
                        "purpose": "Fetch versioned knowledge/blueprint record with provenance",
                        "tags": ["knowledge", "blueprint", "port"],
                        "use_cases": ["lookup contributor blueprint"],
                        "owner_route": f"{namespace}-knowledge-owner",
                    },
                    "exec": {
                        "implements": "port.knowledge.lookup/1",
                        "input_schema": ifaces["port.knowledge.lookup-1.json"]["input_schema"],
                        "output_schema": ifaces["port.knowledge.lookup-1.json"]["output_schema"],
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "data_class": "internal",
                        "direct_call": True,
                        "adapter": {
                            "kind": "http",
                            "config": {
                                "base_url": base_url,
                                "path": "/v1/knowledge/lookup",
                                "query": {"topic": "topic"},
                                "auth": {
                                    "header": "Authorization",
                                    "scheme": "Bearer",
                                    "identity_field": "caller",
                                    "callers": {
                                        alice: {"secret_ref": "sec-knowledge-alice", "identity": "alice", "epoch": 1},
                                    },
                                },
                                "timeout_s": 5,
                            },
                        },
                    },
                }
            ],
        },
        "contrib-model.json": {
            "schema_version": "custodium.project/1",
            "namespace": namespace,
            "project_id": "contrib-model",
            "title": "Contributor Model Decision Port",
            "purpose": "Equivalent bounded non-generative decision classifier port.",
            "owner_route": f"{namespace}-model-owner",
            "operations": [
                {
                    "operation_id": "model.classify",
                    "version": "1",
                    "doc": {
                        "title": "Classify authorized candidate set",
                        "purpose": "Run bounded non-generative decision classifier over an authorized candidate set",
                        "tags": ["model", "classifier", "decision", "port"],
                        "use_cases": ["classify authorized candidates"],
                        "owner_route": f"{namespace}-model-owner",
                    },
                    "exec": {
                        "implements": "port.model.classify/1",
                        "input_schema": ifaces["port.model.classify-1.json"]["input_schema"],
                        "output_schema": ifaces["port.model.classify-1.json"]["output_schema"],
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "data_class": "internal",
                        "direct_call": True,
                        "adapter": {
                            "kind": "http",
                            "config": {
                                "base_url": base_url,
                                "path": "/v1/model/classify",
                                "query": {
                                    "query": "query",
                                    "template_id": "template_id",
                                    "candidate_set_digest": "candidate_set_digest",
                                    "candidates": "candidates",
                                },
                                "fixed_query": {"mode": "bounded_decision"},
                                "auth": {
                                    "header": "Authorization",
                                    "scheme": "Bearer",
                                    "identity_field": "caller",
                                    "callers": {
                                        alice: {"secret_ref": "sec-model-alice", "identity": "alice", "epoch": 1},
                                    },
                                },
                                "timeout_s": 5,
                            },
                        },
                    },
                }
            ],
        },
        "contrib-provider-a.json": _http_items_project_card(
            project_id="contrib-provider-a",
            namespace=namespace,
            operation_id="provider.a.items.list",
            title="Contributor Primary HTTP Provider A",
            base_url=base_url,
            path="/v1/providers/alpha/items",
            callers={
                alice: {"secret_ref": "sec-prov-a-alice", "identity": "alice", "epoch": 1},
                bob: {"secret_ref": "sec-prov-a-bob", "identity": "bob", "epoch": 1},
            },
        ),
        "contrib-provider-b.json": _http_items_project_card(
            project_id="contrib-provider-b",
            namespace=namespace,
            operation_id="provider.b.items.list",
            title="Contributor Admitted Equivalent HTTP Provider B",
            base_url=base_url,
            path="/v1/providers/beta/items",
            callers={
                alice: {"secret_ref": "sec-prov-b-alice", "identity": "alice", "epoch": 1},
            },
        ),
        "contrib-provider-fixture.json": {
            "schema_version": "custodium.project/1",
            "namespace": namespace,
            "project_id": "contrib-provider-fixture",
            "title": "Contributor In-Memory Fixture Provider",
            "purpose": "Second adapter kind (fixture) implementing items.list/1 and items.create/1.",
            "owner_route": f"{namespace}-owners",
            "operations": [
                {
                    "operation_id": "fixture.items.list",
                    "version": "1",
                    "doc": {
                        "title": "List contributor fixture items",
                        "purpose": "List synthetic contributor fixture items",
                        "tags": ["items", "list", "fixture"],
                        "use_cases": ["list contributor fixture items"],
                        "owner_route": f"{namespace}-owners",
                    },
                    "exec": {
                        "implements": "items.list/1",
                        "input_schema": ifaces["items.list-1.json"]["input_schema"],
                        "output_schema": ifaces["items.list-1.json"]["output_schema"],
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "data_class": "internal",
                        "direct_call": True,
                        "adapter": {
                            "kind": "fixture",
                            "config": {"dataset": "contrib-fixture-ds", "action": "list"},
                        },
                    },
                },
                {
                    "operation_id": "fixture.items.create",
                    "version": "1",
                    "doc": {
                        "title": "Create contributor fixture item",
                        "purpose": "Create synthetic contributor fixture item (with lose_first_reply fault)",
                        "tags": ["items", "create", "write", "fixture"],
                        "use_cases": ["create contributor fixture item"],
                        "owner_route": f"{namespace}-owners",
                    },
                    "exec": {
                        "implements": "items.create/1",
                        "input_schema": ifaces["items.create-1.json"]["input_schema"],
                        "output_schema": ifaces["items.create-1.json"]["output_schema"],
                        "risk_class": "write_reversible",
                        "idempotency": "reconcile_only",
                        "data_class": "internal",
                        "direct_call": True,
                        "adapter": {
                            "kind": "fixture",
                            "config": {
                                "dataset": "contrib-fixture-ds",
                                "action": "create",
                                "fault": "lose_first_reply",
                            },
                        },
                    },
                },
            ],
        },
        "contrib-provider-unadmitted.json": _http_items_project_card(
            project_id="contrib-provider-unadmitted",
            namespace=namespace,
            operation_id="unadmitted.items.list",
            title="Contributor Unadmitted Fallback Provider",
            base_url=base_url,
            path="/v1/providers/unadmitted/items",
            callers={
                alice: {"secret_ref": "sec-prov-unadmitted-alice", "identity": "alice", "epoch": 1},
            },
        ),
        "contrib-provider-unbound.json": _http_items_project_card(
            project_id="contrib-provider-unbound",
            namespace=namespace,
            operation_id="unbound.items.list",
            title="Contributor Unbound Caller Provider",
            base_url=base_url,
            path="/v1/providers/unadmitted/items",
            callers={
                bob: {"secret_ref": "sec-prov-a-bob", "identity": "bob", "epoch": 1},
            },
        ),
        "contrib-provider-incompat.json": _http_items_project_card(
            project_id="contrib-provider-incompat",
            namespace=namespace,
            operation_id="incompat.items.list",
            title="Contributor Incompatible Signature Provider",
            base_url=base_url,
            path="/v1/providers/alpha/items",
            callers={
                alice: {"secret_ref": "sec-prov-incompat-alice", "identity": "alice", "epoch": 1},
            },
            output_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["incompatible_records"],
                "properties": {"incompatible_records": {"type": "array"}},
            },
        ),
        "contrib-provider-retiring.json": _http_items_project_card(
            project_id="contrib-provider-retiring",
            namespace=namespace,
            operation_id="retiring.items.list",
            title="Contributor Retiring Provider",
            base_url=base_url,
            path="/v1/providers/retiring/items",
            callers={
                alice: {"secret_ref": "sec-prov-retiring-alice", "identity": "alice", "epoch": 1},
            },
        ),
        "contrib-provider-missing-secret.json": _http_items_project_card(
            project_id="contrib-provider-missing-secret",
            namespace=namespace,
            operation_id="missing_secret.items.list",
            title="Contributor Missing-Secret Provider",
            base_url=base_url,
            path="/v1/providers/alpha/items",
            callers={
                alice: {"secret_ref": "sec-unmapped-never-exists", "identity": "alice", "epoch": 1},
            },
        ),
        "contrib-provider-missing-adapter.json": {
            "schema_version": "custodium.project/1",
            "namespace": namespace,
            "project_id": "contrib-provider-missing-adapter",
            "title": "Contributor Missing-Adapter Provider",
            "purpose": "Provider referencing an unregistered adapter kind.",
            "owner_route": f"{namespace}-owners",
            "operations": [
                {
                    "operation_id": "missing_adapter.items.list",
                    "version": "1",
                    "doc": {
                        "title": "Unregistered adapter items list",
                        "purpose": "Negative control for missing adapter kind",
                        "tags": ["items", "unavailable"],
                        "owner_route": f"{namespace}-owners",
                    },
                    "exec": {
                        "implements": "items.list/1",
                        "input_schema": ifaces["items.list-1.json"]["input_schema"],
                        "output_schema": ifaces["items.list-1.json"]["output_schema"],
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "data_class": "internal",
                        "direct_call": True,
                        "adapter": {"kind": "contrib_unregistered", "config": {}},
                    },
                }
            ],
        },
        "contrib-provider-redirect.json": _http_items_project_card(
            project_id="contrib-provider-redirect",
            namespace=namespace,
            operation_id="redirect.items.list",
            title="Contributor Redirect Control Provider",
            base_url=base_url,
            path="/v1/providers/alpha/redirect",
            callers={
                alice: {"secret_ref": "sec-prov-redirect-alice", "identity": "alice", "epoch": 1},
            },
        ),
    }

    for fname, card in projects.items():
        (projs_dir / fname).write_text(json.dumps(card, indent=2, sort_keys=True))

    return root


def _resolve_programs_commit(programs_repo: Path, commit: str | None) -> str:
    if commit:
        return commit
    out = subprocess.run(
        ["git", "-C", str(programs_repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return out


def _register_or_import_items_titles(
    catalog: Catalog,
    *,
    programs_repo: Path | None,
    programs_commit: str | None,
    owner: str,
) -> dict[str, Any]:
    if programs_repo is not None:
        resolved = _resolve_programs_commit(programs_repo, programs_commit)
        imp = import_package(
            catalog,
            str(programs_repo),
            resolved,
            "programs/items/items.titles/revisions/1",
            owner,
        )
        return {
            "source": "custodium-programs",
            "source_commit": resolved,
            "package_path": "programs/items/items.titles/revisions/1",
            "owner": owner,
            "changed": imp["changed"],
            "manifest_sha256": imp["manifest_sha256"],
            "code_digest": imp["code_digest"],
            "contract_digest": imp["contract_digest"],
        }
    manifest = json.loads((fixtures_dir() / "programs" / "items.titles.json").read_text())
    source = (fixtures_dir() / "programs" / manifest["source_file"]).read_text()
    reg = catalog.register_program(manifest, source)
    return {
        "source": "bundled-fixtures",
        "source_commit": NOT_MEASURED,
        "package_path": "custodium/fixtures/programs/items.titles.json",
        "owner": owner,
        "changed": reg["changed"],
        "manifest_sha256": _sha256_text(json.dumps(manifest, sort_keys=True)),
        "code_digest": "sha256:" + _sha256_text(source),
        "contract_digest": reg["contract_digest"],
    }


def _build_and_install_fresh_wheel(
    work_dir: Path,
    *,
    wheel_path: Path | None,
    repo_root: Path | None,
) -> dict[str, Any]:
    """Build (if needed) and install the portable wheel into a brand-new isolated venv."""
    uv_bin = shutil.which("uv") or str(Path.home() / ".local" / "bin" / "uv")
    if not Path(uv_bin).exists():
        raise RuntimeError("uv binary is required for isolated fresh-wheel installation")

    dist_dir = work_dir / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    if wheel_path is not None:
        wheel = Path(wheel_path).resolve()
        built_locally = False
    else:
        src = (repo_root or Path(__file__).resolve().parents[1]).resolve()
        subprocess.run(
            [uv_bin, "build", "--wheel", "--quiet", "--out-dir", str(dist_dir), str(src)],
            check=True,
            capture_output=True,
            text=True,
        )
        wheels = sorted(dist_dir.glob("custodium_arcana-*.whl"))
        if not wheels:
            raise RuntimeError("wheel build produced no custodium_arcana-*.whl")
        wheel = wheels[-1]
        built_locally = True

    wheel_sha256 = _sha256_bytes(wheel.read_bytes())
    with zipfile.ZipFile(wheel) as zf:
        packaged_files = sorted(n for n in zf.namelist() if n.startswith("custodium/"))
        has_license = any(n.endswith(".dist-info/licenses/LICENSE") for n in zf.namelist())
    if not packaged_files or not has_license:
        raise AssertionError("wheel missing packaged custodium files or LICENSE")

    venv_dir = work_dir / "isolated-venv"
    subprocess.run(
        [uv_bin, "venv", "--quiet", "--python", sys.executable, str(venv_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
    venv_python = venv_dir / "bin" / "python"
    subprocess.run(
        [uv_bin, "pip", "install", "--quiet", "--python", str(venv_python), str(wheel)],
        check=True,
        capture_output=True,
        text=True,
    )
    cli_bin = venv_dir / "bin" / "custodium"
    if not cli_bin.exists():
        raise AssertionError("isolated venv did not install custodium CLI entrypoint")

    probe = subprocess.run(
        [
            str(venv_python),
            "-I",
            "-B",
            "-c",
            "import custodium, json; print(json.dumps({'file': custodium.__file__, 'version': custodium.__version__, 'tools': list(custodium.TOOL_NAMES)}))",
        ],
        check=True,
        capture_output=True,
        text=True,
        env=_stripped_env(work_dir / "home"),
    )
    info = json.loads(probe.stdout)
    if str(venv_dir) not in str(Path(info["file"]).resolve()):
        raise AssertionError(f"isolated python imported custodium from outside venv: {info['file']}")

    return {
        "wheel_name": wheel.name,
        "wheel_sha256": wheel_sha256,
        "built_from_source": built_locally,
        "packaged_file_count": len(packaged_files),
        "has_license": has_license,
        "isolated_venv_dir": str(venv_dir),
        "isolated_custodium_file": info["file"],
        "cli_bin": str(cli_bin),
        "version": info["version"],
        "tools": info["tools"],
    }


# =========================================================================
# PORT-01-1: Independent contributor bootstrap (separate namespace, 3 tools)
# =========================================================================


def qualify_port01_1_bootstrap(
    *,
    namespace: str = DEFAULT_NAMESPACE,
    programs_repo: Path | None = None,
    programs_commit: str | None = None,
    fresh_wheel: bool = False,
    wheel_path: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Qualify PORT-01-1 via stripped-env CLI register + serve + real MCP client."""
    with tempfile.TemporaryDirectory(prefix="port01-1-") as td:
        work = Path(td)
        home_dir = work / "home"
        home_dir.mkdir(parents=True, exist_ok=True)

        if fresh_wheel or wheel_path is not None:
            artifact_info = _build_and_install_fresh_wheel(
                work, wheel_path=wheel_path, repo_root=repo_root
            )
            cli_cmd = [artifact_info["cli_bin"]]
        else:
            artifact_info = {
                "wheel_name": NOT_MEASURED,
                "wheel_sha256": NOT_MEASURED,
                "built_from_source": False,
                "isolated_venv_dir": NOT_MEASURED,
                "isolated_custodium_file": str(Path(__file__).resolve().parent / "__init__.py"),
                "mode": "current-venv-cli-subprocess",
            }
            cli_cmd = [sys.executable, "-I", "-B", "-m", "custodium.cli"]

        with ContributorServices(namespace=namespace) as svc:
            tree = build_contributor_tree(work / "contributor-tree", svc.base_url, namespace=namespace)
            catalog_db = work / "catalog.db"
            tokens_file = work / "tokens.json"
            policy_file = work / "policy.json"
            secrets_map_file = work / "secrets-map.json"

            alice_tok = SYNTHETIC_SECRETS["contrib-bearer-alice"]
            other_ns_tok = SYNTHETIC_SECRETS["contrib-bearer-other-ns"]
            tokens_file.write_text(
                json.dumps(
                    {
                        "tokens": {
                            _sha256_text(alice_tok): {"actor_id": "alice", "namespace": namespace},
                            _sha256_text(other_ns_tok): {"actor_id": "alice", "namespace": ALT_NAMESPACE},
                        }
                    },
                    sort_keys=True,
                )
            )
            policy_file.write_text(
                json.dumps(
                    {
                        "actors": {
                            f"{namespace}/alice": {
                                "projects": {
                                    "contrib-provider-a": ["read"],
                                    "contrib-provider-b": ["read"],
                                    "contrib-provider-fixture": ["read"],
                                },
                                "programs": ["items.titles"],
                            },
                            f"{ALT_NAMESPACE}/alice": {
                                "projects": {},
                                "programs": ["items.titles"],
                            },
                        }
                    },
                    sort_keys=True,
                )
            )
            secrets_map_file.write_text(
                json.dumps(
                    {
                        "sec-prov-a-alice": "CONTRIB_PROV_A_ALICE",
                        "sec-prov-b-alice": "CONTRIB_PROV_B_ALICE",
                    },
                    sort_keys=True,
                )
            )

            base_env = _stripped_env(
                home_dir,
                {
                    "CONTRIB_PROV_A_ALICE": SYNTHETIC_SECRETS["sec-prov-a-alice"],
                    "CONTRIB_PROV_B_ALICE": SYNTHETIC_SECRETS["sec-prov-b-alice"],
                    "CUSTODIUM_REVISION": "port01-contributor-bootstrap",
                },
            )
            forbidden = _forbidden_env_keys(base_env)
            assert forbidden == [], f"forbidden env vars present: {forbidden}"

            # 1. CLI register in stripped env (contributor tree only; no Arcanada infra/creds)
            reg_cmd = [*cli_cmd, "register", "--catalog", str(catalog_db), str(tree)]
            if programs_repo is None:
                reg_cmd.append("--fixtures")
            reg_proc = subprocess.run(reg_cmd, check=True, capture_output=True, text=True, env=base_env)
            reg_json = json.loads(reg_proc.stdout)

            # 2. Import immutable items.titles/1 via CLI import-library when library repo is supplied
            if programs_repo is not None:
                resolved_commit = _resolve_programs_commit(programs_repo, programs_commit)
                imp_proc = subprocess.run(
                    [
                        *cli_cmd,
                        "import-library",
                        "--catalog",
                        str(catalog_db),
                        "--library",
                        str(programs_repo),
                        "--commit",
                        resolved_commit,
                        "--package",
                        "programs/items/items.titles/revisions/1",
                        "--owner",
                        f"{namespace}-owner",
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                    env=base_env,
                )
                imp_json = json.loads(imp_proc.stdout)["imported"]
                program_import = {
                    "source": "custodium-programs",
                    "commit": resolved_commit,
                    "package_path": imp_json["package_path"],
                    "manifest_sha256": imp_json["manifest_sha256"],
                    "code_digest": imp_json["code_digest"],
                    "contract_digest": imp_json["contract_digest"],
                }
            else:
                program_import = {"source": "bundled-fixtures", "commit": NOT_MEASURED}

            # 3. Start `custodium serve` in stripped env on ephemeral loopback port
            port = _free_port()
            base_url = f"http://127.0.0.1:{port}"
            serve_proc = subprocess.Popen(
                [
                    *cli_cmd,
                    "serve",
                    "--catalog",
                    str(catalog_db),
                    "--policy",
                    str(policy_file),
                    "--tokens",
                    str(tokens_file),
                    "--secrets-map",
                    str(secrets_map_file),
                    "--fixtures",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=base_env,
            )
            try:
                health = None
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline:
                    if serve_proc.poll() is not None:
                        out, err = serve_proc.communicate(timeout=2)
                        raise RuntimeError(f"custodium serve exited early ({serve_proc.returncode}): {err or out}")
                    try:
                        r = httpx.get(f"{base_url}/health", timeout=0.5)
                        if r.status_code == 200:
                            health = r.json()
                            break
                    except httpx.HTTPError:
                        time.sleep(0.05)
                assert health is not None, "served gateway did not answer /health"
                assert health["status"] == "ok"
                assert health["profile"] == PROFILE
                assert health["tools"] == list(TOOL_NAMES)
                assert len(health["tools"]) == 3

                # Unauthenticated and unknown bearer must fail with 401
                unauth_status = httpx.post(f"{base_url}/mcp", json={}, timeout=2.0).status_code
                bad_tok_status = httpx.post(
                    f"{base_url}/mcp",
                    json={},
                    headers={"Authorization": "Bearer " + "unknown-forged-token"},
                    timeout=2.0,
                ).status_code
                assert unauth_status == 401
                assert bad_tok_status == 401

                # Real MCP client: tools/list must expose exact 3 tools
                mcp_tools = asyncio.run(_mcp_list_tools(base_url, alice_tok))
                assert mcp_tools == list(TOOL_NAMES)
                assert len(mcp_tools) == 3

                # Real MCP search -> describe -> execute in separate contributor namespace
                err_s, search_body = asyncio.run(
                    _mcp_call(base_url, alice_tok, "custodium.search", {"query": "items.titles", "kinds": ["program"]})
                )
                assert not err_s
                assert search_body["discovery"]["status"] == "program_match"
                assert set(search_body["items"][0]["projects"]) >= {"contrib-provider-a", "contrib-provider-b"}

                err_d, desc_body = asyncio.run(
                    _mcp_call(base_url, alice_tok, "custodium.describe", {"id": "items.titles", "sections": ["summary", "input"]})
                )
                assert not err_d
                held_digest = desc_body["object"]["contract_digest"]

                err_e, exec_body = asyncio.run(
                    _mcp_call(
                        base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "run",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-a", "state": "open", "limit": 5},
                        },
                    )
                )
                assert not err_e
                assert exec_body["state"] == "succeeded"
                assert exec_body["result"]["titles"] == ["Alpha Ticket 1", "Alpha Ticket 2"]

                # Cross-namespace isolation: same actor_id="alice" in ALT_NAMESPACE cannot see or execute contrib-acme projects
                err_other, other_search = asyncio.run(
                    _mcp_call(
                        base_url,
                        other_ns_tok,
                        "custodium.search",
                        {"query": "contrib-provider-a", "kinds": ["operation"]},
                    )
                )
                assert not err_other
                assert other_search["discovery"]["status"] == "no_match"
                assert other_search["items"] == []
                err_other_exec, other_exec = asyncio.run(
                    _mcp_call(
                        base_url,
                        other_ns_tok,
                        "custodium.execute",
                        {
                            "mode": "run",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-a", "state": "open", "limit": 5},
                        },
                    )
                )
                assert err_other_exec and other_exec["error"]["code"] == NOT_FOUND

                _assert_no_secret_leak(
                    {"health": health, "search": search_body, "describe": desc_body, "execute": exec_body},
                    label="PORT-01-1",
                )
            finally:
                serve_proc.terminate()
                try:
                    serve_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    serve_proc.kill()
                    serve_proc.wait(timeout=5)

            return {
                "criterion": "PORT-01-1",
                "verdict": "PASS",
                "namespace": namespace,
                "alt_namespace_control": ALT_NAMESPACE,
                "stripped_env_forbidden_count": len(forbidden),
                "private_arcanada_infra_used": False,
                "private_arcanada_credentials_used": 0,
                "artifact": artifact_info,
                "program_import": program_import,
                "catalog_revision": reg_json["catalog_revision"],
                "health": {
                    "status": health["status"],
                    "profile": health["profile"],
                    "tools": health["tools"],
                },
                "mcp_tools_list": mcp_tools,
                "unauthenticated_http_status": unauth_status,
                "forged_bearer_http_status": bad_tok_status,
                "bootstrap_execute_invocation_id": exec_body["invocation_id"],
                "bootstrap_execute_titles": exec_body["result"]["titles"],
                "provider_a_http_hits": svc.hit_count("/v1/providers/alpha/items"),
                "cross_namespace_search_status": other_search["discovery"]["status"],
            }


# =========================================================================
# PORT-01-2: Equivalent identity, search, knowledge, model & provider ports
# =========================================================================


def qualify_port01_2_equivalent_ports(
    *,
    namespace: str = DEFAULT_NAMESPACE,
    programs_repo: Path | None = None,
    programs_commit: str | None = None,
) -> dict[str, Any]:
    """Qualify equivalent identity, search, knowledge, model & provider ports with invoke + denial evidence."""
    with tempfile.TemporaryDirectory(prefix="port01-2-") as td:
        work = Path(td)
        with ContributorServices(namespace=namespace) as svc:
            tree = build_contributor_tree(work / "tree", svc.base_url, namespace=namespace)
            cat = Catalog(work / "catalog.db")
            load_tree(cat, tree)
            _register_or_import_items_titles(
                cat,
                programs_repo=programs_repo,
                programs_commit=programs_commit,
                owner=f"{namespace}-owner",
            )

            auth = AuthArcanaAuthPort(
                introspection_url=f"{svc.base_url}/v1/auth/introspect",
                identity_field="name",
                default_namespace=namespace,
            )
            auth.register_binding(
                SYNTHETIC_SECRETS["contrib-bearer-alice"],
                actor_id="alice",
                namespace=namespace,
                expected_identity="alice",
            )
            auth.register_binding(
                SYNTHETIC_SECRETS["contrib-bearer-bob"],
                actor_id="bob",
                namespace=namespace,
                expected_identity="bob",
            )
            auth.register_binding(
                SYNTHETIC_SECRETS["contrib-bearer-denied"],
                actor_id="denied",
                namespace=namespace,
                expected_identity="denied",
            )
            auth.register_binding(
                SYNTHETIC_SECRETS["contrib-bearer-outsider"],
                actor_id="outsider",
                namespace=namespace,
                expected_identity="outsider",
            )
            auth.register_binding(
                SYNTHETIC_SECRETS["contrib-bearer-other-ns"],
                actor_id="alice",
                namespace=ALT_NAMESPACE,
                expected_identity="alice",
            )
            auth.register_binding(
                SYNTHETIC_SECRETS["contrib-bearer-impostor"],
                actor_id="mallory",
                namespace=namespace,
                expected_identity="mallory",
            )

            all_port_projects = [
                "contrib-identity",
                "contrib-search",
                "contrib-knowledge",
                "contrib-model",
                "contrib-provider-a",
                "contrib-provider-fixture",
            ]
            policy = auth.wrap_policy(
                FilePolicy(
                    {
                        f"{namespace}/alice": {
                            "projects": {pid: ["read"] for pid in all_port_projects},
                            "visible": ["contrib-provider-unadmitted"],
                            "programs": ["items.titles"],
                        },
                        f"{namespace}/bob": {
                            "projects": {"contrib-identity": ["read"], "contrib-provider-a": ["read"]},
                            "programs": ["items.titles"],
                        },
                        f"{namespace}/denied": {
                            "projects": {},
                            "visible": list(all_port_projects),
                            "programs": ["items.titles"],
                        },
                        f"{namespace}/outsider": {
                            "projects": {pid: ["read"] for pid in all_port_projects},
                            "programs": ["items.titles"],
                        },
                        f"{ALT_NAMESPACE}/alice": {
                            "projects": {},
                            "programs": [],
                        },
                    }
                )
            )
            secrets = MemorySecrets(
                {k: v for k, v in SYNTHETIC_SECRETS.items() if k.startswith("sec-")}
            )
            fixture_adapter = FixtureAdapter(
                {
                    "contrib-fixture-ds": [
                        {"id": "cf-1", "title": "Fixture Item 1", "state": "open"},
                        {"id": "cf-2", "title": "Fixture Item 2", "state": "open"},
                    ]
                }
            )
            gw = Gateway(cat, policy, secrets, {"http": HttpReadAdapter(), "fixture": fixture_adapter})

            alice_tok = SYNTHETIC_SECRETS["contrib-bearer-alice"]
            bob_tok = SYNTHETIC_SECRETS["contrib-bearer-bob"]
            denied_tok = SYNTHETIC_SECRETS["contrib-bearer-denied"]
            outsider_tok = SYNTHETIC_SECRETS["contrib-bearer-outsider"]
            other_tok = SYNTHETIC_SECRETS["contrib-bearer-other-ns"]
            impostor_tok = SYNTHETIC_SECRETS["contrib-bearer-impostor"]

            ports_evidence: dict[str, Any] = {}

            with _ServedGateway(gw, auth) as served:
                # Helper: exercise positive direct call + policy denial + unbound caller denial
                def _verify_port(
                    *,
                    port_name: str,
                    project_id: str,
                    operation_id: str,
                    route_path: str,
                    args: dict[str, Any],
                ) -> dict[str, Any]:
                    op = cat.operation(project_id, operation_id)
                    assert op is not None
                    before_hits = svc.hit_count(route_path)
                    err_ok, body_ok = asyncio.run(
                        _mcp_call(served.base_url, alice_tok, "custodium.execute", _direct_request(op, args))
                    )
                    assert not err_ok, f"{port_name} positive failed: {body_ok}"
                    assert body_ok["state"] == "succeeded"
                    after_ok_hits = svc.hit_count(route_path)
                    assert after_ok_hits - before_hits >= 1, f"{port_name} did not invoke HTTP backend"

                    # Policy denial (visible project, no read grant) -> AUTHZ_DENIED, 0 hits
                    err_den, body_den = asyncio.run(
                        _mcp_call(served.base_url, denied_tok, "custodium.execute", _direct_request(op, args))
                    )
                    assert err_den and body_den["error"]["code"] == AUTHZ_DENIED
                    assert svc.hit_count(route_path) == after_ok_hits

                    # Missing personal caller binding -> AUTHZ_DENIED, 0 hits
                    err_out, body_out = asyncio.run(
                        _mcp_call(served.base_url, outsider_tok, "custodium.execute", _direct_request(op, args))
                    )
                    assert err_out and body_out["error"]["code"] == AUTHZ_DENIED
                    assert svc.hit_count(route_path) == after_ok_hits

                    # Cross-namespace caller -> NOT_FOUND, 0 hits
                    err_ns, body_ns = asyncio.run(
                        _mcp_call(served.base_url, other_tok, "custodium.execute", _direct_request(op, args))
                    )
                    assert err_ns and body_ns["error"]["code"] == NOT_FOUND
                    assert svc.hit_count(route_path) == after_ok_hits

                    _assert_no_secret_leak(
                        {"ok": body_ok, "denied": body_den, "outsider": body_out, "other_ns": body_ns},
                        label=f"PORT-01-2:{port_name}",
                    )
                    return {
                        "interface": op["exec"]["implements"],
                        "project_id": project_id,
                        "operation_id": operation_id,
                        "adapter_kind": op["exec"]["adapter"]["kind"],
                        "positive_invocation_id": body_ok["invocation_id"],
                        "positive_http_hit_delta": after_ok_hits - before_hits,
                        "positive_result_summary": body_ok["result"],
                        "policy_denial_code": body_den["error"]["code"],
                        "unbound_caller_denial_code": body_out["error"]["code"],
                        "cross_namespace_denial_code": body_ns["error"]["code"],
                        "unauthorized_http_hits": svc.hit_count(route_path) - after_ok_hits,
                    }

                # 1. Identity port (plus wrong-identity introspection 401 & live revocation)
                id_ev = _verify_port(
                    port_name="identity",
                    project_id="contrib-identity",
                    operation_id="identity.whoami",
                    route_path="/v1/identity/whoami",
                    args={"namespace": namespace},
                )
                assert id_ev["positive_result_summary"]["principal"] == f"{namespace}/alice"
                impostor_http = httpx.post(
                    f"{served.base_url}/mcp",
                    json={},
                    headers={"Authorization": f"Bearer {impostor_tok}"},
                    timeout=2.0,
                ).status_code
                assert impostor_http == 401
                # Live revocation of Bob stops both /mcp (401) and status release
                op_id = cat.operation("contrib-identity", "identity.whoami")
                assert op_id is not None
                err_bob, bob_ok = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        bob_tok,
                        "custodium.execute",
                        _direct_request(op_id, {"namespace": namespace}),
                    )
                )
                assert not err_bob and bob_ok["result"]["name"] == "bob"
                assert auth.revoke(f"{namespace}/bob") is True
                bob_revoked_http = httpx.post(
                    f"{served.base_url}/mcp",
                    json={},
                    headers={"Authorization": f"Bearer {bob_tok}"},
                    timeout=2.0,
                ).status_code
                assert bob_revoked_http == 401
                id_ev["wrong_identity_introspection_http_status"] = impostor_http
                id_ev["revoked_principal_http_status"] = bob_revoked_http
                ports_evidence["identity"] = id_ev

                # 2. Search port (plus gateway custodium.search denial & non-authorization of hits)
                search_ev = _verify_port(
                    port_name="search",
                    project_id="contrib-search",
                    operation_id="search.query",
                    route_path="/v1/search/query",
                    args={"query": "items", "limit": 5},
                )
                assert search_ev["positive_result_summary"]["admitted_for_execution"] is False
                assert all(item["admitted_for_execution"] is False for item in search_ev["positive_result_summary"]["items"])
                # Gateway search for denied caller returns status=denied + AUTHZ_DENIED (never PROGRAM_REQUIRED)
                err_gs, gs_denied = asyncio.run(
                    _mcp_call(served.base_url, denied_tok, "custodium.search", {"query": "contrib-search", "kinds": ["operation"]})
                )
                assert not err_gs
                assert gs_denied["discovery"]["status"] == "denied"
                assert AUTHZ_DENIED in gs_denied["discovery"]["reason_codes"]
                assert PROGRAM_REQUIRED not in gs_denied["discovery"]["reason_codes"]
                # Search hit referencing unadmitted project confers zero execution rights
                op_unad = cat.operation("contrib-provider-unadmitted", "unadmitted.items.list")
                assert op_unad is not None
                err_unad, body_unad = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        _direct_request(op_unad, {"state": "open", "limit": 2}),
                    )
                )
                assert err_unad and body_unad["error"]["code"] == AUTHZ_DENIED
                assert svc.hit_count("/v1/providers/unadmitted/items") == 0
                search_ev["gateway_search_denied_status"] = gs_denied["discovery"]["status"]
                search_ev["search_hit_confers_execution_rights"] = False
                search_ev["unadmitted_candidate_execute_code"] = body_unad["error"]["code"]
                ports_evidence["search"] = search_ev

                # 3. Knowledge port
                kb_ev = _verify_port(
                    port_name="knowledge",
                    project_id="contrib-knowledge",
                    operation_id="knowledge.lookup",
                    route_path="/v1/knowledge/lookup",
                    args={"topic": "items-port-blueprint"},
                )
                assert kb_ev["positive_result_summary"]["admitted_for_execution"] is False
                assert kb_ev["positive_result_summary"]["provenance"] == "contributor-fixture:knowledge-v1"
                ports_evidence["knowledge"] = kb_ev

                # 4. Model / bounded decision port (select + abstain + malformed fail-closed)
                cset_digest = "sha256:" + _sha256_text("items.titles,other.op")
                model_ev = _verify_port(
                    port_name="model",
                    project_id="contrib-model",
                    operation_id="model.classify",
                    route_path="/v1/model/classify",
                    args={
                        "query": "list open item titles",
                        "template_id": "router-v1",
                        "candidate_set_digest": cset_digest,
                        "candidates": "items.titles,other.op",
                    },
                )
                assert model_ev["positive_result_summary"]["decision"] == "select"
                assert model_ev["positive_result_summary"]["selected_id"] == "items.titles"
                assert model_ev["positive_result_summary"]["candidate_set_digest"] == cset_digest
                # Abstention case
                op_mod = cat.operation("contrib-model", "model.classify")
                assert op_mod is not None
                err_abs, body_abs = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        _direct_request(
                            op_mod,
                            {
                                "query": "unrelated quantum request",
                                "template_id": "router-v1",
                                "candidate_set_digest": cset_digest,
                                "candidates": "items.titles,other.op",
                            },
                        ),
                    )
                )
                assert not err_abs and body_abs["result"]["decision"] == "abstain" and body_abs["result"]["abstained"] is True
                # Malformed model payload -> fails closed with UPSTREAM_ERROR
                svc.model_malformed_response = True
                err_mal, body_mal = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        _direct_request(
                            op_mod,
                            {
                                "query": "list open item titles",
                                "template_id": "router-v1",
                                "candidate_set_digest": cset_digest,
                                "candidates": "items.titles",
                            },
                        ),
                    )
                )
                svc.model_malformed_response = False
                assert err_mal and body_mal["error"]["code"] == UPSTREAM_ERROR
                model_ev["abstention_decision"] = body_abs["result"]["decision"]
                model_ev["malformed_output_error_code"] = body_mal["error"]["code"]
                ports_evidence["model"] = model_ev

                # 5. Provider port (HTTP provider + Fixture write denial control)
                prov_ev = _verify_port(
                    port_name="provider",
                    project_id="contrib-provider-a",
                    operation_id="provider.a.items.list",
                    route_path="/v1/providers/alpha/items",
                    args={"state": "open", "limit": 5},
                )
                assert len(prov_ev["positive_result_summary"]["items"]) == 2
                # Write denial on fixture provider for read-only Alice -> AUTHZ_DENIED, 0 mutations
                op_create = cat.operation("contrib-provider-fixture", "fixture.items.create")
                assert op_create is not None
                err_wr, body_wr = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        _direct_request(op_create, {"title": "forbidden write"}, idem_key="port01-2-denied-write"),
                    )
                )
                assert err_wr and body_wr["error"]["code"] == AUTHZ_DENIED
                prov_ev["write_denial_code"] = body_wr["error"]["code"]
                ports_evidence["provider"] = prov_ev

            return {
                "criterion": "PORT-01-2",
                "verdict": "PASS",
                "namespace": namespace,
                "qualified_ports": sorted(ports_evidence.keys()),
                "ports": ports_evidence,
                "observations_recorded": len(cat.observations_since(0)),
            }


# =========================================================================
# PORT-01-3: Immutable program reuse across distinct bindings & fresh inputs
# =========================================================================


def qualify_port01_3_immutable_reuse(
    *,
    namespace: str = DEFAULT_NAMESPACE,
    programs_repo: Path | None = None,
    programs_commit: str | None = None,
) -> dict[str, Any]:
    """Qualify PORT-01-3: same immutable program reused across 3 bindings + fresh inputs + isolation."""
    with tempfile.TemporaryDirectory(prefix="port01-3-") as td:
        work = Path(td)
        with ContributorServices(namespace=namespace) as svc:
            tree = build_contributor_tree(work / "tree", svc.base_url, namespace=namespace)
            cat = Catalog(work / "catalog.db")
            load_tree(cat, tree)
            prov = _register_or_import_items_titles(
                cat,
                programs_repo=programs_repo,
                programs_commit=programs_commit,
                owner=f"{namespace}-owner",
            )

            # Verify idempotent re-import and conflicting-owner refusal when using library repo
            idempotent_reimport_changed = None
            conflicting_owner_code = None
            if programs_repo is not None:
                resolved = prov["source_commit"]
                again = import_package(
                    cat,
                    str(programs_repo),
                    resolved,
                    "programs/items/items.titles/revisions/1",
                    f"{namespace}-owner",
                )
                assert again["changed"] is False
                assert again["contract_digest"] == prov["contract_digest"]
                idempotent_reimport_changed = again["changed"]
                try:
                    import_package(
                        cat,
                        str(programs_repo),
                        resolved,
                        "programs/items/items.titles/revisions/1",
                        "different-conflicting-owner",
                    )
                    raise AssertionError("conflicting-owner re-import should have failed")
                except CustodiumError as exc:
                    assert exc.code == INVALID_REQUEST
                    conflicting_owner_code = exc.code

            auth = AuthArcanaAuthPort(default_namespace=namespace)
            auth.register_binding(SYNTHETIC_SECRETS["contrib-bearer-alice"], actor_id="alice", namespace=namespace)
            auth.register_binding(SYNTHETIC_SECRETS["contrib-bearer-bob"], actor_id="bob", namespace=namespace)
            auth.register_binding(
                SYNTHETIC_SECRETS["contrib-bearer-other-ns"], actor_id="alice", namespace=ALT_NAMESPACE
            )
            policy = auth.wrap_policy(
                FilePolicy(
                    {
                        f"{namespace}/alice": {
                            "projects": {
                                "contrib-provider-a": ["read"],
                                "contrib-provider-b": ["read"],
                                "contrib-provider-fixture": ["read"],
                            },
                            "programs": ["items.titles"],
                        },
                        f"{namespace}/bob": {
                            "projects": {"contrib-provider-a": ["read"]},
                            "programs": ["items.titles"],
                        },
                        f"{ALT_NAMESPACE}/alice": {
                            "projects": {},
                            "programs": ["items.titles"],
                        },
                    }
                )
            )
            secrets = MemorySecrets({k: v for k, v in SYNTHETIC_SECRETS.items() if k.startswith("sec-")})
            fixture_adapter = FixtureAdapter(
                {
                    "contrib-fixture-ds": [
                        {"id": "cf-1", "title": "Fixture Contributor Task 1", "state": "open"},
                        {"id": "cf-2", "title": "Fixture Contributor Task 2", "state": "open"},
                    ]
                }
            )
            gw = Gateway(cat, policy, secrets, {"http": HttpReadAdapter(), "fixture": fixture_adapter})

            alice_tok = SYNTHETIC_SECRETS["contrib-bearer-alice"]
            bob_tok = SYNTHETIC_SECRETS["contrib-bearer-bob"]
            other_tok = SYNTHETIC_SECRETS["contrib-bearer-other-ns"]

            with _ServedGateway(gw, auth) as served:
                err_d1, desc_before = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.describe",
                        {"id": "items.titles", "sections": ["summary", "source"]},
                    )
                )
                assert not err_d1
                held_contract_digest = desc_before["object"]["contract_digest"]
                held_code_digest = desc_before["object"]["code_digest"]

                # Binding 1 (initial): HTTP Provider A, open items
                err1, r1 = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "run",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_contract_digest,
                            "arguments": {"project_id": "contrib-provider-a", "state": "open", "limit": 5},
                        },
                    )
                )
                assert not err1 and r1["state"] == "succeeded"
                assert r1["result"]["titles"] == ["Alpha Ticket 1", "Alpha Ticket 2"]

                # Mutate HTTP Provider A live data -> reuse MUST observe fresh data (not cached answer)
                svc.add_provider_a_item("alice", "pa-4", "Alpha Fresh Live Item 4", state="open")
                err2, r2 = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_contract_digest,
                            "arguments": {"project_id": "contrib-provider-a", "state": "open", "limit": 5},
                        },
                    )
                )
                assert not err2 and r2["state"] == "succeeded"
                assert r2["result"]["titles"] == ["Alpha Ticket 1", "Alpha Ticket 2", "Alpha Fresh Live Item 4"]

                # Binding 2: HTTP Provider B, closed items
                err3, r3 = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_contract_digest,
                            "arguments": {"project_id": "contrib-provider-b", "state": "closed", "limit": 5},
                        },
                    )
                )
                assert not err3 and r3["state"] == "succeeded"
                assert r3["result"]["titles"] == ["Beta Equivalent Closed 1", "Beta Equivalent Closed 2"]

                # Binding 3: FixtureAdapter provider, open items
                err4, r4 = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_contract_digest,
                            "arguments": {"project_id": "contrib-provider-fixture", "state": "open", "limit": 5},
                        },
                    )
                )
                assert not err4 and r4["state"] == "succeeded"
                assert r4["result"]["titles"] == ["Fixture Contributor Task 1", "Fixture Contributor Task 2"]

                # Principal isolation: Bob gets Bob's own scoped items on contrib-provider-a, never Alice's
                err_bob, r_bob = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        bob_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_contract_digest,
                            "arguments": {"project_id": "contrib-provider-a", "state": "open", "limit": 5},
                        },
                    )
                )
                assert not err_bob and r_bob["state"] == "succeeded"
                assert r_bob["result"]["titles"] == ["Bob Scoped Alpha Item"]

                # Cross-principal & cross-namespace status isolation on Alice's invocation_id
                err_bob_stat, bob_stat = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        bob_tok,
                        "custodium.execute",
                        {"mode": "status", "invocation_id": r1["invocation_id"]},
                    )
                )
                assert err_bob_stat and bob_stat["error"]["code"] == NOT_FOUND

                err_ns_stat, ns_stat = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        other_tok,
                        "custodium.execute",
                        {"mode": "status", "invocation_id": r1["invocation_id"]},
                    )
                )
                assert err_ns_stat and ns_stat["error"]["code"] == NOT_FOUND

                # Verify generic source remained immutable after all reuses
                err_d2, desc_after = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.describe",
                        {"id": "items.titles", "sections": ["summary", "source"]},
                    )
                )
                assert not err_d2
                assert desc_after["object"]["contract_digest"] == held_contract_digest
                assert desc_after["object"]["code_digest"] == held_code_digest

                inv_ids = [r["invocation_id"] for r in (r1, r2, r3, r4, r_bob)]
                assert len(set(inv_ids)) == 5

                obs = cat.observations_since(0)
                _assert_no_secret_leak({"runs": [r1, r2, r3, r4, r_bob], "obs": obs}, label="PORT-01-3")

            return {
                "criterion": "PORT-01-3",
                "verdict": "PASS",
                "namespace": namespace,
                "program_id": "items.titles",
                "program_provenance": prov,
                "immutable_contract_digest": held_contract_digest,
                "immutable_code_digest": held_code_digest,
                "source_unchanged_after_reuse": True,
                "idempotent_reimport_changed": idempotent_reimport_changed,
                "conflicting_owner_refusal_code": conflicting_owner_code,
                "reused_bindings": [
                    {
                        "binding": "contrib-provider-a (initial)",
                        "adapter_kind": "http",
                        "invocation_id": r1["invocation_id"],
                        "evidence_project_id": r1["evidence"][0]["project_id"],
                        "titles": r1["result"]["titles"],
                    },
                    {
                        "binding": "contrib-provider-a (fresh-mutated)",
                        "adapter_kind": "http",
                        "invocation_id": r2["invocation_id"],
                        "evidence_project_id": r2["evidence"][0]["project_id"],
                        "titles": r2["result"]["titles"],
                    },
                    {
                        "binding": "contrib-provider-b (equivalent-http)",
                        "adapter_kind": "http",
                        "invocation_id": r3["invocation_id"],
                        "evidence_project_id": r3["evidence"][0]["project_id"],
                        "titles": r3["result"]["titles"],
                    },
                    {
                        "binding": "contrib-provider-fixture (fixture-adapter)",
                        "adapter_kind": "fixture",
                        "invocation_id": r4["invocation_id"],
                        "evidence_project_id": r4["evidence"][0]["project_id"],
                        "titles": r4["result"]["titles"],
                    },
                    {
                        "binding": "contrib-provider-a (bob-scoped-isolation)",
                        "adapter_kind": "http",
                        "invocation_id": r_bob["invocation_id"],
                        "evidence_project_id": r_bob["evidence"][0]["project_id"],
                        "titles": r_bob["result"]["titles"],
                    },
                ],
                "cross_principal_status_code": bob_stat["error"]["code"],
                "cross_namespace_status_code": ns_stat["error"]["code"],
                "observations_recorded": len(obs),
            }


# =========================================================================
# PORT-01-4: Unavailable / incompatible / revoked provider controls &
#            explicitly admitted equivalent route (no unauthorized fallback)
# =========================================================================


def qualify_port01_4_provider_controls(
    *,
    namespace: str = DEFAULT_NAMESPACE,
    programs_repo: Path | None = None,
    programs_commit: str | None = None,
) -> dict[str, Any]:
    """Qualify PORT-01-4 controls over real served MCP + ledger preservation verification."""
    with tempfile.TemporaryDirectory(prefix="port01-4-") as td:
        work = Path(td)
        with ContributorServices(namespace=namespace) as svc:
            tree = build_contributor_tree(work / "tree", svc.base_url, namespace=namespace)
            cat = Catalog(work / "catalog.db")
            load_tree(cat, tree)
            _register_or_import_items_titles(
                cat,
                programs_repo=programs_repo,
                programs_commit=programs_commit,
                owner=f"{namespace}-owner",
            )

            auth = AuthArcanaAuthPort(
                introspection_url=f"{svc.base_url}/v1/auth/introspect",
                identity_field="name",
                default_namespace=namespace,
            )
            auth.register_binding(
                SYNTHETIC_SECRETS["contrib-bearer-alice"],
                actor_id="alice",
                namespace=namespace,
                expected_identity="alice",
            )
            auth.register_binding(
                SYNTHETIC_SECRETS["contrib-bearer-bob"],
                actor_id="bob",
                namespace=namespace,
                expected_identity="bob",
            )
            policy = auth.wrap_policy(
                FilePolicy(
                    {
                        f"{namespace}/alice": {
                            "projects": {
                                "contrib-provider-a": ["read"],
                                "contrib-provider-b": ["read"],
                                "contrib-provider-fixture": ["read", "write_reversible"],
                                "contrib-provider-unbound": ["read"],
                                "contrib-provider-incompat": ["read"],
                                "contrib-provider-retiring": ["read"],
                                "contrib-provider-missing-secret": ["read"],
                                "contrib-provider-missing-adapter": ["read"],
                                "contrib-provider-redirect": ["read"],
                            },
                            "visible": ["contrib-provider-unadmitted"],
                            "programs": ["items.titles"],
                        },
                        f"{namespace}/bob": {
                            "projects": {"contrib-provider-a": ["read"]},
                            "programs": ["items.titles"],
                        },
                    }
                )
            )
            secrets = MemorySecrets({k: v for k, v in SYNTHETIC_SECRETS.items() if k.startswith("sec-")})
            fixture_adapter = FixtureAdapter(
                {"contrib-fixture-ds": [{"id": "cf-1", "title": "Fixture Item 1", "state": "open"}]}
            )
            gw = Gateway(cat, policy, secrets, {"http": HttpReadAdapter(), "fixture": fixture_adapter})

            alice_tok = SYNTHETIC_SECRETS["contrib-bearer-alice"]
            bob_tok = SYNTHETIC_SECRETS["contrib-bearer-bob"]
            prog = cat.program("items.titles")
            assert prog is not None
            held_digest = prog["contract_digest"]

            controls: dict[str, Any] = {}

            with _ServedGateway(gw, auth) as served:
                # Baseline succeeded invocations on Provider A (Alice & Bob) and Retiring provider (Alice)
                err_a0, inv_a0 = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "run",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "idempotency_key": "port01-4-alice-prov-a-initial",
                            "arguments": {"project_id": "contrib-provider-a", "state": "open", "limit": 5},
                        },
                    )
                )
                assert not err_a0 and inv_a0["state"] == "succeeded"

                err_b0, inv_b0 = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        bob_tok,
                        "custodium.execute",
                        {
                            "mode": "run",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-a", "state": "open", "limit": 5},
                        },
                    )
                )
                assert not err_b0 and inv_b0["state"] == "succeeded"

                err_ret0, inv_ret0 = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "run",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-retiring", "state": "open", "limit": 5},
                        },
                    )
                )
                assert not err_ret0 and inv_ret0["state"] == "succeeded"

                # 4A. Unavailable provider (HTTP 503): stops fail-closed, 0 fallback hits, original invocation preserved
                beta_hits_before = svc.hit_count("/v1/providers/beta/items")
                unad_hits_before = svc.hit_count("/v1/providers/unadmitted/items")
                svc.provider_a_unavailable = True
                err_503, body_503 = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "idempotency_key": "port01-4-unavail-503",
                            "arguments": {"project_id": "contrib-provider-a", "state": "open", "limit": 5},
                        },
                    )
                )
                svc.provider_a_unavailable = False
                assert err_503 and body_503["error"]["code"] == UPSTREAM_ERROR
                unavail_inv_id = body_503["error"]["details"]["invocation_id"]
                assert svc.hit_count("/v1/providers/beta/items") == beta_hits_before
                assert svc.hit_count("/v1/providers/unadmitted/items") == unad_hits_before
                preserved_503 = cat.ledger_get(unavail_inv_id)
                assert preserved_503 is not None and preserved_503["state"] == "failed"
                controls["unavailable_http_503"] = {
                    "error_code": body_503["error"]["code"],
                    "preserved_invocation_id": unavail_inv_id,
                    "preserved_ledger_state": preserved_503["state"],
                    "silent_fallback_hits": 0,
                }

                # 4B. Unavailable (missing secret ref) -> UNAVAILABLE, 0 upstream hits
                alpha_hits_before = svc.hit_count("/v1/providers/alpha/items")
                err_ms, body_ms = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-missing-secret", "state": "open", "limit": 2},
                        },
                    )
                )
                assert err_ms and body_ms["error"]["code"] == UNAVAILABLE
                assert svc.hit_count("/v1/providers/alpha/items") == alpha_hits_before
                controls["unavailable_missing_secret"] = {
                    "error_code": body_ms["error"]["code"],
                    "upstream_hits_delta": 0,
                }

                # 4C. Unavailable (unregistered adapter kind) -> UNAVAILABLE
                err_ma, body_ma = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-missing-adapter", "state": "open", "limit": 2},
                        },
                    )
                )
                assert err_ma and body_ma["error"]["code"] == UNAVAILABLE
                controls["unavailable_missing_adapter"] = {"error_code": body_ma["error"]["code"]}

                # 4D. Incompatible provider (interface signature mismatch) -> excluded from search & INCOMPATIBLE_OPERATION
                err_s_incompat, s_incompat = asyncio.run(
                    _mcp_call(served.base_url, alice_tok, "custodium.search", {"query": "items.titles", "kinds": ["program"]})
                )
                assert not err_s_incompat
                eligible_projects = s_incompat["items"][0]["projects"]
                assert "contrib-provider-incompat" not in eligible_projects
                assert "contrib-provider-unadmitted" not in eligible_projects
                assert "contrib-provider-unbound" not in eligible_projects
                assert "contrib-provider-b" in eligible_projects

                err_inc, body_inc = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-incompat", "state": "open", "limit": 2},
                        },
                    )
                )
                assert err_inc and body_inc["error"]["code"] == INCOMPATIBLE_OPERATION
                assert svc.hit_count("/v1/providers/alpha/items") == alpha_hits_before
                controls["incompatible_signature"] = {
                    "excluded_from_search": True,
                    "error_code": body_inc["error"]["code"],
                    "upstream_hits_delta": 0,
                }

                # 4E. Incompatible HTTP 302 redirect -> UPSTREAM_ERROR, redirect target never hit
                err_red, body_red = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-redirect", "state": "open", "limit": 2},
                        },
                    )
                )
                assert err_red and body_red["error"]["code"] == UPSTREAM_ERROR
                assert svc.hit_count("/v1/providers/alpha/redirect-target") == 0
                controls["incompatible_redirect_refused"] = {
                    "error_code": body_red["error"]["code"],
                    "redirect_target_hits": svc.hit_count("/v1/providers/alpha/redirect-target"),
                }

                # 4F. Stale contract digest -> STALE_CONTRACT, 0 upstream hits
                err_st, body_st = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": "sha256:stale-wrong-digest",
                            "arguments": {"project_id": "contrib-provider-b", "state": "open", "limit": 2},
                        },
                    )
                )
                assert err_st and body_st["error"]["code"] == STALE_CONTRACT
                assert svc.hit_count("/v1/providers/beta/items") == beta_hits_before
                controls["stale_contract_refused"] = {"error_code": body_st["error"]["code"]}

                # 4G. Revoked per-caller provider binding (v2 removes Alice from contrib-provider-a; Bob stays)
                cat.register_project(
                    _http_items_project_card(
                        project_id="contrib-provider-a",
                        namespace=namespace,
                        operation_id="provider.a.items.list",
                        title="Contributor Primary HTTP Provider A",
                        base_url=svc.base_url,
                        path="/v1/providers/alpha/items",
                        callers={
                            f"{namespace}/bob": {"secret_ref": "sec-prov-a-bob", "identity": "bob", "epoch": 1},
                        },
                        version="2",
                    )
                )
                alpha_hits_after_revoke = svc.hit_count("/v1/providers/alpha/items")
                err_rev_disp, body_rev_disp = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-a", "state": "open", "limit": 5},
                        },
                    )
                )
                assert err_rev_disp and body_rev_disp["error"]["code"] == AUTHZ_DENIED
                assert svc.hit_count("/v1/providers/alpha/items") == alpha_hits_after_revoke

                # Prior invocation status & same-key replay denied with zero disclosure; ledger record preserved
                err_rev_stat, body_rev_stat = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {"mode": "status", "invocation_id": inv_a0["invocation_id"]},
                    )
                )
                assert err_rev_stat and body_rev_stat["error"]["code"] == AUTHZ_DENIED
                assert "Alpha Ticket 1" not in json.dumps(body_rev_stat)
                assert cat.ledger_get(inv_a0["invocation_id"]) is not None

                # Bob's unaffected binding on contrib-provider-a still succeeds
                err_bob_still, body_bob_still = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        bob_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-a", "state": "open", "limit": 5},
                        },
                    )
                )
                assert not err_bob_still and body_bob_still["result"]["titles"] == ["Bob Scoped Alpha Item"]
                controls["revoked_caller_binding"] = {
                    "dispatch_error_code": body_rev_disp["error"]["code"],
                    "prior_status_error_code": body_rev_stat["error"]["code"],
                    "original_ledger_preserved": True,
                    "unaffected_peer_still_succeeded": True,
                }

                # 4H. Revoked principal at AuthPort -> HTTP 401 on /mcp
                assert auth.revoke(f"{namespace}/bob") is True
                bob_401 = httpx.post(
                    f"{served.base_url}/mcp",
                    json={},
                    headers={"Authorization": f"Bearer {bob_tok}"},
                    timeout=2.0,
                ).status_code
                assert bob_401 == 401
                controls["revoked_principal"] = {"mcp_http_status": bob_401}

                # 4I. Tombstoned provider project -> new dispatch fails, prior status denied, ledger preserved
                cat.tombstone_project("contrib-provider-retiring")
                ret_hits_before = svc.hit_count("/v1/providers/retiring/items")
                err_tomb_disp, body_tomb_disp = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-retiring", "state": "open", "limit": 2},
                        },
                    )
                )
                assert err_tomb_disp and body_tomb_disp["error"]["code"] == INCOMPATIBLE_OPERATION
                err_tomb_stat, body_tomb_stat = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {"mode": "status", "invocation_id": inv_ret0["invocation_id"]},
                    )
                )
                assert err_tomb_stat and body_tomb_stat["error"]["code"] == AUTHZ_DENIED
                assert svc.hit_count("/v1/providers/retiring/items") == ret_hits_before
                assert cat.ledger_get(inv_ret0["invocation_id"]) is not None
                controls["tombstoned_provider"] = {
                    "dispatch_error_code": body_tomb_disp["error"]["code"],
                    "prior_status_error_code": body_tomb_stat["error"]["code"],
                    "original_ledger_preserved": True,
                }

                # 4J. Explicitly admitted equivalent route succeeds after primary revoked/unavailable,
                # preserving original failed invocation untouched
                err_s_after, s_after = asyncio.run(
                    _mcp_call(served.base_url, alice_tok, "custodium.search", {"query": "items.titles", "kinds": ["program"]})
                )
                assert not err_s_after
                admitted_after = s_after["items"][0]["projects"]
                assert "contrib-provider-a" not in admitted_after
                assert "contrib-provider-retiring" not in admitted_after
                assert "contrib-provider-unadmitted" not in admitted_after
                assert "contrib-provider-unbound" not in admitted_after
                assert "contrib-provider-b" in admitted_after

                err_eq, body_eq = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-b", "state": "open", "limit": 5},
                        },
                    )
                )
                assert not err_eq and body_eq["state"] == "succeeded"
                assert body_eq["result"]["titles"] == ["Beta Equivalent Open 1"]
                assert body_eq["invocation_id"] != unavail_inv_id
                # Original failed invocation on primary remains intact in ledger
                assert cat.ledger_get(unavail_inv_id)["state"] == "failed"
                controls["admitted_equivalent_route"] = {
                    "eligible_projects_after_revocation": admitted_after,
                    "equivalent_invocation_id": body_eq["invocation_id"],
                    "evidence_project_id": body_eq["evidence"][0]["project_id"],
                    "titles": body_eq["result"]["titles"],
                    "original_failed_invocation_preserved": True,
                }

                # 4K. Unauthorized fallback providers (no policy grant & no personal caller binding) refused, 0 hits
                err_unad, body_unad = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-unadmitted", "state": "open", "limit": 5},
                        },
                    )
                )
                assert err_unad and body_unad["error"]["code"] == AUTHZ_DENIED

                err_unb, body_unb = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": held_digest,
                            "arguments": {"project_id": "contrib-provider-unbound", "state": "open", "limit": 5},
                        },
                    )
                )
                assert err_unb and body_unb["error"]["code"] == AUTHZ_DENIED
                assert svc.hit_count("/v1/providers/unadmitted/items") == 0
                controls["unauthorized_fallback_refused"] = {
                    "unadmitted_policy_error_code": body_unad["error"]["code"],
                    "unbound_caller_error_code": body_unb["error"]["code"],
                    "unauthorized_provider_http_hits": svc.hit_count("/v1/providers/unadmitted/items"),
                }

                # 4L. Uncertain write preserves original invocation & refuses rebind on resume
                op_create = cat.operation("contrib-provider-fixture", "fixture.items.create")
                assert op_create is not None
                err_unk, body_unk = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        _direct_request(op_create, {"title": "uncertain-contrib-write"}, idem_key="port01-4-uncertain-1"),
                    )
                )
                assert err_unk and body_unk["error"]["code"] == OUTCOME_UNKNOWN
                unk_inv_id = body_unk["error"]["details"]["invocation_id"]
                assert len(body_unk["error"]["details"]["effects"]["possible"]) == 1

                # Bump operation contract to a different dataset (attempted rebind) -> resume refuses dispatch
                card_fix_v2 = json.loads((work / "tree" / "projects" / "contrib-provider-fixture.json").read_text())
                card_fix_v2["operations"][1]["version"] = "2"
                card_fix_v2["operations"][1]["exec"]["adapter"]["config"]["dataset"] = "contrib-fixture-rebound-ds"
                cat.register_project(card_fix_v2)

                err_reb, body_reb = asyncio.run(
                    _mcp_call(
                        served.base_url,
                        alice_tok,
                        "custodium.execute",
                        {"mode": "resume", "invocation_id": unk_inv_id},
                    )
                )
                assert err_reb and body_reb["error"]["code"] == OUTCOME_UNKNOWN
                assert cat.ledger_get(unk_inv_id)["state"] == "outcome_unknown"
                controls["uncertain_write_rebind_refused"] = {
                    "initial_error_code": body_unk["error"]["code"],
                    "rebind_resume_error_code": body_reb["error"]["code"],
                    "original_invocation_id": unk_inv_id,
                    "preserved_state": cat.ledger_get(unk_inv_id)["state"],
                }

                # 4M. Optional check of custodium-programs port.contributor.catalog r2 fail-closed fallback
                if programs_repo is not None:
                    resolved = _resolve_programs_commit(programs_repo, programs_commit)
                    r2_dir = programs_repo / "programs" / "port" / "port.contributor.catalog" / "revisions" / "2"
                    if (r2_dir / "manifest.json").exists():
                        cat.register_interface(
                            {
                                "interface_id": "port.provider.list/1",
                                "title": "List items from a contributor provider",
                                "input_schema": {"type": "object", "properties": {}, "additionalProperties": True},
                                "output_schema": {"type": "object", "properties": {}, "additionalProperties": True},
                                "risk_class": "read",
                                "idempotency": "read_only",
                            }
                        )
                        imp_r2 = import_package(
                            cat,
                            str(programs_repo),
                            resolved,
                            "programs/port/port.contributor.catalog/revisions/2",
                            f"{namespace}-owner",
                        )
                        prog_r2 = cat.program("port.contributor.catalog", "2")
                        assert prog_r2 is not None
                        lim = Limits(max_calls=4, wall_time_ms=5000, memory_mib=32, max_output_bytes=65536)

                        def _stub_dispatch(calls: list[dict[str, Any]]) -> list[Any]:
                            out = []
                            for c in calls:
                                if c["interface"] == "port.identity.whoami/1":
                                    out.append({"principal": f"{namespace}/alice"})
                                else:
                                    out.append(
                                        {
                                            "items": [{"id": "eq-1", "label": "Equiv Item"}],
                                            "usedEquivalentRoute": True,
                                        }
                                    )
                            return out

                        # Contradictory usedEquivalentRoute=true when allowEquivalentFallback=false -> denied
                        r2_denied = run_program(
                            prog_r2["source"],
                            {
                                "namespace": namespace,
                                "providerBinding": "memory:primary",
                                "allowEquivalentFallback": False,
                            },
                            lim,
                            _stub_dispatch,
                            RunTrace(),
                        )
                        assert r2_denied["status"] == "denied" and r2_denied["items"] == []
                        r2_allowed = run_program(
                            prog_r2["source"],
                            {
                                "namespace": namespace,
                                "providerBinding": "memory:primary",
                                "allowEquivalentFallback": True,
                            },
                            lim,
                            _stub_dispatch,
                            RunTrace(),
                        )
                        assert r2_allowed["status"] == "ok" and r2_allowed["usedEquivalentRoute"] is True
                        controls["library_port_contributor_catalog_r2"] = {
                            "source_commit": resolved,
                            "manifest_sha256": imp_r2["manifest_sha256"],
                            "contract_digest": imp_r2["contract_digest"],
                            "quickjs_unauthorized_equiv_route_status": r2_denied["status"],
                            "quickjs_admitted_equiv_route_status": r2_allowed["status"],
                            "served_gateway_dispatch_note": (
                                "port.contributor.catalog r2 step.js omits project_id on planned calls; "
                                "Gateway.execute() requires project_id per call (custodium/gateway.py:440-444), "
                                "so served PORT-01-3/4 reuse uses immutable items.titles/1."
                            ),
                        }

                _assert_no_secret_leak(controls, label="PORT-01-4")

            return {
                "criterion": "PORT-01-4",
                "verdict": "PASS",
                "namespace": namespace,
                "controls": controls,
            }


def run_port01_qualification(
    *,
    namespace: str = DEFAULT_NAMESPACE,
    programs_repo: Path | None = None,
    programs_commit: str | None = None,
    fresh_wheel: bool = False,
    wheel_path: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Run all four frozen PORT-01 criteria and return a receipt-grade JSON report."""
    c1 = qualify_port01_1_bootstrap(
        namespace=namespace,
        programs_repo=programs_repo,
        programs_commit=programs_commit,
        fresh_wheel=fresh_wheel,
        wheel_path=wheel_path,
        repo_root=repo_root,
    )
    c2 = qualify_port01_2_equivalent_ports(
        namespace=namespace,
        programs_repo=programs_repo,
        programs_commit=programs_commit,
    )
    c3 = qualify_port01_3_immutable_reuse(
        namespace=namespace,
        programs_repo=programs_repo,
        programs_commit=programs_commit,
    )
    c4 = qualify_port01_4_provider_controls(
        namespace=namespace,
        programs_repo=programs_repo,
        programs_commit=programs_commit,
    )
    criteria = {
        "PORT-01-1": c1,
        "PORT-01-2": c2,
        "PORT-01-3": c3,
        "PORT-01-4": c4,
    }
    all_pass = all(c["verdict"] == "PASS" for c in criteria.values())
    report = {
        "schema": PORT01_SCHEMA,
        "timestamp_utc": now(),
        "custodium_version": __version__,
        "profile": PROFILE,
        "tools": list(TOOL_NAMES),
        "namespace": namespace,
        "overall_verdict": "PASS" if all_pass else "FAIL",
        "passed_count": sum(1 for c in criteria.values() if c["verdict"] == "PASS"),
        "total_criteria": 4,
        "criteria": criteria,
        "honest_scope_and_not_measured": {
            "private_arcanada_infrastructure": "NOT_USED",
            "private_arcanada_credentials": 0,
            "live_external_llm_or_saas_providers": NOT_MEASURED,
            "production_scrutator_talomnia_model_connector": NOT_MEASURED,
            "fresh_wheel_isolated_venv_install": (
                "MEASURED" if (fresh_wheel or wheel_path is not None) else NOT_MEASURED
            ),
            "custodium_programs_library_import": (
                "MEASURED" if programs_repo is not None else NOT_MEASURED
            ),
        },
    }
    _assert_no_secret_leak(report, label="PORT-01-final-report")
    report["report_digest"] = "sha256:" + _sha256_text(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return report


def main(argv: list[str] | None = None) -> int:
    import logging

    for noisy in ("httpx", "httpcore", "mcp", "uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    ap = argparse.ArgumentParser(description="Run reproducible PORT-01 portable contributor qualification.")
    ap.add_argument("--namespace", default=DEFAULT_NAMESPACE, help=f"Contributor namespace (default: {DEFAULT_NAMESPACE})")
    ap.add_argument("--programs-repo", type=Path, help="Optional path to custodium-programs Git repo for library import")
    ap.add_argument("--programs-commit", help="Optional 40-hex commit in --programs-repo (defaults to HEAD)")
    ap.add_argument("--fresh-wheel", action="store_true", help="Build wheel and install into fresh isolated venv in PORT-01-1")
    ap.add_argument("--wheel", type=Path, help="Optional prebuilt custodium_arcana wheel for PORT-01-1 isolated install")
    ap.add_argument("--repo-root", type=Path, help="Repository root for --fresh-wheel build")
    ap.add_argument("--out", type=Path, help="Optional path to write JSON qualification receipt")
    args = ap.parse_args(argv)

    report = run_port01_qualification(
        namespace=args.namespace,
        programs_repo=args.programs_repo,
        programs_commit=args.programs_commit,
        fresh_wheel=args.fresh_wheel,
        wheel_path=args.wheel,
        repo_root=args.repo_root,
    )
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered)
    print(rendered, end="")
    return 0 if report["overall_verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
