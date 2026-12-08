"""P0 EXISTING-CORE-1..4 verification for AuthArcanaAuthPort, revocation, and two-principal isolation."""

from __future__ import annotations

import asyncio
import copy
import json
import socket
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from custodium import PROFILE, TOOL_NAMES
from custodium.adapters import FixtureAdapter, HttpReadAdapter
from custodium.auth_arcana_port import AuthArcanaAuthPort
from custodium.bootstrap import fixtures_dir, load_tree
from custodium.catalog import Catalog
from custodium.errors import (
    AUTHZ_DENIED,
    IDEMPOTENCY_CONFLICT,
    NOT_FOUND,
    OUTCOME_UNKNOWN,
    PROGRAM_REQUIRED,
    STALE_CONTRACT,
    UPSTREAM_ERROR,
    CustodiumError,
)
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy, MemorySecrets
from custodium.server import create_app


def _project_card(name: str) -> dict:
    return json.loads((fixtures_dir() / "projects" / f"{name}.json").read_text())


class _PersonalTargetState:
    def __init__(self) -> None:
        self.whoami_tokens: dict[str, str] = {}
        self.read_tokens: dict[str, str] = {}
        self.read_calls: list[dict] = []
        self.whoami_calls: list[dict] = []

    def reset_calls(self) -> None:
        self.read_calls.clear()
        self.whoami_calls.clear()


@pytest.fixture
def personal_target():
    state = _PersonalTargetState()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            u = urlsplit(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            auth = self.headers.get("Authorization", "")
            tok = auth[7:].strip() if auth[:7].lower() == "bearer " else ""

            if u.path == "/api/whoami":
                state.whoami_calls.append({"path": u.path, "has_token": bool(tok)})
                who = state.whoami_tokens.get(tok)
                if who is None:
                    self.send_response(401)
                    self.end_headers()
                    return
                body = json.dumps({"name": who}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            if u.path == "/api/messages/unread":
                who = state.read_tokens.get(tok)
                state.read_calls.append({"path": u.path, "query": q, "resolved_identity": who})
                if who is None:
                    self.send_response(401)
                    self.end_headers()
                    return
                body = json.dumps(
                    {
                        "agent": who,
                        "count": 1,
                        "remaining": 0,
                        "messages": [{"id": f"msg-{who}-1", "from": "system", "subject": f"inbox-{who}"}],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", state
    srv.shutdown()


def _mailbox_card(base_url: str, callers: dict, version: str = "1", direct_call: bool = True) -> dict:
    return {
        "project_id": "collective-mailbox",
        "namespace": "arcana",
        "title": "Collective Mailbox",
        "operations": [
            {
                "operation_id": "mailbox.unread.peek",
                "version": version,
                "doc": {
                    "title": "Peek unread mailbox messages",
                    "purpose": "Non-mutating personal unread mailbox peek",
                    "description": "Reads unread messages for the authenticated principal with peek=true.",
                    "tags": ["mailbox", "unread", "personal"],
                    "use_cases": ["peek unread mailbox messages"],
                    "owner_route": "arcana-swe",
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": direct_call,
                    "input_schema": {
                        "type": "object",
                        "properties": {},
                        "additionalProperties": False,
                    },
                    "output_schema": {
                        "type": "object",
                        "required": ["agent", "count", "remaining", "messages"],
                        "properties": {
                            "agent": {"type": "string"},
                            "count": {"type": "integer"},
                            "remaining": {"type": "integer"},
                            "messages": {"type": "array"},
                        },
                        "additionalProperties": True,
                    },
                    "adapter": {
                        "kind": "http",
                        "config": {
                            "base_url": base_url,
                            "path": "/api/messages/unread",
                            "fixed_query": {"peek": "true", "limit": "1"},
                            "auth": {
                                "header": "Authorization",
                                "scheme": "Bearer",
                                "identity_field": "agent",
                                "callers": callers,
                            },
                            "timeout_s": 5,
                        },
                    },
                },
            }
        ],
    }


def _direct_req(op: dict, idem_key: str | None = None, args: dict | None = None) -> dict:
    cr = {
        "schema_version": "1",
        "request_id": str(uuid.uuid4()),
        "trace_id": str(uuid.uuid4()),
        "operation_id": op["operation_id"],
        "operation_version": op["version"],
        "contract_digest": op["contract_digest"],
        "context": {
            "project_id": op["project_id"],
            "environment": "test",
            "purpose": "existing-core-verification",
        },
        "input": {} if args is None else args,
        "mandate_ref": None,
    }
    if idem_key is not None:
        cr["idempotency_key"] = idem_key
    return {"capability_request": cr}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# =====================================================================
# EXISTING-CORE-1: 3-tool MCP surface + versioned resolver/outcome seam
# =====================================================================


def test_existing_core_1_mcp_surface_three_tools_only_and_auth_enforcement(tmp_path):
    cat = Catalog(tmp_path / "catalog.db")
    load_tree(cat, fixtures_dir())
    auth = AuthArcanaAuthPort(default_namespace="arcana")
    auth.register_binding("tok-alpha", actor_id="alpha", namespace="arcana")
    policy = auth.wrap_policy(
        FilePolicy(
            {
                "arcana/alpha": {
                    "projects": {"demo-work": ["read"]},
                    "programs": ["items.titles"],
                }
            }
        )
    )
    gw = Gateway(
        cat,
        policy,
        MemorySecrets({}),
        {"fixture": FixtureAdapter.from_dir(fixtures_dir() / "datasets"), "http": HttpReadAdapter()},
    )
    app = create_app(gw, auth)

    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(50):
            try:
                r = httpx.get(f"{base}/health", timeout=1)
                if r.status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.05)
        health = httpx.get(f"{base}/health", timeout=2).json()
        assert health["profile"] == PROFILE
        assert health["tools"] == list(TOOL_NAMES)
        assert len(health["tools"]) == 3

        # Unauthenticated and unknown bearer must be rejected with 401
        assert httpx.post(f"{base}/mcp", json={}, timeout=2).status_code == 401
        assert (
            httpx.post(
                f"{base}/mcp",
                json={},
                headers={"Authorization": "Bearer unknown-token"},
                timeout=2,
            ).status_code
            == 401
        )

        async def _list_tools():
            async with streamablehttp_client(
                f"{base}/mcp",
                headers={"Authorization": "Bearer tok-alpha"},
            ) as (read_stream, write_stream, _):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    res = await session.list_tools()
                    return [t.name for t in res.tools]

        tool_names = asyncio.run(_list_tools())
        assert tool_names == ["custodium.search", "custodium.describe", "custodium.execute"]
        assert len(tool_names) == 3

        # Revoking the token immediately blocks /mcp with 401
        auth.revoke("tok-alpha")
        assert (
            httpx.post(
                f"{base}/mcp",
                json={},
                headers={"Authorization": "Bearer tok-alpha"},
                timeout=2,
            ).status_code
            == 401
        )
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def test_existing_core_1_resolver_seam_ready_denied_missing_no_unadmitted_dispatch(tmp_path, personal_target):
    base_url, state = personal_target
    cat = Catalog(tmp_path / "catalog.db")
    load_tree(cat, fixtures_dir())
    cat.register_project(
        _mailbox_card(
            base_url,
            callers={"arcana/ready": {"secret_ref": "sec-ready", "identity": "ready", "epoch": 1}},
            direct_call=False,
        )
    )
    auth = AuthArcanaAuthPort(default_namespace="arcana")
    auth.register_binding("tok-ready", actor_id="ready", namespace="arcana")
    auth.register_binding("tok-denied", actor_id="denied", namespace="arcana")
    ready_actor = auth.authenticate("tok-ready")
    denied_actor = auth.authenticate("tok-denied")
    assert ready_actor is not None and denied_actor is not None

    policy = auth.wrap_policy(
        FilePolicy(
            {
                "arcana/ready": {
                    "projects": {"demo-work": ["read"], "collective-mailbox": ["read"]},
                    "programs": ["items.titles"],
                },
                "arcana/denied": {
                    "visible": ["collective-mailbox", "demo-work"],
                    "projects": {},
                    "programs": ["items.titles"],
                },
            }
        )
    )
    gw = Gateway(
        cat,
        policy,
        MemorySecrets({"sec-ready": "r-tok"}),
        {"fixture": FixtureAdapter.from_dir(fixtures_dir() / "datasets"), "http": HttpReadAdapter()},
    )

    # 1. Ready reuse: versioned discovery -> program_match + warm reuse with contract_digest
    s_ready = gw.search(ready_actor, "items.titles")
    assert s_ready["discovery"]["schema_version"] == "1"
    assert s_ready["discovery"]["status"] == "program_match"
    prog = gw.describe(ready_actor, "items.titles")["object"]
    reused = gw.execute(
        ready_actor,
        {
            "mode": "reuse",
            "program_id": "items.titles",
            "expected_contract_digest": prog["contract_digest"],
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
        },
    )
    assert reused["state"] == "succeeded"
    with pytest.raises(CustodiumError) as stale_exc:
        gw.execute(
            ready_actor,
            {
                "mode": "reuse",
                "program_id": "items.titles",
                "expected_contract_digest": "sha256:stale",
                "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
            },
        )
    assert stale_exc.value.code == STALE_CONTRACT

    # 2. Denied: visible operation/program without permission -> status=denied, AUTHZ_DENIED
    s_denied = gw.search(denied_actor, "mailbox unread")
    assert s_denied["discovery"]["schema_version"] == "1"
    assert s_denied["discovery"]["status"] == "denied"
    assert AUTHZ_DENIED in s_denied["discovery"]["reason_codes"]
    assert PROGRAM_REQUIRED not in s_denied["discovery"]["reason_codes"]

    # 3. Missing / unsupported: non-existent query -> no_match; method_only without direct_call -> PROGRAM_REQUIRED
    s_missing = gw.search(ready_actor, "nonexistent_quantum_capability_xyz")
    assert s_missing["discovery"]["status"] == "no_match"

    s_method = gw.search(ready_actor, "mailbox unread")
    assert s_method["discovery"]["status"] == "method_only"
    assert PROGRAM_REQUIRED in s_method["discovery"]["reason_codes"]

    # Unadmitted program is never dispatched
    with pytest.raises(CustodiumError) as unadmitted_exc:
        gw.execute(ready_actor, {"program_id": "unadmitted.program", "arguments": {}})
    assert unadmitted_exc.value.code == NOT_FOUND
    assert len(state.read_calls) == 0


# =====================================================================
# EXISTING-CORE-2: Two genuinely distinct principals, zero shared fallback
# =====================================================================


def test_existing_core_2_two_distinct_principals_live_introspection_and_no_shared_fallback(
    tmp_path, personal_target
):
    base_url, state = personal_target
    state.whoami_tokens = {"bearer-a": "agent-a", "bearer-b": "agent-b", "bearer-unbound": "agent-unbound"}
    state.read_tokens = {"secret-a": "agent-a", "secret-b": "agent-b"}

    auth = AuthArcanaAuthPort(
        introspection_url=f"{base_url}/api/whoami",
        identity_field="name",
        default_namespace="arcana",
    )
    auth.register_binding("bearer-a", actor_id="agent-a", namespace="arcana", expected_identity="agent-a")
    auth.register_binding("bearer-b", actor_id="agent-b", namespace="arcana", expected_identity="agent-b")
    auth.register_binding(
        "bearer-unbound", actor_id="agent-unbound", namespace="arcana", expected_identity="agent-unbound"
    )

    actor_a = auth.authenticate("bearer-a")
    actor_b = auth.authenticate("bearer-b")
    actor_unbound = auth.authenticate("bearer-unbound")
    assert actor_a == Actor(actor_id="agent-a", namespace="arcana")
    assert actor_b == Actor(actor_id="agent-b", namespace="arcana")
    assert actor_unbound == Actor(actor_id="agent-unbound", namespace="arcana")

    cat = Catalog(tmp_path / "catalog.db")
    cat.register_project(
        _mailbox_card(
            base_url,
            callers={
                "arcana/agent-a": {"secret_ref": "mb-a", "identity": "agent-a", "epoch": 1},
                "arcana/agent-b": {"secret_ref": "mb-b", "identity": "agent-b", "epoch": 1},
            },
        )
    )
    policy = auth.wrap_policy(
        FilePolicy(
            {
                "arcana/agent-a": {"projects": {"collective-mailbox": ["read"]}, "programs": []},
                "arcana/agent-b": {"projects": {"collective-mailbox": ["read"]}, "programs": []},
                "arcana/agent-unbound": {"projects": {"collective-mailbox": ["read"]}, "programs": []},
            }
        )
    )
    gw = Gateway(cat, policy, MemorySecrets({"mb-a": "secret-a", "mb-b": "secret-b"}), {"http": HttpReadAdapter()})
    op = cat.operation("collective-mailbox", "mailbox.unread.peek")
    assert op is not None

    res_a = gw.execute(actor_a, _direct_req(op, idem_key="read-a-1"))
    res_b = gw.execute(actor_b, _direct_req(op, idem_key="read-b-1"))

    assert res_a["state"] == "succeeded"
    assert res_b["state"] == "succeeded"
    assert res_a["result"]["agent"] == "agent-a"
    assert res_b["result"]["agent"] == "agent-b"
    assert res_a["result"]["messages"][0]["id"] == "msg-agent-a-1"
    assert res_b["result"]["messages"][0]["id"] == "msg-agent-b-1"
    assert len(state.read_calls) == 2
    assert [c["resolved_identity"] for c in state.read_calls] == ["agent-a", "agent-b"]
    assert all(c["query"] == {"peek": "true", "limit": "1"} for c in state.read_calls)

    # Zero shared credential fallback: unbound principal is denied with 0 target calls
    state.reset_calls()
    with pytest.raises(CustodiumError) as exc:
        gw.execute(actor_unbound, _direct_req(op, idem_key="read-unbound-1"))
    assert exc.value.code == AUTHZ_DENIED
    assert len(state.read_calls) == 0


# =====================================================================
# EXISTING-CORE-3: Wrong-identity & changed/revoked-binding fail closed
# =====================================================================


def test_existing_core_3_wrong_identity_revoked_and_changed_binding_deny_dispatch_and_release(
    tmp_path, personal_target
):
    base_url, state = personal_target
    state.whoami_tokens = {
        "tok-a": "agent-a",
        "tok-b": "agent-b",
        "tok-wrong": "impostor-x",
        "tok-a-new": "agent-a",
    }
    state.read_tokens = {"secret-a": "agent-a", "secret-b": "agent-b", "secret-mismatch": "impostor-x"}

    auth = AuthArcanaAuthPort(
        introspection_url=f"{base_url}/api/whoami",
        identity_field="name",
        default_namespace="arcana",
    )
    auth.register_binding("tok-a", actor_id="agent-a", namespace="arcana", expected_identity="agent-a", epoch=1)
    auth.register_binding("tok-b", actor_id="agent-b", namespace="arcana", expected_identity="agent-b", epoch=1)
    auth.register_binding("tok-wrong", actor_id="agent-c", namespace="arcana", expected_identity="agent-c", epoch=1)

    # 1. Wrong-identity at AuthPort introspection -> fails closed (None), 0 read calls
    assert auth.authenticate("tok-wrong") is None
    assert len(state.read_calls) == 0

    actor_a = auth.authenticate("tok-a")
    actor_b = auth.authenticate("tok-b")
    assert actor_a is not None and actor_b is not None

    cat = Catalog(tmp_path / "catalog.db")
    callers = {
        "arcana/agent-a": {"secret_ref": "mb-a", "identity": "agent-a", "epoch": 1},
        "arcana/agent-b": {"secret_ref": "mb-b", "identity": "agent-b", "epoch": 1},
    }
    cat.register_project(_mailbox_card(base_url, callers=copy.deepcopy(callers), version="1"))
    policy = auth.wrap_policy(
        FilePolicy(
            {
                "arcana/agent-a": {"projects": {"collective-mailbox": ["read"]}, "programs": []},
                "arcana/agent-b": {"projects": {"collective-mailbox": ["read"]}, "programs": []},
            }
        )
    )
    secrets = MemorySecrets({"mb-a": "secret-a", "mb-b": "secret-b", "mb-mismatch": "secret-mismatch"})
    gw = Gateway(cat, policy, secrets, {"http": HttpReadAdapter()})
    op = cat.operation("collective-mailbox", "mailbox.unread.peek")
    assert op is not None

    # Both principals succeed initially
    req_a_1 = _direct_req(op, idem_key="idem-a-1")
    req_b_1 = _direct_req(op, idem_key="idem-b-1")
    inv_a = gw.execute(actor_a, req_a_1)
    inv_b = gw.execute(actor_b, req_b_1)
    assert inv_a["state"] == "succeeded" and inv_b["state"] == "succeeded"

    # 2. Revoke Principal B -> denies authentication, new dispatch (target_call_count=0), AND result release/recovery
    state.reset_calls()
    assert auth.revoke("arcana/agent-b") is True
    assert auth.authenticate("tok-b") is None

    with pytest.raises(CustodiumError) as new_disp_exc:
        gw.execute(actor_b, _direct_req(op, idem_key="idem-b-after-revoke"))
    assert new_disp_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert len(state.read_calls) == 0

    with pytest.raises(CustodiumError) as status_exc:
        gw.execute(actor_b, {"mode": "status", "invocation_id": inv_b["invocation_id"]})
    assert status_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert "msg-agent-b-1" not in json.dumps(status_exc.value.to_dict())

    with pytest.raises(CustodiumError) as replay_exc:
        gw.execute(actor_b, req_b_1)
    assert replay_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert "msg-agent-b-1" not in json.dumps(replay_exc.value.to_dict())
    assert len(state.read_calls) == 0

    # 3. Changed binding for Principal A (update_binding + catalog epoch bump)
    updated = auth.update_binding("arcana/agent-a", bearer="tok-a-new", expected_identity="agent-a", epoch=2)
    assert updated.epoch == 2
    assert auth.authenticate("tok-a") is None  # old token immediately invalidated
    actor_a_v2 = auth.authenticate("tok-a-new")
    assert actor_a_v2 == actor_a
    assert actor_a_v2 is not None
    assert actor_a_v2.attributes["_auth_binding_epoch"] == 2

    # Stale epoch-1 actor_a is immediately denied by AuthBackedPolicy (zero disclosure)
    with pytest.raises(CustodiumError) as stale_actor_exc:
        gw.execute(actor_a, {"mode": "status", "invocation_id": inv_a["invocation_id"]})
    assert stale_actor_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert "msg-agent-a-1" not in json.dumps(stale_actor_exc.value.to_dict())

    # Bump binding epoch in catalog -> previous invocation result is no longer released even for re-authenticated actor_a_v2
    callers_v2 = copy.deepcopy(callers)
    callers_v2["arcana/agent-a"]["epoch"] = 2
    cat.register_project(_mailbox_card(base_url, callers=callers_v2, version="2"))
    with pytest.raises(CustodiumError) as changed_exc:
        gw.execute(actor_a_v2, {"mode": "status", "invocation_id": inv_a["invocation_id"]})
    assert changed_exc.value.code == AUTHZ_DENIED
    assert "msg-agent-a-1" not in json.dumps(changed_exc.value.to_dict())

    # 4. Upstream target identity mismatch -> discarded with UPSTREAM_ERROR, zero disclosure
    callers_v3 = copy.deepcopy(callers_v2)
    callers_v3["arcana/agent-a"]["secret_ref"] = "mb-mismatch"
    cat.register_project(_mailbox_card(base_url, callers=callers_v3, version="3"))
    op_v3 = cat.operation("collective-mailbox", "mailbox.unread.peek")
    assert op_v3 is not None
    with pytest.raises(CustodiumError) as mismatch_exc:
        gw.execute(actor_a_v2, _direct_req(op_v3, idem_key="idem-a-mismatch"))
    assert mismatch_exc.value.code == UPSTREAM_ERROR
    assert "impostor-x" not in json.dumps(mismatch_exc.value.to_dict())


# =====================================================================
# EXISTING-CORE-4: Durable exact repeat, intent conflict, uncertain effect
# =====================================================================


def test_existing_core_4_exact_repeat_intent_conflict_and_uncertain_effect_reconcile(tmp_path, personal_target):
    base_url, state = personal_target
    state.read_tokens = {"secret-a": "agent-a"}

    auth = AuthArcanaAuthPort(default_namespace="arcana")
    auth.register_binding("tok-a", actor_id="agent-a", namespace="arcana")
    actor_a = auth.authenticate("tok-a")
    assert actor_a is not None

    cat = Catalog(tmp_path / "catalog.db")
    load_tree(cat, fixtures_dir())
    cat.register_project(
        _mailbox_card(
            base_url,
            callers={"arcana/agent-a": {"secret_ref": "mb-a", "identity": "agent-a", "epoch": 1}},
        )
    )

    # Track create dispatch count on a fixture adapter with fault="lose_first_reply"
    base_fixture = FixtureAdapter.from_dir(fixtures_dir() / "datasets")
    dispatch_counts = {"create": 0, "reconcile": 0}

    class CountingFixtureAdapter:
        def invoke(self, operation: dict, args: dict, ctx):
            if operation["exec"]["adapter"].get("config", {}).get("action") == "create":
                dispatch_counts["create"] += 1
            return base_fixture.invoke(operation, args, ctx)

        def reconcile(self, operation: dict, args: dict, ctx):
            dispatch_counts["reconcile"] += 1
            return base_fixture.reconcile(operation, args, ctx)

    # Register two write operations with lose_first_reply: one reconcile_only, one idempotency="none"
    work_card = _project_card("demo-work")
    create_op = next(op for op in work_card["operations"] if op["exec"]["adapter"]["config"].get("action") == "create")

    card_rec = {
        "project_id": "demo-uncertain-reconcile",
        "namespace": "arcana",
        "title": "Uncertain Reconcile",
        "operations": [copy.deepcopy(create_op)],
    }
    card_rec["operations"][0]["exec"]["idempotency"] = "reconcile_only"
    card_rec["operations"][0]["exec"]["direct_call"] = True
    card_rec["operations"][0]["exec"]["adapter"]["config"]["dataset"] = "uncertain_rec"
    card_rec["operations"][0]["exec"]["adapter"]["config"]["fault"] = "lose_first_reply"
    cat.register_project(card_rec)

    card_none = {
        "project_id": "demo-uncertain-none",
        "namespace": "arcana",
        "title": "Uncertain None",
        "operations": [copy.deepcopy(create_op)],
    }
    card_none["operations"][0]["exec"]["idempotency"] = "unsupported"
    card_none["operations"][0]["exec"]["direct_call"] = True
    card_none["operations"][0]["exec"]["adapter"]["config"]["dataset"] = "uncertain_none"
    card_none["operations"][0]["exec"]["adapter"]["config"]["fault"] = "lose_first_reply"
    cat.register_project(card_none)

    policy = auth.wrap_policy(
        FilePolicy(
            {
                "arcana/agent-a": {
                    "projects": {
                        "collective-mailbox": ["read"],
                        "demo-work": ["read", "write_reversible"],
                        "demo-uncertain-reconcile": ["write_reversible"],
                        "demo-uncertain-none": ["write_reversible"],
                    },
                    "programs": ["items.titles", "items.add"],
                }
            }
        )
    )
    gw = Gateway(
        cat,
        policy,
        MemorySecrets({"mb-a": "secret-a"}),
        {"fixture": CountingFixtureAdapter(), "http": HttpReadAdapter()},
    )

    # 1. Exact repeat returns original invocation without duplicate dispatch
    op_mb = cat.operation("collective-mailbox", "mailbox.unread.peek")
    assert op_mb is not None
    req_repeat = _direct_req(op_mb, idem_key="idem-repeat-1")
    r1 = gw.execute(actor_a, req_repeat)
    r2 = gw.execute(actor_a, req_repeat)
    assert r1["invocation_id"] == r2["invocation_id"]
    assert r2.get("replayed") is True
    assert len(state.read_calls) == 1

    # 2. Changed intent under same idempotency_key raises IDEMPOTENCY_CONFLICT with no extra dispatch
    p1 = gw.execute(
        actor_a,
        {
            "program_id": "items.titles",
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 1},
            "idempotency_key": "idem-intent-1",
        },
    )
    assert p1["state"] == "succeeded"
    with pytest.raises(CustodiumError) as conflict_exc:
        gw.execute(
            actor_a,
            {
                "program_id": "items.titles",
                "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
                "idempotency_key": "idem-intent-1",
            },
        )
    assert conflict_exc.value.code == IDEMPOTENCY_CONFLICT

    # 3. Uncertain effect with idempotency="none" stays OUTCOME_UNKNOWN without duplicate dispatch
    op_none = cat.operation("demo-uncertain-none", card_none["operations"][0]["operation_id"])
    assert op_none is not None
    cr_none = _direct_req(op_none, idem_key="idem-uncertain-none-1", args={"title": "uncertain-no-idem"})
    with pytest.raises(CustodiumError) as unk_none_exc:
        gw.execute(actor_a, cr_none)
    assert unk_none_exc.value.code == OUTCOME_UNKNOWN
    inv_none_id = unk_none_exc.value.details["invocation_id"]
    assert dispatch_counts["create"] == 1

    with pytest.raises(CustodiumError) as resume_none_exc:
        gw.execute(actor_a, {"mode": "resume", "invocation_id": inv_none_id})
    assert resume_none_exc.value.code == OUTCOME_UNKNOWN
    assert dispatch_counts["create"] == 1  # zero duplicate dispatch

    # 4. Uncertain effect with idempotency="reconcile_only" reconciles without duplicate dispatch
    op_rec = cat.operation("demo-uncertain-reconcile", card_rec["operations"][0]["operation_id"])
    assert op_rec is not None
    cr_rec = _direct_req(op_rec, idem_key="idem-uncertain-rec-1", args={"title": "uncertain-reconcile"})
    with pytest.raises(CustodiumError) as unk_rec_exc:
        gw.execute(actor_a, cr_rec)
    assert unk_rec_exc.value.code == OUTCOME_UNKNOWN
    inv_rec_id = unk_rec_exc.value.details["invocation_id"]
    assert dispatch_counts["create"] == 2  # 1 for none + 1 for rec

    reconciled = gw.execute(actor_a, {"mode": "resume", "invocation_id": inv_rec_id})
    assert reconciled["state"] == "succeeded"
    assert reconciled["invocation_id"] == inv_rec_id
    assert dispatch_counts["create"] == 2  # NO duplicate invoke!
    assert dispatch_counts["reconcile"] == 1
    assert any(s.get("reconciled") is True for s in reconciled["evidence"])


def test_auth_arcana_port_token_revocation_expiry_and_fail_closed_introspection(tmp_path, personal_target):
    base_url, state = personal_target
    state.read_tokens = {"secret-solo": "solo"}

    auth = AuthArcanaAuthPort(default_namespace="arcana")
    auth.register_binding("tok-solo", actor_id="solo", namespace="arcana")
    auth.register_binding("tok-expired", actor_id="expired", namespace="arcana", expires_at="2000-01-01T00:00:00Z")

    # Expired token fails closed
    assert auth.authenticate("tok-expired") is None
    assert auth.is_principal_active("arcana/expired") is False

    actor_solo = auth.authenticate("tok-solo")
    assert actor_solo is not None

    cat = Catalog(tmp_path / "catalog.db")
    cat.register_project(
        _mailbox_card(
            base_url,
            callers={"arcana/solo": {"secret_ref": "mb-solo", "identity": "solo", "epoch": 1}},
        )
    )
    policy = auth.wrap_policy(
        FilePolicy({"arcana/solo": {"projects": {"collective-mailbox": ["read"]}, "programs": []}})
    )
    gw = Gateway(cat, policy, MemorySecrets({"mb-solo": "secret-solo"}), {"http": HttpReadAdapter()})
    op = cat.operation("collective-mailbox", "mailbox.unread.peek")
    assert op is not None

    inv = gw.execute(actor_solo, _direct_req(op, idem_key="solo-1"))
    assert inv["state"] == "succeeded"

    # Revoking by raw token denies auth, new dispatch, and result release
    state.reset_calls()
    assert auth.revoke("tok-solo") is True
    assert auth.authenticate("tok-solo") is None
    assert auth.is_principal_active("arcana/solo") is False

    with pytest.raises(CustodiumError) as rel_exc:
        gw.execute(actor_solo, {"mode": "status", "invocation_id": inv["invocation_id"]})
    assert rel_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert len(state.read_calls) == 0

    # Fail-closed introspection on HTTP 401 / 404
    auth_bad = AuthArcanaAuthPort(introspection_url=f"{base_url}/api/does-not-exist", default_namespace="arcana")
    auth_bad.register_binding("tok-x", actor_id="x", namespace="arcana")
    assert auth_bad.authenticate("tok-x") is None


# =====================================================================
# EXISTING-CORE-3 (C142): Binding epoch/fingerprint & live issuer checks
# =====================================================================


def test_existing_core_3_c142_changed_binding_while_principal_active_denies_dispatch_and_release(
    tmp_path, personal_target
):
    base_url, state = personal_target
    state.read_tokens = {"secret-active": "agent-active"}

    auth = AuthArcanaAuthPort(default_namespace="arcana")
    b1 = auth.register_binding(
        "tok-active",
        actor_id="agent-active",
        namespace="arcana",
        scopes=["read", "write"],
        attributes={"tier": "full"},
    )
    assert b1.binding_epoch == 1

    actor_v1 = auth.authenticate("tok-active")
    assert actor_v1 is not None
    assert actor_v1.attributes["_auth_binding_epoch"] == 1
    assert actor_v1.attributes["_auth_token_fp"] == b1.token_fingerprint
    assert actor_v1.attributes["_auth_binding_digest"] == b1.binding_digest
    assert "tok-active" not in json.dumps(dict(actor_v1.attributes))

    cat = Catalog(tmp_path / "catalog.db")
    cat.register_project(
        _mailbox_card(
            base_url,
            callers={"arcana/agent-active": {"secret_ref": "mb-active", "identity": "agent-active", "epoch": 1}},
        )
    )
    policy = auth.wrap_policy(
        FilePolicy({"arcana/agent-active": {"projects": {"collective-mailbox": ["read"]}, "programs": []}})
    )
    gw = Gateway(cat, policy, MemorySecrets({"mb-active": "secret-active"}), {"http": HttpReadAdapter()})
    op = cat.operation("collective-mailbox", "mailbox.unread.peek")
    assert op is not None

    # Initial dispatch succeeds
    req_1 = _direct_req(op, idem_key="idem-active-1")
    inv_1 = gw.execute(actor_v1, req_1)
    assert inv_1["state"] == "succeeded"
    assert len(state.read_calls) == 1

    # Unauthenticated / forged bare Actor without binding metadata fails closed
    bare_actor = Actor(actor_id="agent-active", namespace="arcana")
    assert policy.authorize(bare_actor) is False

    # Narrow scopes via update_binding while principal remains active (same token, epoch bumped to 2)
    b2 = auth.update_binding("arcana/agent-active", scopes=["read"])
    assert b2.binding_epoch == 2
    assert b2.binding_digest != b1.binding_digest
    assert auth.is_principal_active("arcana/agent-active") is True

    state.reset_calls()
    assert policy.authorize(actor_v1) is False

    # Original Principal denied on new dispatch with target_call_count=0
    with pytest.raises(CustodiumError) as disp_exc:
        gw.execute(actor_v1, _direct_req(op, idem_key="idem-active-after-scope-narrow"))
    assert disp_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert len(state.read_calls) == 0

    # Original Principal denied on mode=status release with zero disclosure
    with pytest.raises(CustodiumError) as status_exc:
        gw.execute(actor_v1, {"mode": "status", "invocation_id": inv_1["invocation_id"]})
    assert status_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert "msg-agent-active-1" not in json.dumps(status_exc.value.to_dict())
    assert len(state.read_calls) == 0

    # Original Principal denied on replay release with zero disclosure and zero redispatch
    with pytest.raises(CustodiumError) as replay_exc:
        gw.execute(actor_v1, req_1)
    assert replay_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert "msg-agent-active-1" not in json.dumps(replay_exc.value.to_dict())
    assert len(state.read_calls) == 0

    # Re-authenticated actor under epoch 2 is authorized and can dispatch
    actor_v2 = auth.authenticate("tok-active")
    assert actor_v2 is not None
    assert actor_v2.attributes["_auth_binding_epoch"] == 2
    assert policy.authorize(actor_v2) is True
    inv_2 = gw.execute(actor_v2, _direct_req(op, idem_key="idem-active-v2"))
    assert inv_2["state"] == "succeeded"
    assert len(state.read_calls) == 1

    # Changing binding attributes while principal remains active bumps epoch to 3 and denies actor_v2
    b3 = auth.update_binding("arcana/agent-active", attributes={"tier": "restricted"})
    assert b3.binding_epoch == 3
    assert auth.is_principal_active("arcana/agent-active") is True

    state.reset_calls()
    assert policy.authorize(actor_v2) is False
    with pytest.raises(CustodiumError) as disp_v2_exc:
        gw.execute(actor_v2, _direct_req(op, idem_key="idem-active-after-attr-change"))
    assert disp_v2_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert len(state.read_calls) == 0

    with pytest.raises(CustodiumError) as status_v2_exc:
        gw.execute(actor_v2, {"mode": "status", "invocation_id": inv_2["invocation_id"]})
    assert status_v2_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert "msg-agent-active-1" not in json.dumps(status_v2_exc.value.to_dict())


def test_existing_core_3_c142_inflight_external_issuer_revocation_denies_dispatch_and_release(
    tmp_path, personal_target
):
    base_url, state = personal_target
    state.whoami_tokens = {"tok-ext": "agent-ext"}
    state.read_tokens = {"secret-ext": "agent-ext"}

    auth = AuthArcanaAuthPort(
        introspection_url=f"{base_url}/api/whoami",
        identity_field="name",
        default_namespace="arcana",
    )
    auth.register_binding("tok-ext", actor_id="agent-ext", namespace="arcana", expected_identity="agent-ext")
    actor_ext = auth.authenticate("tok-ext")
    assert actor_ext is not None

    cat = Catalog(tmp_path / "catalog.db")
    cat.register_project(
        _mailbox_card(
            base_url,
            callers={"arcana/agent-ext": {"secret_ref": "mb-ext", "identity": "agent-ext", "epoch": 1}},
        )
    )

    # Also register an uncertain-outcome write op to prove mode=resume recovery is denied with zero redispatch
    base_fixture = FixtureAdapter.from_dir(fixtures_dir() / "datasets")
    dispatch_counts = {"create": 0, "reconcile": 0}

    class CountingFixtureAdapter:
        def invoke(self, operation: dict, args: dict, ctx):
            dispatch_counts["create"] += 1
            return base_fixture.invoke(operation, args, ctx)

        def reconcile(self, operation: dict, args: dict, ctx):
            dispatch_counts["reconcile"] += 1
            return base_fixture.reconcile(operation, args, ctx)

    work_card = _project_card("demo-work")
    create_op = next(op for op in work_card["operations"] if op["exec"]["adapter"]["config"].get("action") == "create")
    card_rec = {
        "project_id": "demo-ext-reconcile",
        "namespace": "arcana",
        "title": "External Revocation Reconcile",
        "operations": [copy.deepcopy(create_op)],
    }
    card_rec["operations"][0]["exec"]["idempotency"] = "reconcile_only"
    card_rec["operations"][0]["exec"]["direct_call"] = True
    card_rec["operations"][0]["exec"]["adapter"]["config"]["dataset"] = "ext_revoke_rec"
    card_rec["operations"][0]["exec"]["adapter"]["config"]["fault"] = "lose_first_reply"
    cat.register_project(card_rec)

    policy = auth.wrap_policy(
        FilePolicy(
            {
                "arcana/agent-ext": {
                    "projects": {
                        "collective-mailbox": ["read"],
                        "demo-ext-reconcile": ["write_reversible"],
                    },
                    "programs": [],
                }
            }
        )
    )
    gw = Gateway(
        cat,
        policy,
        MemorySecrets({"mb-ext": "secret-ext"}),
        {"http": HttpReadAdapter(), "fixture": CountingFixtureAdapter()},
    )
    op = cat.operation("collective-mailbox", "mailbox.unread.peek")
    op_rec = cat.operation("demo-ext-reconcile", card_rec["operations"][0]["operation_id"])
    assert op is not None and op_rec is not None

    # Initial dispatch succeeds while external issuer returns 200
    req_ext = _direct_req(op, idem_key="idem-ext-1")
    inv_ext = gw.execute(actor_ext, req_ext)
    assert inv_ext["state"] == "succeeded"
    assert len(state.read_calls) == 1

    # Start an uncertain write that enters outcome_unknown while external issuer is still 200
    with pytest.raises(CustodiumError) as unk_exc:
        gw.execute(actor_ext, _direct_req(op_rec, idem_key="idem-ext-rec-1", args={"title": "before-ext-revoke"}))
    assert unk_exc.value.code == OUTCOME_UNKNOWN
    inv_unk_id = unk_exc.value.details["invocation_id"]
    assert dispatch_counts["create"] == 1
    assert dispatch_counts["reconcile"] == 0

    # External issuer revokes token in flight (/api/whoami flips from 200 -> 401); local auth.revoke() NOT called
    state.whoami_tokens.pop("tok-ext")
    state.reset_calls()
    assert auth.is_principal_active("arcana/agent-ext") is True

    # Fresh issuer check immediately denies authorization
    assert policy.authorize(actor_ext) is False
    assert len(state.whoami_calls) >= 1

    # New dispatch immediately denied with target_call_count=0
    with pytest.raises(CustodiumError) as disp_exc:
        gw.execute(actor_ext, _direct_req(op, idem_key="idem-ext-after-revoke"))
    assert disp_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert len(state.read_calls) == 0

    # Result release (mode=status) immediately denied with zero disclosure
    with pytest.raises(CustodiumError) as status_exc:
        gw.execute(actor_ext, {"mode": "status", "invocation_id": inv_ext["invocation_id"]})
    assert status_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert "msg-agent-ext-1" not in json.dumps(status_exc.value.to_dict())
    assert len(state.read_calls) == 0

    # Replay release immediately denied with zero disclosure and zero target calls
    with pytest.raises(CustodiumError) as replay_exc:
        gw.execute(actor_ext, req_ext)
    assert replay_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert "msg-agent-ext-1" not in json.dumps(replay_exc.value.to_dict())
    assert len(state.read_calls) == 0

    # Recovery (mode=resume) immediately denied with zero disclosure and zero target redispatch/reconcile
    with pytest.raises(CustodiumError) as resume_exc:
        gw.execute(actor_ext, {"mode": "resume", "invocation_id": inv_unk_id})
    assert resume_exc.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert "before-ext-revoke" not in json.dumps(resume_exc.value.to_dict())
    assert dispatch_counts["create"] == 1
    assert dispatch_counts["reconcile"] == 0

