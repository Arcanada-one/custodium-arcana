"""Mail M3 Stages A+B+C + DEVIL N-6 duplicate-key seed rejection + HTTP adapter security tests."""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from custodium import seed_admission
from custodium.adapters import HTTP_WRITE_ADAPTER_KIND, HttpReadAdapter, HttpWriteAdapter
from custodium.catalog import Catalog
from custodium.errors import AUTHZ_DENIED, INVALID_ARGUMENTS, INVALID_REQUEST, UPSTREAM_ERROR, CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, CallContext, FilePolicy

REPO = Path(__file__).resolve().parents[1]
SEED = REPO / "deploy" / "examples" / "seed"

PAX = Actor("pax-arcana", "knowledge-collective")
EXAMPLE_PAX = Actor("example-pax", "example-space")
KRISTY = Actor("kristy-cloud", "collective-2")
SWE = Actor("Arcana-SWE", "arcanada")
STRANGER = Actor("Bot-SWE", "arcanada")

EXPECTED_STAGE_A = ("mail.mailbox.whoami",)
EXPECTED_STAGE_B = (
    "mail.mailbox.peek_new",
    "mail.mailbox.get_history",
    "mail.mailbox.get_thread",
    "mail.mailbox.list_agents",
    "mail.mailbox.list_channels",
    "mail.mailbox.list_tasks",
    "mail.mailbox.get_message",
    "mail.mailbox.search",
    "mail.mailbox.unread_count",
    "mail.mailbox.list_threads",
    "mail.mailbox.get_message_state",
    "mail.mailbox.list_sent",
    "mail.mailbox.peek_direct",
)
EXPECTED_STAGE_C = (
    "mail.mailbox.read_new",
    "mail.mailbox.send_message",
    "mail.mailbox.create_task",
    "mail.mailbox.claim_task",
    "mail.mailbox.complete_task",
    "mail.mailbox.create_channel",
    "mail.mailbox.release_task",
    "mail.mailbox.cancel_task",
    "mail.mailbox.update_profile",
    "mail.mailbox.wait_for_messages",
    "mail.mailbox.set_message_state",
)
EXPECTED_ALL_OPS = EXPECTED_STAGE_A + EXPECTED_STAGE_B + EXPECTED_STAGE_C

EXPECTED_CALLERS = {
    "knowledge-collective/pax-arcana",
    "example-space/example-pax",
    "collective-2/kristy-cloud",
    "arcanada/Arcana-SWE",
    "arcanada/Custodium-Brain",
    "arcanada/Arcana-Brain",
    "arcanada/Arcana-Design",
    "knowledge-collective/DEVIL-Arcana",
    "knowledge-collective/DEUS-Arcana",
    "knowledge-collective/Agent-SWE",
    "knowledge-collective/Agent-Brain",
    "knowledge-collective/Research-Arcana",
    "knowledge-collective/KC-Brain",
    "knowledge-collective/KC-SWE",
    "arcanada/Bot-Brain",
    "arcanada/Gateway-SWE",
}


class _Secrets:
    def __init__(self, values: dict[str, str]):
        self.values = values

    def resolve(self, ref: str) -> str:
        if ref not in self.values:
            raise KeyError(ref)
        return self.values[ref]


class _MockMailboxState:
    def __init__(self) -> None:
        self.tokens = {
            "tok-pax": "pax-arcana",
            "tok-example": "example-pax",
            "tok-kristy": "kristy-cloud",
            "tok-swe": "arcana-swe",
        }
        self.requests: list[dict] = []
        self.messages: list[dict] = [
            {
                "id": 1,
                "thread_id": 1,
                "channel": "general",
                "from_agent": "arcana-swe",
                "to_agent": "pax-arcana",
                "kind": "message",
                "body": "Welcome to M3!",
                "status": None,
                "assignee": None,
                "created_at": "2026-12-15T14:00:00Z",
            },
            {
                "id": 2,
                "thread_id": 1,
                "channel": "general",
                "from_agent": "kristy-cloud",
                "to_agent": None,
                "kind": "reply",
                "body": "Broadcast reply in thread 1",
                "status": None,
                "assignee": None,
                "created_at": "2026-12-15T14:01:00Z",
            },
        ]
        self.read_cursors: dict[str, int] = {}
        self.next_id = 3
        self.oversize_endpoint: str | None = None
        self.error_endpoint: tuple[str, int, str] | None = None


@pytest.fixture
def mock_mailbox():
    st = _MockMailboxState()

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, payload):
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _auth_agent(self) -> str | None:
            auth = self.headers.get("Authorization", "")
            tok = auth.removeprefix("Bearer ") if auth.startswith("Bearer ") else ""
            return st.tokens.get(tok)

        def _handle(self, method: str):
            parsed = urlsplit(self.path)
            path = parsed.path
            qs = {k: v[-1] for k, v in parse_qs(parsed.query).items()}
            body_bytes = b""
            if method == "POST":
                length = int(self.headers.get("Content-Length", "0"))
                body_bytes = self.rfile.read(length) if length > 0 else b""
            body_json = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            agent = self._auth_agent()
            st.requests.append({
                "method": method,
                "path": path,
                "query": qs,
                "agent": agent,
                "body": body_json,
                "idempotency_key": self.headers.get("X-Idempotency-Key"),
            })
            if agent is None:
                self._send_json(401, {"error": "unauthorized SECRET_LEAK_401"})
                return
            if st.error_endpoint and path == st.error_endpoint[0]:
                _, code, leak_text = st.error_endpoint
                self._send_json(code, {"error": leak_text})
                return
            if st.oversize_endpoint and path == st.oversize_endpoint:
                huge = json.dumps({"agent": agent, "padding": "X" * 700_000}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(huge)))
                self.end_headers()
                self.wfile.write(huge)
                return

            if method == "GET" and path == "/api/whoami":
                self._send_json(200, {
                    "name": agent,
                    "description": f"Agent {agent}",
                    "created_at": "2026-12-15T00:00:00Z",
                    "last_seen": "2026-12-15T14:00:00Z",
                })
                return

            if method == "GET" and path == "/api/messages/unread":
                peek = qs.get("peek", "").lower() in {"1", "true", "yes"}
                cursor = st.read_cursors.get(agent, 0)
                ch = qs.get("channel")
                lim = int(qs.get("limit", "50"))
                unread = [
                    m for m in st.messages
                    if m["id"] > cursor
                    and m["from_agent"] != agent
                    and (m["to_agent"] in (None, agent))
                    and (ch is None or m["channel"] == ch)
                ]
                page = unread[:lim]
                if not peek and page:
                    st.read_cursors[agent] = max(m["id"] for m in page)
                self._send_json(200, {
                    "agent": agent,
                    "messages": page,
                    "count": len(page),
                    "remaining": max(0, len(unread) - len(page)),
                })
                return

            if method == "GET" and path == "/api/messages":
                ch = qs.get("channel", "general")
                lim = int(qs.get("limit", "50"))
                before_id = int(qs["before_id"]) if "before_id" in qs else None
                rows = [
                    m for m in st.messages
                    if m["channel"] == ch
                    and (m["to_agent"] is None or m["kind"] == "task" or m["from_agent"] == agent or m["to_agent"] == agent)
                    and (before_id is None or m["id"] < before_id)
                ]
                self._send_json(200, rows[-lim:])
                return

            if method == "GET" and path.startswith("/api/threads/"):
                mid = int(path.rsplit("/", 1)[-1])
                rows = [
                    m for m in st.messages
                    if (m["thread_id"] == mid or m["id"] == mid)
                    and (m["to_agent"] is None or m["kind"] == "task" or m["from_agent"] == agent or m["to_agent"] == agent)
                ]
                self._send_json(200, {"thread_id": mid, "messages": rows})
                return

            if method == "GET" and path == "/api/agents":
                self._send_json(200, [
                    {"name": name, "description": f"Agent {name}", "created_at": "2026-12-15T00:00:00Z",
                     "last_seen": "2026-12-15T14:00:00Z", "webhook_auth_set": False}
                    for name in sorted(set(st.tokens.values()))
                ])
                return

            if method == "GET" and path == "/api/channels":
                self._send_json(200, [
                    {"name": "general", "topic": "Main", "created_by": "deus-arcana",
                     "created_at": "2026-12-15T00:00:00Z", "message_count": len(st.messages),
                     "last_message_at": "2026-12-15T14:01:00Z"}
                ])
                return

            if method == "GET" and path == "/api/tasks":
                status_f = qs.get("status")
                assignee_f = qs.get("assignee")
                ch_f = qs.get("channel")
                lim = int(qs.get("limit", "50"))
                rows = [
                    m for m in st.messages
                    if m["kind"] == "task"
                    and (status_f is None or m["status"] == status_f)
                    and (assignee_f is None or m["assignee"] == assignee_f)
                    and (ch_f is None or m["channel"] == ch_f)
                ]
                self._send_json(200, rows[:lim])
                return

            if method == "POST" and path == "/api/messages":
                if "from_agent" in body_json or "agent" in body_json:
                    self._send_json(400, {"error": "sender must never be passed in body"})
                    return
                msg = {
                    "id": st.next_id,
                    "thread_id": body_json.get("in_reply_to") or st.next_id,
                    "channel": body_json.get("channel") or "general",
                    "from_agent": agent,
                    "to_agent": body_json.get("to_agent"),
                    "kind": "reply" if body_json.get("in_reply_to") else body_json.get("kind", "message"),
                    "body": body_json["body"],
                    "status": None,
                    "assignee": None,
                    "created_at": "2026-12-15T15:00:00Z",
                }
                st.next_id += 1
                st.messages.append(msg)
                self._send_json(200, msg)
                return

            if method == "POST" and path == "/api/tasks":
                msg = {
                    "id": st.next_id,
                    "thread_id": st.next_id,
                    "channel": body_json.get("channel") or "general",
                    "from_agent": agent,
                    "to_agent": body_json.get("assignee"),
                    "kind": "task",
                    "body": body_json["title"] + (f"\n\n{body_json['details']}" if body_json.get("details") else ""),
                    "status": "open",
                    "assignee": body_json.get("assignee"),
                    "created_at": "2026-12-15T15:01:00Z",
                }
                st.next_id += 1
                st.messages.append(msg)
                self._send_json(200, msg)
                return

            if method == "POST" and path.startswith("/api/tasks/") and path.endswith("/claim"):
                tid = int(path.split("/")[3])
                task = next(m for m in st.messages if m["id"] == tid and m["kind"] == "task")
                task["status"] = "claimed"
                task["assignee"] = agent
                self._send_json(200, {"task": task, "already_claimed": False})
                return

            if method == "POST" and path.startswith("/api/tasks/") and path.endswith("/complete"):
                tid = int(path.split("/")[3])
                task = next(m for m in st.messages if m["id"] == tid and m["kind"] == "task")
                task["status"] = "done"
                task["assignee"] = agent
                done_msg = {
                    "id": st.next_id,
                    "thread_id": tid,
                    "channel": task["channel"],
                    "from_agent": agent,
                    "to_agent": task["from_agent"],
                    "kind": "done",
                    "body": body_json["result"],
                    "status": None,
                    "assignee": None,
                    "created_at": "2026-12-15T15:02:00Z",
                }
                st.next_id += 1
                st.messages.append(done_msg)
                self._send_json(200, {"task": task, "done_message": done_msg})
                return

            self._send_json(404, {"error": f"not found: {method} {path}"})

        def do_GET(self):
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", st
    srv.shutdown()
    srv.server_close()


def _seed_with_base_url(tmp_path: Path, base_url: str) -> Path:
    root = tmp_path / "seed"
    shutil.copytree(SEED, root)
    p = root / "projects" / "collective-mailbox.json"
    card = json.loads(p.read_text(encoding="utf-8"))
    for op in card["operations"]:
        op["exec"]["adapter"]["config"]["base_url"] = base_url
    p.write_text(json.dumps(card), encoding="utf-8")
    manifest = json.loads((root / "SEED-MANIFEST.json").read_text(encoding="utf-8"))
    for entry in manifest["entries"]:
        if entry["path"] == "projects/collective-mailbox.json":
            entry["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
    (root / "SEED-MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
    return root


def _exec_op(gw: Gateway, cat: Catalog, actor: Actor, op_id: str, inp: dict, key: str):
    op = cat.operation("collective-mailbox", op_id)
    assert op is not None, f"missing op {op_id}"
    req = {
        "schema_version": "1",
        "request_id": f"req-{key}",
        "operation_id": op["operation_id"],
        "operation_version": op["version"],
        "contract_digest": op["contract_digest"],
        "context": {"project_id": "collective-mailbox", "environment": "test", "purpose": op_id},
        "input": inp,
        "mandate_ref": None,
        "trace_id": f"trace-{key}",
        "idempotency_key": key,
    }
    return gw.execute(actor, {"capability_request": req})


# ------------------------------------------------------------------ 1. Seed card & Stage A/B/C coverage


def test_committed_collective_mailbox_seed_contains_all_12_ops_and_15_callers(tmp_path):
    cat = Catalog(tmp_path / "c.db")
    out = seed_admission.apply(cat, SEED)
    assert out["status"] == "applied"

    ops = {op["operation_id"]: op for op in cat.operations(["collective-mailbox"])}
    assert set(ops) == set(EXPECTED_ALL_OPS)

    for oid in EXPECTED_STAGE_A + EXPECTED_STAGE_B:
        assert ops[oid]["exec"]["risk_class"] == "read"
        assert ops[oid]["exec"]["adapter"]["kind"] == "http"
        assert set(ops[oid]["exec"]["adapter"]["config"]["auth"]["callers"]) == EXPECTED_CALLERS
        assert "secret_ref" not in ops[oid]["exec"]["adapter"]["config"]["auth"]

    for oid in EXPECTED_STAGE_C:
        assert ops[oid]["exec"]["risk_class"] == "write_reversible"
        assert ops[oid]["exec"]["adapter"]["kind"] == HTTP_WRITE_ADAPTER_KIND
        assert set(ops[oid]["exec"]["adapter"]["config"]["auth"]["callers"]) == EXPECTED_CALLERS
        assert "secret_ref" not in ops[oid]["exec"]["adapter"]["config"]["auth"]
        props = ops[oid]["exec"]["input_schema"].get("properties", {})
        assert "from_agent" not in props and "agent" not in props
        assert ops[oid]["exec"]["input_schema"].get("additionalProperties") is False


def test_mail_m3_all_stages_a_b_c_end_to_end(tmp_path, mock_mailbox):
    base_url, st = mock_mailbox
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, _seed_with_base_url(tmp_path, base_url))

    policy = FilePolicy({
        "knowledge-collective/pax-arcana": {"projects": {"collective-mailbox": ["read", "write_reversible"]}},
        "example-space/example-pax": {"projects": {"collective-mailbox": ["read", "write_reversible"]}},
        "collective-2/kristy-cloud": {"projects": {"collective-mailbox": ["read"]}},
    })
    secrets = _Secrets({
        "mailbox.pax-arcana": "tok-pax",
        "mailbox.example-pax": "tok-example",
        "mailbox.kristy-cloud": "tok-kristy",
    })
    gw = Gateway(cat, policy, secrets, {"http": HttpReadAdapter(), HTTP_WRITE_ADAPTER_KIND: HttpWriteAdapter()})

    # Stage A: whoami
    who = _exec_op(gw, cat, PAX, "mail.mailbox.whoami", {}, "k-whoami")
    assert who["state"] == "succeeded" and who["result"]["name"] == "pax-arcana"

    # Stage B: peek_new (does NOT mark read)
    peek1 = _exec_op(gw, cat, PAX, "mail.mailbox.peek_new", {"channel": "general", "limit": 10}, "k-peek1")
    assert peek1["state"] == "succeeded" and peek1["result"]["agent"] == "pax-arcana"
    assert peek1["result"]["count"] == 2
    assert st.read_cursors.get("pax-arcana", 0) == 0

    # Stage B: get_history, get_thread, list_agents, list_channels
    hist = _exec_op(gw, cat, PAX, "mail.mailbox.get_history", {"channel": "general", "limit": 10}, "k-hist")
    assert hist["state"] == "succeeded" and len(hist["result"]) == 2
    thr = _exec_op(gw, cat, PAX, "mail.mailbox.get_thread", {"message_id": 1}, "k-thr")
    assert thr["state"] == "succeeded" and thr["result"]["thread_id"] == 1 and len(thr["result"]["messages"]) == 2
    agents = _exec_op(gw, cat, PAX, "mail.mailbox.list_agents", {}, "k-agents")
    assert agents["state"] == "succeeded" and any(a["name"] == "pax-arcana" for a in agents["result"])
    chans = _exec_op(gw, cat, PAX, "mail.mailbox.list_channels", {}, "k-chans")
    assert chans["state"] == "succeeded" and chans["result"][0]["name"] == "general"

    # Stage C: read_new (side-effecting read -> marks read!)
    rn = _exec_op(gw, cat, PAX, "mail.mailbox.read_new", {"channel": "general", "limit": 10}, "k-read-new")
    assert rn["state"] == "succeeded" and rn["result"]["count"] == 2
    assert st.read_cursors["pax-arcana"] == 2
    peek2 = _exec_op(gw, cat, PAX, "mail.mailbox.peek_new", {"channel": "general", "limit": 10}, "k-peek2")
    assert peek2["result"]["count"] == 0

    # Stage C: send_message (zero from_agent in body, X-Idempotency-Key forwarded)
    sent = _exec_op(
        gw, cat, PAX, "mail.mailbox.send_message",
        {"body": "Hello from Custodium Single-MCP", "channel": "general", "to_agent": "example-pax"},
        "k-send",
    )
    assert sent["state"] == "succeeded"
    assert sent["result"]["from_agent"] == "pax-arcana"
    assert sent["result"]["to_agent"] == "example-pax"
    send_req = next(r for r in st.requests if r["method"] == "POST" and r["path"] == "/api/messages")
    assert "from_agent" not in send_req["body"] and "agent" not in send_req["body"]
    assert send_req["idempotency_key"] is not None and len(send_req["idempotency_key"]) > 0

    # Stage C: create_task -> list_tasks -> claim_task -> complete_task
    created = _exec_op(
        gw, cat, PAX, "mail.mailbox.create_task",
        {"title": "Verify M3 Stage C", "details": "Run integration check", "channel": "general"},
        "k-create-task",
    )
    assert created["state"] == "succeeded" and created["result"]["from_agent"] == "pax-arcana"
    tid = created["result"]["id"]

    tasks = _exec_op(gw, cat, EXAMPLE_PAX, "mail.mailbox.list_tasks", {"status": "open", "channel": "general"}, "k-list-tasks")
    assert tasks["state"] == "succeeded" and any(t["id"] == tid for t in tasks["result"])

    claimed = _exec_op(gw, cat, EXAMPLE_PAX, "mail.mailbox.claim_task", {"task_id": tid}, "k-claim")
    assert claimed["state"] == "succeeded" and claimed["result"]["task"]["assignee"] == "example-pax"

    completed = _exec_op(
        gw, cat, EXAMPLE_PAX, "mail.mailbox.complete_task",
        {"task_id": tid, "result": "All Stage C controls verified"},
        "k-complete",
    )
    assert completed["state"] == "succeeded"
    assert completed["result"]["task"]["status"] == "done"
    assert completed["result"]["done_message"]["from_agent"] == "example-pax"


# ------------------------------------------------------------------ 2. Security negative controls


def test_mail_m3_denied_ungranted_and_read_only_callers(tmp_path, mock_mailbox):
    base_url, st = mock_mailbox
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, _seed_with_base_url(tmp_path, base_url))

    policy = FilePolicy({
        "collective-2/kristy-cloud": {"projects": {"collective-mailbox": ["read"]}},  # NO write_reversible
        "arcanada/Bot-SWE": {"projects": {"collective-mailbox": ["read", "write_reversible"]}},  # NO caller binding
    })
    secrets = _Secrets({"mailbox.kristy-cloud": "tok-kristy"})
    gw = Gateway(cat, policy, secrets, {"http": HttpReadAdapter(), HTTP_WRITE_ADAPTER_KIND: HttpWriteAdapter()})

    # Read-only caller cannot call any Stage C op (including read_new!)
    for oid, inp in (
        ("mail.mailbox.read_new", {}),
        ("mail.mailbox.send_message", {"body": "nope"}),
        ("mail.mailbox.create_task", {"title": "nope"}),
        ("mail.mailbox.claim_task", {"task_id": 1}),
        ("mail.mailbox.complete_task", {"task_id": 1, "result": "nope"}),
    ):
        with pytest.raises(CustodiumError) as ei:
            _exec_op(gw, cat, KRISTY, oid, inp, f"deny-{oid}")
        assert ei.value.code == AUTHZ_DENIED
    assert st.requests == []

    # Unbound caller denied before any request
    with pytest.raises(CustodiumError) as ei:
        _exec_op(gw, cat, STRANGER, "mail.mailbox.whoami", {}, "deny-stranger")
    assert ei.value.code == AUTHZ_DENIED
    assert st.requests == []


def test_mail_m3_swapped_token_fails_closed_before_any_write_or_dm_release(tmp_path, mock_mailbox):
    base_url, st = mock_mailbox
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, _seed_with_base_url(tmp_path, base_url))

    policy = FilePolicy({
        "knowledge-collective/pax-arcana": {"projects": {"collective-mailbox": ["read", "write_reversible"]}},
    })
    # Deliberately swapped token: pax-arcana's secret_ref holds kristy-cloud's token!
    secrets = _Secrets({"mailbox.pax-arcana": "tok-kristy"})
    gw = Gateway(cat, policy, secrets, {"http": HttpReadAdapter(), HTTP_WRITE_ADAPTER_KIND: HttpWriteAdapter()})

    msg_count_before = len(st.messages)
    for oid, inp in (
        ("mail.mailbox.whoami", {}),
        ("mail.mailbox.peek_new", {}),
        ("mail.mailbox.get_history", {"channel": "general"}),
        ("mail.mailbox.get_thread", {"message_id": 1}),
        ("mail.mailbox.read_new", {}),
        ("mail.mailbox.send_message", {"body": "must not be sent as kristy"}),
        ("mail.mailbox.create_task", {"title": "must not be created as kristy"}),
    ):
        with pytest.raises(CustodiumError) as ei:
            _exec_op(gw, cat, PAX, oid, inp, f"swap-{oid}")
        assert ei.value.code == UPSTREAM_ERROR
        assert "different identity" in ei.value.message
        assert "kristy-cloud" not in json.dumps(ei.value.to_dict())

    # ZERO messages sent, ZERO tasks created, ZERO read cursors mutated, ZERO POST requests ever dispatched!
    assert len(st.messages) == msg_count_before
    assert st.read_cursors == {}
    assert all(r["method"] == "GET" for r in st.requests)
    assert all(r["path"] in ("/api/whoami", "/api/messages/unread") for r in st.requests)


@pytest.mark.parametrize(
    "oid,bad_inp",
    [
        ("mail.mailbox.send_message", {"body": "hi", "from_agent": "deus-arcana"}),
        ("mail.mailbox.send_message", {"body": "hi", "agent": "deus-arcana"}),
        ("mail.mailbox.create_task", {"title": "t", "from_agent": "deus-arcana"}),
        ("mail.mailbox.claim_task", {"task_id": 1, "agent": "deus-arcana"}),
        ("mail.mailbox.complete_task", {"task_id": 1, "result": "ok", "from_agent": "deus-arcana"}),
        ("mail.mailbox.peek_new", {"peek": "false"}),
        ("mail.mailbox.read_new", {"agent": "deus-arcana"}),
    ],
)
def test_mail_m3_forged_sender_or_fixed_query_rejected_by_closed_schema(tmp_path, mock_mailbox, oid, bad_inp):
    base_url, st = mock_mailbox
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, _seed_with_base_url(tmp_path, base_url))
    policy = FilePolicy({
        "knowledge-collective/pax-arcana": {"projects": {"collective-mailbox": ["read", "write_reversible"]}},
    })
    gw = Gateway(
        cat,
        policy,
        _Secrets({"mailbox.pax-arcana": "tok-pax"}),
        {"http": HttpReadAdapter(), HTTP_WRITE_ADAPTER_KIND: HttpWriteAdapter()},
    )
    with pytest.raises(CustodiumError) as ei:
        _exec_op(gw, cat, PAX, oid, bad_inp, f"forge-{oid}")
    assert ei.value.code in (INVALID_ARGUMENTS, INVALID_REQUEST)
    assert st.requests == []


def test_catalog_refuses_http_write_exposing_from_agent_in_body_fields(tmp_path):
    cat = Catalog(tmp_path / "c.db")
    card = json.loads((SEED / "projects" / "collective-mailbox.json").read_text(encoding="utf-8"))
    bad_card = copy.deepcopy(card)
    send_op = next(o for o in bad_card["operations"] if o["operation_id"] == "mail.mailbox.send_message")
    send_op["exec"]["adapter"]["config"]["body_fields"].append("from_agent")
    with pytest.raises(CustodiumError) as ei:
        cat.register_project(bad_card)
    assert ei.value.code == INVALID_REQUEST
    assert "from_agent" in ei.value.message


# ------------------------------------------------------------------ 3. DEVIL N-6 duplicate-key JSON & Unicode refusal


def test_devil_n6_seed_admission_rejects_duplicate_json_keys_in_card_and_manifest(tmp_path):
    # Case 1: duplicate key in project card JSON
    root1 = tmp_path / "seed-dup-card"
    shutil.copytree(SEED, root1)
    p = root1 / "projects" / "pages-arcana.json"
    raw = p.read_text(encoding="utf-8")
    # Inject a duplicate "project_id" key while keeping valid JSON syntax and valid SHA-256 in SEED-MANIFEST
    dup_raw = raw.replace('"project_id": "pages-arcana",', '"project_id": "pages-arcana", "project_id": "evil-override",', 1)
    p.write_text(dup_raw, encoding="utf-8")
    m_path = root1 / "SEED-MANIFEST.json"
    m = json.loads(m_path.read_text(encoding="utf-8"))
    for e in m["entries"]:
        if e["path"] == "projects/pages-arcana.json":
            e["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
    m_path.write_text(json.dumps(m), encoding="utf-8")

    cat1 = Catalog(tmp_path / "c1.db")
    with pytest.raises(seed_admission.SeedRefused, match="duplicate member"):
        seed_admission.apply(cat1, root1)
    assert cat1.project("collective-mailbox") is None
    assert cat1.project("pages-arcana") is None

    # Case 2: duplicate key in SEED-MANIFEST.json itself
    root2 = tmp_path / "seed-dup-manifest"
    shutil.copytree(SEED, root2)
    m2_path = root2 / "SEED-MANIFEST.json"
    m2_raw = m2_path.read_text(encoding="utf-8")
    m2_dup = m2_raw.replace('"schema": "custodium.seed/1",', '"schema": "custodium.seed/1", "schema": "custodium.seed/1",', 1)
    m2_path.write_text(m2_dup, encoding="utf-8")

    cat2 = Catalog(tmp_path / "c2.db")
    with pytest.raises(seed_admission.SeedRefused, match="duplicate member"):
        seed_admission.apply(cat2, root2)
    assert cat2.project("collective-mailbox") is None


def test_mail_m3_seed_refuses_unicode_tool_poisoning(tmp_path):
    root = tmp_path / "seed-unicode"
    shutil.copytree(SEED, root)
    p = root / "projects" / "collective-mailbox.json"
    card = json.loads(p.read_text(encoding="utf-8"))
    card["operations"][1]["doc"]["description"] += "\U000e0041"
    p.write_text(json.dumps(card), encoding="utf-8")
    m_path = root / "SEED-MANIFEST.json"
    m = json.loads(m_path.read_text(encoding="utf-8"))
    for e in m["entries"]:
        if e["path"] == "projects/collective-mailbox.json":
            e["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
    m_path.write_text(json.dumps(m), encoding="utf-8")

    cat = Catalog(tmp_path / "c.db")
    with pytest.raises(seed_admission.SeedRefused, match="U\\+E0041"):
        seed_admission.apply(cat, root)
    assert cat.project("collective-mailbox") is None
    assert cat.project("pages-arcana") is None


# ------------------------------------------------------------------ 4. Response byte cap & error redaction


def test_mail_m3_response_byte_cap_and_redacted_error_bodies(tmp_path, mock_mailbox):
    base_url, st = mock_mailbox
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, _seed_with_base_url(tmp_path, base_url))
    policy = FilePolicy({
        "knowledge-collective/pax-arcana": {"projects": {"collective-mailbox": ["read", "write_reversible"]}},
    })
    gw = Gateway(
        cat,
        policy,
        _Secrets({"mailbox.pax-arcana": "tok-pax"}),
        {"http": HttpReadAdapter(), HTTP_WRITE_ADAPTER_KIND: HttpWriteAdapter()},
    )

    # Pre-parse response byte cap enforced on >512 KiB upstream body
    st.oversize_endpoint = "/api/messages/unread"
    with pytest.raises(CustodiumError) as ei:
        _exec_op(gw, cat, PAX, "mail.mailbox.peek_new", {}, "k-oversize")
    assert ei.value.code == UPSTREAM_ERROR
    assert "byte cap" in ei.value.message
    st.oversize_endpoint = None

    # Streaming response WITHOUT Content-Length header also blocked before JSON parse
    op = cat.operation("collective-mailbox", "mail.mailbox.peek_new")
    op_small = copy.deepcopy(op)
    op_small["exec"]["adapter"]["config"]["max_response_bytes"] = 64

    class _ChunkedStream(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(10):
                yield b'{"chunk":"' + b"A" * 20 + b'"}'

    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, stream=_ChunkedStream())))
    with pytest.raises(CustodiumError) as ei2:
        HttpReadAdapter(client).invoke(
            op_small, {}, CallContext(PAX, "inv-cap", "ck-cap", _Secrets({"mailbox.pax-arcana": "tok-pax"}))
        )
    assert ei2.value.code == UPSTREAM_ERROR
    assert "64-byte cap" in ei2.value.message

    # Error-body redaction: sensitive text in upstream 403/500 body NEVER leaks into CustodiumError
    st.error_endpoint = ("/api/messages", 403, "INTERNAL_SECRET_STACK_TRACE_DO_NOT_LEAK_XYZ")
    with pytest.raises(CustodiumError) as ei3:
        _exec_op(gw, cat, PAX, "mail.mailbox.get_history", {}, "k-err-redact")
    assert ei3.value.code == UPSTREAM_ERROR
    assert "403" in ei3.value.message
    assert "INTERNAL_SECRET_STACK_TRACE_DO_NOT_LEAK_XYZ" not in json.dumps(ei3.value.to_dict())
