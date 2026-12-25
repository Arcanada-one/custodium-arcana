"""The read program mail.tick.open r2 in the seed: six bound operations, six derived interfaces, the grants.

Stand-ins only: the generated seed goes through seed_admission into a real catalogue, the real Gateway and HTTP
adapter call a local synthetic mailbox and task service.
"""
import copy
import hashlib
import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from custodium import library_import, seed_admission
from custodium.adapters import HttpReadAdapter
from custodium.catalog import Catalog, signature
from custodium.errors import CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy

REPO = Path(__file__).resolve().parents[1]
EXAMPLES = REPO / "deploy" / "examples"
PACKAGE = REPO / "deploy" / "programs" / "mail.tick.open" / "2"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, REPO / "deploy" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gen = _load("generate_mailbox_overlay")
mun = _load("generate_muneral_overlay")

SIX = gen.TICK_MAIL_OPERATIONS + gen.TICK_MUNERAL_OPERATIONS
MAILBOX, TASKS = "collective-mailbox", "arcanada-muneral"
TASK = "00000000-0000-4000-8000-000000000001"
SWE = Actor("Arcana-SWE", "arcanada")          # grant, mailbox read, task read
BRAIN = Actor("Arcana-Brain", "arcanada")      # grant, mailbox read, no task right
BOT = Actor("Bot-Brain", "arcanada")           # mailbox read, no grant
TOKENS = {"mail-swe": "arcana-swe", "mail-brain": "arcana-brain", "mail-bot": "bot-brain", "task-swe": "arcana-swe"}
SEEN = []


def _message(i):
    return {"id": i, "channel": "dm", "from_agent": "peer", "to_agent": "arcana-swe", "body": f"letter {i}",
            "kind": "text", "created_at": "2026-12-25T00:00:00Z", "thread_id": 1000 + i, "in_reply_to": 1000 + i}


class Upstream(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        name = TOKENS.get(self.headers.get("Authorization", "").removeprefix("Bearer "))
        SEEN.append(url.path)
        limit = int(q.get("limit", ["10"])[0])
        body = None
        if url.path == "/api/whoami" or url.path == "/api/v1/agents/me":
            body = {"name": name}
        elif url.path == "/api/messages/unread-count":
            body = {"agent": name, "total": 60, "direct": 60, "broadcast": 0, "mentions": 0, "channels": []}
        elif url.path == "/api/messages/unread":
            page = [_message(i) for i in range(1, limit + 1)]
            body = {"agent": name, "messages": page, "count": len(page), "remaining": 60}
        elif url.path == "/api/messages":
            body = [_message(i) for i in range(61 - limit, 61)]
        elif url.path.startswith("/api/threads/"):
            i = int(url.path.rsplit("/", 1)[1])
            body = {"thread_id": 1000 + i, "messages": [_message(i)]}
        elif url.path == f"/api/v1/tasks/{TASK}":
            body = {"title": "card", "status": "todo", "description": "d", "executionEpoch": 1}
        elif url.path == f"/api/v1/tasks/{TASK}/comments":
            body = {"data": [{"id": "c1", "createdAt": "2026-12-25", "actorType": "agent", "body": "b"}], "total": 1}
        raw = json.dumps(body).encode()
        self.send_response(200 if name and body is not None else 401)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


@pytest.fixture
def upstream():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    SEEN.clear()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


class Secrets:
    def resolve(self, ref):
        return {"mailbox.arcana-swe": "mail-swe", "mailbox.arcana-brain": "mail-brain",
                "mailbox.bot-brain": "mail-bot", "muneral.arcana-swe": "task-swe"}[ref]


def build(tmp_path, base_url="https://collective.arcanada.ai", *, grants=("arcanada/Arcana-SWE", "arcanada/Arcana-Brain"),
          with_tasks=True, name="out"):
    """Muneral generator, then mailbox generator with its card as --extra-seed: the overlay as generated."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    roster = json.loads((EXAMPLES / "mailbox-roster.example.json").read_text())
    roster["base_url"] = base_url
    for role in roster["roles"]:
        if role["principal"] in grants:
            role["programs"] = ["mail.tick.open"]
    roster_path = tmp_path / f"{name}-roster.json"
    roster_path.write_text(json.dumps(roster))
    tasks_roster = tmp_path / f"{name}-tasks.json"
    tasks_roster.write_text(json.dumps({
        "schema": "custodium.muneral-roster/1", "project_id": TASKS, "workspace_id": TASK, "base_url": base_url,
        "roles": [{"principal": "arcanada/Arcana-SWE", "identity": "arcana-swe", "secret_ref": "muneral.arcana-swe",
                   "env_var": "MUN_ARCANA_SWE", "projects": {TASKS: ["read"]}}]}))
    mun.generate_muneral_bundle(tasks_roster, tmp_path / f"{name}-mun")
    out = tmp_path / name
    gen.generate_overlay(roster_path, out, allow_example_oauth_pairs=True,
                         extra_seed_paths=[tmp_path / f"{name}-mun" / "seed" / "projects" / f"{TASKS}.json"]
                         if with_tasks else None)
    return out


def policy_of(out):
    """The generated policy plus the task project grant, which in the real overlay comes from the Muneral contour."""
    doc = json.loads((out / "policy" / "prod-policy.json").read_text())
    doc["actors"]["arcanada/Arcana-SWE"]["projects"][TASKS] = ["read"]
    return doc


def gateway(cat, out):
    return Gateway(cat, FilePolicy(policy_of(out)["actors"], enforce_capabilities=True), Secrets(),
                   {"http": HttpReadAdapter()})


def open_tick(gw, actor, **arguments):
    return gw.execute(actor, {"program_id": "mail.tick.open",
                              "arguments": {"mail_project_id": MAILBOX, **arguments}})


def code(fn):
    """The refusal code, raised or returned as a failed invocation."""
    try:
        out = fn()
    except CustodiumError as exc:
        return exc.code
    assert out.get("state") != "succeeded", out
    return out["error"]["code"]


def direct(gw, op, actor, args, **override):
    request = {"schema_version": "1", "request_id": "r", "operation_id": op["operation_id"],
               "operation_version": op["version"], "contract_digest": op["contract_digest"],
               "context": {"project_id": op["project_id"], "environment": "test", "purpose": "test"},
               "input": args, "mandate_ref": None, "trace_id": "t", **override}
    return gw.execute(actor, {"capability_request": request})


def unbound(card):
    """The card as it is without the change: no implements, the old version."""
    card = copy.deepcopy(card)
    for op in card["operations"]:
        if op["operation_id"] in SIX:
            del op["exec"]["implements"]
            op["version"] = str(int(op["version"]) - 1)
    return card


def cards_of(out):
    return [json.loads((out / "seed" / "projects" / f"{p}.json").read_text()) for p in (MAILBOX, TASKS)]


def test_seed_holds_six_derived_interfaces_and_the_package_bytes(tmp_path):
    out = build(tmp_path)
    seed_admission.verify(out / "seed")
    cards = {op["operation_id"]: op for card in cards_of(out) for op in card["operations"]}
    assert sorted(p.stem for p in (out / "seed" / "interfaces").glob("*.json")) == sorted(SIX)
    for oid in SIX:
        iface = json.loads((out / "seed" / "interfaces" / f"{oid}.json").read_text())
        assert iface["interface_id"] == cards[oid]["exec"]["implements"] == f"{oid}/1"
        assert signature(iface) == signature(cards[oid]["exec"])
    step = (out / "seed" / "programs" / "mail.tick.open.js").read_bytes()
    assert hashlib.sha256(step).hexdigest() == "bf034b53f3a40eacd111911c3210f03b18bd03c567adbcb3b85849f21bfd4daa"
    assert step == (PACKAGE / "step.js").read_bytes()
    pinned = {"manifest.json": "6b18fe244a0dce0f702c4155d7ef607cc69495b9ba0d2a11e33e39744b1edca3",
              "input.schema.json": "bf1e5c56b8ec7096f91300b09027715ec13682899c0053e0f53831a91d1c8953",
              "output.schema.json": "a79094633094dbd40eca9bbb9a163000a0eadbc244fe76715b2c6cb78c7fc907"}
    for name, sha in pinned.items():
        assert hashlib.sha256((PACKAGE / name).read_bytes()).hexdigest() == sha, name
    record = json.loads((PACKAGE / "manifest.json").read_text())
    parsed = {record[k]: json.loads((PACKAGE / record[k]).read_text()) for k in ("input_schema", "output_schema")}
    manifest, source = library_import.project(record, {record["entrypoint"]: step}, parsed)
    seeded = json.loads((out / "seed" / "programs" / "mail.tick.open.json").read_text())
    assert seeded == {**manifest, "source_file": "mail.tick.open.js"} and source.encode() == step


def test_a_package_file_that_differs_from_its_closure_is_refused(tmp_path):
    for p in PACKAGE.iterdir():
        (tmp_path / p.name).write_bytes(p.read_bytes() + (b" " if p.name == "step.js" else b""))
    with pytest.raises(ValueError, match="source closure"):
        gen.tick_program(tmp_path)


def test_only_version_and_implements_of_six_operations_and_only_program_grants_change(tmp_path):
    out, plain = build(tmp_path, name="with"), build(tmp_path, grants=(), name="without")
    before, after = policy_of(plain), policy_of(out)
    changed = {a: g for a, g in after["actors"].items() if g != before["actors"][a]}
    assert sorted(changed) == ["arcanada/Arcana-Brain", "arcanada/Arcana-SWE"]
    for actor, grant in changed.items():
        assert grant.pop("programs") == ["mail.tick.open"] and grant == before["actors"][actor]
    mail = json.loads((out / "seed" / "projects" / f"{MAILBOX}.json").read_text())["operations"]
    callers = mail[0]["exec"]["adapter"]["config"]["auth"]["callers"]
    for old, new in zip(gen.build_mailbox_operations(callers, gen.DEFAULT_BASE_URL), mail, strict=True):
        if old["operation_id"] not in SIX:
            assert new == old
            continue
        assert new["exec"].pop("implements") == old["operation_id"] + "/1"
        assert int(new.pop("version")) == int(old.pop("version")) + 1
        assert new == old


def test_tenant_task_card_is_not_bound():
    ops = mun.build_muneral_operations({}, "https://example.invalid", pinned_workspace_id=TASK, pinned_project_id=TASK)
    assert not [op for op in ops if "implements" in op["exec"]]


def test_grant_without_a_bound_task_card_is_refused(tmp_path):
    with pytest.raises(ValueError, match="no bound Muneral card"):
        build(tmp_path, with_tasks=False)


def test_open_runs_with_and_without_task_id_and_a_role_without_grant_gets_not_found(tmp_path, upstream):
    out = build(tmp_path, upstream)
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, out / "seed")
    gw = gateway(cat, out)

    alone = open_tick(gw, SWE, limit=10)
    assert alone["state"] == "succeeded" and alone["result"]["status"] == "ok", alone
    result = alone["result"]
    assert result["letters_source"] == "newest_direct" and 60 in [x["id"] for x in result["letters"]]
    assert result["card"] is None and not [p for p in SEEN if p.startswith("/api/v1/tasks")]
    assert len(result["threads"]) == 5 and [p for p in SEEN if p.startswith("/api/threads/")]

    with_card = open_tick(gw, SWE, task_id=TASK, card_project_id=TASKS)["result"]
    assert with_card["card"]["title"] == "card" and [c["id"] for c in with_card["comments"]] == ["c1"]

    assert open_tick(gw, BRAIN)["result"]["status"] == "ok"  # no task right is needed without task_id
    SEEN.clear()
    assert code(lambda: open_tick(gw, BRAIN, task_id=TASK, card_project_id=TASKS)) == "NOT_FOUND"  # project not visible
    assert not [p for p in SEEN if p.startswith("/api/v1/tasks")]
    assert code(lambda: open_tick(gw, BOT)) == "NOT_FOUND"


def test_without_the_change_open_is_refused(tmp_path, upstream):
    out = build(tmp_path, upstream)

    # 1. no program in the seed (the seed as it is today): the same answer as for a missing grant
    cat = Catalog(tmp_path / "none.db")
    for card in cards_of(out):
        cat.register_project(unbound(card))
    assert code(lambda: open_tick(gateway(cat, out), SWE)) == "NOT_FOUND"

    # 2. program and interfaces present, operations unbound
    for path in sorted((out / "seed" / "interfaces").glob("*.json")):
        cat.register_interface(json.loads(path.read_text()))
    manifest, source = gen.tick_program()
    cat.register_program(manifest, source.decode())
    SEEN.clear()
    assert code(lambda: open_tick(gateway(cat, out), SWE)) == "INCOMPATIBLE_OPERATION"
    assert SEEN == []

    # 3. the program without its interfaces does not register at all
    bare = Catalog(tmp_path / "bare.db")
    with pytest.raises(CustodiumError, match="is not registered"):
        bare.register_program(manifest, source.decode())


def test_changed_operation_signature_is_refused(tmp_path, upstream):
    out = build(tmp_path, upstream)
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, out / "seed")
    card = cards_of(out)[0]
    op = next(o for o in card["operations"] if o["operation_id"] == "mail.mailbox.peek_direct")
    op["exec"]["input_schema"]["properties"]["extra"] = {"type": "string"}
    op["version"] = str(int(op["version"]) + 1)
    cat.register_project(card)
    SEEN.clear()
    assert code(lambda: open_tick(gateway(cat, out), SWE)) == "INCOMPATIBLE_OPERATION"
    assert "/api/messages/unread" not in SEEN
    iface = json.loads((out / "seed" / "interfaces" / "mail.mailbox.peek_direct.json").read_text())
    with pytest.raises(CustodiumError, match="immutable"):
        cat.register_interface({**iface, "input_schema": op["exec"]["input_schema"]})


def test_direct_calls_take_the_new_digest_and_refuse_the_old(tmp_path, upstream):
    out = build(tmp_path, upstream)
    cat = Catalog(tmp_path / "c.db")
    for card in cards_of(out):
        cat.register_project(unbound(card))
    old = {oid: cat.operation(TASKS if oid.startswith("muneral.") else MAILBOX, oid) for oid in SIX}
    seed_admission.apply(cat, out / "seed")  # the deployment over the catalogue that holds the old contracts
    gw = gateway(cat, out)
    args = {"mail.mailbox.unread_count": {}, "mail.mailbox.peek_direct": {"limit": 2},
            "mail.mailbox.get_history": {"limit": 2}, "mail.mailbox.get_thread": {"message_id": 1},
            "muneral.task.get": {"task_id": TASK}, "muneral.task.comments.list": {"task_id": TASK}}
    for oid in SIX:
        new = cat.operation(old[oid]["project_id"], oid)
        assert new["contract_digest"] != old[oid]["contract_digest"]
        assert code(lambda: direct(gw, old[oid], SWE, args[oid])) == "STALE_CONTRACT"
        assert code(lambda: direct(gw, new, SWE, args[oid], contract_digest=old[oid]["contract_digest"])) == "STALE_CONTRACT"
        assert direct(gw, new, SWE, args[oid])["state"] == "succeeded", oid


def test_the_old_seed_over_the_new_catalogue_refuses_to_register(tmp_path):
    out = build(tmp_path)
    cat = Catalog(tmp_path / "c.db")
    for card in cards_of(out):
        cat.register_project(unbound(card))
    old = copy.deepcopy(cards_of(out)[0])
    seed_admission.apply(cat, out / "seed")
    with pytest.raises(CustodiumError, match="publish a new version"):
        cat.register_project(unbound(old))
