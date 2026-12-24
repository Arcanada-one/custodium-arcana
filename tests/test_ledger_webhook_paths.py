"""The invocation ledger keeps no webhook value: not in the arguments, the steps, the result or the error.

The caller of the first call still gets what the target answered. A stored placeholder is never sent on."""
from __future__ import annotations

import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from custodium.adapters import HttpReadAdapter, HttpWriteAdapter, OutcomeUnknown
from custodium import catalog as ledger
from custodium.catalog import Catalog, signature
from custodium.errors import IDEMPOTENCY_CONFLICT, INVALID_ARGUMENTS, OUTCOME_UNKNOWN, CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy, MemorySecrets

ROOT = Path(__file__).resolve().parents[1]
STORED = "[REDACTED]"
OLD_PARTS = ("hooks.example", "a-path-that-is-the-key", "a-query-that-is-the-key")
NEW_PARTS = ("new-hooks.example", "a-second-path-that-is-the-key", "a-second-query-that-is-the-key")
OLD = "https://{}/{}?k={}".format(*OLD_PARTS)
NEW = "https://{}/{}?k={}".format(*NEW_PARTS)
SECRETS = {"webhook_secret": "made-up-" + "signing-value-1", "webhook_auth_header": "X-Made-Up-Header",
           "webhook_auth_value": "made-up-" + "header-value-2"}
EVERYTHING = (*OLD_PARTS, *NEW_PARTS, *SECRETS.values())
SWE, OTHER = Actor("Arcana-SWE", "arcanada"), Actor("Bot-Brain", "arcanada")
TOKENS = {"arcana-swe": "made-up-" + "token-1", "bot-brain": "made-up-" + "token-2"}
MARK = "made-up-" + "value-that-must-not-stay"
UPDATE, WHOAMI, LISTING = "mail.mailbox.update_profile", "mail.mailbox.whoami", "mail.mailbox.list_agents"


def old_card():
    """The mailbox card as the host overlay may still have it: update_profile takes the four webhook fields and no
    answer field is released as a flag. The store boundary and the refusals must hold with such a card."""
    card = json.loads((ROOT / "deploy/examples/seed/projects/collective-mailbox.json").read_text(encoding="utf-8"))
    for op in card["operations"]:
        ex = op["exec"]
        ex["adapter"]["config"].pop("response_presence", None)
        if op["operation_id"] == UPDATE:
            for name in ("webhook_url", *SECRETS):
                ex["input_schema"]["properties"][name] = {"type": "string", "maxLength": 512}
            ex["adapter"]["config"]["body_fields"] = ["description", "webhook_url", *SECRETS]
    return card


class _ProfileServer(BaseHTTPRequestHandler):
    """A mail server as in its source: own profile and the answer of a change hold the address. The listing here holds
    it too, which the real one does not, so that the ledger is shown to be clean either way."""

    address: str | None = OLD
    posted: list = []

    def _answer(self):
        sent = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.command == "POST":  # an absent address is kept, an empty one removes it
            given = json.loads(sent)
            type(self).posted.append(given)
            if "webhook_url" in given:
                type(self).address = given["webhook_url"] or None
        swe = {"name": "arcana-swe", "description": "d", "webhook_url": self.address, "created_at": None,
               "last_seen": None, "webhook_signed": False, "webhook_auth_set": False}
        caller = next(n for n, t in TOKENS.items() if self.headers["Authorization"] == f"Bearer {t}")
        listing = self.command == "GET" and self.path == "/api/agents"
        body = json.dumps([swe, {"name": "bot-brain"}] if listing else swe if caller == "arcana-swe" else {"name": caller})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    do_GET = do_POST = _answer

    def log_message(self, *a):
        pass


@pytest.fixture
def mail(tmp_path, monkeypatch):
    monkeypatch.setattr(_ProfileServer, "address", OLD)
    monkeypatch.setattr(_ProfileServer, "posted", [])
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ProfileServer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    card = old_card()
    for op in card["operations"]:
        op["exec"]["adapter"]["config"]["base_url"] = f"http://127.0.0.1:{server.server_address[1]}"
    catalog = Catalog(tmp_path / "c.db")
    catalog.register_project(card)
    rights = {"projects": {"collective-mailbox": ["read", "write_reversible"]}, "programs": []}
    gateway = Gateway(catalog, FilePolicy({"arcanada/Arcana-SWE": rights, "arcanada/Bot-Brain": rights}),
                      MemorySecrets({f"mailbox.{n}": t for n, t in TOKENS.items()}),
                      {"http": HttpReadAdapter(), "http_write": HttpWriteAdapter()})

    class Mail:
        def call(self, name, given, actor=SWE, key=None):
            op = catalog.operation("collective-mailbox", name)
            req = {"schema_version": "1", "request_id": "r-1", "operation_id": name, "operation_version": op["version"],
                   "contract_digest": op["contract_digest"], "mandate_ref": None, "trace_id": "t-1", "input": given,
                   "context": {"project_id": "collective-mailbox", "environment": "test", "purpose": "ledger check"}}
            return gateway.execute(actor, dict({"capability_request": req}, **({"idempotency_key": key} if key else {})))

        def resume(self, invocation_id):
            return gateway.execute(SWE, {"mode": "resume", "invocation_id": invocation_id})

        def status(self, invocation_id):
            return gateway.execute(SWE, {"mode": "status", "invocation_id": invocation_id})

    m = Mail()
    m.catalog, m.gateway = catalog, gateway
    yield m
    server.shutdown()
    server.server_close()


def _column(catalog, name):
    (row,) = catalog.db.execute(f"SELECT {name} FROM invocations").fetchall()
    return row[0]


def _clean(catalog):
    text = "\n".join(catalog.db.iterdump())
    assert not [p for p in EVERYTHING if p in text]


@pytest.mark.parametrize("given", [
    {"webhook_url": NEW, **SECRETS, "unknown_field": 1},
    {"webhook_url": {"nested": [NEW]}},
    {"webhook_url": NEW + "x" * 512},
])
def test_a_refused_call_leaves_no_row(mail, given):
    with pytest.raises(CustodiumError) as ei:
        mail.call(UPDATE, given)
    assert ei.value.code == INVALID_ARGUMENTS and not _ProfileServer.posted
    _clean(mail.catalog)
    assert mail.catalog.db.execute("SELECT COUNT(*) FROM invocations").fetchone()[0] == 0
    assert not [p for p in EVERYTHING if p in json.dumps(ei.value.to_dict())]


@pytest.mark.parametrize(("name", "given"), [
    (UPDATE, {"description": MARK}), (UPDATE, {"url": MARK}), (WHOAMI, {"webhook_url": MARK}), (WHOAMI, {"x": {"y": MARK}}),
])
def test_a_refused_input_under_any_key_is_not_stored(mail, name, given):
    given = {k: (v if k != "description" else [v]) for k, v in given.items()}  # description: a wrong type
    with pytest.raises(CustodiumError) as ei:
        mail.call(name, given)
    assert ei.value.code == INVALID_ARGUMENTS and not _ProfileServer.posted
    assert MARK not in "\n".join(mail.catalog.db.iterdump()) and MARK not in json.dumps(ei.value.to_dict())


@pytest.mark.parametrize("field", ["webhook_url", *SECRETS])
def test_the_placeholder_is_refused_as_an_input_and_nothing_is_sent(mail, field):
    with pytest.raises(CustodiumError) as ei:
        mail.call(UPDATE, {field: STORED})
    assert ei.value.code == INVALID_ARGUMENTS and not _ProfileServer.posted
    assert mail.catalog.db.execute("SELECT COUNT(*) FROM invocations").fetchone()[0] == 0


def _synthetic_program(mail):
    """A program whose first call reads the profile and whose second writes its address back."""
    op = mail.catalog.operation("collective-mailbox", WHOAMI)
    source = """function step(input, state) {
  if (state.round === 0) return { calls: [{ interface: "profile.read/1", project_id: input.project_id, args: {} }] };
  if (state.round === 1) return { calls: [{ interface: "profile.write/1", project_id: input.project_id,
      args: { webhook_url: input.webhook_url || state.results[0].webhook_url } }], memo: { seen: state.results[0].webhook_url } };
  return { result: { seen: state.memo.seen } };
}"""
    card = old_card()
    for o in card["operations"]:
        o["exec"]["adapter"]["config"]["base_url"] = op["exec"]["adapter"]["config"]["base_url"]
        if o["operation_id"] in (WHOAMI, UPDATE):
            o["exec"]["implements"] = "profile.read/1" if o["operation_id"] == WHOAMI else "profile.write/1"
            o["version"] = "99"
            mail.catalog.register_interface(dict(signature(o["exec"]), interface_id=o["exec"]["implements"],
                                                 title="Synthetic profile interface"))
    mail.catalog.register_project(card)
    manifest = {
        "program_id": "synthetic.profile", "revision": "1", "title": "Synthetic profile program",
        "purpose": "Test only", "description": "Test only.", "tags": ["test"], "use_cases": ["test"],
        "requires": ["profile.read/1", "profile.write/1"], "max_risk_class": "write_reversible",
        "limits": {"max_calls": 4, "wall_time_ms": 5000, "memory_mib": 32, "max_output_bytes": 65536},
        "input_schema": {"type": "object", "additionalProperties": False, "required": ["project_id"],
                         "properties": {"project_id": {"type": "string", "maxLength": 64},
                                        "webhook_url": {"type": "string", "maxLength": 512}}},
        "output_schema": {"type": "object", "additionalProperties": False, "required": ["seen"],
                          "properties": {"seen": {"type": "string"}}}}
    mail.catalog.register_program(manifest, source)


def test_a_program_cannot_hand_the_placeholder_to_a_call(mail):
    _synthetic_program(mail)
    mail.gateway.policy = FilePolicy({"arcanada/Arcana-SWE": {
        "projects": {"collective-mailbox": ["read", "write_reversible"]}, "programs": ["synthetic.profile"]}})
    with pytest.raises(CustodiumError) as ei:
        mail.gateway.execute(SWE, {"program_id": "synthetic.profile",
                                   "arguments": {"project_id": "collective-mailbox", "webhook_url": STORED}})
    assert ei.value.code == INVALID_ARGUMENTS and not _ProfileServer.posted


def test_a_resumed_program_never_gets_a_stored_placeholder(mail, monkeypatch):
    _synthetic_program(mail)
    mail.gateway.policy = FilePolicy({"arcanada/Arcana-SWE": {
        "projects": {"collective-mailbox": ["read", "write_reversible"]}, "programs": ["synthetic.profile"]}})
    real = HttpWriteAdapter.invoke

    def lost(self, *a, **k):
        real(self, *a, **k)
        raise OutcomeUnknown("the reply was lost")

    monkeypatch.setattr(HttpWriteAdapter, "invoke", lost)
    with pytest.raises(CustodiumError) as ei:
        mail.gateway.execute(SWE, {"program_id": "synthetic.profile", "arguments": {"project_id": "collective-mailbox"}})
    assert ei.value.code == OUTCOME_UNKNOWN and _ProfileServer.posted == [{"webhook_url": OLD}]
    monkeypatch.setattr(HttpWriteAdapter, "invoke", real)
    with pytest.raises(CustodiumError) as again:
        mail.resume(ei.value.details["invocation_id"])
    assert again.value.code == OUTCOME_UNKNOWN and "may have reached" in again.value.message
    assert len(_ProfileServer.posted) == 1 and STORED not in json.dumps(again.value.to_dict())
    _clean(mail.catalog)


def test_the_database_files_hold_no_address_before_and_after_a_checkpoint(mail, tmp_path):
    out = mail.call(UPDATE, {"webhook_url": NEW, **SECRETS})
    mail.call(WHOAMI, {})
    assert out["state"] == "succeeded"

    def files():
        return b"".join(p.read_bytes() for p in sorted(tmp_path.glob("c.db*")))

    assert b"arcana-swe" in files()
    assert not [p for p in EVERYTHING if p.encode() in files()]
    mail.catalog.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    assert not [p for p in EVERYTHING if p.encode() in files()]


def test_an_update_stores_no_input_and_the_target_gets_all_of_it(mail):
    out = mail.call(UPDATE, {"webhook_url": NEW, **SECRETS})
    assert _ProfileServer.posted == [{"webhook_url": NEW, **SECRETS}]
    _clean(mail.catalog)
    assert json.loads(_column(mail.catalog, "request"))["arguments"] == {k: STORED for k in ("webhook_url", *SECRETS)}
    assert out["result"]["webhook_url"] == NEW  # the first caller still gets the value
    assert mail.status(out["invocation_id"])["arguments_digest"] == out["arguments_digest"]


@pytest.mark.parametrize(("name", "given"), [(WHOAMI, {}), (UPDATE, {"description": "d"}), (LISTING, {})])
def test_the_result_column_holds_no_address_and_the_caller_gets_it(mail, name, given):
    out = mail.call(name, given)
    own = out["result"][0] if isinstance(out["result"], list) else out["result"]
    assert own["webhook_url"] == OLD
    stored = _column(mail.catalog, "result")
    assert not [p for p in OLD_PARTS if p in stored] and STORED in stored
    assert '"webhook_auth_set": false' in stored  # a flag is no text and stays
    _clean(mail.catalog)


@pytest.mark.parametrize(("name", "given"), [(WHOAMI, {}), (UPDATE, {"description": "d"}), (LISTING, {})])
def test_the_steps_column_holds_no_address(mail, name, given):
    mail.call(name, given, actor=OTHER if name == LISTING else SWE)
    stored = _column(mail.catalog, "steps")
    assert not [p for p in OLD_PARTS if p in stored] and STORED in stored


def test_a_removed_address_is_stored_as_removed(mail):
    out = mail.call(UPDATE, {"webhook_url": ""})
    assert _ProfileServer.posted == [{"webhook_url": ""}] and out["result"]["webhook_url"] is None
    assert json.loads(_column(mail.catalog, "request"))["arguments"] == {"webhook_url": ""}
    assert json.loads(_column(mail.catalog, "result"))["webhook_url"] is None
    _clean(mail.catalog)


def test_a_replay_sends_nothing_and_answers_without_the_value(mail):
    first = mail.call(UPDATE, {"webhook_url": NEW}, key="key-1")
    again = mail.call(UPDATE, {"webhook_url": NEW}, key="key-1")
    assert again["replayed"] is True and again["invocation_id"] == first["invocation_id"]
    assert again["result"]["webhook_url"] == STORED and again["arguments_digest"] == first["arguments_digest"]
    with pytest.raises(CustodiumError) as ei:
        mail.call(UPDATE, {"webhook_url": OLD}, key="key-1")
    assert ei.value.code == IDEMPOTENCY_CONFLICT and len(_ProfileServer.posted) == 1
    _clean(mail.catalog)


def test_a_resume_after_a_lost_reply_sends_nothing(mail, monkeypatch):
    real = HttpWriteAdapter.invoke

    def lost(self, *a, **k):
        real(self, *a, **k)
        raise OutcomeUnknown("the reply was lost")

    monkeypatch.setattr(HttpWriteAdapter, "invoke", lost)
    with pytest.raises(CustodiumError) as ei:
        mail.call(UPDATE, {"webhook_url": NEW}, key="key-1")
    monkeypatch.setattr(HttpWriteAdapter, "invoke", real)
    for retry in (lambda: mail.resume(ei.value.details["invocation_id"]),
                  lambda: mail.call(UPDATE, {"webhook_url": NEW}, key="key-1")):
        with pytest.raises(CustodiumError) as again:
            retry()
        assert again.value.code == OUTCOME_UNKNOWN and "may have reached" in again.value.message
    assert len(_ProfileServer.posted) == 1 and _column(mail.catalog, "state") == "outcome_unknown"
    _clean(mail.catalog)


def test_a_resume_of_a_call_that_never_left_does_not_send_the_placeholder(mail, monkeypatch):
    # the process ended between the ledger row and the step: nothing but the guard stands between row and target
    with monkeypatch.context() as m:
        m.setattr(mail.gateway, "_drive", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("the process ended")))
        with pytest.raises(RuntimeError):
            mail.call(UPDATE, {"webhook_url": NEW})
    inv_id = _column(mail.catalog, "invocation_id")
    mail.catalog.db.execute("UPDATE invocations SET updated_at='2000-01-01T00:00:00Z'")
    mail.catalog.db.commit()
    with pytest.raises(CustodiumError) as ei:
        mail.resume(inv_id)
    assert ei.value.code == OUTCOME_UNKNOWN and not _ProfileServer.posted
    _clean(mail.catalog)


URL = "made-up-value-that-must-not-stay"


@pytest.mark.parametrize("body", [
    "webhook " + "[" * 16000, "webhook " + "{x " * 40000, "webhook " + "[" * 900 + "1," * 250000,
    "webhook " + '{"a":' * 16000, "webhook " + "[" * 100000])
def test_a_hostile_text_is_stored_or_dropped_in_bounded_time(body):
    start = time.monotonic()
    stored = ledger.ledger_scrub({"body": body})
    ledger.ledger_holds_placeholder({"body": body + " [REDACTED]"})
    assert time.monotonic() - start < 5 and stored["body"] in (body, ledger.LEDGER_UNREAD)


def test_a_text_nested_too_deep_to_walk_is_not_stored():
    body = "[" * 5000 + json.dumps({"webhook_url": URL}) + "]" * 5000
    assert URL not in json.dumps(ledger.ledger_scrub({"body": body}))


def test_an_ordinary_text_with_braces_is_kept():
    body = "the webhook code is `if (a) { b(); }` " * 500
    assert ledger.ledger_scrub({"body": body}) == {"body": body}


def test_a_quoted_row_is_not_a_placeholder_input():
    for quoted in ('{"webhook_url": "[REDACTED]"}', 'see "webhook_url": "[REDACTED]" above'):
        assert not ledger.ledger_holds_placeholder({"body": quoted}, in_text=False)


@pytest.mark.parametrize("stored", [
    json.dumps({"webhook_url": URL}), "see " + json.dumps({"a": {"webhook url": URL}}),
    "webhook " + "[" * 16000])
def test_a_resume_does_not_send_a_text_the_ledger_cut(mail, stored):
    op = mail.catalog.operation("collective-mailbox", "mail.mailbox.update_profile")
    inv = {"invocation_id": str(uuid.uuid4()), "actor": SWE.principal, "idempotency_key": None,
           "request_digest": "x", "state": "running", "steps": [], "request": {
               "kind": "operation", "project_id": "collective-mailbox", "operation_id": op["operation_id"],
               "revision": op["version"], "contract_digest": op["contract_digest"],
               "arguments": {"description": stored}, "v1_request_id": "r", "trace_id": "t"}}
    mail.catalog.ledger_create(inv)
    mail.catalog.ledger_claim(inv["invocation_id"], 1, ("running",), "outcome_unknown")
    with pytest.raises(CustodiumError) as ei:
        mail.gateway.execute(SWE, {"mode": "resume", "invocation_id": inv["invocation_id"]})
    assert ei.value.code == OUTCOME_UNKNOWN and "may have reached" in ei.value.message and not _ProfileServer.posted


def test_the_error_column_holds_no_address(mail):
    inv = {"invocation_id": str(uuid.uuid4()), "actor": SWE.principal, "idempotency_key": None,
           "request_digest": "x", "state": "running", "steps": [], "request": {}}
    mail.catalog.ledger_create(inv)
    mail.catalog.ledger_update(inv["invocation_id"], 1, state="failed", steps=[], error={"details": {"webhook_url": URL}})
    assert URL not in str(tuple(mail.catalog.db.execute("SELECT * FROM invocations").fetchone()))


def test_a_call_may_carry_a_text_that_quotes_a_stored_row(mail):
    quoted = 'the row shows {"webhook_url": "[REDACTED]"}'
    mail.call(UPDATE, {"description": quoted})
    assert _ProfileServer.posted == [{"description": quoted}]


def test_an_error_written_by_a_claim_holds_no_address(mail):
    inv = {"invocation_id": str(uuid.uuid4()), "actor": SWE.principal, "idempotency_key": None,
           "request_digest": "x", "state": "running", "steps": [], "request": {}}
    mail.catalog.ledger_create(inv)
    mail.catalog.ledger_claim(inv["invocation_id"], 1, ("running",), "failed", error={"details": {"webhook_url": URL}})
    row = str(tuple(mail.catalog.db.execute("SELECT * FROM invocations").fetchone()))
    assert URL not in row and STORED in row
