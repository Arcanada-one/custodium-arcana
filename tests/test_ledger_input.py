"""The ledger keeps the arguments and the answer of every started call (DEVIL-Arcana #20405, #20503).

So an input that the operation's card refuses must not start a call, the card of a mailbox operation must not ask for a
secret, and a mailbox profile must not bring the address of a webhook, which can itself be the key to it.
"""
from __future__ import annotations

import copy
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from conftest import ALICE, BOB, project_card
from custodium import adapters
from custodium.adapters import HttpReadAdapter, HttpWriteAdapter
from custodium.catalog import Catalog
from custodium.errors import (
    ARGUMENTS_REQUIRED,
    AUTHZ_DENIED,
    INVALID_ARGUMENTS,
    INVALID_REQUEST,
    UPSTREAM_ERROR,
    CustodiumError,
)
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy, MemorySecrets

ROOT = Path(__file__).resolve().parents[1]
MARK = "made-up-" + "value-that-must-not-stay"


def _request(op, given):
    return {"schema_version": "1", "request_id": "r-1", "operation_id": op["operation_id"],
            "operation_version": op["version"], "contract_digest": op["contract_digest"],
            "context": {"project_id": op["project_id"], "environment": "test", "purpose": "ledger input check"},
            "input": given, "mandate_ref": None, "trace_id": "t-1"}


def _refused(gateway, actor, op, given, **more):
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(actor, {"capability_request": _request(op, given), **more})
    return ei.value


def _rows(catalog):
    return catalog.db.execute("SELECT COUNT(*) FROM invocations").fetchone()[0]


def _whole_database(catalog):
    return "\n".join(catalog.db.iterdump())


@pytest.fixture
def reader(catalog, fixture_adapter, monkeypatch):
    """demo-work:tasks.list and the calls that reached its adapter."""
    calls, real = [], fixture_adapter.invoke
    monkeypatch.setattr(fixture_adapter, "invoke", lambda *a, **k: (calls.append(1), real(*a, **k))[1])
    return catalog.operation("demo-work", "tasks.list"), calls


@pytest.mark.parametrize("given", [
    {"state": "open", "limit": 2, "extra": MARK},
    {"state": MARK, "limit": 2},
    {"state": "open", "limit": MARK},
    {"state": "open", "limit": {"nested": [MARK]}},
])
@pytest.mark.parametrize("key", [None, "key-1"])
def test_a_refused_input_of_a_direct_call_is_not_stored(gateway, catalog, reader, given, key):
    op, calls = reader
    err = _refused(gateway, ALICE, op, given, **({"idempotency_key": key} if key else {}))
    assert err.code == INVALID_ARGUMENTS and MARK not in json.dumps(err.to_dict())
    assert "invocation_id" not in err.details  # nothing was started, so there is nothing to check or resume
    assert _rows(catalog) == 0 and MARK not in _whole_database(catalog) and not calls


def test_a_corrected_call_may_use_the_key_of_the_refused_one(gateway, catalog, reader):
    op, calls = reader
    _refused(gateway, ALICE, op, {"state": "open", "limit": MARK}, idempotency_key="key-1")
    req = {"capability_request": _request(op, {"state": "open", "limit": 2}), "idempotency_key": "key-1"}
    first = gateway.execute(ALICE, req)
    again = gateway.execute(ALICE, req)
    assert first["state"] == "succeeded" and again["invocation_id"] == first["invocation_id"]
    assert _rows(catalog) == 1 and len(calls) == 1


def test_a_missing_argument_is_named_and_not_stored(gateway, catalog, direct_with_required):
    err = _refused(gateway, ALICE, direct_with_required, {})
    assert err.code == ARGUMENTS_REQUIRED and err.details["missing"] == ["title"]
    assert _rows(catalog) == 0


@pytest.fixture
def direct_with_required(catalog):
    card = project_card("demo-work")
    for op in card["operations"]:
        if op["operation_id"] == "tasks.create":
            op["version"], op["exec"]["direct_call"] = "99", True
    catalog.register_project(card)
    return catalog.operation("demo-work", "tasks.create")


def test_a_caller_without_the_right_learns_nothing_about_the_input(gateway, catalog, direct_with_required):
    # the right is asked first: a wrong input must not turn a denial into a description of the schema
    err = _refused(gateway, BOB, direct_with_required, {"wrong": MARK})
    assert err.code == AUTHZ_DENIED and "errors" not in err.details and _rows(catalog) == 0


# ---------------------------------------------------------------- the card
def _mailbox_card():
    return json.loads((ROOT / "deploy/examples/seed/projects/collective-mailbox.json").read_text(encoding="utf-8"))


def _mailbox_operations():
    return {op["operation_id"]: op["exec"] for op in _mailbox_card()["operations"]}


def _names(schema):
    if isinstance(schema, dict):
        yield from schema.get("properties", {})
        for value in schema.values():
            yield from _names(value)
    elif isinstance(schema, list):
        for value in schema:
            yield from _names(value)


def test_update_profile_takes_only_a_description():
    ex = _mailbox_operations()["mail.mailbox.update_profile"]
    assert ex["input_schema"]["additionalProperties"] is False
    assert list(ex["input_schema"]["properties"]) == ["description"]
    assert ex["adapter"]["config"]["body_fields"] == ["description"]


def test_the_output_schemas_name_the_flag_and_not_the_address():
    ops = _mailbox_operations()
    for oid in ("mail.mailbox.whoami", "mail.mailbox.update_profile", "mail.mailbox.list_agents"):
        schema = ops[oid]["output_schema"]
        fields = (schema.get("items") or schema)["properties"]
        assert fields["webhook_set"] == {"type": "boolean"} and "webhook_url" not in fields, oid
        assert ops[oid]["adapter"]["config"]["response_presence"] == {"webhook_url": "webhook_set"}, oid


def test_no_mailbox_operation_takes_a_secret():
    for oid, ex in _mailbox_operations().items():
        taken = {*_names(ex["input_schema"]), *ex["adapter"]["config"].get("body_fields", ())}
        assert not [n for n in taken if any(w in n for w in ("webhook", "secret", "passw", "credential", "auth"))], oid


# ---------------------------------------------------------------- the answer
ADDRESS_PARTS = ("hooks.example", "a-path-that-is-the-key", "a-query-that-is-the-key")
ADDRESS = "https://{}/{}?k={}".format(*ADDRESS_PARTS)
SWE, OTHER = Actor("Arcana-SWE", "arcanada"), Actor("Bot-Brain", "arcanada")
TOKENS = {"arcana-swe": "made-up-" + "token-1", "bot-brain": "made-up-" + "token-2"}


class _ProfileServer(BaseHTTPRequestHandler):
    """A mail server whose profiles hold a webhook address: own profile, own profile after a change, and the listing."""

    address: str | None = ADDRESS

    def _answer(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        swe = {"name": "arcana-swe", "description": "d", "webhook_url": self.address, "created_at": None,
               "last_seen": None, "webhook_signed": False, "webhook_auth_set": False}
        # the reconciliation test calls the adapter without a binding, so without a token
        caller = next((n for n, t in TOKENS.items() if self.headers["Authorization"] == f"Bearer {t}"), "arcana-swe")
        listing = self.command == "GET" and self.path == "/api/agents"
        body = json.dumps([swe, {"name": "bot-brain"}] if listing else swe if caller == "arcana-swe" else {"name": caller}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _answer

    def log_message(self, *a):
        pass


@pytest.fixture
def profiles(tmp_path, monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ProfileServer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    card = _mailbox_card()
    for op in card["operations"]:
        op["exec"]["adapter"]["config"]["base_url"] = f"http://127.0.0.1:{server.server_address[1]}"
    catalog = Catalog(tmp_path / "profiles.db")
    catalog.register_project(card)
    rights = {"projects": {"collective-mailbox": ["read", "write_reversible"]}, "programs": []}
    policy = FilePolicy({"arcanada/Arcana-SWE": rights, "arcanada/Bot-Brain": rights})
    gateway = Gateway(catalog, policy, MemorySecrets({f"mailbox.{n}": t for n, t in TOKENS.items()}),
                      {"http": HttpReadAdapter(), "http_write": HttpWriteAdapter()})

    def call(name, given, actor=SWE):
        return gateway.execute(actor, {"capability_request": _request(catalog.operation("collective-mailbox", name), given)})

    yield call, catalog, monkeypatch
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("address", [ADDRESS, "", None])
@pytest.mark.parametrize(("name", "given"), [
    ("mail.mailbox.whoami", {}),
    ("mail.mailbox.list_agents", {}),
    ("mail.mailbox.update_profile", {"description": "d"}),
])
def test_a_profile_says_only_whether_a_webhook_address_is_set(profiles, name, given, address):
    call, catalog, monkeypatch = profiles
    monkeypatch.setattr(_ProfileServer, "address", address)
    out = call(name, given)
    own = out["result"][0] if isinstance(out["result"], list) else out["result"]
    assert out["state"] == "succeeded" and own["name"] == "arcana-swe"
    assert own["webhook_set"] is bool(address) and "webhook_url" not in own
    assert own["webhook_auth_set"] is False  # the other fields pass as before
    if isinstance(out["result"], list):
        assert out["result"][1] == {"name": "bot-brain"}  # a field the target did not send is not invented
    assert ADDRESS not in json.dumps(out) and ADDRESS not in _whole_database(catalog)


def test_a_listing_by_another_role_holds_no_part_of_the_address(profiles):
    call, catalog, _monkeypatch = profiles
    out = call("mail.mailbox.list_agents", {}, OTHER)
    assert out["state"] == "succeeded" and [a["name"] for a in out["result"]] == ["arcana-swe", "bot-brain"]
    assert out["result"][0]["webhook_set"] is True and "webhook_url" not in out["result"][0]
    rows = catalog.db.execute("SELECT * FROM invocations").fetchall()
    assert len(rows) == 1 and rows[0]["actor"] == "arcanada/Bot-Brain"
    stored = "\n".join(str(v) for v in tuple(rows[0]))
    assert "arcana-swe" in stored and '"webhook_set"' in stored  # the answer is stored, so this looks at the right place
    for part in ADDRESS_PARTS:
        assert part not in json.dumps(out) and part not in stored and part not in _whole_database(catalog)


def test_an_answer_found_by_reconciliation_says_no_more(profiles):
    # the outcome of a write that was unknown is settled by a read; that answer is stored too
    _call, catalog, _monkeypatch = profiles
    op = copy.deepcopy(catalog.operation("collective-mailbox", "mail.mailbox.update_profile"))
    cfg = op["exec"]["adapter"]["config"]
    del cfg["auth"]
    cfg["reconcile"] = {"path_template": "/api/whoami", "match_fields": {"description": "description"}}
    found, record = HttpWriteAdapter().reconcile(op, {"description": "d"}, None)
    assert found is True and record["name"] == "arcana-swe" and record["webhook_set"] is True
    assert "webhook_url" not in record


BAD_MAPS = [None, {}, [], "webhook_url", {"webhook_url": ""}, {"webhook_url": None}, {" webhook_url": "set"},
            {"webhook_url": "webhook_url"}, {"a": "set", "b": "set"}, {"a": "b", "b": "c"}]


def _with_map(card, name, value):
    next(op for op in card["operations"] if op["operation_id"] == name)["exec"]["adapter"]["config"]["response_presence"] = value
    return card


@pytest.mark.parametrize("bad", BAD_MAPS)
def test_a_malformed_presence_map_of_a_write_is_refused_at_registration(tmp_path, bad):
    with pytest.raises(CustodiumError) as ei:
        Catalog(tmp_path / "c.db").register_project(_with_map(_mailbox_card(), "mail.mailbox.update_profile", bad))
    assert ei.value.code == INVALID_REQUEST and "response_presence" in ei.value.message


@pytest.mark.parametrize("bad", BAD_MAPS)
def test_a_malformed_presence_map_of_a_read_stops_the_call_before_any_request(bad):
    # the configuration of a read is checked at each call: nothing is sent, so nothing can come back
    op = next(op for op in _with_map(_mailbox_card(), "mail.mailbox.whoami", bad)["operations"]
              if op["operation_id"] == "mail.mailbox.whoami")
    with pytest.raises(CustodiumError) as ei:
        HttpReadAdapter(client=object()).invoke({**op, "project_id": "collective-mailbox"}, {}, None)
    assert ei.value.code == UPSTREAM_ERROR and "response_presence" in ei.value.message


def test_the_flag_is_set_at_any_depth_and_other_answers_pass_unchanged():
    shape = {"items": [{"webhook_url": "x", "n": 1}, {"n": 2}], "webhook_url": ""}
    assert adapters._presence_only(shape, {"webhook_url": "webhook_set"}) == {
        "items": [{"webhook_set": True, "n": 1}, {"n": 2}], "webhook_set": False}
    assert adapters._presence_only(shape, {}) is shape and shape["webhook_url"] == ""
