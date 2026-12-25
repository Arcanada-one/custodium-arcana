"""exec.ledger_arguments="digest" (card 7dffddb9, first part): the ledger never holds the arguments of such an
operation. Other operations are stored as before."""
from __future__ import annotations

import asyncio
import json
import logging
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conftest import ALICE, project_card
from custodium.adapters import HttpReadAdapter
from custodium.digest import canonical, digest
from custodium.errors import (IDEMPOTENCY_CONFLICT, INVALID_REQUEST, OUTCOME_UNKNOWN, STALE_CONTRACT, UPSTREAM_ERROR,
                              CustodiumError,
                              OutcomeUnknown)
from custodium.gateway import Gateway
from custodium.ports import FilePolicy, MemorySecrets

CANARY = "CANARYwal7f3"


class Target(BaseHTTPRequestHandler):
    status = 200
    seen: list = []

    def do_POST(self):  # noqa: N802
        Target.seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        body = b'{"n": 1}'
        self.send_response(Target.status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def secrets():
    return MemorySecrets({})


@pytest.fixture
def target():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Target.status, Target.seen = 200, []
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def _card(port, flag=True, timeout=2):
    schema = {"type": "object", "additionalProperties": False, "required": ["task_text"],
              "properties": {"task_text": {"type": "string", "maxLength": 40000}}}
    out = {"type": "object", "additionalProperties": False, "required": ["n"], "properties": {"n": {"type": "integer"}}}
    ex = {"risk_class": "read", "idempotency": "read_only", "direct_call": True, "input_schema": schema,
          "output_schema": out, "adapter": {"kind": "http", "config": {
              "base_url": f"http://127.0.0.1:{port}", "method": "POST", "path": "/v1/x", "body_fields": ["task_text"],
              "timeout_s": timeout}}}
    if flag:
        ex["ledger_arguments"] = "digest"
    return {"schema_version": "custodium.project/1", "namespace": "arcanada", "project_id": "kbx", "title": "t",
            "purpose": "p", "owner_route": "arcanada:x", "operations": [
                {"operation_id": "x.read", "version": "1", "doc": {"title": "t", "purpose": "p"}, "exec": ex}]}


def _gateway(catalog, secrets, card):
    catalog.register_project(card)
    policy = FilePolicy.from_dict({"actors": {ALICE.principal: {"projects": {"kbx": ["read"]}}}}) \
        if hasattr(FilePolicy, "from_dict") else FilePolicy({ALICE.principal: {"projects": {"kbx": ["read"]}}})
    return Gateway(catalog=catalog, policy=policy, adapters={"http": HttpReadAdapter()}, secrets=secrets)


def _request(catalog, text, key=None):
    op = catalog.operation("kbx", "x.read")
    req = {"capability_request": {
        "schema_version": "1", "request_id": "r", "operation_id": "x.read", "operation_version": "1",
        "contract_digest": op["contract_digest"], "trace_id": "t", "mandate_ref": None, "input": {"task_text": text},
        "context": {"project_id": "kbx", "environment": "test", "purpose": "canary"}}}
    if key:
        req["idempotency_key"] = key
    return req


def _nowhere(catalog, tmp_path, said):
    """No table, no database file, no -wal file, no log line, no error."""
    assert CANARY not in "\n".join(catalog.db.iterdump())
    files = sorted(p for p in tmp_path.iterdir() if p.name.startswith("catalog.db"))
    assert any(p.name.endswith("-wal") for p in files), "no -wal file: the search of it would prove nothing"
    for p in files:
        assert CANARY.encode() not in p.read_bytes(), p.name
    catalog.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    for p in sorted(tmp_path.glob("catalog.db*")):
        assert CANARY.encode() not in p.read_bytes(), p.name
    assert CANARY not in said


def _closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.parametrize("case", ["200", "400", "503", "closed", "silent"])
def test_canary_stands_nowhere(catalog, secrets, target, tmp_path, caplog, capfd, case):
    caplog.set_level(logging.DEBUG)
    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    silent.listen(1)
    port = {"closed": _closed_port(), "silent": silent.getsockname()[1]}.get(case, target)
    Target.status = int(case) if case.isdigit() else 200
    gateway = _gateway(catalog, secrets, _card(port, timeout=0.3))
    said = []
    for key in (None, "k-1", "k-1"):  # the second k-1 is a replay
        try:
            said.append(json.dumps(gateway.execute(ALICE, _request(catalog, CANARY + " text", key))))
        except CustodiumError as exc:
            said.append(json.dumps(exc.to_dict()) + str(exc))
    silent.close()
    if case == "200":
        assert Target.seen and Target.seen[0] == {"task_text": CANARY + " text"}, "the target must get the text"
    out, err = capfd.readouterr()
    _nowhere(catalog, tmp_path, " ".join(said) + caplog.text + out + err)


def test_refused_input_does_not_echo_it(catalog, secrets, target, tmp_path, caplog):
    gateway = _gateway(catalog, secrets, _card(target))
    said = []
    bad = [_request(catalog, CANARY * 4000), _request(catalog, "x"), _request(catalog, "x")]
    bad[1]["capability_request"]["input"] = CANARY
    bad[2]["capability_request"]["input"] = {"task_text": [CANARY]}
    for req in bad:
        with pytest.raises(CustodiumError) as ei:
            gateway.execute(ALICE, req)
        said.append(json.dumps(ei.value.to_dict()) + str(ei.value))
    assert CANARY not in " ".join(said) + caplog.text
    assert CANARY not in "\n".join(catalog.db.iterdump())


def test_row_holds_digest_and_length_and_replay_is_as_before(catalog, secrets, target):
    gateway = _gateway(catalog, secrets, _card(target))
    args = {"task_text": CANARY}
    first = gateway.execute(ALICE, _request(catalog, CANARY, "k-2"))
    row = catalog.ledger_by_key(ALICE.principal, "k-2")
    assert "arguments" not in row["request"]
    assert (row["request"]["arguments_digest"], row["request"]["arguments_bytes"]) == (digest(args), len(canonical(args)))
    again = gateway.execute(ALICE, _request(catalog, CANARY, "k-2"))
    status = gateway.execute(ALICE, {"mode": "status", "invocation_id": first["invocation_id"]})
    assert again["replayed"] and again["result"] == first["result"] == {"n": 1} and len(Target.seen) == 1
    assert first["arguments_digest"] == again["arguments_digest"] == status["arguments_digest"] == digest(args)
    assert first["request"] == again["request"] == status["request"]
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(ALICE, _request(catalog, "another", "k-2"))
    assert ei.value.code == IDEMPOTENCY_CONFLICT


def test_an_unclear_call_is_never_sent_again(catalog, secrets, target, monkeypatch, tmp_path):
    gateway = _gateway(catalog, secrets, _card(target))

    def lost(*args):
        raise OutcomeUnknown(CANARY)

    monkeypatch.setattr(gateway.adapters["http"], "invoke", lost)
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(ALICE, _request(catalog, CANARY, "k-3"))
    assert ei.value.code == OUTCOME_UNKNOWN
    monkeypatch.undo()
    for req in ({"mode": "resume", "invocation_id": ei.value.details["invocation_id"]},
                _request(catalog, CANARY, "k-3")):
        with pytest.raises(CustodiumError) as again:
            gateway.execute(ALICE, req)
        assert again.value.code == OUTCOME_UNKNOWN and CANARY not in str(again.value.to_dict())
    assert Target.seen == []
    assert CANARY not in "\n".join(catalog.db.iterdump())
    out = gateway.execute(ALICE, {"mode": "cancel", "invocation_id": ei.value.details["invocation_id"]})
    assert out["state"] == "cancelled" and out["arguments_digest"] == digest({"task_text": CANARY})


def test_without_the_flag_nothing_changes(catalog, secrets, target):
    gateway = _gateway(catalog, secrets, _card(target, flag=False))
    gateway.execute(ALICE, _request(catalog, CANARY, "k-4"))
    assert catalog.ledger_by_key(ALICE.principal, "k-4")["request"]["arguments"] == {"task_text": CANARY}


@pytest.mark.parametrize("value,direct", [("full", True), ("digest", False)])
def test_the_flag_is_checked_at_publication(catalog, secrets, value, direct):
    card = _card(1)
    card["operations"][0]["exec"].update(ledger_arguments=value, direct_call=direct)
    with pytest.raises(CustodiumError) as ei:
        catalog.register_project(card)
    assert ei.value.code == INVALID_REQUEST


def test_a_stored_error_keeps_no_text_of_the_adapter(catalog, secrets, target, monkeypatch):
    """No adapter of today quotes the input in its error; one of tomorrow that does must not reach the ledger."""
    gateway = _gateway(catalog, secrets, _card(target))

    def quotes(*args):
        raise CustodiumError(UPSTREAM_ERROR, f"target said: {CANARY}", status=422, body=CANARY)

    monkeypatch.setattr(gateway.adapters["http"], "invoke", quotes)
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(ALICE, _request(catalog, CANARY, "k-5"))
    assert ei.value.code == UPSTREAM_ERROR
    assert CANARY not in "\n".join(catalog.db.iterdump())
    stored = catalog.ledger_by_key(ALICE.principal, "k-5")["error"]
    assert stored == {"code": UPSTREAM_ERROR, "message": "the error text of this operation is not kept",
                      "details": {"status": 422}}


def test_a_program_cannot_call_such_an_operation(catalog, gateway):
    """A program's arguments are stored while it runs, so the text would be kept."""
    card = project_card("demo-work")
    op = next(o for o in card["operations"] if o["operation_id"] == "tasks.list")
    op["exec"].update(ledger_arguments="digest", direct_call=True)
    op["version"] = "2"
    catalog.register_project(card)
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(ALICE, {"program_id": "items.titles", "arguments": {"project_id": "demo-work", "state": "open",
                                                                             "limit": 2}})
    assert ei.value.code == INVALID_REQUEST and "direct call" in str(ei.value)


def test_first_answer_and_replay_show_one_digest_when_the_text_names_a_webhook(catalog, secrets, target):
    gateway = _gateway(catalog, secrets, _card(target))
    text = 'Set {"webhook_secret": "abc"} in the config of the job'
    first = gateway.execute(ALICE, _request(catalog, text, "w-1"))
    again = gateway.execute(ALICE, _request(catalog, text, "w-1"))
    assert first["arguments_digest"] == again["arguments_digest"] == digest({"task_text": text})


def test_republished_without_the_flag_between_check_and_store(catalog, secrets, target, monkeypatch):
    gateway = _gateway(catalog, secrets, _card(target))
    real = gateway._start

    def start(actor, request, key, **kw):
        card = _card(target, flag=False)
        card["operations"][0]["version"] = "2"
        catalog.register_project(card)
        return real(actor, request, key, **kw)

    monkeypatch.setattr(gateway, "_start", start)
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(ALICE, _request(catalog, CANARY, "r-1"))
    assert ei.value.code == STALE_CONTRACT
    assert CANARY not in "\n".join(catalog.db.iterdump())
