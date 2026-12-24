"""Nesting depth: the walks the ledger change added never raise, no answer is lost, and a resume still sees every
stored marker. MockTransport and a temporary catalog; no socket."""
from __future__ import annotations

import json
import uuid
from pathlib import Path

import httpx
import pytest

from custodium import catalog as ledger
from custodium.adapters import (HTTP_WRITE_ADAPTER_KIND, HttpReadAdapter, HttpWriteAdapter, _presence_only,
                                caller_binding)
from custodium.catalog import Catalog
from custodium.errors import OUTCOME_UNKNOWN, CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy

CARD = Path(__file__).resolve().parents[1] / "deploy/examples/seed/projects/collective-mailbox.json"
SWE = Actor("Arcana-SWE", "arcanada")
ADDRESS = "made-up-" + "address-that-must-not-stay"
DEPTHS = (600, 1500, 5000)  # main accepts each of them; json.loads stops near 10,000 on Python 3.12


def text(depth):
    return '{"a":' * depth + json.dumps({"webhook_url": ADDRESS}) + "}" * depth


def deep(depth, leaf):
    for _ in range(depth):
        leaf = {"a": leaf}
    return leaf


def bottom(value):
    while isinstance(value, dict) and "a" in value:
        value = value["a"]
    return value


class Mail:
    def __init__(self, tmp_path):
        self.meta, self.body, self.sent = "{}", "hello", []

        class Secrets:
            def resolve(self, ref):
                return "made-up-" + "token"

        def handler(req):
            if req.url.path == "/api/whoami":
                return httpx.Response(200, json={"name": "arcana-swe"})
            self.sent.append(req.method)
            one = ('{"id":1,"channel":"c","from_agent":"arcana-swe","kind":"note","created_at":"t","body":%s,'
                   '"metadata":%s}' % (json.dumps(self.body), self.meta))
            if req.url.path == "/api/messages/unread":
                one = '{"agent":"arcana-swe","count":1,"messages":[%s]}' % one
            return httpx.Response(200, content=one.encode(), headers={"Content-Type": "application/json"})

        client = httpx.Client(transport=httpx.MockTransport(handler))
        self.catalog = Catalog(tmp_path / "c.db")
        self.catalog.register_project(json.loads(CARD.read_text(encoding="utf-8")))
        rights = {"arcanada/Arcana-SWE": {"projects": {"collective-mailbox": ["read", "write_reversible"]}}}
        self.gateway = Gateway(self.catalog, FilePolicy(rights), Secrets(),
                               {"http": HttpReadAdapter(client), HTTP_WRITE_ADAPTER_KIND: HttpWriteAdapter(client)})

    def operation(self, name):
        return self.catalog.operation("collective-mailbox", name)

    def call(self, name, given):
        op = self.operation(name)
        return self.gateway.execute(SWE, {"capability_request": {
            "schema_version": "1", "request_id": "r-1", "operation_id": name, "operation_version": op["version"],
            "contract_digest": op["contract_digest"], "mandate_ref": None, "trace_id": "t-1", "input": given,
            "context": {"project_id": "collective-mailbox", "environment": "test", "purpose": "depth"}}})

    def row(self, column):
        return self.catalog.db.execute(f"SELECT {column} FROM invocations").fetchone()[0]

    def unfinished(self, arguments, steps=()):
        op = self.operation("mail.mailbox.send_message")
        inv = {"invocation_id": str(uuid.uuid4()), "actor": SWE.principal, "idempotency_key": None,
               "request_digest": "x", "state": "running", "steps": list(steps), "request": {
                   "kind": "operation", "project_id": "collective-mailbox", "operation_id": op["operation_id"],
                   "revision": op["version"], "contract_digest": op["contract_digest"], "arguments": arguments,
                   "v1_request_id": "r", "trace_id": "t"}}
        self.catalog.ledger_create(inv)
        self.catalog.ledger_claim(inv["invocation_id"], 1, ("running",), "outcome_unknown")
        return inv["invocation_id"]

    def assert_resume_refused(self, invocation_id):
        with pytest.raises(CustodiumError) as err:
            self.gateway.execute(SWE, {"mode": "resume", "invocation_id": invocation_id})
        assert err.value.code == OUTCOME_UNKNOWN and "may have reached" in err.value.message and self.sent == []


@pytest.fixture
def mail(tmp_path):
    return Mail(tmp_path)


@pytest.mark.parametrize("depth", (600, 900))  # deeper raises on main too, see the next test
def test_a_deep_input_object_is_sent_and_stored_clean(mail, depth):
    out = mail.call("mail.mailbox.send_message", {"body": "b", "metadata": deep(depth, {"webhook_url": ADDRESS})})
    assert out["state"] == "succeeded" and mail.sent == ["POST"] and mail.row("state") == "succeeded"
    assert ADDRESS not in mail.row("request") and ledger.LEDGER_REDACTED in mail.row("request")


def test_an_input_object_that_main_cannot_take_still_sends_nothing_and_leaves_no_row(mail):
    with pytest.raises(RecursionError):  # main raises in role_switch.redact_role_key, before this change's code
        mail.call("mail.mailbox.send_message", {"body": "b", "metadata": deep(5000, {"webhook_url": ADDRESS})})
    assert mail.sent == [] and mail.row("count(*)") == 0


@pytest.mark.parametrize("depth", DEPTHS + (20000,))
def test_a_deep_input_text_is_sent_and_stored_clean(mail, depth):
    out = mail.call("mail.mailbox.send_message", {"body": text(depth)})
    assert out["state"] == "succeeded" and mail.sent == ["POST"] and ADDRESS not in mail.row("request")


@pytest.mark.parametrize("depth", DEPTHS)
@pytest.mark.parametrize("name", ["mail.mailbox.get_message", "mail.mailbox.read_new"])
@pytest.mark.parametrize("where", ["object", "text"])
def test_a_deep_answer_reaches_the_caller_and_is_stored_clean(mail, depth, name, where):
    mail.meta, mail.body = (text(depth), "hello") if where == "object" else ("{}", text(depth))
    out = mail.call(name, {"message_id": 1} if name.endswith("get_message") else {})
    message = out["result"] if name.endswith("get_message") else out["result"]["messages"][0]
    got = bottom(message["metadata"]) if where == "object" else bottom(json.loads(message["body"]))
    assert out["state"] == "succeeded" and got == {"webhook_url": ADDRESS} and mail.row("state") == "succeeded"
    assert ADDRESS not in mail.row("steps") and ADDRESS not in mail.row("result")


def test_the_walks_have_no_depth_limit_of_their_own():
    value = deep(100_000, {"webhook_url": ADDRESS})
    stored = ledger.ledger_scrub(value)
    assert bottom(stored) == {"webhook_url": ledger.LEDGER_REDACTED} and ledger.ledger_holds_placeholder(stored)
    assert bottom(value) == {"webhook_url": ADDRESS} and not ledger.ledger_holds_placeholder(value)
    flagged = _presence_only(deep(100_000, {"webhook_url": ADDRESS}), {"webhook_url": "webhook_set"})
    assert bottom(flagged) == {"webhook_set": True}


def test_the_copy_keeps_order_and_leaves_other_values():
    value = {"b": [1, {"z": None, "webhook_url": "", "a": True}], "a": "x", "webhook_n": 3}
    assert json.dumps(ledger.ledger_scrub(value)) == json.dumps(value)
    flagged = _presence_only([{"b": 1, "webhook_url": "u", "a": [{}]}], {"webhook_url": "webhook_set"})
    assert json.dumps(flagged) == '[{"b": 1, "a": [{}], "webhook_set": true}]'


DEAR = "webhook " + "[" * 16000  # too costly to search: stored as the "not read" marker


@pytest.mark.parametrize("arguments", [
    {"body": "b", "metadata": deep(5000, {"webhook_url": ADDRESS})},
    {"body": text(5000)},
    {"body": DEAR},
    {"body": "b", "metadata": deep(5000, {"note": DEAR})},
    {"body": json.dumps({"content": DEAR})},
    {"body": json.dumps(json.dumps({"content": DEAR}))},
    {"body": "see " + json.dumps({"content": DEAR}) + " above"},
    {"body": json.dumps({"a": json.dumps({"webhook_url": ADDRESS})})},
], ids=["object", "text", "unread", "unread-deep", "unread-held", "unread-held-twice", "unread-in-prose", "held"])
def test_a_resume_sees_every_marker_the_ledger_stored(mail, arguments):
    invocation_id = mail.unfinished(arguments)
    stored = mail.row("request")
    assert ADDRESS not in stored and "[" * 100 not in stored
    mail.assert_resume_refused(invocation_id)


def test_a_stored_text_that_cannot_be_searched_counts_as_a_marker():
    assert ledger.ledger_holds_placeholder('webhook "[REDACTED]" ' + "[" * 64000)


@pytest.mark.parametrize("field", ["_result", "_arguments", "other"])
def test_a_resume_sees_a_marker_anywhere_in_a_step(mail, field):
    step = {"call_key": "k", "state": "succeeded", "project_id": "collective-mailbox",
            "operation_id": "mail.mailbox.send_message", "risk_class": "write_reversible",
            "_binding": caller_binding(mail.operation("mail.mailbox.send_message"), SWE)["fingerprint"],
            field: deep(1500, {"webhook_url": ledger.LEDGER_REDACTED})}
    mail.assert_resume_refused(mail.unfinished({"body": "b"}, [step]))
