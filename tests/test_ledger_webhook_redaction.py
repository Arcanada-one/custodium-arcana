"""Custodium ledger must not keep webhook values. Place in tests/. No socket: httpx.MockTransport."""
import json
import uuid
from pathlib import Path

import httpx
import pytest

from custodium.adapters import HTTP_WRITE_ADAPTER_KIND, HttpReadAdapter, HttpWriteAdapter
from custodium.catalog import Catalog
from custodium.errors import OUTCOME_UNKNOWN, CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy
from test_ledger_webhook_paths import old_card

CARD = Path(__file__).resolve().parents[1] / "deploy/examples/seed/projects/collective-mailbox.json"
PAX = Actor("pax-arcana", "knowledge-collective")
ARGS = {"webhook_url": "https://example.invalid/SENTINEL-URL", "webhook_secret": "SENTINEL-SECRET-0123456789",
        "webhook_auth_header": "SENTINEL-HEADER", "webhook_auth_value": "SENTINEL-VALUE"}


class Secrets:
    def resolve(self, ref):
        return "synthetic-token"


def build(tmp_path, sent, card=None):
    def handler(req):
        if req.method == "POST":
            sent.append(json.loads(req.content))
        return httpx.Response(200, json={"name": PAX.actor_id, "webhook_url": ARGS["webhook_url"]})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cat = Catalog(tmp_path / "c.db")
    cat.register_project(card or old_card())
    policy = FilePolicy({PAX.principal: {"projects": {"collective-mailbox": ["read", "write_reversible"]}}})
    gw = Gateway(cat, policy, Secrets(),
                 {"http": HttpReadAdapter(client), HTTP_WRITE_ADAPTER_KIND: HttpWriteAdapter(client)})
    return gw, cat


def call(gw, cat, op_id, inp):
    op = cat.operation("collective-mailbox", op_id)
    return gw.execute(PAX, {"capability_request": {
        "schema_version": "1", "request_id": "r-" + op_id, "operation_id": op_id,
        "operation_version": op["version"], "contract_digest": op["contract_digest"],
        "context": {"project_id": "collective-mailbox", "environment": "test", "purpose": op_id},
        "input": inp, "mandate_ref": None, "trace_id": "t", "idempotency_key": "k-" + op_id}})


def test_the_shipped_card_releases_a_flag_and_takes_no_webhook_field(tmp_path):
    """A1, A3: DEVIL-Arcana's first test changed for the new card."""
    sent = []
    gw, cat = build(tmp_path, sent, json.loads(CARD.read_text(encoding="utf-8")))
    for op_id, inp in (("mail.mailbox.update_profile", {"description": "d"}), ("mail.mailbox.whoami", {})):
        out = call(gw, cat, op_id, inp)
        assert out["state"] == "succeeded" and out["result"]["webhook_set"] is True
        assert "SENTINEL" not in json.dumps(out)
    with pytest.raises(CustodiumError):
        call(gw, cat, "mail.mailbox.update_profile", ARGS)
    assert sent == [{"description": "d"}]
    assert "SENTINEL" not in "\n".join(cat.db.iterdump())


def test_ledger_row_holds_no_webhook_value(tmp_path):
    """A card that still takes the fields and releases the address (a host overlay that lags the code)."""
    sent = []
    gw, cat = build(tmp_path, sent)
    for op_id, inp in (("mail.mailbox.update_profile", ARGS), ("mail.mailbox.whoami", {})):
        out = call(gw, cat, op_id, inp)
        assert out["state"] == "succeeded"
        assert out["result"]["webhook_url"] == ARGS["webhook_url"]  # the live caller still gets it
    assert sent == [ARGS]  # the mail server still gets the real values
    rows = cat.db.execute("SELECT * FROM invocations").fetchall()
    leaked = sorted({k for r in rows for k in r.keys() if "SENTINEL" in str(r[k])})
    assert len(rows) == 2 and leaked == [], f"columns holding webhook values: {leaked}"
    for (table,) in cat.db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        for row in cat.db.execute(f'SELECT * FROM "{table}"').fetchall():
            assert "SENTINEL-URL" not in str(tuple(row)) or table in ("operation_revisions", "interfaces", "projects"), table


def test_resume_without_a_stored_step_sends_nothing(tmp_path):
    sent = []
    gw, cat = build(tmp_path, sent)
    op = cat.operation("collective-mailbox", "mail.mailbox.update_profile")
    inv = {"invocation_id": str(uuid.uuid4()), "actor": PAX.principal, "idempotency_key": None, "request_digest": "x",
           "state": "running", "steps": [], "request": {"kind": "operation", "project_id": "collective-mailbox",
           "operation_id": op["operation_id"], "revision": op["version"], "contract_digest": op["contract_digest"],
           "arguments": dict(ARGS), "v1_request_id": "r", "trace_id": "t"}}
    cat.ledger_create(inv)  # the process died before the first step was written
    cat.ledger_claim(inv["invocation_id"], 1, ("running",), "outcome_unknown")
    with pytest.raises(CustodiumError):
        gw.execute(PAX, {"mode": "resume", "invocation_id": inv["invocation_id"]})
    assert sent == []


def test_retry_after_lost_answer_sends_no_placeholder(tmp_path):
    sent = []
    gw, cat = build(tmp_path, sent)
    gw.adapters[HTTP_WRITE_ADAPTER_KIND] = HttpWriteAdapter(httpx.Client(transport=httpx.MockTransport(
        lambda req: (sent.append(json.loads(req.content)) if req.method == "POST" else None) or httpx.Response(
            503 if req.method == "POST" else 200, json={"name": PAX.actor_id}))))
    codes = []
    for _ in range(2):  # the same request and idempotency key twice
        with pytest.raises(CustodiumError) as err:
            call(gw, cat, "mail.mailbox.update_profile", ARGS)
        codes.append(err.value.code)
    print("codes", codes, "posts", len(sent))
    assert codes == [OUTCOME_UNKNOWN, OUTCOME_UNKNOWN]
    assert sent and all(body == ARGS for body in sent)  # never the placeholder


def test_string_held_and_nested_values_are_scrubbed():
    from custodium.catalog import ledger_holds_placeholder, ledger_scrub
    url = "SENTINEL-URL"
    held = json.dumps({"a": json.dumps({"webhook_url": url})})
    for value in ({"content": [{"text": held}]}, {"text": 'x {"webhook_url": "%s"} y' % url},
                  {"webhook_auth_value": {"v": url}}, {"webhook_urls": [url]}):
        out = ledger_scrub(value)
        assert url not in json.dumps(out) and ledger_holds_placeholder(out), value
    same = {"text": '{"webhook_url": "", "n": 1e5}', "webhook_set": True, "webhook_retries": 3, "note": "webhook {"}
    assert ledger_scrub(same) == same
    assert not ledger_holds_placeholder({"body": "the webhook value shows [REDACTED] now"})
