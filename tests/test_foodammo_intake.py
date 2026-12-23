"""Paired benign-control & attack tests for custodium/foodammo_intake.py (FA-SWE #16155 / #16199)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from custodium.adapters import HttpReadAdapter, HttpWriteAdapter
from custodium.catalog import Catalog
from custodium.errors import AUTHZ_DENIED, INVALID_REQUEST, STALE_CONTRACT, CustodiumError
from custodium.foodammo_intake import (
    FOODAMMO_LIST_CAP,
    FOODAMMO_PRINCIPAL,
    FOODAMMO_SEND_CAP,
    build_foodammo_intake_operations,
    validate_zero_pii_envelope,
)
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy, MemorySecrets

# Made-up value, joined at run time: a scanner reads the source and must not find a credential-shaped literal here.
MAILBOX_VALUE = "mbx_foodammo_" + "test_secret"


def _valid_envelope() -> str:
    return json.dumps({
        "receipt_reference": "FA-0123456789ABCDEFGHJKMNPQRS",
        "locale": "en",
        "created_at": "2026-12-20T12:00:00Z",
        "expires_at": "2027-01-19T12:00:00Z",
    }, separators=(",", ":"))


def test_envelope_validator_paired_attack_and_benign_cases() -> None:
    # Benign control
    ok = validate_zero_pii_envelope(_valid_envelope())
    assert ok["locale"] == "en"

    # Negative attack cases (PII field, bad ref, bad locale, bad ts, expires <= created, >512 B, bad json, non-string)
    bad_payloads = [
        "not-json",
        "[]",
        "x" * 513,
        json.dumps({"receipt_reference": "FA-0123456789ABCDEFGHJKMNPQRS", "locale": "en", "created_at": "2026-12-20T12:00:00Z", "expires_at": "2027-01-19T12:00:00Z", "email": "pii@example.invalid"}),
        json.dumps({"receipt_reference": "FA-0123456789ABCDEFGHJKMNPQRS", "locale": 123, "created_at": "2026-12-20T12:00:00Z", "expires_at": "2027-01-19T12:00:00Z"}),
        json.dumps({"receipt_reference": "BAD-REF", "locale": "en", "created_at": "2026-12-20T12:00:00Z", "expires_at": "2027-01-19T12:00:00Z"}),
        json.dumps({"receipt_reference": "FA-0123456789ABCDEFGHJKMNPQRS", "locale": "fr", "created_at": "2026-12-20T12:00:00Z", "expires_at": "2027-01-19T12:00:00Z"}),
        json.dumps({"receipt_reference": "FA-0123456789ABCDEFGHJKMNPQRS", "locale": "en", "created_at": "2026-12-20 12:00:00", "expires_at": "2027-01-19T12:00:00Z"}),
        json.dumps({"receipt_reference": "FA-0123456789ABCDEFGHJKMNPQRS", "locale": "en", "created_at": "2026-12-20T12:00:00Z", "expires_at": "2026-12-20T12:00:00Z"}),
    ]
    for payload in bad_payloads:
        with pytest.raises(ValueError):
            validate_zero_pii_envelope(payload)
    # Kill L33 (valid 4-field JSON > 512 bytes via whitespace padding)
    with pytest.raises(ValueError, match="<= 512 bytes"):
        validate_zero_pii_envelope(" " * 400 + _valid_envelope())
    # Kill L41 (non-string value in receipt_reference -> must raise ValueError, not TypeError)
    with pytest.raises(ValueError, match="must be strings"):
        validate_zero_pii_envelope(json.dumps({"receipt_reference": 123, "locale": "en", "created_at": "2026-12-20T12:00:00Z", "expires_at": "2027-01-19T12:00:00Z"}))
    # Kill L47 (exact UTC regex message)
    with pytest.raises(ValueError, match="must be UTC"):
        validate_zero_pii_envelope(json.dumps({"receipt_reference": "FA-0123456789ABCDEFGHJKMNPQRS", "locale": "en", "created_at": "2026-12-20 12:00:00", "expires_at": "2027-01-19T12:00:00Z"}))



def test_foodammo_intake_gateway_fixed_body_fixed_query_capabilities_and_stale_contract(tmp_path: Path) -> None:
    captured_requests: list[dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/whoami":
            assert request.headers.get("Authorization") == "Bearer " + MAILBOX_VALUE
            return httpx.Response(200, json={"name": "foodammo-site-intake"})
        if request.method == "POST" and request.url.path == "/api/messages":
            body = json.loads(request.content.decode("utf-8"))
            captured_requests.append({"method": "POST", "body": body, "idem": request.headers.get("X-Idempotency-Key")})
            return httpx.Response(200, json={
                "id": 9001,
                "channel": body["channel"],
                "from_agent": "foodammo-site-intake",
                "to_agent": body["to_agent"],
                "kind": body["kind"],
                "body": body["body"],
                "created_at": "2026-12-20T12:00:01Z",
            })
        if request.method == "GET" and request.url.path == "/api/messages":
            captured_requests.append({"method": "GET", "params": dict(request.url.params)})
            return httpx.Response(200, json=[{
                "id": 9001,
                "channel": "general",
                "from_agent": "foodammo-site-intake",
                "to_agent": "fa-brain",
                "kind": "message",
                "body": _valid_envelope(),
                "created_at": "2026-12-20T12:00:01Z",
            }])
        return httpx.Response(404, json={"error": "not found"})

    client = httpx.Client(transport=httpx.MockTransport(_handler))
    cat = Catalog(tmp_path / "cat.db")
    ops = build_foodammo_intake_operations(base_url="https://mailbox.example.invalid")
    cat.register_project({
        "schema_version": "custodium.project/1",
        "project_id": "collective-mailbox",
        "namespace": "arcanada",
        "title": "Collective Mailbox",
        "purpose": "Foodammo intake test",
        "operations": ops,
    })

    pol_path = tmp_path / "policy.json"
    pol_path.write_text(json.dumps({
        "enforce_capabilities": True,
        "actors": {
            FOODAMMO_PRINCIPAL: {
                "projects": {"collective-mailbox": ["read", "write_reversible"]},
                "capabilities": [FOODAMMO_SEND_CAP, FOODAMMO_LIST_CAP],
            },
            "foodammo/unprivileged": {
                "projects": {"collective-mailbox": ["read", "write_reversible"]},
                "capabilities": [],
            },
        },
    }), encoding="utf-8")
    policy = FilePolicy.load(pol_path)
    gw = Gateway(
        cat,
        policy,
        MemorySecrets({"mailbox.foodammo_site_intake": MAILBOX_VALUE}),
        {"http": HttpReadAdapter(client=client), "http_write": HttpWriteAdapter(client=client)},
    )
    actor = Actor("site-intake", "foodammo")
    unpriv = Actor("unprivileged", "foodammo")

    # 1. Benign send control: fixed_body pins to_agent=fa-brain, channel=general, kind=message & forwards X-Idempotency-Key
    desc_send = gw.describe(actor, "collective-mailbox:mail.mailbox.foodammo_intake_send")["object"]
    res_send = gw.execute(actor, {
        "capability_request": {
            "schema_version": "1",
            "request_id": "req-fa-1",
            "operation_id": "mail.mailbox.foodammo_intake_send",
            "operation_version": desc_send["revision"],
            "contract_digest": desc_send["contract_digest"],
            "context": {"project_id": "collective-mailbox", "environment": "production", "purpose": "intake"},
            "input": {"body": _valid_envelope()},
            "mandate_ref": None,
            "trace_id": "trace-fa-1",
        },
        "idempotency_key": "foodammo-intake:FA-0123456789ABCDEFGHJKMNPQRS",
    })
    assert res_send["state"] == "succeeded"
    assert res_send["result"]["to_agent"] == "fa-brain"
    assert captured_requests[-1]["body"]["to_agent"] == "fa-brain"
    assert captured_requests[-1]["body"]["channel"] == "general"
    assert captured_requests[-1]["body"]["kind"] == "message"
    assert captured_requests[-1]["idem"] is not None

    # 2. Attack: attempting to override to_agent or from_agent fails closed (additionalProperties=False -> INVALID_REQUEST)
    before = len(captured_requests)
    with pytest.raises(CustodiumError) as e_spoof:
        gw.execute(actor, {
            "capability_request": {
                "schema_version": "1",
                "request_id": "req-fa-spoof",
                "operation_id": "mail.mailbox.foodammo_intake_send",
                "operation_version": desc_send["revision"],
                "contract_digest": desc_send["contract_digest"],
                "context": {"project_id": "collective-mailbox", "environment": "production", "purpose": "spoof"},
                "input": {"body": _valid_envelope(), "to_agent": "deus-arcana"},
                "mandate_ref": None,
                "trace_id": "trace-fa-spoof",
            },
        })
    assert e_spoof.value.code == "INVALID_ARGUMENTS"
    assert len(captured_requests) == before

    # 3. Attack: missing capability fails closed AUTHZ_DENIED (0 upstream calls)
    with pytest.raises(CustodiumError) as e_cap:
        gw.execute(unpriv, {
            "capability_request": {
                "schema_version": "1",
                "request_id": "req-fa-unpriv",
                "operation_id": "mail.mailbox.foodammo_intake_send",
                "operation_version": desc_send["revision"],
                "contract_digest": desc_send["contract_digest"],
                "context": {"project_id": "collective-mailbox", "environment": "production", "purpose": "unpriv"},
                "input": {"body": _valid_envelope()},
                "mandate_ref": None,
                "trace_id": "trace-fa-unpriv",
            },
        })
    assert e_cap.value.code == AUTHZ_DENIED
    assert len(captured_requests) == before

    # 4. Attack: stale contract_digest fails closed STALE_CONTRACT (0 upstream calls)
    with pytest.raises(CustodiumError) as e_stale:
        gw.execute(actor, {
            "capability_request": {
                "schema_version": "1",
                "request_id": "req-fa-stale",
                "operation_id": "mail.mailbox.foodammo_intake_send",
                "operation_version": desc_send["revision"],
                "contract_digest": "sha256:" + "0" * 64,
                "context": {"project_id": "collective-mailbox", "environment": "production", "purpose": "stale"},
                "input": {"body": _valid_envelope()},
                "mandate_ref": None,
                "trace_id": "trace-fa-stale",
            },
        })
    assert e_stale.value.code == STALE_CONTRACT
    assert len(captured_requests) == before

    # 5. Benign list_sent control: fixed_query pins sent=true & with_agent=fa-brain and passes before_id + limit
    desc_list = gw.describe(actor, "collective-mailbox:mail.mailbox.foodammo_intake_list_sent")["object"]
    res_list = gw.execute(actor, {
        "capability_request": {
            "schema_version": "1",
            "request_id": "req-fa-list",
            "operation_id": "mail.mailbox.foodammo_intake_list_sent",
            "operation_version": desc_list["revision"],
            "contract_digest": desc_list["contract_digest"],
            "context": {"project_id": "collective-mailbox", "environment": "production", "purpose": "reconcile"},
            "input": {"before_id": 9999, "limit": 50},
            "mandate_ref": None,
            "trace_id": "trace-fa-list",
        },
    })
    assert res_list["state"] == "succeeded"
    assert len(res_list["result"]) == 1
    assert captured_requests[-1]["params"] == {"before_id": "9999", "limit": "50", "sent": "true", "with_agent": "fa-brain"}
