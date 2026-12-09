"""Reproducible MAIL-01 Collective Mailbox qualification tests (MAIL-01-1, MAIL-01-2, MAIL-01-4).

Explicitly verifies:
- MAIL-01-1: Registered typed bounded Collective Mailbox contracts (list, unread, get, lookup,
  attachment_read) and Gmail provider-contract schemas (explicit provider semantics, peek=True
  default & non-mutation enforcement, bounded limit/max_bytes, opaque HMAC cursors).
- MAIL-01-2: Two distinct admitted personal principals over served 3-tool MCP with
  AuthArcanaAuthPort, attributable scoped identity, zero shared fallback, and revocation.
- MAIL-01-3: Live Gmail OAuth explicitly marked NOT_MEASURED / BLOCKED_EXTERNAL_CREDENTIAL
  with fail-closed GmailUnboundAdapter (0 backend reads, zero fabricated Gmail execution).
- MAIL-01-4: Cross-principal / thread / attachment / collective / cursor refusals (0 backend
  reads), independent before/after read-state snapshot non-mutation with non-vacuity control,
  fresh-data live injection, and same-method parameter reuse (direct + QuickJS mode="reuse").
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from custodium import PROFILE, TOOL_NAMES
from custodium.adapters_mailbox import (
    BLOCKED_EXTERNAL_CREDENTIAL,
    COLLECTIVE_MAILBOX_OPERATIONS,
    DEFAULT_MAX_ATTACHMENT_BYTES,
    DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_LIMIT,
    GMAIL_ADAPTER_KIND,
    GMAIL_CONTRACT_OPERATIONS,
    GMAIL_MAX_ATTACHMENT_BYTES,
    GMAIL_MAX_RESULTS_CAP,
    GMAIL_READONLY_OAUTH_SCOPE,
    MAILBOX_ADAPTER_KIND,
    MAILBOX_LOOKUP_REUSE_PROGRAM_ID,
    MAILBOX_READ_SCOPE,
    NOT_MEASURED,
    QUAL_ALICE_ID,
    QUAL_ALICE_PRINCIPAL,
    QUAL_BOB_ID,
    QUAL_BOB_PRINCIPAL,
    QUAL_CHARLIE_ID,
    QUAL_CHARLIE_PRINCIPAL,
    QUAL_GMAIL_PROJECT_ID,
    QUAL_NAMESPACE,
    QUAL_PROJECT_ID,
    QUAL_RECEIPT_SCHEMA,
    CollectiveMailboxStore,
    GmailUnboundAdapter,
    MailboxAttachment,
    MailboxMessage,
    ScopedMailboxAdapter,
    build_gmail_project_card,
    build_mailbox_project_card,
    build_qualification_store,
    collective_mailbox_provider_semantics,
    gmail_provider_semantics,
    main as adapters_mailbox_main,
    register_mailbox_interfaces,
    register_mailbox_reuse_program,
    run_mail01_mailbox_qualification,
    verify_read_state_unchanged,
)
from custodium.auth_arcana_port import AuthArcanaAuthPort
from custodium.catalog import Catalog
from custodium.errors import (
    AUTHZ_DENIED,
    BUDGET_EXCEEDED,
    IDEMPOTENCY_CONFLICT,
    INVALID_ARGUMENTS,
    NOT_FOUND,
    UNAVAILABLE,
    CustodiumError,
)
from custodium.gateway import Gateway
from custodium.ports import CallContext, FilePolicy, MemorySecrets
from custodium.schemas import admit as admit_schema


def _build_direct_gateway(tmp_path: Path):
    """Helper constructing an in-process Gateway + AuthArcanaAuthPort + CollectiveMailboxStore."""
    catalog = Catalog(tmp_path / "catalog.db")
    store = build_qualification_store()
    mbx_adapter = ScopedMailboxAdapter(store)
    gmail_adapter = GmailUnboundAdapter()

    mbx_callers = {
        QUAL_ALICE_PRINCIPAL: {"secret_ref": "mbx_alice_ref", "identity": "mbx-alice", "epoch": 1},
        QUAL_BOB_PRINCIPAL: {"secret_ref": "mbx_bob_ref", "identity": "mbx-bob", "epoch": 1},
    }
    gmail_callers = {
        QUAL_ALICE_PRINCIPAL: {"secret_ref": "gmail_alice_ref", "identity": "alice@synthetic.invalid", "epoch": 1},
    }

    mbx_card = build_mailbox_project_card(
        project_id=QUAL_PROJECT_ID,
        namespace=QUAL_NAMESPACE,
        callers=mbx_callers,
        version="1",
    )
    gmail_card = build_gmail_project_card(
        project_id=QUAL_GMAIL_PROJECT_ID,
        namespace=QUAL_NAMESPACE,
        callers=gmail_callers,
        version="1",
    )
    register_mailbox_interfaces(catalog, mbx_card)
    register_mailbox_interfaces(catalog, gmail_card)
    catalog.register_project(mbx_card)
    catalog.register_project(gmail_card)
    register_mailbox_reuse_program(catalog, project_id=QUAL_PROJECT_ID, revision="1")

    auth = AuthArcanaAuthPort(default_namespace=QUAL_NAMESPACE)
    auth.register_binding(
        "unit-alice-tok",
        actor_id=QUAL_ALICE_ID,
        namespace=QUAL_NAMESPACE,
        expected_identity="mbx-alice",
        scopes=[MAILBOX_READ_SCOPE],
    )
    auth.register_binding(
        "unit-bob-tok",
        actor_id=QUAL_BOB_ID,
        namespace=QUAL_NAMESPACE,
        expected_identity="mbx-bob",
        scopes=[MAILBOX_READ_SCOPE],
    )
    auth.register_binding(
        "unit-charlie-tok",
        actor_id=QUAL_CHARLIE_ID,
        namespace=QUAL_NAMESPACE,
        expected_identity="mbx-charlie",
        scopes=[MAILBOX_READ_SCOPE],
    )
    auth.register_binding(
        "unit-noscope-tok",
        actor_id="dave",
        namespace=QUAL_NAMESPACE,
        expected_identity="mbx-dave",
        scopes=["other:read"],
    )

    policy = auth.wrap_policy(
        FilePolicy(
            {
                QUAL_ALICE_PRINCIPAL: {
                    "projects": {QUAL_PROJECT_ID: ["read"], QUAL_GMAIL_PROJECT_ID: ["read"]},
                    "programs": [MAILBOX_LOOKUP_REUSE_PROGRAM_ID],
                },
                QUAL_BOB_PRINCIPAL: {
                    "projects": {QUAL_PROJECT_ID: ["read"]},
                    "programs": [MAILBOX_LOOKUP_REUSE_PROGRAM_ID],
                },
                QUAL_CHARLIE_PRINCIPAL: {
                    "projects": {QUAL_PROJECT_ID: ["read"]},
                    "programs": [MAILBOX_LOOKUP_REUSE_PROGRAM_ID],
                },
                f"{QUAL_NAMESPACE}/dave": {
                    "projects": {QUAL_PROJECT_ID: ["read"]},
                    "programs": [],
                },
            }
        )
    )
    secrets_port = MemorySecrets(
        {
            "mbx_alice_ref": "synth-alice-secret",
            "mbx_bob_ref": "synth-bob-secret",
        }
    )
    gw = Gateway(
        catalog,
        policy,
        secrets_port,
        {
            MAILBOX_ADAPTER_KIND: mbx_adapter,
            GMAIL_ADAPTER_KIND: gmail_adapter,
        },
    )
    return catalog, store, mbx_adapter, gmail_adapter, auth, gw


def _cap_req(op: dict, input_data: dict, *, idempotency_key: str | None = None) -> dict:
    req = {
        "schema_version": "1",
        "request_id": "req-unit-" + op["operation_id"],
        "trace_id": "trace-unit-1",
        "operation_id": op["operation_id"],
        "operation_version": op["version"],
        "contract_digest": op["contract_digest"],
        "context": {
            "project_id": op["project_id"],
            "environment": "test",
            "purpose": "mail01 unit check",
        },
        "input": input_data,
        "mandate_ref": None,
    }
    if idempotency_key is not None:
        req["idempotency_key"] = idempotency_key
    return {"capability_request": req}


# --------------------------------------------------------------------------- MAIL-01-1 Contract Tests


def test_mail01_1_collective_mailbox_and_gmail_contracts_strict_and_explicit():
    """Verify all 5 Collective Mailbox and 5 Gmail contracts register cleanly with explicit provider semantics."""
    callers = {
        QUAL_ALICE_PRINCIPAL: {"secret_ref": "ref_a", "identity": "mbx-alice", "epoch": 1},
    }
    mbx_card = build_mailbox_project_card(callers=callers)
    gmail_card = build_gmail_project_card(
        callers={QUAL_ALICE_PRINCIPAL: {"secret_ref": "ref_g", "identity": "alice@synthetic.invalid", "epoch": 1}}
    )

    mbx_ops = {op["operation_id"]: op for op in mbx_card["operations"]}
    gmail_ops = {op["operation_id"]: op for op in gmail_card["operations"]}
    assert tuple(mbx_ops.keys()) == COLLECTIVE_MAILBOX_OPERATIONS
    assert tuple(gmail_ops.keys()) == GMAIL_CONTRACT_OPERATIONS

    for op_id, op in mbx_ops.items():
        ex = op["exec"]
        assert ex["direct_call"] is True
        assert ex["risk_class"] == "read"
        assert ex["idempotency"] == "read_only"
        assert ex["adapter"]["kind"] == MAILBOX_ADAPTER_KIND
        assert ex["adapter"]["config"]["peek_default"] is True
        assert ex["adapter"]["config"]["implicit_mark_read"] is False
        assert ex["adapter"]["config"]["auth"]["callers"] == callers
        assert "secret_ref" not in ex["adapter"]["config"]["auth"]
        assert ex["input_schema"]["additionalProperties"] is False
        assert ex["output_schema"]["additionalProperties"] is False
        assert ex["input_schema"]["properties"]["peek"]["const"] is True
        assert ex["input_schema"]["properties"]["peek"]["default"] is True
        assert ex["output_schema"]["properties"]["peek"]["const"] is True
        assert ex["output_schema"]["properties"]["implicit_mark_read"]["const"] is False
        admit_schema(ex["input_schema"], f"{op_id} in")
        admit_schema(ex["output_schema"], f"{op_id} out")

    for op_id, op in gmail_ops.items():
        ex = op["exec"]
        assert ex["direct_call"] is True
        assert ex["risk_class"] == "read"
        assert ex["idempotency"] == "read_only"
        assert ex["adapter"]["kind"] == GMAIL_ADAPTER_KIND
        assert ex["adapter"]["config"]["required_oauth_scope"] == GMAIL_READONLY_OAUTH_SCOPE
        assert ex["adapter"]["config"]["implicit_mark_read"] is False
        assert "callers" in ex["adapter"]["config"]["auth"]
        assert "secret_ref" not in ex["adapter"]["config"]["auth"]
        assert ex["input_schema"]["additionalProperties"] is False
        assert ex["output_schema"]["additionalProperties"] is False
        assert ex["output_schema"]["properties"]["provider"]["const"] == "gmail"
        assert ex["output_schema"]["properties"]["implicit_mark_read"]["const"] is False
        assert ex["output_schema"]["properties"]["oauth_scope"]["const"] == GMAIL_READONLY_OAUTH_SCOPE
        admit_schema(ex["input_schema"], f"{op_id} in")
        admit_schema(ex["output_schema"], f"{op_id} out")

    mbx_sem = collective_mailbox_provider_semantics()
    gmail_sem = gmail_provider_semantics()
    assert mbx_sem["provider"] == "collective_mailbox"
    assert mbx_sem["peek_default"] is True and mbx_sem["implicit_mark_read"] is False
    assert gmail_sem["provider"] == "gmail"
    assert gmail_sem["implicit_mark_read"] is False
    assert gmail_sem["limits"]["max_results_cap"] == GMAIL_MAX_RESULTS_CAP
    assert gmail_sem["limits"]["max_attachment_bytes_cap"] == GMAIL_MAX_ATTACHMENT_BYTES
    assert gmail_sem["live_execution_status"] == NOT_MEASURED
    assert gmail_sem["credential_status"] == BLOCKED_EXTERNAL_CREDENTIAL


def test_mail01_1_peek_false_and_bounds_and_gmail_fail_closed(tmp_path: Path):
    """Verify peek=False refusal, budget limits, lookup filter requirement, and fail-closed Gmail stub."""
    catalog, store, mbx_adapter, gmail_adapter, auth, gw = _build_direct_gateway(tmp_path)
    alice = auth.authenticate("unit-alice-tok")
    assert alice is not None

    op_get = catalog.operation(QUAL_PROJECT_ID, "mail.mailbox.get")
    op_list = catalog.operation(QUAL_PROJECT_ID, "mail.mailbox.list")
    op_lookup = catalog.operation(QUAL_PROJECT_ID, "mail.mailbox.lookup")
    op_att = catalog.operation(QUAL_PROJECT_ID, "mail.mailbox.attachment_read")
    op_gmail_list = catalog.operation(QUAL_GMAIL_PROJECT_ID, "mail.gmail.list")

    reads_start = store.backend_read_count

    # 1. peek=False refused at Gateway schema validation AND direct adapter level (0 backend reads)
    with pytest.raises(CustodiumError) as ei:
        gw.execute(alice, _cap_req(op_get, {"message_id": "msg-alice-001", "peek": False}))
    assert ei.value.code == INVALID_ARGUMENTS

    ctx = CallContext(actor=alice, invocation_id="inv-peek-test", call_key="k1", secrets=gw.secrets)
    with pytest.raises(CustodiumError) as ei2:
        mbx_adapter.invoke(op_get, {"message_id": "msg-alice-001", "peek": False}, ctx)
    assert ei2.value.code == INVALID_ARGUMENTS

    # 2. Exceeding limit / max_bytes rejected with BUDGET_EXCEEDED in adapter (and INVALID_ARGUMENTS in schema)
    with pytest.raises(CustodiumError) as ei3:
        mbx_adapter.invoke(op_list, {"limit": DEFAULT_MAX_LIMIT + 1}, ctx)
    assert ei3.value.code == BUDGET_EXCEEDED

    with pytest.raises(CustodiumError) as ei4:
        mbx_adapter.invoke(op_get, {"message_id": "msg-alice-001", "max_bytes": DEFAULT_MAX_BODY_BYTES + 1}, ctx)
    assert ei4.value.code == BUDGET_EXCEEDED

    with pytest.raises(CustodiumError) as ei5:
        mbx_adapter.invoke(
            op_att,
            {"message_id": "msg-alice-001", "attachment_id": "att-alice-1", "max_bytes": DEFAULT_MAX_ATTACHMENT_BYTES + 1},
            ctx,
        )
    assert ei5.value.code == BUDGET_EXCEEDED

    # 3. Lookup without any search criterion fails closed with INVALID_ARGUMENTS
    with pytest.raises(CustodiumError) as ei6:
        gw.execute(alice, _cap_req(op_lookup, {}))
    assert ei6.value.code == INVALID_ARGUMENTS

    # 4. Tampered opaque cursor fails closed with INVALID_ARGUMENTS
    with pytest.raises(CustodiumError) as ei7:
        gw.execute(alice, _cap_req(op_list, {"cursor": "mbx1.tampered.000000000000000000000000"}))
    assert ei7.value.code == INVALID_ARGUMENTS

    assert store.backend_read_count == reads_start

    # 5. MAIL-01-3 Gmail stub fails closed with UNAVAILABLE / BLOCKED_EXTERNAL_CREDENTIAL / NOT_MEASURED
    with pytest.raises(CustodiumError) as ei_g:
        gw.execute(alice, _cap_req(op_gmail_list, {"max_results": 10}))
    assert ei_g.value.code == UNAVAILABLE
    assert ei_g.value.details["reason"] == BLOCKED_EXTERNAL_CREDENTIAL
    assert ei_g.value.details["verdict"] == NOT_MEASURED
    assert gmail_adapter.backend_read_count == 0


# --------------------------------------------------------------------------- MAIL-01-2 & MAIL-01-4 Unit/Gateway Tests


def test_mail01_2_and_4_cross_principal_refusals_zero_backend_reads_and_nonmutation(tmp_path: Path):
    """Verify two-principal isolation, 0 backend reads on every refusal, opaque cursor binding, and read-state non-mutation."""
    catalog, store, _, _, auth, gw = _build_direct_gateway(tmp_path)
    alice = auth.authenticate("unit-alice-tok")
    bob = auth.authenticate("unit-bob-tok")
    charlie = auth.authenticate("unit-charlie-tok")
    dave = auth.authenticate("unit-noscope-tok")
    assert alice and bob and charlie and dave

    op_list = catalog.operation(QUAL_PROJECT_ID, "mail.mailbox.list")
    op_unread = catalog.operation(QUAL_PROJECT_ID, "mail.mailbox.unread")
    op_get = catalog.operation(QUAL_PROJECT_ID, "mail.mailbox.get")
    op_lookup = catalog.operation(QUAL_PROJECT_ID, "mail.mailbox.lookup")
    op_att = catalog.operation(QUAL_PROJECT_ID, "mail.mailbox.attachment_read")

    snap_before = store.capture_read_state_snapshot()

    # Alice and Bob each read their own mailboxes cleanly
    res_a = gw.execute(alice, _cap_req(op_list, {"folder": "inbox", "limit": 2}))
    res_b = gw.execute(bob, _cap_req(op_list, {"folder": "inbox", "limit": 2}))
    assert res_a["result"]["mailbox_identity"] == "mbx-alice"
    assert res_b["result"]["mailbox_identity"] == "mbx-bob"
    assert [m["message_id"] for m in res_a["result"]["items"]] == ["msg-alice-001", "msg-alice-002"]
    assert [m["message_id"] for m in res_b["result"]["items"]] == ["msg-bob-001", "msg-bob-002"]
    alice_cursor = res_a["result"]["next_cursor"]
    assert alice_cursor is not None and alice_cursor.startswith("mbx1.")

    # Every cross-principal, unauthorized-thread, cross-attachment, out-of-scope, stolen-cursor,
    # unbound-principal, and missing-scope call MUST fail with 0 backend reads
    reads_before_refusals = store.backend_read_count
    denied_matrix = [
        (alice, op_get, {"message_id": "msg-bob-001"}, {NOT_FOUND, AUTHZ_DENIED}),
        (alice, op_list, {"thread_id": "thr-bob-1"}, {NOT_FOUND, AUTHZ_DENIED}),
        (alice, op_unread, {"thread_id": "thr-bob-1"}, {NOT_FOUND, AUTHZ_DENIED}),
        (alice, op_lookup, {"thread_id": "thr-bob-1"}, {NOT_FOUND, AUTHZ_DENIED}),
        (alice, op_att, {"message_id": "msg-bob-001", "attachment_id": "att-bob-1"}, {NOT_FOUND, AUTHZ_DENIED}),
        (alice, op_att, {"message_id": "msg-alice-001", "attachment_id": "att-bob-1"}, {NOT_FOUND, AUTHZ_DENIED}),
        (alice, op_list, {"thread_id": "thr-restricted-9"}, {NOT_FOUND, AUTHZ_DENIED}),
        (alice, op_get, {"message_id": "msg-restricted-900"}, {NOT_FOUND, AUTHZ_DENIED}),
        (alice, op_list, {"collective": "col-beta"}, {AUTHZ_DENIED}),
        (alice, op_unread, {"collective": "col-beta"}, {AUTHZ_DENIED}),
        (alice, op_get, {"collective": "col-beta", "message_id": "msg-bob-beta-001"}, {AUTHZ_DENIED}),
        (alice, op_lookup, {"collective": "col-beta", "query": "private"}, {AUTHZ_DENIED}),
        (bob, op_list, {"folder": "inbox", "limit": 2, "cursor": alice_cursor}, {AUTHZ_DENIED}),
        (alice, op_list, {"folder": "archive", "limit": 2, "cursor": alice_cursor}, {INVALID_ARGUMENTS}),
        (charlie, op_unread, {"limit": 5}, {AUTHZ_DENIED}),
        (dave, op_list, {"limit": 5}, {AUTHZ_DENIED}),
    ]
    for actor, op, inp, expected_codes in denied_matrix:
        with pytest.raises(CustodiumError) as ei:
            gw.execute(actor, _cap_req(op, inp))
        assert ei.value.code in expected_codes, f"unexpected {ei.value.code} for {actor.principal} {op['operation_id']} {inp}"

    assert store.backend_read_count == reads_before_refusals

    # UTF-8 multibyte safe truncation check on msg-alice-002 (contains \u00e9 and \u2603)
    trunc = gw.execute(alice, _cap_req(op_get, {"message_id": "msg-alice-002", "max_bytes": 13}))
    assert trunc["result"]["truncated"] is True
    assert trunc["result"]["body_bytes"] <= 13
    assert trunc["result"]["body"].encode("utf-8").decode("utf-8") == trunc["result"]["body"]
    assert trunc["result"]["read_state"] == "unread"

    # Attachment chunking & digest check
    c1 = gw.execute(alice, _cap_req(op_att, {"message_id": "msg-alice-001", "attachment_id": "att-alice-1", "offset": 0, "max_bytes": 24}))
    c2 = gw.execute(alice, _cap_req(op_att, {"message_id": "msg-alice-001", "attachment_id": "att-alice-1", "offset": 24, "max_bytes": 256}))
    assert c1["result"]["has_more"] is True and c2["result"]["has_more"] is False
    raw = base64.b64decode(c1["result"]["content_b64"]) + base64.b64decode(c2["result"]["content_b64"])
    assert "sha256:" + hashlib.sha256(raw).hexdigest() == c1["result"]["artifact_sha256"]
    assert c1["result"]["artifact_receipt"]["principal"] == QUAL_ALICE_PRINCIPAL
    assert c1["result"]["artifact_receipt"]["read_only"] is True

    # Independent before/after read-state snapshot verification: byte-identical!
    snap_after = store.capture_read_state_snapshot()
    diff = verify_read_state_unchanged(snap_before, snap_after)
    assert diff["byte_identical"] is True
    assert diff["before_sha256"] == diff["after_sha256"]
    assert diff["unread_counts_before"] == diff["unread_counts_after"]

    # Non-vacuity check: explicit admin mark_read DOES break byte-identity
    store.admin_mark_read(collective="col-alpha", message_id="msg-alice-001")
    snap_mut = store.capture_read_state_snapshot()
    mut_diff = verify_read_state_unchanged(snap_after, snap_mut)
    assert mut_diff["byte_identical"] is False
    assert mut_diff["unread_counts_after"][QUAL_ALICE_PRINCIPAL] == mut_diff["unread_counts_before"][QUAL_ALICE_PRINCIPAL] - 1


def test_mail01_2_revocation_blocks_prior_invocation_release_and_new_reads(tmp_path: Path):
    """Verify revoking a principal denies both new reads and status release of prior invocations."""
    catalog, store, _, _, auth, gw = _build_direct_gateway(tmp_path)
    bob = auth.authenticate("unit-bob-tok")
    assert bob is not None
    op_unread = catalog.operation(QUAL_PROJECT_ID, "mail.mailbox.unread")

    res = gw.execute(bob, _cap_req(op_unread, {"limit": 5}, idempotency_key="bob-rev-1"))
    inv_id = res["invocation_id"]
    assert res["result"]["mailbox_identity"] == "mbx-bob"

    # Revoke Bob in AuthArcanaAuthPort
    auth.revoke(QUAL_BOB_PRINCIPAL)
    assert auth.authenticate("unit-bob-tok") is None

    reads_before = store.backend_read_count
    # Prior invocation release via mode="status" denied by AuthBackedPolicy (hidden == NOT_FOUND)
    with pytest.raises(CustodiumError) as ei_status:
        gw.execute(bob, {"mode": "status", "invocation_id": inv_id})
    assert ei_status.value.code in (NOT_FOUND, AUTHZ_DENIED)

    # New execution denied with 0 backend reads
    with pytest.raises(CustodiumError) as ei_exec:
        gw.execute(bob, _cap_req(op_unread, {"limit": 5}))
    assert ei_exec.value.code in (NOT_FOUND, AUTHZ_DENIED)
    assert store.backend_read_count == reads_before


def test_mail01_4_fresh_data_and_program_reuse(tmp_path: Path):
    """Verify fresh message injection is visible immediately and admitted QuickJS program reuses cleanly."""
    catalog, store, _, _, auth, gw = _build_direct_gateway(tmp_path)
    alice = auth.authenticate("unit-alice-tok")
    assert alice is not None

    prog = catalog.program(MAILBOX_LOOKUP_REUSE_PROGRAM_ID)
    assert prog is not None
    cdig = prog["contract_digest"]

    r1 = gw.execute(
        alice,
        {
            "mode": "run",
            "program_id": MAILBOX_LOOKUP_REUSE_PROGRAM_ID,
            "arguments": {"project_id": QUAL_PROJECT_ID, "thread_id": "thr-alice-1"},
        },
    )
    r2 = gw.execute(
        alice,
        {
            "mode": "reuse",
            "program_id": MAILBOX_LOOKUP_REUSE_PROGRAM_ID,
            "expected_contract_digest": cdig,
            "arguments": {"project_id": QUAL_PROJECT_ID, "query": "audit checklist"},
        },
    )
    assert r1["result"]["message_ids"] == ["msg-alice-001", "msg-alice-002"]
    assert r2["result"]["message_ids"] == ["msg-alice-003"]
    assert r1["request"]["contract_digest"] == r2["request"]["contract_digest"] == cdig

    # Live inject a fresh message and confirm immediate reuse visibility without read-state mutation
    fresh = MailboxMessage(
        message_id="msg-alice-unit-fresh",
        thread_id="thr-alice-unit-fresh",
        collective="col-alpha",
        owner_principal=QUAL_ALICE_PRINCIPAL,
        folder="inbox",
        sender="monitor@collective.invalid",
        recipients=("alice@collective.invalid",),
        subject="Fresh unit signal",
        body="Freshly arrived telemetry body.",
        created_at="2026-12-09T13:00:00Z",
        read_state="unread",
    )
    store.add_message(fresh)
    snap_before = store.capture_read_state_snapshot()
    r3 = gw.execute(
        alice,
        {
            "mode": "reuse",
            "program_id": MAILBOX_LOOKUP_REUSE_PROGRAM_ID,
            "expected_contract_digest": cdig,
            "arguments": {"project_id": QUAL_PROJECT_ID, "query": "Fresh unit signal"},
        },
    )
    snap_after = store.capture_read_state_snapshot()
    assert r3["result"]["message_ids"] == ["msg-alice-unit-fresh"]
    assert r3["result"]["peek"] is True
    assert r3["result"]["implicit_mark_read"] is False
    assert verify_read_state_unchanged(snap_before, snap_after)["byte_identical"] is True


# --------------------------------------------------------------------------- Served 3-Tool MCP End-to-End & CLI Tests


def test_mail01_served_mcp_qualification_end_to_end():
    """Run full MAIL-01 Collective Mailbox qualification over served 3-tool MCP /mcp with AuthArcanaAuthPort."""
    receipt = run_mail01_mailbox_qualification()
    assert receipt["schema"] == QUAL_RECEIPT_SCHEMA
    assert receipt["capability"] == "MAIL-01"
    assert receipt["work_item_id"] == "2f110fca-9276-493a-a53c-8cd332a073cf"
    assert receipt["profile"] == PROFILE
    assert receipt["verdict"] == "PASS_COLLECTIVE_MAILBOX_SERVED_MCP_QUALIFICATION_GMAIL_NOT_MEASURED"

    # Served 3-tool MCP surface
    mcp = receipt["results"]["served_mcp"]
    assert mcp["health_status"] == 200
    assert mcp["unauthenticated_status"] == 401
    assert mcp["tools"] == sorted(TOOL_NAMES)
    assert mcp["collective_mailbox_operations"] == list(COLLECTIVE_MAILBOX_OPERATIONS)
    assert mcp["gmail_contract_operations"] == list(GMAIL_CONTRACT_OPERATIONS)

    # MAIL-01-1: Contracts registered & validated for both providers
    m1 = receipt["results"]["mail01_1"]
    assert m1["verdict"] == "PASS_CONTRACTS_REGISTERED_AND_VALIDATED"
    assert set(m1["collective_mailbox_contracts"].keys()) == set(COLLECTIVE_MAILBOX_OPERATIONS)
    assert set(m1["gmail_contracts"].keys()) == set(GMAIL_CONTRACT_OPERATIONS)
    assert m1["peek_false_refused_code"] == INVALID_ARGUMENTS
    assert m1["peek_false_backend_reads"] == 0
    assert m1["gmail_unbound_fail_closed_code"] == UNAVAILABLE
    assert m1["gmail_unbound_backend_reads"] == 0

    # MAIL-01-2: Two distinct admitted personal principals
    m2 = receipt["results"]["mail01_2"]
    assert m2["verdict"] == "PASS"
    assert len(m2["principals"]) == 2
    assert {p["principal"] for p in m2["principals"]} == {QUAL_ALICE_PRINCIPAL, QUAL_BOB_PRINCIPAL}
    assert {p["mailbox_identity"] for p in m2["principals"]} == {"mbx-alice", "mbx-bob"}
    assert m2["exact_replay_verified"] is True
    assert m2["idempotency_conflict_code"] == IDEMPOTENCY_CONFLICT
    assert m2["unbound_principal_refusal_code"] == AUTHZ_DENIED
    assert m2["unbound_principal_backend_reads"] == 0
    assert m2["revoked_principal_http_status"] == 401
    assert m2["revoked_principal_backend_reads"] == 0

    # MAIL-01-3: Explicitly NOT_MEASURED / BLOCKED_EXTERNAL_CREDENTIAL
    m3 = receipt["results"]["mail01_3"]
    assert m3["verdict"] == NOT_MEASURED
    assert m3["reason"] == BLOCKED_EXTERNAL_CREDENTIAL
    assert m3["gmail_contracts_registered_count"] == 5
    assert m3["live_gmail_execution_attempts"] == 0

    # MAIL-01-4: Refusals (0 backend reads), non-mutation snapshots, parameter reuse, fresh data
    m4 = receipt["results"]["mail01_4"]
    assert m4["verdict"] == "PASS"
    assert m4["refusal_cases_count"] == 16
    assert m4["refusal_backend_reads"] == 0
    assert m4["read_state_nonmutation_initial"]["byte_identical"] is True
    assert m4["read_state_nonmutation_after_fresh"]["byte_identical"] is True
    assert m4["snapshot_nonvacuity_mutation_detected"] is True
    assert m4["parameter_reuse"]["direct_list_pages_disjoint"] is True
    assert m4["parameter_reuse"]["direct_get_utf8_truncation_verified"] is True
    assert m4["parameter_reuse"]["direct_attachment_chunk_sha256_verified"] is True
    assert m4["parameter_reuse"]["program_reuse_param_set_1_ids"] == ["msg-alice-001", "msg-alice-002"]
    assert m4["parameter_reuse"]["program_reuse_param_set_2_ids"] == ["msg-alice-003"]
    assert m4["parameter_reuse"]["program_reuse_fresh_param_set_ids"] == ["msg-alice-fresh-005"]
    assert m4["fresh_data"]["alice_unread_before"] == 3
    assert m4["fresh_data"]["alice_unread_after_inject"] == 4
    assert m4["fresh_data"]["fresh_body_sha256_matched"] is True
    assert m4["fresh_data"]["bob_unaffected"] is True

    # Honest boundaries & zero secret leakage
    hb = receipt["honest_boundaries"]
    assert hb["mail01_3_live_gmail_oauth"] == NOT_MEASURED
    assert hb["mail01_3_reason"] == BLOCKED_EXTERNAL_CREDENTIAL
    assert hb["gmail_contract_schemas_registered_and_validated"] is True
    assert hb["secrets_present"] is False
    serialized = json.dumps(receipt)
    assert "mbx-qual-" not in serialized
    assert "synth-alice-mbx-cred" not in serialized
    assert "synth-bob-mbx-cred" not in serialized


def test_mail01_cli_writes_sanitized_ascii_receipt(tmp_path: Path):
    """Verify python -m custodium.adapters_mailbox --out writes a valid pure-ASCII JSON receipt."""
    out_file = tmp_path / "out" / "mail01-mailbox-receipt.json"
    rc = adapters_mailbox_main(["--out", str(out_file)])
    assert rc == 0
    assert out_file.exists()
    raw = out_file.read_bytes()
    assert all(b < 128 for b in raw), "receipt must be pure ASCII"
    data = json.loads(raw.decode("ascii"))
    assert data["schema"] == QUAL_RECEIPT_SCHEMA
    assert data["results"]["mail01_3"]["verdict"] == NOT_MEASURED
    assert data["results"]["mail01_3"]["reason"] == BLOCKED_EXTERNAL_CREDENTIAL
    assert data["honest_boundaries"]["secrets_present"] is False
