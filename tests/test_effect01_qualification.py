"""Reproducible EFFECT-01 qualification tests over served 3-tool MCP (EFFECT-01-1..4)."""

from __future__ import annotations

import json
from pathlib import Path

from custodium import PROFILE, TOOL_NAMES
from custodium.adapters_effect import EFFECT_ADAPTER_KIND, EffectMode
from custodium.eval_effect01 import (
    NOT_MEASURED,
    QUAL_RECEIPT_SCHEMA,
    SYNTHETIC_RECIPIENT,
    build_effect_project_card,
    main as eval_effect01_main,
    run_effect01_qualification,
)


def test_effect01_project_card_declares_all_six_strict_modes():
    """Verify the canonical EFFECT-01 project card registers all 6 admitted effect modes with strict schemas."""
    card = build_effect_project_card(
        allowed_prefixes=["notes/", "reports/"],
        allowed_recipients=[SYNTHETIC_RECIPIENT],
    )
    ops = {op["operation_id"]: op for op in card["operations"]}
    assert sorted(ops) == [
        "files.create",
        "files.update",
        "mail.draft",
        "mail.mark_read",
        "mail.reply",
        "mail.send",
    ]
    expected_modes = {
        "files.create": EffectMode.FILE_CREATE.value,
        "files.update": EffectMode.FILE_UPDATE.value,
        "mail.mark_read": EffectMode.MAIL_MARK_READ.value,
        "mail.draft": EffectMode.MAIL_DRAFT.value,
        "mail.send": EffectMode.MAIL_SEND.value,
        "mail.reply": EffectMode.MAIL_REPLY.value,
    }
    for op_id, expected_mode in expected_modes.items():
        ex = ops[op_id]["exec"]
        assert ex["direct_call"] is True
        assert ex["risk_class"] in ("write_reversible", "write_irreversible")
        assert ex["adapter"]["kind"] == EFFECT_ADAPTER_KIND
        assert ex["adapter"]["config"]["mode"] == expected_mode
        assert ex["input_schema"]["additionalProperties"] is False
        assert ex["output_schema"]["additionalProperties"] is False


def test_effect01_served_mcp_qualification_end_to_end():
    """Run full EFFECT-01-1..4 qualification over served 3-tool MCP and verify every criterion."""
    receipt = run_effect01_qualification()
    assert receipt["schema"] == QUAL_RECEIPT_SCHEMA
    assert receipt["capability"] == "EFFECT-01"
    assert receipt["profile"] == PROFILE
    assert receipt["verdict"] == "PASS_LOCAL_SERVED_MCP_QUALIFICATION"

    # Served 3-tool MCP surface
    mcp = receipt["results"]["served_mcp"]
    assert mcp["health_status"] == 200
    assert mcp["unauthenticated_status"] == 401
    assert mcp["tools"] == sorted(TOOL_NAMES)
    assert len(mcp["registered_operations"]) == 6
    assert len(mcp["contract_digests"]) == 6

    # EFFECT-01-1: all 6 modes persist intent, binding, and call_key before dispatch
    e1 = receipt["results"]["effect01_1"]
    assert e1["verdict"] == "PASS"
    assert e1["modes_verified"] == [
        "files.create",
        "files.update",
        "mail.mark_read",
        "mail.draft",
        "mail.send",
        "mail.reply",
    ]
    assert e1["pre_dispatch_ledger_verified_count"] == 6
    assert e1["durable_state_intents_persisted"] == 6
    assert e1["all_bindings_64_hex"] is True
    assert e1["all_call_keys_matched"] is True

    # EFFECT-01-2: bounded file + synthetic mail identity & digest verification (zero bulk)
    e2 = receipt["results"]["effect01_2"]
    assert e2["verdict"] == "PASS"
    assert e2["file_create_and_update"]["final_revision"] == 2
    assert e2["file_create_and_update"]["final_sha256"].startswith("sha256:")
    assert e2["mail_mark_read"]["previous_read"] is False
    assert e2["mail_mark_read"]["read"] is True
    assert e2["mail_mark_read"]["state_revision"] == 2
    assert e2["mail_draft"]["state"] == "draft"
    assert e2["mail_draft"]["sent_copy_recorded"] is False
    assert e2["mail_draft"]["delivered_status"] == "not_sent"
    assert e2["mail_send_and_reply"]["recipient"] == SYNTHETIC_RECIPIENT
    assert e2["mail_send_and_reply"]["status_and_replay_verified"] is True
    assert e2["mail_send_and_reply"]["send_count"] == 2
    assert e2["mail_send_and_reply"]["bulk_messaging_sent"] is False

    # EFFECT-01-3: cold restart recovery, drop UNKNOWN, IDEMPOTENCY_CONFLICT, UNAVAILABLE
    e3 = receipt["results"]["effect01_3"]
    assert e3["verdict"] == "PASS"
    assert sorted(e3["cold_restart_recovery"]["modes"]) == [
        "files.create",
        "mail.draft",
        "mail.mark_read",
        "mail.reply",
        "mail.send",
    ]
    assert e3["cold_restart_recovery"]["restarted_target_call_count"] == 0
    assert e3["cold_restart_recovery"]["restarted_reconcile_call_count"] == 4
    assert e3["unreconciled_drop_preserves_unknown"]["target_call_count"] == 0
    assert all(v == "OUTCOME_UNKNOWN" for v in e3["unreconciled_drop_preserves_unknown"]["modes"].values())
    assert all(v == "IDEMPOTENCY_CONFLICT" for v in e3["changed_intent_conflicts"].values())
    assert all(v["code"] == "UNAVAILABLE" and v["target_call_count"] == 0 for v in e3["unsupported_provider_guarantees"].values())

    # EFFECT-01-4: dispatch/release/epoch revocation, wrong resource/recipient denials, evidence stages
    e4 = receipt["results"]["effect01_4"]
    assert e4["verdict"] == "PASS"
    rev = e4["revocation"]
    assert rev["dispatch_http_status"] == 401
    assert rev["dispatch_target_call_count"] == 0
    assert rev["release_http_status"] == 401
    assert rev["release_zero_disclosure"] is True
    assert rev["epoch_rotated_to"] == 2
    assert rev["epoch_old_bearer_http_status"] == 401
    assert rev["epoch_reconcile_call_count"] == 0
    assert rev["missing_scope_code"] == "AUTHZ_DENIED"
    assert rev["missing_scope_target_call_count"] == 0

    wr = e4["wrong_resource_and_recipient_denials"]
    assert len(wr["denied_file_paths"]) == 5
    assert len(wr["denied_mail_cases"]) == 8
    assert len(wr["denied_mark_read_ids"]) == 3
    assert wr["target_call_count"] == 0
    assert wr["outside_file_intact"] is True

    ev = e4["evidence_stages_distinguished"]
    assert ev["stage_0_draft"]["draft_saved"] is True and ev["stage_0_draft"]["sent_copy"] is False
    assert ev["stage_1_sent_copy_only"]["sent_copy"] is True and ev["stage_1_sent_copy_only"]["accepted"] is False
    assert ev["stage_1_sent_copy_only"]["delivery_before_accept_rejected"] is True
    assert ev["stage_2_accepted_not_delivered"]["accepted"] is True and ev["stage_2_accepted_not_delivered"]["delivered_status"] == "not_confirmed"
    assert ev["stage_3_delivered"]["delivered"] is True and ev["stage_3_delivered"]["delivered_status"] == "delivered"

    # Honest boundaries & zero secret leakage
    hb = receipt["honest_boundaries"]
    assert hb["external_smtp_or_gmail_delivery"] == NOT_MEASURED
    assert hb["deployed_cli_scoped_effect_binding"] == NOT_MEASURED
    assert hb["secrets_present"] is False
    serialized = json.dumps(receipt)
    assert "eff-qual-tok-" not in serialized
    assert "eff-qual-rot-" not in serialized
    assert "synthetic-unused-credential" not in serialized


def test_effect01_cli_writes_sanitized_json_receipt(tmp_path: Path):
    """Verify python -m custodium.eval_effect01 --out writes a valid sanitized JSON receipt."""
    out_file = tmp_path / "nested" / "effect01-receipt.json"
    rc = eval_effect01_main(["--out", str(out_file)])
    assert rc == 0
    assert out_file.exists()
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["schema"] == QUAL_RECEIPT_SCHEMA
    assert data["verdict"] == "PASS_LOCAL_SERVED_MCP_QUALIFICATION"
    assert data["honest_boundaries"]["secrets_present"] is False
