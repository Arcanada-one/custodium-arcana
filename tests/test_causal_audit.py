"""Unit & fail-closed tests for Wave 6 causal audit receipts (custodium/causal_audit.py)."""
from __future__ import annotations

import pytest

from custodium.causal_audit import (
    SCHEMA_VERSION,
    CausalAuditLedger,
    RawInvocationReceipt,
)

DIGEST_A = "sha256:" + "a" * 64
POLICY_SHA = "b" * 64


def _record_sample(ledger: CausalAuditLedger, **overrides):
    kwargs = {
        "invocation_id": "inv-001",
        "request_id": "req-001",
        "actor_id": "arcanada/Custodium-Brain",
        "operation_id": "collective-mailbox:mail.mailbox.whoami",
        "operation_version": "4",
        "contract_digest": DIGEST_A,
        "catalog_revision": "82",
        "policy_sha256": POLICY_SHA,
        "adapter_kind": "http",
        "risk_class": "read",
        "status": "succeeded",
        "raw_input": {},
        "raw_output": {"name": "custodium-brain"},
        "http_status": 200,
        "caller_summary": "Verified identity custodium-brain",
        "dry_run": False,
        "metadata": {"cycle": "C264"},
    }
    kwargs.update(overrides)
    return ledger.record(**kwargs)


def test_hash_chained_receipts_distinct_from_caller_summary_and_replay_flags() -> None:
    ledger = CausalAuditLedger()
    assert ledger.export_auditor_bundle()["head_receipt_sha256"] == "genesis"

    r1 = _record_sample(ledger)
    r2 = _record_sample(
        ledger,
        invocation_id="inv-002",
        request_id="req-002",
        operation_id="collective-mailbox:mail.mailbox.send_message",
        adapter_kind="http_write",
        risk_class="write_reversible",
        raw_input={"to_agent": "pax-arcana"},
        raw_output={"id": 16799},
        caller_summary=None,
        dry_run=False,
        metadata=None,
    )
    r3 = _record_sample(
        ledger,
        invocation_id="inv-003",
        request_id="req-003",
        risk_class="write_irreversible",
        dry_run=True,
    )

    assert len(ledger.entries) == 3
    assert r1.seq == 1 and r1.prev_receipt_sha256 == "genesis"
    assert r2.seq == 2 and r2.prev_receipt_sha256 == r1.receipt_sha256
    assert r3.seq == 3 and r3.prev_receipt_sha256 == r2.receipt_sha256

    # Raw output digest is strictly distinct from caller summary digest (Theorem 13)
    assert r1.raw_output_sha256 != r1.caller_summary_sha256
    assert r2.caller_summary_sha256 is None

    # Replayable ONLY for read or dry_run (Theorem 14 / Corollary 15(a))
    assert r1.replay.sandbox_replayable is True
    assert r2.replay.sandbox_replayable is False
    assert r3.replay.sandbox_replayable is True

    bundle = ledger.export_auditor_bundle()
    assert bundle["schema_version"] == SCHEMA_VERSION
    assert bundle["count"] == 3
    assert bundle["chain_valid"] is True
    assert bundle["head_receipt_sha256"] == r3.receipt_sha256
    assert len(bundle["receipts"]) == 3


def test_verify_chain_detects_tampering_seq_and_prev_link_breaks() -> None:
    ledger = CausalAuditLedger()
    r1 = _record_sample(ledger, invocation_id="inv-1")
    r2 = _record_sample(ledger, invocation_id="inv-2")
    assert ledger.verify_chain() is True

    from custodium.causal_audit import _canon_sha256

    # 1. Forged seq on tail entry with recomputed self-hash (isolates seq != idx check)
    bad_seq_tmp = RawInvocationReceipt(**{**r2.__dict__, "seq": 99})
    bad_seq = RawInvocationReceipt(**{**bad_seq_tmp.__dict__, "receipt_sha256": _canon_sha256(bad_seq_tmp.payload_for_hash())})
    ledger._entries[1] = bad_seq
    assert ledger.verify_chain() is False
    ledger._entries[1] = r2

    # 2. Forged prev_receipt_sha256 with recomputed self-hash (isolates prev link check)
    bad_prev_tmp = RawInvocationReceipt(**{**r2.__dict__, "prev_receipt_sha256": "genesis"})
    bad_prev = RawInvocationReceipt(**{**bad_prev_tmp.__dict__, "receipt_sha256": _canon_sha256(bad_prev_tmp.payload_for_hash())})
    ledger._entries[1] = bad_prev
    assert ledger.verify_chain() is False
    ledger._entries[1] = r2

    # 3. Tamper receipt_sha256
    bad_hash = RawInvocationReceipt(**{**r2.__dict__, "receipt_sha256": "sha256:" + "0" * 64})
    ledger._entries[1] = bad_hash
    assert ledger.verify_chain() is False


def test_fail_closed_validation_and_secret_metadata_rejection() -> None:
    ledger = CausalAuditLedger()

    with pytest.raises(ValueError, match="invocation_id"):
        _record_sample(ledger, invocation_id="   ")
    with pytest.raises(ValueError, match="contract_digest"):
        _record_sample(ledger, contract_digest="md5:1234")
    with pytest.raises(ValueError, match="policy_sha256"):
        _record_sample(ledger, policy_sha256="not-hex")
    with pytest.raises(ValueError, match="status"):
        _record_sample(ledger, status="unknown")
    with pytest.raises(ValueError, match="risk_class"):
        _record_sample(ledger, risk_class="admin")
    with pytest.raises(ValueError, match="http_status"):
        _record_sample(ledger, http_status=99)
    with pytest.raises(ValueError, match="http_status"):
        _record_sample(ledger, http_status=True)
    with pytest.raises(ValueError, match="metadata must be a mapping"):
        _record_sample(ledger, metadata=["bad"])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="invalid metadata key"):
        _record_sample(ledger, metadata={"   ": "v"})
    for bad_key in ("api_key", "auth_token", "client_secret", "Authorization", "password_hash", "cookie_hdr"):
        with pytest.raises(ValueError, match="forbidden secret-like metadata key"):
            _record_sample(ledger, metadata={bad_key: "redacted"})


def test_certified_taps_intermediate_step_completeness_blocks_output_only_runs() -> None:
    """Research-Arcana #93 (EQ3 vs EQ2): final_output without prior tool_call receipt MUST fail closed."""
    ledger = CausalAuditLedger()

    # Valid run: tool_call followed by final_output (plus unrelated run_id ignored)
    _record_sample(ledger, invocation_id="inv-other", run_id="run-other", step_kind="tool_call")
    _record_sample(ledger, invocation_id="inv-a1", run_id="run-good", step_kind="tool_call")
    _record_sample(ledger, invocation_id="inv-a2", run_id="run-good", step_kind="final_output")
    assert ledger.verify_intermediate_steps("run-good") is True

    # Output-only run (EQ2 attack: no intermediate tool_call before final_output) -> False
    _record_sample(ledger, invocation_id="inv-b1", run_id="run-output-only", step_kind="final_output")
    assert ledger.verify_intermediate_steps("run-output-only") is False

    # Out-of-order backfill (final_output BEFORE tool_call) -> False (kills L269!)
    _record_sample(ledger, invocation_id="inv-c1", run_id="run-backfill", step_kind="final_output")
    _record_sample(ledger, invocation_id="inv-c2", run_id="run-backfill", step_kind="tool_call")
    assert ledger.verify_intermediate_steps("run-backfill") is False

    # Incomplete run (tool_call only, no final_output yet) -> False
    assert ledger.verify_intermediate_steps("run-other") is False

    # Invalid step_kind / blank run_id rejected fail-closed
    with pytest.raises(ValueError, match="step_kind"):
        _record_sample(ledger, invocation_id="inv-bad", step_kind="summary_only")
    with pytest.raises(ValueError, match="run_id"):
        _record_sample(ledger, invocation_id="inv-bad2", run_id="   ")
