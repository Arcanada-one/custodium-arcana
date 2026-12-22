"""Unit & fail-closed tests for Wave 6 Decision Certificates (custodium/decision_certificate.py)."""
from __future__ import annotations

import pytest

from custodium.decision_certificate import (
    SCHEMA_VERSION,
    evaluate_fixed_budget_reads,
)


def test_early_allow_early_deny_and_optimistic_early_abstention() -> None:
    # 1. Early ALLOW at read 2 of budget 4 (saves 2 reads)
    c_allow = evaluate_fixed_budget_reads(
        ["allow", "allow", "deny", "allow"],
        total_sources=5,
        required_quorum=2,
        budget=4,
    )
    assert c_allow.verdict == "ALLOW"
    assert c_allow.reason_code == "quorum_reached"
    assert c_allow.reads_used == 2
    assert c_allow.reads_saved == 2
    assert c_allow.to_dict()["schema_version"] == SCHEMA_VERSION

    # 2. Early DENY when denials make quorum mathematically impossible (5 sources, quorum 3 -> 3 denials = DENY)
    c_deny = evaluate_fixed_budget_reads(
        ["deny", "deny", "deny", "allow", "allow"],
        total_sources=5,
        required_quorum=3,
        budget=5,
    )
    assert c_deny.verdict == "DENY"
    assert c_deny.reason_code == "quorum_impossible_by_denials"
    assert c_deny.reads_used == 3
    assert c_deny.reads_saved == 2

    # 3. Optimistic-reachability early abstention (5 sources, quorum 3, budget 4: 2 errors -> max possible allows = 2 < 3 -> stop at read 2!)
    c_abstain = evaluate_fixed_budget_reads(
        ["error", "error", "allow", "allow"],
        total_sources=5,
        required_quorum=3,
        budget=4,
    )
    assert c_abstain.verdict == "UNKNOWN"
    assert c_abstain.reason_code == "early_abstention_unreachable"
    assert c_abstain.reads_used == 2
    assert c_abstain.reads_saved == 2
    assert c_abstain.error_votes == 2

    # 4. Initial budget smaller than quorum -> immediate 0-read abstention
    c_init = evaluate_fixed_budget_reads(
        ["allow", "allow"],
        total_sources=5,
        required_quorum=3,
        budget=2,
    )
    assert c_init.verdict == "UNKNOWN"
    assert c_init.reason_code == "quorum_unreachable_initial_budget"
    assert c_init.reads_used == 0
    assert c_init.reads_saved == 2

    # 5. Budget cap respected when observations stream is longer than budget
    c_cap = evaluate_fixed_budget_reads(
        ["allow", "error", "allow", "allow", "allow"],
        total_sources=5,
        required_quorum=2,
        budget=2,
    )
    assert c_cap.verdict == "UNKNOWN"
    assert c_cap.reads_used == 2
    assert c_cap.reads_saved == 0


def test_fail_closed_parameter_and_observation_validation() -> None:
    with pytest.raises(ValueError, match="total_sources"):
        evaluate_fixed_budget_reads([], total_sources=0, required_quorum=1, budget=1)
    with pytest.raises(ValueError, match="total_sources"):
        evaluate_fixed_budget_reads([], total_sources=True, required_quorum=1, budget=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="required_quorum cannot exceed"):
        evaluate_fixed_budget_reads([], total_sources=2, required_quorum=3, budget=2)
    with pytest.raises(ValueError, match="budget cannot exceed"):
        evaluate_fixed_budget_reads([], total_sources=2, required_quorum=1, budget=3)
    with pytest.raises(ValueError, match="invalid observation"):
        evaluate_fixed_budget_reads(["maybe"], total_sources=2, required_quorum=1, budget=2)
