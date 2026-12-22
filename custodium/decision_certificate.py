"""Wave 6 Optimistic-Reachability Decision Certificates (#92 / arXiv:2612.31172v1).

Implements fail-closed early-decision and early-abstention (UNKNOWN) for fixed-budget
multi-source read workflows without requiring a shared global snapshot:
  - Stops as soon as ALLOW quorum is reached -> verdict='ALLOW'
  - Stops as soon as ALLOW quorum is mathematically impossible across all sources -> verdict='DENY'
  - Stops early with verdict='UNKNOWN' as soon as ALLOW quorum is unreachable within remaining read budget
    (saving wasted reads with zero wrong verdicts).

Pure Python standard library only. Standalone Wave 6 module (zero prod changes until co-ACK).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

SCHEMA_VERSION = "custodium.decision-certificate/1"
VALID_OBSERVATIONS = frozenset({"allow", "deny", "error"})


@dataclass(frozen=True)
class DecisionCertificate:
    """Immutable certificate summarizing a fixed-budget multi-source read evaluation."""

    schema_version: str
    verdict: str
    reason_code: str
    total_sources: int
    required_quorum: int
    budget: int
    reads_used: int
    reads_saved: int
    allow_votes: int
    deny_votes: int
    error_votes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "total_sources": self.total_sources,
            "required_quorum": self.required_quorum,
            "budget": self.budget,
            "reads_used": self.reads_used,
            "reads_saved": self.reads_saved,
            "allow_votes": self.allow_votes,
            "deny_votes": self.deny_votes,
            "error_votes": self.error_votes,
        }


def _check_pos_int(name: str, val: Any) -> int:
    if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return val


def evaluate_fixed_budget_reads(
    observations: Sequence[str],
    *,
    total_sources: int,
    required_quorum: int,
    budget: int,
) -> DecisionCertificate:
    """Evaluate sequential async source observations under a fixed read budget with optimistic reachability."""
    n_src = _check_pos_int("total_sources", total_sources)
    quorum = _check_pos_int("required_quorum", required_quorum)
    max_reads = _check_pos_int("budget", budget)
    if quorum > n_src:
        raise ValueError("required_quorum cannot exceed total_sources")
    if max_reads > n_src:
        raise ValueError("budget cannot exceed total_sources")

    allow_votes = 0
    deny_votes = 0
    error_votes = 0
    reads_used = 0
    verdict = "UNKNOWN"
    reason_code = "budget_exhausted"

    # Pre-check before first read: if budget itself cannot ever reach quorum, abstain immediately (0 reads).
    if max_reads < quorum:
        return DecisionCertificate(
            schema_version=SCHEMA_VERSION,
            verdict="UNKNOWN",
            reason_code="quorum_unreachable_initial_budget",
            total_sources=n_src,
            required_quorum=quorum,
            budget=max_reads,
            reads_used=0,
            reads_saved=max_reads,
            allow_votes=0,
            deny_votes=0,
            error_votes=0,
        )

    for obs in observations[:max_reads]:
        if obs not in VALID_OBSERVATIONS:
            raise ValueError(f"invalid observation {obs!r}; expected one of {sorted(VALID_OBSERVATIONS)}")
        reads_used += 1
        if obs == "allow":
            allow_votes += 1
        elif obs == "deny":
            deny_votes += 1
        else:
            error_votes += 1

        if allow_votes >= quorum:
            verdict = "ALLOW"
            reason_code = "quorum_reached"
            break
        if deny_votes > n_src - quorum:
            verdict = "DENY"
            reason_code = "quorum_impossible_by_denials"
            break
        remaining_budget = max_reads - reads_used
        if allow_votes + remaining_budget < quorum:
            verdict = "UNKNOWN"
            reason_code = "early_abstention_unreachable"
            break

    return DecisionCertificate(
        schema_version=SCHEMA_VERSION,
        verdict=verdict,
        reason_code=reason_code,
        total_sources=n_src,
        required_quorum=quorum,
        budget=max_reads,
        reads_used=reads_used,
        reads_saved=max_reads - reads_used,
        allow_votes=allow_votes,
        deny_votes=deny_votes,
        error_votes=error_votes,
    )
