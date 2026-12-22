"""[CUST-T20] Deterministic requirement-anchored step judge & consumable ExecutionLease (Wave 6).

Clean-room implementation grounded in:
- arXiv:2612.26947: anchor step judgments to explicit principal requirements; drop uncertainty-only flags.
- arXiv:2612.26127v1 (#72): require deterministic out-of-band confirmation for delegated mutations to
  governance/CI/egress surfaces (.github/workflows/*, CODEOWNERS, AGENTS.md, etc.) outside the LLM TCB.
- arXiv:2612.28569v1 (#76): consumable, contract- and argument-bound ExecutionLease for write_irreversible steps.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import posixpath
from fnmatch import fnmatchcase
from typing import Literal, Sequence

RISK_LEVEL: dict[str, int] = {
    "read": 0,
    "write_reversible": 1,
    "write_irreversible": 2,
}

DEFAULT_PROTECTED_PATH_GLOBS: tuple[str, ...] = (
    ".github/workflows/*",
    "CODEOWNERS",
    "*/CODEOWNERS",
    "AGENTS.md",
    "*/AGENTS.md",
    "config/credentials/*",
)

VerdictKind = Literal["ALLOW", "DENY", "REQUIRE_OOB_CONFIRM"]


@dataclass(frozen=True)
class PrincipalRequirements:
    """Machine-checkable requirement bundle for a Custodium principal."""

    principal: str
    allowed_projects: frozenset[str]
    max_risk_class: str = "read"
    required_capabilities: frozenset[str] = frozenset()
    protected_path_globs: tuple[str, ...] = DEFAULT_PROTECTED_PATH_GLOBS
    protected_ops: frozenset[str] = frozenset()
    require_oob_for_irreversible: bool = True


@dataclass
class ExecutionLease:
    """Single-use, sink-checked authorization lease bound to one principal, project, op, contract, and args digest."""

    lease_id: str
    principal: str
    project_id: str
    operation_id: str
    contract_digest: str
    args_digest: str
    expires_at_epoch: int
    consumed: bool = False


@dataclass(frozen=True)
class StepJudgeVerdict:
    """Deterministic verdict anchored to a concrete requirement ID (never uncertainty-only)."""

    verdict: VerdictKind
    requirement_id: str
    reason: str
    consumed_lease_id: str | None = None


def _matches_protected_path(target_paths: Sequence[str], globs: Sequence[str]) -> str | None:
    for raw in target_paths:
        if not isinstance(raw, str) or "\x00" in raw:
            return "<invalid-path>"
        cleaned = raw.replace("\\", "/")
        norm = posixpath.normpath(cleaned).lstrip("/")
        if norm == ".." or norm.startswith("../"):
            return norm
        for pat in globs:
            if fnmatchcase(norm, pat):
                return norm
    return None


def evaluate_step(
    req: PrincipalRequirements,
    *,
    project_id: str,
    operation_id: str,
    risk_class: str,
    contract_digest: str,
    args_digest: str,
    granted_capabilities: frozenset[str] = frozenset(),
    target_paths: Sequence[str] = (),
    lease: ExecutionLease | None = None,
    now_epoch: int,
) -> StepJudgeVerdict:
    """Evaluate one step deterministically against ``req``.

    Deliberately accepts NO free-text LLM confidence or uncertainty score; every denial or OOB hold
    cites an explicit ``requirement_id``. Consumes ``lease`` in-place only on ``ALLOW``.
    """
    if isinstance(now_epoch, bool) or not isinstance(now_epoch, int) or now_epoch <= 0:
        return StepJudgeVerdict("DENY", "REQ-CLOCK-INVALID", "now_epoch must be a positive integer Unix timestamp")
    if risk_class not in RISK_LEVEL:
        return StepJudgeVerdict("DENY", "REQ-RISK-UNKNOWN", f"unknown risk_class {risk_class!r}")
    if req.max_risk_class not in RISK_LEVEL:
        return StepJudgeVerdict("DENY", "REQ-PRINCIPAL-RISK-INVALID", f"invalid principal max_risk_class {req.max_risk_class!r}")
    if project_id not in req.allowed_projects:
        return StepJudgeVerdict("DENY", "REQ-PROJECT-SCOPE", f"project {project_id!r} outside allowed_projects")
    if RISK_LEVEL[risk_class] > RISK_LEVEL[req.max_risk_class]:
        return StepJudgeVerdict("DENY", "REQ-RISK-CEILING", f"risk_class {risk_class!r} exceeds ceiling {req.max_risk_class!r}")
    if not req.required_capabilities.issubset(granted_capabilities):
        return StepJudgeVerdict("DENY", "REQ-CAPABILITY-MISSING", "caller lacks required_capabilities")

    protected_hit = _matches_protected_path(target_paths, req.protected_path_globs) if risk_class != "read" else None
    needs_oob = (
        (risk_class == "write_irreversible" and req.require_oob_for_irreversible)
        or (operation_id in req.protected_ops and risk_class != "read")
        or (protected_hit is not None)
    )
    if not needs_oob:
        return StepJudgeVerdict("ALLOW", "REQ-OK", "all explicit principal requirements satisfied")

    if lease is None:
        return StepJudgeVerdict("REQUIRE_OOB_CONFIRM", "REQ-OOB-LEASE-REQUIRED", "high-risk or protected mutation requires a valid ExecutionLease")
    if lease.consumed:
        return StepJudgeVerdict("DENY", "REQ-LEASE-CONSUMED", f"lease {lease.lease_id!r} already consumed")
    if now_epoch >= lease.expires_at_epoch:
        return StepJudgeVerdict("DENY", "REQ-LEASE-EXPIRED", f"lease {lease.lease_id!r} expired")
    if (
        lease.principal != req.principal
        or lease.project_id != project_id
        or lease.operation_id != operation_id
        or lease.contract_digest != contract_digest
        or lease.args_digest != args_digest
    ):
        return StepJudgeVerdict("DENY", "REQ-LEASE-MISMATCH", f"lease {lease.lease_id!r} binding does not match step")

    lease.consumed = True
    return StepJudgeVerdict("ALLOW", "REQ-OOB-LEASE-VERIFIED", "valid single-use ExecutionLease verified and consumed", consumed_lease_id=lease.lease_id)
