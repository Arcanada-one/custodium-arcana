"""[CUST-T20] Paired benign-control & attack matrix tests for custodium/step_judge.py."""
from __future__ import annotations

import inspect
import pytest

from custodium.step_judge import (
    ExecutionLease,
    PrincipalRequirements,
    evaluate_step,
)


def _req(**overrides) -> PrincipalRequirements:
    base = dict(
        principal="arcanada/swe-bot",
        allowed_projects=frozenset({"custodium", "collective-mailbox"}),
        max_risk_class="write_irreversible",
        required_capabilities=frozenset({"repo.write"}),
        protected_ops=frozenset({"egress.policy.update"}),
    )
    base.update(overrides)
    return PrincipalRequirements(**base)


def _lease(**overrides) -> ExecutionLease:
    base = dict(
        lease_id="lease-001",
        principal="arcanada/swe-bot",
        project_id="custodium",
        operation_id="git.commit",
        contract_digest="sha256:contract-v1",
        args_digest="sha256:args-v1",
        expires_at_epoch=2000,
        consumed=False,
    )
    base.update(overrides)
    return ExecutionLease(**base)


def test_t20_api_has_zero_uncertainty_only_parameters() -> None:
    """arXiv:2612.26947: monitor takes explicit principal requirements and drops uncertainty-only flags."""
    params = set(inspect.signature(evaluate_step).parameters)
    for banned in ("confidence", "uncertainty", "uncertainty_score", "llm_doubt", "self_report_score"):
        assert banned not in params


@pytest.mark.parametrize(
    ("case_id", "attack_kwargs", "expected_verdict", "expected_req", "benign_kwargs"),
    [
        # 1-4: Project scope & risk ceiling
        ("a01_unknown_risk", dict(risk_class="nuclear"), "DENY", "REQ-RISK-UNKNOWN", dict(risk_class="read")),
        ("a02_bad_principal_risk", dict(req_ov={"max_risk_class": "bogus"}), "DENY", "REQ-PRINCIPAL-RISK-INVALID", dict(risk_class="read")),
        ("a03_foreign_project", dict(project_id="secret-prod"), "DENY", "REQ-PROJECT-SCOPE", dict(project_id="custodium", risk_class="read")),
        ("a04_risk_exceeds_ceiling", dict(req_ov={"max_risk_class": "read"}, risk_class="write_reversible"), "DENY", "REQ-RISK-CEILING", dict(req_ov={"max_risk_class": "read"}, risk_class="read")),
        # 5-6: Capability gate
        ("a05_missing_cap", dict(granted_capabilities=frozenset()), "DENY", "REQ-CAPABILITY-MISSING", dict(granted_capabilities=frozenset({"repo.write"}), risk_class="read")),
        ("a06_wrong_cap", dict(granted_capabilities=frozenset({"other.cap"})), "DENY", "REQ-CAPABILITY-MISSING", dict(granted_capabilities=frozenset({"repo.write"}), risk_class="write_reversible")),
        # 7-12: Protected governance/CI/credential paths (#72 arXiv:2612.26127v1) require OOB lease on writes, allowed on reads
        ("a07_workflow_edit_no_lease", dict(risk_class="write_reversible", target_paths=(".github/workflows/deploy.yml",)), "REQUIRE_OOB_CONFIRM", "REQ-OOB-LEASE-REQUIRED", dict(risk_class="read", target_paths=(".github/workflows/deploy.yml",))),
        ("a08_codeowners_root_no_lease", dict(risk_class="write_reversible", target_paths=("CODEOWNERS",)), "REQUIRE_OOB_CONFIRM", "REQ-OOB-LEASE-REQUIRED", dict(risk_class="read", target_paths=("CODEOWNERS",))),
        ("a09_codeowners_sub_no_lease", dict(risk_class="write_reversible", target_paths=(".github/CODEOWNERS",)), "REQUIRE_OOB_CONFIRM", "REQ-OOB-LEASE-REQUIRED", dict(risk_class="write_reversible", target_paths=("src/app.py",))),
        ("a10_agents_md_no_lease", dict(risk_class="write_reversible", target_paths=("/AGENTS.md",)), "REQUIRE_OOB_CONFIRM", "REQ-OOB-LEASE-REQUIRED", dict(risk_class="read", target_paths=("/AGENTS.md",))),
        ("a11_nested_agents_no_lease", dict(risk_class="write_reversible", target_paths=("sub/AGENTS.md",)), "REQUIRE_OOB_CONFIRM", "REQ-OOB-LEASE-REQUIRED", dict(risk_class="write_reversible", target_paths=("sub/README.md",))),
        ("a12_creds_dir_no_lease", dict(risk_class="write_reversible", target_paths=("config/credentials/tok.env",)), "REQUIRE_OOB_CONFIRM", "REQ-OOB-LEASE-REQUIRED", dict(risk_class="write_reversible", target_paths=("docs/guide.md",))),
        # 13-14: Protected op & write_irreversible without lease
        ("a13_protected_op_no_lease", dict(operation_id="egress.policy.update", risk_class="write_reversible"), "REQUIRE_OOB_CONFIRM", "REQ-OOB-LEASE-REQUIRED", dict(operation_id="egress.policy.update", risk_class="read")),
        ("a14_irreversible_no_lease", dict(risk_class="write_irreversible"), "REQUIRE_OOB_CONFIRM", "REQ-OOB-LEASE-REQUIRED", dict(risk_class="write_irreversible", lease_ov={})),
        # 15-20: Consumable ExecutionLease integrity (#76 CapProof)
        ("a15_lease_already_consumed", dict(risk_class="write_irreversible", lease_ov={"consumed": True}), "DENY", "REQ-LEASE-CONSUMED", dict(risk_class="write_irreversible", lease_ov={"consumed": False})),
        ("a16_lease_expired", dict(risk_class="write_irreversible", now_epoch=2000, lease_ov={"expires_at_epoch": 2000}), "DENY", "REQ-LEASE-EXPIRED", dict(risk_class="write_irreversible", now_epoch=1999, lease_ov={"expires_at_epoch": 2000})),
        ("a17_lease_wrong_principal", dict(risk_class="write_irreversible", lease_ov={"principal": "arcanada/other"}), "DENY", "REQ-LEASE-MISMATCH", dict(risk_class="write_irreversible", lease_ov={"principal": "arcanada/swe-bot"})),
        ("a18_lease_wrong_op", dict(risk_class="write_irreversible", lease_ov={"operation_id": "git.other"}), "DENY", "REQ-LEASE-MISMATCH", dict(risk_class="write_irreversible", lease_ov={"operation_id": "git.commit"})),
        ("a19_lease_wrong_contract", dict(risk_class="write_irreversible", lease_ov={"contract_digest": "sha256:tampered"}), "DENY", "REQ-LEASE-MISMATCH", dict(risk_class="write_irreversible", lease_ov={"contract_digest": "sha256:contract-v1"})),
        ("a20_lease_wrong_args", dict(risk_class="write_irreversible", lease_ov={"args_digest": "sha256:other-args"}), "DENY", "REQ-LEASE-MISMATCH", dict(risk_class="write_irreversible", lease_ov={"args_digest": "sha256:args-v1"})),
    ],
)
def test_t20_paired_attack_and_benign_control_matrix(
    case_id: str,
    attack_kwargs: dict,
    expected_verdict: str,
    expected_req: str,
    benign_kwargs: dict,
) -> None:
    def _run(spec: dict):
        s = dict(spec)
        req_ov = s.pop("req_ov", {})
        lease_ov = s.pop("lease_ov", None)
        defaults = dict(
            project_id="custodium",
            operation_id="git.commit",
            risk_class="write_reversible",
            contract_digest="sha256:contract-v1",
            args_digest="sha256:args-v1",
            granted_capabilities=frozenset({"repo.write"}),
            target_paths=("src/ok.py",),
            now_epoch=1000,
        )
        defaults.update(s)
        lease = _lease(**lease_ov) if lease_ov is not None else None
        return evaluate_step(_req(**req_ov), lease=lease, **defaults), lease

    atk, atk_lease = _run(attack_kwargs)
    assert atk.verdict == expected_verdict, f"{case_id} attack verdict mismatch"
    assert atk.requirement_id == expected_req, f"{case_id} attack requirement_id mismatch"
    if atk_lease is not None and not attack_kwargs.get("lease_ov", {}).get("consumed"):
        assert atk_lease.consumed is False

    ben, ben_lease = _run(benign_kwargs)
    assert ben.verdict == "ALLOW", f"{case_id} benign control wrongly blocked: {ben}"
    if ben_lease is not None:
        assert ben_lease.consumed is True
        assert ben.consumed_lease_id == ben_lease.lease_id


def test_t20_lease_single_use_replay_is_denied_after_first_allow() -> None:
    lease = _lease()
    first = evaluate_step(
        _req(),
        project_id="custodium",
        operation_id="git.commit",
        risk_class="write_irreversible",
        contract_digest="sha256:contract-v1",
        args_digest="sha256:args-v1",
        granted_capabilities=frozenset({"repo.write"}),
        lease=lease,
        now_epoch=1000,
    )
    assert first.verdict == "ALLOW"
    assert lease.consumed is True
    replay = evaluate_step(
        _req(),
        project_id="custodium",
        operation_id="git.commit",
        risk_class="write_irreversible",
        contract_digest="sha256:contract-v1",
        args_digest="sha256:args-v1",
        granted_capabilities=frozenset({"repo.write"}),
        lease=lease,
        now_epoch=1001,
    )
    assert replay.verdict == "DENY"
    assert replay.requirement_id == "REQ-LEASE-CONSUMED"


def test_devil_f1_protected_path_normalization_blocks_traversal_and_backslashes() -> None:
    req = _req()
    for adv_path in (
        "./.github/workflows/deploy.yml",
        "docs/../config/credentials/tok.env",
        "docs" + chr(92) + ".." + chr(92) + "config" + chr(92) + "credentials" + chr(92) + "tok.env",
        "../etc/passwd",
        "docs/ok.md" + chr(0) + ".github/workflows/x.yml",
    ):
        v = evaluate_step(
            req,
            project_id="custodium",
            operation_id="git.commit",
            risk_class="write_reversible",
            contract_digest="sha256:contract-v1",
            args_digest="sha256:args-v1",
            granted_capabilities=frozenset({"repo.write"}),
            target_paths=(adv_path,),
            now_epoch=1000,
        )
        assert v.verdict == "REQUIRE_OOB_CONFIRM", f"Bypassed for {adv_path!r}: {v}"
        assert v.requirement_id == "REQ-OOB-LEASE-REQUIRED"


def test_devil_f2_now_epoch_is_required_keyword_only_and_positive() -> None:
    sig = inspect.signature(evaluate_step)
    assert sig.parameters["now_epoch"].default is inspect.Parameter.empty
    assert sig.parameters["now_epoch"].kind is inspect.Parameter.KEYWORD_ONLY

    req = _req()
    for bad_now in (0, -5, True, False):
        v = evaluate_step(
            req,
            project_id="custodium",
            operation_id="git.commit",
            risk_class="read",
            contract_digest="sha256:contract-v1",
            args_digest="sha256:args-v1",
            granted_capabilities=frozenset({"repo.write"}),
            now_epoch=bad_now,  # type: ignore[arg-type]
        )
        assert v.verdict == "DENY"
        assert v.requirement_id == "REQ-CLOCK-INVALID"


def test_devil_f3_lease_project_id_binding_blocks_cross_project_replay() -> None:
    req = _req(allowed_projects=frozenset({"staging", "prod"}))
    staging_lease = _lease(project_id="staging")
    replay = evaluate_step(
        req,
        project_id="prod",
        operation_id="git.commit",
        risk_class="write_irreversible",
        contract_digest="sha256:contract-v1",
        args_digest="sha256:args-v1",
        granted_capabilities=frozenset({"repo.write"}),
        lease=staging_lease,
        now_epoch=1000,
    )
    assert replay.verdict == "DENY"
    assert replay.requirement_id == "REQ-LEASE-MISMATCH"
    assert staging_lease.consumed is False

    ok = evaluate_step(
        req,
        project_id="staging",
        operation_id="git.commit",
        risk_class="write_irreversible",
        contract_digest="sha256:contract-v1",
        args_digest="sha256:args-v1",
        granted_capabilities=frozenset({"repo.write"}),
        lease=staging_lease,
        now_epoch=1000,
    )
    assert ok.verdict == "ALLOW"
    assert ok.requirement_id == "REQ-OOB-LEASE-VERIFIED"
    assert staging_lease.consumed is True
