"""EVOLVE-01 4/4 C137 qualification test suite.

Exercises all four frozen criteria for package EVOLVE-01:
- EVOLVE-01-1: Bounded owner-tick runner (no duplicate scheduler), finite cadence,
  allowed scope, cumulative budgets (max_runs, max_cost_usd, max_wall_ms),
  atomic durable checkpointing and tamper detection.
- EVOLVE-01-2: Complete OBS-01 gap -> hypothesis -> provenance -> candidate ->
  focused checks -> immutable LIB-02 admission; unadmitted/draft refusal
  (NOT_FOUND, 0 adapter calls) vs clean admitted immutable reuse.
- EVOLVE-01-3: Pre-enrolled fixed paired workload assessment accounting for all
  costs (development, failed candidates, retries, execution); honest
  no_promotion on insufficient evidence or unrecovered amortized costs.
- EVOLVE-01-4: Explicit retain / promote / rollback / no_promotion decision
  receipts with evidence digests and LIB-02 archive/recovery control via
  Catalog.program_lifecycle and LifecycleAuthority.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from pathlib import Path

import pytest

from custodium import TOOL_NAMES
from custodium.adapters import FixtureAdapter
from custodium.bootstrap import fixtures_dir
from custodium.catalog import LIFECYCLE_MANAGE_SCOPE, Catalog, LifecycleAuthority
from custodium.errors import INVALID_REQUEST, NOT_FOUND, CustodiumError
from custodium.evolve01 import (
    ADMITTED_SCHEDULER_MODE,
    CANDIDATE_DEFECTIVE_DRAFT_JS,
    CANDIDATE_INPUT_SCHEMA,
    CANDIDATE_OUTPUT_SCHEMA,
    CANDIDATE_PROGRAM_ID,
    CANDIDATE_REVISION_V1,
    CANDIDATE_V1_JS,
    CLOCK_MODE_REAL_UTC,
    DEFAULT_OWNER,
    EVOLVE_REAL_OWNER_TICK_SCHEMA,
    INCUMBENT_PROGRAM_ID,
    INCUMBENT_REVISION,
    NOT_CLAIMED,
    NOT_MEASURED,
    BoundedEvolutionRunner,
    CountingAdapter,
    CumulativeBudget,
    DevelopmentAttemptRecord,
    EphemeralLibraryRepo,
    OwnerJobSpec,
    PromotionCriteria,
    WorkloadCase,
    _digest_obj,
    build_decision_receipt,
    build_library_package,
    decide_evolution_outcome,
    detect_obs01_gap,
    evaluate_paired_workload,
    formulate_hypothesis,
    main as evolve01_main,
    run_focused_candidate_checks,
    verify_lifecycle_archive_and_recovery,
)
from custodium.gateway import Gateway
from custodium.library_import import import_package
from custodium.obs_export import CentralIngestStore
from custodium.ports import Actor, FilePolicy, MemorySecrets


def _make_base_env(tmp_path: Path):
    cat_path = tmp_path / "catalog.db"
    catalog = Catalog(cat_path)
    for f in sorted((fixtures_dir() / "interfaces").glob("*.json")):
        catalog.register_interface(json.loads(f.read_text(encoding="utf-8")))
    for f in sorted((fixtures_dir() / "projects").glob("*.json")):
        catalog.register_project(json.loads(f.read_text(encoding="utf-8")))

    lib_repo = EphemeralLibraryRepo(tmp_path / "library")
    seeded = json.loads((fixtures_dir() / "programs" / "items.titles.json").read_text(encoding="utf-8"))
    inc_rec, inc_files = build_library_package(
        program_id=INCUMBENT_PROGRAM_ID,
        revision=INCUMBENT_REVISION,
        semver="1.0.0",
        title=seeded["title"],
        purpose=seeded["purpose"],
        tags=seeded["tags"],
        use_cases=seeded["use_cases"],
        source_js=(fixtures_dir() / "programs" / "items.titles.js").read_text(encoding="utf-8"),
        input_schema=seeded["input_schema"],
        output_schema=seeded["output_schema"],
        requires=seeded["requires"],
        budgets=seeded["limits"],
        authoring_basis="human",
    )
    inc_path = f"programs/items/{INCUMBENT_PROGRAM_ID}/revisions/{INCUMBENT_REVISION}"
    inc_commit = lib_repo.commit_package(inc_path, inc_rec, inc_files)
    import_package(catalog, str(lib_repo.root), inc_commit, inc_path, DEFAULT_OWNER)

    alice = Actor(actor_id="alice", namespace="demo")
    bob = Actor(actor_id="bob", namespace="demo")
    policy = FilePolicy(
        {
            alice.principal: {
                "projects": {"demo-work": ["read"], "demo-notes": ["read"]},
                "programs": [INCUMBENT_PROGRAM_ID, CANDIDATE_PROGRAM_ID],
            },
            bob.principal: {"projects": {}, "programs": []},
        }
    )
    datasets_dir = fixtures_dir() / "datasets"
    counter = CountingAdapter(FixtureAdapter.from_dir(datasets_dir))
    gateway = Gateway(catalog, policy, MemorySecrets({}), {"fixture": counter})
    return catalog, cat_path, lib_repo, gateway, counter, alice, bob, datasets_dir


# ==================================================================== EVOLVE-01-1
def test_evolve01_1_rejects_duplicate_scheduler_and_invalid_bounds():
    valid_budget = CumulativeBudget(max_runs=3, max_cost_usd=1.0, max_wall_ms=5000.0)
    with pytest.raises(ValueError, match="duplicate schedulers"):
        OwnerJobSpec(
            job_id="custom-cron",
            owner_subject="owner/test",
            cadence_seconds=60,
            allowed_scopes=("items.list/1",),
            budget=valid_budget,
            scheduler_mode="internal_daemon",
        ).validate()

    for bad_cadence in (0, -10, 8 * 24 * 3600):
        with pytest.raises(ValueError, match="cadence_seconds"):
            OwnerJobSpec(
                job_id="owner.tick",
                owner_subject="owner/test",
                cadence_seconds=bad_cadence,
                allowed_scopes=("items.list/1",),
                budget=valid_budget,
            ).validate()

    with pytest.raises(ValueError, match="allowed_scopes"):
        OwnerJobSpec(
            job_id="owner.tick",
            owner_subject="owner/test",
            cadence_seconds=60,
            allowed_scopes=(),
            budget=valid_budget,
        ).validate()

    for bad_budget in (
        CumulativeBudget(max_runs=0, max_cost_usd=1.0, max_wall_ms=100.0),
        CumulativeBudget(max_runs=1, max_cost_usd=0.0, max_wall_ms=100.0),
        CumulativeBudget(max_runs=1, max_cost_usd=math.inf, max_wall_ms=100.0),
        CumulativeBudget(max_runs=1, max_cost_usd=1.0, max_wall_ms=-1.0),
        CumulativeBudget(max_runs=1, max_cost_usd=1.0, max_wall_ms=math.nan),
    ):
        with pytest.raises(ValueError):
            bad_budget.validate()


def test_evolve01_1_enforces_scope_cadence_cumulative_budgets_and_checkpoint_integrity(tmp_path):
    cp_path = tmp_path / "checkpoint.json"
    spec = OwnerJobSpec(
        job_id="custodium-brain.2h-tick",
        owner_subject="owner/evolve",
        cadence_seconds=3600,
        allowed_scopes=("items.list/1",),
        budget=CumulativeBudget(max_runs=3, max_cost_usd=0.50, max_wall_ms=1000.0),
        scheduler_mode=ADMITTED_SCHEDULER_MODE,
    )
    runner = BoundedEvolutionRunner(spec, cp_path)
    calls = 0

    def _work(_cp):
        nonlocal calls
        calls += 1
        return {"decision": "no_promotion", "cost_usd": 0.30, "reported_wall_ms": 200.0, "obs_seq_end": calls * 3}

    # Out-of-scope tick refused with zero work
    r_scope = runner.run_tick(target_scope="evil.scope/1", work_fn=_work, now_epoch_s=10_000.0)
    assert r_scope["status"] == "refused_out_of_scope" and calls == 0
    assert r_scope["duplicate_scheduler_created"] is False

    # First valid tick completes and writes durable checkpoint
    r1 = runner.run_tick(target_scope="items.list/1", work_fn=_work, now_epoch_s=10_000.0)
    assert r1["status"] == "completed" and calls == 1 and cp_path.exists()
    cp1 = runner.load_checkpoint()
    assert cp1["runs_completed"] == 1 and cp1["last_obs_seq"] == 3 and cp1["cumulative_cost_usd"] == 0.3

    # Re-tick inside cadence window is skipped cleanly
    r_cad = runner.run_tick(target_scope="items.list/1", work_fn=_work, now_epoch_s=10_500.0)
    assert r_cad["status"] == "skipped_cadence" and calls == 1

    # Second tick after cadence succeeds, pushing cumulative_cost_usd to 0.60 >= 0.50
    r2 = runner.run_tick(target_scope="items.list/1", work_fn=_work, now_epoch_s=14_000.0)
    assert r2["status"] == "completed" and calls == 2

    # Third tick stopped by cumulative max_cost_usd budget
    r_cost = runner.run_tick(target_scope="items.list/1", work_fn=_work, now_epoch_s=20_000.0)
    assert r_cost["status"] == "stopped_budget_exhausted"
    assert r_cost["work_summary"]["exhausted_dimension"] == "max_cost_usd" and calls == 2

    # Separate wall_ms exhaustion check
    wall_runner = BoundedEvolutionRunner(
        OwnerJobSpec(
            job_id="owner.wall-test",
            owner_subject="owner/evolve",
            cadence_seconds=10,
            allowed_scopes=("items.list/1",),
            budget=CumulativeBudget(max_runs=5, max_cost_usd=10.0, max_wall_ms=100.0),
        ),
        tmp_path / "cp-wall.json",
    )
    rw1 = wall_runner.run_tick(
        target_scope="items.list/1",
        work_fn=lambda _cp: {"decision": "no_promotion", "reported_wall_ms": 150.0, "cost_usd": 0.0},
        now_epoch_s=1000.0,
    )
    assert rw1["status"] == "completed"
    rw2 = wall_runner.run_tick(
        target_scope="items.list/1",
        work_fn=lambda _cp: {"decision": "no_promotion"},
        now_epoch_s=2000.0,
    )
    assert rw2["status"] == "stopped_budget_exhausted"
    assert rw2["work_summary"]["exhausted_dimension"] == "max_wall_ms"

    # Separate max_runs exhaustion check
    runs_runner = BoundedEvolutionRunner(
        OwnerJobSpec(
            job_id="owner.runs-test",
            owner_subject="owner/evolve",
            cadence_seconds=10,
            allowed_scopes=("items.list/1",),
            budget=CumulativeBudget(max_runs=1, max_cost_usd=10.0, max_wall_ms=10_000.0),
        ),
        tmp_path / "cp-runs.json",
    )
    rr1 = runs_runner.run_tick(
        target_scope="items.list/1",
        work_fn=lambda _cp: {"decision": "no_promotion", "cost_usd": 0.0},
        now_epoch_s=1000.0,
    )
    assert rr1["status"] == "completed"
    rr2 = runs_runner.run_tick(
        target_scope="items.list/1",
        work_fn=lambda _cp: {"decision": "no_promotion"},
        now_epoch_s=2000.0,
    )
    assert rr2["status"] == "stopped_budget_exhausted"
    assert rr2["work_summary"]["exhausted_dimension"] == "max_runs"

    # Tampered checkpoint fails closed
    tampered = json.loads(cp_path.read_text(encoding="utf-8"))
    tampered["runs_attempted"] = 0
    cp_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="digest verification failed"):
        runner.load_checkpoint()


# ==================================================================== EVOLVE-01-2
def test_evolve01_2_evidence_loop_unadmitted_refusal_and_lib02_admission(tmp_path):
    catalog, cat_path, lib_repo, gateway, counter, alice, bob, _ = _make_base_env(tmp_path)
    spool_dir = tmp_path / "spools"
    central = CentralIngestStore(tmp_path / "central.db")

    # Generate real OBS-01 truncated multi-step invocation
    seed = gateway.execute(
        alice,
        {
            "program_id": INCUMBENT_PROGRAM_ID,
            "revision": INCUMBENT_REVISION,
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 2, "page_size": 1},
        },
    )
    assert seed["state"] == "succeeded" and seed["result"]["complete"] is False

    gap = detect_obs01_gap(
        catalog=catalog,
        cat_path=cat_path,
        gateway=gateway,
        actor=alice,
        spool_dir=spool_dir,
        central_store=central,
        since_seq=0,
        producer_id="test-evolve01",
        incarnation="inc-test-gap",
    )
    assert gap["obs_facts_count"] >= 3
    assert seed["invocation_id"] in gap["truncated_invocations"]
    assert gap["candidate_present_before"] is False

    hyp = formulate_hypothesis(gap, PromotionCriteria())
    assert hyp["observed_gap_digest"] == gap["gap_digest"] and hyp["hypothesis_digest"].startswith("sha256:")

    # Focused checks catch defective draft
    limits = {"max_calls": 8, "wall_time_ms": 5000, "memory_mib": 32, "max_output_bytes": 65536}
    pages = [{"items": [{"id": "t-01", "title": "Synthetic task 1", "state": "open"}], "next_cursor": None}]
    bad_chk = run_focused_candidate_checks(
        source_js=CANDIDATE_DEFECTIVE_DRAFT_JS,
        input_schema={**CANDIDATE_INPUT_SCHEMA, "additionalProperties": True},
        output_schema=CANDIDATE_OUTPUT_SCHEMA,
        limits=limits,
        dataset_pages=pages,
        sample_input={"project_id": "demo-work", "state": "open", "limit": 1},
        expected_result={
            "project_id": "demo-work",
            "state": "open",
            "count": 1,
            "titles": ["Synthetic task 1"],
            "complete": True,
            "continuation": None,
        },
    )
    assert bad_chk["passed"] is False and bad_chk["checks"]["input_schema_closed_object"] is False

    good_chk = run_focused_candidate_checks(
        source_js=CANDIDATE_V1_JS,
        input_schema=CANDIDATE_INPUT_SCHEMA,
        output_schema=CANDIDATE_OUTPUT_SCHEMA,
        limits=limits,
        dataset_pages=pages,
        sample_input={"project_id": "demo-work", "state": "open", "limit": 1},
        expected_result={
            "project_id": "demo-work",
            "state": "open",
            "count": 1,
            "titles": ["Synthetic task 1"],
            "complete": True,
            "continuation": None,
        },
    )
    assert good_chk["passed"] is True

    # Draft/unadmitted candidate MUST NOT execute or describe (0 adapter calls)
    calls_before = counter.calls
    with pytest.raises(CustodiumError) as e_desc:
        gateway.describe(alice, CANDIDATE_PROGRAM_ID)
    assert e_desc.value.code == NOT_FOUND
    with pytest.raises(CustodiumError) as e_exec:
        gateway.execute(
            alice,
            {"program_id": CANDIDATE_PROGRAM_ID, "arguments": {"project_id": "demo-work", "state": "open", "limit": 2}},
        )
    assert e_exec.value.code == NOT_FOUND

    # Committing to Git alone still does NOT admit or activate the candidate
    pkg_path = f"programs/items/{CANDIDATE_PROGRAM_ID}/revisions/{CANDIDATE_REVISION_V1}"
    rec, files = build_library_package(
        program_id=CANDIDATE_PROGRAM_ID,
        revision=CANDIDATE_REVISION_V1,
        semver="1.0.0",
        title="Summarize items by state",
        purpose="Bounded summary over items.list/1",
        tags=["items", "summary"],
        use_cases=["summarize items"],
        source_js=CANDIDATE_V1_JS,
        input_schema=CANDIDATE_INPUT_SCHEMA,
        output_schema=CANDIDATE_OUTPUT_SCHEMA,
        requires=["items.list/1"],
        budgets=limits,
    )
    tampered_files = {**files, "program.js": files["program.js"] + b"\n// tamper\n"}
    bad_commit = lib_repo.commit_package(pkg_path, rec, tampered_files)
    with pytest.raises(CustodiumError) as e_tamp:
        import_package(catalog, str(lib_repo.root), bad_commit, pkg_path, DEFAULT_OWNER)
    assert e_tamp.value.code == INVALID_REQUEST

    good_commit = lib_repo.commit_package(pkg_path, rec, files)
    with pytest.raises(CustodiumError) as e_pre_imp:
        gateway.execute(
            alice,
            {"program_id": CANDIDATE_PROGRAM_ID, "arguments": {"project_id": "demo-work", "state": "open", "limit": 2}},
        )
    assert e_pre_imp.value.code == NOT_FOUND
    assert counter.calls == calls_before

    # Explicit LIB-02 immutable admission enables clean reuse for authorized caller only
    admitted = import_package(catalog, str(lib_repo.root), good_commit, pkg_path, DEFAULT_OWNER)
    assert admitted["changed"] is True

    r_work = gateway.execute(
        alice,
        {
            "mode": "reuse",
            "program_id": CANDIDATE_PROGRAM_ID,
            "revision": CANDIDATE_REVISION_V1,
            "expected_contract_digest": admitted["contract_digest"],
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 3, "page_size": 2},
        },
    )
    assert r_work["state"] == "succeeded" and r_work["result"]["count"] == 3

    r_notes = gateway.execute(
        alice,
        {
            "mode": "reuse",
            "program_id": CANDIDATE_PROGRAM_ID,
            "revision": CANDIDATE_REVISION_V1,
            "expected_contract_digest": admitted["contract_digest"],
            "arguments": {"project_id": "demo-notes", "state": "closed", "limit": 2, "page_size": 1},
        },
    )
    assert r_notes["state"] == "succeeded" and r_notes["result"]["count"] == 2

    # Unauthorized principal refused with zero adapter calls
    calls_before_bob = counter.calls
    with pytest.raises(CustodiumError) as e_bob:
        gateway.execute(
            bob,
            {
                "mode": "reuse",
                "program_id": CANDIDATE_PROGRAM_ID,
                "revision": CANDIDATE_REVISION_V1,
                "expected_contract_digest": admitted["contract_digest"],
                "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
            },
        )
    assert e_bob.value.code == NOT_FOUND and counter.calls == calls_before_bob


# ==================================================================== EVOLVE-01-3 & EVOLVE-01-4
def test_evolve01_3_paired_assessment_costs_and_decision_branches(tmp_path):
    catalog, cat_path, lib_repo, gateway, counter, alice, bob, datasets_dir = _make_base_env(tmp_path)
    limits = {"max_calls": 8, "wall_time_ms": 5000, "memory_mib": 32, "max_output_bytes": 65536}
    pkg_path = f"programs/items/{CANDIDATE_PROGRAM_ID}/revisions/{CANDIDATE_REVISION_V1}"
    rec, files = build_library_package(
        program_id=CANDIDATE_PROGRAM_ID,
        revision=CANDIDATE_REVISION_V1,
        semver="1.0.0",
        title="Summarize items by state",
        purpose="Bounded summary over items.list/1",
        tags=["items", "summary"],
        use_cases=["summarize items"],
        source_js=CANDIDATE_V1_JS,
        input_schema=CANDIDATE_INPUT_SCHEMA,
        output_schema=CANDIDATE_OUTPUT_SCHEMA,
        requires=["items.list/1"],
        budgets=limits,
    )
    commit = lib_repo.commit_package(pkg_path, rec, files)
    admitted = import_package(catalog, str(lib_repo.root), commit, pkg_path, DEFAULT_OWNER)

    attempts = [
        DevelopmentAttemptRecord(1, CANDIDATE_PROGRAM_ID, "draft-1", "failed_check", 12.5, 2, 3, 0.0, "schema open"),
        DevelopmentAttemptRecord(2, CANDIDATE_PROGRAM_ID, CANDIDATE_REVISION_V1, "admitted", 8.0, 5, 0, 0.0, None),
    ]
    cases = [
        WorkloadCase("c1", "work_tasks", "demo-work", "open", limit=4, page_size=2),
        WorkloadCase("c2", "notes_items", "demo-notes", "closed", limit=3, page_size=1),
    ]
    strict = PromotionCriteria(min_paired_trials=10, min_task_families=2)
    assessment = evaluate_paired_workload(
        catalog=catalog,
        cat_path=cat_path,
        gateway=gateway,
        counter=counter,
        actor=alice,
        unauthorized_actor=bob,
        datasets_dir=datasets_dir,
        cases=cases,
        candidate_program_id=CANDIDATE_PROGRAM_ID,
        candidate_revision=CANDIDATE_REVISION_V1,
        candidate_contract_digest=admitted["contract_digest"],
        candidate_code_digest=admitted["code_digest"],
        development_attempts=attempts,
        criteria=strict,
        spool_dir=tmp_path / "spools",
        central_store=CentralIngestStore(tmp_path / "central.db"),
        obs_since_seq=0,
        producer_id="test-evolve01-3",
    )

    assert assessment["quality"]["quality_parity"] is True
    assert assessment["authority"]["authority_violations"] == 0
    assert assessment["authority"]["unauthorized_adapter_calls"] == 0
    assert assessment["coverage"]["coverage_complete"] is True
    assert assessment["costs"]["failed_attempts_count"] == 1
    assert assessment["costs"]["retry_count"] == 1
    assert assessment["costs"]["development_total_wall_ms"] == 20.5
    assert assessment["costs"]["failed_and_retry_wall_ms"] == 12.5
    assert assessment["costs"]["round_trip_reduction_pct"] > 0
    assert assessment["costs"]["boundary_accounting"]["outer_agent_llm_calls"] == NOT_MEASURED

    # Insufficient sample size -> explicit no_promotion (never invents gain)
    d_no_promo = decide_evolution_outcome(assessment, strict, candidate_currently_active=False)
    assert d_no_promo["decision"] == "no_promotion"
    assert any("insufficient_paired_sample_size" in r for r in d_no_promo["reasons"])

    # Same insufficient evidence when candidate is already active -> retain
    d_retain = decide_evolution_outcome(assessment, strict, candidate_currently_active=True)
    assert d_retain["decision"] == "retain"

    # Explicit promote ONLY when all gates genuinely pass
    permissive = PromotionCriteria(
        min_paired_trials=2,
        min_task_families=2,
        min_round_trip_reduction_pct=10.0,
        max_amortized_wall_ratio=100.0,
    )
    d_promote = decide_evolution_outcome(assessment, permissive, candidate_currently_active=False)
    assert d_promote["decision"] == "promote"
    assert all(d_promote["gate_checks"].values())

    # Quality regression on active candidate -> rollback
    regressed = json.loads(json.dumps(assessment))
    regressed["quality"]["quality_parity"] = False
    d_rollback = decide_evolution_outcome(regressed, permissive, candidate_currently_active=True)
    assert d_rollback["decision"] == "rollback"
    assert "quality_regression_or_mismatch" in d_rollback["reasons"]

    # EVOLVE-01-4: Lifecycle archive, unauthorized refusal, stale refusal, restore, re-archive
    authority = LifecycleAuthority(subject="owner/evolve01", scopes=(LIFECYCLE_MANAGE_SCOPE,), verified=True)
    lc_ctrl = verify_lifecycle_archive_and_recovery(
        catalog=catalog,
        gateway=gateway,
        counter=counter,
        actor=alice,
        program_id=CANDIDATE_PROGRAM_ID,
        revision=CANDIDATE_REVISION_V1,
        contract_digest=admitted["contract_digest"],
        authority=authority,
        incumbent_program_id=INCUMBENT_PROGRAM_ID,
        incumbent_revision=INCUMBENT_REVISION,
        prior_invocation_id=assessment["candidate_invocation_ids"][0],
        archive_reason="test no_promotion archive",
    )
    assert lc_ctrl["final_program_lifecycle_state"] == "archived"
    assert lc_ctrl["incumbent_still_executable"] is True
    assert lc_ctrl["restored_execution_state"] == "succeeded"

    receipt = build_decision_receipt(
        decision_outcome=d_no_promo,
        candidate_program_id=CANDIDATE_PROGRAM_ID,
        candidate_revision=CANDIDATE_REVISION_V1,
        incumbent_program_id=INCUMBENT_PROGRAM_ID,
        incumbent_revision=INCUMBENT_REVISION,
        evidence_digests={"assessment_digest": assessment["assessment_digest"]},
        archival_and_recovery=lc_ctrl,
    )
    assert receipt["decision"] == "no_promotion"
    expected_dig = _digest_obj({k: v for k, v in receipt.items() if k != "receipt_digest"})
    assert receipt["receipt_digest"] == expected_dig


def test_evolve01_full_qualification_and_cli_receipt(tmp_path):
    out_file = tmp_path / "evolve01-receipt.json"
    rc = evolve01_main(["--out", str(out_file)])
    assert rc == 0 and out_file.exists()

    receipt = json.loads(out_file.read_text(encoding="utf-8"))
    assert receipt["overall_verdict"] == "PASS"
    assert receipt["criteria_verdicts"] == {
        "EVOLVE-01-1": "PASS",
        "EVOLVE-01-2": "PASS",
        "EVOLVE-01-3": "PASS",
        "EVOLVE-01-4": "PASS",
    }
    assert receipt["secrets_present"] is False

    # Verify canonical qualification digest
    recomputed = _digest_obj({k: v for k, v in receipt.items() if k != "qualification_digest"})
    assert receipt["qualification_digest"] == recomputed

    # EVOLVE-01-1 checks
    e1 = receipt["evolve01_1_bounded_runner"]
    assert e1["owner_job"]["duplicate_scheduler_created"] is False
    assert e1["out_of_scope_refusal"]["status"] == "refused_out_of_scope"
    assert e1["tick1_receipt"]["status"] == "completed"
    assert e1["cadence_skip_receipt"]["status"] == "skipped_cadence"
    assert e1["tick2_rollback_receipt"]["status"] == "completed"
    assert e1["budget_exhausted_receipt"]["status"] == "stopped_budget_exhausted"
    assert e1["final_checkpoint"]["runs_completed"] == 2
    assert e1["final_checkpoint"]["history_digests"] == [
        e1["tick1_receipt"]["tick_digest"],
        e1["tick2_rollback_receipt"]["tick_digest"],
    ]

    # EVOLVE-01-2 checks (including served 3-tool MCP)
    e2 = receipt["evolve01_2_evidence_loop"]
    assert e2["unadmitted_refusal_proof"]["adapter_calls_during_unadmitted_attempts"] == 0
    assert e2["unadmitted_refusal_proof"]["run_code"] == NOT_FOUND
    assert e2["unadmitted_refusal_proof"]["git_commit_before_import_code"] == NOT_FOUND
    assert e2["focused_checks"]["attempt_1_defective"]["passed"] is False
    assert e2["focused_checks"]["attempt_2_passing"]["passed"] is True
    assert e2["served_mcp_check"]["tools"] == list(TOOL_NAMES)
    assert e2["served_mcp_check"]["unauthenticated_mcp_status"] == 401
    assert e2["served_mcp_check"]["unadmitted_program_error_code"] == NOT_FOUND
    assert e2["served_mcp_check"]["admitted_reuse_state"] == "succeeded"

    # EVOLVE-01-3 checks
    e3 = receipt["evolve01_3_paired_assessment"]
    assert e3["quality"]["quality_parity"] is True
    assert e3["authority"]["authority_violations"] == 0
    assert e3["coverage"]["coverage_complete"] is True
    assert e3["costs"]["failed_attempts_count"] == 1
    assert e3["costs"]["retry_count"] == 1

    # EVOLVE-01-4 checks (both honest no_promotion + rollback/archive control)
    e4 = receipt["evolve01_4_decisions_and_lifecycle"]
    assert e4["primary_no_promotion_receipt"]["decision"] == "no_promotion"
    assert e4["primary_no_promotion_receipt"]["archival_and_recovery_constraints"]["final_program_lifecycle_state"] == "archived"
    assert e4["primary_no_promotion_receipt"]["archival_and_recovery_constraints"]["restored_execution_state"] == "succeeded"
    assert e4["rollback_control_receipt"]["decision"] == "rollback"
    assert e4["rollback_control_receipt"]["archival_and_recovery_constraints"]["final_program_lifecycle_state"] == "archived"
    assert e4["rollback_control_receipt"]["archival_and_recovery_constraints"]["incumbent_still_executable"] is True
    assert e4["rollback_v2_quality"]["false_acceptance_count"] == 2
    assert e4["rollback_v2_quality"]["false_refusal_count"] == 0

    # Honest NOT_MEASURED boundaries
    nm = receipt["honest_not_measured_boundaries"]
    assert nm["outer_agent_llm_calls"] == NOT_MEASURED
    assert nm["external_model_cost_usd"] == NOT_MEASURED
    assert nm["production_workload_generalization"] == NOT_CLAIMED


def test_evolve01_1_real_wall_clock_owner_tick_cli_and_cadence_gate(tmp_path):
    """Exercise real-UTC-wall-clock CLI mode bound to an admitted owner job and persistent checkpoint.

    Tick 1 executes under real system UTC clock (no injected clock) and atomically writes
    the checkpoint. Immediate tick 2 reads back the exact same checkpoint from disk and
    enforces real wall-clock ``skipped_cadence`` without injecting any fake clock.
    """
    cp_path = tmp_path / "custodium-evolve" / "checkpoint.json"
    tick1_out = tmp_path / "tick1-receipt.json"
    tick2_out = tmp_path / "tick2-receipt.json"

    owner_job_id = "pax-arcana-task-747-monitoring-tick"
    owner_role = "Pax-Arcana"

    t_before = time.time()
    rc1 = evolve01_main(
        [
            "--real-clock",
            "--owner-job-id",
            owner_job_id,
            "--owner-role",
            owner_role,
            "--checkpoint-path",
            str(cp_path),
            "--cadence-seconds",
            "1800",
            "--out",
            str(tick1_out),
        ]
    )
    t_after_tick1 = time.time()
    assert rc1 == 0 and cp_path.exists() and tick1_out.exists()

    cp_sha256_after_tick1 = hashlib.sha256(cp_path.read_bytes()).hexdigest()
    r1 = json.loads(tick1_out.read_text(encoding="utf-8"))
    assert r1["schema"] == EVOLVE_REAL_OWNER_TICK_SCHEMA
    assert r1["mode"] == "real_owner_tick"
    assert r1["clock_mode"] == CLOCK_MODE_REAL_UTC
    assert r1["injected_clock_used"] is False
    assert r1["tick_receipt"]["clock_mode"] == CLOCK_MODE_REAL_UTC
    assert r1["tick_receipt"]["injected_clock_used"] is False
    assert r1["owner_job"]["job_id"] == owner_job_id
    assert r1["owner_job"]["owner_role"] == owner_role
    assert r1["owner_job"]["owner_subject"] == owner_role
    assert r1["owner_job"]["scheduler_mode"] == ADMITTED_SCHEDULER_MODE
    assert r1["owner_job"]["duplicate_scheduler_created"] is False
    assert r1["owner_job"]["cadence_seconds"] == 1800
    assert r1["status"] == "completed"
    assert r1["work_executed"] is True
    assert r1["decision"] == "no_promotion"
    assert r1["checkpoint_path"] == str(cp_path)
    assert r1["checkpoint_existed_before"] is False
    assert r1["checkpoint_exists_after"] is True
    assert r1["checkpoint_sha256"] == cp_sha256_after_tick1
    assert r1["tick_receipt"]["checkpoint_sha256"] == cp_sha256_after_tick1
    assert r1["checkpoint_readback_verified"] is True
    assert r1["checkpoint_state"]["runs_completed"] == 1
    assert r1["checkpoint_state"]["job_id"] == owner_job_id
    assert r1["checkpoint_state"]["owner_subject"] == owner_role
    assert r1["invoked_at_utc"].endswith("Z")
    assert r1["completed_at_utc"].endswith("Z")
    assert r1["tick_receipt"]["tick_utc"].endswith("Z")
    assert (t_before - 1.0) <= r1["invoked_epoch_s"] <= (t_after_tick1 + 1.0)
    assert r1["secrets_present"] is False
    assert r1["receipt_digest"] == _digest_obj({k: v for k, v in r1.items() if k != "receipt_digest"})

    # Immediate second invocation using real UTC wall clock must enforce skipped_cadence
    rc2 = evolve01_main(
        [
            "--real-clock",
            "--owner-job-id",
            owner_job_id,
            "--owner-role",
            owner_role,
            "--checkpoint-path",
            str(cp_path),
            "--cadence-seconds",
            "1800",
            "--out",
            str(tick2_out),
        ]
    )
    assert rc2 == 0 and tick2_out.exists()

    cp_sha256_after_tick2 = hashlib.sha256(cp_path.read_bytes()).hexdigest()
    assert cp_sha256_after_tick2 == cp_sha256_after_tick1

    r2 = json.loads(tick2_out.read_text(encoding="utf-8"))
    assert r2["schema"] == EVOLVE_REAL_OWNER_TICK_SCHEMA
    assert r2["clock_mode"] == CLOCK_MODE_REAL_UTC
    assert r2["injected_clock_used"] is False
    assert r2["tick_receipt"]["clock_mode"] == CLOCK_MODE_REAL_UTC
    assert r2["tick_receipt"]["injected_clock_used"] is False
    assert r2["status"] == "skipped_cadence"
    assert r2["work_executed"] is False
    assert r2["decision"] is None
    assert r2["checkpoint_existed_before"] is True
    assert r2["checkpoint_exists_after"] is True
    assert r2["checkpoint_sha256_before"] == cp_sha256_after_tick1
    assert r2["checkpoint_sha256"] == cp_sha256_after_tick1
    assert r2["checkpoint_readback_verified"] is True
    assert r2["checkpoint_state"]["runs_completed"] == 1
    elapsed_s = r2["tick_receipt"]["work_summary"]["seconds_since_last_run"]
    assert 0.0 <= elapsed_s < 1800.0
    assert r2["secrets_present"] is False
    assert r2["receipt_digest"] == _digest_obj({k: v for k, v in r2.items() if k != "receipt_digest"})

    # Owner-job mismatch against existing checkpoint must fail closed
    with pytest.raises(ValueError, match="does not match OwnerJobSpec"):
        evolve01_main(
            [
                "--real-clock",
                "--owner-job-id",
                "other-unauthorized-job",
                "--owner-role",
                owner_role,
                "--checkpoint-path",
                str(cp_path),
                "--cadence-seconds",
                "1800",
            ]
        )
