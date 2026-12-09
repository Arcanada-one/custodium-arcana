"""FLOW-01 4/4 C137 qualification test suite.

Exercises all four frozen criteria for package FLOW-01:
- FLOW-01-1: Versioned resolver/worker contract (custodium.flow-resolver/1) exposing
  immediate, ambiguous, denied, unavailable/missing (linking native research/curator
  route + Muneral work-item pointer, never auto-executing draft source), and
  authorized_pending.
- FLOW-01-2: Bounded conditional composite worker (BoundedCompositeWorker) executing
  real typed Gateway operations under a shared deadline/cost/call budget and verified
  authority, persisting durable child_invocation_id + parent lineage and attributable
  outcome receipts.
- FLOW-01-3: Duplicate submission convergence (0 duplicate child work), changed-intent
  conflict, restart/resume from durable SQLite (including OutcomeUnknown reconciliation),
  explicit cancel preserving completed records, and revoked/changed-binding controls
  denying unauthorized dispatch and result release.
- FLOW-01-4: Optional bounded follow-up/watch manager (BoundedWatchManager) under
  explicit SchedulerAuthority with mandatory expiry, destination, and check_budget;
  watch_suggestion alone schedules nothing (active_watches == 0); cancelling watch A
  does not stop unrelated watch B; budget and expiry auto-terminate cleanly.
- End-to-end served 3-tool Streamable HTTP MCP (/mcp) with AuthArcanaAuthPort + CLI receipt.
"""

from __future__ import annotations

import json
import math
import os
import stat
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from custodium import TOOL_NAMES
from custodium.auth_arcana_port import AuthArcanaAuthPort
from custodium.catalog import Catalog
from custodium.digest import digest
from custodium.errors import (
    ARGUMENTS_REQUIRED,
    AUTHZ_DENIED,
    BUDGET_EXCEEDED,
    IDEMPOTENCY_CONFLICT,
    INCOMPATIBLE_OPERATION,
    INVALID_REQUEST,
    NOT_FOUND,
    OUTCOME_UNKNOWN,
    UNAVAILABLE,
    CustodiumError,
)
from custodium.flow01 import (
    ADMITTED_SCHEDULER_MODE,
    FLOW_QUAL_RECEIPT_SCHEMA,
    FLOW_RESOLVER_CONTRACT,
    NATIVE_MUNERAL_CORE_WORK_ITEM_ID,
    NATIVE_RESEARCH_CURATOR_ROUTE,
    NOT_MEASURED,
    SCHEDULER_BINDING_RECORD_SCHEMA,
    SCHEDULER_WATCH_SCOPE,
    BoundedCompositeWorker,
    BoundedWatchManager,
    CompositeStepSpec,
    FlowBudget,
    FlowStore,
    OutcomeResolver,
    SchedulerAuthority,
    StepCondition,
    WatchSuggestion,
    _DeterministicOpsAdapter,
    _format_utc,
    _register_flow01_catalog,
    run_flow01_qualification,
)
from custodium.gateway import Gateway
from custodium.ports import FilePolicy, MemorySecrets


def _make_env(tmp_path: Path):
    ns = "flow-test"
    cat_path = tmp_path / "catalog.db"
    flow_path = tmp_path / "flow.db"
    cat = Catalog(cat_path)
    digests = _register_flow01_catalog(cat, ns)
    store = FlowStore(flow_path)
    ops = _DeterministicOpsAdapter()

    alice_tok = f"tok-alice-{uuid.uuid4().hex}"
    bob_tok = f"tok-bob-{uuid.uuid4().hex}"
    auth = AuthArcanaAuthPort(default_namespace=ns)
    auth.register_binding(alice_tok, actor_id="alice", namespace=ns)
    auth.register_binding(bob_tok, actor_id="bob", namespace=ns)

    base_policy = FilePolicy(
        actors={
            f"{ns}/alice": {
                "projects": {
                    "ops-core": ["read", "write_reversible"],
                    "flow-runtime": ["read", "write_reversible"],
                },
                "visible": ["ops-restricted"],
                "programs": [
                    "prog.ops.inspect.quick",
                    "prog.ops.lookalike.alpha",
                    "prog.ops.lookalike.beta",
                ],
            },
            f"{ns}/bob": {
                "projects": {
                    "ops-core": ["read", "write_reversible"],
                    "flow-runtime": ["read", "write_reversible"],
                },
                "programs": ["prog.ops.inspect.quick"],
            },
        }
    )
    policy = auth.wrap_policy(base_policy)
    gateway = Gateway(cat, policy, MemorySecrets({}), {"det_ops": ops})
    worker = BoundedCompositeWorker(gateway, store, auth_port=auth)
    watch_mgr = BoundedWatchManager(gateway, store, auth_port=auth)
    alice = auth.authenticate(alice_tok)
    bob = auth.authenticate(bob_tok)
    assert alice is not None and bob is not None
    return {
        "ns": ns,
        "cat_path": cat_path,
        "flow_path": flow_path,
        "cat": cat,
        "store": store,
        "digests": digests,
        "ops": ops,
        "auth": auth,
        "base_policy": base_policy,
        "policy": policy,
        "gateway": gateway,
        "worker": worker,
        "watch_mgr": watch_mgr,
        "alice": alice,
        "bob": bob,
        "alice_tok": alice_tok,
        "bob_tok": bob_tok,
    }


def _cond_steps() -> list[CompositeStepSpec]:
    return [
        CompositeStepSpec(
            step_id="inspect",
            call_kind="operation",
            project_id="ops-core",
            operation_id="ops.inspect",
            arguments={"target_id": {"$from_input": "target_id"}},
            estimated_cost_usd=0.02,
        ),
        CompositeStepSpec(
            step_id="remediate_if_warn",
            call_kind="operation",
            project_id="ops-core",
            operation_id="ops.remediate",
            arguments={"record_id": {"$from_step": "inspect", "field": "record_id"}},
            estimated_cost_usd=0.05,
            when=StepCondition(step_id="inspect", field="status", op="equals", value="needs_remediation"),
        ),
        CompositeStepSpec(
            step_id="audit_if_healthy",
            call_kind="operation",
            project_id="ops-core",
            operation_id="ops.healthy.audit",
            arguments={"record_id": {"$from_step": "inspect", "field": "record_id"}},
            estimated_cost_usd=0.01,
            when=StepCondition(step_id="inspect", field="status", op="equals", value="healthy"),
        ),
    ]


def _sched_auth(
    *,
    verified: bool = True,
    revoked: bool = False,
    scopes: tuple[str, ...] = (SCHEDULER_WATCH_SCOPE,),
    expires_at: str | None = None,
    allowed_destinations: tuple[str, ...] = (
        "mailbox://flow-test/alice/inbox",
        "mailbox://flow-test/alice/alerts",
    ),
    max_budget: int = 10,
    max_ttl: int = 3600,
    scheduler_mode: str = ADMITTED_SCHEDULER_MODE,
) -> SchedulerAuthority:
    return SchedulerAuthority(
        subject="scheduler/arcanada-native",
        scheduler_id="arcanada.scheduler.native",
        scopes=scopes,
        verified=verified,
        revoked=revoked,
        expires_at=expires_at,
        allowed_destinations=allowed_destinations,
        max_allowed_check_budget=max_budget,
        max_allowed_ttl_seconds=max_ttl,
        scheduler_mode=scheduler_mode,
    )


# ==================================================================== FLOW-01-1


def test_flow01_1_versioned_contract_and_all_five_outcomes(tmp_path: Path):
    env = _make_env(tmp_path)
    healthy_flag = {"ops-core": True}
    resolver = OutcomeResolver(
        env["gateway"],
        env["worker"],
        auth_port=env["auth"],
        watch_manager=env["watch_mgr"],
        provider_health_fn=lambda pid: healthy_flag.get(pid, True),
    )
    alice = env["alice"]
    ops = env["ops"]

    # Unsupported contract version fails explicitly
    with pytest.raises(CustodiumError) as ei_ver:
        resolver.resolve(alice, {"contract_version": "custodium.flow-resolver/99", "query": "quickinspect"})
    assert ei_ver.value.code == INCOMPATIBLE_OPERATION

    # 1) immediate
    r_imm = resolver.resolve(
        alice,
        {
            "contract_version": FLOW_RESOLVER_CONTRACT,
            "query": "quickinspect",
            "arguments": {"project_id": "ops-core", "target_id": "ok-1"},
        },
    )
    assert r_imm["outcome"] == "immediate"
    assert r_imm["request_progress"] == "finished"
    assert r_imm["result_release"] == "allowed"
    assert r_imm["result"]["status"] == "healthy"
    assert r_imm["invocation_id"]
    assert ops.inspect_calls == 1

    # 2a) ambiguous: missing required arguments (0 dispatch)
    r_amb_args = resolver.resolve(
        alice,
        {
            "contract_version": FLOW_RESOLVER_CONTRACT,
            "query": "quickinspect",
            "arguments": {"project_id": "ops-core"},
        },
    )
    assert r_amb_args["outcome"] == "ambiguous"
    assert r_amb_args["reason_code"] == ARGUMENTS_REQUIRED
    assert "target_id" in r_amb_args["missing_arguments"]
    assert r_amb_args["effect_certainty"] == "not_dispatched"
    assert ops.inspect_calls == 1

    # 2b) ambiguous: tied permitted lookalikes (0 dispatch)
    r_amb_tie = resolver.resolve(
        alice,
        {"contract_version": FLOW_RESOLVER_CONTRACT, "query": "triage lookalike"},
    )
    assert r_amb_tie["outcome"] == "ambiguous"
    assert len(r_amb_tie["candidates"]) == 2
    assert ops.inspect_calls == 1

    # 3) denied: visible restricted operation without grant, decided BEFORE fallback
    r_den = resolver.resolve(
        alice,
        {"contract_version": FLOW_RESOLVER_CONTRACT, "query": "restricted purge"},
    )
    assert r_den["outcome"] == "denied"
    assert r_den["reason_code"] == AUTHZ_DENIED
    assert r_den["result_release"] == "withheld"
    assert r_den["curator_route"] == "arcanada/sec/access-curator"

    # 4a) unavailable/missing: links native research/curator route + Muneral pointer; NEVER auto-executes draft
    calls_before = ops.inspect_calls + ops.remediate_calls
    r_miss = resolver.resolve(
        alice,
        {
            "contract_version": FLOW_RESOLVER_CONTRACT,
            "query": "nonexistent invoice reconciliation method",
            "draft_source": "function step(){ return { result: { injected: true } }; }",
        },
    )
    assert r_miss["outcome"] == "unavailable"
    assert r_miss["classification"] == "missing"
    assert r_miss["draft_source_auto_executed"] is False
    assert r_miss["research_route"]["curator_route"] == NATIVE_RESEARCH_CURATOR_ROUTE
    assert (
        r_miss["research_route"]["muneral_work_item_pointer"]["existing_work_item_id"]
        == NATIVE_MUNERAL_CORE_WORK_ITEM_ID
    )
    assert r_miss["research_route"]["draft_source_rejected"] is True
    assert r_miss["research_route"]["draft_source_sha256"].startswith("sha256:")
    assert ops.inspect_calls + ops.remediate_calls == calls_before

    # Explicit execute_draft or allow_draft_execution refused fail-closed
    for flag in ("execute_draft", "allow_draft_execution"):
        with pytest.raises(CustodiumError) as ei_draft:
            resolver.resolve(
                alice,
                {
                    "contract_version": FLOW_RESOLVER_CONTRACT,
                    "query": "missing draft",
                    "draft_source": "function step(){}",
                    flag: True,
                },
            )
        assert ei_draft.value.code == INVALID_REQUEST

    # 4b) unavailable/provider_unavailable
    healthy_flag["ops-core"] = False
    r_unavail = resolver.resolve(
        alice,
        {
            "contract_version": FLOW_RESOLVER_CONTRACT,
            "query": "quickinspect",
            "arguments": {"project_id": "ops-core", "target_id": "ok-2"},
        },
    )
    assert r_unavail["outcome"] == "unavailable"
    assert r_unavail["classification"] == "provider_unavailable"
    assert r_unavail["reason_code"] == UNAVAILABLE
    healthy_flag["ops-core"] = True

    # 5) authorized_pending: durably reserves composite + optional non-scheduling watch_suggestion
    r_pend = resolver.resolve(
        alice,
        {
            "contract_version": FLOW_RESOLVER_CONTRACT,
            "idempotency_key": "pend-unit-1",
            "composite_plan": {
                "steps": [s.to_dict() for s in _cond_steps()],
                "inputs": {"target_id": "warn-7"},
                "budget": {"max_wall_ms": 5000, "max_cost_usd": 0.5, "max_child_calls": 4},
            },
            "suggest_watch": {
                "target_project_id": "ops-core",
                "target_operation_id": "ops.reply.poll",
                "destination": "mailbox://flow-test/alice/inbox",
                "check_budget": 3,
                "ttl_seconds": 300,
            },
        },
    )
    assert r_pend["outcome"] == "authorized_pending"
    assert r_pend["request_progress"] == "queued"
    assert r_pend["effect_certainty"] == "not_dispatched"
    assert r_pend["continuation_ref"] == f"flow-cont:{r_pend['workflow_id']}"
    assert r_pend["watch_suggestion"]["scheduled"] is False
    assert env["watch_mgr"].active_watch_count() == 0

    # Unauthorized composite plan returns denied and creates 0 reservations
    r_pend_denied = resolver.resolve(
        alice,
        {
            "contract_version": FLOW_RESOLVER_CONTRACT,
            "composite_plan": {
                "steps": [
                    {
                        "step_id": "bad_priv",
                        "call_kind": "operation",
                        "project_id": "ops-restricted",
                        "operation_id": "ops.restricted.purge",
                        "arguments": {},
                    }
                ],
                "inputs": {},
                "budget": {"max_wall_ms": 5000, "max_cost_usd": 0.5, "max_child_calls": 2},
            },
        },
    )
    assert r_pend_denied["outcome"] == "denied"
    assert r_pend_denied["reason_code"] == AUTHZ_DENIED


# ==================================================================== FLOW-01-2


def test_flow01_2_bounded_conditional_composite_branches_and_child_lineage(tmp_path: Path):
    env = _make_env(tmp_path)
    worker: BoundedCompositeWorker = env["worker"]
    alice = env["alice"]
    ops = env["ops"]
    budget = FlowBudget(max_wall_ms=5000.0, max_cost_usd=0.25, max_child_calls=4)

    # Branch A: target needs remediation -> executes inspect + remediate_if_warn, skips audit_if_healthy
    rcpt_warn = worker.submit(
        alice,
        steps=_cond_steps(),
        inputs={"target_id": "warn-10"},
        budget=budget,
        idempotency_key="flow01-2-warn",
        delegated_actor="worker/remediator",
    )
    assert rcpt_warn["request_progress"] == "finished"
    assert rcpt_warn["effect_certainty"] == "confirmed"
    assert rcpt_warn["result_release"] == "allowed"
    assert rcpt_warn["initiating_principal"] == alice.principal
    assert rcpt_warn["delegated_actor"] == "worker/remediator"
    by_step = {c["step_id"]: c for c in rcpt_warn["children"]}
    assert by_step["inspect"]["state"] == "succeeded"
    assert by_step["inspect"]["parent_workflow_id"] == rcpt_warn["workflow_id"]
    assert by_step["remediate_if_warn"]["state"] == "succeeded"
    assert by_step["remediate_if_warn"]["child_invocation_id"] in rcpt_warn["effects"]["applied"]
    assert by_step["audit_if_healthy"]["state"] == "skipped_condition"
    assert by_step["audit_if_healthy"]["child_invocation_id"] is None
    assert ops.inspect_calls == 1 and ops.remediate_calls == 1 and ops.healthy_audit_calls == 0

    # Verify child invocation IDs actually exist in the real Gateway Catalog ledger
    for step_name in ("inspect", "remediate_if_warn"):
        cid = by_step[step_name]["child_invocation_id"]
        led = env["cat"].ledger_get(cid)
        assert led is not None and led["state"] == "succeeded" and led["actor"] == alice.principal

    # Branch B: target is healthy -> executes inspect + audit_if_healthy, skips remediate_if_warn (0 writes)
    rcpt_ok = worker.submit(
        alice,
        steps=_cond_steps(),
        inputs={"target_id": "ok-10"},
        budget=budget,
        idempotency_key="flow01-2-ok",
    )
    assert rcpt_ok["request_progress"] == "finished"
    assert rcpt_ok["effect_certainty"] == "not_dispatched"
    by_step_ok = {c["step_id"]: c for c in rcpt_ok["children"]}
    assert by_step_ok["remediate_if_warn"]["state"] == "skipped_condition"
    assert by_step_ok["audit_if_healthy"]["state"] == "succeeded"
    assert ops.remediate_calls == 1 and ops.healthy_audit_calls == 1

    # Branch C: composite step calling a registered Gateway program + numeric/gt StepCondition
    prog_steps = [
        CompositeStepSpec(
            step_id="prog_inspect",
            call_kind="program",
            program_id="prog.ops.inspect.quick",
            revision="1",
            arguments={"project_id": "ops-core", "target_id": {"$from_input": "target_id"}},
            estimated_cost_usd=0.01,
        ),
        CompositeStepSpec(
            step_id="high_score_audit",
            call_kind="operation",
            project_id="ops-core",
            operation_id="ops.healthy.audit",
            arguments={"record_id": "rec-ok-prog"},
            estimated_cost_usd=0.01,
            when=StepCondition(step_id="prog_inspect", field="score", op="gt", value=90),
        ),
    ]
    rcpt_prog = worker.submit(
        alice,
        steps=prog_steps,
        inputs={"target_id": "ok-prog"},
        budget=budget,
        idempotency_key="flow01-2-prog",
    )
    assert rcpt_prog["request_progress"] == "finished"
    assert rcpt_prog["result"]["executed_steps"] == ["prog_inspect", "high_score_audit"]
    assert rcpt_prog["children"][0]["call_kind"] == "program"
    assert rcpt_prog["children"][0]["child_invocation_id"]
    assert ops.healthy_audit_calls == 2


def test_flow01_2_shared_budget_deadline_cost_and_child_calls_enforcement(tmp_path: Path):
    env = _make_env(tmp_path)
    alice = env["alice"]
    ops = env["ops"]

    # Invalid budgets rejected fail-closed
    for bad in (
        FlowBudget(max_wall_ms=0.0, max_cost_usd=1.0, max_child_calls=2),
        FlowBudget(max_wall_ms=math.nan, max_cost_usd=1.0, max_child_calls=2),
        FlowBudget(max_wall_ms=100.0, max_cost_usd=math.inf, max_child_calls=2),
        FlowBudget(max_wall_ms=100.0, max_cost_usd=1.0, max_child_calls=0),
    ):
        with pytest.raises(CustodiumError) as ei:
            bad.validate()
        assert ei.value.code == INVALID_REQUEST

    # Cost budget stops step 2 before dispatch (step 1 costs 0.02, step 2 costs 0.05 > max 0.04)
    worker: BoundedCompositeWorker = env["worker"]
    with pytest.raises(CustodiumError) as ei_cost:
        worker.submit(
            alice,
            steps=_cond_steps(),
            inputs={"target_id": "warn-cost"},
            budget=FlowBudget(max_wall_ms=5000.0, max_cost_usd=0.04, max_child_calls=4),
        )
    assert ei_cost.value.code == BUDGET_EXCEEDED
    assert ei_cost.value.details["dimension"] == "max_cost_usd"
    assert ops.inspect_calls == 1 and ops.remediate_calls == 0

    # Child call budget stops step 2 before dispatch
    with pytest.raises(CustodiumError) as ei_calls:
        worker.submit(
            alice,
            steps=_cond_steps(),
            inputs={"target_id": "warn-calls"},
            budget=FlowBudget(max_wall_ms=5000.0, max_cost_usd=1.0, max_child_calls=1),
        )
    assert ei_calls.value.code == BUDGET_EXCEEDED
    assert ei_calls.value.details["dimension"] == "max_child_calls"
    assert ops.remediate_calls == 0

    # Shared deadline stops step 2 when wall clock advances past deadline
    clock = {"t": 1000.0}
    clocked_worker = BoundedCompositeWorker(
        env["gateway"], env["store"], auth_port=env["auth"], clock_fn=lambda: clock["t"]
    )
    part = clocked_worker.submit(
        alice,
        steps=_cond_steps(),
        inputs={"target_id": "warn-deadline"},
        budget=FlowBudget(max_wall_ms=1000.0, max_cost_usd=1.0, max_child_calls=4),
        max_steps_this_turn=1,
    )
    clock["t"] = 1005.0  # past 1000ms deadline
    with pytest.raises(CustodiumError) as ei_dl:
        clocked_worker.resume(alice, part["workflow_id"])
    assert ei_dl.value.code == BUDGET_EXCEEDED
    assert ei_dl.value.details["dimension"] == "wall_ms"
    assert ops.remediate_calls == 0


# ==================================================================== FLOW-01-3


def test_flow01_3_duplicate_convergence_conflict_and_cross_principal_isolation(tmp_path: Path):
    env = _make_env(tmp_path)
    worker: BoundedCompositeWorker = env["worker"]
    alice, bob = env["alice"], env["bob"]
    ops = env["ops"]
    budget = FlowBudget(max_wall_ms=5000.0, max_cost_usd=0.5, max_child_calls=4)

    first = worker.submit(
        alice,
        steps=_cond_steps(),
        inputs={"target_id": "warn-dup"},
        budget=budget,
        idempotency_key="dup-key-1",
    )
    assert first["replayed"] is False
    assert ops.inspect_calls == 1 and ops.remediate_calls == 1

    # Exact duplicate replay converges to original workflow_id with 0 duplicate child work
    replay = worker.submit(
        alice,
        steps=_cond_steps(),
        inputs={"target_id": "warn-dup"},
        budget=budget,
        idempotency_key="dup-key-1",
    )
    assert replay["replayed"] is True
    assert replay["workflow_id"] == first["workflow_id"]
    assert replay["children"][0]["child_invocation_id"] == first["children"][0]["child_invocation_id"]
    assert replay["children"][1]["child_invocation_id"] == first["children"][1]["child_invocation_id"]
    assert ops.inspect_calls == 1 and ops.remediate_calls == 1

    # Changed intent with same idempotency_key conflicts
    with pytest.raises(CustodiumError) as ei_conf:
        worker.submit(
            alice,
            steps=_cond_steps(),
            inputs={"target_id": "warn-different"},
            budget=budget,
            idempotency_key="dup-key-1",
        )
    assert ei_conf.value.code == IDEMPOTENCY_CONFLICT
    assert ops.inspect_calls == 1 and ops.remediate_calls == 1

    # Cross-principal isolation: bob gets NOT_FOUND on alice's workflow
    for fn in (worker.status, worker.resume, worker.cancel):
        with pytest.raises(CustodiumError) as ei_iso:
            fn(bob, first["workflow_id"])
        assert ei_iso.value.code == NOT_FOUND


def test_flow01_3_restart_resume_tamper_detection_and_unknown_reconciliation(tmp_path: Path):
    env = _make_env(tmp_path)
    alice = env["alice"]
    ops = env["ops"]
    budget = FlowBudget(max_wall_ms=5000.0, max_cost_usd=0.5, max_child_calls=4)

    # Simulate OutcomeUnknown on step 2 (remediate_if_warn) during initial run
    ops.force_unknown_once_target.add("rec-warn-unk")
    with pytest.raises(CustodiumError) as ei_unk:
        env["worker"].submit(
            alice,
            steps=_cond_steps(),
            inputs={"target_id": "warn-unk"},
            budget=budget,
            idempotency_key="restart-unk-1",
        )
    assert ei_unk.value.code == OUTCOME_UNKNOWN
    wf_id = ei_unk.value.details["workflow_id"]
    assert ops.inspect_calls == 1 and ops.remediate_calls == 1

    # Export durable JSON snapshot before simulated process restart
    snap_path = tmp_path / "checkpoint.json"
    snap_dig = env["store"].export_workflow_snapshot(wf_id, snap_path)
    assert snap_path.exists() and snap_dig.startswith("sha256:")

    # Close original DB handles and construct brand-new Catalog + FlowStore + Gateway + Worker
    env["store"].close()
    env["cat"].db.close()

    cat2 = Catalog(env["cat_path"])
    store2 = FlowStore(env["flow_path"])
    gw2 = Gateway(cat2, env["policy"], MemorySecrets({}), {"det_ops": ops})
    worker2 = BoundedCompositeWorker(gw2, store2, auth_port=env["auth"])

    # Resume after full restart: step 1 NOT repeated, step 2 reconciles WITHOUT duplicate write!
    resumed = worker2.resume(alice, wf_id)
    assert resumed["request_progress"] == "finished"
    assert resumed["effect_certainty"] == "confirmed"
    assert ops.inspect_calls == 1
    assert ops.remediate_calls == 1  # zero duplicate remediation!
    assert ops.reconcile_calls >= 1

    # Tampered workflow row in SQLite fails closed on integrity check
    store2.db.execute("UPDATE flow_workflows SET cost_used_usd = 999.0 WHERE workflow_id = ?", (wf_id,))
    with pytest.raises(CustodiumError) as ei_tamp:
        worker2.status(alice, wf_id)
    assert ei_tamp.value.code == UNAVAILABLE
    store2.close()
    cat2.db.close()


def test_flow01_3_cancel_stops_future_steps_and_preserves_completed_records(tmp_path: Path):
    env = _make_env(tmp_path)
    worker: BoundedCompositeWorker = env["worker"]
    alice = env["alice"]
    ops = env["ops"]
    budget = FlowBudget(max_wall_ms=5000.0, max_cost_usd=0.5, max_child_calls=4)

    partial = worker.submit(
        alice,
        steps=_cond_steps(),
        inputs={"target_id": "warn-cancel"},
        budget=budget,
        idempotency_key="cancel-unit-1",
        max_steps_this_turn=1,
    )
    wf_id = partial["workflow_id"]
    s1_inv = partial["children"][0]["child_invocation_id"]
    s1_dig = partial["children"][0]["result_digest"]
    assert partial["request_progress"] == "waiting"
    assert ops.inspect_calls == 1 and ops.remediate_calls == 0

    cancelled = worker.cancel(alice, wf_id, reason="stop_before_write")
    assert cancelled["request_progress"] == "cancelled"
    assert cancelled["children"][0]["state"] == "succeeded"
    assert cancelled["children"][0]["child_invocation_id"] == s1_inv
    assert cancelled["children"][0]["result_digest"] == s1_dig
    assert cancelled["children"][1]["state"] == "cancelled"
    assert cancelled["children"][2]["state"] == "cancelled"
    assert ops.remediate_calls == 0

    # Resume and second cancel are safe no-ops with 0 additional dispatches
    after_resume = worker.resume(alice, wf_id)
    assert after_resume["request_progress"] == "cancelled"
    after_cancel2 = worker.cancel(alice, wf_id)
    assert after_cancel2["request_progress"] == "cancelled"
    assert ops.inspect_calls == 1 and ops.remediate_calls == 0


def test_flow01_3_revoked_and_changed_binding_controls(tmp_path: Path):
    env = _make_env(tmp_path)
    worker: BoundedCompositeWorker = env["worker"]
    auth: AuthArcanaAuthPort = env["auth"]
    alice, bob = env["alice"], env["bob"]
    ops = env["ops"]
    budget = FlowBudget(max_wall_ms=5000.0, max_cost_usd=0.5, max_child_calls=4)

    # 1) Paused workflow + finished workflow for alice under binding epoch 1
    paused = worker.submit(
        alice,
        steps=_cond_steps(),
        inputs={"target_id": "warn-chg"},
        budget=budget,
        idempotency_key="chg-paused",
        max_steps_this_turn=1,
    )
    done = worker.submit(
        alice,
        steps=_cond_steps()[:1],
        inputs={"target_id": "ok-chg"},
        budget=budget,
        idempotency_key="chg-done",
    )
    rem_before = ops.remediate_calls

    # Rotate alice's binding epoch 1 -> 2
    new_tok = f"tok-alice-v2-{uuid.uuid4().hex}"
    auth.update_binding(alice.principal, bearer=new_tok)
    alice_v2 = auth.authenticate(new_tok)
    assert alice_v2 is not None

    # Changed binding denies BOTH resuming paused epoch-1 workflow AND releasing finished epoch-1 results
    with pytest.raises(CustodiumError) as ei_res:
        worker.resume(alice_v2, paused["workflow_id"])
    assert ei_res.value.code == AUTHZ_DENIED
    assert ops.remediate_calls == rem_before

    with pytest.raises(CustodiumError) as ei_st:
        worker.status(alice_v2, done["workflow_id"])
    assert ei_st.value.code == AUTHZ_DENIED

    # Stale epoch-1 actor also denied
    with pytest.raises(CustodiumError) as ei_old:
        worker.status(alice, done["workflow_id"])
    assert ei_old.value.code == AUTHZ_DENIED

    # 2) Revoking bob denies both paused resume dispatch and completed result release/replay
    bob_paused = worker.submit(
        bob,
        steps=_cond_steps(),
        inputs={"target_id": "warn-bob"},
        budget=budget,
        idempotency_key="bob-paused",
        max_steps_this_turn=1,
    )
    bob_done = worker.submit(
        bob,
        steps=_cond_steps()[:1],
        inputs={"target_id": "ok-bob"},
        budget=budget,
        idempotency_key="bob-done",
    )
    auth.revoke(bob.principal)
    with pytest.raises(CustodiumError) as ei_br:
        worker.resume(bob, bob_paused["workflow_id"])
    assert ei_br.value.code == AUTHZ_DENIED
    assert ops.remediate_calls == rem_before

    with pytest.raises(CustodiumError) as ei_bs:
        worker.status(bob, bob_done["workflow_id"])
    assert ei_bs.value.code == AUTHZ_DENIED

    with pytest.raises(CustodiumError) as ei_brep:
        worker.submit(
            bob,
            steps=_cond_steps()[:1],
            inputs={"target_id": "ok-bob"},
            budget=budget,
            idempotency_key="bob-done",
        )
    assert ei_brep.value.code == AUTHZ_DENIED

    # 3) Withdrawing policy grant on ops-core withholds finished result even with active unchanged token
    done_v2 = worker.submit(
        alice_v2,
        steps=_cond_steps()[:1],
        inputs={"target_id": "ok-policy-withdraw"},
        budget=budget,
        idempotency_key="withdraw-001",
    )
    assert worker.status(alice_v2, done_v2["workflow_id"])["result_release"] == "allowed"
    env["base_policy"].actors[alice_v2.principal]["projects"]["ops-core"] = []
    with pytest.raises(CustodiumError) as ei_pol:
        worker.status(alice_v2, done_v2["workflow_id"])
    assert ei_pol.value.code == AUTHZ_DENIED


# ==================================================================== FLOW-01-4


def test_flow01_4_suggestion_schedules_nothing_and_authority_bounds_fail_closed(tmp_path: Path):
    env = _make_env(tmp_path)
    mgr: BoundedWatchManager = env["watch_mgr"]
    alice = env["alice"]
    t0 = datetime(2026, 12, 9, 18, 0, 0, tzinfo=timezone.utc)
    exp_future = _format_utc(t0 + timedelta(minutes=10))
    exp_past = _format_utc(t0 - timedelta(minutes=1))

    # WatchSuggestion invariants refuse scheduled=True
    with pytest.raises(ValueError, match="scheduled=True"):
        WatchSuggestion(
            suggested_watch_id="bad",
            reason="x",
            target_project_id="ops-core",
            target_operation_id="ops.reply.poll",
            suggested_destination="mailbox://flow-test/alice/inbox",
            suggested_check_budget=2,
            suggested_ttl_seconds=300,
            scheduled=True,
        )

    # Recording a watch_suggestion alone schedules NOTHING (active_watches == 0)
    sug = WatchSuggestion(
        suggested_watch_id="sug-1",
        reason="await_reply",
        target_project_id="ops-core",
        target_operation_id="ops.reply.poll",
        suggested_destination="mailbox://flow-test/alice/inbox",
        suggested_check_budget=3,
        suggested_ttl_seconds=300,
    )
    sug_res = mgr.record_suggestion(alice, sug)
    assert sug_res["scheduled"] is False
    assert sug_res["active_watches"] == 0
    assert mgr.active_watch_count() == 0
    assert mgr.list_watches() == []

    # Reject missing/invalid/revoked/expired/wrong-scope/duplicate-scheduler SchedulerAuthority
    bad_authorities = [
        (None, AUTHZ_DENIED),
        (_sched_auth(verified=False), AUTHZ_DENIED),
        (_sched_auth(revoked=True), AUTHZ_DENIED),
        (_sched_auth(scopes=("other:scope",)), AUTHZ_DENIED),
        (_sched_auth(expires_at=exp_past), AUTHZ_DENIED),
        (_sched_auth(scheduler_mode="internal_daemon"), INVALID_REQUEST),
    ]
    for bad_auth, expected_code in bad_authorities:
        with pytest.raises(CustodiumError) as ei:
            mgr.register_watch(
                alice,
                authority=bad_auth,
                expiry=exp_future,
                destination="mailbox://flow-test/alice/inbox",
                check_budget=2,
                target_project_id="ops-core",
                target_operation_id="ops.reply.poll",
                target_args={"thread_id": "th-1"},
                now_utc=t0,
            )
        assert ei.value.code == expected_code

    # Reject missing/bad mandatory expiry, destination, and check_budget
    good_auth = _sched_auth()
    for kwargs, expected_code in (
        ({"expiry": exp_past, "destination": "mailbox://flow-test/alice/inbox", "check_budget": 2}, INVALID_REQUEST),
        ({"expiry": "2026-12-09T18:10:00", "destination": "mailbox://flow-test/alice/inbox", "check_budget": 2}, INVALID_REQUEST),
        ({"expiry": exp_future, "destination": "", "check_budget": 2}, INVALID_REQUEST),
        ({"expiry": exp_future, "destination": "mailbox://evil/other/inbox", "check_budget": 2}, AUTHZ_DENIED),
        ({"expiry": exp_future, "destination": "mailbox://flow-test/alice/inbox", "check_budget": 0}, INVALID_REQUEST),
        ({"expiry": exp_future, "destination": "mailbox://flow-test/alice/inbox", "check_budget": 999}, INVALID_REQUEST),
        ({"expiry": _format_utc(t0 + timedelta(days=5)), "destination": "mailbox://flow-test/alice/inbox", "check_budget": 2}, INVALID_REQUEST),
    ):
        with pytest.raises(CustodiumError) as ei:
            mgr.register_watch(
                alice,
                authority=good_auth,
                target_project_id="ops-core",
                target_operation_id="ops.reply.poll",
                target_args={"thread_id": "th-1"},
                now_utc=t0,
                **kwargs,
            )
        assert ei.value.code == expected_code

    assert mgr.active_watch_count() == 0


def test_flow01_4_cancel_a_leaves_b_running_and_budget_expiry_auto_terminate(tmp_path: Path):
    env = _make_env(tmp_path)
    mgr: BoundedWatchManager = env["watch_mgr"]
    alice, bob = env["alice"], env["bob"]
    ops = env["ops"]
    auth_sched = _sched_auth()
    t0 = datetime(2026, 12, 9, 18, 0, 0, tzinfo=timezone.utc)
    exp = _format_utc(t0 + timedelta(minutes=10))

    ops.reply_state["th-a"] = {"replied": False, "reply_count": 0}
    ops.reply_state["th-b"] = {"replied": False, "reply_count": 0}
    ops.reply_state["th-c"] = {"replied": False, "reply_count": 0}
    ops.reply_state["th-d"] = {"replied": False, "reply_count": 0}

    wa = mgr.register_watch(
        alice,
        authority=auth_sched,
        expiry=exp,
        destination="mailbox://flow-test/alice/inbox",
        check_budget=3,
        target_project_id="ops-core",
        target_operation_id="ops.reply.poll",
        target_args={"thread_id": "th-a"},
        idempotency_key="watch-a",
        now_utc=t0,
    )
    wb = mgr.register_watch(
        alice,
        authority=auth_sched,
        expiry=exp,
        destination="mailbox://flow-test/alice/alerts",
        check_budget=3,
        target_project_id="ops-core",
        target_operation_id="ops.reply.poll",
        target_args={"thread_id": "th-b"},
        idempotency_key="watch-b",
        now_utc=t0,
    )
    # Exact idempotent replay of Watch B converges; changed spec conflicts
    wb_rep = mgr.register_watch(
        alice,
        authority=auth_sched,
        expiry=exp,
        destination="mailbox://flow-test/alice/alerts",
        check_budget=3,
        target_project_id="ops-core",
        target_operation_id="ops.reply.poll",
        target_args={"thread_id": "th-b"},
        idempotency_key="watch-b",
        now_utc=t0,
    )
    assert wb_rep["watch_id"] == wb["watch_id"] and wb_rep["replayed"] is True
    with pytest.raises(CustodiumError) as ei_wconf:
        mgr.register_watch(
            alice,
            authority=auth_sched,
            expiry=exp,
            destination="mailbox://flow-test/alice/inbox",
            check_budget=3,
            target_project_id="ops-core",
            target_operation_id="ops.reply.poll",
            target_args={"thread_id": "th-b"},
            idempotency_key="watch-b",
            now_utc=t0,
        )
    assert ei_wconf.value.code == IDEMPOTENCY_CONFLICT
    assert mgr.active_watch_count() == 2

    # Cross-principal cancel refused
    with pytest.raises(CustodiumError) as ei_bob:
        mgr.cancel_watch(bob, wa["watch_id"], authority=auth_sched, now_utc=t0 + timedelta(seconds=5))
    assert ei_bob.value.code == NOT_FOUND

    # Cancel Watch A -> Watch B stays active and continues running independently
    ca = mgr.cancel_watch(alice, wa["watch_id"], authority=auth_sched, now_utc=t0 + timedelta(seconds=10))
    assert ca["state"] == "cancelled"
    assert mgr.active_watch_count() == 1

    # Ticking cancelled Watch A does 0 polls
    polls_before = ops.reply_poll_calls
    ta = mgr.tick_watch(alice, wa["watch_id"], authority=auth_sched, now_utc=t0 + timedelta(seconds=20))
    assert ta["state"] == "cancelled" and ops.reply_poll_calls == polls_before

    # Watch B ticks once (unmatched -> still active), then reply arrives on tick 2 -> completed_matched + delivery
    tb1 = mgr.tick_watch(alice, wb["watch_id"], authority=auth_sched, now_utc=t0 + timedelta(seconds=25))
    assert tb1["state"] == "active" and tb1["checks_used"] == 1
    ops.reply_state["th-b"] = {"replied": True, "reply_count": 1}
    tb2 = mgr.tick_watch(alice, wb["watch_id"], authority=auth_sched, now_utc=t0 + timedelta(seconds=35))
    assert tb2["state"] == "completed_matched"
    assert tb2["checks_used"] == 2
    assert tb2["delivery_receipt"]["destination"] == "mailbox://flow-test/alice/alerts"
    assert mgr.active_watch_count() == 0

    # Watch C: budget exhaustion auto-terminates cleanly at check_budget=2 (3rd tick executes 0 polls)
    wc = mgr.register_watch(
        alice,
        authority=auth_sched,
        expiry=exp,
        destination="mailbox://flow-test/alice/inbox",
        check_budget=2,
        target_project_id="ops-core",
        target_operation_id="ops.reply.poll",
        target_args={"thread_id": "th-c"},
        now_utc=t0,
    )
    tc1 = mgr.tick_watch(alice, wc["watch_id"], authority=auth_sched, now_utc=t0 + timedelta(seconds=40))
    tc2 = mgr.tick_watch(alice, wc["watch_id"], authority=auth_sched, now_utc=t0 + timedelta(seconds=50))
    assert tc1["state"] == "active" and tc2["state"] == "terminated_budget_exhausted"
    polls_after_c2 = ops.reply_poll_calls
    tc3 = mgr.tick_watch(alice, wc["watch_id"], authority=auth_sched, now_utc=t0 + timedelta(seconds=60))
    assert tc3["state"] == "terminated_budget_exhausted" and ops.reply_poll_calls == polls_after_c2

    # Watch D: expiry auto-terminates cleanly with 0 polls
    wd = mgr.register_watch(
        alice,
        authority=auth_sched,
        expiry=exp,
        destination="mailbox://flow-test/alice/inbox",
        check_budget=5,
        target_project_id="ops-core",
        target_operation_id="ops.reply.poll",
        target_args={"thread_id": "th-d"},
        now_utc=t0,
    )
    polls_before_d = ops.reply_poll_calls
    td = mgr.tick_watch(alice, wd["watch_id"], authority=auth_sched, now_utc=t0 + timedelta(minutes=11))
    assert td["state"] == "terminated_expired"
    assert td["termination_reason"] == "expired"
    assert ops.reply_poll_calls == polls_before_d
    assert mgr.active_watch_count() == 0


# ==================================================================== End-to-End Served MCP & CLI


def test_flow01_end_to_end_served_mcp_and_cli_receipt(tmp_path: Path):
    # Direct harness run
    report = run_flow01_qualification()
    assert report["schema"] == FLOW_QUAL_RECEIPT_SCHEMA
    assert report["overall_verdict"] == "PASS"
    assert report["passed_count"] == 4 and report["total_criteria"] == 4
    assert report["served_mcp"]["tools"] == sorted(TOOL_NAMES)
    assert report["served_mcp"]["unauthenticated_status"] == 401
    assert report["served_mcp"]["forged_bearer_status"] == 401
    assert report["honest_boundaries"]["secrets_present"] is False
    assert report["honest_boundaries"]["live_muneral_api_research_task_mutation"] == NOT_MEASURED
    assert report["honest_boundaries"]["live_production_scheduler_daemon_dispatch"] == NOT_MEASURED

    # Verify report_digest integrity
    saved_digest = report["report_digest"]
    without_digest = {k: v for k, v in report.items() if k != "report_digest"}
    assert digest(without_digest) == saved_digest

    # CLI run via python -m custodium.flow01 --out ...
    out_file = tmp_path / "flow01-receipt.json"
    proc = subprocess.run(
        [sys.executable, "-m", "custodium.flow01", "--out", str(out_file)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert out_file.exists()
    mode = stat.S_IMODE(os.stat(out_file).st_mode)
    assert mode == 0o644
    raw = out_file.read_text(encoding="utf-8")
    assert all(ord(ch) < 128 for ch in raw)
    parsed = json.loads(raw)
    assert parsed["overall_verdict"] == "PASS"
    assert parsed["passed_count"] == 4
    assert parsed["honest_boundaries"]["secrets_present"] is False
    assert json.loads(proc.stdout)["report_digest"] == parsed["report_digest"]


def _write_binding_record(path: Path, payload: dict) -> dict:
    rec = dict(payload)
    rec.pop("binding_digest", None)
    rec["binding_digest"] = digest(rec)
    path.write_text(json.dumps(rec, indent=2, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
    return rec


def _sample_binding_payload(t0: datetime) -> dict:
    return {
        "schema": SCHEDULER_BINDING_RECORD_SCHEMA,
        "binding_id": "arcanada-native-scheduler-flow01-v1",
        "issued_at": _format_utc(t0),
        "authority": {
            "subject": "scheduler/arcanada-native",
            "scheduler_id": "arcanada.scheduler.native",
            "scheduler_mode": ADMITTED_SCHEDULER_MODE,
            "scopes": [SCHEDULER_WATCH_SCOPE],
            "revoked": False,
            "expires_at": _format_utc(t0 + timedelta(days=180)),
            "allowed_destinations": [
                "mailbox://arcanada/Pax-Arcana/inbox",
                "mailbox://arcanada/Arcana-SWE/inbox",
                "mailbox://flow-qual/alice/inbox",
                "mailbox://flow-qual/alice/alerts",
            ],
            "max_allowed_check_budget": 10,
            "max_allowed_ttl_seconds": 3600,
        },
        "owner": {
            "authority_owner_roles": ["Pax-Arcana", "Arcana-SWE"],
            "collective": "arcanada",
            "execution_host": "arcana-devs",
            "execution_user": "dev",
            "scheduler_mechanisms": [
                {
                    "kind": "systemd_user_timer",
                    "host": "arcana-devs",
                    "owner_role": "Arcana-SWE",
                    "unit_name": "cmail-wake-arcanada-arcana-swe.timer",
                    "schedule": "OnCalendar=*-*-* 01/2:13:00 UTC",
                },
                {
                    "kind": "antigravity_daemon_schedule",
                    "host": "arcana-devs",
                    "owner_role": "Pax-Arcana",
                    "job_id": "pax-arcana-task-747-monitoring-tick",
                    "schedule_utc": "12,42 * * * *",
                },
            ],
        },
        "provenance": {
            "source_documents": [
                {
                    "repo": "Arcanada-one/arcanada",
                    "commit": "990d993d88d1769a222c411ad1f951b9ce86956a",
                    "path": "spaces/arcanada/space.yml",
                    "sha256": "f88fb4c16636feabf0c948199c75d41af9db7f696cd5800847af1fc3c09bd618",
                    "role": "canonical_space_execution_host_and_timers_registry",
                },
                {
                    "repo": "Arcanada-one/collective-mailbox",
                    "commit": "9ee216b1e1d6aefca2e3b46feff57b3ecdd4e614",
                    "path": "collectives.yml",
                    "sha256": "712cea8da724a28f2a74cf875ca33c0ee06d0bd1cb5dab0815dda0629d6b1959",
                    "role": "collective_roles_charter_arcanada_and_pax_arcana",
                },
            ],
        },
        "honest_boundaries": {
            "duplicate_scheduler_created": False,
            "live_production_scheduler_daemon_dispatch": NOT_MEASURED,
            "secrets_present": False,
        },
    }


def test_flow01_4_scheduler_authority_binding_record_loading_and_enforcement(tmp_path: Path):
    env = _make_env(tmp_path)
    mgr: BoundedWatchManager = env["watch_mgr"]
    alice = env["alice"]
    ops = env["ops"]
    t0 = datetime(2026, 12, 9, 18, 20, 0, tzinfo=timezone.utc)
    exp = _format_utc(t0 + timedelta(minutes=15))

    # 1) Valid authoritative binding record loads with verified digest & provenance
    valid_path = tmp_path / "flow01-scheduler-binding-record.json"
    valid_rec = _write_binding_record(valid_path, _sample_binding_payload(t0))
    loaded = SchedulerAuthority.from_binding_record(
        valid_path,
        expected_digest=valid_rec["binding_digest"],
        now_utc=t0,
    )
    assert loaded.verified is True
    assert loaded.subject == "scheduler/arcanada-native"
    assert loaded.scheduler_id == "arcanada.scheduler.native"
    assert loaded.binding_id == "arcanada-native-scheduler-flow01-v1"
    assert loaded.binding_digest == valid_rec["binding_digest"]
    assert loaded.owner_roles == ("Pax-Arcana", "Arcana-SWE")
    assert len(loaded.provenance_digests) == 2

    # 2) Suggestion alone still schedules nothing under the loaded binding record
    sug = WatchSuggestion(
        suggested_watch_id="sug-binding-1",
        reason="await_owner_reply",
        target_project_id="ops-core",
        target_operation_id="ops.reply.poll",
        suggested_destination="mailbox://arcanada/Pax-Arcana/inbox",
        suggested_check_budget=3,
        suggested_ttl_seconds=300,
    )
    sug_res = mgr.record_suggestion(alice, sug)
    assert sug_res["scheduled"] is False
    assert sug_res["active_watches"] == 0
    assert mgr.active_watch_count() == 0

    # 3) BoundedWatchManager enforces the loaded binding record (accepts permitted, rejects unpermitted)
    ops.reply_state["th-bind-a"] = {"replied": False, "reply_count": 0}
    ops.reply_state["th-bind-b"] = {"replied": False, "reply_count": 0}

    with pytest.raises(CustodiumError) as ei_dest:
        mgr.register_watch(
            alice,
            authority=loaded,
            expiry=exp,
            destination="mailbox://evil/unauthorized/inbox",
            check_budget=2,
            target_project_id="ops-core",
            target_operation_id="ops.reply.poll",
            target_args={"thread_id": "th-bad"},
            now_utc=t0,
        )
    assert ei_dest.value.code == AUTHZ_DENIED
    assert mgr.active_watch_count() == 0

    wa = mgr.register_watch(
        alice,
        authority=loaded,
        expiry=exp,
        destination="mailbox://arcanada/Pax-Arcana/inbox",
        check_budget=3,
        target_project_id="ops-core",
        target_operation_id="ops.reply.poll",
        target_args={"thread_id": "th-bind-a"},
        idempotency_key="bind-watch-a",
        now_utc=t0,
    )
    wb = mgr.register_watch(
        alice,
        authority=loaded,
        expiry=exp,
        destination="mailbox://arcanada/Arcana-SWE/inbox",
        check_budget=3,
        target_project_id="ops-core",
        target_operation_id="ops.reply.poll",
        target_args={"thread_id": "th-bind-b"},
        idempotency_key="bind-watch-b",
        now_utc=t0,
    )
    assert mgr.active_watch_count() == 2

    # Cancelling watch A preserves watch B
    ca = mgr.cancel_watch(alice, wa["watch_id"], authority=loaded, now_utc=t0 + timedelta(seconds=10))
    assert ca["state"] == "cancelled"
    assert mgr.active_watch_count() == 1
    ops.reply_state["th-bind-b"] = {"replied": True, "reply_count": 1}
    tb = mgr.tick_watch(alice, wb["watch_id"], authority=loaded, now_utc=t0 + timedelta(seconds=20))
    assert tb["state"] == "completed_matched"
    assert tb["delivery_receipt"]["destination"] == "mailbox://arcanada/Arcana-SWE/inbox"
    assert mgr.active_watch_count() == 0

    # 4) Tampered record (modified after digest, even with bare verified=True injected) refused
    tampered = json.loads(valid_path.read_text(encoding="utf-8"))
    tampered["authority"]["max_allowed_check_budget"] = 999
    tampered["authority"]["verified"] = True
    tampered_path = tmp_path / "tampered-binding.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(CustodiumError) as ei_tamp:
        SchedulerAuthority.from_binding_record(tampered_path, now_utc=t0)
    assert ei_tamp.value.code == AUTHZ_DENIED

    # 5) Mismatched pinned expected_digest refused
    with pytest.raises(CustodiumError) as ei_pin:
        SchedulerAuthority.from_binding_record(
            valid_path,
            expected_digest="sha256:" + "0" * 64,
            now_utc=t0,
        )
    assert ei_pin.value.code == AUTHZ_DENIED

    # 6) Wrong scope (even validly digested) refused
    wrong_scope = _sample_binding_payload(t0)
    wrong_scope["authority"]["scopes"] = ["custodium.other:read"]
    wrong_scope_path = tmp_path / "wrong-scope.json"
    _write_binding_record(wrong_scope_path, wrong_scope)
    with pytest.raises(CustodiumError) as ei_scope:
        SchedulerAuthority.from_binding_record(wrong_scope_path, now_utc=t0)
    assert ei_scope.value.code == AUTHZ_DENIED

    # 7) Missing or malformed provenance (even validly digested + verified=True) refused
    no_prov = _sample_binding_payload(t0)
    no_prov["authority"]["verified"] = True
    no_prov["provenance"]["source_documents"] = []
    no_prov_path = tmp_path / "no-provenance.json"
    _write_binding_record(no_prov_path, no_prov)
    with pytest.raises(CustodiumError) as ei_prov:
        SchedulerAuthority.from_binding_record(no_prov_path, now_utc=t0)
    assert ei_prov.value.code == AUTHZ_DENIED

    bad_sha = _sample_binding_payload(t0)
    bad_sha["provenance"]["source_documents"][0]["sha256"] = "not-a-sha256"
    bad_sha_path = tmp_path / "bad-prov-sha.json"
    _write_binding_record(bad_sha_path, bad_sha)
    with pytest.raises(CustodiumError) as ei_bsha:
        SchedulerAuthority.from_binding_record(bad_sha_path, now_utc=t0)
    assert ei_bsha.value.code == AUTHZ_DENIED

    # 8) Revoked, expired, duplicate-scheduler, wrong-schema, and missing-file records refused
    revoked = _sample_binding_payload(t0)
    revoked["authority"]["revoked"] = True
    revoked_path = tmp_path / "revoked.json"
    _write_binding_record(revoked_path, revoked)
    with pytest.raises(CustodiumError) as ei_rev:
        SchedulerAuthority.from_binding_record(revoked_path, now_utc=t0)
    assert ei_rev.value.code == AUTHZ_DENIED

    expired = _sample_binding_payload(t0)
    expired["authority"]["expires_at"] = _format_utc(t0 - timedelta(seconds=1))
    expired_path = tmp_path / "expired.json"
    _write_binding_record(expired_path, expired)
    with pytest.raises(CustodiumError) as ei_exp:
        SchedulerAuthority.from_binding_record(expired_path, now_utc=t0)
    assert ei_exp.value.code == AUTHZ_DENIED

    dup_sched = _sample_binding_payload(t0)
    dup_sched["authority"]["scheduler_mode"] = "internal_daemon"
    dup_sched_path = tmp_path / "dup-sched.json"
    _write_binding_record(dup_sched_path, dup_sched)
    with pytest.raises(CustodiumError) as ei_dup:
        SchedulerAuthority.from_binding_record(dup_sched_path, now_utc=t0)
    assert ei_dup.value.code == INVALID_REQUEST

    with pytest.raises(CustodiumError) as ei_miss:
        SchedulerAuthority.from_binding_record(tmp_path / "does-not-exist.json", now_utc=t0)
    assert ei_miss.value.code == AUTHZ_DENIED

    # 9) End-to-end served MCP qualification harness accepts --scheduler-binding record
    bound_report = run_flow01_qualification(scheduler_binding_path=valid_path)
    assert bound_report["overall_verdict"] == "PASS"
    assert bound_report["passed_count"] == 4
    assert bound_report["criteria"]["flow01_4"]["scheduler_binding_id"] == "arcanada-native-scheduler-flow01-v1"
    assert bound_report["criteria"]["flow01_4"]["scheduler_binding_digest"] == valid_rec["binding_digest"]
    assert bound_report["criteria"]["flow01_4"]["scheduler_provenance_documents"] == 2
    assert bound_report["criteria"]["flow01_4"]["scheduler_owner_roles"] == ["Pax-Arcana", "Arcana-SWE"]
