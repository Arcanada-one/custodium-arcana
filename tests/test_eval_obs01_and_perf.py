"""Tests for hot-path catalog/schema/gateway optimizations and the OBS-01-4 comparative harness."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from custodium import TOOL_NAMES, eval_obs01, schemas
from custodium.adapters import FixtureAdapter
from custodium.bootstrap import fixtures_dir, load_tree
from custodium.catalog import Catalog
from custodium.errors import AUTHZ_DENIED, NOT_FOUND, OUTCOME_UNKNOWN, STALE_CONTRACT, CustodiumError, OutcomeUnknown
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy, MemorySecrets


def _make_card(project_id: str, namespace: str, op_count: int) -> dict:
    ops = []
    for idx in range(op_count):
        ops.append(
            {
                "operation_id": f"items.op_{idx}",
                "version": "1",
                "doc": {"title": f"Op {idx}", "purpose": f"Purpose {idx}"},
                "exec": {
                    "direct_call": True,
                    "input_schema": {"type": "object", "additionalProperties": False, "properties": {}},
                    "output_schema": {
                        "type": "object",
                        "properties": {"items": {"type": "array"}, "next_cursor": {"type": ["string", "null"]}},
                        "required": ["items", "next_cursor"],
                    },
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "data_class": "internal",
                    "adapter": {"kind": "fixture", "config": {"dataset": "demo-work", "action": "list"}},
                },
            }
        )
    return {
        "schema_version": "custodium.project/1",
        "namespace": namespace,
        "project_id": project_id,
        "title": f"Project {project_id}",
        "purpose": "Indexed catalog lookup test",
        "owner_route": "test",
        "operations": ops,
    }


def test_catalog_indexed_operation_operations_and_program_lookups(tmp_path):
    cat = Catalog(tmp_path / "cat.db")
    cat.register_project(_make_card("proj-a", "ns", 15))
    cat.register_project(_make_card("proj-b", "ns", 10))

    # Exact PK lookup matches operations() output
    op = cat.operation("proj-a", "items.op_7")
    assert op is not None
    assert op["project_id"] == "proj-a"
    assert op["operation_id"] == "items.op_7"
    assert cat.operation("proj-a", "items.missing") is None
    assert cat.operation("proj-missing", "items.op_0") is None

    # Filtered operations() returns exact subset, empty iterable returns []
    assert cat.operations([]) == []
    ops_b = cat.operations(["proj-b"])
    assert len(ops_b) == 10
    assert all(o["project_id"] == "proj-b" for o in ops_b)
    assert len(cat.operations()) == 25

    # Tombstoned project becomes invisible to both operation() and operations()
    cat.tombstone_project("proj-b")
    assert cat.operation("proj-b", "items.op_0") is None
    assert cat.operations(["proj-b"]) == []
    assert len(cat.operations()) == 15

    # Program lookup selects highest approved revision without scanning unrelated programs
    load_tree(cat, fixtures_dir())
    p = cat.program("items.titles")
    assert p is not None and p["revision"] == "1"
    p_v2_manifest = {**copy.deepcopy(p["manifest"]), "revision": "2"}
    cat.register_program(p_v2_manifest, p["source"])
    latest = cat.program("items.titles")
    assert latest is not None and latest["revision"] == "2"
    assert cat.program("items.titles", "1")["revision"] == "1"
    assert cat.program("does.not.exist") is None


def test_catalog_synchronous_wal_default_and_explicit_overrides(tmp_path):
    # Default WAL ledger uses power-loss-durable synchronous=FULL (2)
    cat_default = Catalog(tmp_path / "default.db")
    assert cat_default.journal_mode == "wal"
    assert cat_default.synchronous == 2
    assert int(cat_default.db.execute("PRAGMA synchronous").fetchone()[0]) == 2
    cat_default.db.close()

    # Explicit opt-in synchronous="NORMAL" (1) for explicitly reconstructible read-only/fixture stores
    cat_normal = Catalog(tmp_path / "normal.db", synchronous="NORMAL")
    assert cat_normal.journal_mode == "wal"
    assert cat_normal.synchronous == 1
    assert int(cat_normal.db.execute("PRAGMA synchronous").fetchone()[0]) == 1
    cat_normal.db.close()

    # Explicit FULL override and synchronous=None both set synchronous=FULL (2)
    cat_full = Catalog(tmp_path / "full.db", synchronous="FULL")
    assert cat_full.journal_mode == "wal"
    assert cat_full.synchronous == 2
    cat_full.db.close()

    cat_none = Catalog(tmp_path / "none.db", synchronous=None)
    assert cat_none.journal_mode == "wal"
    assert cat_none.synchronous == 2
    cat_none.db.close()

    # Invalid or unsafe values fail closed (only FULL and NORMAL are permitted)
    for bad in ("OFF", "EXTRA", "INVALID", "", 1):
        with pytest.raises(ValueError, match="synchronous must be one of"):
            Catalog(tmp_path / "bad.db", synchronous=bad)  # type: ignore[arg-type]


def test_catalog_wal_full_durability_recovery_and_no_duplicate_effect(tmp_path):
    """Under default WAL synchronous=FULL (2), committed ledger state survives reopen with zero duplicate effect."""
    db_path = tmp_path / "durable_ledger.db"
    write_card = {
        "schema_version": "custodium.project/1",
        "namespace": "demo",
        "project_id": "proj-durable",
        "title": "Durable write project",
        "purpose": "Verify durable ledger recovery without duplicate effects.",
        "owner_route": "test",
        "operations": [
            {
                "operation_id": "items.create",
                "version": "1",
                "doc": {"title": "Create item", "purpose": "Create one item"},
                "exec": {
                    "direct_call": True,
                    "input_schema": {
                        "type": "object",
                        "properties": {"title": {"type": "string"}},
                        "required": ["title"],
                        "additionalProperties": False,
                    },
                    "output_schema": {
                        "type": "object",
                        "properties": {"id": {"type": "string"}},
                        "required": ["id"],
                        "additionalProperties": False,
                    },
                    "risk_class": "write_reversible",
                    "idempotency": "unsupported",
                    "data_class": "internal",
                    "adapter": {"kind": "counting", "config": {}},
                },
            }
        ],
    }

    class AllowAllPolicy:
        def visible_projects(self, actor: Actor) -> set[str]:
            return {"proj-durable"}

        def allows(self, actor: Actor, project_id: str, risk_class: str, required_capabilities=()) -> bool:
            return project_id == "proj-durable"

        def allows_program(self, actor: Actor, program_id: str) -> bool:
            return False

    class CountingWriteAdapter:
        def __init__(self) -> None:
            self.calls: list[dict] = []
            self.raise_unknown = False

        def invoke(self, operation: dict, args: dict, ctx):
            self.calls.append({"operation_id": operation["operation_id"], "args": copy.deepcopy(args)})
            if self.raise_unknown:
                raise OutcomeUnknown("simulated crash/timeout after effect dispatch")
            return {"id": f"item-{len(self.calls)}"}

    actor = Actor("alice", "demo")
    adapter = CountingWriteAdapter()

    cat1 = Catalog(db_path)
    assert cat1.journal_mode == "wal"
    assert cat1.synchronous == 2
    cat1.register_project(write_card)
    op = cat1.operation("proj-durable", "items.create")
    assert op is not None
    gw1 = Gateway(cat1, AllowAllPolicy(), MemorySecrets({}), {"counting": adapter})

    # 1. Committed idempotent write persists across reopen and never repeats the business effect
    req_ok = {
        "idempotency_key": "idem-durable-1",
        "capability_request": {
            "schema_version": "1",
            "request_id": "req-durable-1",
            "operation_id": "items.create",
            "operation_version": "1",
            "contract_digest": op["contract_digest"],
            "context": {"project_id": "proj-durable", "environment": "test", "purpose": "durability"},
            "input": {"title": "First durable item"},
            "mandate_ref": None,
            "trace_id": "trace-durable-1",
        },
    }
    first = gw1.execute(actor, req_ok)
    assert first["state"] == "succeeded"
    assert len(adapter.calls) == 1

    # 2. Uncertain write records outcome_unknown durably before reopen
    adapter.raise_unknown = True
    req_uncertain = {
        "idempotency_key": "idem-durable-2",
        "capability_request": {
            "schema_version": "1",
            "request_id": "req-durable-2",
            "operation_id": "items.create",
            "operation_version": "1",
            "contract_digest": op["contract_digest"],
            "context": {"project_id": "proj-durable", "environment": "test", "purpose": "durability"},
            "input": {"title": "Uncertain durable item"},
            "mandate_ref": None,
            "trace_id": "trace-durable-2",
        },
    }
    with pytest.raises(CustodiumError) as ei:
        gw1.execute(actor, req_uncertain)
    assert ei.value.code == OUTCOME_UNKNOWN
    uncertain_id = ei.value.details["invocation_id"]
    assert len(adapter.calls) == 2

    # Simulate process restart by closing and reopening the WAL catalog under default FULL
    cat1.db.close()
    adapter.raise_unknown = False
    cat2 = Catalog(db_path)
    try:
        assert cat2.journal_mode == "wal"
        assert cat2.synchronous == 2
        gw2 = Gateway(cat2, AllowAllPolicy(), MemorySecrets({}), {"counting": adapter})

        # Replay of committed idempotent write returns persisted result with zero duplicate adapter call
        replayed = gw2.execute(actor, req_ok)
        assert replayed["invocation_id"] == first["invocation_id"]
        assert replayed["result"] == first["result"]
        assert len(adapter.calls) == 2

        # Resuming the uncertain write after reopen fails closed and never repeats the uncertain effect
        with pytest.raises(CustodiumError) as ei2:
            gw2.execute(actor, {"mode": "resume", "invocation_id": uncertain_id})
        assert ei2.value.code == OUTCOME_UNKNOWN
        assert len(adapter.calls) == 2
    finally:
        cat2.db.close()


def test_schema_admitted_validator_caching_and_mutation_isolation():
    schema = {
        "type": "object",
        "properties": {"count": {"type": "integer", "minimum": 0}},
        "required": ["count"],
        "additionalProperties": False,
    }
    v1 = schemas.admitted_validator(schema, "test")
    v2 = schemas.admitted_validator(schema, "test")
    assert v1 is v2
    assert v1.is_valid({"count": 3})
    assert not v1.is_valid({"count": -1})

    # Mutating caller dict does not poison the cached validator
    schema["properties"]["count"]["minimum"] = 100
    assert v1.is_valid({"count": 3})
    v3 = schemas.admitted_validator(schema, "test")
    assert v3 is not v1
    assert not v3.is_valid({"count": 3})
    assert v3.is_valid({"count": 100})

    # External ref is refused before returning a validator
    with pytest.raises(CustodiumError):
        schemas.admitted_validator({"$ref": "https://example.invalid/schema.json"}, "ext")


def test_gateway_hot_path_preserves_three_observations_and_release_revocation(tmp_path):
    cat = Catalog(tmp_path / "gw.db")
    cat.register_project(_make_card("proj-hot", "demo", 5))
    op = cat.operation("proj-hot", "items.op_0")
    assert op is not None

    state = {"allow_read": True}

    class MutablePolicy:
        def visible_projects(self, actor: Actor) -> set[str]:
            return {"proj-hot"} if state["allow_read"] else set()

        def allows(self, actor: Actor, project_id: str, risk_class: str, required_capabilities=()) -> bool:
            return state["allow_read"] and project_id == "proj-hot" and risk_class == "read"

        def allows_program(self, actor: Actor, program_id: str) -> bool:
            return False

    class RevokingOnInvokeAdapter:
        def __init__(self, inner: FixtureAdapter, revoke_during_invoke: bool = False) -> None:
            self.inner = inner
            self.revoke_during_invoke = revoke_during_invoke

        def invoke(self, operation: dict, args: dict, ctx):
            res = self.inner.invoke(operation, args, ctx)
            if self.revoke_during_invoke:
                state["allow_read"] = False
            return res

    base_adapter = FixtureAdapter.from_dir(fixtures_dir() / "datasets")
    adapter = RevokingOnInvokeAdapter(base_adapter, revoke_during_invoke=False)
    gw = Gateway(cat, MutablePolicy(), MemorySecrets({}), {"fixture": adapter})
    actor = Actor("alice", "demo")

    req = {
        "capability_request": {
            "schema_version": "1",
            "request_id": "req-hot-1",
            "operation_id": "items.op_0",
            "operation_version": "1",
            "contract_digest": op["contract_digest"],
            "context": {"project_id": "proj-hot", "environment": "test", "purpose": "perf-check"},
            "input": {},
            "mandate_ref": None,
            "trace_id": "trace-hot-1",
        }
    }
    out = gw.execute(actor, req)
    assert out["state"] == "succeeded"
    obs = cat.observations_since(0)
    assert len(obs) == 3
    assert [o["kind"] for o in obs] == ["ledger_create", "ledger_update", "ledger_update"]
    assert [o["state"] for o in obs] == ["running", "running", "succeeded"]

    # Revocation happening during adapter invoke MUST still deny result release with zero disclosure
    adapter.revoke_during_invoke = True
    req["capability_request"]["request_id"] = "req-hot-2"
    with pytest.raises(CustodiumError) as ei:
        gw.execute(actor, req)
    assert ei.value.code in (NOT_FOUND, AUTHZ_DENIED)


def test_obs01_comparative_benchmark_harness_end_to_end():
    report = eval_obs01.run_comparative_benchmark(
        trials=6,
        warmup=2,
        catalog_ops=25,
        include_mcp_http=True,
    )
    assert report["schema"] == eval_obs01.EVAL_SCHEMA
    assert report["pre_enrollment"]["measured_trials"] == 6
    assert len(report["pre_enrollment"]["counterbalance_schedule"]) == 12
    assert len(report["pre_enrollment"]["enrollment_digest"]) == 64

    # Independent rubric assessment must pass cleanly
    assess = report["independent_goal_assessment"]
    assert assess["verdict"] == "PASS", assess
    assert all(assess["checks"].values())

    # 3-tool MCP surface invariant verified live
    mcp = report["served_mcp_http"]
    assert mcp["tool_count"] == 3
    assert mcp["tools"] == list(TOOL_NAMES)
    assert mcp["latency"]["n"] == 6

    # OBS-01 telemetry captured, spooled, and exact-ACK verified locally; live central remains NOT_MEASURED
    obs = report["obs01_telemetry"]
    assert obs["facts_captured"] >= 6 * 3
    assert obs["local_central_ingest_ack"]["status"] == "accepted"
    assert obs["live_central_obs_ingest_ack"] == "NOT_MEASURED"

    # Strict missingness: unmeasured external dependencies MUST stay NOT_MEASURED, never 0
    miss = report["boundary_accounting_and_missingness"]
    assert miss["gateway_physical_llm_calls"] == 0
    assert miss["outer_agent_llm_calls"] == "NOT_MEASURED"
    assert miss["tokens_in"] == "NOT_MEASURED"
    assert miss["tokens_out"] == "NOT_MEASURED"
    assert miss["cost_usd"] == "NOT_MEASURED"
    assert miss["model_connector_usage"] == "NOT_MEASURED"
    assert miss["aev_refs"] == "NOT_MEASURED"
    assert miss["generalized_improvement"] == "NOT_CLAIMED"


def test_obs01_comparative_benchmark_cli_outputs_clean_json():
    proc = subprocess.run(
        [sys.executable, "-m", "custodium.eval_obs01", "--trials", "4", "--warmup", "1", "--catalog-ops", "10", "--skip-mcp-http"],
        capture_output=True,
        text=True,
        check=True,
    )
    parsed = json.loads(proc.stdout)
    assert parsed["independent_goal_assessment"]["verdict"] == "PASS"
    assert parsed["served_mcp_http"] == "NOT_MEASURED"
    assert parsed["pre_enrollment"]["sqlite_synchronous"] == 2

    for bad in ("OFF", "EXTRA"):
        bad_proc = subprocess.run(
            [sys.executable, "-m", "custodium.eval_obs01", "--synchronous", bad],
            capture_output=True,
            text=True,
        )
        assert bad_proc.returncode == 2
        assert "invalid choice" in bad_proc.stderr


# --- C177 failed-trial accounting: synthetic failure controls -------------------------------------------------------

import httpx  # noqa: E402


def _fail_baseline_get(monkeypatch, *, fail_on_call: int, exc_factory=None, status: int | None = None):
    """Make the Nth direct-baseline GET (the one without an adapter `timeout` kwarg) fail."""
    real_get = httpx.Client.get
    state = {"n": 0}

    def fake_get(self, url, *args, **kwargs):
        if "timeout" not in kwargs:  # gateway HttpReadAdapter always passes timeout; direct baseline does not
            state["n"] += 1
            if state["n"] == fail_on_call:
                if exc_factory is not None:
                    raise exc_factory()
                return httpx.Response(status, request=httpx.Request("GET", url), json={"error": "x"})
        return real_get(self, url, *args, **kwargs)

    monkeypatch.setattr(httpx.Client, "get", fake_get)


def _run_small(**kw):
    return eval_obs01.run_comparative_benchmark(trials=3, warmup=1, catalog_ops=10, include_mcp_http=False, **kw)


def _assert_incomplete_not_promoted(report):
    assert report["comparison_status"] == "INCOMPLETE"
    assert report["independent_goal_assessment"]["verdict"] == "FAIL"
    assert report["independent_goal_assessment"]["checks"]["all_scheduled_trials_attempted_and_succeeded"] is False
    # failed outcomes never enter the success sample sets
    acct = report["trial_accounting"]
    assert acct["scheduled"] == 6
    assert acct["succeeded"] + acct["failed"] + acct["unattempted"] == 6
    assert acct["failed"] >= 1


@pytest.mark.parametrize("kind", ["non200", "timeout"])
def test_obs01_baseline_failure_is_retained_and_not_promoted(monkeypatch, kind):
    if kind == "non200":
        _fail_baseline_get(monkeypatch, fail_on_call=1 + 2, status=503)  # warmup=1, 2nd measured baseline call
    else:
        _fail_baseline_get(monkeypatch, fail_on_call=1 + 2, exc_factory=lambda: httpx.ReadTimeout("t/o sk-leak"))
    report = _run_small()
    _assert_incomplete_not_promoted(report)
    acct = report["trial_accounting"]
    failed = [t for t in acct["trials"] if t["status"] == "failed"]
    assert len(failed) == 1 and failed[0]["arm"] == "baseline"
    assert failed[0]["error_class"] in ("BaselineHttpStatus", "ReadTimeout")
    # the fake transport raises before or instead of reaching the target: zero observed physical calls
    assert failed[0]["physical_target_calls"] == 0
    assert "sk-leak" not in json.dumps(report)
    unattempted = [t for t in acct["trials"] if t["status"] == "unattempted"]
    assert len(unattempted) == acct["unattempted"] > 0
    assert all("latency_ms" not in t for t in unattempted)
    # durable observations/spool still captured
    assert report["obs01_telemetry"]["local_central_ingest_ack"]["status"] == "accepted"
    # frozen schedule preserved
    assert len(report["pre_enrollment"]["counterbalance_schedule"]) == 6


def test_obs01_warmup_failure_is_retained_and_nothing_is_promoted(monkeypatch):
    def fake_execute(self, actor, req):
        raise OutcomeUnknown("warmup boom secret-token-xyz")

    monkeypatch.setattr(Gateway, "execute", fake_execute)
    report = _run_small()
    acct = report["trial_accounting"]
    assert report["comparison_status"] == "INCOMPLETE"
    assert report["independent_goal_assessment"]["verdict"] == "FAIL"
    assert acct["abort"] == "WARMUP_FAILURE_BOUNDED_ABORT"
    assert acct["warmup_failure"] == {
        "warmup_index": 0,
        "arm": "typed_reuse",
        "error_class": "OutcomeUnknown",
        "invocation_id": "NOT_MEASURED",
    }
    assert (acct["scheduled"], acct["succeeded"], acct["failed"], acct["unattempted"]) == (6, 0, 0, 6)
    assert report["fair_warm_comparison"]["delta"]["mean_ms"] == "NOT_MEASURED"
    assert "secret-token-xyz" not in json.dumps(report)
    assert report["obs01_telemetry"]["local_central_ingest_ack"]["status"] == "accepted"


def test_obs01_reuse_failure_is_retained_with_invocation_ref_and_not_promoted(monkeypatch):
    real_execute = Gateway.execute
    state = {"n": 0}

    def fake_execute(self, actor, req):
        state["n"] += 1
        if state["n"] == 1 + 2:  # warmup=1 then 2nd measured reuse call
            raise OutcomeUnknown("boom secret-token-xyz")
        return real_execute(self, actor, req)

    monkeypatch.setattr(Gateway, "execute", fake_execute)
    report = _run_small()
    _assert_incomplete_not_promoted(report)
    failed = [t for t in report["trial_accounting"]["trials"] if t["status"] == "failed"]
    assert len(failed) == 1 and failed[0]["arm"] == "typed_reuse"
    assert failed[0]["error_class"] == "OutcomeUnknown"
    # the injected exception carries no admitted invocation id, so the reference is explicitly unknown
    assert failed[0]["invocation_id"] == "NOT_MEASURED"
    assert "secret-token-xyz" not in json.dumps(report)
    assert report["obs01_telemetry"]["facts_captured"] >= 1


def test_obs01_diagnostic_failure_after_complete_pair_does_not_erase_comparison(monkeypatch):
    real_execute = Gateway.execute

    def fake_execute(self, actor, req):
        if req["capability_request"]["request_id"].startswith("cold-diag"):
            raise RuntimeError("diag failure")
        return real_execute(self, actor, req)

    monkeypatch.setattr(Gateway, "execute", fake_execute)
    report = _run_small()
    fw = report["fair_warm_comparison"]
    assert fw["baseline"]["latency"]["n"] == 3 and fw["typed_reuse"]["latency"]["n"] == 3
    assert report["trial_accounting"]["failed"] == 0
    diag = report["cold_client_diagnostic"]
    assert diag["status"] == "failed" and diag["error_class"] == "RuntimeError"
    assert "diag failure" not in json.dumps(report)
    assert report["obs01_telemetry"]["local_central_ingest_ack"]["status"] == "accepted"
    # the pair itself is complete and verdict is not poisoned by the optional diagnostic
    assert report["comparison_status"] == "COMPLETE"
    assert report["independent_goal_assessment"]["verdict"] == "PASS"


def test_obs01_normal_success_reports_complete_accounting():
    report = _run_small()
    assert report["comparison_status"] == "COMPLETE"
    acct = report["trial_accounting"]
    assert (acct["scheduled"], acct["succeeded"], acct["failed"], acct["unattempted"]) == (6, 6, 0, 0)
    assert report["independent_goal_assessment"]["verdict"] == "PASS"
    assert report["cold_client_diagnostic"]["status"] == "succeeded"
    assert report["independent_goal_assessment"]["checks"]["all_scheduled_trials_attempted_and_succeeded"] is True


def test_obs01_cli_prints_incomplete_receipt_on_failure(monkeypatch, capsys):
    _fail_baseline_get(monkeypatch, fail_on_call=2, status=500)
    rc = eval_obs01.main(["--trials", "3", "--warmup", "1", "--catalog-ops", "10", "--skip-mcp-http"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["comparison_status"] == "INCOMPLETE"
