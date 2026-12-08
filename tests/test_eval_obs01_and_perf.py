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
from custodium.errors import AUTHZ_DENIED, NOT_FOUND, STALE_CONTRACT, CustodiumError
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


def test_catalog_synchronous_wal_default_and_explicit_overrides(tmp_path, monkeypatch):
    # Default WAL file uses synchronous=NORMAL (1)
    cat_default = Catalog(tmp_path / "default.db")
    assert cat_default.journal_mode == "wal"
    assert cat_default.synchronous == 1

    # Explicit FULL override sets synchronous=FULL (2)
    cat_full = Catalog(tmp_path / "full.db", synchronous="FULL")
    assert cat_full.journal_mode == "wal"
    assert cat_full.synchronous == 2

    # Environment variable override honored when synchronous param omitted
    monkeypatch.setenv("CUSTODIUM_SQLITE_SYNCHRONOUS", "FULL")
    cat_env = Catalog(tmp_path / "env.db")
    assert cat_env.synchronous == 2
    monkeypatch.delenv("CUSTODIUM_SQLITE_SYNCHRONOUS")

    # Invalid value fails closed
    with pytest.raises(ValueError, match="synchronous must be one of"):
        Catalog(tmp_path / "bad.db", synchronous="INVALID")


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

        def allows(self, actor: Actor, project_id: str, risk_class: str) -> bool:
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
