"""Reproducible DATA-01 qualification tests: C637 oracle + served 3-tool MCP (DATA-01-1..4)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from custodium import PROFILE, TOOL_NAMES
from custodium.eval_data01 import (
    NOT_MEASURED,
    QUAL_RECEIPT_SCHEMA,
    build_synthetic_obs_envelope,
    build_witness_from_envelopes,
    compare_against_witness,
    expected_join_rows,
    expected_select_rows,
    run_data01_qualification,
)
from custodium.obs_export import write_spool_atomic


def test_c637_complete_expected_scope_oracle_classifications():
    """Verify all six C637 classifications: exact A, empty B NULL, partial NOT_MEASURED,
    complete cutoff MATCH, intentional omission MISMATCH, and unrelated producer exclusion.
    """
    env_a = build_synthetic_obs_envelope(
        producer_id="prod-1",
        incarnation="inc-1",
        since=0,
        cutoff_h=9,
        fact_seqs=[7, 9],
    )
    env_b_empty = build_synthetic_obs_envelope(
        producer_id="prod-1",
        incarnation="inc-2",
        since=10,
        cutoff_h=10,
        fact_seqs=[],
    )
    env_other_prod = build_synthetic_obs_envelope(
        producer_id="prod-2",
        incarnation="inc-1",
        since=0,
        cutoff_h=9,
        fact_seqs=[1, 2],
    )

    complete_w = build_witness_from_envelopes(
        [env_a, env_b_empty, env_other_prod],
        producer_id="prod-1",
        witness_complete_for_producer=True,
    )
    partial_w = build_witness_from_envelopes(
        [env_a],
        producer_id="prod-1",
        witness_complete_for_producer=False,
    )

    # 1. Exact A -> ordered member_order 0/1 with seq 7/9 -> MATCH
    st_a, exp_a = expected_join_rows(partial_w, export_id=env_a["export_id"])
    assert st_a == "COMPLETE"
    assert exp_a == [
        {"export_id": env_a["export_id"], "cutoff_h": 9, "fact_count": 2, "member_order": 0, "seq": 7},
        {"export_id": env_a["export_id"], "cutoff_h": 9, "fact_count": 2, "member_order": 1, "seq": 9},
    ]
    assert compare_against_witness(st_a, exp_a, exp_a) == "MATCH"

    # 2. Exact B (empty facts) -> one NULL membership row preserved -> MATCH
    st_b, exp_b = expected_join_rows(complete_w, export_id=env_b_empty["export_id"])
    assert st_b == "COMPLETE"
    assert exp_b == [
        {
            "export_id": env_b_empty["export_id"],
            "cutoff_h": 10,
            "fact_count": 0,
            "member_order": None,
            "seq": None,
        }
    ]
    assert compare_against_witness(st_b, exp_b, exp_b) == "MATCH"

    # 3. Broader cutoff on partial witness -> NOT_MEASURED (never compared)
    st_part, exp_part = expected_select_rows(partial_w, min_cutoff=0)
    assert st_part == "INCOMPLETE" and exp_part is None
    assert compare_against_witness(st_part, exp_part, []) == NOT_MEASURED

    # 4. Complete witness on min_cutoff=0 excludes unrelated producer prod-2 -> MATCH
    st_all_sel, exp_all_sel = expected_select_rows(complete_w, min_cutoff=0)
    st_all_join, exp_all_join = expected_join_rows(complete_w, min_cutoff=0)
    assert st_all_sel == "COMPLETE" and st_all_join == "COMPLETE"
    assert exp_all_sel is not None and len(exp_all_sel) == 2
    assert {r["export_id"] for r in exp_all_sel} == {env_a["export_id"], env_b_empty["export_id"]}
    assert exp_all_join is not None and len(exp_all_join) == 3
    assert compare_against_witness(st_all_sel, exp_all_sel, exp_all_sel) == "MATCH"
    assert compare_against_witness(st_all_join, exp_all_join, exp_all_join) == "MATCH"

    # 5. Intentional omission of empty export B -> MISMATCH on both SELECT and JOIN
    assert compare_against_witness(st_all_sel, exp_all_sel, exp_all_sel[:1]) == "MISMATCH"
    assert compare_against_witness(st_all_join, exp_all_join, exp_all_join[:2]) == "MISMATCH"


def test_data01_served_mcp_qualification_synthetic_end_to_end():
    """Run full DATA-01-1..4 qualification over served 3-tool MCP with honest boundaries."""
    receipt = run_data01_qualification()
    assert receipt["schema"] == QUAL_RECEIPT_SCHEMA
    assert receipt["capability"] == "DATA-01"
    assert receipt["work_item_id"] == "d12bc9bd-0938-489c-aedf-0c1371daa7b4"
    assert receipt["profile"] == PROFILE
    assert receipt["source_class"] == "synthetic_fixture"
    assert receipt["verdict"] == "PASS_LOCAL_SERVED_MCP_QUALIFICATION"

    # Served MCP surface
    mcp_info = receipt["results"]["served_mcp"]
    assert mcp_info["unauthenticated_status"] == 401
    assert mcp_info["tools"] == sorted(TOOL_NAMES)

    # All four frozen C137 criteria verified
    assert receipt["results"]["data01_1"]["verdict"] == "PASS"
    assert receipt["results"]["data01_1"]["db_executions_on_rejected"] == 0
    assert receipt["results"]["data01_2"]["verdict"] == "PASS"
    assert receipt["results"]["data01_2"]["param_set_1"]["select_c637_verdict"] == "MATCH"
    assert receipt["results"]["data01_2"]["param_set_1"]["join_c637_verdict"] == "MATCH"
    assert receipt["results"]["data01_2"]["param_set_2"]["select_c637_verdict"] == "MATCH"
    assert receipt["results"]["data01_2"]["param_set_2"]["join_c637_verdict"] == "MATCH"
    assert receipt["results"]["data01_2"]["c637_controls"]["incomplete_witness_verdict"] == NOT_MEASURED
    assert receipt["results"]["data01_2"]["c637_controls"]["intentional_omission_verdict"] == "MISMATCH"
    assert receipt["results"]["data01_2"]["wal_pagination"]["cursor_offset_equal"] is True
    assert receipt["results"]["data01_2"]["wal_pagination"]["wal_uncheckpointed_drift_refusal"] == "snapshot_mismatch"

    assert receipt["results"]["data01_3"]["verdict"] == "PASS"
    assert receipt["results"]["data01_3"]["two_tenant_row_join_isolated"] is True
    assert receipt["results"]["data01_3"]["two_tenant_aggregate_isolated"] is True
    assert receipt["results"]["data01_3"]["limits_verified"] == {
        "rows": "rows",
        "bytes": "bytes",
        "join_cardinality": "join_cardinality",
        "time_ms": "time_ms",
    }

    assert receipt["results"]["data01_4"]["verdict"] == "PASS"
    assert receipt["results"]["data01_4"]["null_join_row_verified"]["member_order"] is None
    assert receipt["results"]["data01_4"]["null_join_row_verified"]["seq"] is None
    assert receipt["results"]["data01_4"]["duplicate_key_member_orders_verified"] == [0, 1, 2]

    # Honest missingness boundary: live PostgreSQL provider is explicitly NOT_MEASURED
    hb = receipt["honest_boundaries"]
    assert hb["live_admitted_pg_provider_receipt"] == NOT_MEASURED
    assert hb["deployed_fixture_service_sql_binding"] == NOT_MEASURED
    assert hb["secrets_present"] is False
    assert "qual-tok-" not in json.dumps(receipt)


def test_data01_served_mcp_qualification_spool_mirror_preserves_spools(tmp_path: Path):
    """Verify --spools-dir mirror mode reads verified spools read-only without mutating them."""
    spool_dir = tmp_path / "spools"
    env1 = build_synthetic_obs_envelope(
        producer_id="fixture-mirror-prod",
        incarnation="inc-m-1",
        since=0,
        cutoff_h=3,
        fact_seqs=[1, 2, 3],
    )
    env2 = build_synthetic_obs_envelope(
        producer_id="fixture-mirror-prod",
        incarnation="inc-m-2",
        since=0,
        cutoff_h=5,
        fact_seqs=[1, 2, 3, 4, 5],
    )
    p1 = write_spool_atomic(spool_dir, env1)
    p2 = write_spool_atomic(spool_dir, env2)
    h1_before = hashlib.sha256(p1.read_bytes()).hexdigest()
    h2_before = hashlib.sha256(p2.read_bytes()).hexdigest()

    receipt = run_data01_qualification(spools_dir=spool_dir)
    assert receipt["source_class"] == "local_sqlite_spool_mirror"
    assert receipt["witness"]["spools_verified"] == 2
    assert receipt["witness"]["total_facts"] == 8
    assert receipt["results"]["data01_2"]["param_set_1"]["join_rows"] == 3
    assert receipt["results"]["data01_2"]["param_set_2"]["join_rows"] == 5
    assert receipt["honest_boundaries"]["live_admitted_pg_provider_receipt"] == NOT_MEASURED

    # Input spools remained strictly byte-identical (read-only mirror)
    assert hashlib.sha256(p1.read_bytes()).hexdigest() == h1_before
    assert hashlib.sha256(p2.read_bytes()).hexdigest() == h2_before


def test_postgres_source_spec_compiler_secret_guard_and_cli_sql_config(tmp_path: Path):
    """Verify PostgreSQL SqlSourceSpec guards, SQL parameter compilation, missing-secret refusal,
    config secret-key rejection, and custodium.cli._gateway --sql-config binding.
    """
    import argparse
    import pytest

    from custodium.adapters_sql import (
        DEFAULT_READ_SCOPE,
        SQL_READ_CONFIG_SCHEMA,
        SqlQuerySpec,
        SqlReadAdapter,
        SqlSourceSpec,
        _compile_named_sql_for_postgres,
        load_sql_read_adapter_from_config,
    )
    from custodium.auth_arcana_port import AuthArcanaAuthPort
    from custodium.cli import _gateway
    from custodium.errors import UNAVAILABLE, CustodiumError
    from custodium.ports import CallContext, MemorySecrets

    # 1. SqlSourceSpec(engine="postgres") rejects raw DSNs and db_path
    with pytest.raises(ValueError):
        SqlSourceSpec(source_id="pg_bad", engine="postgres", dsn_secret_ref="postgresql://u:p@h/db")
    with pytest.raises(ValueError):
        SqlSourceSpec(source_id="pg_bad2", engine="postgres", dsn_secret_ref="user@host")
    with pytest.raises(ValueError):
        SqlSourceSpec(source_id="pg_bad3", engine="postgres", db_path=tmp_path / "x.db", dsn_secret_ref="ok_ref")

    pg_src = SqlSourceSpec(source_id="obs_pg_ro", engine="postgres", dsn_secret_ref="obs_pg_dsn", schema_version="2-pg")
    assert pg_src.contract_digest.startswith("sha256:")

    # 2. PostgreSQL named SQL compiler produces typed CAST(%(name)s AS ...) and rejects undeclared params
    compiled = _compile_named_sql_for_postgres(
        "SELECT e.export_id FROM obs_exports e WHERE e.producer_id = :__tenant_id AND (:min_cutoff IS NULL OR e.cutoff_h >= :min_cutoff) ORDER BY e.export_id",
        {"min_cutoff": "int_or_none"},
    )
    assert "CAST(%(__tenant_id)s AS TEXT)" in compiled
    assert "CAST(%(min_cutoff)s AS BIGINT)" in compiled
    with pytest.raises(CustodiumError):
        _compile_named_sql_for_postgres("SELECT e.export_id FROM obs_exports e WHERE e.x = :undeclared", {})

    # 3. Missing PostgreSQL secret fails closed with UNAVAILABLE and zero DB executions
    qspec = SqlQuerySpec(
        query_name="obs.exports.select",
        source_id="obs_pg_ro",
        kind="select",
        sql="SELECT e.export_id FROM obs_exports e WHERE e.producer_id = :__tenant_id ORDER BY e.export_id ASC",
        allowed_columns=("export_id",),
        allowed_params={},
    )
    adapter = SqlReadAdapter(
        sources={"obs_pg_ro": pg_src},
        queries={"obs.exports.select": qspec},
        default_tenant_attr="obs_producer_id",
    )
    auth = AuthArcanaAuthPort(default_namespace="arcana")
    auth.register_binding(
        "t-pg",
        actor_id="reader",
        namespace="arcana",
        scopes=[DEFAULT_READ_SCOPE],
        attributes={"obs_producer_id": "prod-1"},
    )
    actor = auth.authenticate("t-pg")
    assert actor is not None
    op = {
        "exec": {
            "risk_class": "read",
            "idempotency": "read_only",
            "adapter": {"kind": "sql_read", "config": {"source_id": "obs_pg_ro", "query_name": "obs.exports.select"}},
        }
    }
    with pytest.raises(CustodiumError) as exc_sec:
        adapter.invoke(op, {}, CallContext(actor=actor, invocation_id="inv-1", call_key="inv-1:0:0", secrets=MemorySecrets({})))
    assert exc_sec.value.code == UNAVAILABLE
    assert adapter.db_executions == 0

    # 4. load_sql_read_adapter_from_config rejects inline secret keys and loads clean config
    bad_cfg = tmp_path / "bad_sql.json"
    bad_cfg.write_text(
        json.dumps(
            {
                "schema": SQL_READ_CONFIG_SCHEMA,
                "sources": [{"source_id": "pg", "engine": "postgres", "dsn": "postgresql://nope"}],
                "queries": [],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_sql_read_adapter_from_config(bad_cfg)

    good_cfg = tmp_path / "good_sql.json"
    good_cfg.write_text(
        json.dumps(
            {
                "schema": SQL_READ_CONFIG_SCHEMA,
                "default_tenant_attr": "obs_producer_id",
                "sources": [
                    {
                        "source_id": "obs_pg_ro",
                        "engine": "postgres",
                        "dsn_secret_ref": "obs_pg_dsn",
                        "schema_version": "2-pg",
                    }
                ],
                "queries": [
                    {
                        "query_name": "obs.exports.select",
                        "source_id": "obs_pg_ro",
                        "kind": "select",
                        "sql": "SELECT e.export_id FROM obs_exports e WHERE e.producer_id = :__tenant_id ORDER BY e.export_id ASC",
                        "allowed_columns": ["export_id"],
                        "allowed_params": {},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    loaded = load_sql_read_adapter_from_config(good_cfg)
    assert isinstance(loaded, SqlReadAdapter)

    # 5. custodium.cli._gateway binds sql_read when --sql-config is provided and omits it otherwise
    pol_path = tmp_path / "policy.json"
    pol_path.write_text(json.dumps({"actors": {}}), encoding="utf-8")
    ns_without = argparse.Namespace(
        catalog=str(tmp_path / "c1.db"),
        policy=str(pol_path),
        secrets_map=None,
        fixtures=False,
        sql_config=None,
    )
    gw_without = _gateway(ns_without)
    assert "sql_read" not in gw_without.adapters

    ns_with = argparse.Namespace(
        catalog=str(tmp_path / "c2.db"),
        policy=str(pol_path),
        secrets_map=None,
        fixtures=False,
        sql_config=str(good_cfg),
    )
    gw_with = _gateway(ns_with)
    assert "sql_read" in gw_with.adapters
    assert isinstance(gw_with.adapters["sql_read"], SqlReadAdapter)
