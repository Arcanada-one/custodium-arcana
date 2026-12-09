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


def test_cli_serve_auth_arcana_config_sql_read_end_to_end(tmp_path: Path):
    """C160 CLI-to-SQL identity binding end-to-end over real served MCP HTTP route.

    Exercises `custodium.cli` (`serve` parser + `_build_serve_runtime`) with `--auth-arcana-config`
    + `--sql-config` against a live local AuthArcana `/api/whoami` introspection server and
    read-only SQLite OBS source (with default `require_verified_auth=True` intact):
      (a) Authorized scoped principal (`data.sql:read` + bound tenant attribute) succeeds via
          `custodium.execute` and receives only its own tenant rows;
      (b) Missing-binding (unbound token -> HTTP 401; bound principal without tenant attribute ->
          `AUTHZ_DENIED`) and revoked-binding (config-revoked -> HTTP 401; live-issuer revoked ->
          HTTP 401 + `AuthBackedPolicy` denial) fail closed with strictly 0 target SQL executions;
      (c) Plain `--tokens` (`TokenFileAuth` without verified binding) still fails closed
          (`AUTHZ_DENIED`, 0 DB executions) on `sql_read` even while `/health` returns 200 OK.
    """
    import asyncio
    import socket
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    import httpx
    import pytest
    import uvicorn
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    from custodium.adapters_sql import DEFAULT_READ_SCOPE, SQL_READ_CONFIG_SCHEMA, SqlReadAdapter
    from custodium.auth_arcana_port import AuthArcanaAuthPort, AuthBackedPolicy
    from custodium.catalog import Catalog
    from custodium.cli import (
        AUTH_ARCANA_CONFIG_SCHEMA,
        _build_parser,
        _build_serve_runtime,
        load_auth_arcana_from_config,
    )
    from custodium.errors import AUTHZ_DENIED, NOT_FOUND, CustodiumError
    from custodium.eval_data01 import (
        OBS_SELECT_COLUMNS,
        _direct_capability_request,
        _parse_mcp_result,
        build_obs_sql_project_card,
    )
    from custodium.obs_export import CentralIngestStore
    from custodium.ports import FilePolicy, TokenFileAuth

    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    def _sha256(val: str) -> str:
        return hashlib.sha256(val.encode("utf-8")).hexdigest()

    class _ServedApp:
        def __init__(self, app) -> None:
            self.port = _free_port()
            self.base_url = f"http://127.0.0.1:{self.port}"
            self._app = app
            self._server: uvicorn.Server | None = None
            self._thread: threading.Thread | None = None

        def __enter__(self) -> "_ServedApp":
            cfg = uvicorn.Config(self._app, host="127.0.0.1", port=self.port, log_level="error")
            self._server = uvicorn.Server(cfg)
            self._thread = threading.Thread(target=self._server.run, daemon=True)
            self._thread.start()
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                try:
                    r = httpx.get(f"{self.base_url}/health", timeout=0.5)
                    if r.status_code == 200:
                        return self
                except Exception:
                    pass
                time.sleep(0.05)
            raise RuntimeError("timed out waiting for CLI served app")

        def __exit__(self, exc_type, exc, tb) -> None:
            if self._server is not None:
                self._server.should_exit = True
            if self._thread is not None:
                self._thread.join(timeout=5.0)

    # 1. Start local AuthArcana /api/whoami introspection server
    tok_ok = "cli-qual-reader-ok"
    tok_nobind = "cli-qual-reader-nobind"
    tok_revoked_cfg = "cli-qual-reader-revoked-cfg"
    tok_unregistered = "cli-qual-reader-unreg"
    tok_plain = "cli-qual-plain-tokenfile"

    active_whoami: dict[str, str] = {
        tok_ok: "cli-reader-ok",
        tok_nobind: "cli-reader-nobind",
        tok_revoked_cfg: "cli-reader-revoked-cfg",
        tok_unregistered: "cli-reader-unreg",
    }
    whoami_calls: list[str] = []

    class _WhoamiHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != "/api/whoami":
                self.send_response(404)
                self.end_headers()
                return
            auth_hdr = self.headers.get("Authorization", "")
            bearer = auth_hdr[7:].strip() if auth_hdr[:7].lower() == "bearer " else ""
            whoami_calls.append(_sha256(bearer) if bearer else "")
            who = active_whoami.get(bearer)
            if who is None:
                self.send_response(401)
                self.end_headers()
                return
            body = json.dumps({"name": who}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args) -> None:
            pass

    whoami_srv = ThreadingHTTPServer(("127.0.0.1", 0), _WhoamiHandler)
    whoami_thread = threading.Thread(target=whoami_srv.serve_forever, daemon=True)
    whoami_thread.start()
    whoami_url = f"http://127.0.0.1:{whoami_srv.server_address[1]}/api/whoami"

    try:
        # 2. Seed two-tenant SQLite read-only OBS store + catalog + configs
        obs_db = tmp_path / "obs_cli.db"
        store = CentralIngestStore(obs_db)
        env_a = build_synthetic_obs_envelope(
            producer_id="prod-cli-a",
            incarnation="inc-cli-a1",
            since=0,
            cutoff_h=2,
            fact_seqs=[1, 2],
        )
        env_b = build_synthetic_obs_envelope(
            producer_id="prod-cli-b",
            incarnation="inc-cli-b1",
            since=0,
            cutoff_h=12,
            fact_seqs=[10, 11, 12],
        )
        assert store.ingest(env_a)["status"] == "accepted"
        assert store.ingest(env_b)["status"] == "accepted"

        catalog_db = tmp_path / "catalog_cli.db"
        cat = Catalog(catalog_db)
        cat.register_project(
            build_obs_sql_project_card(
                project_id="obs-sql",
                source_id="obs_cli_ro",
                tenant_attr="obs_producer_id",
            )
        )
        op_meta = cat.operation("obs-sql", "obs.exports.select")
        assert op_meta is not None
        op_digest = op_meta["contract_digest"]
        op_version = op_meta["version"]

        # SQL config omits require_verified_auth -> default True stays strictly enforced!
        sql_cfg_path = tmp_path / "sql_config.json"
        sql_cfg_path.write_text(
            json.dumps(
                {
                    "schema": SQL_READ_CONFIG_SCHEMA,
                    "default_tenant_attr": "obs_producer_id",
                    "sources": [
                        {
                            "source_id": "obs_cli_ro",
                            "engine": "sqlite",
                            "db_path": str(obs_db),
                            "schema_version": "1",
                        }
                    ],
                    "queries": [
                        {
                            "query_name": "obs.exports.select",
                            "source_id": "obs_cli_ro",
                            "kind": "select",
                            "sql": (
                                "SELECT e.export_id, e.incarnation, e.since_seq, e.cutoff_h, "
                                "e.fact_count, e.prefix_status "
                                "FROM obs_exports e "
                                "WHERE e.producer_id = :__tenant_id "
                                "ORDER BY e.export_id ASC"
                            ),
                            "allowed_columns": list(OBS_SELECT_COLUMNS),
                            "allowed_params": {},
                            "required_scope": DEFAULT_READ_SCOPE,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        policy_path = tmp_path / "policy.json"
        policy_path.write_text(
            json.dumps(
                {
                    "actors": {
                        "arcana/cli-reader-ok": {"projects": {"obs-sql": ["read"]}},
                        "arcana/cli-reader-nobind": {"projects": {"obs-sql": ["read"]}},
                        "arcana/cli-reader-revoked-cfg": {"projects": {"obs-sql": ["read"]}},
                        "arcana/cli-reader-unreg": {"projects": {"obs-sql": ["read"]}},
                    }
                }
            ),
            encoding="utf-8",
        )

        auth_cfg_path = tmp_path / "auth_arcana.json"
        auth_cfg_path.write_text(
            json.dumps(
                {
                    "schema": AUTH_ARCANA_CONFIG_SCHEMA,
                    "mode": "introspect",
                    "introspection_url": whoami_url,
                    "timeout_s": 3.0,
                    "issuer": "auth-arcana-local",
                    "audience": "custodium",
                    "default_namespace": "arcana",
                    "allow_unregistered_introspection": False,
                    "auth_backed_policy": True,
                    "bindings": [
                        {
                            "token_digest": _sha256(tok_ok),
                            "actor_id": "cli-reader-ok",
                            "namespace": "arcana",
                            "expected_identity": "cli-reader-ok",
                            "scopes": [DEFAULT_READ_SCOPE],
                            "attributes": {"obs_producer_id": "prod-cli-a"},
                        },
                        {
                            "token_digest": _sha256(tok_nobind),
                            "actor_id": "cli-reader-nobind",
                            "namespace": "arcana",
                            "expected_identity": "cli-reader-nobind",
                            "scopes": [DEFAULT_READ_SCOPE],
                            "attributes": {},
                        },
                        {
                            "token_digest": _sha256(tok_revoked_cfg),
                            "actor_id": "cli-reader-revoked-cfg",
                            "namespace": "arcana",
                            "expected_identity": "cli-reader-revoked-cfg",
                            "scopes": [DEFAULT_READ_SCOPE],
                            "attributes": {"obs_producer_id": "prod-cli-a"},
                        },
                    ],
                    "revoked_principals": ["arcana/cli-reader-revoked-cfg"],
                }
            ),
            encoding="utf-8",
        )

        # Verify parser enforces exactly one of --tokens or --auth-arcana-config
        parser = _build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["serve", "--catalog", str(catalog_db), "--policy", str(policy_path)])
        tokens_path = tmp_path / "tokens.json"
        tokens_path.write_text(
            json.dumps(
                {
                    "tokens": {
                        _sha256(tok_plain): {
                            "actor_id": "cli-reader-ok",
                            "namespace": "arcana",
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(SystemExit):
            parser.parse_args(
                [
                    "serve",
                    "--catalog",
                    str(catalog_db),
                    "--policy",
                    str(policy_path),
                    "--tokens",
                    str(tokens_path),
                    "--auth-arcana-config",
                    str(auth_cfg_path),
                ]
            )

        # Verify config loader rejects inline secret keys and unknown bypass flags, and supports static toggle
        bad_secret_cfg = tmp_path / "bad_auth_secret.json"
        bad_secret_cfg.write_text(
            json.dumps(
                {
                    "schema": AUTH_ARCANA_CONFIG_SCHEMA,
                    "mode": "static",
                    "bindings": [{"token": "nope", "actor_id": "x"}],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="inline secret"):
            load_auth_arcana_from_config(bad_secret_cfg)

        bad_bypass_cfg = tmp_path / "bad_auth_bypass.json"
        bad_bypass_cfg.write_text(
            json.dumps(
                {
                    "schema": AUTH_ARCANA_CONFIG_SCHEMA,
                    "mode": "static",
                    "require_verified_auth": False,
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="unsupported keys"):
            load_auth_arcana_from_config(bad_bypass_cfg)

        static_cfg = tmp_path / "static_auth.json"
        static_cfg.write_text(
            json.dumps(
                {
                    "schema": AUTH_ARCANA_CONFIG_SCHEMA,
                    "mode": "static",
                    "auth_backed_policy": False,
                    "bindings": [
                        {
                            "token_digest": _sha256(tok_ok),
                            "actor_id": "cli-reader-ok",
                            "namespace": "arcana",
                            "scopes": [DEFAULT_READ_SCOPE],
                            "attributes": {"obs_producer_id": "prod-cli-a"},
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        static_args = parser.parse_args(
            [
                "serve",
                "--catalog",
                str(catalog_db),
                "--policy",
                str(policy_path),
                "--auth-arcana-config",
                str(static_cfg),
            ]
        )
        _static_app, static_gw, static_auth = _build_serve_runtime(static_args)
        assert isinstance(static_auth, AuthArcanaAuthPort)
        assert isinstance(static_gw.policy, FilePolicy)

        # 3. Build REAL CLI serve app with --auth-arcana-config + --sql-config (no --tokens!)
        cli_args = parser.parse_args(
            [
                "serve",
                "--catalog",
                str(catalog_db),
                "--policy",
                str(policy_path),
                "--auth-arcana-config",
                str(auth_cfg_path),
                "--sql-config",
                str(sql_cfg_path),
            ]
        )
        app, gw, auth_port = _build_serve_runtime(cli_args)
        assert isinstance(auth_port, AuthArcanaAuthPort)
        assert isinstance(gw.policy, AuthBackedPolicy)
        sql_adapter = gw.adapters["sql_read"]
        assert isinstance(sql_adapter, SqlReadAdapter)
        assert sql_adapter._require_verified_auth is True
        assert sql_adapter.db_executions == 0

        async def _call_execute(base_url: str, bearer: str) -> tuple[bool, dict]:
            req = {
                "mode": "run",
                "capability_request": _direct_capability_request(
                    "obs-sql",
                    "obs.exports.select",
                    op_version,
                    op_digest,
                    {},
                ),
            }
            async with httpx.AsyncClient(headers={"Authorization": f"Bearer {bearer}"}) as client:
                async with streamable_http_client(f"{base_url}/mcp", http_client=client) as (r, w, _):
                    async with ClientSession(r, w) as session:
                        await session.initialize()
                        res = await session.call_tool("custodium.execute", req)
                        return _parse_mcp_result(res)

        with _ServedApp(app) as srv:
            assert httpx.get(f"{srv.base_url}/health", timeout=5.0).status_code == 200

            # (b1) Missing-binding refusals: unbound token -> HTTP 401; bound principal without tenant -> AUTHZ_DENIED
            unreg_resp = httpx.post(
                f"{srv.base_url}/mcp",
                json={},
                headers={"Authorization": f"Bearer {tok_unregistered}"},
                timeout=5.0,
            )
            assert unreg_resp.status_code == 401
            assert sql_adapter.db_executions == 0

            is_err_nobind, out_nobind = asyncio.run(_call_execute(srv.base_url, tok_nobind))
            assert is_err_nobind is True
            assert out_nobind["error"]["code"] == AUTHZ_DENIED
            assert sql_adapter.db_executions == 0

            # (b2) Config-revoked binding refusal -> HTTP 401 with strictly 0 DB executions
            rev_cfg_resp = httpx.post(
                f"{srv.base_url}/mcp",
                json={},
                headers={"Authorization": f"Bearer {tok_revoked_cfg}"},
                timeout=5.0,
            )
            assert rev_cfg_resp.status_code == 401
            assert sql_adapter.db_executions == 0

            # (a) Actual configured-route custodium.execute SUCCESS for authorized scoped principal
            is_err_ok, out_ok = asyncio.run(_call_execute(srv.base_url, tok_ok))
            assert is_err_ok is False
            assert out_ok["state"] == "succeeded"
            rows = out_ok["result"]["rows"]
            assert len(rows) == 1
            assert rows[0]["export_id"] == env_a["export_id"]
            assert rows[0]["fact_count"] == 2
            assert env_b["export_id"] not in json.dumps(out_ok)
            assert sql_adapter.db_executions == 1
            assert len(whoami_calls) >= 2

            # (b3) Live revocation on external AuthArcana introspection server -> HTTP 401 + AuthBackedPolicy denial
            cached_actor = auth_port.authenticate(tok_ok)
            assert cached_actor is not None
            active_whoami.pop(tok_ok)

            rev_live_resp = httpx.post(
                f"{srv.base_url}/mcp",
                json={},
                headers={"Authorization": f"Bearer {tok_ok}"},
                timeout=5.0,
            )
            assert rev_live_resp.status_code == 401
            assert sql_adapter.db_executions == 1

            with pytest.raises(CustodiumError) as live_exc:
                gw.execute(
                    cached_actor,
                    {
                        "mode": "run",
                        "capability_request": _direct_capability_request(
                            "obs-sql",
                            "obs.exports.select",
                            op_version,
                            op_digest,
                            {},
                        ),
                    },
                )
            assert live_exc.value.code in (AUTHZ_DENIED, NOT_FOUND)
            assert sql_adapter.db_executions == 1

        # (c) Plain --tokens (TokenFileAuth without verified binding) still fails closed on sql_read
        plain_args = parser.parse_args(
            [
                "serve",
                "--catalog",
                str(catalog_db),
                "--policy",
                str(policy_path),
                "--tokens",
                str(tokens_path),
                "--sql-config",
                str(sql_cfg_path),
            ]
        )
        plain_app, plain_gw, plain_auth = _build_serve_runtime(plain_args)
        assert isinstance(plain_auth, TokenFileAuth)
        plain_sql = plain_gw.adapters["sql_read"]
        assert isinstance(plain_sql, SqlReadAdapter)
        assert plain_sql._require_verified_auth is True

        with _ServedApp(plain_app) as plain_srv:
            # Healthy CLI endpoint is NOT an authorized SQL execute
            assert httpx.get(f"{plain_srv.base_url}/health", timeout=5.0).status_code == 200
            is_err_plain, out_plain = asyncio.run(_call_execute(plain_srv.base_url, tok_plain))
            assert is_err_plain is True
            assert out_plain["error"]["code"] == AUTHZ_DENIED
            assert "verified auth binding" in out_plain["error"]["message"]
            assert plain_sql.db_executions == 0
    finally:
        whoami_srv.shutdown()
        whoami_srv.server_close()
