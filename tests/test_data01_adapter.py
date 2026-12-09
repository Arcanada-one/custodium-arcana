"""Wave-2 DATA-01 verification for SqlReadAdapter end-to-end through Gateway + AuthArcanaAuthPort.

Covers frozen C137 DoD criteria:
- DATA-01-1: Named parameterized SELECT & bounded JOIN with allowlisted query names/identifiers,
  current read-only scoped identity, and fail-closed rejection of caller-supplied SQL or DSN
  (INVALID_ARGUMENTS, zero DB execution).
- DATA-01-2: Independently checked expected rows/projections for two distinct parameter sets,
  stable bounded pagination (limit/offset and snapshot-bound cursor), and declared snapshot metadata.
- DATA-01-3: Two distinct tenant/resource fixtures denying unauthorized row, column, join, and
  aggregate disclosure (server-side tenant binding from verified Actor, never caller-overridable);
  row, byte, time, and join cardinality limit enforcement with clean refusal on excessive fan-out.
- DATA-01-4: Exact result/source/query contract and value-free release receipt metadata; verified
  NULL and duplicate-key semantics on the chosen LEFT JOIN.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

import pytest

from custodium.adapters_sql import (
    CONTRACT_SCHEMA,
    DEFAULT_READ_SCOPE,
    RELEASE_RECEIPT_SCHEMA,
    SqlQuerySpec,
    SqlReadAdapter,
    SqlSourceSpec,
    sql_result_output_schema,
)
from custodium.auth_arcana_port import AuthArcanaAuthPort
from custodium.catalog import Catalog
from custodium.digest import digest
from custodium.errors import AUTHZ_DENIED, BUDGET_EXCEEDED, INVALID_ARGUMENTS, CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, CallContext, FilePolicy, MemorySecrets


def _build_fixture_db(db_path: Path) -> Path:
    """Create a deterministic two-tenant SQLite fixture with NULL, duplicate-key, and fan-out cases."""
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE orders (
                order_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                customer_code TEXT NOT NULL,
                status TEXT NOT NULL,
                amount_cents INTEGER NOT NULL,
                internal_cost_cents INTEGER NOT NULL,
                pii_notes TEXT NOT NULL,
                PRIMARY KEY (tenant_id, order_id)
            );

            CREATE TABLE shipments (
                shipment_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                order_id TEXT NOT NULL,
                carrier TEXT,
                tracking_code TEXT,
                warehouse_secret TEXT NOT NULL
            );

            CREATE TABLE heavy_numbers (
                n INTEGER PRIMARY KEY
            );
            """
        )

        # Tenant Alpha orders:
        # - ord-a-01: open, 1500, 1 shipment
        # - ord-a-02: open, 3200, 3 duplicate-key shipments (split delivery)
        # - ord-a-03: open, 900, 0 shipments (tests LEFT JOIN NULL semantics)
        # - ord-a-04: closed, 2100, 1 shipment
        # - ord-a-05: closed, 4800, 0 shipments (tests LEFT JOIN NULL semantics in second param set)
        alpha_orders = [
            ("ord-a-01", "tenant-alpha", "cust-1", "open", 1500, 700, "alpha-secret-1"),
            ("ord-a-02", "tenant-alpha", "cust-2", "open", 3200, 1200, "alpha-secret-2"),
            ("ord-a-03", "tenant-alpha", "cust-3", "open", 900, 300, "alpha-secret-3"),
            ("ord-a-04", "tenant-alpha", "cust-1", "closed", 2100, 950, "alpha-secret-4"),
            ("ord-a-05", "tenant-alpha", "cust-4", "closed", 4800, 2000, "alpha-secret-5"),
        ]

        # Tenant Beta orders (including an intentionally colliding order_id 'ord-a-01' to prove
        # cross-tenant join isolation, plus 'ord-b-fanout' with 20 shipments for cardinality refusal):
        beta_orders = [
            ("ord-a-01", "tenant-beta", "beta-cust-x", "open", 99999, 50000, "beta-top-secret-collision"),
            ("ord-b-01", "tenant-beta", "beta-cust-1", "open", 4100, 1800, "beta-secret-1"),
            ("ord-b-02", "tenant-beta", "beta-cust-2", "closed", 6200, 2500, "beta-secret-2"),
            ("ord-b-fanout", "tenant-beta", "beta-cust-9", "fanout", 7700, 3100, "beta-secret-fanout"),
        ]

        conn.executemany(
            "INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?, ?)",
            alpha_orders + beta_orders,
        )

        alpha_shipments = [
            ("ship-a-01", "tenant-alpha", "ord-a-01", "dhl", "TRK-A-01", "wh-alpha-1"),
            ("ship-a-02a", "tenant-alpha", "ord-a-02", "ups", "TRK-A-02A", "wh-alpha-2a"),
            ("ship-a-02b", "tenant-alpha", "ord-a-02", "ups", "TRK-A-02B", "wh-alpha-2b"),
            ("ship-a-02c", "tenant-alpha", "ord-a-02", "fedex", "TRK-A-02C", "wh-alpha-2c"),
            ("ship-a-04", "tenant-alpha", "ord-a-04", "dhl", "TRK-A-04", "wh-alpha-4"),
        ]

        beta_shipments = [
            # Colliding order_id under tenant-beta: MUST NEVER join into tenant-alpha's ord-a-01
            ("ship-b-collide", "tenant-beta", "ord-a-01", "secret-carrier", "TRK-BETA-COLLIDE", "wh-beta-collide"),
            ("ship-b-01", "tenant-beta", "ord-b-01", "fedex", "TRK-B-01", "wh-beta-1"),
            ("ship-b-02", "tenant-beta", "ord-b-02", "dhl", "TRK-B-02", "wh-beta-2"),
        ] + [
            (f"ship-b-fan-{i:02d}", "tenant-beta", "ord-b-fanout", "ups", f"TRK-FAN-{i:02d}", f"wh-fan-{i:02d}")
            for i in range(1, 21)
        ]

        conn.executemany(
            "INSERT INTO shipments VALUES (?, ?, ?, ?, ?, ?)",
            alpha_shipments + beta_shipments,
        )

        conn.executemany("INSERT INTO heavy_numbers VALUES (?)", [(i,) for i in range(1, 301)])
        conn.commit()
    finally:
        conn.close()
    return db_path


def _default_queries(source_id: str = "commerce_ro") -> dict[str, SqlQuerySpec]:
    return {
        "list_orders": SqlQuerySpec(
            query_name="list_orders",
            source_id=source_id,
            kind="select",
            sql=(
                "SELECT o.order_id, o.customer_code, o.status, o.amount_cents "
                "FROM orders AS o "
                "WHERE o.tenant_id = :__tenant_id "
                "AND (:status IS NULL OR o.status = :status) "
                "AND (:min_amount_cents IS NULL OR o.amount_cents >= :min_amount_cents) "
                "ORDER BY o.order_id ASC"
            ),
            allowed_columns=("order_id", "customer_code", "status", "amount_cents"),
            restricted_columns=("internal_cost_cents", "pii_notes", "tenant_id"),
            allowed_params={"status": "str_or_none", "min_amount_cents": "int_or_none"},
            max_rows=50,
            default_limit=10,
            max_bytes=16384,
            max_time_ms=1000,
        ),
        "orders_with_shipments": SqlQuerySpec(
            query_name="orders_with_shipments",
            source_id=source_id,
            kind="join",
            sql=(
                "SELECT o.order_id, o.status, o.amount_cents, "
                "s.shipment_id, s.carrier, s.tracking_code "
                "FROM orders AS o "
                "LEFT JOIN shipments AS s "
                "ON s.order_id = o.order_id AND s.tenant_id = o.tenant_id "
                "WHERE o.tenant_id = :__tenant_id "
                "AND (:status IS NULL OR o.status = :status) "
                "AND (:min_amount_cents IS NULL OR o.amount_cents >= :min_amount_cents) "
                "ORDER BY o.order_id ASC, s.shipment_id ASC"
            ),
            allowed_columns=("order_id", "status", "amount_cents", "shipment_id", "carrier", "tracking_code"),
            restricted_columns=("internal_cost_cents", "pii_notes", "warehouse_secret", "tenant_id"),
            allowed_params={"status": "str_or_none", "min_amount_cents": "int_or_none"},
            join_semantics={
                "join_type": "LEFT JOIN",
                "key_columns": ["tenant_id", "order_id"],
                "null_semantics": "unmatched_right_rows_preserved_as_null",
                "duplicate_key_semantics": "multiplicity_preserved_ordered_and_bounded",
            },
            max_rows=50,
            default_limit=10,
            max_bytes=16384,
            max_time_ms=1000,
            max_join_cardinality=10,
        ),
        "tenant_order_totals": SqlQuerySpec(
            query_name="tenant_order_totals",
            source_id=source_id,
            kind="select",
            sql=(
                "SELECT o.status, COUNT(*) AS order_count, SUM(o.amount_cents) AS total_amount_cents "
                "FROM orders AS o "
                "WHERE o.tenant_id = :__tenant_id "
                "AND (:status IS NULL OR o.status = :status) "
                "GROUP BY o.status "
                "ORDER BY o.status ASC"
            ),
            allowed_columns=("status", "order_count", "total_amount_cents"),
            restricted_columns=("internal_cost_cents", "pii_notes", "tenant_id"),
            allowed_params={"status": "str_or_none"},
            max_rows=20,
            default_limit=10,
            max_bytes=4096,
            max_time_ms=1000,
        ),
        "slow_bounded_join": SqlQuerySpec(
            query_name="slow_bounded_join",
            source_id=source_id,
            kind="join",
            sql=(
                "SELECT o.order_id, a.n AS seq_a "
                "FROM orders AS o "
                "INNER JOIN heavy_numbers AS a ON a.n > 0 "
                "INNER JOIN heavy_numbers AS b ON b.n > 0 "
                "INNER JOIN heavy_numbers AS c ON c.n > 0 "
                "WHERE o.tenant_id = :__tenant_id "
                "ORDER BY o.order_id ASC, a.n ASC"
            ),
            allowed_columns=("order_id", "seq_a"),
            allowed_params={},
            join_semantics={"join_type": "INNER JOIN", "key_columns": ["n"]},
            max_rows=5,
            default_limit=5,
            max_bytes=4096,
            max_time_ms=5,
            max_join_cardinality=50000000,
        ),
    }


def _sql_project_card() -> dict[str, Any]:
    out_schema = sql_result_output_schema()
    common_input = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "status": {"type": ["string", "null"]},
            "min_amount_cents": {"type": ["integer", "null"]},
            "columns": {"type": "array", "items": {"type": "string"}},
            "limit": {"type": "integer"},
            "offset": {"type": "integer"},
            "cursor": {"type": "string"},
        },
    }
    return {
        "project_id": "commerce-sql",
        "namespace": "arcana",
        "title": "Commerce Read-Only SQL",
        "operations": [
            {
                "operation_id": "list_orders",
                "version": "1",
                "doc": {
                    "title": "List tenant orders",
                    "purpose": "Read allowlisted order rows for the caller's bound tenant",
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "input_schema": common_input,
                    "output_schema": out_schema,
                    "adapter": {
                        "kind": "sql_read",
                        "config": {
                            "source_id": "commerce_ro",
                            "query_name": "list_orders",
                            "required_scope": DEFAULT_READ_SCOPE,
                        },
                    },
                },
            },
            {
                "operation_id": "orders_with_shipments",
                "version": "1",
                "doc": {
                    "title": "List tenant orders joined with shipments",
                    "purpose": "Bounded LEFT JOIN of orders and shipments within tenant scope",
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "input_schema": common_input,
                    "output_schema": out_schema,
                    "adapter": {
                        "kind": "sql_read",
                        "config": {
                            "source_id": "commerce_ro",
                            "query_name": "orders_with_shipments",
                            "required_scope": DEFAULT_READ_SCOPE,
                        },
                    },
                },
            },
            {
                "operation_id": "tenant_order_totals",
                "version": "1",
                "doc": {
                    "title": "Aggregate tenant order totals",
                    "purpose": "Tenant-scoped order counts and sums by status",
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "input_schema": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "status": {"type": ["string", "null"]},
                            "limit": {"type": "integer"},
                            "offset": {"type": "integer"},
                        },
                    },
                    "output_schema": out_schema,
                    "adapter": {
                        "kind": "sql_read",
                        "config": {
                            "source_id": "commerce_ro",
                            "query_name": "tenant_order_totals",
                            "required_scope": DEFAULT_READ_SCOPE,
                        },
                    },
                },
            },
            {
                # Permissive input_schema to test SqlReadAdapter defense-in-depth directly through Gateway
                "operation_id": "dispatch_allowlisted_query",
                "version": "1",
                "doc": {
                    "title": "Allowlisted query dispatcher",
                    "purpose": "Execute one of the allowlisted named queries",
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "input_schema": {"type": "object", "additionalProperties": True},
                    "output_schema": out_schema,
                    "adapter": {
                        "kind": "sql_read",
                        "config": {
                            "source_id": "commerce_ro",
                            "allowed_queries": ["list_orders", "orders_with_shipments"],
                            "required_scope": DEFAULT_READ_SCOPE,
                        },
                    },
                },
            },
            {
                "operation_id": "orders_tight_bytes",
                "version": "1",
                "doc": {
                    "title": "Orders with tight byte budget",
                    "purpose": "Verify byte limit enforcement",
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "input_schema": common_input,
                    "output_schema": out_schema,
                    "adapter": {
                        "kind": "sql_read",
                        "config": {
                            "source_id": "commerce_ro",
                            "query_name": "list_orders",
                            "required_scope": DEFAULT_READ_SCOPE,
                            "max_bytes": 80,
                        },
                    },
                },
            },
            {
                "operation_id": "slow_bounded_join",
                "version": "1",
                "doc": {
                    "title": "Slow bounded join for time budget test",
                    "purpose": "Verify SQLite progress handler time limit enforcement",
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "input_schema": {"type": "object", "additionalProperties": False, "properties": {}},
                    "output_schema": out_schema,
                    "adapter": {
                        "kind": "sql_read",
                        "config": {
                            "source_id": "commerce_ro",
                            "query_name": "slow_bounded_join",
                            "required_scope": DEFAULT_READ_SCOPE,
                        },
                    },
                },
            },
        ],
    }


def _direct_req(cat: Catalog, operation_id: str, input_args: dict[str, Any]) -> dict[str, Any]:
    op = cat.operation("commerce-sql", operation_id)
    assert op is not None
    return {
        "mode": "run",
        "capability_request": {
            "schema_version": "1",
            "request_id": str(uuid.uuid4()),
            "trace_id": str(uuid.uuid4()),
            "operation_id": operation_id,
            "operation_version": op["version"],
            "contract_digest": op["contract_digest"],
            "context": {
                "project_id": "commerce-sql",
                "environment": "test",
                "purpose": "data-01 verification",
            },
            "mandate_ref": None,
            "input": input_args,
        },
    }


@pytest.fixture
def env(tmp_path: Path):
    db_path = _build_fixture_db(tmp_path / "commerce.sqlite3")
    cat = Catalog(tmp_path / "catalog.db")
    cat.register_project(_sql_project_card())

    source = SqlSourceSpec(source_id="commerce_ro", db_path=db_path, schema_version="2026.1")
    queries = _default_queries(source_id="commerce_ro")
    adapter = SqlReadAdapter(
        sources={"commerce_ro": source},
        queries=queries,
        progress_steps=50,
    )

    auth = AuthArcanaAuthPort(default_namespace="arcana")
    auth.register_binding(
        "tok-alpha",
        actor_id="alpha",
        namespace="arcana",
        scopes=[DEFAULT_READ_SCOPE],
        attributes={"tenant_id": "tenant-alpha"},
    )
    auth.register_binding(
        "tok-beta",
        actor_id="beta",
        namespace="arcana",
        scopes=[DEFAULT_READ_SCOPE],
        attributes={"tenant_id": "tenant-beta"},
    )
    auth.register_binding(
        "tok-noscope",
        actor_id="noscope",
        namespace="arcana",
        scopes=["other:read"],
        attributes={"tenant_id": "tenant-alpha"},
    )
    auth.register_binding(
        "tok-notenant",
        actor_id="notenant",
        namespace="arcana",
        scopes=[DEFAULT_READ_SCOPE],
        attributes={},
    )

    policy = auth.wrap_policy(
        FilePolicy(
            {
                "arcana/alpha": {"projects": {"commerce-sql": ["read"]}},
                "arcana/beta": {"projects": {"commerce-sql": ["read"]}},
                "arcana/noscope": {"projects": {"commerce-sql": ["read"]}},
                "arcana/notenant": {"projects": {"commerce-sql": ["read"]}},
            }
        )
    )
    gw = Gateway(cat, policy, MemorySecrets({}), {"sql_read": adapter})
    return {
        "db_path": db_path,
        "catalog": cat,
        "auth": auth,
        "policy": policy,
        "gateway": gw,
        "adapter": adapter,
        "source": source,
        "queries": queries,
    }


# =====================================================================
# DATA-01-1: Allowlisted SELECT/JOIN, read-only scoped identity, reject SQL/DSN
# =====================================================================


def test_data01_1_rejects_caller_sql_and_dsn_zero_db_execution(env):
    gw: Gateway = env["gateway"]
    cat: Catalog = env["catalog"]
    auth: AuthArcanaAuthPort = env["auth"]
    adapter: SqlReadAdapter = env["adapter"]

    alpha = auth.authenticate("tok-alpha")
    assert alpha is not None
    adapter.reset_db_executions()

    # 1. Through strict operation schema AND permissive dispatcher operation:
    forbidden_payloads = [
        {"query_name": "list_orders", "sql": "SELECT * FROM orders"},
        {"query_name": "list_orders", "raw_sql": "DELETE FROM orders"},
        {"query_name": "list_orders", "where": "1=1"},
        {"query_name": "list_orders", "order_by": "amount_cents DESC"},
        {"query_name": "list_orders", "dsn": "file:/etc/passwd"},
        {"query_name": "list_orders", "db_path": str(env["db_path"])},
        {"query_name": "list_orders", "uri": f"file:{env['db_path']}?mode=rw"},
        {"query_name": "list_orders", "database_url": "sqlite:///tmp/x.db"},
        {"query_name": "unregistered_drop_all"},
        {"query_name": "tenant_order_totals"},  # registered on adapter, but NOT in operation's allowed_queries
    ]

    for payload in forbidden_payloads:
        with pytest.raises(CustodiumError) as exc_info:
            gw.execute(alpha, _direct_req(cat, "dispatch_allowlisted_query", payload))
        assert exc_info.value.code == INVALID_ARGUMENTS

    # Also test strict operation card rejecting caller SQL/DSN via Gateway schema + adapter
    with pytest.raises(CustodiumError) as exc_strict:
        gw.execute(alpha, _direct_req(cat, "list_orders", {"sql": "SELECT 1", "dsn": "sqlite:///:memory:"}))
    assert exc_strict.value.code == INVALID_ARGUMENTS

    # Zero DB connections/executions may occur for any rejected request
    assert adapter.db_executions == 0


def test_data01_1_enforces_read_only_scoped_identity_and_template_guards(env):
    gw: Gateway = env["gateway"]
    cat: Catalog = env["catalog"]
    auth: AuthArcanaAuthPort = env["auth"]
    adapter: SqlReadAdapter = env["adapter"]
    adapter.reset_db_executions()

    # Missing required read-only scope -> AUTHZ_DENIED, zero DB execution
    noscope = auth.authenticate("tok-noscope")
    assert noscope is not None
    with pytest.raises(CustodiumError) as exc_scope:
        gw.execute(noscope, _direct_req(cat, "list_orders", {}))
    assert exc_scope.value.code == AUTHZ_DENIED
    assert adapter.db_executions == 0

    # Expired actor -> AUTHZ_DENIED, zero DB execution
    expired_actor = Actor(actor_id="alpha", namespace="arcana", expires_at="2000-01-01T00:00:00Z")
    with pytest.raises(CustodiumError) as exc_exp:
        adapter.invoke(
            cat.operation("commerce-sql", "list_orders"),
            {},
            CallContext(actor=expired_actor, invocation_id="inv-exp", call_key="k-exp", secrets=MemorySecrets({})),
        )
    assert exc_exp.value.code == AUTHZ_DENIED
    assert adapter.db_executions == 0

    # Unverified bare Actor (no _auth_binding_digest) -> AUTHZ_DENIED, zero DB execution
    bare_actor = Actor(actor_id="alpha", namespace="arcana")
    with pytest.raises(CustodiumError) as exc_bare:
        adapter.invoke(
            cat.operation("commerce-sql", "list_orders"),
            {},
            CallContext(actor=bare_actor, invocation_id="inv-bare", call_key="k-bare", secrets=MemorySecrets({})),
        )
    assert exc_bare.value.code == AUTHZ_DENIED
    assert adapter.db_executions == 0

    # Revoked principal is denied immediately by AuthBackedPolicy with zero DB execution
    alpha = auth.authenticate("tok-alpha")
    assert alpha is not None
    auth.revoke("arcana/alpha")
    assert auth.authenticate("tok-alpha") is None
    with pytest.raises(CustodiumError) as exc_rev:
        gw.execute(alpha, _direct_req(cat, "list_orders", {}))
    assert exc_rev.value.code in (AUTHZ_DENIED, "NOT_FOUND")
    assert adapter.db_executions == 0

    # Non-read-only / unsafe SQL templates are rejected at SqlQuerySpec registration time
    for bad_sql, kind in [
        ("DELETE FROM orders WHERE tenant_id = :__tenant_id ORDER BY order_id", "select"),
        ("SELECT * FROM orders WHERE tenant_id = :__tenant_id ORDER BY order_id", "select"),
        ("SELECT order_id FROM orders ORDER BY order_id", "select"),  # missing :__tenant_id
        ("SELECT order_id FROM orders WHERE tenant_id = :__tenant_id", "select"),  # missing ORDER BY
        ("SELECT order_id FROM orders WHERE tenant_id = :__tenant_id ORDER BY order_id LIMIT 5", "select"),
        ("SELECT order_id FROM orders WHERE tenant_id = :__tenant_id; DROP TABLE orders", "select"),
        ("SELECT order_id FROM orders WHERE tenant_id = :__tenant_id ORDER BY order_id", "join"),  # missing JOIN
    ]:
        with pytest.raises(ValueError):
            SqlQuerySpec(
                query_name="bad_query",
                source_id="commerce_ro",
                kind=kind,  # type: ignore[arg-type]
                sql=bad_sql,
                allowed_columns=("order_id",),
                allowed_params={},
                max_join_cardinality=10 if kind == "join" else None,
            )


# =====================================================================
# DATA-01-2: Independently checked rows/projections, 2 param sets, pagination & snapshot
# =====================================================================


def test_data01_2_select_and_join_two_param_sets_pagination_and_snapshot(env):
    gw: Gateway = env["gateway"]
    cat: Catalog = env["catalog"]
    auth: AuthArcanaAuthPort = env["auth"]
    db_path: Path = env["db_path"]

    alpha = auth.authenticate("tok-alpha")
    assert alpha is not None

    # Independent ground-truth check helper directly against the SQLite fixture
    def truth_orders(status: str | None, min_amount: int | None) -> list[dict[str, Any]]:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT order_id, customer_code, status, amount_cents FROM orders "
                "WHERE tenant_id = 'tenant-alpha' "
                "AND (? IS NULL OR status = ?) "
                "AND (? IS NULL OR amount_cents >= ?) "
                "ORDER BY order_id ASC",
                (status, status, min_amount, min_amount),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def truth_join(status: str | None, min_amount: int | None) -> list[dict[str, Any]]:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT o.order_id, o.status, o.amount_cents, s.shipment_id, s.carrier, s.tracking_code "
                "FROM orders AS o "
                "LEFT JOIN shipments AS s ON s.order_id = o.order_id AND s.tenant_id = o.tenant_id "
                "WHERE o.tenant_id = 'tenant-alpha' "
                "AND (? IS NULL OR o.status = ?) "
                "AND (? IS NULL OR o.amount_cents >= ?) "
                "ORDER BY o.order_id ASC, s.shipment_id ASC",
                (status, status, min_amount, min_amount),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    # Parameter Set 1: status="open", min_amount_cents=1000
    res_sel_1 = gw.execute(
        alpha, _direct_req(cat, "list_orders", {"status": "open", "min_amount_cents": 1000})
    )["result"]
    assert res_sel_1["rows"] == truth_orders("open", 1000)
    assert [r["order_id"] for r in res_sel_1["rows"]] == ["ord-a-01", "ord-a-02"]

    # Parameter Set 2: status="closed", min_amount_cents=0 + subset column projection
    res_sel_2 = gw.execute(
        alpha,
        _direct_req(
            cat,
            "list_orders",
            {"status": "closed", "min_amount_cents": 0, "columns": ["order_id", "amount_cents"]},
        ),
    )["result"]
    expected_2 = [{"order_id": r["order_id"], "amount_cents": r["amount_cents"]} for r in truth_orders("closed", 0)]
    assert res_sel_2["rows"] == expected_2
    assert res_sel_2["columns"] == ["order_id", "amount_cents"]

    # Bounded JOIN across two distinct parameter sets
    res_join_1 = gw.execute(
        alpha, _direct_req(cat, "orders_with_shipments", {"status": "open", "min_amount_cents": 0})
    )["result"]
    assert res_join_1["rows"] == truth_join("open", 0)
    assert len(res_join_1["rows"]) == 5  # ord-a-01 (1) + ord-a-02 (3) + ord-a-03 (1 NULL)

    res_join_2 = gw.execute(
        alpha, _direct_req(cat, "orders_with_shipments", {"status": "closed", "min_amount_cents": 0})
    )["result"]
    assert res_join_2["rows"] == truth_join("closed", 0)
    assert len(res_join_2["rows"]) == 2  # ord-a-04 (1) + ord-a-05 (1 NULL)

    # Stable bounded pagination via opaque cursor (limit=2 over all 5 open joined rows -> 3 pages)
    collected_cursor: list[dict[str, Any]] = []
    snapshots: set[str] = set()
    cursor: str | None = None
    pages = 0
    while True:
        req_args: dict[str, Any] = {"status": "open", "limit": 2}
        if cursor is not None:
            req_args["cursor"] = cursor
        page = gw.execute(alpha, _direct_req(cat, "orders_with_shipments", req_args))["result"]
        pages += 1
        collected_cursor.extend(page["rows"])
        snapshots.add(page["snapshot"]["snapshot_digest"])
        assert page["snapshot"]["source_id"] == "commerce_ro"
        assert page["snapshot"]["schema_version"] == "2026.1"
        assert page["snapshot"]["read_only"] is True
        if not page["pagination"]["has_more"]:
            assert page["pagination"]["next_cursor"] is None
            assert page["pagination"]["next_offset"] is None
            break
        cursor = page["pagination"]["next_cursor"]
        assert isinstance(cursor, str) and cursor
    assert pages == 3
    assert len(snapshots) == 1
    assert collected_cursor == truth_join("open", None)

    # Stable bounded pagination via limit/offset produces identical sequence
    collected_offset: list[dict[str, Any]] = []
    offset = 0
    while True:
        page = gw.execute(
            alpha, _direct_req(cat, "orders_with_shipments", {"status": "open", "limit": 2, "offset": offset})
        )["result"]
        collected_offset.extend(page["rows"])
        if not page["pagination"]["has_more"]:
            break
        offset = page["pagination"]["next_offset"]
    assert collected_offset == collected_cursor

    # Combining offset + cursor or passing a malformed cursor is rejected cleanly
    with pytest.raises(CustodiumError) as exc_both:
        gw.execute(alpha, _direct_req(cat, "list_orders", {"offset": 0, "cursor": "abc"}))
    assert exc_both.value.code == INVALID_ARGUMENTS

    with pytest.raises(CustodiumError) as exc_bad_cursor:
        gw.execute(alpha, _direct_req(cat, "list_orders", {"cursor": "not-valid-base64!!!"}))
    assert exc_bad_cursor.value.code == INVALID_ARGUMENTS


# =====================================================================
# DATA-01-3: Two-tenant isolation (row, column, join, aggregate) + limits
# =====================================================================


def test_data01_3_two_tenant_row_column_join_and_aggregate_isolation(env):
    gw: Gateway = env["gateway"]
    cat: Catalog = env["catalog"]
    auth: AuthArcanaAuthPort = env["auth"]
    adapter: SqlReadAdapter = env["adapter"]

    alpha = auth.authenticate("tok-alpha")
    beta = auth.authenticate("tok-beta")
    notenant = auth.authenticate("tok-notenant")
    assert alpha is not None and beta is not None and notenant is not None

    # 1. Row & JOIN isolation across two distinct tenant fixtures (even with colliding order_id 'ord-a-01')
    alpha_join = gw.execute(alpha, _direct_req(cat, "orders_with_shipments", {}))["result"]
    alpha_serialized = json.dumps(alpha_join)
    assert "beta" not in alpha_serialized.lower()
    assert "TRK-BETA-COLLIDE" not in alpha_serialized
    assert "secret-carrier" not in alpha_serialized
    assert "alpha-secret" not in alpha_serialized
    assert "wh-alpha" not in alpha_serialized
    assert all(r["order_id"].startswith("ord-a-") for r in alpha_join["rows"])

    beta_orders = gw.execute(beta, _direct_req(cat, "list_orders", {}))["result"]
    beta_serialized = json.dumps(beta_orders)
    assert "tenant-alpha" not in beta_serialized
    assert all(r["customer_code"].startswith("beta-cust-") for r in beta_orders["rows"])
    assert "beta-secret" not in beta_serialized
    assert "beta-top-secret-collision" not in beta_serialized
    assert {r["order_id"] for r in beta_orders["rows"]} == {"ord-a-01", "ord-b-01", "ord-b-02", "ord-b-fanout"}
    # For colliding ord-a-01, beta sees its own amount (99999), never alpha's (1500)
    beta_collide = [r for r in beta_orders["rows"] if r["order_id"] == "ord-a-01"][0]
    assert beta_collide["amount_cents"] == 99999

    # 2. Aggregate isolation: alpha's open/closed sums exclude beta's amounts completely
    alpha_agg = gw.execute(alpha, _direct_req(cat, "tenant_order_totals", {}))["result"]["rows"]
    assert alpha_agg == [
        {"status": "closed", "order_count": 2, "total_amount_cents": 6900},
        {"status": "open", "order_count": 3, "total_amount_cents": 5600},
    ]
    beta_agg = gw.execute(beta, _direct_req(cat, "tenant_order_totals", {}))["result"]["rows"]
    assert beta_agg == [
        {"status": "closed", "order_count": 1, "total_amount_cents": 6200},
        {"status": "fanout", "order_count": 1, "total_amount_cents": 7700},
        {"status": "open", "order_count": 2, "total_amount_cents": 104099},
    ]

    # 3. Caller cannot override tenant scope via arguments (zero DB execution)
    adapter.reset_db_executions()
    for override in (
        {"query_name": "list_orders", "tenant_id": "tenant-beta"},
        {"query_name": "list_orders", "tenant": "tenant-beta"},
        {"query_name": "list_orders", "namespace": "beta"},
        {"query_name": "list_orders", "__tenant_id": "tenant-beta"},
    ):
        with pytest.raises(CustodiumError) as exc_ov:
            gw.execute(alpha, _direct_req(cat, "dispatch_allowlisted_query", override))
        assert exc_ov.value.code == INVALID_ARGUMENTS
    assert adapter.db_executions == 0

    # 4. Unauthorized / restricted column projection denied before touching DB
    for restricted_col in ("pii_notes", "internal_cost_cents", "warehouse_secret", "tenant_id"):
        with pytest.raises(CustodiumError) as exc_col:
            gw.execute(
                alpha,
                _direct_req(cat, "orders_with_shipments", {"columns": ["order_id", restricted_col]}),
            )
        assert exc_col.value.code == AUTHZ_DENIED
    assert adapter.db_executions == 0

    # 5. Authenticated caller without a bound tenant attribute is denied (zero DB execution)
    with pytest.raises(CustodiumError) as exc_nt:
        gw.execute(notenant, _direct_req(cat, "list_orders", {}))
    assert exc_nt.value.code == AUTHZ_DENIED
    assert adapter.db_executions == 0


def test_data01_3_enforces_row_byte_time_and_join_cardinality_limits(env):
    gw: Gateway = env["gateway"]
    cat: Catalog = env["catalog"]
    auth: AuthArcanaAuthPort = env["auth"]
    adapter: SqlReadAdapter = env["adapter"]

    alpha = auth.authenticate("tok-alpha")
    beta = auth.authenticate("tok-beta")
    assert alpha is not None and beta is not None

    # 1. Row limit enforcement (max_rows=50 -> requesting 51 refused with BUDGET_EXCEEDED, zero DB execution)
    adapter.reset_db_executions()
    with pytest.raises(CustodiumError) as exc_row:
        gw.execute(alpha, _direct_req(cat, "list_orders", {"limit": 51}))
    assert exc_row.value.code == BUDGET_EXCEEDED
    assert exc_row.value.details.get("limit_kind") == "rows"
    assert adapter.db_executions == 0

    # 2. Byte limit enforcement (orders_tight_bytes has max_bytes=80)
    with pytest.raises(CustodiumError) as exc_bytes:
        gw.execute(alpha, _direct_req(cat, "orders_tight_bytes", {"limit": 5}))
    assert exc_bytes.value.code == BUDGET_EXCEEDED
    assert exc_bytes.value.details.get("limit_kind") == "bytes"

    # 3. Join cardinality limit enforcement (max_join_cardinality=10):
    #    - beta with status="fanout" produces 20 joined rows -> cleanly refused with BUDGET_EXCEEDED
    with pytest.raises(CustodiumError) as exc_card:
        gw.execute(beta, _direct_req(cat, "orders_with_shipments", {"status": "fanout"}))
    assert exc_card.value.code == BUDGET_EXCEEDED
    assert exc_card.value.details.get("limit_kind") == "join_cardinality"
    assert exc_card.value.details.get("max_join_cardinality") == 10

    #    - beta with status="open" produces only 2 joined rows (<= 10) -> succeeds cleanly
    beta_ok = gw.execute(beta, _direct_req(cat, "orders_with_shipments", {"status": "open"}))["result"]
    assert len(beta_ok["rows"]) == 2

    # 4. Time limit enforcement via SQLite progress handler (slow_bounded_join has max_time_ms=5)
    with pytest.raises(CustodiumError) as exc_time:
        gw.execute(alpha, _direct_req(cat, "slow_bounded_join", {}))
    assert exc_time.value.code == BUDGET_EXCEEDED
    assert exc_time.value.details.get("limit_kind") == "time_ms"


# =====================================================================
# DATA-01-4: Exact contract, value-free release receipt, NULL & duplicate-key join semantics
# =====================================================================


def test_data01_4_contract_release_receipt_and_null_duplicate_join_semantics(env):
    gw: Gateway = env["gateway"]
    cat: Catalog = env["catalog"]
    auth: AuthArcanaAuthPort = env["auth"]
    source: SqlSourceSpec = env["source"]
    spec: SqlQuerySpec = env["queries"]["orders_with_shipments"]

    alpha = auth.authenticate("tok-alpha")
    assert alpha is not None

    envelope = gw.execute(alpha, _direct_req(cat, "orders_with_shipments", {"status": "open"}))
    assert envelope["state"] == "succeeded"
    assert envelope["effects"]["applied"] == []
    assert envelope["effects"]["possible"] == []
    assert len(envelope["effects"]["none"]) == 1

    result = envelope["result"]
    rows = result["rows"]

    # 1. Verify NULL semantics on LEFT JOIN: ord-a-03 has no shipment -> preserved with NULLs
    unshipped = [r for r in rows if r["order_id"] == "ord-a-03"]
    assert unshipped == [
        {
            "order_id": "ord-a-03",
            "status": "open",
            "amount_cents": 900,
            "shipment_id": None,
            "carrier": None,
            "tracking_code": None,
        }
    ]

    # 2. Verify duplicate-key semantics on LEFT JOIN: ord-a-02 has 3 shipments -> multiplicity preserved in order
    multi = [r for r in rows if r["order_id"] == "ord-a-02"]
    assert len(multi) == 3
    assert [r["shipment_id"] for r in multi] == ["ship-a-02a", "ship-a-02b", "ship-a-02c"]
    assert all(r["amount_cents"] == 3200 and r["status"] == "open" for r in multi)

    # 3. Verify exact result / source / query contract metadata
    contract = result["contract"]
    assert contract["contract_schema"] == CONTRACT_SCHEMA
    assert contract["query_name"] == "orders_with_shipments"
    assert contract["query_kind"] == "join"
    assert contract["query_contract_digest"] == spec.contract_digest
    assert contract["source_id"] == source.source_id
    assert contract["source_contract_digest"] == source.contract_digest
    assert contract["allowed_columns"] == list(spec.allowed_columns)
    assert contract["projected_columns"] == list(spec.allowed_columns)
    assert contract["join_semantics"] == {
        "join_type": "LEFT JOIN",
        "key_columns": ["tenant_id", "order_id"],
        "null_semantics": "unmatched_right_rows_preserved_as_null",
        "duplicate_key_semantics": "multiplicity_preserved_ordered_and_bounded",
    }
    assert contract["limits"] == {
        "max_rows": 50,
        "max_bytes": 16384,
        "max_time_ms": 1000,
        "max_join_cardinality": 10,
    }

    # 4. Verify exact value-free release receipt metadata
    receipt = result["release_receipt"]
    assert receipt["receipt_schema"] == RELEASE_RECEIPT_SCHEMA
    assert receipt["invocation_id"] == envelope["invocation_id"]
    assert receipt["call_key"] == f"{envelope['invocation_id']}:0:0"
    assert receipt["principal"] == "arcana/alpha"
    assert receipt["tenant_scope_digest"] == digest("tenant-alpha")
    assert "tenant-alpha" not in json.dumps(receipt)
    assert receipt["query_name"] == "orders_with_shipments"
    assert receipt["query_contract_digest"] == spec.contract_digest
    assert receipt["source_contract_digest"] == source.contract_digest
    assert receipt["snapshot_digest"] == result["snapshot"]["snapshot_digest"]
    assert receipt["result_digest"] == digest(rows)
    assert receipt["row_count"] == len(rows)
    assert receipt["payload_bytes"] > 0
    assert receipt["read_only_enforced"] is True

    # 5. Gateway ledger evidence matches adapter result digest
    assert envelope["evidence"][0]["result_digest"] == digest(result)


def test_data01_2_cursor_rejects_snapshot_drift_and_adapter_protocol(env):
    gw: Gateway = env["gateway"]
    cat: Catalog = env["catalog"]
    auth: AuthArcanaAuthPort = env["auth"]
    adapter: SqlReadAdapter = env["adapter"]
    db_path: Path = env["db_path"]

    alpha = auth.authenticate("tok-alpha")
    assert alpha is not None

    page1 = gw.execute(alpha, _direct_req(cat, "list_orders", {"limit": 2}))["result"]
    cursor = page1["pagination"]["next_cursor"]
    assert isinstance(cursor, str) and cursor

    # Mutate the underlying fixture DB externally -> snapshot digest changes
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "INSERT INTO orders VALUES ('ord-a-99', 'tenant-alpha', 'cust-9', 'open', 500, 100, 'alpha-secret-99')"
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(CustodiumError) as exc_drift:
        gw.execute(alpha, _direct_req(cat, "list_orders", {"limit": 2, "cursor": cursor}))
    assert exc_drift.value.code == INVALID_ARGUMENTS
    assert exc_drift.value.details.get("reason") == "snapshot_mismatch"

    # Read-only adapter reconcile returns (False, None)
    op = cat.operation("commerce-sql", "list_orders")
    assert op is not None
    ctx = CallContext(actor=alpha, invocation_id="inv-rec", call_key="k-rec", secrets=MemorySecrets({}))
    assert adapter.reconcile(op, {}, ctx) == (False, None)


def test_data01_2_wal_snapshot_oracle_rejects_uncheckpointed_wal_commit_and_allows_unchanged_pages(env):
    """C153 WAL snapshot oracle:
    - Unchanged WAL-mode page 1 -> page 2 pagination succeeds with identical snapshot_digest.
    - A retained writer committing an ordering-affecting change in WAL mode WITHOUT checkpointing
      leaves the main DB file byte-identical, changes snapshot_digest, and causes page 2 with
      page 1's cursor to fail closed with snapshot_mismatch.
    """
    gw: Gateway = env["gateway"]
    cat: Catalog = env["catalog"]
    auth: AuthArcanaAuthPort = env["auth"]
    db_path: Path = env["db_path"]

    alpha = auth.authenticate("tok-alpha")
    assert alpha is not None

    writer = sqlite3.connect(db_path)
    try:
        mode = str(writer.execute("PRAGMA journal_mode = WAL").fetchone()[0]).lower()
        assert mode == "wal"
        writer.execute("PRAGMA wal_autocheckpoint = 0")
        writer.commit()

        # 1. Unchanged WAL-mode pagination (page 1 -> page 2) MUST still pass with identical snapshot_digest.
        page1 = gw.execute(alpha, _direct_req(cat, "list_orders", {"limit": 2}))["result"]
        assert [r["order_id"] for r in page1["rows"]] == ["ord-a-01", "ord-a-02"]
        cursor1 = page1["pagination"]["next_cursor"]
        assert isinstance(cursor1, str) and cursor1
        snap1 = page1["snapshot"]["snapshot_digest"]

        page2_unchanged = gw.execute(
            alpha, _direct_req(cat, "list_orders", {"limit": 2, "cursor": cursor1})
        )["result"]
        assert [r["order_id"] for r in page2_unchanged["rows"]] == ["ord-a-03", "ord-a-04"]
        assert page2_unchanged["snapshot"]["snapshot_digest"] == snap1

        # 2. Retained writer commits an ordering-affecting change in WAL WITHOUT checkpointing.
        main_sha_before = hashlib.sha256(db_path.read_bytes()).hexdigest()
        writer.execute(
            "INSERT INTO orders VALUES ('ord-a-00', 'tenant-alpha', 'cust-0', 'open', 100, 50, 'alpha-secret-0')"
        )
        writer.commit()

        # Confirm the main DB file is unchanged and the commit resides solely in -wal.
        assert hashlib.sha256(db_path.read_bytes()).hexdigest() == main_sha_before
        wal_path = Path(f"{db_path}-wal")
        assert wal_path.is_file() and wal_path.stat().st_size > 0

        # 3. Fetching page 2 with page 1's stale cursor MUST fail closed with snapshot_mismatch.
        with pytest.raises(CustodiumError) as exc_wal:
            gw.execute(alpha, _direct_req(cat, "list_orders", {"limit": 2, "cursor": cursor1}))
        assert exc_wal.value.code == INVALID_ARGUMENTS
        assert exc_wal.value.details.get("reason") == "snapshot_mismatch"

        # 4. A fresh read after the WAL commit sees the new row under a strictly different snapshot_digest.
        fresh_page1 = gw.execute(alpha, _direct_req(cat, "list_orders", {"limit": 2}))["result"]
        assert [r["order_id"] for r in fresh_page1["rows"]] == ["ord-a-00", "ord-a-01"]
        assert fresh_page1["snapshot"]["snapshot_digest"] != snap1
    finally:
        writer.close()


def test_data01_2_wal_commit_after_begin_refuses_snapshot_mismatch(env, monkeypatch):
    """C154 Residual A oracle:
    A retained WAL writer committing a same-page ordering-key UPDATE (ord-a-05 -> ord-a-00)
    immediately after BEGIN/metadata acquisition MUST be refused with snapshot_mismatch,
    never returning snapshot A rows labeled with snapshot B's digest.
    """
    gw: Gateway = env["gateway"]
    cat: Catalog = env["catalog"]
    auth: AuthArcanaAuthPort = env["auth"]
    adapter: SqlReadAdapter = env["adapter"]
    db_path: Path = env["db_path"]

    alpha = auth.authenticate("tok-alpha")
    assert alpha is not None

    writer = sqlite3.connect(db_path)
    try:
        mode = str(writer.execute("PRAGMA journal_mode = WAL").fetchone()[0]).lower()
        assert mode == "wal"
        writer.execute("PRAGMA wal_autocheckpoint = 0")
        writer.commit()

        # Baseline snapshot A
        base_page1 = gw.execute(alpha, _direct_req(cat, "list_orders", {"limit": 2}))["result"]
        assert [r["order_id"] for r in base_page1["rows"]] == ["ord-a-01", "ord-a-02"]
        snap_a = base_page1["snapshot"]["snapshot_digest"]

        # Inject a same-length ordering-key UPDATE immediately after BEGIN/metadata acquisition.
        injected = False

        def _commit_after_begin(_resolved_path: Path) -> None:
            nonlocal injected
            if not injected:
                injected = True
                writer.execute(
                    "UPDATE orders SET order_id = 'ord-a-00' "
                    "WHERE tenant_id = 'tenant-alpha' AND order_id = 'ord-a-05'"
                )
                writer.commit()

        monkeypatch.setattr(adapter, "_after_begin_hook", _commit_after_begin)

        with pytest.raises(CustodiumError) as exc_race:
            gw.execute(alpha, _direct_req(cat, "list_orders", {"limit": 2}))
        assert injected is True
        assert exc_race.value.code == INVALID_ARGUMENTS
        assert exc_race.value.details.get("reason") == "snapshot_mismatch"

        # Subsequent fresh read sees coherent snapshot B rows under snapshot B's digest,
        # and continuation with B's cursor produces the exact next page without duplication.
        page1_b = gw.execute(alpha, _direct_req(cat, "list_orders", {"limit": 2}))["result"]
        assert [r["order_id"] for r in page1_b["rows"]] == ["ord-a-00", "ord-a-01"]
        snap_b = page1_b["snapshot"]["snapshot_digest"]
        assert snap_b != snap_a

        page2_b = gw.execute(
            alpha,
            _direct_req(cat, "list_orders", {"limit": 2, "cursor": page1_b["pagination"]["next_cursor"]}),
        )["result"]
        assert [r["order_id"] for r in page2_b["rows"]] == ["ord-a-02", "ord-a-03"]
        assert page2_b["snapshot"]["snapshot_digest"] == snap_b
    finally:
        writer.close()


def test_data01_3_final_fingerprint_enforces_cumulative_time_budget(env, monkeypatch):
    """C154 Residual B oracle:
    Both fp_before and fp_after I/O are charged to the cumulative max_time_ms budget,
    and exceeding the deadline during fp_after refuses with BUDGET_EXCEEDED (time_ms)
    before releasing any rows, while a fast control succeeds cleanly.
    """
    gw: Gateway = env["gateway"]
    cat: Catalog = env["catalog"]
    auth: AuthArcanaAuthPort = env["auth"]
    adapter: SqlReadAdapter = env["adapter"]

    alpha = auth.authenticate("tok-alpha")
    assert alpha is not None

    clock = {"now": 1000.0}
    monkeypatch.setattr(adapter, "_monotonic", lambda: clock["now"])

    real_fp = adapter._snapshot_file_fingerprint
    fp_delays: list[float] = []

    def _timed_fp(resolved_path: Path) -> dict[str, Any]:
        fp = real_fp(resolved_path)
        if fp_delays:
            clock["now"] += fp_delays.pop(0)
        return fp

    monkeypatch.setattr(adapter, "_snapshot_file_fingerprint", _timed_fp)

    # 1. Ordinary fast control: fp_before (50ms) + fp_after (50ms) = 100ms < 1000ms -> passes.
    fp_delays[:] = [0.05, 0.05]
    fast_res = gw.execute(alpha, _direct_req(cat, "list_orders", {"limit": 2}))["result"]
    assert [r["order_id"] for r in fast_res["rows"]] == ["ord-a-01", "ord-a-02"]
    assert fp_delays == []

    # 2. Slow final fingerprint: fp_before (50ms) + fp_after (1000ms) = 1050ms >= 1000ms -> refused.
    fp_delays[:] = [0.05, 1.0]
    with pytest.raises(CustodiumError) as exc_after:
        gw.execute(alpha, _direct_req(cat, "list_orders", {"limit": 2}))
    assert exc_after.value.code == BUDGET_EXCEEDED
    assert exc_after.value.details.get("limit_kind") == "time_ms"
    assert exc_after.value.details.get("max_time_ms") == 1000
    assert fp_delays == []

    # 3. Slow initial fingerprint: fp_before (1100ms) >= 1000ms -> refused before BEGIN/query execution.
    begin_called = False

    def _fail_if_begin(_resolved_path: Path) -> None:
        nonlocal begin_called
        begin_called = True

    monkeypatch.setattr(adapter, "_after_begin_hook", _fail_if_begin)
    fp_delays[:] = [1.1]
    with pytest.raises(CustodiumError) as exc_before:
        gw.execute(alpha, _direct_req(cat, "list_orders", {"limit": 2}))
    assert exc_before.value.code == BUDGET_EXCEEDED
    assert exc_before.value.details.get("limit_kind") == "time_ms"
    assert exc_before.value.details.get("max_time_ms") == 1000
    assert begin_called is False
    assert fp_delays == []


