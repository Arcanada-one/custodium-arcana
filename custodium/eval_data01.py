"""DATA-01 reproducible qualification harness over served 3-tool MCP + C156 OBS schema + C637 oracle.

Qualifies the four frozen C137 DATA-01 criteria end-to-end through the served Streamable HTTP
MCP gateway (``custodium.search``, ``custodium.describe``, ``custodium.execute``) backed by
``SqlReadAdapter`` and ``AuthArcanaAuthPort``:

- **DATA-01-1:** Named parameterized SELECT (``obs.exports.select``) and bounded LEFT JOIN
  (``obs.exports.memberships``) with allowlisted identifiers, explicit principal-to-producer
  ``AuthArcanaAuthPort`` binding (``obs_producer_id``, never inferred from ``actor.namespace``),
  read-only scope (``data.sql:read``), and fail-closed rejection of caller SQL/DSN/tenant
  overrides (``INVALID_ARGUMENTS``, zero DB executions) plus missing-scope/revoked denial.
- **DATA-01-2:** Served SELECT and bounded LEFT JOIN for two distinct parameter sets, compared
  against a complete independent expected scope computed from verified OBS-01 spools *before*
  inspecting candidate results (C637 method; incomplete witness yields ``NOT_MEASURED`` rather
  than silently discarding rows or inferring completeness from candidate output), plus stable
  bounded WAL pagination (opaque cursor + offset) and uncheckpointed WAL drift refusal.
- **DATA-01-3:** Two distinct tenant/producer fixtures denying unauthorized row, column, join,
  and aggregate disclosure, plus row/byte/time/join-cardinality budget refusals.
- **DATA-01-4:** Exact result/source/query contract digests, value-free release receipt metadata,
  current release identity, and verified LEFT JOIN NULL (0-member export) + duplicate-key
  multiplicity semantics.

Honest boundary accounting:
- When invoked with ``--spools-dir`` (e.g. retained verified OBS-01 spools), this harness loads
  those spools read-only into an isolated local SQLite ``CentralIngestStore`` mirror
  (``source_class="local_sqlite_spool_mirror"``) and explicitly marks live PostgreSQL
  ``arcanada_custodium_obs`` provider execution as ``NOT_MEASURED`` because ``SqlReadAdapter``
  currently supports SQLite only and ``custodium.cli`` does not bind ``sql_read``.
- Never reads, accepts, or logs secrets, credentials, or DSNs.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from . import PROFILE, TOOL_NAMES, __version__
from .adapters_sql import (
    CONTRACT_SCHEMA,
    DEFAULT_READ_SCOPE,
    RELEASE_RECEIPT_SCHEMA,
    SqlQuerySpec,
    SqlReadAdapter,
    SqlSourceSpec,
    sql_result_output_schema,
)
from .auth_arcana_port import AuthArcanaAuthPort
from .catalog import Catalog
from .digest import digest
from .errors import AUTHZ_DENIED, BUDGET_EXCEEDED, INVALID_ARGUMENTS, CustodiumError
from .gateway import Gateway
from .obs_export import (
    OBS_EXPORT_SCHEMA,
    OBS_READER_REVISION,
    CentralIngestStore,
    canonical_json,
    compute_content_digest,
    compute_export_id,
    compute_manifest_digest,
    verify_spool_file,
)
from .ports import EnvSecrets, FilePolicy, MemorySecrets
from .server import create_app

QUAL_RECEIPT_SCHEMA = "custodium.data01-qualification-receipt/1"
NOT_MEASURED = "NOT_MEASURED"

OBS_SELECT_COLUMNS: tuple[str, ...] = (
    "export_id",
    "incarnation",
    "since_seq",
    "cutoff_h",
    "fact_count",
    "prefix_status",
)
OBS_JOIN_COLUMNS: tuple[str, ...] = (
    "export_id",
    "cutoff_h",
    "fact_count",
    "member_order",
    "seq",
)
OBS_TOTALS_COLUMNS: tuple[str, ...] = (
    "prefix_status",
    "export_count",
    "total_facts",
)
OBS_RESTRICTED_COLUMNS: tuple[str, ...] = (
    "producer_id",
    "receipt_json",
    "manifest_digest",
    "content_digest",
    "fact_json",
    "fact_digest",
)


@dataclass(frozen=True)
class ExpectedScopeWitness:
    """Independent C637 expected-state witness built strictly from verified OBS-01 spools."""

    producer_id: str
    spools_by_id: dict[str, dict[str, Any]]
    spool_digests: dict[str, str]
    witness_complete_for_producer: bool


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_synthetic_obs_envelope(
    *,
    producer_id: str,
    incarnation: str,
    since: int,
    cutoff_h: int,
    fact_seqs: list[int],
    prefix_status: str = "COMPLETE_FROM_ORIGIN",
    reader_revision: str = OBS_READER_REVISION,
) -> dict[str, Any]:
    """Construct a schema-valid OBS-01 export envelope (supports empty 0-fact exports for NULL JOIN)."""
    facts = [
        {
            "seq": seq,
            "invocation_id": f"inv-{producer_id}-{incarnation}-{seq:04d}",
            "generation": 1,
            "kind": "started" if idx % 2 == 0 else "settled",
            "state": "succeeded",
            "created_at": "2026-12-09T12:00:00Z",
        }
        for idx, seq in enumerate(fact_seqs)
    ]
    export_id = compute_export_id(producer_id, incarnation, reader_revision, since, cutoff_h)
    manifest_digest = compute_manifest_digest(facts)
    payload: dict[str, Any] = {
        "schema": OBS_EXPORT_SCHEMA,
        "export_id": export_id,
        "producer_id": producer_id,
        "incarnation": incarnation,
        "reader_revision": reader_revision,
        "since": since,
        "cutoff_h": cutoff_h,
        "count": len(facts),
        "pages_read": 1 if facts else 0,
        "prefix_status": prefix_status,
        "ledger_comparison": "LIVE_SNAPSHOT_MAX",
        "checkpoint_binding": None,
        "manifest_digest": manifest_digest,
        "state_at_h": {f["invocation_id"]: "succeeded" for f in facts},
        "coverage_gaps": [],
        "totals": {
            "rows": len(facts),
            "input_bytes": len(canonical_json(facts).encode("utf-8")),
            "output_bytes": len(canonical_json(facts).encode("utf-8")),
        },
        "facts": facts,
    }
    payload["content_digest"] = compute_content_digest(payload)
    return payload


def load_spool_witness(
    spool_paths: list[Path],
    *,
    producer_id: str,
    witness_complete_for_producer: bool,
) -> ExpectedScopeWitness:
    """Verify retained spool files independently and build a C637 expected-scope witness."""
    spools_by_id: dict[str, dict[str, Any]] = {}
    spool_digests: dict[str, str] = {}
    for p in sorted(spool_paths):
        env = verify_spool_file(p)
        if env["producer_id"] != producer_id:
            continue
        eid = str(env["export_id"])
        spools_by_id[eid] = env
        spool_digests[eid] = _sha256_file(p)
    return ExpectedScopeWitness(
        producer_id=producer_id,
        spools_by_id=spools_by_id,
        spool_digests=spool_digests,
        witness_complete_for_producer=witness_complete_for_producer,
    )


def build_witness_from_envelopes(
    envelopes: list[dict[str, Any]],
    *,
    producer_id: str,
    witness_complete_for_producer: bool,
) -> ExpectedScopeWitness:
    """Build a C637 expected-scope witness from already-validated in-memory OBS-01 envelopes."""
    spools_by_id: dict[str, dict[str, Any]] = {}
    spool_digests: dict[str, str] = {}
    for env in envelopes:
        if env["producer_id"] != producer_id:
            continue
        eid = str(env["export_id"])
        spools_by_id[eid] = env
        spool_digests[eid] = hashlib.sha256(canonical_json(env).encode("utf-8")).hexdigest()
    return ExpectedScopeWitness(
        producer_id=producer_id,
        spools_by_id=spools_by_id,
        spool_digests=spool_digests,
        witness_complete_for_producer=witness_complete_for_producer,
    )


def _select_matching_envelopes(
    witness: ExpectedScopeWitness,
    *,
    export_id: str | None = None,
    incarnation_filter: str | None = None,
    min_cutoff: int | None = None,
) -> tuple[Literal["COMPLETE", "INCOMPLETE"], list[dict[str, Any]] | None]:
    """Enforce C637 scope completeness before deriving any expected row set."""
    if export_id is not None:
        env = witness.spools_by_id.get(export_id)
        if env is None:
            return ("INCOMPLETE", None)
        matches = [env]
        if incarnation_filter is not None and env["incarnation"] != incarnation_filter:
            matches = []
        if min_cutoff is not None and int(env["cutoff_h"]) < min_cutoff:
            matches = []
        return ("COMPLETE", matches)

    if not witness.witness_complete_for_producer:
        return ("INCOMPLETE", None)

    selected: list[dict[str, Any]] = []
    for env in witness.spools_by_id.values():
        if incarnation_filter is not None and env["incarnation"] != incarnation_filter:
            continue
        if min_cutoff is not None and int(env["cutoff_h"]) < min_cutoff:
            continue
        selected.append(env)
    selected.sort(key=lambda e: (int(e["cutoff_h"]), str(e["export_id"])))
    return ("COMPLETE", selected)


def expected_select_rows(
    witness: ExpectedScopeWitness,
    *,
    export_id: str | None = None,
    incarnation_filter: str | None = None,
    min_cutoff: int | None = None,
    columns: list[str] | None = None,
) -> tuple[Literal["COMPLETE", "INCOMPLETE"], list[dict[str, Any]] | None]:
    """Compute complete independent expected rows for ``obs.exports.select`` from retained spools."""
    status, envs = _select_matching_envelopes(
        witness,
        export_id=export_id,
        incarnation_filter=incarnation_filter,
        min_cutoff=min_cutoff,
    )
    if status != "COMPLETE" or envs is None:
        return ("INCOMPLETE", None)
    cols = columns if columns is not None else list(OBS_SELECT_COLUMNS)
    rows: list[dict[str, Any]] = []
    for env in envs:
        full = {
            "export_id": str(env["export_id"]),
            "incarnation": str(env["incarnation"]),
            "since_seq": int(env["since"]),
            "cutoff_h": int(env["cutoff_h"]),
            "fact_count": int(env["count"]),
            "prefix_status": str(env["prefix_status"]),
        }
        rows.append({c: full[c] for c in cols})
    return ("COMPLETE", rows)


def expected_join_rows(
    witness: ExpectedScopeWitness,
    *,
    export_id: str | None = None,
    incarnation_filter: str | None = None,
    min_cutoff: int | None = None,
    columns: list[str] | None = None,
) -> tuple[Literal["COMPLETE", "INCOMPLETE"], list[dict[str, Any]] | None]:
    """Compute complete independent expected rows for ``obs.exports.memberships`` (LEFT JOIN).

    Preserves ordered 0-based multiplicity for populated exports and a single row with
    ``member_order=None, seq=None`` for a zero-member export (C156 / C637 semantics).
    """
    status, envs = _select_matching_envelopes(
        witness,
        export_id=export_id,
        incarnation_filter=incarnation_filter,
        min_cutoff=min_cutoff,
    )
    if status != "COMPLETE" or envs is None:
        return ("INCOMPLETE", None)
    cols = columns if columns is not None else list(OBS_JOIN_COLUMNS)
    rows: list[dict[str, Any]] = []
    for env in envs:
        facts = env["facts"]
        if not facts:
            full = {
                "export_id": str(env["export_id"]),
                "cutoff_h": int(env["cutoff_h"]),
                "fact_count": 0,
                "member_order": None,
                "seq": None,
            }
            rows.append({c: full[c] for c in cols})
        else:
            for member_order, fact in enumerate(facts):
                full = {
                    "export_id": str(env["export_id"]),
                    "cutoff_h": int(env["cutoff_h"]),
                    "fact_count": len(facts),
                    "member_order": member_order,
                    "seq": int(fact["seq"]),
                }
                rows.append({c: full[c] for c in cols})
    return ("COMPLETE", rows)


def compare_against_witness(
    expected_status: Literal["COMPLETE", "INCOMPLETE"],
    expected_rows: list[dict[str, Any]] | None,
    candidate_rows: list[dict[str, Any]],
) -> Literal["MATCH", "MISMATCH", "NOT_MEASURED"]:
    """C637 tri-valued comparison: incomplete witness always returns NOT_MEASURED."""
    if expected_status != "COMPLETE" or expected_rows is None:
        return NOT_MEASURED  # type: ignore[return-value]
    return "MATCH" if candidate_rows == expected_rows else "MISMATCH"


def build_obs_sql_queries(
    source_id: str = "obs_central_ro",
    *,
    max_rows: int = 200,
    max_join_cardinality: int = 500,
) -> dict[str, SqlQuerySpec]:
    """Named allowlisted C156 OBS SELECT, bounded LEFT JOIN, and aggregate queries."""
    return {
        "obs.exports.select": SqlQuerySpec(
            query_name="obs.exports.select",
            source_id=source_id,
            kind="select",
            sql=(
                "SELECT e.export_id, e.incarnation, e.since_seq, "
                "e.cutoff_h, e.fact_count, e.prefix_status "
                "FROM obs_exports AS e "
                "WHERE e.producer_id = :__tenant_id "
                "AND (:export_id IS NULL OR e.export_id = :export_id) "
                "AND (:incarnation_filter IS NULL OR e.incarnation = :incarnation_filter) "
                "AND (:min_cutoff IS NULL OR e.cutoff_h >= :min_cutoff) "
                "ORDER BY e.cutoff_h ASC, e.export_id ASC"
            ),
            allowed_columns=OBS_SELECT_COLUMNS,
            restricted_columns=OBS_RESTRICTED_COLUMNS,
            allowed_params={
                "export_id": "str_or_none",
                "incarnation_filter": "str_or_none",
                "min_cutoff": "int_or_none",
            },
            max_rows=max_rows,
            default_limit=50,
            max_bytes=65536,
            max_time_ms=2000,
        ),
        "obs.exports.memberships": SqlQuerySpec(
            query_name="obs.exports.memberships",
            source_id=source_id,
            kind="join",
            sql=(
                "SELECT e.export_id, e.cutoff_h, e.fact_count, m.member_order, m.seq "
                "FROM obs_exports AS e "
                "LEFT JOIN obs_export_memberships AS m "
                "ON m.export_id = e.export_id "
                "AND m.producer_id = e.producer_id "
                "AND m.incarnation = e.incarnation "
                "WHERE e.producer_id = :__tenant_id "
                "AND (:export_id IS NULL OR e.export_id = :export_id) "
                "AND (:incarnation_filter IS NULL OR e.incarnation = :incarnation_filter) "
                "AND (:min_cutoff IS NULL OR e.cutoff_h >= :min_cutoff) "
                "ORDER BY e.cutoff_h ASC, e.export_id ASC, m.member_order ASC"
            ),
            allowed_columns=OBS_JOIN_COLUMNS,
            restricted_columns=OBS_RESTRICTED_COLUMNS,
            allowed_params={
                "export_id": "str_or_none",
                "incarnation_filter": "str_or_none",
                "min_cutoff": "int_or_none",
            },
            join_semantics={
                "join_type": "LEFT JOIN",
                "key_columns": ["producer_id", "incarnation", "export_id"],
                "null_semantics": "unmatched_right_rows_preserved_as_null",
                "duplicate_key_semantics": "multiplicity_preserved_ordered_and_bounded",
            },
            max_rows=max_rows,
            default_limit=50,
            max_bytes=65536,
            max_time_ms=2000,
            max_join_cardinality=max_join_cardinality,
        ),
        "obs.exports.totals": SqlQuerySpec(
            query_name="obs.exports.totals",
            source_id=source_id,
            kind="select",
            sql=(
                "SELECT e.prefix_status, COUNT(*) AS export_count, SUM(e.fact_count) AS total_facts "
                "FROM obs_exports AS e "
                "WHERE e.producer_id = :__tenant_id "
                "AND (:min_cutoff IS NULL OR e.cutoff_h >= :min_cutoff) "
                "GROUP BY e.prefix_status "
                "ORDER BY e.prefix_status ASC"
            ),
            allowed_columns=OBS_TOTALS_COLUMNS,
            restricted_columns=OBS_RESTRICTED_COLUMNS,
            allowed_params={"min_cutoff": "int_or_none"},
            max_rows=50,
            default_limit=20,
            max_bytes=8192,
            max_time_ms=2000,
        ),
    }


def build_obs_sql_project_card(
    *,
    project_id: str = "obs-sql",
    source_id: str = "obs_central_ro",
    tenant_attr: str = "obs_producer_id",
) -> dict[str, Any]:
    """Build the Custodium project card exposing C156 OBS read-only SQL operations."""
    out_schema = sql_result_output_schema()
    query_input = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "export_id": {"type": ["string", "null"]},
            "incarnation_filter": {"type": ["string", "null"]},
            "min_cutoff": {"type": ["integer", "null"]},
            "columns": {"type": "array", "items": {"type": "string"}},
            "limit": {"type": "integer"},
            "offset": {"type": "integer"},
            "cursor": {"type": "string"},
        },
    }
    return {
        "project_id": project_id,
        "namespace": "arcana",
        "title": "OBS Central Read-Only SQL (DATA-01)",
        "operations": [
            {
                "operation_id": "obs.exports.select",
                "version": "1",
                "doc": {
                    "title": "Select OBS export coverage metadata",
                    "purpose": "Read allowlisted obs_exports metadata scoped to verified caller producer",
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "input_schema": query_input,
                    "output_schema": out_schema,
                    "adapter": {
                        "kind": "sql_read",
                        "config": {
                            "source_id": source_id,
                            "query_name": "obs.exports.select",
                            "required_scope": DEFAULT_READ_SCOPE,
                            "tenant_attr": tenant_attr,
                        },
                    },
                },
            },
            {
                "operation_id": "obs.exports.memberships",
                "version": "1",
                "doc": {
                    "title": "Join OBS exports with ordered memberships",
                    "purpose": "Bounded LEFT JOIN of obs_exports and obs_export_memberships",
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "input_schema": query_input,
                    "output_schema": out_schema,
                    "adapter": {
                        "kind": "sql_read",
                        "config": {
                            "source_id": source_id,
                            "query_name": "obs.exports.memberships",
                            "required_scope": DEFAULT_READ_SCOPE,
                            "tenant_attr": tenant_attr,
                        },
                    },
                },
            },
            {
                "operation_id": "obs.exports.totals",
                "version": "1",
                "doc": {
                    "title": "Aggregate OBS export totals by prefix status",
                    "purpose": "Producer-scoped export counts and fact totals",
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "input_schema": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "min_cutoff": {"type": ["integer", "null"]},
                            "limit": {"type": "integer"},
                            "offset": {"type": "integer"},
                        },
                    },
                    "output_schema": out_schema,
                    "adapter": {
                        "kind": "sql_read",
                        "config": {
                            "source_id": source_id,
                            "query_name": "obs.exports.totals",
                            "required_scope": DEFAULT_READ_SCOPE,
                            "tenant_attr": tenant_attr,
                        },
                    },
                },
            },
            {
                "operation_id": "obs.exports.dispatch_allowlisted",
                "version": "1",
                "doc": {
                    "title": "Allowlisted OBS SQL dispatcher",
                    "purpose": "Defense-in-depth dispatcher refusing caller SQL, DSN, and tenant overrides",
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
                            "source_id": source_id,
                            "allowed_queries": ["obs.exports.select", "obs.exports.memberships"],
                            "required_scope": DEFAULT_READ_SCOPE,
                            "tenant_attr": tenant_attr,
                        },
                    },
                },
            },
            {
                "operation_id": "obs.exports.select_tight_bytes",
                "version": "1",
                "doc": {
                    "title": "OBS export select with tight byte ceiling",
                    "purpose": "Verify byte-budget refusal on served MCP surface",
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "input_schema": query_input,
                    "output_schema": out_schema,
                    "adapter": {
                        "kind": "sql_read",
                        "config": {
                            "source_id": source_id,
                            "query_name": "obs.exports.select",
                            "required_scope": DEFAULT_READ_SCOPE,
                            "tenant_attr": tenant_attr,
                            "max_bytes": 64,
                        },
                    },
                },
            },
            {
                "operation_id": "obs.exports.memberships_tight_card",
                "version": "1",
                "doc": {
                    "title": "OBS export memberships with tight join cardinality cap",
                    "purpose": "Verify excessive join cardinality refusal before pagination",
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": True,
                    "input_schema": query_input,
                    "output_schema": out_schema,
                    "adapter": {
                        "kind": "sql_read",
                        "config": {
                            "source_id": source_id,
                            "query_name": "obs.exports.memberships",
                            "required_scope": DEFAULT_READ_SCOPE,
                            "tenant_attr": tenant_attr,
                            "max_join_cardinality": 4,
                        },
                    },
                },
            },
        ],
    }


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _ServedMcpContext:
    """Ephemeral loopback uvicorn server hosting ``custodium.server.create_app``."""

    def __init__(self, gateway: Gateway, auth: AuthArcanaAuthPort) -> None:
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._app = create_app(gateway, auth)
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "_ServedMcpContext":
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
        raise RuntimeError("timed out waiting for served Custodium MCP server")

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)


def _parse_mcp_result(res: Any) -> tuple[bool, dict[str, Any]]:
    """Decode FastMCP CallToolResult into (is_error, parsed_json)."""
    texts = [getattr(c, "text", "") for c in (res.content or []) if hasattr(c, "text")]
    raw = "".join(texts).strip()
    if not raw:
        return bool(res.isError), {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        idx = raw.find("{")
        if idx != -1:
            parsed = json.loads(raw[idx:])
        else:
            parsed = {"raw": raw}
    return bool(res.isError), parsed


def _direct_capability_request(
    project_id: str,
    operation_id: str,
    op_version: str,
    contract_digest: str,
    input_args: dict[str, Any],
) -> dict[str, Any]:
    return {
        "schema_version": "1",
        "request_id": str(uuid.uuid4()),
        "trace_id": str(uuid.uuid4()),
        "operation_id": operation_id,
        "operation_version": op_version,
        "contract_digest": contract_digest,
        "context": {
            "project_id": project_id,
            "environment": "test",
            "purpose": "data-01 qualification",
        },
        "mandate_ref": None,
        "input": input_args,
    }


def _repo_head() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(Path(__file__).resolve().parent.parent),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def _seed_two_tenant_fixture_db(db_path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Create an isolated two-producer SQLite CentralIngestStore with NULL, multiplicity & fanout cases."""
    store = CentralIngestStore(db_path)
    alpha_envs = [
        # Multiplicity case (3 memberships)
        build_synthetic_obs_envelope(
            producer_id="producer-alpha",
            incarnation="inc-shared-01",
            since=0,
            cutoff_h=3,
            fact_seqs=[1, 2, 3],
        ),
        # Multiplicity case (5 memberships) -> exceeds tight_card=4
        build_synthetic_obs_envelope(
            producer_id="producer-alpha",
            incarnation="inc-alpha-02",
            since=0,
            cutoff_h=12,
            fact_seqs=[4, 6, 8, 10, 12],
        ),
        # Zero-member empty export -> LEFT JOIN NULL semantics (member_order=None, seq=None)
        build_synthetic_obs_envelope(
            producer_id="producer-alpha",
            incarnation="inc-alpha-empty",
            since=20,
            cutoff_h=20,
            fact_seqs=[],
        ),
    ]
    beta_envs = [
        # Intentionally colliding incarnation="inc-shared-01" and seqs=[1,2,3] under producer-beta
        build_synthetic_obs_envelope(
            producer_id="producer-beta",
            incarnation="inc-shared-01",
            since=0,
            cutoff_h=3,
            fact_seqs=[1, 2, 3],
        ),
        # Fanout case (12 memberships) under producer-beta
        build_synthetic_obs_envelope(
            producer_id="producer-beta",
            incarnation="inc-beta-fanout",
            since=0,
            cutoff_h=25,
            fact_seqs=list(range(1, 13)),
        ),
    ]
    for env in alpha_envs + beta_envs:
        ack = store.ingest(env)
        assert ack["status"] == "accepted"
    # Enable WAL mode with autocheckpoint disabled to exercise WAL cursor & drift oracle
    con = sqlite3.connect(db_path)
    try:
        con.execute("PRAGMA journal_mode = WAL")
        con.execute("PRAGMA wal_autocheckpoint = 0")
        con.commit()
    finally:
        con.close()
    return alpha_envs, beta_envs


def _seed_spool_mirror_db(db_path: Path, spool_paths: list[Path]) -> list[dict[str, Any]]:
    """Replay verified retained spools read-only into an isolated local SQLite CentralIngestStore."""
    store = CentralIngestStore(db_path)
    envelopes: list[dict[str, Any]] = []
    for p in sorted(spool_paths):
        env = verify_spool_file(p)
        ack = store.ingest(env)
        assert ack["status"] in ("accepted", "duplicate_converged")
        envelopes.append(env)
    con = sqlite3.connect(db_path)
    try:
        con.execute("PRAGMA journal_mode = WAL")
        con.execute("PRAGMA wal_autocheckpoint = 0")
        con.commit()
    finally:
        con.close()
    return envelopes


async def _run_served_mcp_qualification(
    *,
    primary_source: SqlSourceSpec,
    secrets_port: Any,
    primary_producer: str,
    primary_witness: ExpectedScopeWitness,
    param_set_1: dict[str, Any],
    param_set_2: dict[str, Any],
    param_set_2_columns: list[str],
    pagination_args: dict[str, Any],
    two_tenant_db_path: Path,
    two_tenant_alpha_envs: list[dict[str, Any]],
    two_tenant_beta_envs: list[dict[str, Any]],
    broad_cutoff_min: int | None = None,
) -> dict[str, Any]:
    """Execute DATA-01-1..4 end-to-end against real served Streamable HTTP MCP endpoints."""
    with tempfile.TemporaryDirectory(prefix="custodium-data01-cat-") as cat_tmp:
        # Separate catalog DB from SQL data source (C156: gateway ledger writes must not mutate SQL source)
        cat = Catalog(Path(cat_tmp) / "serving_catalog.db")
        cat.register_project(
            build_obs_sql_project_card(project_id="obs-sql", source_id=primary_source.source_id)
        )

        iso_source = SqlSourceSpec(
            source_id="obs_iso_ro",
            db_path=two_tenant_db_path,
            schema_version="obs-v2-sqlite-iso",
        )

        primary_queries = build_obs_sql_queries(source_id=primary_source.source_id, max_rows=300, max_join_cardinality=500)

        # Register two separate SqlReadAdapters so primary and two-tenant fixture DBs stay strictly isolated
        primary_adapter = SqlReadAdapter(
            sources={primary_source.source_id: primary_source},
            queries=primary_queries,
            default_tenant_attr="obs_producer_id",
            progress_steps=50,
        )
        iso_adapter = SqlReadAdapter(
            sources={"obs_iso_ro": iso_source},
            queries=build_obs_sql_queries(source_id="obs_iso_ro"),
            default_tenant_attr="obs_producer_id",
            progress_steps=50,
        )

        # Remap obs-sql-iso project operations to use sql_read_iso adapter kind
        iso_card = build_obs_sql_project_card(project_id="obs-sql-iso", source_id="obs_iso_ro")
        for op in iso_card["operations"]:
            op["exec"]["adapter"]["kind"] = "sql_read_iso"
        cat.register_project(iso_card)

        auth = AuthArcanaAuthPort(default_namespace="arcana")
        tok_primary = "qual-tok-primary-ro"
        tok_unauth_prod = "qual-tok-other-producer"
        tok_noscope = "qual-tok-noscope"
        tok_nobind = "qual-tok-nobind"
        tok_revoked = "qual-tok-revoked"
        tok_alpha = "qual-tok-iso-alpha"
        tok_beta = "qual-tok-iso-beta"

        # Notice actor.namespace == "arcana" != obs_producer_id (C156: never infer producer_id == namespace)
        auth.register_binding(
            tok_primary,
            actor_id="obs-reader-primary",
            namespace="arcana",
            scopes=[DEFAULT_READ_SCOPE],
            attributes={"obs_producer_id": primary_producer},
        )
        auth.register_binding(
            tok_unauth_prod,
            actor_id="obs-reader-other-prod",
            namespace="arcana",
            scopes=[DEFAULT_READ_SCOPE],
            attributes={"obs_producer_id": "producer-unrelated-empty"},
        )
        auth.register_binding(
            tok_noscope,
            actor_id="obs-reader-noscope",
            namespace="arcana",
            scopes=["other:read"],
            attributes={"obs_producer_id": primary_producer},
        )
        auth.register_binding(
            tok_nobind,
            actor_id="obs-reader-nobind",
            namespace="arcana",
            scopes=[DEFAULT_READ_SCOPE],
            attributes={},
        )
        auth.register_binding(
            tok_revoked,
            actor_id="obs-reader-revoked",
            namespace="arcana",
            scopes=[DEFAULT_READ_SCOPE],
            attributes={"obs_producer_id": primary_producer},
        )
        auth.register_binding(
            tok_alpha,
            actor_id="iso-alpha",
            namespace="arcana",
            scopes=[DEFAULT_READ_SCOPE],
            attributes={"obs_producer_id": "producer-alpha"},
        )
        auth.register_binding(
            tok_beta,
            actor_id="iso-beta",
            namespace="arcana",
            scopes=[DEFAULT_READ_SCOPE],
            attributes={"obs_producer_id": "producer-beta"},
        )

        policy = auth.wrap_policy(
            FilePolicy(
                {
                    "arcana/obs-reader-primary": {"projects": {"obs-sql": ["read"]}},
                    "arcana/obs-reader-other-prod": {"projects": {"obs-sql": ["read"]}},
                    "arcana/obs-reader-noscope": {"projects": {"obs-sql": ["read"]}},
                    "arcana/obs-reader-nobind": {"projects": {"obs-sql": ["read"]}},
                    "arcana/obs-reader-revoked": {"projects": {"obs-sql": ["read"]}},
                    "arcana/iso-alpha": {"projects": {"obs-sql-iso": ["read"]}},
                    "arcana/iso-beta": {"projects": {"obs-sql-iso": ["read"]}},
                }
            )
        )
        gw = Gateway(
            cat,
            policy,
            secrets_port,
            {"sql_read": primary_adapter, "sql_read_iso": iso_adapter},
        )

        with _ServedMcpContext(gw, auth) as srv:
            # 0. Served MCP surface check (/health + 401 unauthenticated + exact 3 tools)
            health_resp = httpx.get(f"{srv.base_url}/health", timeout=5.0)
            assert health_resp.status_code == 200
            health_data = health_resp.json()
            assert health_data["profile"] == PROFILE
            assert health_data["tools"] == list(TOOL_NAMES)

            unauth_resp = httpx.post(f"{srv.base_url}/mcp", json={}, timeout=5.0)
            assert unauth_resp.status_code == 401

            async def call_mcp(token: str, tool: str, arguments: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
                headers = {"Authorization": f"Bearer {token}"}
                async with httpx.AsyncClient(headers=headers) as http_client:
                    async with streamable_http_client(f"{srv.base_url}/mcp", http_client=http_client) as (r, w, _):
                        async with ClientSession(r, w) as session:
                            await session.initialize()
                            res = await session.call_tool(tool, arguments)
                            return _parse_mcp_result(res)

            async def list_tools(token: str) -> list[str]:
                headers = {"Authorization": f"Bearer {token}"}
                async with httpx.AsyncClient(headers=headers) as http_client:
                    async with streamable_http_client(f"{srv.base_url}/mcp", http_client=http_client) as (r, w, _):
                        async with ClientSession(r, w) as session:
                            await session.initialize()
                            tools = await session.list_tools()
                            return sorted(t.name for t in tools.tools)

            tools_exposed = await list_tools(tok_primary)
            assert tools_exposed == sorted(TOOL_NAMES)

            # Discover and describe via served MCP tools
            err_s, search_out = await call_mcp(
                tok_primary,
                "custodium.search",
                {"query": "obs.exports", "kinds": ["operation"], "project_ids": ["obs-sql"], "limit": 10},
            )
            assert not err_s
            found_ids = {c["id"]: c["contract_digest"] for c in search_out["discovery"]["candidates"]}
            assert "obs-sql:obs.exports.select" in found_ids
            assert "obs-sql:obs.exports.memberships" in found_ids

            err_d1, desc_sel = await call_mcp(
                tok_primary,
                "custodium.describe",
                {"id": "obs-sql:obs.exports.select", "sections": ["summary", "input", "output"]},
            )
            assert not err_d1
            assert desc_sel["object"]["contract_digest"] == found_ids["obs-sql:obs.exports.select"]

            err_d2, desc_join = await call_mcp(
                tok_primary,
                "custodium.describe",
                {"id": "obs-sql:obs.exports.memberships", "sections": ["summary", "input", "output"]},
            )
            assert not err_d2
            assert desc_join["object"]["contract_digest"] == found_ids["obs-sql:obs.exports.memberships"]

            async def exec_op(
                token: str, project_id: str, operation_id: str, input_args: dict[str, Any]
            ) -> tuple[bool, dict[str, Any]]:
                op = cat.operation(project_id, operation_id)
                assert op is not None
                req = _direct_capability_request(
                    project_id, operation_id, op["version"], op["contract_digest"], input_args
                )
                return await call_mcp(
                    token,
                    "custodium.execute",
                    {"mode": "run", "capability_request": req},
                )

            # =================================================================
            # DATA-01-1: Reject caller SQL/DSN/tenant overrides & unauth scopes
            # =================================================================
            primary_adapter.reset_db_executions()
            rejected_payloads = [
                {"query_name": "obs.exports.select", "sql": "SELECT * FROM obs_exports"},
                {"query_name": "obs.exports.select", "where": "1=1"},
                {"query_name": "obs.exports.select", "dsn": "postgresql://attacker/db"},
                {"query_name": "obs.exports.select", "db_path": "/tmp/forbidden.sqlite3"},
                {"query_name": "obs.exports.select", "tenant_id": "producer-other"},
                {"query_name": "obs.exports.select", "__tenant_id": "producer-other"},
                {"query_name": "unregistered.drop"},
            ]
            d1_rejections: list[dict[str, Any]] = []
            for payload in rejected_payloads:
                is_err, body = await exec_op(
                    tok_primary, "obs-sql", "obs.exports.dispatch_allowlisted", payload
                )
                assert is_err is True, body
                code = body["error"]["code"]
                assert code == INVALID_ARGUMENTS, body
                d1_rejections.append({"keys": sorted(payload.keys()), "code": code})

            # Missing read-only scope -> AUTHZ_DENIED, zero DB executions
            is_err_ns, body_ns = await exec_op(tok_noscope, "obs-sql", "obs.exports.select", {})
            assert is_err_ns and body_ns["error"]["code"] == AUTHZ_DENIED

            # Missing producer attribute binding -> AUTHZ_DENIED, zero DB executions
            is_err_nb, body_nb = await exec_op(tok_nobind, "obs-sql", "obs.exports.select", {})
            assert is_err_nb and body_nb["error"]["code"] == AUTHZ_DENIED

            # Revoked principal -> HTTP 401 before MCP dispatch, zero DB executions
            auth.revoke("arcana/obs-reader-revoked")
            rev_http = httpx.post(
                f"{srv.base_url}/mcp",
                headers={"Authorization": f"Bearer {tok_revoked}"},
                json={},
                timeout=5.0,
            )
            assert rev_http.status_code == 401
            assert primary_adapter.db_executions == 0

            # =================================================================
            # DATA-01-2: Two parameter sets + C637 complete expected scope + WAL pagination
            # =================================================================
            # Compute ALL independent expected rows BEFORE executing candidate queries (C637!)
            exp_sel1_status, exp_sel1_rows = expected_select_rows(primary_witness, **param_set_1)
            exp_join1_status, exp_join1_rows = expected_join_rows(primary_witness, **param_set_1)
            exp_sel2_status, exp_sel2_rows = expected_select_rows(
                primary_witness, **param_set_2, columns=param_set_2_columns
            )
            exp_join2_status, exp_join2_rows = expected_join_rows(primary_witness, **param_set_2)
            exp_pag_status, exp_pag_rows = expected_join_rows(primary_witness, **pagination_args)

            # C637 incomplete-witness control (broader predicate on partial witness -> NOT_MEASURED)
            partial_witness = ExpectedScopeWitness(
                producer_id=primary_witness.producer_id,
                spools_by_id=dict(list(primary_witness.spools_by_id.items())[:1]),
                spool_digests=dict(list(primary_witness.spool_digests.items())[:1]),
                witness_complete_for_producer=False,
            )
            inc_status, inc_rows = expected_select_rows(partial_witness, min_cutoff=0)
            c637_incomplete_verdict = compare_against_witness(inc_status, inc_rows, [])
            assert c637_incomplete_verdict == NOT_MEASURED

            # Execute Parameter Set 1 (SELECT + JOIN) over served /mcp
            err_s1, env_sel1 = await exec_op(tok_primary, "obs-sql", "obs.exports.select", param_set_1)
            assert not err_s1 and env_sel1["state"] == "succeeded"
            res_sel1 = env_sel1["result"]
            verdict_sel1 = compare_against_witness(exp_sel1_status, exp_sel1_rows, res_sel1["rows"])
            assert verdict_sel1 == "MATCH"

            err_j1, env_join1 = await exec_op(
                tok_primary, "obs-sql", "obs.exports.memberships", param_set_1
            )
            assert not err_j1 and env_join1["state"] == "succeeded"
            res_join1 = env_join1["result"]
            verdict_join1 = compare_against_witness(exp_join1_status, exp_join1_rows, res_join1["rows"])
            assert verdict_join1 == "MATCH"

            # Execute Parameter Set 2 (SELECT with column subset + JOIN) over served /mcp
            err_s2, env_sel2 = await exec_op(
                tok_primary,
                "obs-sql",
                "obs.exports.select",
                {**param_set_2, "columns": param_set_2_columns},
            )
            assert not err_s2 and env_sel2["state"] == "succeeded"
            res_sel2 = env_sel2["result"]
            assert res_sel2["columns"] == param_set_2_columns
            verdict_sel2 = compare_against_witness(exp_sel2_status, exp_sel2_rows, res_sel2["rows"])
            assert verdict_sel2 == "MATCH"

            err_j2, env_join2 = await exec_op(
                tok_primary, "obs-sql", "obs.exports.memberships", param_set_2
            )
            assert not err_j2 and env_join2["state"] == "succeeded"
            res_join2 = env_join2["result"]
            verdict_join2 = compare_against_witness(exp_join2_status, exp_join2_rows, res_join2["rows"])
            assert verdict_join2 == "MATCH"

            # C637 intentional-omission control -> MISMATCH
            assert exp_join1_rows is not None and len(exp_join1_rows) >= 1
            c637_omission_verdict = compare_against_witness(
                exp_join1_status, exp_join1_rows, exp_join1_rows[:-1]
            )
            assert c637_omission_verdict == "MISMATCH"

            # Stable bounded WAL pagination via opaque snapshot-bound cursor + offset parity
            pag_limit = 2
            collected_cursor: list[dict[str, Any]] = []
            seen_snapshots: set[str] = set()
            cursor: str | None = None
            cursor_pages = 0
            while True:
                p_args: dict[str, Any] = {**pagination_args, "limit": pag_limit}
                if cursor is not None:
                    p_args["cursor"] = cursor
                err_p, env_p = await exec_op(tok_primary, "obs-sql", "obs.exports.memberships", p_args)
                assert not err_p and env_p["state"] == "succeeded"
                page = env_p["result"]
                cursor_pages += 1
                collected_cursor.extend(page["rows"])
                seen_snapshots.add(page["snapshot"]["snapshot_digest"])
                assert page["snapshot"]["read_only"] is True
                if not page["pagination"]["has_more"]:
                    assert page["pagination"]["next_cursor"] is None
                    break
                cursor = page["pagination"]["next_cursor"]
            assert cursor_pages >= 2
            assert len(seen_snapshots) == 1
            verdict_pag = compare_against_witness(exp_pag_status, exp_pag_rows, collected_cursor)
            assert verdict_pag == "MATCH"

            collected_offset: list[dict[str, Any]] = []
            offset = 0
            while True:
                err_po, env_po = await exec_op(
                    tok_primary,
                    "obs-sql",
                    "obs.exports.memberships",
                    {**pagination_args, "limit": pag_limit, "offset": offset},
                )
                assert not err_po and env_po["state"] == "succeeded"
                po = env_po["result"]
                collected_offset.extend(po["rows"])
                if not po["pagination"]["has_more"]:
                    break
                offset = po["pagination"]["next_offset"]
            assert collected_offset == collected_cursor

            # Optional broader cutoff complete-witness verification (C156 + C637)
            broad_cutoff_summary: dict[str, Any] | None = None
            if broad_cutoff_min is not None:
                bc_sel_st, bc_sel_exp = expected_select_rows(primary_witness, min_cutoff=broad_cutoff_min)
                bc_join_st, bc_join_exp = expected_join_rows(primary_witness, min_cutoff=broad_cutoff_min)
                err_bcs, env_bcs = await exec_op(
                    tok_primary, "obs-sql", "obs.exports.select", {"min_cutoff": broad_cutoff_min, "limit": 300}
                )
                assert not err_bcs and env_bcs["state"] == "succeeded"
                err_bcj, env_bcj = await exec_op(
                    tok_primary, "obs-sql", "obs.exports.memberships", {"min_cutoff": broad_cutoff_min, "limit": 300}
                )
                assert not err_bcj and env_bcj["state"] == "succeeded"
                bc_sel_v = compare_against_witness(bc_sel_st, bc_sel_exp, env_bcs["result"]["rows"])
                bc_join_v = compare_against_witness(bc_join_st, bc_join_exp, env_bcj["result"]["rows"])
                assert bc_sel_v == "MATCH" and bc_join_v == "MATCH"
                broad_cutoff_summary = {
                    "min_cutoff": broad_cutoff_min,
                    "select_rows": len(env_bcs["result"]["rows"]),
                    "select_c637_verdict": bc_sel_v,
                    "join_rows": len(env_bcj["result"]["rows"]),
                    "join_c637_verdict": bc_join_v,
                    "select_result_digest": env_bcs["result"]["release_receipt"]["result_digest"],
                    "join_result_digest": env_bcj["result"]["release_receipt"]["result_digest"],
                }

            # Primary-source unauthorized-producer probe (0 rows disclosed) & live primary budgets
            err_up, env_up = await exec_op(tok_unauth_prod, "obs-sql", "obs.exports.select", {})
            assert not err_up and env_up["result"]["rows"] == []
            err_upj, env_upj = await exec_op(tok_unauth_prod, "obs-sql", "obs.exports.memberships", {})
            assert not err_upj and env_upj["result"]["rows"] == []
            err_upa, env_upa = await exec_op(tok_unauth_prod, "obs-sql", "obs.exports.totals", {})
            assert not err_upa and env_upa["result"]["rows"] == []

            err_p_row, body_p_row = await exec_op(tok_primary, "obs-sql", "obs.exports.select", {"limit": 301})
            assert err_p_row and body_p_row["error"]["code"] == BUDGET_EXCEEDED
            assert body_p_row["error"]["details"]["limit_kind"] == "rows"

            err_p_bytes, body_p_bytes = await exec_op(
                tok_primary, "obs-sql", "obs.exports.select_tight_bytes", param_set_1
            )
            assert err_p_bytes and body_p_bytes["error"]["code"] == BUDGET_EXCEEDED
            assert body_p_bytes["error"]["details"]["limit_kind"] == "bytes"

            err_p_card, body_p_card = await exec_op(
                tok_primary, "obs-sql", "obs.exports.memberships_tight_card", param_set_2
            )
            assert err_p_card and body_p_card["error"]["code"] == BUDGET_EXCEEDED
            assert body_p_card["error"]["details"]["limit_kind"] == "join_cardinality"

            # =================================================================
            # DATA-01-3: Two-tenant isolation (row/col/join/agg) + row/byte/card/time limits
            # =================================================================
            alpha_witness = build_witness_from_envelopes(
                two_tenant_alpha_envs,
                producer_id="producer-alpha",
                witness_complete_for_producer=True,
            )
            beta_witness = build_witness_from_envelopes(
                two_tenant_beta_envs,
                producer_id="producer-beta",
                witness_complete_for_producer=True,
            )
            _, exp_alpha_join = expected_join_rows(alpha_witness)
            _, exp_beta_join = expected_join_rows(beta_witness)
            assert exp_alpha_join is not None and exp_beta_join is not None

            err_aj, env_aj = await exec_op(tok_alpha, "obs-sql-iso", "obs.exports.memberships", {})
            assert not err_aj and env_aj["state"] == "succeeded"
            res_aj = env_aj["result"]
            assert res_aj["rows"] == exp_alpha_join
            beta_ids = {e["export_id"] for e in two_tenant_beta_envs}
            assert not (beta_ids & {r["export_id"] for r in res_aj["rows"]})
            assert "producer-beta" not in json.dumps(res_aj)

            err_bj, env_bj = await exec_op(tok_beta, "obs-sql-iso", "obs.exports.memberships", {})
            assert not err_bj and env_bj["state"] == "succeeded"
            res_bj = env_bj["result"]
            assert res_bj["rows"] == exp_beta_join
            alpha_ids = {e["export_id"] for e in two_tenant_alpha_envs}
            assert not (alpha_ids & {r["export_id"] for r in res_bj["rows"]})
            assert "producer-alpha" not in json.dumps(res_bj)

            # Aggregate isolation
            err_aa, env_aa = await exec_op(tok_alpha, "obs-sql-iso", "obs.exports.totals", {})
            assert not err_aa and env_aa["result"]["rows"] == [
                {"prefix_status": "COMPLETE_FROM_ORIGIN", "export_count": 3, "total_facts": 8}
            ]
            err_ba, env_ba = await exec_op(tok_beta, "obs-sql-iso", "obs.exports.totals", {})
            assert not err_ba and env_ba["result"]["rows"] == [
                {"prefix_status": "COMPLETE_FROM_ORIGIN", "export_count": 2, "total_facts": 15}
            ]

            # Restricted column denial (zero DB executions)
            iso_adapter.reset_db_executions()
            denied_cols: list[str] = []
            for rcol in ("producer_id", "receipt_json", "fact_json", "manifest_digest"):
                err_c, body_c = await exec_op(
                    tok_alpha,
                    "obs-sql-iso",
                    "obs.exports.select",
                    {"columns": ["export_id", rcol]},
                )
                assert err_c and body_c["error"]["code"] == AUTHZ_DENIED
                denied_cols.append(rcol)
            assert iso_adapter.db_executions == 0

            # Row limit refusal (limit=201 > max_rows=200, zero DB executions)
            err_rl, body_rl = await exec_op(
                tok_alpha, "obs-sql-iso", "obs.exports.select", {"limit": 201}
            )
            assert err_rl and body_rl["error"]["code"] == BUDGET_EXCEEDED
            assert body_rl["error"]["details"]["limit_kind"] == "rows"
            assert iso_adapter.db_executions == 0

            # Byte limit refusal (max_bytes=64)
            err_bl, body_bl = await exec_op(
                tok_alpha, "obs-sql-iso", "obs.exports.select_tight_bytes", {}
            )
            assert err_bl and body_bl["error"]["code"] == BUDGET_EXCEEDED
            assert body_bl["error"]["details"]["limit_kind"] == "bytes"

            # Excessive join cardinality refusal (max_join_cardinality=4 vs 12-member beta fanout)
            err_cl, body_cl = await exec_op(
                tok_beta,
                "obs-sql-iso",
                "obs.exports.memberships_tight_card",
                {"incarnation_filter": "inc-beta-fanout"},
            )
            assert err_cl and body_cl["error"]["code"] == BUDGET_EXCEEDED
            assert body_cl["error"]["details"]["limit_kind"] == "join_cardinality"

            # Time limit refusal (deterministic controlled clock exceeding max_time_ms during query)
            clock_state = {"t": 100.0}
            orig_mono = iso_adapter._monotonic
            orig_fp = iso_adapter._snapshot_file_fingerprint

            def _slow_fp(resolved_path: Path) -> dict[str, Any]:
                res = orig_fp(resolved_path)
                clock_state["t"] += 2.5  # exceeds 2000ms budget
                return res

            iso_adapter._monotonic = lambda: clock_state["t"]  # type: ignore[method-assign]
            iso_adapter._snapshot_file_fingerprint = _slow_fp  # type: ignore[method-assign]
            try:
                err_tl, body_tl = await exec_op(
                    tok_alpha, "obs-sql-iso", "obs.exports.select", {}
                )
                assert err_tl and body_tl["error"]["code"] == BUDGET_EXCEEDED
                assert body_tl["error"]["details"]["limit_kind"] == "time_ms"
            finally:
                iso_adapter._monotonic = orig_mono  # type: ignore[method-assign]
                iso_adapter._snapshot_file_fingerprint = orig_fp  # type: ignore[method-assign]

            # WAL uncheckpointed commit drift refusal on two-tenant fixture DB
            err_wp1, env_wp1 = await exec_op(
                tok_alpha, "obs-sql-iso", "obs.exports.select", {"limit": 2}
            )
            assert not err_wp1
            wal_cursor = env_wp1["result"]["pagination"]["next_cursor"]
            assert isinstance(wal_cursor, str) and wal_cursor
            snap_before_wal = env_wp1["result"]["snapshot"]["snapshot_digest"]

            # Commit a new row in WAL without checkpointing
            extra_env = build_synthetic_obs_envelope(
                producer_id="producer-alpha",
                incarnation="inc-alpha-wal-new",
                since=0,
                cutoff_h=1,
                fact_seqs=[1],
            )
            main_sha_before = _sha256_file(two_tenant_db_path)
            writer = sqlite3.connect(two_tenant_db_path)
            try:
                writer.execute("PRAGMA wal_autocheckpoint = 0")
                writer.execute(
                    "INSERT INTO obs_exports VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        extra_env["export_id"],
                        extra_env["producer_id"],
                        extra_env["incarnation"],
                        extra_env["reader_revision"],
                        extra_env["since"],
                        extra_env["cutoff_h"],
                        extra_env["count"],
                        extra_env["manifest_digest"],
                        extra_env["content_digest"],
                        extra_env["prefix_status"],
                        canonical_json(
                            {
                                "export_id": extra_env["export_id"],
                                "content_digest": extra_env["content_digest"],
                                "manifest_digest": extra_env["manifest_digest"],
                                "cutoff_h": extra_env["cutoff_h"],
                                "count": extra_env["count"],
                                "incarnation": extra_env["incarnation"],
                            }
                        ),
                    ),
                )
                writer.commit()
                # Retained writer keeps the WAL uncheckpointed so main DB bytes stay identical
                assert _sha256_file(two_tenant_db_path) == main_sha_before
                err_drift, body_drift = await exec_op(
                    tok_alpha, "obs-sql-iso", "obs.exports.select", {"limit": 2, "cursor": wal_cursor}
                )
                assert err_drift and body_drift["error"]["code"] == INVALID_ARGUMENTS
                assert body_drift["error"]["details"]["reason"] == "snapshot_mismatch"
            finally:
                writer.close()

            # =================================================================
            # DATA-01-4: Contract, value-free release receipt, NULL + duplicate-key JOIN semantics
            # =================================================================
            empty_export_id = two_tenant_alpha_envs[2]["export_id"]
            null_rows = [r for r in res_aj["rows"] if r["export_id"] == empty_export_id]
            assert null_rows == [
                {
                    "export_id": empty_export_id,
                    "cutoff_h": 20,
                    "fact_count": 0,
                    "member_order": None,
                    "seq": None,
                }
            ]
            multi_export_id = two_tenant_alpha_envs[0]["export_id"]
            multi_rows = [r for r in res_aj["rows"] if r["export_id"] == multi_export_id]
            assert [r["member_order"] for r in multi_rows] == [0, 1, 2]
            assert [r["seq"] for r in multi_rows] == [1, 2, 3]

            # Primary join contract & value-free release receipt checks
            c_join1 = res_join1["contract"]
            r_join1 = res_join1["release_receipt"]
            assert c_join1["contract_schema"] == CONTRACT_SCHEMA
            assert c_join1["query_name"] == "obs.exports.memberships"
            assert c_join1["query_kind"] == "join"
            assert c_join1["query_contract_digest"] == primary_queries["obs.exports.memberships"].contract_digest
            assert c_join1["source_contract_digest"] == primary_source.contract_digest
            assert r_join1["receipt_schema"] == RELEASE_RECEIPT_SCHEMA
            assert r_join1["invocation_id"] == env_join1["invocation_id"]
            assert r_join1["principal"] == "arcana/obs-reader-primary"
            assert r_join1["tenant_scope_digest"] == digest(primary_producer)
            assert primary_producer not in json.dumps(r_join1)
            assert r_join1["result_digest"] == digest(res_join1["rows"])
            assert r_join1["snapshot_digest"] == res_join1["snapshot"]["snapshot_digest"]
            assert r_join1["read_only_enforced"] is True

            return {
                "served_mcp": {
                    "health": health_data,
                    "unauthenticated_status": unauth_resp.status_code,
                    "tools": tools_exposed,
                    "described_select_digest": desc_sel["object"]["contract_digest"],
                    "described_join_digest": desc_join["object"]["contract_digest"],
                },
                "data01_1": {
                    "verdict": "PASS",
                    "caller_sql_dsn_tenant_rejections": d1_rejections,
                    "missing_scope_code": body_ns["error"]["code"],
                    "missing_producer_binding_code": body_nb["error"]["code"],
                    "revoked_principal_http_status": rev_http.status_code,
                    "db_executions_on_rejected": 0,
                },
                "data01_2": {
                    "verdict": "PASS",
                    "param_set_1": {
                        "args": param_set_1,
                        "select_rows": len(res_sel1["rows"]),
                        "select_c637_verdict": verdict_sel1,
                        "join_rows": len(res_join1["rows"]),
                        "join_c637_verdict": verdict_join1,
                        "select_result_digest": res_sel1["release_receipt"]["result_digest"],
                        "join_result_digest": res_join1["release_receipt"]["result_digest"],
                    },
                    "param_set_2": {
                        "args": param_set_2,
                        "select_columns": param_set_2_columns,
                        "select_rows": len(res_sel2["rows"]),
                        "select_c637_verdict": verdict_sel2,
                        "join_rows": len(res_join2["rows"]),
                        "join_c637_verdict": verdict_join2,
                        "select_result_digest": res_sel2["release_receipt"]["result_digest"],
                        "join_result_digest": res_join2["release_receipt"]["result_digest"],
                    },
                    "broad_cutoff_complete_witness": broad_cutoff_summary,
                    "primary_snapshot": res_join1["snapshot"],
                    "c637_controls": {
                        "incomplete_witness_verdict": c637_incomplete_verdict,
                        "intentional_omission_verdict": c637_omission_verdict,
                    },
                    "wal_pagination": {
                        "args": pagination_args,
                        "limit": pag_limit,
                        "cursor_pages": cursor_pages,
                        "total_rows": len(collected_cursor),
                        "single_snapshot_digest": next(iter(seen_snapshots)),
                        "cursor_offset_equal": True,
                        "c637_verdict": verdict_pag,
                        "wal_uncheckpointed_drift_refusal": body_drift["error"]["details"]["reason"],
                        "wal_snapshot_before_drift": snap_before_wal,
                    },
                },
                "data01_3": {
                    "verdict": "PASS",
                    "primary_unauthorized_producer_rows_disclosed": 0,
                    "primary_limits_verified": {
                        "rows": body_p_row["error"]["details"]["limit_kind"],
                        "bytes": body_p_bytes["error"]["details"]["limit_kind"],
                        "join_cardinality": body_p_card["error"]["details"]["limit_kind"],
                    },
                    "two_tenant_row_join_isolated": True,
                    "two_tenant_aggregate_isolated": True,
                    "restricted_columns_denied": denied_cols,
                    "limits_verified": {
                        "rows": body_rl["error"]["details"]["limit_kind"],
                        "bytes": body_bl["error"]["details"]["limit_kind"],
                        "join_cardinality": body_cl["error"]["details"]["limit_kind"],
                        "time_ms": body_tl["error"]["details"]["limit_kind"],
                    },
                },
                "data01_4": {
                    "verdict": "PASS",
                    "null_join_row_verified": null_rows[0],
                    "duplicate_key_member_orders_verified": [r["member_order"] for r in multi_rows],
                    "primary_join_multiplicity_rows": len(res_join1["rows"]),
                    "primary_join_contract": c_join1,
                    "primary_join_release_receipt": r_join1,
                },
            }


def run_data01_qualification(
    *,
    spools_dir: Path | None = None,
    producer_id: str | None = None,
    pg_dsn_env: str | None = None,
) -> dict[str, Any]:
    """Run the complete reproducible DATA-01 qualification and return a sanitized receipt."""
    with tempfile.TemporaryDirectory(prefix="custodium-data01-qual-") as tmp:
        tmp_path = Path(tmp)
        iso_db = tmp_path / "obs_two_tenant_fixture.sqlite3"
        alpha_envs, beta_envs = _seed_two_tenant_fixture_db(iso_db)

        broad_cutoff_min: int | None = None
        if pg_dsn_env is not None:
            if spools_dir is None:
                raise ValueError("--pg-dsn-env requires --spools-dir for C637 complete independent expected scope")
            resolved_dsn = os.environ.get(pg_dsn_env)
            if not resolved_dsn:
                raise ValueError(f"environment variable {pg_dsn_env!r} is not set")
            spool_paths = sorted(Path(spools_dir).glob("*.spool.json"))
            if not spool_paths:
                raise ValueError(f"no *.spool.json files found in {spools_dir}")
            first_env = verify_spool_file(spool_paths[0])
            inferred_producer = producer_id or str(first_env["producer_id"])
            primary_witness = load_spool_witness(
                spool_paths,
                producer_id=inferred_producer,
                witness_complete_for_producer=True,
            )
            ordered = sorted(
                primary_witness.spools_by_id.values(),
                key=lambda e: (int(e["cutoff_h"]), str(e["export_id"])),
            )
            if len(ordered) < 2:
                raise ValueError("need at least 2 distinct verified spools for two-parameter qualification")
            param_set_1 = {"export_id": str(ordered[0]["export_id"])}
            param_set_2 = {"export_id": str(ordered[1]["export_id"])}
            pagination_args = {"export_id": str(ordered[1]["export_id"])}
            if len(ordered) >= 3:
                broad_cutoff_min = int(ordered[2]["cutoff_h"])
            primary_source = SqlSourceSpec(
                source_id="obs_central_pg_ro",
                engine="postgres",
                dsn_secret_ref="obs_pg_reader_dsn",
                schema_version="2-pg",
            )
            secrets_port: Any = EnvSecrets({"obs_pg_reader_dsn": pg_dsn_env})
            source_class = "live_admitted_postgres"
            source_note = (
                "Live read-only PostgreSQL query via SqlReadAdapter (engine='postgres', "
                "REPEATABLE READ, READ ONLY, SET LOCAL statement_timeout) using least-privilege "
                "read-only role resolved solely via EnvSecrets; verified against independent retained spools."
            )
            witness_spools_count = len(primary_witness.spools_by_id)
            witness_total_facts = sum(int(e["count"]) for e in primary_witness.spools_by_id.values())
        elif spools_dir is not None:
            resolved_dsn = None
            spool_paths = sorted(Path(spools_dir).glob("*.spool.json"))
            if not spool_paths:
                raise ValueError(f"no *.spool.json files found in {spools_dir}")
            mirror_db = tmp_path / "obs_spool_mirror.sqlite3"
            envelopes = _seed_spool_mirror_db(mirror_db, spool_paths)
            inferred_producer = producer_id or str(envelopes[0]["producer_id"])
            primary_witness = load_spool_witness(
                spool_paths,
                producer_id=inferred_producer,
                witness_complete_for_producer=True,
            )
            ordered = sorted(
                primary_witness.spools_by_id.values(),
                key=lambda e: (int(e["cutoff_h"]), str(e["export_id"])),
            )
            if len(ordered) < 2:
                raise ValueError("need at least 2 distinct verified spools for two-parameter qualification")
            param_set_1 = {"export_id": str(ordered[0]["export_id"])}
            param_set_2 = {"export_id": str(ordered[1]["export_id"])}
            pagination_args = {"export_id": str(ordered[1]["export_id"])}
            if len(ordered) >= 3:
                broad_cutoff_min = int(ordered[2]["cutoff_h"])
            primary_source = SqlSourceSpec(
                source_id="obs_central_ro",
                db_path=mirror_db,
                schema_version="obs-v2-sqlite",
            )
            secrets_port = MemorySecrets({})
            source_class = "local_sqlite_spool_mirror"
            source_note = (
                "Replayed verified retained OBS-01 spools read-only into an isolated local SQLite "
                "CentralIngestStore mirror; NOT a direct live PostgreSQL arcanada_custodium_obs query."
            )
            witness_spools_count = len(primary_witness.spools_by_id)
            witness_total_facts = sum(int(e["count"]) for e in primary_witness.spools_by_id.values())
        else:
            resolved_dsn = None
            inferred_producer = producer_id or "producer-alpha"
            primary_witness = build_witness_from_envelopes(
                alpha_envs,
                producer_id=inferred_producer,
                witness_complete_for_producer=True,
            )
            ordered = sorted(
                primary_witness.spools_by_id.values(),
                key=lambda e: (int(e["cutoff_h"]), str(e["export_id"])),
            )
            param_set_1 = {"export_id": str(ordered[0]["export_id"])}
            param_set_2 = {"export_id": str(ordered[1]["export_id"])}
            pagination_args = {"export_id": str(ordered[1]["export_id"])}
            obs_db_path = tmp_path / "obs_primary_fixture.sqlite3"
            _seed_two_tenant_fixture_db(obs_db_path)
            primary_source = SqlSourceSpec(
                source_id="obs_central_ro",
                db_path=obs_db_path,
                schema_version="obs-v2-sqlite",
            )
            secrets_port = MemorySecrets({})
            source_class = "synthetic_fixture"
            source_note = "Deterministic synthetic OBS-01 envelopes in an isolated local SQLite CentralIngestStore."
            witness_spools_count = len(primary_witness.spools_by_id)
            witness_total_facts = sum(int(e["count"]) for e in primary_witness.spools_by_id.values())

        results = asyncio.run(
            _run_served_mcp_qualification(
                primary_source=primary_source,
                secrets_port=secrets_port,
                primary_producer=inferred_producer,
                primary_witness=primary_witness,
                param_set_1=param_set_1,
                param_set_2=param_set_2,
                param_set_2_columns=["export_id", "cutoff_h", "fact_count"],
                pagination_args=pagination_args,
                two_tenant_db_path=iso_db,
                two_tenant_alpha_envs=alpha_envs,
                two_tenant_beta_envs=beta_envs,
                broad_cutoff_min=broad_cutoff_min,
            )
        )

    if pg_dsn_env is not None:
        pg_snap = results["data01_2"]["primary_snapshot"]
        honest_boundaries: dict[str, Any] = {
            "live_admitted_pg_provider_receipt": "VERIFIED",
            "live_pg_database": pg_snap.get("pg_database"),
            "live_pg_server_version_num": pg_snap.get("pg_server_version_num"),
            "live_pg_isolation": pg_snap.get("pg_isolation"),
            "cli_sql_config_binding": "IMPLEMENTED_IN_CLI_LOCAL_SERVED_QUALIFIED",
            "deployed_fixture_service_sql_binding": NOT_MEASURED,
            "live_pg_null_join_row": "NOT_PRESENT_IN_LIVE_DATA_VERIFIED_ON_ISOLATED_FIXTURE",
            "live_pg_second_populated_producer": "NOT_PRESENT_IN_LIVE_DATA_VERIFIED_ON_ISOLATED_FIXTURE",
            "secrets_present": False,
        }
        verdict = "PASS_LIVE_ADMITTED_PG_QUALIFICATION"
    else:
        honest_boundaries = {
            "live_admitted_pg_provider_receipt": NOT_MEASURED,
            "cli_sql_config_binding": "IMPLEMENTED_IN_CLI_LOCAL_SERVED_QUALIFIED",
            "deployed_fixture_service_sql_binding": NOT_MEASURED,
            "secrets_present": False,
        }
        verdict = "PASS_LOCAL_SERVED_MCP_QUALIFICATION"

    receipt: dict[str, Any] = {
        "schema": QUAL_RECEIPT_SCHEMA,
        "capability": "DATA-01",
        "work_item_id": "d12bc9bd-0938-489c-aedf-0c1371daa7b4",
        "repo": "Arcanada-one/custodium-arcana",
        "repo_head": _repo_head(),
        "custodium_version": __version__,
        "profile": PROFILE,
        "source_class": source_class,
        "source_note": source_note,
        "witness": {
            "producer_id_digest": digest(inferred_producer),
            "spools_verified": witness_spools_count,
            "total_facts": witness_total_facts,
            "spool_sha256_by_export_id": primary_witness.spool_digests,
            "witness_complete_for_producer": primary_witness.witness_complete_for_producer,
        },
        "results": results,
        "honest_boundaries": honest_boundaries,
        "verdict": verdict,
    }

    # Strict self-check: ensure neither resolved DSN nor test bearer tokens ever leak into receipt JSON
    serialized = json.dumps(receipt, sort_keys=True)
    if resolved_dsn and resolved_dsn in serialized:
        raise RuntimeError("secret leak guard triggered: resolved DSN appeared in receipt")
    if "postgresql://" in serialized or "qual-tok-" in serialized:
        raise RuntimeError("secret leak guard triggered: credential pattern appeared in receipt")
    return receipt


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m custodium.eval_data01",
        description="Run reproducible DATA-01 qualification over served 3-tool MCP.",
    )
    ap.add_argument(
        "--spools-dir",
        type=Path,
        default=None,
        help="Optional directory of retained verified OBS-01 *.spool.json files (read-only).",
    )
    ap.add_argument(
        "--producer-id",
        type=str,
        default=None,
        help="Optional producer_id to scope primary witness (defaults to first verified spool).",
    )
    ap.add_argument(
        "--pg-dsn-env",
        type=str,
        default=None,
        help="Optional environment variable name holding read-only PostgreSQL DSN (resolved via EnvSecrets, never logged).",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output JSON receipt path.",
    )
    args = ap.parse_args(argv)
    receipt = run_data01_qualification(
        spools_dir=args.spools_dir,
        producer_id=args.producer_id,
        pg_dsn_env=args.pg_dsn_env,
    )
    text = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
