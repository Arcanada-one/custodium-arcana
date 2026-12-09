"""Read-only SQL adapter (DATA-01): named parameterized SELECT and bounded JOIN.

Enforces fail-closed governance over SQLite read-only sources:
- Allowlisted source identifiers, query names, column identifiers, and parameter names.
- Strict rejection of caller-supplied SQL, DSN/path overrides, or tenant/identity overrides
  before any database connection is opened (zero DB execution).
- Current read-only scoped identity and server-side tenant binding derived exclusively from
  the verified ``Actor`` in ``CallContext``.
- Bounded row, payload byte, execution time, and join cardinality limits.
- Deterministic pagination (``limit``/``offset`` or snapshot-bound ``cursor``), declared
  snapshot metadata, exact result/source/query contract digests, and value-free release
  receipt metadata.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

from .catalog import now as catalog_now
from .digest import digest
from .errors import (
    AUTHZ_DENIED,
    BUDGET_EXCEEDED,
    INVALID_ARGUMENTS,
    UNAVAILABLE,
    UPSTREAM_ERROR,
    CustodiumError,
)
from .ports import Actor, CallContext

CONTRACT_SCHEMA = "custodium.sql-read-result/1"
RELEASE_RECEIPT_SCHEMA = "custodium.sql-release-receipt/1"
DEFAULT_READ_SCOPE = "data.sql:read"

SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
QUERY_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
COLUMN_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
PARAM_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

FORBIDDEN_SQL_ARG_KEYS = frozenset(
    {
        "sql",
        "query",
        "raw_sql",
        "statement",
        "stmt",
        "where",
        "order_by",
        "group_by",
        "having",
        "select",
        "from",
        "join",
        "table",
        "tables",
        "cte",
        "pragma",
        "attach",
    }
)

FORBIDDEN_DSN_ARG_KEYS = frozenset(
    {
        "dsn",
        "db",
        "db_path",
        "database",
        "database_url",
        "connection",
        "connection_string",
        "conn",
        "uri",
        "url",
        "sqlite_path",
        "sqlite_uri",
        "file",
        "filepath",
        "path",
        "host",
        "port",
    }
)

FORBIDDEN_IDENTITY_ARG_KEYS = frozenset(
    {
        "tenant",
        "tenant_id",
        "org_id",
        "namespace",
        "principal",
        "actor",
        "actor_id",
        "scope",
        "scopes",
    }
)

FORBIDDEN_CALLER_ARG_KEYS = (
    FORBIDDEN_SQL_ARG_KEYS | FORBIDDEN_DSN_ARG_KEYS | FORBIDDEN_IDENTITY_ARG_KEYS
)

_RESERVED_CONTROL_KEYS = frozenset({"query_name", "limit", "offset", "cursor", "columns"})

_FORBIDDEN_SQL_KEYWORDS_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|REPLACE|"
    r"BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE|EXEC|EXECUTE|EXPLAIN)\b",
    re.IGNORECASE,
)
_SELECT_STAR_RE = re.compile(r"(?:\bSELECT\s+\*|\.\*)", re.IGNORECASE)
_LIMIT_OFFSET_RE = re.compile(r"\b(LIMIT|OFFSET)\b", re.IGNORECASE)
_JOIN_RE = re.compile(r"\bJOIN\b", re.IGNORECASE)
_ORDER_BY_RE = re.compile(r"\bORDER\s+BY\b", re.IGNORECASE)

_ALLOWED_PARAM_TYPES = frozenset({"str", "int", "float", "bool", "str_or_none", "int_or_none"})


def _validate_identifier(value: object, pattern: re.Pattern[str], label: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"{label} must match {pattern.pattern!r}")
    return value


def _validate_sql_template(sql: str, kind: Literal["select", "join"]) -> str:
    if not isinstance(sql, str) or not sql.strip():
        raise ValueError("sql template must be a non-empty string")
    cleaned = sql.strip()
    if not re.match(r"^SELECT\s+", cleaned, re.IGNORECASE):
        raise ValueError("sql template must start with SELECT")
    if ";" in cleaned or "--" in cleaned or "/*" in cleaned or "*/" in cleaned:
        raise ValueError("sql template must not contain semicolons or comments")
    if _FORBIDDEN_SQL_KEYWORDS_RE.search(cleaned):
        raise ValueError("sql template contains a forbidden non-read-only keyword")
    if _SELECT_STAR_RE.search(cleaned):
        raise ValueError("sql template must not use wildcard column projections (*)")
    if ":__tenant_id" not in cleaned:
        raise ValueError("sql template must bind server-side tenant scope via :__tenant_id")
    if not _ORDER_BY_RE.search(cleaned):
        raise ValueError("sql template must include an ORDER BY clause for stable pagination")
    if _LIMIT_OFFSET_RE.search(cleaned):
        raise ValueError("sql template must not hardcode LIMIT/OFFSET; pagination is enforced by adapter")
    if kind == "join" and not _JOIN_RE.search(cleaned):
        raise ValueError("join query template must include a JOIN clause")
    return cleaned


@dataclass(frozen=True)
class SqlSourceSpec:
    """Registered read-only SQLite data source."""

    source_id: str
    db_path: Path
    schema_version: str = "1"
    snapshot_id: str | None = None

    def __post_init__(self) -> None:
        _validate_identifier(self.source_id, SOURCE_ID_RE, "source_id")
        if not isinstance(self.db_path, Path):
            object.__setattr__(self, "db_path", Path(self.db_path))
        if not isinstance(self.schema_version, str) or not self.schema_version.strip():
            raise ValueError("schema_version must be a non-empty string")
        if self.snapshot_id is not None and (
            not isinstance(self.snapshot_id, str) or not self.snapshot_id.strip()
        ):
            raise ValueError("snapshot_id must be a non-empty string when provided")

    @property
    def contract_digest(self) -> str:
        return digest(
            {
                "source_id": self.source_id,
                "schema_version": self.schema_version,
                "read_only": True,
            }
        )


@dataclass(frozen=True)
class SqlQuerySpec:
    """Registered allowlisted SQL read query or bounded JOIN template."""

    query_name: str
    source_id: str
    kind: Literal["select", "join"]
    sql: str
    allowed_columns: tuple[str, ...]
    allowed_params: Mapping[str, str]
    required_params: tuple[str, ...] = ()
    restricted_columns: tuple[str, ...] = ()
    required_scope: str | None = DEFAULT_READ_SCOPE
    join_semantics: Mapping[str, Any] | None = None
    max_rows: int = 100
    default_limit: int = 25
    max_bytes: int = 65536
    max_time_ms: int = 1000
    max_join_cardinality: int | None = None
    allow_column_subset: bool = True
    contract_version: str = "1"

    def __post_init__(self) -> None:
        _validate_identifier(self.query_name, QUERY_NAME_RE, "query_name")
        _validate_identifier(self.source_id, SOURCE_ID_RE, "source_id")
        if self.kind not in ("select", "join"):
            raise ValueError("kind must be 'select' or 'join'")
        cleaned_sql = _validate_sql_template(self.sql, self.kind)
        object.__setattr__(self, "sql", cleaned_sql)

        if not self.allowed_columns:
            raise ValueError("allowed_columns must be non-empty")
        seen_cols: set[str] = set()
        for col in self.allowed_columns:
            _validate_identifier(col, COLUMN_ID_RE, f"allowed_columns[{col!r}]")
            if col in seen_cols:
                raise ValueError(f"duplicate column in allowed_columns: {col!r}")
            seen_cols.add(col)

        restricted_set: set[str] = set()
        for col in self.restricted_columns:
            _validate_identifier(col, COLUMN_ID_RE, f"restricted_columns[{col!r}]")
            restricted_set.add(col)
        if seen_cols & restricted_set:
            raise ValueError("allowed_columns and restricted_columns must be disjoint")

        normalized_params: dict[str, str] = {}
        for pname, ptype in self.allowed_params.items():
            _validate_identifier(pname, PARAM_NAME_RE, f"allowed_params[{pname!r}]")
            if pname in FORBIDDEN_CALLER_ARG_KEYS or pname in _RESERVED_CONTROL_KEYS or pname.startswith("__"):
                raise ValueError(f"parameter name {pname!r} is reserved or forbidden")
            if ptype not in _ALLOWED_PARAM_TYPES:
                raise ValueError(f"unsupported parameter type {ptype!r} for {pname!r}")
            normalized_params[pname] = ptype
        object.__setattr__(self, "allowed_params", normalized_params)

        for req in self.required_params:
            if req not in normalized_params:
                raise ValueError(f"required_params entry {req!r} must be in allowed_params")

        if type(self.max_rows) is not int or self.max_rows < 1:
            raise ValueError("max_rows must be a positive integer")
        if type(self.default_limit) is not int or not (1 <= self.default_limit <= self.max_rows):
            raise ValueError("default_limit must be an integer between 1 and max_rows")
        if type(self.max_bytes) is not int or self.max_bytes < 64:
            raise ValueError("max_bytes must be an integer >= 64")
        if type(self.max_time_ms) is not int or self.max_time_ms < 1:
            raise ValueError("max_time_ms must be a positive integer")
        if self.kind == "join":
            if type(self.max_join_cardinality) is not int or self.max_join_cardinality < 1:
                raise ValueError("join queries must declare a positive integer max_join_cardinality")
        elif self.max_join_cardinality is not None:
            if type(self.max_join_cardinality) is not int or self.max_join_cardinality < 1:
                raise ValueError("max_join_cardinality must be a positive integer when set")

    @property
    def contract_digest(self) -> str:
        return digest(
            {
                "query_name": self.query_name,
                "source_id": self.source_id,
                "kind": self.kind,
                "sql_digest": digest(self.sql),
                "allowed_columns": list(self.allowed_columns),
                "restricted_columns": list(self.restricted_columns),
                "allowed_params": dict(self.allowed_params),
                "required_params": list(self.required_params),
                "required_scope": self.required_scope,
                "join_semantics": dict(self.join_semantics) if self.join_semantics else None,
                "limits": {
                    "max_rows": self.max_rows,
                    "default_limit": self.default_limit,
                    "max_bytes": self.max_bytes,
                    "max_time_ms": self.max_time_ms,
                    "max_join_cardinality": self.max_join_cardinality,
                },
                "contract_version": self.contract_version,
            }
        )


def _encode_cursor(offset: int, query_name: str, snapshot_digest: str) -> str:
    payload = json.dumps(
        {"o": offset, "q": query_name, "s": snapshot_digest},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _decode_cursor(token: object, expected_query: str) -> tuple[int, str]:
    if not isinstance(token, str) or not token or len(token) > 512:
        raise CustodiumError(INVALID_ARGUMENTS, "cursor must be a valid opaque pagination token")
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise CustodiumError(INVALID_ARGUMENTS, "cursor is malformed") from None
    if (
        not isinstance(data, dict)
        or set(data) != {"o", "q", "s"}
        or type(data["o"]) is not int
        or data["o"] < 0
        or data["q"] != expected_query
        or not isinstance(data["s"], str)
        or not data["s"]
    ):
        raise CustodiumError(INVALID_ARGUMENTS, "cursor does not match this query contract")
    return data["o"], data["s"]


def _coerce_param(name: str, expected_type: str, value: Any) -> Any:
    if expected_type == "str":
        if not isinstance(value, str):
            raise CustodiumError(INVALID_ARGUMENTS, f"parameter {name!r} must be a string")
        return value
    if expected_type == "str_or_none":
        if value is not None and not isinstance(value, str):
            raise CustodiumError(INVALID_ARGUMENTS, f"parameter {name!r} must be a string or null")
        return value
    if expected_type == "int":
        if type(value) is not int:
            raise CustodiumError(INVALID_ARGUMENTS, f"parameter {name!r} must be an integer")
        return value
    if expected_type == "int_or_none":
        if value is not None and type(value) is not int:
            raise CustodiumError(INVALID_ARGUMENTS, f"parameter {name!r} must be an integer or null")
        return value
    if expected_type == "float":
        if type(value) not in (int, float):
            raise CustodiumError(INVALID_ARGUMENTS, f"parameter {name!r} must be a number")
        return float(value)
    if expected_type == "bool":
        if type(value) is not bool:
            raise CustodiumError(INVALID_ARGUMENTS, f"parameter {name!r} must be a boolean")
        return 1 if value else 0
    raise CustodiumError(UPSTREAM_ERROR, f"unsupported declared parameter type for {name!r}")


def sql_result_output_schema() -> dict[str, Any]:
    """Draft 2020-12 output schema matching ``SqlReadAdapter.invoke`` responses."""
    return {
        "type": "object",
        "required": ["rows", "columns", "pagination", "snapshot", "contract", "release_receipt"],
        "additionalProperties": False,
        "properties": {
            "rows": {
                "type": "array",
                "items": {"type": "object"},
            },
            "columns": {
                "type": "array",
                "items": {"type": "string"},
            },
            "pagination": {
                "type": "object",
                "required": ["limit", "offset", "returned_rows", "has_more", "next_offset", "next_cursor"],
                "additionalProperties": False,
                "properties": {
                    "limit": {"type": "integer", "minimum": 1},
                    "offset": {"type": "integer", "minimum": 0},
                    "returned_rows": {"type": "integer", "minimum": 0},
                    "has_more": {"type": "boolean"},
                    "next_offset": {"type": ["integer", "null"]},
                    "next_cursor": {"type": ["string", "null"]},
                },
            },
            "snapshot": {
                "type": "object",
                "required": [
                    "source_id",
                    "schema_version",
                    "snapshot_id",
                    "snapshot_digest",
                    "sqlite_schema_version",
                    "sqlite_data_version",
                    "read_only",
                ],
                "additionalProperties": False,
                "properties": {
                    "source_id": {"type": "string"},
                    "schema_version": {"type": "string"},
                    "snapshot_id": {"type": "string"},
                    "snapshot_digest": {"type": "string"},
                    "sqlite_schema_version": {"type": "integer"},
                    "sqlite_data_version": {"type": "integer"},
                    "read_only": {"const": True},
                },
            },
            "contract": {
                "type": "object",
                "required": [
                    "contract_schema",
                    "query_name",
                    "query_kind",
                    "query_contract_digest",
                    "source_id",
                    "source_contract_digest",
                    "allowed_columns",
                    "projected_columns",
                    "join_semantics",
                    "limits",
                ],
                "additionalProperties": False,
                "properties": {
                    "contract_schema": {"const": CONTRACT_SCHEMA},
                    "query_name": {"type": "string"},
                    "query_kind": {"enum": ["select", "join"]},
                    "query_contract_digest": {"type": "string"},
                    "source_id": {"type": "string"},
                    "source_contract_digest": {"type": "string"},
                    "allowed_columns": {"type": "array", "items": {"type": "string"}},
                    "projected_columns": {"type": "array", "items": {"type": "string"}},
                    "join_semantics": {"type": ["object", "null"]},
                    "limits": {
                        "type": "object",
                        "required": ["max_rows", "max_bytes", "max_time_ms", "max_join_cardinality"],
                        "additionalProperties": False,
                        "properties": {
                            "max_rows": {"type": "integer", "minimum": 1},
                            "max_bytes": {"type": "integer", "minimum": 64},
                            "max_time_ms": {"type": "integer", "minimum": 1},
                            "max_join_cardinality": {"type": ["integer", "null"]},
                        },
                    },
                },
            },
            "release_receipt": {
                "type": "object",
                "required": [
                    "receipt_schema",
                    "invocation_id",
                    "call_key",
                    "principal",
                    "tenant_scope_digest",
                    "query_name",
                    "query_contract_digest",
                    "source_contract_digest",
                    "snapshot_digest",
                    "result_digest",
                    "row_count",
                    "payload_bytes",
                    "read_only_enforced",
                ],
                "additionalProperties": False,
                "properties": {
                    "receipt_schema": {"const": RELEASE_RECEIPT_SCHEMA},
                    "invocation_id": {"type": "string"},
                    "call_key": {"type": "string"},
                    "principal": {"type": "string"},
                    "tenant_scope_digest": {"type": "string"},
                    "query_name": {"type": "string"},
                    "query_contract_digest": {"type": "string"},
                    "source_contract_digest": {"type": "string"},
                    "snapshot_digest": {"type": "string"},
                    "result_digest": {"type": "string"},
                    "row_count": {"type": "integer", "minimum": 0},
                    "payload_bytes": {"type": "integer", "minimum": 0},
                    "read_only_enforced": {"const": True},
                },
            },
        },
    }


class SqlReadAdapter:
    """Governed read-only SQLite adapter implementing the Custodium ``Adapter`` protocol."""

    def __init__(
        self,
        sources: Mapping[str, SqlSourceSpec],
        queries: Mapping[str, SqlQuerySpec],
        *,
        require_verified_auth: bool = True,
        default_tenant_attr: str = "tenant_id",
        progress_steps: int = 1000,
    ) -> None:
        self._sources: dict[str, SqlSourceSpec] = {}
        for sid, spec in sources.items():
            if not isinstance(spec, SqlSourceSpec) or spec.source_id != sid:
                raise ValueError(f"source registry key {sid!r} must match SqlSourceSpec.source_id")
            self._sources[sid] = spec

        self._queries: dict[str, SqlQuerySpec] = {}
        for qname, qspec in queries.items():
            if not isinstance(qspec, SqlQuerySpec) or qspec.query_name != qname:
                raise ValueError(f"query registry key {qname!r} must match SqlQuerySpec.query_name")
            if qspec.source_id not in self._sources:
                raise ValueError(f"query {qname!r} references unregistered source_id {qspec.source_id!r}")
            self._queries[qname] = qspec

        self._require_verified_auth = bool(require_verified_auth)
        self._default_tenant_attr = default_tenant_attr
        self._progress_steps = max(1, int(progress_steps))
        self._lock = threading.Lock()
        self._db_executions = 0

    @property
    def db_executions(self) -> int:
        """Number of times a SQLite connection was opened and executed."""
        with self._lock:
            return self._db_executions

    def reset_db_executions(self) -> None:
        with self._lock:
            self._db_executions = 0

    def _monotonic(self) -> float:
        return time.monotonic()

    def _after_begin_hook(self, resolved_path: Path) -> None:
        """Internal hook invoked after BEGIN and metadata reads (used by concurrency tests)."""
        return None

    def _optional_file_fingerprint(
        self, path: Path, *, header_bytes: int | None = None
    ) -> dict[str, Any]:
        try:
            with path.open("rb") as fh:
                st_size = os.fstat(fh.fileno()).st_size
                h = hashlib.sha256()
                if header_bytes is None:
                    actual_size = 0
                    for chunk in iter(lambda: fh.read(65536), b""):
                        h.update(chunk)
                        actual_size += len(chunk)
                    st_size = actual_size
                else:
                    remaining = header_bytes
                    while remaining > 0:
                        chunk = fh.read(min(65536, remaining))
                        if not chunk:
                            break
                        h.update(chunk)
                        remaining -= len(chunk)
        except FileNotFoundError:
            return {"present": False, "size": 0, "sha256": None}
        return {"present": True, "size": st_size, "sha256": h.hexdigest()}

    def _snapshot_file_fingerprint(self, resolved_path: Path) -> dict[str, Any]:
        main_fp = self._optional_file_fingerprint(resolved_path)
        if not main_fp["present"]:
            raise CustodiumError(UNAVAILABLE, f"SQL source file {resolved_path.name!r} is unavailable")
        wal_fp = self._optional_file_fingerprint(Path(f"{resolved_path}-wal"))
        # Hash only the first 96 bytes of -shm (WAL-index header copies 1 & 2: mxFrame,
        # nPage, aFrameCksum, aSalt, aCksum), excluding bytes 96+ where SQLite updates
        # per-reader aReadMark slots during read-only queries.
        shm_fp = self._optional_file_fingerprint(Path(f"{resolved_path}-shm"), header_bytes=96)
        return {
            "main": main_fp,
            "wal": wal_fp,
            "shm_header": shm_fp,
        }

    def _reject_forbidden_args(self, args: dict[str, Any]) -> None:
        if not isinstance(args, dict):
            raise CustodiumError(INVALID_ARGUMENTS, "SQL read arguments must be an object")
        for key in args:
            if not isinstance(key, str):
                raise CustodiumError(INVALID_ARGUMENTS, "argument keys must be strings")
            folded = key.strip().lower()
            if key.startswith("__"):
                raise CustodiumError(
                    INVALID_ARGUMENTS,
                    f"reserved internal parameter {key!r} is not accepted from caller",
                    rejected_key=key,
                )
            if folded in FORBIDDEN_SQL_ARG_KEYS:
                raise CustodiumError(
                    INVALID_ARGUMENTS,
                    f"caller-supplied SQL argument {key!r} is strictly prohibited",
                    rejected_key=key,
                    reason="caller_sql_forbidden",
                )
            if folded in FORBIDDEN_DSN_ARG_KEYS:
                raise CustodiumError(
                    INVALID_ARGUMENTS,
                    f"caller-supplied DSN/source argument {key!r} is strictly prohibited",
                    rejected_key=key,
                    reason="caller_dsn_forbidden",
                )
            if folded in FORBIDDEN_IDENTITY_ARG_KEYS:
                raise CustodiumError(
                    INVALID_ARGUMENTS,
                    f"caller-supplied identity/tenant override {key!r} is strictly prohibited",
                    rejected_key=key,
                    reason="caller_tenant_override_forbidden",
                )

    def _resolve_query_spec(self, cfg: dict[str, Any], args: dict[str, Any]) -> SqlQuerySpec:
        fixed_query = cfg.get("query_name")
        allowed_queries = cfg.get("allowed_queries")
        if fixed_query is not None:
            if not isinstance(fixed_query, str) or not QUERY_NAME_RE.fullmatch(fixed_query):
                raise CustodiumError(UPSTREAM_ERROR, "operation config has invalid query_name")
            if "query_name" in args and args["query_name"] != fixed_query:
                raise CustodiumError(
                    INVALID_ARGUMENTS,
                    "query_name does not match the registered operation query",
                    rejected_key="query_name",
                )
            qname = fixed_query
        elif isinstance(allowed_queries, list) and allowed_queries:
            if "query_name" not in args or not isinstance(args["query_name"], str):
                raise CustodiumError(INVALID_ARGUMENTS, "query_name must be an allowlisted query identifier")
            qname = args["query_name"]
            if not QUERY_NAME_RE.fullmatch(qname) or qname not in allowed_queries:
                raise CustodiumError(
                    INVALID_ARGUMENTS,
                    f"query_name {qname!r} is not in the operation allowlist",
                    rejected_key="query_name",
                )
        else:
            raise CustodiumError(UPSTREAM_ERROR, "operation config must declare query_name or allowed_queries")

        spec = self._queries.get(qname)
        if spec is None:
            raise CustodiumError(
                INVALID_ARGUMENTS,
                f"query_name {qname!r} is not registered on this SQL read adapter",
                rejected_key="query_name",
            )

        cfg_source = cfg.get("source_id")
        if cfg_source is not None and cfg_source != spec.source_id:
            raise CustodiumError(UPSTREAM_ERROR, "operation config source_id disagrees with registered query")
        return spec

    def _verify_identity_and_tenant(
        self,
        actor: Actor,
        spec: SqlQuerySpec,
        cfg: dict[str, Any],
    ) -> str:
        if not isinstance(actor, Actor) or not actor.actor_id or not actor.namespace:
            raise CustodiumError(AUTHZ_DENIED, "a verified caller actor is required")
        if actor.expires_at is not None and catalog_now() >= actor.expires_at:
            raise CustodiumError(AUTHZ_DENIED, "caller identity has expired")

        attrs = getattr(actor, "attributes", None)
        if not isinstance(attrs, Mapping):
            attrs = {}

        require_verified = cfg.get("require_verified_auth", self._require_verified_auth)
        if require_verified and not attrs.get("_auth_binding_digest"):
            raise CustodiumError(AUTHZ_DENIED, "caller identity lacks a verified auth binding")

        required_scope = cfg.get("required_scope", spec.required_scope)
        if required_scope is not None:
            scopes = attrs.get("_auth_scopes", ())
            if not isinstance(scopes, (tuple, list, set, frozenset)) or required_scope not in scopes:
                raise CustodiumError(
                    AUTHZ_DENIED,
                    f"caller lacks required read-only scope {required_scope!r}",
                    required_scope=required_scope,
                )

        tenant_attr = cfg.get("tenant_attr", self._default_tenant_attr)
        if tenant_attr == "__namespace__":
            tenant_id = actor.namespace
        else:
            tenant_id = attrs.get(tenant_attr)
        if not isinstance(tenant_id, str) or not tenant_id.strip() or len(tenant_id) > 128:
            raise CustodiumError(AUTHZ_DENIED, "verified caller lacks a bound tenant scope")
        return tenant_id.strip()

    def _resolve_columns(self, spec: SqlQuerySpec, args: dict[str, Any]) -> tuple[str, ...]:
        if "columns" not in args or args["columns"] is None:
            return spec.allowed_columns
        if not spec.allow_column_subset:
            raise CustodiumError(INVALID_ARGUMENTS, "column subsetting is not permitted for this query")
        requested = args["columns"]
        if not isinstance(requested, list) or not requested:
            raise CustodiumError(INVALID_ARGUMENTS, "columns must be a non-empty list of allowlisted column names")
        selected: list[str] = []
        seen: set[str] = set()
        allowed_set = set(spec.allowed_columns)
        for col in requested:
            if not isinstance(col, str) or not COLUMN_ID_RE.fullmatch(col):
                raise CustodiumError(INVALID_ARGUMENTS, f"invalid column identifier {col!r}")
            if col not in allowed_set:
                raise CustodiumError(
                    AUTHZ_DENIED,
                    f"column {col!r} is not permitted for query {spec.query_name!r}",
                    column=col,
                    query_name=spec.query_name,
                )
            if col in seen:
                raise CustodiumError(INVALID_ARGUMENTS, f"duplicate column {col!r} in projection")
            seen.add(col)
            selected.append(col)
        return tuple(selected)

    def _tighten_limit(self, spec_val: int, cfg: dict[str, Any], key: str, minimum: int = 1) -> int:
        if key not in cfg or cfg[key] is None:
            return spec_val
        val = cfg[key]
        if type(val) is not int or val < minimum:
            raise CustodiumError(UPSTREAM_ERROR, f"operation config {key} must be an integer >= {minimum}")
        return min(spec_val, val)

    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any:
        ex = operation.get("exec") or {}
        if ex.get("risk_class") != "read" or ex.get("idempotency") != "read_only":
            raise CustodiumError(UPSTREAM_ERROR, "SqlReadAdapter executes read / read_only operations only")
        cfg = ((ex.get("adapter") or {}).get("config")) or {}
        if not isinstance(cfg, dict):
            raise CustodiumError(UPSTREAM_ERROR, "operation adapter config must be an object")

        # 1. Fail closed on forbidden SQL / DSN / tenant override arguments (zero DB execution).
        self._reject_forbidden_args(args)

        # 2. Resolve allowlisted query spec (zero DB execution on unknown query).
        spec = self._resolve_query_spec(cfg, args)

        # 3. Reject any unknown argument key outside allowed_params + control keys (zero DB execution).
        permitted_keys = set(spec.allowed_params) | _RESERVED_CONTROL_KEYS
        unknown = sorted(set(args) - permitted_keys)
        if unknown:
            raise CustodiumError(
                INVALID_ARGUMENTS,
                f"unrecognized arguments for query {spec.query_name!r}: {', '.join(unknown)}",
                unknown_keys=unknown,
            )

        # 4. Verify current read-only scoped identity & derive server-side tenant scope (zero DB execution).
        tenant_id = self._verify_identity_and_tenant(ctx.actor, spec, cfg)

        # 5. Validate requested column projection (denies restricted/unknown columns, zero DB execution).
        selected_columns = self._resolve_columns(spec, args)

        # 6. Resolve effective limits (operation config may only tighten, never loosen).
        max_rows = self._tighten_limit(spec.max_rows, cfg, "max_rows", minimum=1)
        max_bytes = self._tighten_limit(spec.max_bytes, cfg, "max_bytes", minimum=64)
        max_time_ms = self._tighten_limit(spec.max_time_ms, cfg, "max_time_ms", minimum=1)
        max_join_cardinality: int | None = spec.max_join_cardinality
        if cfg.get("max_join_cardinality") is not None:
            if max_join_cardinality is None:
                cval = cfg["max_join_cardinality"]
                if type(cval) is not int or cval < 1:
                    raise CustodiumError(UPSTREAM_ERROR, "max_join_cardinality must be a positive integer")
                max_join_cardinality = cval
            else:
                max_join_cardinality = self._tighten_limit(
                    max_join_cardinality, cfg, "max_join_cardinality", minimum=1
                )

        # 7. Validate pagination arguments (limit + offset OR cursor).
        if "limit" in args and args["limit"] is not None:
            limit = args["limit"]
            if type(limit) is not int or limit < 1:
                raise CustodiumError(INVALID_ARGUMENTS, "limit must be a positive integer")
            if limit > max_rows:
                raise CustodiumError(
                    BUDGET_EXCEEDED,
                    f"requested limit {limit} exceeds maximum allowed rows {max_rows}",
                    limit_kind="rows",
                    max_rows=max_rows,
                    requested_limit=limit,
                )
        else:
            limit = min(spec.default_limit, max_rows)

        has_offset = "offset" in args and args["offset"] is not None
        has_cursor = "cursor" in args and args["cursor"] is not None
        if has_offset and has_cursor:
            raise CustodiumError(INVALID_ARGUMENTS, "specify either offset or cursor, not both")

        cursor_snapshot: str | None = None
        if has_cursor:
            offset, cursor_snapshot = _decode_cursor(args["cursor"], spec.query_name)
        elif has_offset:
            offset = args["offset"]
            if type(offset) is not int or offset < 0:
                raise CustodiumError(INVALID_ARGUMENTS, "offset must be a non-negative integer")
        else:
            offset = 0

        # 8. Validate and coerce declared query parameters.
        sql_params: dict[str, Any] = {"__tenant_id": tenant_id}
        for pname, ptype in spec.allowed_params.items():
            if pname in args:
                sql_params[pname] = _coerce_param(pname, ptype, args[pname])
            elif pname in spec.required_params:
                raise CustodiumError(
                    INVALID_ARGUMENTS,
                    f"required parameter {pname!r} is missing",
                    missing=[pname],
                )
            else:
                sql_params[pname] = None

        # 9. Resolve registered read-only SQLite source.
        source = self._sources.get(spec.source_id)
        if source is None:
            raise CustodiumError(UNAVAILABLE, f"registered SQL source {spec.source_id!r} is unavailable")
        resolved_path = source.db_path.resolve()
        if not resolved_path.is_file():
            raise CustodiumError(UNAVAILABLE, f"SQL source file for {source.source_id!r} does not exist")

        # 10. Open SQLite strictly read-only (mode=ro + PRAGMA query_only=ON) and enforce time/cardinality/byte bounds.
        uri = f"file:{quote(str(resolved_path), safe='/')}?mode=ro"

        deadline = self._monotonic() + (max_time_ms / 1000.0)
        timed_out = False

        def _check_deadline() -> None:
            if timed_out or self._monotonic() >= deadline:
                raise CustodiumError(
                    BUDGET_EXCEEDED,
                    f"query exceeded time limit of {max_time_ms} ms",
                    limit_kind="time_ms",
                    max_time_ms=max_time_ms,
                )

        def _progress() -> int:
            nonlocal timed_out
            if self._monotonic() >= deadline:
                timed_out = True
                return 1
            return 0

        with self._lock:
            self._db_executions += 1

        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=max(0.05, max_time_ms / 1000.0))
            conn.execute("PRAGMA query_only = ON")
            qo = conn.execute("PRAGMA query_only").fetchone()
            if not qo or int(qo[0]) != 1:
                raise CustodiumError(UNAVAILABLE, "failed to enforce SQLite read-only mode")
            # Warm WAL-index (-shm) initialization in autocommit mode before capturing fp_before,
            # while still keeping fp_before strictly BEFORE BEGIN so the read transaction cannot
            # acquire an older snapshot than fp_before (C154 Residual A).
            conn.execute("PRAGMA journal_mode").fetchone()

            fp_before = self._snapshot_file_fingerprint(resolved_path)
            _check_deadline()

            conn.execute("BEGIN")

            sqlite_schema_version = int(conn.execute("PRAGMA schema_version").fetchone()[0])
            sqlite_data_version = int(conn.execute("PRAGMA data_version").fetchone()[0])
            sqlite_journal_mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
            sqlite_page_count = int(conn.execute("PRAGMA page_count").fetchone()[0])
            sqlite_freelist_count = int(conn.execute("PRAGMA freelist_count").fetchone()[0])
            self._after_begin_hook(resolved_path)

            snapshot_digest = digest(
                {
                    "source_id": source.source_id,
                    "schema_version": source.schema_version,
                    "sqlite_schema_version": sqlite_schema_version,
                    "sqlite_data_version": sqlite_data_version,
                    "sqlite_journal_mode": sqlite_journal_mode,
                    "sqlite_page_count": sqlite_page_count,
                    "sqlite_freelist_count": sqlite_freelist_count,
                    "file_sha256": fp_before["main"]["sha256"],
                    "file_size": fp_before["main"]["size"],
                    "wal": fp_before["wal"],
                    "shm_header": fp_before["shm_header"],
                }
            )
            snapshot_id = source.snapshot_id or f"{source.source_id}:v{source.schema_version}:{snapshot_digest[:16]}"

            if cursor_snapshot is not None and cursor_snapshot != snapshot_digest:
                raise CustodiumError(
                    INVALID_ARGUMENTS,
                    "pagination cursor does not match the current source snapshot",
                    reason="snapshot_mismatch",
                )

            conn.set_progress_handler(_progress, self._progress_steps)

            # Enforce join cardinality limit before materializing paginated rows.
            if max_join_cardinality is not None:
                card_sql = f"SELECT COUNT(*) FROM (SELECT 1 FROM ({spec.sql}) LIMIT :__cardinality_cap_plus_one)"
                card_params = {**sql_params, "__cardinality_cap_plus_one": max_join_cardinality + 1}
                observed_count = int(conn.execute(card_sql, card_params).fetchone()[0])
                if observed_count > max_join_cardinality:
                    raise CustodiumError(
                        BUDGET_EXCEEDED,
                        f"join cardinality exceeds maximum allowed {max_join_cardinality}",
                        limit_kind="join_cardinality",
                        max_join_cardinality=max_join_cardinality,
                        observed_exceeds=max_join_cardinality,
                    )

            paginated_sql = f"{spec.sql}\nLIMIT :__limit_plus_one OFFSET :__offset"
            page_params = {
                **sql_params,
                "__limit_plus_one": limit + 1,
                "__offset": offset,
            }
            cur = conn.execute(paginated_sql, page_params)
            raw_cols = [desc[0] for desc in (cur.description or ())]
            raw_rows = cur.fetchall()
            conn.execute("COMMIT")
            _check_deadline()

            fp_after = self._snapshot_file_fingerprint(resolved_path)
            _check_deadline()
            if fp_after != fp_before:
                raise CustodiumError(
                    INVALID_ARGUMENTS,
                    "source snapshot changed during query execution",
                    reason="snapshot_mismatch",
                )
        except CustodiumError:
            raise
        except sqlite3.OperationalError as exc:
            if timed_out or "interrupted" in str(exc).lower():
                raise CustodiumError(
                    BUDGET_EXCEEDED,
                    f"query exceeded time limit of {max_time_ms} ms",
                    limit_kind="time_ms",
                    max_time_ms=max_time_ms,
                ) from None
            raise CustodiumError(UPSTREAM_ERROR, f"SQLite read error: {type(exc).__name__}") from None
        except sqlite3.Error as exc:
            raise CustodiumError(UPSTREAM_ERROR, f"SQLite read error: {type(exc).__name__}") from None
        finally:
            if conn is not None:
                try:
                    conn.set_progress_handler(None, 0)
                except sqlite3.Error:
                    pass
                conn.close()

        # Verify returned columns strictly belong to allowlisted columns and never restricted columns.
        allowed_set = set(spec.allowed_columns)
        restricted_set = set(spec.restricted_columns)
        if any(c in restricted_set or c not in allowed_set for c in raw_cols):
            raise CustodiumError(
                AUTHZ_DENIED,
                "query output included a non-allowlisted or restricted column; result discarded",
            )
        col_index = {c: idx for idx, c in enumerate(raw_cols)}
        if any(c not in col_index for c in selected_columns):
            raise CustodiumError(UPSTREAM_ERROR, "query did not produce all declared projection columns")

        has_more = len(raw_rows) > limit
        page_rows = raw_rows[:limit]
        projected_rows = [
            {col: row[col_index[col]] for col in selected_columns}
            for row in page_rows
        ]

        encoded_rows = json.dumps(
            projected_rows,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        payload_bytes = len(encoded_rows)
        if payload_bytes > max_bytes:
            raise CustodiumError(
                BUDGET_EXCEEDED,
                f"query result payload ({payload_bytes} bytes) exceeds byte budget ({max_bytes} bytes)",
                limit_kind="bytes",
                max_bytes=max_bytes,
                observed_bytes=payload_bytes,
            )

        next_offset = offset + len(projected_rows) if has_more else None
        next_cursor = (
            _encode_cursor(next_offset, spec.query_name, snapshot_digest)
            if next_offset is not None
            else None
        )

        return {
            "rows": projected_rows,
            "columns": list(selected_columns),
            "pagination": {
                "limit": limit,
                "offset": offset,
                "returned_rows": len(projected_rows),
                "has_more": has_more,
                "next_offset": next_offset,
                "next_cursor": next_cursor,
            },
            "snapshot": {
                "source_id": source.source_id,
                "schema_version": source.schema_version,
                "snapshot_id": snapshot_id,
                "snapshot_digest": snapshot_digest,
                "sqlite_schema_version": sqlite_schema_version,
                "sqlite_data_version": sqlite_data_version,
                "read_only": True,
            },
            "contract": {
                "contract_schema": CONTRACT_SCHEMA,
                "query_name": spec.query_name,
                "query_kind": spec.kind,
                "query_contract_digest": spec.contract_digest,
                "source_id": source.source_id,
                "source_contract_digest": source.contract_digest,
                "allowed_columns": list(spec.allowed_columns),
                "projected_columns": list(selected_columns),
                "join_semantics": dict(spec.join_semantics) if spec.join_semantics else None,
                "limits": {
                    "max_rows": max_rows,
                    "max_bytes": max_bytes,
                    "max_time_ms": max_time_ms,
                    "max_join_cardinality": max_join_cardinality,
                },
            },
            "release_receipt": {
                "receipt_schema": RELEASE_RECEIPT_SCHEMA,
                "invocation_id": ctx.invocation_id,
                "call_key": ctx.call_key,
                "principal": ctx.actor.principal,
                "tenant_scope_digest": digest(tenant_id),
                "query_name": spec.query_name,
                "query_contract_digest": spec.contract_digest,
                "source_contract_digest": source.contract_digest,
                "snapshot_digest": snapshot_digest,
                "result_digest": digest(projected_rows),
                "row_count": len(projected_rows),
                "payload_bytes": payload_bytes,
                "read_only_enforced": True,
            },
        }

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)
