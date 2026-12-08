"""OBS-01 central PostgreSQL ingest, producer authentication, scoped roles, and invariant verifier (C132/C282).

Provides an independently verifiable PostgreSQL central store for OBS-01 export batches:
- Least-privilege roles: admin (schema/enrollment/backup), ingestor (SELECT/INSERT only on export/fact/membership
  tables; SELECT only on obs_producers/obs_schema_meta; no UPDATE/DELETE/TRUNCATE/DDL), reader (SELECT only on
  export/fact/membership/meta; no access to obs_producers token hashes).
- Bound producer authentication: bearer token SHA-256 matched against active obs_producers row, bound to
  payload['producer_id'] and allowed_streams before any write.
- Concurrent overlap & lost-ACK convergence: deterministic transaction-scoped advisory locking per
  (producer_id, stream, incarnation, projection_version) so equal concurrent overlaps converge without
  double-counting, unequal concurrent overlaps roll back the conflicting batch atomically, and lost-ACK
  replays return duplicate_converged bound to exact committed memberships and strict six-field receipt_json.
- Independent read-only invariant verifier: validates every export, receipt_json, membership ordering/scope,
  manifest_digest, fact_digest, and optional retained authenticated spools without requiring any legacy table.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from pathlib import Path
from typing import Any, Iterable

from .obs_export import (
    IngestConflictError,
    canonical_json,
    compute_export_id,
    compute_manifest_digest,
    sha256_text,
    validate_export_envelope,
    verify_spool_file,
)


DEFAULT_STATEMENT_TIMEOUT_MS = 8000
DEFAULT_LOCK_TIMEOUT_MS = 2000


class ProducerAuthError(Exception):
    """Raised when a central OBS-01 ingest caller fails token, producer-binding, or stream authorization."""


class IngestTimeoutError(TimeoutError):
    """Raised when PostgreSQL aborts an ingest transaction due to lock_timeout (55P03) or statement_timeout (57014)."""


class InvariantViolationError(Exception):
    """Raised when verify_central_invariants detects a receipt, membership, digest, or spool violation."""


def _import_psycopg():
    try:
        import psycopg
        from psycopg import sql
        from psycopg.rows import dict_row
    except ImportError as exc:  # pragma: no cover - exercised only without optional postgres extra
        raise RuntimeError(
            "psycopg>=3.2 is required for PostgreSQL central OBS-01 ingest (install extra 'postgres')"
        ) from exc
    return psycopg, sql, dict_row


def _advisory_lock_key(producer_id: str, stream: str, incarnation: str, projection_version: str) -> tuple[int, int]:
    """Derive two signed 32-bit integers for pg_advisory_xact_lock(int4, int4)."""
    digest = hashlib.sha256(
        canonical_json(["obs-ns", producer_id, stream, incarnation, projection_version]).encode("utf-8")
    ).digest()
    k1 = int.from_bytes(digest[0:4], "big", signed=True)
    k2 = int.from_bytes(digest[4:8], "big", signed=True)
    return k1, k2


def _producer_auth_lock_key(producer_id: str) -> tuple[int, int]:
    """Derive two signed 32-bit integers to linearize producer auth checks with revoke/rotation."""
    digest = hashlib.sha256(canonical_json(["obs-auth", producer_id]).encode("utf-8")).digest()
    k1 = int.from_bytes(digest[0:4], "big", signed=True)
    k2 = int.from_bytes(digest[4:8], "big", signed=True)
    return k1, k2


def _verify_persisted_envelope_match(erow: dict[str, Any], envelope: dict[str, Any]) -> None:
    """Compare ALL persisted semantic envelope fields against an obs_exports row (C260/C133)."""
    checks = (
        ("export_id", str(erow["export_id"]), str(envelope["export_id"])),
        ("producer_id", str(erow["producer_id"]), str(envelope["producer_id"])),
        ("incarnation", str(erow["incarnation"]), str(envelope["incarnation"])),
        ("reader_revision", str(erow["reader_revision"]), str(envelope["reader_revision"])),
        ("since", int(erow["since_seq"]), int(envelope["since"])),
        ("cutoff_h", int(erow["cutoff_h"]), int(envelope["cutoff_h"])),
        ("count", int(erow["fact_count"]), int(envelope["count"])),
        ("manifest_digest", str(erow["manifest_digest"]), str(envelope["manifest_digest"])),
        ("content_digest", str(erow["content_digest"]), str(envelope["content_digest"])),
        ("prefix_status", str(erow["prefix_status"]), str(envelope["prefix_status"])),
    )
    for field, stored, expected in checks:
        if stored != expected:
            raise IngestConflictError(
                f"persisted_envelope_mismatch: export_id={erow['export_id']} "
                f"{field}={stored!r} != {expected!r}"
            )


def _validate_persisted_receipt_row(row: dict[str, Any]) -> None:
    raw = str(row["receipt_json"])
    try:
        rec = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise IngestConflictError(f"invalid_receipt_json: export_id={row['export_id']}: {exc}") from None
    if not isinstance(rec, dict):
        raise IngestConflictError(f"invalid_receipt_json: export_id={row['export_id']} not a mapping")
    checks: dict[str, Any] = {
        "export_id": str(row["export_id"]),
        "content_digest": str(row["content_digest"]),
        "manifest_digest": str(row["manifest_digest"]),
        "cutoff_h": int(row["cutoff_h"]),
        "count": int(row["fact_count"]),
        "incarnation": str(row["incarnation"]),
    }
    for key, expected in checks.items():
        if key not in rec:
            raise IngestConflictError(
                f"receipt_missing_field: export_id={row['export_id']} missing {key!r}"
            )
        actual = rec[key]
        if type(actual) is not type(expected) or actual != expected:
            raise IngestConflictError(
                f"receipt_field_mismatch: export_id={row['export_id']} receipt_json.{key}={actual!r} != {expected!r}"
            )


def provision_central_schema(
    admin_dsn: str,
    *,
    ingestor_role: str | None = None,
    reader_role: str | None = None,
) -> None:
    """Create central PostgreSQL OBS-01 tables and apply least-privilege role grants."""
    psycopg, sql, _ = _import_psycopg()
    with psycopg.connect(admin_dsn, autocommit=False) as con:
        with con.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS obs_schema_meta (
                  key TEXT PRIMARY KEY,
                  value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS obs_producers (
                  producer_id TEXT PRIMARY KEY,
                  token_sha256 TEXT NOT NULL UNIQUE,
                  allowed_streams TEXT[] NOT NULL,
                  revoked_at TIMESTAMPTZ,
                  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                CREATE TABLE IF NOT EXISTS obs_exports (
                  export_id TEXT PRIMARY KEY,
                  producer_id TEXT NOT NULL REFERENCES obs_producers(producer_id),
                  incarnation TEXT NOT NULL,
                  reader_revision TEXT NOT NULL,
                  since_seq BIGINT NOT NULL CHECK (since_seq >= 0),
                  cutoff_h BIGINT NOT NULL CHECK (cutoff_h >= since_seq),
                  fact_count INTEGER NOT NULL CHECK (fact_count >= 0),
                  manifest_digest TEXT NOT NULL,
                  content_digest TEXT NOT NULL,
                  prefix_status TEXT NOT NULL,
                  receipt_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS obs_canonical_facts (
                  producer_id TEXT NOT NULL,
                  stream TEXT NOT NULL,
                  incarnation TEXT NOT NULL,
                  projection_version TEXT NOT NULL,
                  seq BIGINT NOT NULL,
                  invocation_id TEXT NOT NULL,
                  kind TEXT NOT NULL,
                  fact_digest TEXT NOT NULL,
                  fact_json TEXT NOT NULL,
                  PRIMARY KEY (producer_id, stream, incarnation, projection_version, seq)
                );
                CREATE TABLE IF NOT EXISTS obs_export_memberships (
                  export_id TEXT NOT NULL REFERENCES obs_exports(export_id),
                  member_order INTEGER NOT NULL CHECK (member_order >= 0),
                  producer_id TEXT NOT NULL,
                  stream TEXT NOT NULL,
                  incarnation TEXT NOT NULL,
                  projection_version TEXT NOT NULL,
                  seq BIGINT NOT NULL,
                  PRIMARY KEY (export_id, seq),
                  UNIQUE (export_id, member_order),
                  FOREIGN KEY (producer_id, stream, incarnation, projection_version, seq)
                    REFERENCES obs_canonical_facts(producer_id, stream, incarnation, projection_version, seq)
                );
                INSERT INTO obs_schema_meta (key, value)
                VALUES ('schema_version', '2-pg')
                ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
                """
            )
            all_tables = (
                "obs_schema_meta",
                "obs_producers",
                "obs_exports",
                "obs_canonical_facts",
                "obs_export_memberships",
            )
            for tbl in all_tables:
                cur.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM PUBLIC").format(sql.Identifier(tbl)))

            if ingestor_role:
                role_id = sql.Identifier(ingestor_role)
                for tbl in all_tables:
                    cur.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM {}").format(sql.Identifier(tbl), role_id))
                for tbl in ("obs_exports", "obs_canonical_facts", "obs_export_memberships"):
                    cur.execute(
                        sql.SQL("GRANT SELECT, INSERT ON TABLE {} TO {}").format(sql.Identifier(tbl), role_id)
                    )
                for tbl in ("obs_producers", "obs_schema_meta"):
                    cur.execute(sql.SQL("GRANT SELECT ON TABLE {} TO {}").format(sql.Identifier(tbl), role_id))

            if reader_role:
                role_id = sql.Identifier(reader_role)
                for tbl in all_tables:
                    cur.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM {}").format(sql.Identifier(tbl), role_id))
                for tbl in ("obs_exports", "obs_canonical_facts", "obs_export_memberships", "obs_schema_meta"):
                    cur.execute(sql.SQL("GRANT SELECT ON TABLE {} TO {}").format(sql.Identifier(tbl), role_id))
        con.commit()


def enroll_producer(
    admin_dsn: str,
    producer_id: str,
    *,
    token: str | None = None,
    allowed_streams: Iterable[str] = ("invocations",),
) -> str:
    """Enroll an active producer with a SHA-256 hashed bearer token; returns the plaintext token once."""
    if type(producer_id) is not str or not producer_id:
        raise ValueError("producer_id must be a non-empty string")
    streams = list(allowed_streams)
    if not streams or any(type(s) is not str or not s for s in streams):
        raise ValueError("allowed_streams must contain non-empty strings")
    raw_token = token if token is not None else secrets.token_urlsafe(32)
    if type(raw_token) is not str or not raw_token:
        raise ValueError("token must be a non-empty string")
    token_hash = sha256_text(raw_token)

    psycopg, _, _ = _import_psycopg()
    auth_k1, auth_k2 = _producer_auth_lock_key(producer_id)
    with psycopg.connect(admin_dsn, autocommit=False) as con:
        with con.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s, %s)", (auth_k1, auth_k2))
            cur.execute(
                """
                INSERT INTO obs_producers (producer_id, token_sha256, allowed_streams, revoked_at)
                VALUES (%s, %s, %s, NULL)
                ON CONFLICT (producer_id) DO UPDATE
                  SET token_sha256 = EXCLUDED.token_sha256,
                      allowed_streams = EXCLUDED.allowed_streams,
                      revoked_at = NULL
                """,
                (producer_id, token_hash, streams),
            )
        con.commit()
    return raw_token


def revoke_producer(admin_dsn: str, producer_id: str) -> None:
    """Revoke an enrolled producer without deleting historical export receipts, linearized with ingest."""
    psycopg, _, _ = _import_psycopg()
    auth_k1, auth_k2 = _producer_auth_lock_key(producer_id)
    with psycopg.connect(admin_dsn, autocommit=False) as con:
        with con.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s, %s)", (auth_k1, auth_k2))
            cur.execute(
                "UPDATE obs_producers SET revoked_at = NOW() WHERE producer_id = %s",
                (producer_id,),
            )
        con.commit()


class PostgresCentralIngestStore:
    """Authenticated, concurrent-safe PostgreSQL central ingest for OBS-01 export batches."""

    def __init__(
        self,
        dsn: str,
        *,
        statement_timeout_ms: int = DEFAULT_STATEMENT_TIMEOUT_MS,
        lock_timeout_ms: int = DEFAULT_LOCK_TIMEOUT_MS,
    ) -> None:
        if type(statement_timeout_ms) is not int or statement_timeout_ms <= 0:
            raise ValueError("statement_timeout_ms must be a positive integer")
        if type(lock_timeout_ms) is not int or lock_timeout_ms <= 0:
            raise ValueError("lock_timeout_ms must be a positive integer")
        self.dsn = dsn
        self.statement_timeout_ms = statement_timeout_ms
        self.lock_timeout_ms = lock_timeout_ms

    def _connect(self):
        psycopg, _, dict_row = _import_psycopg()
        return psycopg.connect(self.dsn, autocommit=False, row_factory=dict_row)

    def ingest(self, payload: dict, *, bearer_token: str) -> dict[str, Any]:
        if type(bearer_token) is not str or not bearer_token:
            raise ProducerAuthError("missing bearer_token")
        try:
            validate_export_envelope(payload)
        except ValueError as exc:
            raise IngestConflictError(str(exc)) from None

        export_id = payload["export_id"]
        producer_id = payload["producer_id"]
        stream = payload.get("stream", "invocations")
        incarnation = payload["incarnation"]
        projection_version = payload["reader_revision"]
        since = payload["since"]
        cutoff_h = payload["cutoff_h"]
        manifest_digest = payload["manifest_digest"]
        content_digest = payload["content_digest"]
        facts = payload["facts"]
        member_count = len(facts)
        presented_hash = sha256_text(bearer_token)
        lock_k1, lock_k2 = _advisory_lock_key(producer_id, stream, incarnation, projection_version)
        auth_k1, auth_k2 = _producer_auth_lock_key(producer_id)

        def _check_producer_auth(cur) -> None:
            cur.execute(
                "SELECT producer_id, token_sha256, allowed_streams, revoked_at "
                "FROM obs_producers WHERE token_sha256 = %s",
                (presented_hash,),
            )
            prow = cur.fetchone()
            if prow is None or not hmac.compare_digest(str(prow["token_sha256"]), presented_hash):
                raise ProducerAuthError("unknown producer token")
            if prow["revoked_at"] is not None:
                raise ProducerAuthError(f"producer {prow['producer_id']} is revoked")
            if str(prow["producer_id"]) != producer_id:
                raise ProducerAuthError(
                    f"authenticated producer {prow['producer_id']!r} cannot ingest for {producer_id!r}"
                )
            if stream not in list(prow["allowed_streams"]):
                raise ProducerAuthError(
                    f"producer {producer_id!r} not authorized for stream {stream!r}"
                )

        psycopg, sql, _ = _import_psycopg()
        with self._connect() as con:
            try:
                with con.cursor() as cur:
                    # 0. Pin READ COMMITTED before the first SELECT so post-lock auth recheck
                    #    always reads a fresh statement snapshot even if the role/server defaults
                    #    to REPEATABLE READ (C134/C283), and enforce real PostgreSQL transaction-local
                    #    statement_timeout and lock_timeout so synchronous DB work is bounded (C142).
                    cur.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                    cur.execute(
                        sql.SQL("SET LOCAL statement_timeout = {}").format(
                            sql.Literal(f"{self.statement_timeout_ms}ms")
                        )
                    )
                    cur.execute(
                        sql.SQL("SET LOCAL lock_timeout = {}").format(
                            sql.Literal(f"{self.lock_timeout_ms}ms")
                        )
                    )

                    # 1. Fast-fail unauthenticated/mismatched callers before acquiring any lock
                    _check_producer_auth(cur)

                    # 2. Serialize concurrent overlapping writers for the same projection namespace,
                    #    then acquire shared producer auth lock and recheck authorization at write admission
                    #    so concurrent revoke_producer / rotation is strictly linearized (C133).
                    cur.execute("SELECT pg_advisory_xact_lock(%s, %s)", (lock_k1, lock_k2))
                    cur.execute("SELECT pg_advisory_xact_lock_shared(%s, %s)", (auth_k1, auth_k2))
                    _check_producer_auth(cur)

                    # 3. Check duplicate export_id: verify ALL persisted semantic envelope fields
                    #    (including prefix_status), strict 6-field receipt_json, and memberships (C260/C133).
                    cur.execute(
                        "SELECT export_id, producer_id, incarnation, reader_revision, since_seq, cutoff_h, "
                        "fact_count, manifest_digest, content_digest, prefix_status, receipt_json "
                        "FROM obs_exports WHERE export_id = %s",
                        (export_id,),
                    )
                    existing = cur.fetchone()
                    if existing is not None:
                        _verify_persisted_envelope_match(existing, payload)
                        _validate_persisted_receipt_row(existing)
                        cur.execute(
                            "SELECT m.member_order, m.producer_id, m.stream, m.incarnation, "
                            "m.projection_version, m.seq, c.fact_json "
                            "FROM obs_export_memberships m "
                            "JOIN obs_canonical_facts c "
                            "  ON c.producer_id = m.producer_id "
                            " AND c.stream = m.stream "
                            " AND c.incarnation = m.incarnation "
                            " AND c.projection_version = m.projection_version "
                            " AND c.seq = m.seq "
                            "WHERE m.export_id = %s ORDER BY m.member_order ASC",
                            (export_id,),
                        )
                        committed = cur.fetchall()
                        if len(committed) != member_count:
                            raise IngestConflictError(
                                f"duplicate_membership_mismatch: export_id={export_id} has "
                                f"{len(committed)} committed memberships, expected {member_count}"
                            )
                        for idx, (crow, f) in enumerate(zip(committed, facts)):
                            if (
                                int(crow["member_order"]) != idx
                                or str(crow["producer_id"]) != producer_id
                                or str(crow["stream"]) != stream
                                or str(crow["incarnation"]) != incarnation
                                or str(crow["projection_version"]) != projection_version
                                or int(crow["seq"]) != f["seq"]
                                or str(crow["fact_json"]) != canonical_json(f)
                            ):
                                raise IngestConflictError(
                                    f"duplicate_membership_mismatch: export_id={export_id} member[{idx}] "
                                    f"committed representation diverges from incoming payload"
                                )
                        con.commit()
                        return {
                            "status": "duplicate_converged",
                            "export_id": export_id,
                            "content_digest": content_digest,
                            "manifest_digest": manifest_digest,
                            "cutoff_h": cutoff_h,
                            "count": member_count,
                            "incarnation": incarnation,
                        }

                    # 4. Commit receipt, canonical facts (refusing unequal overlap), and memberships atomically
                    receipt = {
                        "export_id": export_id,
                        "content_digest": content_digest,
                        "manifest_digest": manifest_digest,
                        "cutoff_h": cutoff_h,
                        "count": member_count,
                        "incarnation": incarnation,
                    }
                    cur.execute(
                        "INSERT INTO obs_exports (export_id, producer_id, incarnation, reader_revision, "
                        "since_seq, cutoff_h, fact_count, manifest_digest, content_digest, prefix_status, receipt_json) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        (
                            export_id,
                            producer_id,
                            incarnation,
                            projection_version,
                            since,
                            cutoff_h,
                            member_count,
                            manifest_digest,
                            content_digest,
                            payload["prefix_status"],
                            canonical_json(receipt),
                        ),
                    )
                    for idx, f in enumerate(facts):
                        seq = f["seq"]
                        canon_fact = canonical_json(f)
                        fact_digest = sha256_text(canon_fact)
                        cur.execute(
                            "SELECT fact_json FROM obs_canonical_facts "
                            "WHERE producer_id=%s AND stream=%s AND incarnation=%s "
                            "  AND projection_version=%s AND seq=%s",
                            (producer_id, stream, incarnation, projection_version, seq),
                        )
                        prior = cur.fetchone()
                        if prior is not None:
                            if str(prior["fact_json"]) != canon_fact:
                                raise IngestConflictError(
                                    f"overlapping export conflict at ({producer_id}, {stream}, {incarnation}, "
                                    f"{projection_version}, seq={seq}): differing canonical content"
                                )
                        else:
                            cur.execute(
                                "INSERT INTO obs_canonical_facts "
                                "(producer_id, stream, incarnation, projection_version, seq, "
                                "invocation_id, kind, fact_digest, fact_json) "
                                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                                (
                                    producer_id,
                                    stream,
                                    incarnation,
                                    projection_version,
                                    seq,
                                    f["invocation_id"],
                                    f["kind"],
                                    fact_digest,
                                    canon_fact,
                                ),
                            )
                        cur.execute(
                            "INSERT INTO obs_export_memberships "
                            "(export_id, member_order, producer_id, stream, incarnation, projection_version, seq) "
                            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                            (export_id, idx, producer_id, stream, incarnation, projection_version, seq),
                        )
                con.commit()
                return {"status": "accepted", **receipt}
            except (psycopg.errors.LockNotAvailable, psycopg.errors.QueryCanceled) as exc:
                con.rollback()
                sqlstate = getattr(exc, "sqlstate", None)
                if isinstance(exc, psycopg.errors.LockNotAvailable) or sqlstate == "55P03":
                    raise IngestTimeoutError("postgres lock_timeout exceeded (55P03)") from None
                raise IngestTimeoutError("postgres statement_timeout exceeded (57014)") from None
            except BaseException:
                con.rollback()
                raise

    def physical_occurrence_count(self) -> int:
        with self._connect() as con:
            with con.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*) AS n FROM "
                    "(SELECT DISTINCT producer_id, stream, incarnation, seq FROM obs_canonical_facts) t"
                )
                return int(cur.fetchone()["n"])

    def representation_count(self) -> int:
        with self._connect() as con:
            with con.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS n FROM obs_canonical_facts")
                return int(cur.fetchone()["n"])

    def membership_count(self) -> int:
        with self._connect() as con:
            with con.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS n FROM obs_export_memberships")
                return int(cur.fetchone()["n"])

    def read_export_facts(self, export_id: str) -> list[dict]:
        with self._connect() as con:
            with con.cursor() as cur:
                cur.execute(
                    "SELECT c.fact_json FROM obs_export_memberships m "
                    "JOIN obs_canonical_facts c "
                    "  ON c.producer_id = m.producer_id "
                    " AND c.stream = m.stream "
                    " AND c.incarnation = m.incarnation "
                    " AND c.projection_version = m.projection_version "
                    " AND c.seq = m.seq "
                    "WHERE m.export_id = %s ORDER BY m.member_order ASC",
                    (export_id,),
                )
                return [json.loads(str(r["fact_json"])) for r in cur.fetchall()]


def verify_central_invariants(
    dsn: str,
    *,
    expected_spools: Iterable[dict | Path | str] | None = None,
    _after_exports_enum_hook: Any | None = None,
) -> dict[str, Any]:
    """Read-only invariant verifier for central PostgreSQL stores (usable under reader_role and post-restore).

    Runs in one fixed REPEATABLE READ READ ONLY snapshot (C260/C133) so concurrent writes cannot skew
    counts or coverage. Independent of any legacy SQLite table. Checks every export receipt (all six fields),
    export_id, range, membership scope/order/seq, fact_digest, manifest_digest, absence of unreferenced
    canonical facts, and exact agreement (all persisted semantic fields including prefix_status) with any
    retained authenticated spools supplied. Without expected_spools, labels full content-digest coverage
    explicitly as NOT_VERIFIED.
    """
    psycopg, _, dict_row = _import_psycopg()
    with psycopg.connect(dsn, autocommit=False, row_factory=dict_row) as con:
        with con.cursor() as cur:
            cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            cur.execute(
                "SELECT export_id, producer_id, incarnation, reader_revision, since_seq, cutoff_h, "
                "fact_count, manifest_digest, content_digest, prefix_status, receipt_json "
                "FROM obs_exports ORDER BY export_id ASC"
            )
            exports = cur.fetchall()
            if _after_exports_enum_hook is not None:
                _after_exports_enum_hook()
            exports_by_id: dict[str, tuple[dict[str, Any], list[dict[str, Any]]]] = {}
            total_memberships = 0

            for erow in exports:
                export_id = str(erow["export_id"])
                producer_id = str(erow["producer_id"])
                incarnation = str(erow["incarnation"])
                projection_version = str(erow["reader_revision"])
                since_seq = int(erow["since_seq"])
                cutoff_h = int(erow["cutoff_h"])
                fact_count = int(erow["fact_count"])
                manifest_digest = str(erow["manifest_digest"])

                if since_seq < 0 or cutoff_h < since_seq or fact_count < 0:
                    raise InvariantViolationError(f"invalid_range: export_id={export_id}")
                expected_id = compute_export_id(
                    producer_id, incarnation, projection_version, since_seq, cutoff_h
                )
                if export_id != expected_id:
                    raise InvariantViolationError(
                        f"export_id_mismatch: {export_id} != {expected_id}"
                    )
                try:
                    _validate_persisted_receipt_row(erow)
                except IngestConflictError as exc:
                    raise InvariantViolationError(str(exc)) from None

                cur.execute(
                    "SELECT m.member_order, m.producer_id, m.stream, m.incarnation, "
                    "m.projection_version, m.seq, c.invocation_id, c.kind, c.fact_digest, c.fact_json "
                    "FROM obs_export_memberships m "
                    "JOIN obs_canonical_facts c "
                    "  ON c.producer_id = m.producer_id "
                    " AND c.stream = m.stream "
                    " AND c.incarnation = m.incarnation "
                    " AND c.projection_version = m.projection_version "
                    " AND c.seq = m.seq "
                    "WHERE m.export_id = %s ORDER BY m.member_order ASC",
                    (export_id,),
                )
                members = cur.fetchall()
                if len(members) != fact_count:
                    raise InvariantViolationError(
                        f"membership_count_mismatch: export_id={export_id} "
                        f"committed={len(members)} != fact_count={fact_count}"
                    )
                total_memberships += len(members)

                parsed_facts: list[dict[str, Any]] = []
                prev_seq = since_seq
                for idx, mrow in enumerate(members):
                    if int(mrow["member_order"]) != idx:
                        raise InvariantViolationError(
                            f"non_contiguous_member_order: export_id={export_id} idx={idx} got={mrow['member_order']}"
                        )
                    if (
                        str(mrow["producer_id"]) != producer_id
                        or str(mrow["stream"]) != "invocations"
                        or str(mrow["incarnation"]) != incarnation
                        or str(mrow["projection_version"]) != projection_version
                    ):
                        raise InvariantViolationError(
                            f"membership_scope_mismatch: export_id={export_id} idx={idx}"
                        )
                    seq = int(mrow["seq"])
                    if seq <= prev_seq or seq > cutoff_h:
                        raise InvariantViolationError(
                            f"membership_seq_out_of_range: export_id={export_id} seq={seq} outside ({prev_seq}, {cutoff_h}]"
                        )
                    prev_seq = seq
                    raw_fact = str(mrow["fact_json"])
                    if sha256_text(raw_fact) != str(mrow["fact_digest"]):
                        raise InvariantViolationError(
                            f"fact_digest_mismatch: export_id={export_id} seq={seq}"
                        )
                    fact_obj = json.loads(raw_fact)
                    if (
                        type(fact_obj.get("seq")) is not int
                        or fact_obj["seq"] != seq
                        or fact_obj.get("invocation_id") != str(mrow["invocation_id"])
                        or fact_obj.get("kind") != str(mrow["kind"])
                    ):
                        raise InvariantViolationError(
                            f"fact_column_json_mismatch: export_id={export_id} seq={seq}"
                        )
                    parsed_facts.append(fact_obj)

                if compute_manifest_digest(parsed_facts) != manifest_digest:
                    raise InvariantViolationError(
                        f"manifest_digest_mismatch: export_id={export_id}"
                    )
                exports_by_id[export_id] = (erow, parsed_facts)

            cur.execute(
                "SELECT COUNT(*) AS n FROM obs_canonical_facts c "
                "WHERE NOT EXISTS ("
                "  SELECT 1 FROM obs_export_memberships m "
                "  WHERE m.producer_id = c.producer_id AND m.stream = c.stream "
                "    AND m.incarnation = c.incarnation AND m.projection_version = c.projection_version "
                "    AND m.seq = c.seq"
                ")"
            )
            orphan_canonical = int(cur.fetchone()["n"])
            if orphan_canonical != 0:
                raise InvariantViolationError(
                    f"orphan_canonical_facts: {orphan_canonical} canonical facts lack any export membership"
                )

            cur.execute("SELECT COUNT(*) AS n FROM obs_canonical_facts")
            representations = int(cur.fetchone()["n"])
            cur.execute(
                "SELECT COUNT(*) AS n FROM "
                "(SELECT DISTINCT producer_id, stream, incarnation, seq FROM obs_canonical_facts) t"
            )
            physical = int(cur.fetchone()["n"])

            spools_verified = 0
            verified_ids: set[str] = set()
            if expected_spools is not None:
                for item in expected_spools:
                    spool = verify_spool_file(Path(item)) if isinstance(item, (str, Path)) else validate_export_envelope(item)
                    eid = spool["export_id"]
                    if eid not in exports_by_id:
                        raise InvariantViolationError(f"missing_expected_spool: export_id={eid}")
                    erow, committed_facts = exports_by_id[eid]
                    try:
                        _verify_persisted_envelope_match(erow, spool)
                    except IngestConflictError as exc:
                        raise InvariantViolationError(str(exc)) from None
                    if [canonical_json(f) for f in committed_facts] != [canonical_json(f) for f in spool["facts"]]:
                        raise InvariantViolationError(f"spool_facts_mismatch: export_id={eid}")
                    spools_verified += 1
                    verified_ids.add(eid)

            if expected_spools is None:
                content_digest_coverage = "NOT_VERIFIED"
            elif verified_ids == set(exports_by_id.keys()):
                content_digest_coverage = "VERIFIED_AGAINST_SPOOLS"
            else:
                content_digest_coverage = "PARTIAL_NOT_VERIFIED"

        con.rollback()
    return {
        "ok": True,
        "snapshot_isolation": "REPEATABLE READ READ ONLY",
        "content_digest_coverage": content_digest_coverage,
        "exports_checked": len(exports),
        "memberships_checked": total_memberships,
        "representations_checked": representations,
        "physical_occurrences": physical,
        "spools_verified": spools_verified,
    }
