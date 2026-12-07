"""OBS-01 bounded fixed-H export, durable no-clobber spool, and strict typed ACK (C122/C266/C620/C271).

Three distinct stages:
1. Capture: open catalog read-only in one deferred snapshot pinned at fixed H, stream rows without
   preallocating full pages, enforce cumulative rows/input_bytes/output_bytes/pages/seconds budgets
   (including ledger, checkpoint, and final serialized envelope bytes), mark historical H < max_seq
   ledger comparison UNKNOWN_HISTORICAL_CUTOFF, and close the source snapshot before spool write or
   any remote I/O.
2. Spool: create exclusive temp file (O_CREAT|O_EXCL, 0600), flush + file fsync, publish with
   atomic no-clobber os.link (identical existing bytes converge; different bytes raise spool_conflict
   and retain original bytes), unlink temp, and fsync parent directory.
3. Ingest & ACK: commit batch receipt and facts atomically; identical replay converges, different
   content conflicts; verify_exact_ack checks status in {accepted, duplicate_converged} plus exact
   typed equality across all six bound fields (rejecting bool/float confusion); release_spool_on_ack
   retains the spool unless recovery_qualified=True is explicitly asserted.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .catalog import OBSERVATION_PAGE_MAX, _read_fact

OBS_EXPORT_SCHEMA = "custodium.obs-export/1"
OBS_READER_REVISION = "obs-export/1"


class ExportAborted(Exception):
    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


class IngestConflictError(Exception):
    pass


class AckMismatchError(Exception):
    pass


@dataclass(frozen=True)
class ExportBudgets:
    page_size: int = 100
    max_pages: int = 50
    max_rows: int = 5000
    max_input_bytes: int = 4 * 1024 * 1024
    max_output_bytes: int = 4 * 1024 * 1024
    max_seconds: float = 10.0


@dataclass(frozen=True)
class PriorCheckpoint:
    producer_id: str
    incarnation: str
    cutoff_h: int
    manifest_digest: str
    invocation_states: dict[str, str]


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_export_id(
    producer_id: str,
    incarnation: str,
    reader_revision: str,
    since: int,
    cutoff_h: int,
) -> str:
    return sha256_text(
        canonical_json(
            {
                "producer_id": producer_id,
                "incarnation": incarnation,
                "reader_revision": reader_revision,
                "since": since,
                "cutoff_h": cutoff_h,
            }
        )
    )


def compute_manifest_digest(facts: list[dict]) -> str:
    manifest = [
        [int(f["seq"]), str(f.get("kind", "")), str(f.get("invocation_id", "")), f.get("state")]
        for f in facts
    ]
    return sha256_text(canonical_json(manifest))


def compute_content_digest(payload: dict) -> str:
    body = {k: v for k, v in payload.items() if k != "content_digest"}
    return sha256_text(canonical_json(body))


def _fsync_dir(directory: Path) -> None:
    fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_spool_atomic(spool_dir: Path, payload: dict) -> Path:
    """No-clobber durable publication: parent barrier -> O_EXCL temp -> fsync -> os.link -> unlink tmp -> dir fsync.

    Requires spool_dir.parent to already exist (refuses unqualified nested ancestor creation with
    spool_parent_missing) and unconditionally executes _fsync_dir(spool_dir.parent) on every call
    so a retry or concurrent first writer cannot bypass parent-entry durability after an earlier
    parent dir_fsync_uncertain failure.
    If final_path already exists with byte-identical content, still executes _fsync_dir(spool_dir)
    before returning. If final_path has different bytes, retains original bytes and raises spool_conflict.
    """
    spool_dir = Path(spool_dir)
    parent_dir = spool_dir.parent
    if not parent_dir.is_dir():
        raise ExportAborted("spool_parent_missing", f"spool parent directory does not exist: {parent_dir}")
    spool_dir.mkdir(parents=False, exist_ok=True)
    try:
        _fsync_dir(parent_dir)
    except OSError as exc:
        raise ExportAborted("dir_fsync_uncertain", f"parent directory fsync failed: {exc}") from exc

    export_id = str(payload["export_id"])
    final_path = spool_dir / f"{export_id}.spool.json"
    tmp_path = spool_dir / f".tmp-{export_id}-{os.getpid()}-{secrets.token_hex(8)}.json"
    raw = (canonical_json(payload) + "\n").encode("utf-8")

    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    linked_or_converged = False
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(tmp_path, final_path)
            linked_or_converged = True
        except FileExistsError:
            existing_raw = final_path.read_bytes()
            if existing_raw == raw:
                linked_or_converged = True
            else:
                raise ExportAborted(
                    "spool_conflict",
                    f"existing pending spool for export_id {export_id} has different bytes; original retained",
                ) from None
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass

    if linked_or_converged:
        try:
            _fsync_dir(spool_dir)
        except OSError as exc:
            raise ExportAborted("dir_fsync_uncertain", f"post-link directory fsync failed: {exc}") from exc
    return final_path


def validate_export_envelope(payload: Any) -> dict:
    """Shared bounded semantic validator for OBS-01 envelopes before spool, ingest, or ACK (C625/C127)."""
    if not isinstance(payload, dict):
        raise ValueError("envelope must be a mapping")
    if type(payload.get("schema")) is not str or payload["schema"] != OBS_EXPORT_SCHEMA:
        raise ValueError("envelope schema mismatch")
    for str_key in (
        "producer_id",
        "incarnation",
        "reader_revision",
        "export_id",
        "manifest_digest",
        "content_digest",
        "prefix_status",
    ):
        val = payload.get(str_key)
        if type(val) is not str or not val:
            raise ValueError(f"envelope missing or non-string {str_key}")
    if "stream" in payload:
        stream_val = payload["stream"]
        if type(stream_val) is not str or not stream_val:
            raise ValueError("envelope stream must be a non-empty string")
        if stream_val != "invocations":
            raise ValueError(
                f"unsupported stream {stream_val!r} for {OBS_EXPORT_SCHEMA}: only 'invocations' is supported"
            )
    for int_key in ("since", "cutoff_h", "count"):
        val = payload.get(int_key)
        if type(val) is not int or val < 0:
            raise ValueError(f"envelope {int_key} must be a non-negative strict int")
    since = payload["since"]
    cutoff_h = payload["cutoff_h"]
    count = payload["count"]
    if cutoff_h < since:
        raise ValueError("envelope cutoff_h < since (inverted range)")
    facts = payload.get("facts")
    if not isinstance(facts, list):
        raise ValueError("envelope facts must be a list")
    if count != len(facts):
        raise ValueError(f"envelope count {count} != len(facts) {len(facts)}")
    totals = payload.get("totals")
    if not isinstance(totals, dict):
        raise ValueError("envelope missing required totals mapping")
    if "rows" not in totals:
        raise ValueError("envelope missing required totals.rows")
    rows_val = totals["rows"]
    if type(rows_val) is not int or rows_val != len(facts):
        raise ValueError("envelope totals.rows must equal len(facts) as strict int")
    prev_seq = since
    for idx, f in enumerate(facts):
        if not isinstance(f, dict):
            raise ValueError(f"fact[{idx}] must be a mapping")
        seq = f.get("seq")
        if type(seq) is not int:
            raise ValueError(f"fact[{idx}].seq must be a strict int")
        if seq <= prev_seq or seq > cutoff_h:
            raise ValueError(f"fact[{idx}].seq={seq} out of strictly ordered range ({prev_seq}, {cutoff_h}]")
        prev_seq = seq
        if type(f.get("invocation_id")) is not str or type(f.get("kind")) is not str:
            raise ValueError(f"fact[{idx}] missing string invocation_id/kind")
    if compute_manifest_digest(facts) != payload["manifest_digest"]:
        raise ValueError("manifest_digest mismatch")
    if compute_content_digest(payload) != payload["content_digest"]:
        raise ValueError("content_digest mismatch")
    expected_id = compute_export_id(
        payload["producer_id"],
        payload["incarnation"],
        payload["reader_revision"],
        since,
        cutoff_h,
    )
    if payload["export_id"] != expected_id:
        raise ValueError("export_id mismatch")
    return payload


def verify_spool_file(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    try:
        return validate_export_envelope(data)
    except ValueError as exc:
        raise ExportAborted("corrupt_spool", str(exc)) from None


def scan_spool_dir(spool_dir: Path) -> dict[str, list[Path]]:
    """Restart recovery: delete orphaned .tmp-* files, verify .spool.json files, and report corrupt ones."""
    valid: list[Path] = []
    corrupt: list[Path] = []
    cleaned_tmp: list[Path] = []
    if not spool_dir.exists():
        return {"valid": valid, "corrupt": corrupt, "cleaned_tmp": cleaned_tmp}
    for entry in sorted(spool_dir.iterdir()):
        if entry.name.startswith(".tmp-"):
            entry.unlink(missing_ok=True)
            cleaned_tmp.append(entry)
        elif entry.name.endswith(".spool.json"):
            try:
                verify_spool_file(entry)
                valid.append(entry)
            except (OSError, ValueError, KeyError, ExportAborted):
                corrupt.append(entry)
    if cleaned_tmp:
        _fsync_dir(spool_dir)
    return {"valid": valid, "corrupt": corrupt, "cleaned_tmp": cleaned_tmp}


def capture_export_spool(
    catalog_path: str | Path,
    spool_dir: str | Path,
    *,
    producer_id: str,
    incarnation: str,
    since: int = 0,
    cutoff_h: int | None = None,
    budgets: ExportBudgets = ExportBudgets(),
    prior_checkpoint: PriorCheckpoint | None = None,
    reader_revision: str = OBS_READER_REVISION,
    after_page_hook: Callable[[int, int], None] | None = None,
) -> tuple[Path, dict]:
    """Capture all observation pages in (since, H] under one fixed snapshot, close snapshot, write durable spool."""
    if not isinstance(since, int) or isinstance(since, bool) or since < 0:
        raise ExportAborted("invalid_since", "since must be a non-negative integer")
    if cutoff_h is not None and (not isinstance(cutoff_h, int) or isinstance(cutoff_h, bool) or cutoff_h < 0):
        raise ExportAborted("invalid_cutoff", "cutoff_h must be a non-negative integer")
    if budgets.page_size < 1 or budgets.page_size > OBSERVATION_PAGE_MAX:
        raise ExportAborted("invalid_budget", f"page_size must be 1..{OBSERVATION_PAGE_MAX}")
    if (
        budgets.max_pages < 1
        or budgets.max_rows < 0
        or budgets.max_input_bytes < 0
        or budgets.max_output_bytes < 0
        or budgets.max_seconds <= 0
    ):
        raise ExportAborted("invalid_budget", "budgets must be positive")

    if prior_checkpoint is not None:
        if (
            prior_checkpoint.producer_id != producer_id
            or prior_checkpoint.incarnation != incarnation
            or prior_checkpoint.cutoff_h != since
        ):
            raise ExportAborted(
                "checkpoint_mismatch",
                "prior_checkpoint must match producer_id, incarnation, and cutoff_h == since",
            )

    started = time.monotonic()
    deadline = started + budgets.max_seconds

    def check_time() -> None:
        if time.monotonic() >= deadline:
            raise ExportAborted("deadline", f"capture exceeded {budgets.max_seconds}s budget")

    con = sqlite3.connect(
        Path(catalog_path).resolve().as_uri() + "?mode=ro",
        uri=True,
        timeout=max(budgets.max_seconds - 0.1, 0.0),
        isolation_level=None,
    )
    con.row_factory = sqlite3.Row
    con.set_progress_handler(lambda: 1 if time.monotonic() >= deadline else 0, 1000)
    try:
        con.execute("BEGIN DEFERRED")
        max_row = con.execute("SELECT COALESCE(MAX(seq), 0) AS m FROM invocation_observations").fetchone()
        max_seq = int(max_row["m"])
        h = max_seq if cutoff_h is None else cutoff_h
        if h > max_seq:
            raise ExportAborted("cutoff_exceeds_source", f"cutoff_h {h} > source max_seq {max_seq}")
        if since > h:
            raise ExportAborted("inverted_range", f"inverted cutoff range: since ({since}) > H ({h})")

        facts: list[dict] = []
        cursor = since
        pages_read = 0
        total_input_bytes = 0
        total_output_bytes = 0

        while cursor < h:
            check_time()
            pages_read += 1
            if pages_read > budgets.max_pages:
                raise ExportAborted("max_pages", f"exceeded max_pages={budgets.max_pages}")

            cur = con.execute(
                "SELECT seq, invocation_id, generation, kind, fact, created_at "
                "FROM invocation_observations "
                "WHERE seq > ? AND seq <= ? ORDER BY seq ASC LIMIT ?",
                (cursor, h, budgets.page_size),
            )
            page_rows = 0
            for row in cur:
                check_time()
                page_rows += 1
                raw_fact = row["fact"]
                total_input_bytes += len(raw_fact.encode("utf-8"))
                if total_input_bytes > budgets.max_input_bytes:
                    raise ExportAborted("max_input_bytes", f"exceeded max_input_bytes={budgets.max_input_bytes}")

                decoded = json.loads(raw_fact)
                projected = _read_fact(decoded)
                projected["seq"] = int(row["seq"])
                projected["invocation_id"] = str(row["invocation_id"])
                projected["generation"] = int(row["generation"])
                projected["kind"] = str(row["kind"])
                projected["created_at"] = str(row["created_at"])

                out_bytes = len(canonical_json(projected).encode("utf-8"))
                total_output_bytes += out_bytes
                if total_output_bytes > budgets.max_output_bytes:
                    raise ExportAborted("max_output_bytes", f"exceeded max_output_bytes={budgets.max_output_bytes}")

                facts.append(projected)
                if len(facts) > budgets.max_rows:
                    raise ExportAborted("max_rows", f"exceeded max_rows={budgets.max_rows}")
                cursor = int(row["seq"])

            if page_rows == 0:
                break
            if after_page_hook is not None:
                after_page_hook(pages_read, cursor)

        # Reconstruct state_at_h from qualified prefix (if available) + delta facts in (since, H]
        if since == 0:
            prefix_status = "COMPLETE_FROM_ORIGIN"
            state_at_h: dict[str, Any] = {}
        elif prior_checkpoint is not None:
            prefix_status = "QUALIFIED_CHECKPOINT"
            if len(prior_checkpoint.invocation_states) > budgets.max_rows:
                raise ExportAborted("max_rows", "prior_checkpoint states exceed max_rows")
            state_at_h = dict(prior_checkpoint.invocation_states)
        else:
            prefix_status = "UNKNOWN"
            state_at_h = {}

        for f in facts:
            inv_id = str(f["invocation_id"])
            if "state" in f:
                state_at_h[inv_id] = f["state"]

        coverage_gaps: list[dict[str, str]] = []
        if h < max_seq:
            # Explicit historical cutoff below snapshot maximum cannot safely compare against
            # live ledger rows created after H (C271/C266).
            ledger_comparison = "UNKNOWN_HISTORICAL_CUTOFF"
            coverage_gaps.append({"kind": "historical_ledger_unqualified", "invocation_id": "*"})
        elif prefix_status in ("COMPLETE_FROM_ORIGIN", "QUALIFIED_CHECKPOINT"):
            ledger_comparison = "LIVE_SNAPSHOT_MAX"
            observed_set = set(state_at_h.keys())
            ledger_seen = 0
            ledger_cur = con.execute("SELECT invocation_id FROM invocations ORDER BY invocation_id ASC")
            for lrow in ledger_cur:
                check_time()
                ledger_seen += 1
                if ledger_seen > budgets.max_rows:
                    raise ExportAborted("max_rows", f"ledger scan exceeded max_rows={budgets.max_rows}")
                inv_id = str(lrow["invocation_id"])
                if inv_id not in observed_set:
                    coverage_gaps.append({"kind": "ledger_without_observation", "invocation_id": inv_id})
        else:
            ledger_comparison = "SKIPPED_PREFIX_UNKNOWN"
            coverage_gaps.append({"kind": "prior_prefix_unqualified", "invocation_id": "*"})

    except sqlite3.OperationalError as exc:
        if time.monotonic() >= deadline or "interrupted" in str(exc):
            raise ExportAborted("deadline", f"capture exceeded {budgets.max_seconds}s budget") from exc
        raise ExportAborted("sqlite_error", str(exc)) from exc
    finally:
        con.set_progress_handler(None, 0)
        if con.in_transaction:
            try:
                con.execute("ROLLBACK")
            except BaseException:
                pass
        con.close()

    # Source snapshot is now CLOSED before envelope serialization, budget check, or spool write.
    export_id = compute_export_id(producer_id, incarnation, reader_revision, since, h)
    manifest_digest = compute_manifest_digest(facts)
    payload: dict[str, Any] = {
        "schema": OBS_EXPORT_SCHEMA,
        "export_id": export_id,
        "producer_id": producer_id,
        "incarnation": incarnation,
        "reader_revision": reader_revision,
        "since": since,
        "cutoff_h": h,
        "count": len(facts),
        "pages_read": pages_read,
        "prefix_status": prefix_status,
        "ledger_comparison": ledger_comparison,
        "checkpoint_binding": (
            {
                "cutoff_h": prior_checkpoint.cutoff_h,
                "manifest_digest": prior_checkpoint.manifest_digest,
            }
            if prior_checkpoint is not None
            else None
        ),
        "manifest_digest": manifest_digest,
        "state_at_h": dict(sorted(state_at_h.items())),
        "coverage_gaps": coverage_gaps,
        "totals": {
            "rows": len(facts),
            "input_bytes": total_input_bytes,
            "output_bytes": total_output_bytes,
        },
        "facts": facts,
    }
    payload["content_digest"] = compute_content_digest(payload)

    # Budget final serialized envelope size (including empty delta, C271/C219)
    envelope_bytes = len((canonical_json(payload) + "\n").encode("utf-8"))
    if envelope_bytes > budgets.max_output_bytes:
        raise ExportAborted(
            "max_output_bytes",
            f"final envelope ({envelope_bytes} bytes) exceeds max_output_bytes={budgets.max_output_bytes}",
        )

    spool_path = write_spool_atomic(Path(spool_dir), payload)
    return spool_path, payload


class CentralIngestStore:
    """Atomic central ingest for OBS-01 export batches with separated source-fact identity,
    strict semantic validation, idempotent replay, conflict refusal, and safe legacy migration.
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_or_migrate()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
        return con

    def _create_v2_tables(self, con: sqlite3.Connection) -> None:
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS obs_schema_meta (
              key TEXT PRIMARY KEY,
              value TEXT NOT NULL
            )
            """
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS obs_exports (
              export_id TEXT PRIMARY KEY,
              producer_id TEXT NOT NULL,
              incarnation TEXT NOT NULL,
              reader_revision TEXT NOT NULL,
              since_seq INTEGER NOT NULL,
              cutoff_h INTEGER NOT NULL,
              fact_count INTEGER NOT NULL,
              manifest_digest TEXT NOT NULL,
              content_digest TEXT NOT NULL,
              prefix_status TEXT NOT NULL,
              receipt_json TEXT NOT NULL
            )
            """
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS obs_canonical_facts (
              producer_id TEXT NOT NULL,
              stream TEXT NOT NULL,
              incarnation TEXT NOT NULL,
              projection_version TEXT NOT NULL,
              seq INTEGER NOT NULL,
              invocation_id TEXT NOT NULL,
              kind TEXT NOT NULL,
              fact_digest TEXT NOT NULL,
              fact_json TEXT NOT NULL,
              PRIMARY KEY (producer_id, stream, incarnation, projection_version, seq)
            )
            """
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS obs_export_memberships (
              export_id TEXT NOT NULL,
              member_order INTEGER NOT NULL,
              producer_id TEXT NOT NULL,
              stream TEXT NOT NULL,
              incarnation TEXT NOT NULL,
              projection_version TEXT NOT NULL,
              seq INTEGER NOT NULL,
              PRIMARY KEY (export_id, seq),
              UNIQUE (export_id, member_order),
              FOREIGN KEY (export_id) REFERENCES obs_exports(export_id),
              FOREIGN KEY (producer_id, stream, incarnation, projection_version, seq)
                REFERENCES obs_canonical_facts(producer_id, stream, incarnation, projection_version, seq)
            )
            """
        )

    def _validate_receipt_json(self, export_row: sqlite3.Row) -> None:
        raw_receipt = str(export_row["receipt_json"])
        try:
            rec = json.loads(raw_receipt)
        except (ValueError, TypeError) as exc:
            raise IngestConflictError(
                f"legacy_migration_invalid_receipt_json: export_id={export_row['export_id']}: {exc}"
            ) from None
        if not isinstance(rec, dict):
            raise IngestConflictError(
                f"legacy_migration_invalid_receipt_json: export_id={export_row['export_id']} not a mapping"
            )
        checks: dict[str, Any] = {
            "export_id": str(export_row["export_id"]),
            "content_digest": str(export_row["content_digest"]),
            "manifest_digest": str(export_row["manifest_digest"]),
            "cutoff_h": int(export_row["cutoff_h"]),
            "count": int(export_row["fact_count"]),
            "incarnation": str(export_row["incarnation"]),
        }
        for key, expected in checks.items():
            if key not in rec:
                raise IngestConflictError(
                    f"legacy_migration_receipt_missing_field: export_id={export_row['export_id']} "
                    f"receipt_json missing required field {key!r}"
                )
            actual = rec[key]
            if type(actual) is not type(expected) or actual != expected:
                raise IngestConflictError(
                    f"legacy_migration_receipt_mismatch: export_id={export_row['export_id']} "
                    f"receipt_json.{key}={actual!r} != {expected!r}"
                )

    def _parse_and_validate_legacy_rows(
        self,
        export_id: str,
        since_seq: int,
        cutoff_h: int,
        fact_count: int,
        manifest_digest: str,
        legacy_rows: list[sqlite3.Row],
    ) -> list[dict]:
        if len(legacy_rows) != fact_count:
            raise IngestConflictError(
                f"legacy_migration_cardinality_mismatch: export_id={export_id} "
                f"obs_exports.fact_count={fact_count} != obs_facts rows={len(legacy_rows)}"
            )
        parsed_facts: list[dict] = []
        prev_seq = since_seq
        for row in legacy_rows:
            row_seq = int(row["seq"])
            row_inv = str(row["invocation_id"])
            row_kind = str(row["kind"])
            try:
                fact_obj = json.loads(str(row["fact_json"]))
            except (ValueError, TypeError) as exc:
                raise IngestConflictError(
                    f"legacy_migration_invalid_fact_json: export_id={export_id} seq={row_seq}: {exc}"
                ) from None
            if not isinstance(fact_obj, dict):
                raise IngestConflictError(
                    f"legacy_migration_invalid_fact_json: export_id={export_id} seq={row_seq} not a mapping"
                )
            json_seq = fact_obj.get("seq")
            if type(json_seq) is not int or json_seq != row_seq:
                raise IngestConflictError(
                    f"legacy_migration_row_json_mismatch: export_id={export_id} "
                    f"row seq={row_seq} != fact_json.seq={json_seq!r}"
                )
            if row_seq <= prev_seq or row_seq > cutoff_h:
                raise IngestConflictError(
                    f"legacy_migration_seq_out_of_range: export_id={export_id} "
                    f"seq={row_seq} outside ({prev_seq}, {cutoff_h}]"
                )
            prev_seq = row_seq
            json_inv = fact_obj.get("invocation_id")
            if type(json_inv) is not str or json_inv != row_inv:
                raise IngestConflictError(
                    f"legacy_migration_row_json_mismatch: export_id={export_id} seq={row_seq} "
                    f"row invocation_id={row_inv!r} != fact_json.invocation_id={json_inv!r}"
                )
            json_kind = fact_obj.get("kind")
            if type(json_kind) is not str or json_kind != row_kind:
                raise IngestConflictError(
                    f"legacy_migration_row_json_mismatch: export_id={export_id} seq={row_seq} "
                    f"row kind={row_kind!r} != fact_json.kind={json_kind!r}"
                )
            parsed_facts.append(fact_obj)
        if compute_manifest_digest(parsed_facts) != manifest_digest:
            raise IngestConflictError(
                f"legacy_migration_manifest_mismatch: export_id={export_id} "
                f"computed manifest_digest != obs_exports.manifest_digest"
            )
        return parsed_facts

    def _reconcile_legacy_store(self, con: sqlite3.Connection) -> None:
        """Reconcile and verify obs_exports / obs_facts / v2 tables transactionally.

        Runs whenever obs_facts exists (initial v1->v2 migration, v2->v1 rollback->v2 reopen,
        and subsequent reopens with retained legacy rows). Strictly requires all six persisted
        receipt_json fields, distinguishes v2-only batches from batches with retained legacy rows,
        verifies retained legacy rows against committed v2 memberships, and rolls back cleanly on
        any inconsistency while keeping all original bytes untouched.
        """
        orphans = con.execute(
            "SELECT f.export_id, f.seq FROM obs_facts f "
            "LEFT JOIN obs_exports e ON f.export_id = e.export_id "
            "WHERE e.export_id IS NULL ORDER BY f.export_id ASC, f.seq ASC LIMIT 1"
        ).fetchone()
        if orphans is not None:
            raise IngestConflictError(
                f"legacy_migration_orphan_fact: obs_facts row ({orphans['export_id']}, seq={orphans['seq']}) "
                f"has no matching obs_exports receipt"
            )

        export_rows = con.execute(
            "SELECT export_id, producer_id, incarnation, reader_revision, since_seq, cutoff_h, "
            "fact_count, manifest_digest, content_digest, prefix_status, receipt_json "
            "FROM obs_exports ORDER BY export_id ASC"
        ).fetchall()

        for erow in export_rows:
            export_id = str(erow["export_id"])
            producer_id = str(erow["producer_id"])
            incarnation = str(erow["incarnation"])
            projection_version = str(erow["reader_revision"])
            since_seq = int(erow["since_seq"])
            cutoff_h = int(erow["cutoff_h"])
            fact_count = int(erow["fact_count"])
            manifest_digest = str(erow["manifest_digest"])
            stream = "invocations"

            # Always verify receipt range, export_id, and all six persisted receipt_json fields
            if since_seq < 0 or cutoff_h < since_seq or fact_count < 0:
                raise IngestConflictError(
                    f"legacy_migration_invalid_range: export_id={export_id} "
                    f"since={since_seq} cutoff_h={cutoff_h} fact_count={fact_count}"
                )
            expected_export_id = compute_export_id(
                producer_id, incarnation, projection_version, since_seq, cutoff_h
            )
            if export_id != expected_export_id:
                raise IngestConflictError(
                    f"legacy_migration_export_id_mismatch: export_id={export_id} != expected {expected_export_id}"
                )
            self._validate_receipt_json(erow)

            committed = con.execute(
                "SELECT m.member_order, m.producer_id, m.stream, m.incarnation, "
                "m.projection_version, m.seq, c.fact_json "
                "FROM obs_export_memberships m "
                "JOIN obs_canonical_facts c "
                "  ON c.producer_id = m.producer_id "
                " AND c.stream = m.stream "
                " AND c.incarnation = m.incarnation "
                " AND c.projection_version = m.projection_version "
                " AND c.seq = m.seq "
                "WHERE m.export_id = ? ORDER BY m.member_order ASC",
                (export_id,),
            ).fetchall()
            v2_mem_count = len(committed)

            legacy_rows = con.execute(
                "SELECT seq, invocation_id, kind, fact_json "
                "FROM obs_facts WHERE export_id = ? ORDER BY seq ASC",
                (export_id,),
            ).fetchall()

            if v2_mem_count > 0:
                if v2_mem_count != fact_count:
                    raise IngestConflictError(
                        f"legacy_migration_v2_membership_mismatch: export_id={export_id} "
                        f"v2 memberships={v2_mem_count} != fact_count={fact_count}"
                    )
                committed_facts = [json.loads(str(crow["fact_json"])) for crow in committed]
                if compute_manifest_digest(committed_facts) != manifest_digest:
                    raise IngestConflictError(
                        f"legacy_migration_v2_manifest_mismatch: export_id={export_id} "
                        f"committed v2 manifest_digest != obs_exports.manifest_digest"
                    )
                if legacy_rows:
                    # Already-migrated batch with retained legacy rows: prove retained rows still
                    # match receipt and committed v2 memberships byte-for-byte.
                    parsed_legacy = self._parse_and_validate_legacy_rows(
                        export_id, since_seq, cutoff_h, fact_count, manifest_digest, legacy_rows
                    )
                    for idx, (crow, fact_obj) in enumerate(zip(committed, parsed_legacy)):
                        if (
                            int(crow["member_order"]) != idx
                            or str(crow["producer_id"]) != producer_id
                            or str(crow["stream"]) != stream
                            or str(crow["incarnation"]) != incarnation
                            or str(crow["projection_version"]) != projection_version
                            or int(crow["seq"]) != fact_obj["seq"]
                            or str(crow["fact_json"]) != canonical_json(fact_obj)
                        ):
                            raise IngestConflictError(
                                f"legacy_migration_retained_divergence: export_id={export_id} "
                                f"retained obs_facts[{idx}] diverges from committed v2 membership"
                            )
                # Pure v2-only batch (no legacy rows): receipt + v2 memberships + manifest verified.
                continue

            # v2_mem_count == 0: either valid empty export (fact_count == 0 and no legacy rows)
            # or a legacy-only batch to reconcile into v2 tables.
            parsed_facts = self._parse_and_validate_legacy_rows(
                export_id, since_seq, cutoff_h, fact_count, manifest_digest, legacy_rows
            )

            for order_idx, fact_obj in enumerate(parsed_facts):
                seq = fact_obj["seq"]
                canon_fact = canonical_json(fact_obj)
                fact_digest = sha256_text(canon_fact)
                existing = con.execute(
                    "SELECT fact_json FROM obs_canonical_facts "
                    "WHERE producer_id=? AND stream=? AND incarnation=? AND projection_version=? AND seq=?",
                    (producer_id, stream, incarnation, projection_version, seq),
                ).fetchone()
                if existing is not None:
                    if str(existing["fact_json"]) != canon_fact:
                        raise IngestConflictError(
                            f"legacy_migration_conflict: unequal same-projection content at "
                            f"({producer_id}, {stream}, {incarnation}, {projection_version}, seq={seq})"
                        )
                else:
                    con.execute(
                        "INSERT INTO obs_canonical_facts "
                        "(producer_id, stream, incarnation, projection_version, seq, "
                        "invocation_id, kind, fact_digest, fact_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            producer_id,
                            stream,
                            incarnation,
                            projection_version,
                            seq,
                            fact_obj["invocation_id"],
                            fact_obj["kind"],
                            fact_digest,
                            canon_fact,
                        ),
                    )
                con.execute(
                    "INSERT INTO obs_export_memberships "
                    "(export_id, member_order, producer_id, stream, incarnation, projection_version, seq) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (export_id, order_idx, producer_id, stream, incarnation, projection_version, seq),
                )

    def _init_or_migrate(self) -> None:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            tables = {
                row["name"]
                for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            has_legacy = "obs_facts" in tables
            self._create_v2_tables(con)

            if has_legacy:
                # C276/C130/C281: run reconciliation whenever obs_facts exists (initial migration OR
                # v2->v1 rollback write->v2 reopen), retaining all original obs_facts bytes untouched.
                self._reconcile_legacy_store(con)
            con.execute("INSERT OR REPLACE INTO obs_schema_meta (key, value) VALUES ('schema_version', '2')")
            con.execute("COMMIT")
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def physical_occurrence_count(self) -> int:
        with self._connect() as con:
            row = con.execute(
                "SELECT COUNT(*) AS n FROM (SELECT DISTINCT producer_id, stream, incarnation, seq FROM obs_canonical_facts)"
            ).fetchone()
            return int(row["n"])

    def representation_count(self) -> int:
        with self._connect() as con:
            row = con.execute("SELECT COUNT(*) AS n FROM obs_canonical_facts").fetchone()
            return int(row["n"])

    def membership_count(self) -> int:
        with self._connect() as con:
            row = con.execute("SELECT COUNT(*) AS n FROM obs_export_memberships").fetchone()
            return int(row["n"])

    def ingest(self, payload: dict) -> dict[str, Any]:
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

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            existing = con.execute(
                "SELECT export_id, producer_id, incarnation, reader_revision, since_seq, cutoff_h, "
                "fact_count, manifest_digest, content_digest, receipt_json "
                "FROM obs_exports WHERE export_id = ?",
                (export_id,),
            ).fetchone()
            if existing is not None:
                if not (
                    existing["producer_id"] == producer_id
                    and existing["reader_revision"] == projection_version
                    and int(existing["since_seq"]) == since
                    and existing["content_digest"] == content_digest
                    and existing["manifest_digest"] == manifest_digest
                    and int(existing["cutoff_h"]) == cutoff_h
                    and int(existing["fact_count"]) == member_count
                    and existing["incarnation"] == incarnation
                ):
                    con.execute("ROLLBACK")
                    raise IngestConflictError(
                        f"export_id {export_id} already committed with different content or manifest digest"
                    )
                self._validate_receipt_json(existing)
                committed = con.execute(
                    "SELECT m.member_order, m.producer_id, m.stream, m.incarnation, "
                    "m.projection_version, m.seq, c.fact_json "
                    "FROM obs_export_memberships m "
                    "JOIN obs_canonical_facts c "
                    "  ON c.producer_id = m.producer_id "
                    " AND c.stream = m.stream "
                    " AND c.incarnation = m.incarnation "
                    " AND c.projection_version = m.projection_version "
                    " AND c.seq = m.seq "
                    "WHERE m.export_id = ? ORDER BY m.member_order ASC",
                    (export_id,),
                ).fetchall()
                if len(committed) != member_count:
                    con.execute("ROLLBACK")
                    raise IngestConflictError(
                        f"duplicate_membership_mismatch: export_id={export_id} has "
                        f"{len(committed)} committed v2 memberships, expected {member_count}"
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
                        con.execute("ROLLBACK")
                        raise IngestConflictError(
                            f"duplicate_membership_mismatch: export_id={export_id} member[{idx}] "
                            f"committed representation diverges from incoming payload"
                        )
                con.execute("COMMIT")
                return {
                    "status": "duplicate_converged",
                    "export_id": export_id,
                    "content_digest": content_digest,
                    "manifest_digest": manifest_digest,
                    "cutoff_h": cutoff_h,
                    "count": member_count,
                    "incarnation": incarnation,
                }

            receipt = {
                "export_id": export_id,
                "content_digest": content_digest,
                "manifest_digest": manifest_digest,
                "cutoff_h": cutoff_h,
                "count": member_count,
                "incarnation": incarnation,
            }
            con.execute(
                "INSERT INTO obs_exports (export_id, producer_id, incarnation, reader_revision, "
                "since_seq, cutoff_h, fact_count, manifest_digest, content_digest, prefix_status, receipt_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                prior = con.execute(
                    "SELECT fact_json FROM obs_canonical_facts "
                    "WHERE producer_id=? AND stream=? AND incarnation=? AND projection_version=? AND seq=?",
                    (producer_id, stream, incarnation, projection_version, seq),
                ).fetchone()
                if prior is not None:
                    if str(prior["fact_json"]) != canon_fact:
                        con.execute("ROLLBACK")
                        raise IngestConflictError(
                            f"overlapping export conflict at ({producer_id}, {stream}, {incarnation}, "
                            f"{projection_version}, seq={seq}): differing canonical content"
                        )
                else:
                    con.execute(
                        "INSERT INTO obs_canonical_facts "
                        "(producer_id, stream, incarnation, projection_version, seq, "
                        "invocation_id, kind, fact_digest, fact_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                con.execute(
                    "INSERT INTO obs_export_memberships "
                    "(export_id, member_order, producer_id, stream, incarnation, projection_version, seq) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (export_id, idx, producer_id, stream, incarnation, projection_version, seq),
                )
            con.execute("COMMIT")
            return {"status": "accepted", **receipt}
        except BaseException:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()


def verify_exact_ack(spool_path: str | Path, ack: dict) -> dict:
    """Verify commit ACK status and exact typed binding across all six fields without deleting the spool."""
    path = Path(spool_path)
    payload = verify_spool_file(path)
    if not isinstance(ack, dict):
        raise AckMismatchError("ACK must be a mapping")
    status = ack.get("status")
    if type(status) is not str or status not in ("accepted", "duplicate_converged"):
        raise AckMismatchError(f"ACK status must be 'accepted' or 'duplicate_converged', got {status!r}")
    required: dict[str, Any] = {
        "export_id": payload["export_id"],
        "content_digest": payload["content_digest"],
        "manifest_digest": payload["manifest_digest"],
        "cutoff_h": payload["cutoff_h"],
        "count": len(payload["facts"]),
        "incarnation": payload["incarnation"],
    }
    for key, expected in required.items():
        if key not in ack:
            raise AckMismatchError(f"ACK missing {key}")
        actual = ack[key]
        # Exact type check prevents Python True == 1 or 1.0 == 1 confusion (C620)
        if type(actual) is not type(expected) or actual != expected:
            raise AckMismatchError(f"ACK typed mismatch on {key}")
    return payload


def release_spool_on_ack(spool_path: str | Path, ack: dict, *, recovery_qualified: bool = False) -> None:
    """Release the local spool ONLY on exact typed ACK AND explicit recovery_qualified=True (C239/C240/C271)."""
    verify_exact_ack(spool_path, ack)
    if recovery_qualified is not True:
        raise AckMismatchError("recovery_not_qualified: commit ACK alone does not authorize deleting replay spool")
    path = Path(spool_path)
    path.unlink()
    _fsync_dir(path.parent)
