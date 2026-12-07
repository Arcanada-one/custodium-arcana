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


def verify_spool_file(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != OBS_EXPORT_SCHEMA:
        raise ExportAborted("corrupt_spool", "spool schema mismatch")
    facts = data.get("facts")
    if not isinstance(facts, list):
        raise ExportAborted("corrupt_spool", "spool facts missing")
    expected_manifest = compute_manifest_digest(facts)
    if data.get("manifest_digest") != expected_manifest:
        raise ExportAborted("corrupt_spool", "manifest digest mismatch")
    expected_content = compute_content_digest(data)
    if data.get("content_digest") != expected_content:
        raise ExportAborted("corrupt_spool", "content digest mismatch")
    expected_id = compute_export_id(
        str(data["producer_id"]),
        str(data["incarnation"]),
        str(data["reader_revision"]),
        int(data["since"]),
        int(data["cutoff_h"]),
    )
    if data.get("export_id") != expected_id:
        raise ExportAborted("corrupt_spool", "export_id mismatch")
    return data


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
    """Atomic central ingest for OBS-01 export batches with idempotent replay and conflict refusal."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.executescript(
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
                );
                CREATE TABLE IF NOT EXISTS obs_facts (
                  export_id TEXT NOT NULL,
                  seq INTEGER NOT NULL,
                  invocation_id TEXT NOT NULL,
                  kind TEXT NOT NULL,
                  fact_json TEXT NOT NULL,
                  PRIMARY KEY (export_id, seq),
                  FOREIGN KEY (export_id) REFERENCES obs_exports(export_id)
                );
                """
            )

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
        return con

    def ingest(self, payload: dict) -> dict[str, Any]:
        export_id = str(payload["export_id"])
        manifest_digest = str(payload["manifest_digest"])
        content_digest = str(payload["content_digest"])
        if compute_manifest_digest(payload["facts"]) != manifest_digest:
            raise IngestConflictError("manifest_digest does not match facts")
        if compute_content_digest(payload) != content_digest:
            raise IngestConflictError("content_digest does not match payload")

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            existing = con.execute(
                "SELECT export_id, incarnation, cutoff_h, fact_count, manifest_digest, content_digest "
                "FROM obs_exports WHERE export_id = ?",
                (export_id,),
            ).fetchone()
            if existing is not None:
                if (
                    existing["content_digest"] == content_digest
                    and existing["manifest_digest"] == manifest_digest
                    and int(existing["cutoff_h"]) == int(payload["cutoff_h"])
                    and int(existing["fact_count"]) == int(payload["count"])
                    and existing["incarnation"] == str(payload["incarnation"])
                ):
                    con.execute("COMMIT")
                    return {
                        "status": "duplicate_converged",
                        "export_id": export_id,
                        "content_digest": content_digest,
                        "manifest_digest": manifest_digest,
                        "cutoff_h": int(payload["cutoff_h"]),
                        "count": int(payload["count"]),
                        "incarnation": str(payload["incarnation"]),
                    }
                con.execute("ROLLBACK")
                raise IngestConflictError(
                    f"export_id {export_id} already committed with different content or manifest digest"
                )

            receipt = {
                "export_id": export_id,
                "content_digest": content_digest,
                "manifest_digest": manifest_digest,
                "cutoff_h": int(payload["cutoff_h"]),
                "count": int(payload["count"]),
                "incarnation": str(payload["incarnation"]),
            }
            con.execute(
                "INSERT INTO obs_exports (export_id, producer_id, incarnation, reader_revision, "
                "since_seq, cutoff_h, fact_count, manifest_digest, content_digest, prefix_status, receipt_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    export_id,
                    str(payload["producer_id"]),
                    str(payload["incarnation"]),
                    str(payload["reader_revision"]),
                    int(payload["since"]),
                    int(payload["cutoff_h"]),
                    int(payload["count"]),
                    manifest_digest,
                    content_digest,
                    str(payload["prefix_status"]),
                    canonical_json(receipt),
                ),
            )
            for f in payload["facts"]:
                con.execute(
                    "INSERT INTO obs_facts (export_id, seq, invocation_id, kind, fact_json) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (export_id, int(f["seq"]), str(f["invocation_id"]), str(f["kind"]), canonical_json(f)),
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
        "export_id": str(payload["export_id"]),
        "content_digest": str(payload["content_digest"]),
        "manifest_digest": str(payload["manifest_digest"]),
        "cutoff_h": int(payload["cutoff_h"]),
        "count": int(payload["count"]),
        "incarnation": str(payload["incarnation"]),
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
