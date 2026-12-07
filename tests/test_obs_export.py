"""Native tests for OBS-01 fixed-H capture, durable spool, atomic ingest, exact ACK, and C266 controls."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from custodium.catalog import Catalog
from custodium.obs_export import (
    AckMismatchError,
    CentralIngestStore,
    ExportAborted,
    ExportBudgets,
    IngestConflictError,
    PriorCheckpoint,
    capture_export_spool,
    compute_content_digest,
    compute_manifest_digest,
    release_spool_on_ack,
    scan_spool_dir,
)


def _seed_catalog(path: Path) -> None:
    cat = Catalog(path)
    # Create 3 invocations and 4 observation facts (inv-A: 2 facts, inv-B: 2 facts, inv-C: ledger-only)
    with sqlite3.connect(path) as con:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute(
            "INSERT INTO invocations (invocation_id, actor, request_digest, request, state, steps, created_at, updated_at, generation) "
            "VALUES ('inv-A', 'a/1', 'rd-a', '{}', 'succeeded', '[]', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z', 1)"
        )
        con.execute(
            "INSERT INTO invocations (invocation_id, actor, request_digest, request, state, steps, created_at, updated_at, generation) "
            "VALUES ('inv-B', 'a/1', 'rd-b', '{}', 'running', '[]', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z', 1)"
        )
        con.execute(
            "INSERT INTO invocations (invocation_id, actor, request_digest, request, state, steps, created_at, updated_at, generation) "
            "VALUES ('inv-C', 'a/1', 'rd-c', '{}', 'running', '[]', '2026-12-07T00:00:00Z', '2026-12-07T00:00:00Z', 1)"
        )
        obs_rows = [
            ("inv-A", 1, "ledger_create", {"schema": "custodium.obs/2", "state": "running", "request_digest": "secret-digest-drop"}),
            ("inv-A", 1, "ledger_final", {"schema": "custodium.obs/2", "state": "succeeded"}),
            ("inv-B", 1, "ledger_create", {"schema": "custodium.obs/2", "state": "running"}),
            ("inv-B", 1, "ledger_step", {"schema": "custodium.obs/2", "state": "running"}),
        ]
        for inv_id, gen, kind, fact in obs_rows:
            con.execute(
                "INSERT INTO invocation_observations (invocation_id, generation, kind, fact, created_at) "
                "VALUES (?, ?, ?, ?, '2026-12-07T00:00:01Z')",
                (inv_id, gen, kind, json.dumps(fact)),
            )
        con.commit()
    assert cat is not None


def test_fixed_h_excludes_mid_export_append_and_preserves_state_at_h_and_strips_request_digest(tmp_path: Path) -> None:
    cat_path = tmp_path / "catalog.db"
    spool_dir = tmp_path / "spool"
    _seed_catalog(cat_path)

    writer_ran = {"done": False}

    def mid_export_writer(page_no: int, _cursor: int) -> None:
        if page_no == 1 and not writer_ran["done"]:
            with sqlite3.connect(cat_path) as wcon:
                wcon.execute("UPDATE invocations SET state = 'succeeded' WHERE invocation_id = 'inv-B'")
                wcon.execute(
                    "INSERT INTO invocation_observations (invocation_id, generation, kind, fact, created_at) "
                    "VALUES ('inv-B', 1, 'ledger_final', ?, '2026-12-07T00:00:05Z')",
                    (json.dumps({"schema": "custodium.obs/2", "state": "succeeded"}),),
                )
                wcon.commit()
            writer_ran["done"] = True

    spool_path, payload = capture_export_spool(
        cat_path,
        spool_dir,
        producer_id="prod-1",
        incarnation="inc-1",
        since=0,
        budgets=ExportBudgets(page_size=2, max_pages=10),
        after_page_hook=mid_export_writer,
    )
    assert writer_ran["done"] is True
    assert spool_path.exists()
    assert payload["cutoff_h"] == 4
    assert payload["count"] == 4
    assert [f["seq"] for f in payload["facts"]] == [1, 2, 3, 4]
    # Private value-free projection: request_digest must be stripped
    assert all("request_digest" not in f for f in payload["facts"])
    # State reconstructed as of H=4, not post-H mutation
    assert payload["state_at_h"] == {"inv-A": "succeeded", "inv-B": "running"}
    # Ledger-only inv-C reported as explicit gap
    assert payload["coverage_gaps"] == [{"kind": "ledger_without_observation", "invocation_id": "inv-C"}]
    assert payload["prefix_status"] == "COMPLETE_FROM_ORIGIN"


def test_c266_inverted_cutoff_refused_and_valid_since_eq_h_and_qualified_checkpoint(tmp_path: Path) -> None:
    cat_path = tmp_path / "catalog.db"
    spool_dir = tmp_path / "spool"
    _seed_catalog(cat_path)

    # Inverted range since > H must refuse with zero spool
    with pytest.raises(ExportAborted) as exc:
        capture_export_spool(cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=4, cutoff_h=3)
    assert exc.value.reason == "inverted_range"
    assert not list(spool_dir.glob("*.spool.json")) if spool_dir.exists() else True

    # Valid empty delta since == H without prior checkpoint marks prefix UNKNOWN (no false gap for inv-A)
    _, empty_unqual = capture_export_spool(
        cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=4, cutoff_h=4
    )
    assert empty_unqual["count"] == 0
    assert empty_unqual["prefix_status"] == "UNKNOWN"
    assert empty_unqual["coverage_gaps"] == [{"kind": "prior_prefix_unqualified", "invocation_id": "*"}]

    # Misbound checkpoint refuses
    bad_cp = PriorCheckpoint(
        producer_id="p1", incarnation="wrong-inc", cutoff_h=3, manifest_digest="abc", invocation_states={"inv-A": "succeeded"}
    )
    with pytest.raises(ExportAborted) as exc2:
        capture_export_spool(
            cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, prior_checkpoint=bad_cp
        )
    assert exc2.value.reason == "checkpoint_mismatch"

    # Qualified prior checkpoint at since=3 excludes prior-only inv-A from gaps and reports only inv-C
    good_cp = PriorCheckpoint(
        producer_id="p1",
        incarnation="inc1",
        cutoff_h=3,
        manifest_digest="d-prior",
        invocation_states={"inv-A": "succeeded", "inv-B": "running"},
    )
    _, qual_payload = capture_export_spool(
        cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4, prior_checkpoint=good_cp
    )
    assert qual_payload["count"] == 1
    assert [f["seq"] for f in qual_payload["facts"]] == [4]
    assert qual_payload["prefix_status"] == "QUALIFIED_CHECKPOINT"
    assert qual_payload["state_at_h"] == {"inv-A": "succeeded", "inv-B": "running"}
    assert qual_payload["coverage_gaps"] == [{"kind": "ledger_without_observation", "invocation_id": "inv-C"}]


@pytest.mark.parametrize(
    ("budgets", "expected_reason"),
    [
        (ExportBudgets(page_size=2, max_pages=1), "max_pages"),
        (ExportBudgets(page_size=2, max_rows=3), "max_rows"),
        (ExportBudgets(page_size=2, max_input_bytes=40), "max_input_bytes"),
        (ExportBudgets(page_size=2, max_output_bytes=80), "max_output_bytes"),
    ],
)
def test_cumulative_budgets_abort_without_spool_residue(tmp_path: Path, budgets: ExportBudgets, expected_reason: str) -> None:
    cat_path = tmp_path / "catalog.db"
    spool_dir = tmp_path / "spool"
    _seed_catalog(cat_path)

    with pytest.raises(ExportAborted) as exc:
        capture_export_spool(cat_path, spool_dir, producer_id="p1", incarnation="inc1", budgets=budgets)
    assert exc.value.reason == expected_reason
    assert not spool_dir.exists() or list(spool_dir.iterdir()) == []


def test_atomic_ingest_replay_conflict_lost_response_exact_ack_and_restart_scan(tmp_path: Path) -> None:
    cat_path = tmp_path / "catalog.db"
    spool_dir = tmp_path / "spool"
    central_db = tmp_path / "central.db"
    _seed_catalog(cat_path)

    spool_path, payload = capture_export_spool(cat_path, spool_dir, producer_id="p1", incarnation="inc1")
    # Delete source DB after capture to prove spool replay does not depend on source remaining open or present
    cat_path.unlink()

    store = CentralIngestStore(central_db)
    ack1 = store.ingest(payload)
    assert ack1["status"] == "accepted"

    # Simulated lost response after commit: replay the exact immutable spool -> converges
    ack2 = store.ingest(payload)
    assert ack2["status"] == "duplicate_converged"
    assert ack2["export_id"] == ack1["export_id"]

    # Same export_id with different valid content -> conflict
    tampered = json.loads(json.dumps(payload))
    tampered["facts"][0]["state"] = "failed"
    tampered["manifest_digest"] = compute_manifest_digest(tampered["facts"])
    tampered["content_digest"] = compute_content_digest(tampered)
    with pytest.raises(IngestConflictError):
        store.ingest(tampered)

    # Wrong/incomplete ACK retains spool
    for bad_field in ("export_id", "content_digest", "manifest_digest", "cutoff_h", "count", "incarnation"):
        bad_ack = dict(ack2)
        bad_ack[bad_field] = "WRONG" if isinstance(bad_ack[bad_field], str) else -1
        with pytest.raises(AckMismatchError):
            release_spool_on_ack(spool_path, bad_ack)
        assert spool_path.exists()

    # Restart scan cleans orphan .tmp files and flags corrupt spools while keeping valid spool
    orphan_tmp = spool_dir / ".tmp-orphan-999.json"
    orphan_tmp.write_text("{partial", encoding="utf-8")
    corrupt_spool = spool_dir / "deadbeef.spool.json"
    corrupt_spool.write_text('{"schema":"custodium.obs-export/1","facts":[]}', encoding="utf-8")

    scan = scan_spool_dir(spool_dir)
    assert orphan_tmp in scan["cleaned_tmp"] and not orphan_tmp.exists()
    assert scan["valid"] == [spool_path]
    assert scan["corrupt"] == [corrupt_spool]

    # Exact ACK releases spool
    release_spool_on_ack(spool_path, ack2)
    assert not spool_path.exists()
