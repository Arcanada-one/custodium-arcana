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

    # Exact ACK without recovery qualification retains spool (C239/C240/C271)
    with pytest.raises(AckMismatchError):
        release_spool_on_ack(spool_path, ack2)
    assert spool_path.exists()

    # Exact ACK with wrong status or bool/float type confusion retains spool (C620)
    bad_status = dict(ack2, status="pending")
    with pytest.raises(AckMismatchError):
        release_spool_on_ack(spool_path, bad_status, recovery_qualified=True)
    assert spool_path.exists()

    float_cutoff = dict(ack2, cutoff_h=float(ack2["cutoff_h"]))
    with pytest.raises(AckMismatchError):
        release_spool_on_ack(spool_path, float_cutoff, recovery_qualified=True)
    assert spool_path.exists()

    # Exact ACK with explicit recovery_qualified=True releases spool
    release_spool_on_ack(spool_path, ack2, recovery_qualified=True)
    assert not spool_path.exists()


def test_c620_c271_no_clobber_spool_converges_identical_and_refuses_different_bytes(tmp_path: Path) -> None:
    cat_path = tmp_path / "catalog.db"
    spool_dir = tmp_path / "spool"
    _seed_catalog(cat_path)

    # First capture with no checkpoint
    spool1, payload1 = capture_export_spool(cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4)
    orig_bytes = spool1.read_bytes()

    # Identical re-capture converges cleanly and keeps exact bytes
    spool1_again, _ = capture_export_spool(cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4)
    assert spool1_again == spool1
    assert spool1.read_bytes() == orig_bytes

    # Same export_id (same producer/incarnation/since/H) with different content (e.g. checkpoint binding)
    # MUST refuse with spool_conflict and retain original bytes untouched!
    cp = PriorCheckpoint(
        producer_id="p1",
        incarnation="inc1",
        cutoff_h=3,
        manifest_digest="d-prior",
        invocation_states={"inv-A": "succeeded", "inv-B": "running"},
    )
    with pytest.raises(ExportAborted) as exc:
        capture_export_spool(
            cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4, prior_checkpoint=cp
        )
    assert exc.value.reason == "spool_conflict"
    assert spool1.read_bytes() == orig_bytes


def test_c620_bool_count_type_confusion_rejected(tmp_path: Path) -> None:
    cat_path = tmp_path / "catalog.db"
    spool_dir = tmp_path / "spool"
    central_db = tmp_path / "central.db"
    _seed_catalog(cat_path)

    # Capture 1 fact (seq 4) so count == 1, then pass count=True (Python True == 1)
    spool_path, payload = capture_export_spool(cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4)
    assert payload["count"] == 1
    ack = CentralIngestStore(central_db).ingest(payload)
    bool_count_ack = dict(ack, count=True)
    with pytest.raises(AckMismatchError):
        release_spool_on_ack(spool_path, bool_count_ack, recovery_qualified=True)
    assert spool_path.exists()


def test_c271_historical_cutoff_below_max_marks_ledger_unknown_and_final_envelope_budgeted(tmp_path: Path) -> None:
    cat_path = tmp_path / "catalog.db"
    spool_dir = tmp_path / "spool"
    _seed_catalog(cat_path)

    # Historical cutoff H=2 < max_seq=4 must NOT compare against live ledger at seq=4
    _, hist = capture_export_spool(cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=0, cutoff_h=2)
    assert hist["cutoff_h"] == 2
    assert hist["ledger_comparison"] == "UNKNOWN_HISTORICAL_CUTOFF"
    assert hist["coverage_gaps"] == [{"kind": "historical_ledger_unqualified", "invocation_id": "*"}]

    # Empty delta since==H still charges final envelope bytes against max_output_bytes
    with pytest.raises(ExportAborted) as exc:
        capture_export_spool(
            cat_path,
            spool_dir,
            producer_id="p1",
            incarnation="inc1",
            since=4,
            cutoff_h=4,
            budgets=ExportBudgets(max_output_bytes=50),
        )
    assert exc.value.reason == "max_output_bytes"


def test_c621_c272_dir_fsync_uncertain_retry_must_sync_before_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno
    from custodium import obs_export as mod

    cat_path = tmp_path / "catalog.db"
    spool_dir = tmp_path / "spool"
    spool_dir.mkdir(parents=True, exist_ok=True)
    _seed_catalog(cat_path)

    calls: list[Path] = []
    outcomes = [
        OSError(errno.EIO, "simulated dir fsync failure #1"),
        OSError(errno.EIO, "simulated dir fsync failure #2"),
        None,
    ]
    real_fsync_dir = mod._fsync_dir

    def flaky_fsync_dir(directory: Path) -> None:
        if directory == spool_dir:
            calls.append(directory)
            outcome = outcomes.pop(0) if outcomes else None
            if outcome is not None:
                raise outcome
        real_fsync_dir(directory)

    monkeypatch.setattr(mod, "_fsync_dir", flaky_fsync_dir)

    # 1. Initial post-link dir fsync fails -> dir_fsync_uncertain; visible bytes remain intact
    with pytest.raises(ExportAborted) as exc1:
        capture_export_spool(cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4)
    assert exc1.value.reason == "dir_fsync_uncertain"
    spools = list(spool_dir.glob("*.spool.json"))
    assert len(spools) == 1
    orig_bytes = spools[0].read_bytes()

    # 2. Identical retry while dir fsync still fails -> MUST NOT return success; retains bytes and uncertainty
    with pytest.raises(ExportAborted) as exc2:
        capture_export_spool(cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4)
    assert exc2.value.reason == "dir_fsync_uncertain"
    assert spools[0].read_bytes() == orig_bytes

    # 3. Conflict bytes after dir_fsync_uncertain MUST still raise spool_conflict and preserve original bytes
    cp = PriorCheckpoint(
        producer_id="p1",
        incarnation="inc1",
        cutoff_h=3,
        manifest_digest="d-prior",
        invocation_states={"inv-A": "succeeded", "inv-B": "running"},
    )
    with pytest.raises(ExportAborted) as exc_conflict:
        capture_export_spool(
            cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4, prior_checkpoint=cp
        )
    assert exc_conflict.value.reason == "spool_conflict"
    assert spools[0].read_bytes() == orig_bytes

    # 4. Identical retry once dir fsync succeeds -> returns final_path only after durability barrier
    spool_ok, payload_ok = capture_export_spool(
        cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4
    )
    assert spool_ok == spools[0]
    assert spool_ok.read_bytes() == orig_bytes
    assert payload_ok["count"] == 1
    assert calls == [spool_dir, spool_dir, spool_dir]


def test_c621_concurrent_identical_writers_and_restart_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading
    from custodium import obs_export as mod

    cat_path = tmp_path / "catalog.db"
    spool_dir = tmp_path / "spool"
    _seed_catalog(cat_path)

    fsync_calls: list[Path] = []
    real_fsync_dir = mod._fsync_dir
    lock = threading.Lock()

    def tracking_fsync_dir(directory: Path) -> None:
        with lock:
            fsync_calls.append(directory)
        real_fsync_dir(directory)

    monkeypatch.setattr(mod, "_fsync_dir", tracking_fsync_dir)

    barrier = threading.Barrier(2)
    results: list[Path] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            barrier.wait(timeout=5)
            path, _ = capture_export_spool(
                cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4
            )
            with lock:
                results.append(path)
        except BaseException as exc:  # pragma: no cover - asserted empty
            with lock:
                errors.append(exc)

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert not errors
    assert len(results) == 2
    assert results[0] == results[1]
    assert not list(spool_dir.glob(".tmp-*"))
    # Both writers (winner + identical-bytes converger) executed the directory fsync barrier on spool_dir
    assert fsync_calls.count(spool_dir) >= 2

    # Separate restart scan verifies the pending spool cleanly
    scanned = mod.scan_spool_dir(spool_dir)
    assert scanned["valid"] == [results[0]]
    assert scanned["cleaned_tmp"] == []
    assert scanned["corrupt"] == []
    assert mod.verify_spool_file(results[0])["count"] == 1


def test_c622_c273_c250_parent_dir_fsync_retry_concurrent_and_nested_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno
    import threading
    from custodium import obs_export as mod

    cat_path = tmp_path / "catalog.db"
    _seed_catalog(cat_path)

    # 1. Nested missing ancestors (2 missing levels) MUST be refused cleanly without creating directories
    nested_spool = tmp_path / "missing_l1" / "missing_l2" / "spool"
    with pytest.raises(ExportAborted) as exc_nested:
        capture_export_spool(cat_path, nested_spool, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4)
    assert exc_nested.value.reason == "spool_parent_missing"
    assert not (tmp_path / "missing_l1").exists()

    # 2. First mkdir succeeds, parent fsync fails (EIO) -> dir_fsync_uncertain; retry while EIO persists
    #    MUST STILL refuse with dir_fsync_uncertain (must not bypass parent barrier because spool_dir exists);
    #    only after parent barrier succeeds does capture succeed with both parent and child barriers passed.
    spool_dir = tmp_path / "fresh_spool"
    parent_dir = tmp_path
    fsync_log: list[Path] = []
    parent_outcomes = [
        OSError(errno.EIO, "simulated parent dir fsync failure #1"),
        OSError(errno.EIO, "simulated parent dir fsync failure #2"),
        None,
    ]
    real_fsync_dir = mod._fsync_dir

    def flaky_parent_fsync(directory: Path) -> None:
        fsync_log.append(directory)
        if directory == parent_dir:
            outcome = parent_outcomes.pop(0) if parent_outcomes else None
            if outcome is not None:
                raise outcome
        real_fsync_dir(directory)

    monkeypatch.setattr(mod, "_fsync_dir", flaky_parent_fsync)

    with pytest.raises(ExportAborted) as exc1:
        capture_export_spool(cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4)
    assert exc1.value.reason == "dir_fsync_uncertain"
    assert spool_dir.is_dir()

    # Retry while parent EIO persists MUST still fail with dir_fsync_uncertain
    with pytest.raises(ExportAborted) as exc2:
        capture_export_spool(cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4)
    assert exc2.value.reason == "dir_fsync_uncertain"
    assert spool_dir.is_dir()

    # Third attempt once parent fsync succeeds -> completes both parent_dir and spool_dir barriers
    spool_path, payload = capture_export_spool(
        cat_path, spool_dir, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4
    )
    assert spool_path.exists()
    assert payload["count"] == 1
    assert fsync_log == [parent_dir, parent_dir, parent_dir, spool_dir]

    # 3. Simultaneous first writers on a fresh spool_dir: BOTH execute parent_dir and spool_dir barriers
    race_spool = tmp_path / "race_spool"
    race_log: list[Path] = []
    lock = threading.Lock()

    def tracking_fsync(directory: Path) -> None:
        with lock:
            race_log.append(directory)
        real_fsync_dir(directory)

    monkeypatch.setattr(mod, "_fsync_dir", tracking_fsync)

    barrier = threading.Barrier(2)
    results: list[Path] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            barrier.wait(timeout=5)
            path, _ = capture_export_spool(
                cat_path, race_spool, producer_id="p1", incarnation="inc1", since=3, cutoff_h=4
            )
            with lock:
                results.append(path)
        except BaseException as exc:  # pragma: no cover - asserted empty
            with lock:
                errors.append(exc)

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert not errors
    assert len(results) == 2
    assert results[0] == results[1]
    assert race_log.count(parent_dir) >= 2
    assert race_log.count(race_spool) >= 2


def _seal_envelope(base: dict) -> dict:
    """Recompute manifest_digest, content_digest, and export_id so digest checks alone would pass."""
    from custodium.obs_export import compute_content_digest, compute_export_id, compute_manifest_digest

    env = dict(base)
    env["manifest_digest"] = compute_manifest_digest(env["facts"])
    if (
        type(env.get("producer_id")) is str
        and type(env.get("incarnation")) is str
        and type(env.get("reader_revision")) is str
        and type(env.get("since")) is int
        and type(env.get("cutoff_h")) is int
    ):
        env["export_id"] = compute_export_id(
            env["producer_id"], env["incarnation"], env["reader_revision"], env["since"], env["cutoff_h"]
        )
    env["content_digest"] = compute_content_digest(env)
    return env


def test_c625_c127_strict_cardinality_and_semantic_validation_refuse_before_mutation(tmp_path: Path) -> None:
    import json
    import sqlite3
    from custodium.obs_export import OBS_EXPORT_SCHEMA, verify_spool_file

    central_db = tmp_path / "central.db"
    store = CentralIngestStore(central_db)

    def make_valid(since: int = 0, cutoff_h: int = 2, facts: list[dict] | None = None, **overrides) -> dict:
        if facts is None:
            facts = [{"seq": 1, "invocation_id": "inv-1", "kind": "invocation", "state": "running"}]
        base = {
            "schema": OBS_EXPORT_SCHEMA,
            "producer_id": "p1",
            "incarnation": "inc1",
            "reader_revision": "rev1",
            "since": since,
            "cutoff_h": cutoff_h,
            "count": len(facts),
            "prefix_status": "COMPLETE",
            "facts": facts,
            "totals": {"rows": len(facts)},
        }
        base.update(overrides)
        return _seal_envelope(base)

    # Malformed self-sealed envelopes: over/under count, bool/float/str count, wrong totals.rows,
    # inverted range, out-of-range seq, duplicate/out-of-order seq, bad schema, digest mismatch
    bad_cases = [
        make_valid(count=2),  # over-count (1 fact, count=2)
        make_valid(count=0),  # under-count (1 fact, count=0)
        make_valid(count=True),  # bool count (True == 1)
        make_valid(count=1.0),  # float count
        make_valid(count="1"),  # string count
        make_valid(totals={"rows": 99}),  # totals.rows mismatch
        make_valid(since=3, cutoff_h=2, facts=[]),  # inverted range
        make_valid(since=1, cutoff_h=2, facts=[{"seq": 1, "invocation_id": "i", "kind": "k", "state": "s"}]),  # seq == since
        make_valid(since=0, cutoff_h=2, facts=[{"seq": 3, "invocation_id": "i", "kind": "k", "state": "s"}]),  # seq > cutoff_h
        make_valid(
            since=0,
            cutoff_h=3,
            facts=[
                {"seq": 2, "invocation_id": "i2", "kind": "k", "state": "s"},
                {"seq": 1, "invocation_id": "i1", "kind": "k", "state": "s"},
            ],
        ),  # out-of-order seq
        make_valid(
            since=0,
            cutoff_h=3,
            facts=[
                {"seq": 2, "invocation_id": "i2", "kind": "k", "state": "s"},
                {"seq": 2, "invocation_id": "i2", "kind": "k", "state": "s"},
            ],
        ),  # duplicate seq
        dict(make_valid(), schema="wrong-schema/1"),  # wrong schema
        dict(make_valid(), content_digest="0" * 64),  # digest mismatch
    ]

    for idx, bad in enumerate(bad_cases):
        with pytest.raises(IngestConflictError):
            store.ingest(bad)
        spool_file = tmp_path / f"bad-{idx}.spool.json"
        spool_file.write_text(json.dumps(bad), encoding="utf-8")
        with pytest.raises(ExportAborted):
            verify_spool_file(spool_file)

    # Zero receipts/facts committed after all refusals
    con = sqlite3.connect(str(central_db))
    assert con.execute("SELECT COUNT(*) FROM obs_exports").fetchone()[0] == 0
    con.close()

    # Valid count=0 (empty) and count=1 (sparse) accepted and idempotently replayed with exact cardinality
    empty_env = make_valid(since=2, cutoff_h=2, facts=[])
    ack0 = store.ingest(empty_env)
    assert ack0["status"] == "accepted" and type(ack0["count"]) is int and ack0["count"] == 0
    assert store.ingest(empty_env)["status"] == "duplicate_converged"

    one_env = make_valid(since=0, cutoff_h=2, facts=[{"seq": 2, "invocation_id": "inv-2", "kind": "invocation", "state": "succeeded"}])
    ack1 = store.ingest(one_env)
    assert ack1["status"] == "accepted" and type(ack1["count"]) is int and ack1["count"] == 1
    assert store.ingest(one_env)["status"] == "duplicate_converged"


def test_c276_c127_overlapping_fact_identity_projections_and_legacy_migration(tmp_path: Path) -> None:
    import sqlite3
    from custodium.obs_export import OBS_EXPORT_SCHEMA

    central_db = tmp_path / "overlap.db"
    store = CentralIngestStore(central_db)

    def make_batch(
        since: int,
        cutoff_h: int,
        facts: list[dict],
        *,
        producer_id: str = "p1",
        incarnation: str = "inc1",
        reader_revision: str = "proj/1",
        stream: str = "invocations",
    ) -> dict:
        return _seal_envelope(
            {
                "schema": OBS_EXPORT_SCHEMA,
                "producer_id": producer_id,
                "stream": stream,
                "incarnation": incarnation,
                "reader_revision": reader_revision,
                "since": since,
                "cutoff_h": cutoff_h,
                "count": len(facts),
                "prefix_status": "COMPLETE",
                "facts": facts,
                "totals": {"rows": len(facts)},
            }
        )

    batch_a = make_batch(
        0,
        3,
        [
            {"seq": 2, "invocation_id": "A", "kind": "invocation", "state": "running"},
            {"seq": 3, "invocation_id": "A", "kind": "invocation", "state": "succeeded"},
        ],
    )
    batch_b = make_batch(
        2,
        4,
        [
            {"seq": 3, "invocation_id": "A", "kind": "invocation", "state": "succeeded"},
            {"seq": 4, "invocation_id": "B", "kind": "invocation", "state": "running"},
        ],
    )
    ack_a = store.ingest(batch_a)
    ack_b = store.ingest(batch_b)
    assert ack_a["count"] == 2
    # ACK count is batch membership count (2), NOT new unique insertion count (1)
    assert ack_b["count"] == 2
    assert store.representation_count() == 3
    assert store.physical_occurrence_count() == 3
    assert store.membership_count() == 4

    # Unequal overlap (new seq 1 + conflicting seq 3) MUST refuse and roll back ENTIRE batch (no seq 1 leaked)
    batch_c_conflict = make_batch(
        0,
        4,
        [
            {"seq": 1, "invocation_id": "X", "kind": "invocation", "state": "running"},
            {"seq": 3, "invocation_id": "A", "kind": "invocation", "state": "failed"},
            {"seq": 4, "invocation_id": "B", "kind": "invocation", "state": "running"},
        ],
    )
    with pytest.raises(IngestConflictError):
        store.ingest(batch_c_conflict)
    assert store.representation_count() == 3
    assert store.membership_count() == 4

    # Distinct projection version for same physical occurrence stores separate representation
    # WITHOUT inflating physical occurrence count
    batch_proj2 = make_batch(
        2,
        3,
        [{"seq": 3, "invocation_id": "A", "kind": "invocation", "state": "succeeded", "extra": "v2"}],
        reader_revision="proj/2",
    )
    assert store.ingest(batch_proj2)["status"] == "accepted"
    assert store.representation_count() == 4
    assert store.physical_occurrence_count() == 3

    # Distinct producer/incarnation with same seq remains independent
    batch_other_p = make_batch(
        2,
        3,
        [{"seq": 3, "invocation_id": "OTHER", "kind": "invocation", "state": "failed"}],
        producer_id="p2",
    )
    assert store.ingest(batch_other_p)["status"] == "accepted"
    assert store.physical_occurrence_count() == 4

    # Legacy DB migration (C276/C130): actual old v1 receiver-generated valid exports with equal overlap
    # migrate cleanly while retaining original obs_facts rows; unequal same-projection conflict refuses!
    def _write_v1_receipt(con: sqlite3.Connection, env: dict) -> None:
        from custodium.obs_export import canonical_json

        receipt = {
            "export_id": env["export_id"],
            "content_digest": env["content_digest"],
            "manifest_digest": env["manifest_digest"],
            "cutoff_h": env["cutoff_h"],
            "count": env["count"],
            "incarnation": env["incarnation"],
        }
        con.execute(
            "INSERT INTO obs_exports (export_id, producer_id, incarnation, reader_revision, "
            "since_seq, cutoff_h, fact_count, manifest_digest, content_digest, prefix_status, receipt_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                env["export_id"],
                env["producer_id"],
                env["incarnation"],
                env["reader_revision"],
                env["since"],
                env["cutoff_h"],
                env["count"],
                env["manifest_digest"],
                env["content_digest"],
                env["prefix_status"],
                canonical_json(receipt),
            ),
        )
        for f in env["facts"]:
            con.execute(
                "INSERT INTO obs_facts (export_id, seq, invocation_id, kind, fact_json) VALUES (?, ?, ?, ?, ?)",
                (env["export_id"], int(f["seq"]), str(f["invocation_id"]), str(f["kind"]), canonical_json(f)),
            )

    cat_path = tmp_path / "v1_catalog.db"
    _seed_catalog(cat_path)
    _, real_env_a = capture_export_spool(
        cat_path, tmp_path / "v1_spool_a", producer_id="p1", incarnation="inc1", since=0, cutoff_h=3
    )
    _, real_env_b = capture_export_spool(
        cat_path, tmp_path / "v1_spool_b", producer_id="p1", incarnation="inc1", since=2, cutoff_h=4
    )

    legacy_ok_db = tmp_path / "legacy_ok.db"
    con = sqlite3.connect(str(legacy_ok_db))
    con.executescript(
        """
        CREATE TABLE obs_exports (
          export_id TEXT PRIMARY KEY, producer_id TEXT NOT NULL, incarnation TEXT NOT NULL,
          reader_revision TEXT NOT NULL, since_seq INTEGER NOT NULL, cutoff_h INTEGER NOT NULL,
          fact_count INTEGER NOT NULL, manifest_digest TEXT NOT NULL, content_digest TEXT NOT NULL,
          prefix_status TEXT NOT NULL, receipt_json TEXT NOT NULL
        );
        CREATE TABLE obs_facts (
          export_id TEXT NOT NULL, seq INTEGER NOT NULL, invocation_id TEXT NOT NULL,
          kind TEXT NOT NULL, fact_json TEXT NOT NULL, PRIMARY KEY (export_id, seq)
        );
        """
    )
    _write_v1_receipt(con, real_env_a)
    _write_v1_receipt(con, real_env_b)
    con.commit()
    con.close()

    migrated = CentralIngestStore(legacy_ok_db)
    assert migrated.representation_count() == 4
    assert migrated.membership_count() == len(real_env_a["facts"]) + len(real_env_b["facts"])
    assert migrated.ingest(real_env_a)["status"] == "duplicate_converged"
    assert migrated.ingest(real_env_b)["status"] == "duplicate_converged"
    con = sqlite3.connect(str(legacy_ok_db))
    assert con.execute("SELECT COUNT(*) FROM obs_facts").fetchone()[0] == (
        len(real_env_a["facts"]) + len(real_env_b["facts"])
    )  # original rows retained
    con.close()

    # Unequal same-projection conflict between two otherwise valid legacy exports refuses migration
    env_conflict_1 = make_batch(
        0, 3, [{"seq": 3, "invocation_id": "A", "kind": "invocation", "state": "succeeded"}]
    )
    env_conflict_2 = make_batch(
        2, 4, [{"seq": 3, "invocation_id": "A", "kind": "invocation", "state": "failed"}]
    )
    legacy_bad_db = tmp_path / "legacy_conflict.db"
    con = sqlite3.connect(str(legacy_bad_db))
    con.executescript(
        """
        CREATE TABLE obs_exports (
          export_id TEXT PRIMARY KEY, producer_id TEXT NOT NULL, incarnation TEXT NOT NULL,
          reader_revision TEXT NOT NULL, since_seq INTEGER NOT NULL, cutoff_h INTEGER NOT NULL,
          fact_count INTEGER NOT NULL, manifest_digest TEXT NOT NULL, content_digest TEXT NOT NULL,
          prefix_status TEXT NOT NULL, receipt_json TEXT NOT NULL
        );
        CREATE TABLE obs_facts (
          export_id TEXT NOT NULL, seq INTEGER NOT NULL, invocation_id TEXT NOT NULL,
          kind TEXT NOT NULL, fact_json TEXT NOT NULL, PRIMARY KEY (export_id, seq)
        );
        """
    )
    _write_v1_receipt(con, env_conflict_1)
    _write_v1_receipt(con, env_conflict_2)
    con.commit()
    con.close()
    with pytest.raises(IngestConflictError, match="legacy_migration_conflict"):
        CentralIngestStore(legacy_bad_db)


def test_c130_c281_stream_refusal_mandatory_totals_legacy_reconciliation_and_v1_rollback_replay(
    tmp_path: Path,
) -> None:
    import json
    import sqlite3
    from custodium.obs_export import OBS_EXPORT_SCHEMA, canonical_json, verify_spool_file

    # 1. C130 #1: under custodium.obs-export/1, same (producer, incarnation, projection, window)
    #    accepts stream='invocations' (preserving historical /1 export_id) and refuses non-invocations stream.
    store = CentralIngestStore(tmp_path / "stream.db")
    base_fact = [{"seq": 1, "invocation_id": "inv-1", "kind": "invocation", "state": "running"}]
    inv_env = _seal_envelope(
        {
            "schema": OBS_EXPORT_SCHEMA,
            "producer_id": "p1",
            "stream": "invocations",
            "incarnation": "inc1",
            "reader_revision": "obs-export/1",
            "since": 0,
            "cutoff_h": 1,
            "count": 1,
            "prefix_status": "COMPLETE",
            "facts": base_fact,
            "totals": {"rows": 1},
        }
    )
    other_stream_env = _seal_envelope(
        {
            "schema": OBS_EXPORT_SCHEMA,
            "producer_id": "p1",
            "stream": "billing",
            "incarnation": "inc1",
            "reader_revision": "obs-export/1",
            "since": 0,
            "cutoff_h": 1,
            "count": 1,
            "prefix_status": "COMPLETE",
            "facts": base_fact,
            "totals": {"rows": 1},
        }
    )
    # Non-invocations stream is refused before DB mutation and in spool verification
    with pytest.raises(IngestConflictError, match="unsupported stream"):
        store.ingest(other_stream_env)
    bad_stream_spool = tmp_path / "bad_stream.spool.json"
    bad_stream_spool.write_text(json.dumps(other_stream_env), encoding="utf-8")
    with pytest.raises(ExportAborted) as exc_s:
        verify_spool_file(bad_stream_spool)
    assert exc_s.value.reason == "corrupt_spool"
    assert store.representation_count() == 0

    # Supported stream='invocations' succeeds cleanly
    ack_inv = store.ingest(inv_env)
    assert ack_inv["status"] == "accepted" and ack_inv["count"] == 1

    # 2. C130 #2: mandatory totals and totals.rows (omitting either is refused before mutation)
    no_totals = _seal_envelope(
        {
            "schema": OBS_EXPORT_SCHEMA,
            "producer_id": "p1",
            "incarnation": "inc1",
            "reader_revision": "obs-export/1",
            "since": 1,
            "cutoff_h": 2,
            "count": 0,
            "prefix_status": "COMPLETE",
            "facts": [],
        }
    )
    no_rows = _seal_envelope(
        {
            "schema": OBS_EXPORT_SCHEMA,
            "producer_id": "p1",
            "incarnation": "inc1",
            "reader_revision": "obs-export/1",
            "since": 1,
            "cutoff_h": 2,
            "count": 0,
            "prefix_status": "COMPLETE",
            "facts": [],
            "totals": {},
        }
    )
    for idx, env in enumerate((no_totals, no_rows)):
        with pytest.raises(IngestConflictError, match="totals"):
            store.ingest(env)
        sp = tmp_path / f"no_totals_{idx}.spool.json"
        sp.write_text(json.dumps(env), encoding="utf-8")
        with pytest.raises(ExportAborted):
            verify_spool_file(sp)

    # Helper to create a v1 DB and insert real capture_export_spool exports using v1 SQL
    cat_path = tmp_path / "cat.db"
    _seed_catalog(cat_path)
    _, real_a = capture_export_spool(
        cat_path, tmp_path / "sp_a", producer_id="p1", incarnation="inc1", since=0, cutoff_h=3
    )
    _, real_b = capture_export_spool(
        cat_path, tmp_path / "sp_b", producer_id="p1", incarnation="inc1", since=2, cutoff_h=4
    )

    def _init_v1_db(path: Path) -> sqlite3.Connection:
        con = sqlite3.connect(str(path))
        con.executescript(
            """
            CREATE TABLE obs_exports (
              export_id TEXT PRIMARY KEY, producer_id TEXT NOT NULL, incarnation TEXT NOT NULL,
              reader_revision TEXT NOT NULL, since_seq INTEGER NOT NULL, cutoff_h INTEGER NOT NULL,
              fact_count INTEGER NOT NULL, manifest_digest TEXT NOT NULL, content_digest TEXT NOT NULL,
              prefix_status TEXT NOT NULL, receipt_json TEXT NOT NULL
            );
            CREATE TABLE obs_facts (
              export_id TEXT NOT NULL, seq INTEGER NOT NULL, invocation_id TEXT NOT NULL,
              kind TEXT NOT NULL, fact_json TEXT NOT NULL, PRIMARY KEY (export_id, seq)
            );
            """
        )
        return con

    def _insert_v1(con: sqlite3.Connection, env: dict, *, fact_count_override: int | None = None) -> None:
        fc = env["count"] if fact_count_override is None else fact_count_override
        rec = {
            "export_id": env["export_id"],
            "content_digest": env["content_digest"],
            "manifest_digest": env["manifest_digest"],
            "cutoff_h": env["cutoff_h"],
            "count": fc,
            "incarnation": env["incarnation"],
        }
        con.execute(
            "INSERT INTO obs_exports VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                env["export_id"],
                env["producer_id"],
                env["incarnation"],
                env["reader_revision"],
                env["since"],
                env["cutoff_h"],
                fc,
                env["manifest_digest"],
                env["content_digest"],
                env["prefix_status"],
                canonical_json(rec),
            ),
        )
        for f in env["facts"]:
            con.execute(
                "INSERT INTO obs_facts VALUES (?, ?, ?, ?, ?)",
                (env["export_id"], int(f["seq"]), str(f["invocation_id"]), str(f["kind"]), canonical_json(f)),
            )

    # 3. C130 #2 & C281: legacy migration counterexamples (orphan, missing member, extra member,
    #    row-vs-JSON identity mismatch) MUST refuse and retain all original obs_facts bytes.
    # 3a. Orphan obs_facts row
    db_orphan = tmp_path / "legacy_orphan.db"
    con = _init_v1_db(db_orphan)
    _insert_v1(con, real_a)
    con.execute("INSERT INTO obs_facts VALUES ('orphan_exp', 1, 'X', 'invocation', '{\"seq\":1}')")
    con.commit()
    con.close()
    with pytest.raises(IngestConflictError, match="legacy_migration_orphan_fact"):
        CentralIngestStore(db_orphan)
    con = sqlite3.connect(str(db_orphan))
    assert con.execute("SELECT COUNT(*) FROM obs_facts").fetchone()[0] == len(real_a["facts"]) + 1
    con.close()

    # 3b. Missing member / permissive count mismatch (obs_exports.fact_count > actual obs_facts rows)
    db_missing = tmp_path / "legacy_missing.db"
    con = _init_v1_db(db_missing)
    _insert_v1(con, real_a, fact_count_override=len(real_a["facts"]) + 1)
    con.commit()
    con.close()
    with pytest.raises(IngestConflictError, match="legacy_migration_cardinality_mismatch"):
        CentralIngestStore(db_missing)

    # 3c. Extra member (obs_exports.fact_count < actual obs_facts rows)
    db_extra = tmp_path / "legacy_extra.db"
    con = _init_v1_db(db_extra)
    _insert_v1(con, real_a, fact_count_override=len(real_a["facts"]) - 1)
    con.commit()
    con.close()
    with pytest.raises(IngestConflictError, match="legacy_migration_cardinality_mismatch"):
        CentralIngestStore(db_extra)

    # 3d. Row-vs-JSON identity mismatch (row invocation_id != fact_json.invocation_id)
    db_rowjson = tmp_path / "legacy_rowjson.db"
    con = _init_v1_db(db_rowjson)
    _insert_v1(con, real_a)
    con.execute("UPDATE obs_facts SET invocation_id = 'TAMPERED' WHERE seq = 1")
    con.commit()
    con.close()
    with pytest.raises(IngestConflictError, match="legacy_migration_row_json_mismatch"):
        CentralIngestStore(db_rowjson)

    # 4. C281: v2 -> v1 rollback write -> v2 reopen reconciles legacy-only batch B cleanly,
    #    and duplicate_converged binds committed v2 membership (refuses zero-membership receipt).
    db_rollback = tmp_path / "v2_v1_rollback.db"
    con = _init_v1_db(db_rollback)
    _insert_v1(con, real_a)
    con.commit()
    con.close()

    # Step 4a: initial v2 migration reconciles A
    v2_first = CentralIngestStore(db_rollback)
    assert v2_first.membership_count() == len(real_a["facts"])
    assert v2_first.representation_count() == len(real_a["facts"])

    # Step 4b: simulate compatible-artifact rollback to v1 writer adding export B (0 v2 memberships)
    con = sqlite3.connect(str(db_rollback))
    _insert_v1(con, real_b)
    con.commit()
    con.close()

    # If v2_first (already open, without reopen) receives replay of B while B has 0 committed v2
    # memberships, duplicate path MUST refuse rather than falsely returning duplicate_converged!
    with pytest.raises(IngestConflictError, match="duplicate_membership_mismatch"):
        v2_first.ingest(real_b)

    # Step 4c: v2 reopen detects legacy-only batch B, reconciles it into v2 tables transactionally
    # while retaining obs_facts, and replay now returns duplicate_converged bound to committed membership.
    v2_reopen = CentralIngestStore(db_rollback)
    assert v2_reopen.representation_count() == 4
    assert v2_reopen.membership_count() == len(real_a["facts"]) + len(real_b["facts"])
    ack_b_replay = v2_reopen.ingest(real_b)
    assert ack_b_replay["status"] == "duplicate_converged"
    assert ack_b_replay["count"] == len(real_b["facts"])
    con = sqlite3.connect(str(db_rollback))
    assert con.execute("SELECT COUNT(*) FROM obs_facts").fetchone()[0] == (
        len(real_a["facts"]) + len(real_b["facts"])
    )
    con.close()


def test_c131_persisted_receipt_six_fields_retained_divergence_and_mixed_v2_reopen(
    tmp_path: Path,
) -> None:
    import json
    import sqlite3
    from custodium.obs_export import canonical_json

    cat_path = tmp_path / "cat.db"
    _seed_catalog(cat_path)
    _, legacy_a = capture_export_spool(
        cat_path, tmp_path / "sp_a", producer_id="p1", incarnation="inc1", since=0, cutoff_h=3
    )
    _, v2_only_b = capture_export_spool(
        cat_path, tmp_path / "sp_b", producer_id="p1", incarnation="inc1", since=2, cutoff_h=4
    )
    _, empty_c = capture_export_spool(
        cat_path, tmp_path / "sp_c", producer_id="p1", incarnation="inc1", since=4, cutoff_h=4
    )
    assert empty_c["count"] == 0 and empty_c["facts"] == []

    def _seed_v1_db(path: Path, env: dict, receipt_override: dict | None = None) -> None:
        con = sqlite3.connect(str(path))
        con.executescript(
            """
            CREATE TABLE obs_exports (
              export_id TEXT PRIMARY KEY, producer_id TEXT NOT NULL, incarnation TEXT NOT NULL,
              reader_revision TEXT NOT NULL, since_seq INTEGER NOT NULL, cutoff_h INTEGER NOT NULL,
              fact_count INTEGER NOT NULL, manifest_digest TEXT NOT NULL, content_digest TEXT NOT NULL,
              prefix_status TEXT NOT NULL, receipt_json TEXT NOT NULL
            );
            CREATE TABLE obs_facts (
              export_id TEXT NOT NULL, seq INTEGER NOT NULL, invocation_id TEXT NOT NULL,
              kind TEXT NOT NULL, fact_json TEXT NOT NULL, PRIMARY KEY (export_id, seq)
            );
            """
        )
        rec = (
            receipt_override
            if receipt_override is not None
            else {
                "export_id": env["export_id"],
                "content_digest": env["content_digest"],
                "manifest_digest": env["manifest_digest"],
                "cutoff_h": env["cutoff_h"],
                "count": env["count"],
                "incarnation": env["incarnation"],
            }
        )
        con.execute(
            "INSERT INTO obs_exports VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                env["export_id"],
                env["producer_id"],
                env["incarnation"],
                env["reader_revision"],
                env["since"],
                env["cutoff_h"],
                env["count"],
                env["manifest_digest"],
                env["content_digest"],
                env["prefix_status"],
                canonical_json(rec),
            ),
        )
        for f in env["facts"]:
            con.execute(
                "INSERT INTO obs_facts VALUES (?, ?, ?, ?, ?)",
                (env["export_id"], int(f["seq"]), str(f["invocation_id"]), str(f["kind"]), canonical_json(f)),
            )
        con.commit()
        con.close()

    # 1. Negative: missing receipt fields ({} and 5-of-6) MUST be refused on open
    db_empty_rec = tmp_path / "missing_all_rec.db"
    _seed_v1_db(db_empty_rec, legacy_a, receipt_override={})
    with pytest.raises(IngestConflictError, match="legacy_migration_receipt_missing_field"):
        CentralIngestStore(db_empty_rec)

    db_partial_rec = tmp_path / "missing_one_rec.db"
    _seed_v1_db(
        db_partial_rec,
        legacy_a,
        receipt_override={
            "export_id": legacy_a["export_id"],
            "content_digest": legacy_a["content_digest"],
            "manifest_digest": legacy_a["manifest_digest"],
            "cutoff_h": legacy_a["cutoff_h"],
            "count": legacy_a["count"],
            # missing 'incarnation'
        },
    )
    with pytest.raises(IngestConflictError, match="legacy_migration_receipt_missing_field"):
        CentralIngestStore(db_partial_rec)

    # 2. Positive: valid legacy A + v2-only B + valid empty export C all survive reopen & replay
    db_mixed = tmp_path / "mixed_v2.db"
    _seed_v1_db(db_mixed, legacy_a)
    store = CentralIngestStore(db_mixed)
    assert store.ingest(v2_only_b)["status"] == "accepted"
    assert store.ingest(empty_c)["status"] == "accepted"

    # Reopen mixed DB: legacy A (retained obs_facts), v2-only B (no obs_facts), empty C (0 facts)
    reopened = CentralIngestStore(db_mixed)
    assert reopened.representation_count() == 4
    assert reopened.membership_count() == len(legacy_a["facts"]) + len(v2_only_b["facts"])
    assert reopened.ingest(legacy_a)["status"] == "duplicate_converged"
    assert reopened.ingest(v2_only_b)["status"] == "duplicate_converged"
    assert reopened.ingest(empty_c)["status"] == "duplicate_converged"

    # 3. Negative: already-migrated A with unchanged fact_count/v2_mem_count but altered retained
    #    obs_facts row (non-manifest field so manifest_digest still matches) MUST refuse on reopen
    db_retained_tamper = tmp_path / "retained_tamper.db"
    _seed_v1_db(db_retained_tamper, legacy_a)
    CentralIngestStore(db_retained_tamper)  # initial migration succeeds
    con = sqlite3.connect(str(db_retained_tamper))
    orig_fact = json.loads(
        con.execute("SELECT fact_json FROM obs_facts WHERE seq = 1").fetchone()[0]
    )
    orig_fact["created_at"] = "2099-01-01T00:00:00Z"
    con.execute("UPDATE obs_facts SET fact_json = ? WHERE seq = 1", (canonical_json(orig_fact),))
    con.commit()
    con.close()
    with pytest.raises(IngestConflictError, match="legacy_migration_retained_divergence"):
        CentralIngestStore(db_retained_tamper)
    # Original retained rows preserved on refusal
    con = sqlite3.connect(str(db_retained_tamper))
    assert con.execute("SELECT COUNT(*) FROM obs_facts").fetchone()[0] == len(legacy_a["facts"])
    con.close()

    # 4. Negative: already-migrated A with unchanged count but altered persisted receipt_json MUST
    #    refuse on BOTH reopen AND live duplicate replay
    db_rec_tamper = tmp_path / "rec_tamper.db"
    _seed_v1_db(db_rec_tamper, legacy_a)
    live_store = CentralIngestStore(db_rec_tamper)
    con = sqlite3.connect(str(db_rec_tamper))
    con.execute(
        "UPDATE obs_exports SET receipt_json = ? WHERE export_id = ?",
        (canonical_json({"export_id": legacy_a["export_id"]}), legacy_a["export_id"]),
    )
    con.commit()
    con.close()
    with pytest.raises(IngestConflictError, match="legacy_migration_receipt_missing_field"):
        live_store.ingest(legacy_a)
    with pytest.raises(IngestConflictError, match="legacy_migration_receipt_missing_field"):
        CentralIngestStore(db_rec_tamper)






