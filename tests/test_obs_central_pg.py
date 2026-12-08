"""OBS-01 central PostgreSQL 16 integration tests (C132/C282).

Spins up an isolated, ephemeral local PostgreSQL 16 instance over a Unix socket in tmp_path
(zero root, zero network ports) and exercises:
1. Least-privilege scoped roles (obs_ingestor, obs_reader) and bound producer authentication.
2. Concurrent equal overlap (no double-counting) and concurrent unequal overlap (atomic rollback).
3. One actual Custodium fixture runtime invocation -> fixed-H spool -> lost-ACK replay convergence
   without repeating the business call -> durable readback -> real pg_dump/pg_restore into an
   isolated database -> read-only independent invariant verification + negative tamper control.
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import threading
from pathlib import Path

import pytest

psycopg = pytest.importorskip("psycopg")

from conftest import ALICE
from custodium.obs_central_pg import (
    DEFAULT_LOCK_TIMEOUT_MS,
    DEFAULT_STATEMENT_TIMEOUT_MS,
    IngestTimeoutError,
    InvariantViolationError,
    PostgresCentralIngestStore,
    ProducerAuthError,
    enroll_producer,
    provision_central_schema,
    revoke_producer,
    verify_central_invariants,
)
from custodium.obs_export import (
    OBS_EXPORT_SCHEMA,
    IngestConflictError,
    capture_export_spool,
    compute_content_digest,
    compute_export_id,
    compute_manifest_digest,
    verify_exact_ack,
)


def _find_pg_bin(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for ver in ("17", "16", "15", "14"):
        cand = Path(f"/usr/lib/postgresql/{ver}/bin/{name}")
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


@pytest.fixture(scope="module")
def pg_cluster(tmp_path_factory: pytest.TempPathFactory):
    initdb = _find_pg_bin("initdb")
    pg_ctl = _find_pg_bin("pg_ctl")
    pg_dump = _find_pg_bin("pg_dump")
    pg_restore = _find_pg_bin("pg_restore")
    if not all((initdb, pg_ctl, pg_dump, pg_restore)):
        pytest.skip("PostgreSQL 14+ binaries (initdb/pg_ctl/pg_dump/pg_restore) not available")

    root = tmp_path_factory.mktemp("obs_pg16")
    data_dir = root / "data"
    sock_dir = root / "sock"
    sock_dir.mkdir(mode=0o700)
    log_file = root / "postgres.log"

    subprocess.run(
        [initdb, "-D", str(data_dir), "-U", "obs_admin", "--auth=trust", "--encoding=UTF8", "--no-locale"],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            pg_ctl,
            "-D",
            str(data_dir),
            "-l",
            str(log_file),
            "-o",
            f"-k {sock_dir} -h ''",
            "start",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    try:
        admin_base = f"host={sock_dir} user=obs_admin dbname=postgres"
        with psycopg.connect(admin_base, autocommit=True) as con:
            with con.cursor() as cur:
                cur.execute("CREATE ROLE obs_ingestor LOGIN")
                cur.execute("CREATE ROLE obs_reader LOGIN")
                cur.execute("CREATE DATABASE obs_central OWNER obs_admin")
                cur.execute("CREATE DATABASE obs_restored OWNER obs_admin")
        yield {
            "sock_dir": sock_dir,
            "pg_dump": pg_dump,
            "pg_restore": pg_restore,
            "admin_dsn": f"host={sock_dir} user=obs_admin dbname=obs_central",
            "ingestor_dsn": f"host={sock_dir} user=obs_ingestor dbname=obs_central",
            "reader_dsn": f"host={sock_dir} user=obs_reader dbname=obs_central",
            "restored_admin_dsn": f"host={sock_dir} user=obs_admin dbname=obs_restored",
            "restored_reader_dsn": f"host={sock_dir} user=obs_reader dbname=obs_restored",
        }
    finally:
        subprocess.run(
            [pg_ctl, "-D", str(data_dir), "-m", "immediate", "stop"],
            check=False,
            capture_output=True,
            text=True,
        )


def _make_sealed_batch(
    producer_id: str,
    incarnation: str,
    since: int,
    cutoff_h: int,
    facts: list[dict],
    *,
    reader_revision: str = "obs-export/1",
) -> dict:
    env = {
        "schema": OBS_EXPORT_SCHEMA,
        "producer_id": producer_id,
        "stream": "invocations",
        "incarnation": incarnation,
        "reader_revision": reader_revision,
        "since": since,
        "cutoff_h": cutoff_h,
        "count": len(facts),
        "prefix_status": "COMPLETE_FROM_ORIGIN",
        "facts": facts,
        "totals": {"rows": len(facts)},
    }
    env["export_id"] = compute_export_id(producer_id, incarnation, reader_revision, since, cutoff_h)
    env["manifest_digest"] = compute_manifest_digest(facts)
    env["content_digest"] = compute_content_digest(env)
    return env


def test_pg_scoped_roles_and_producer_authentication(pg_cluster) -> None:
    provision_central_schema(
        pg_cluster["admin_dsn"],
        ingestor_role="obs_ingestor",
        reader_role="obs_reader",
    )
    tok_p1 = enroll_producer(pg_cluster["admin_dsn"], "prod-auth-1")
    tok_p2 = enroll_producer(pg_cluster["admin_dsn"], "prod-auth-2")
    tok_revoked = enroll_producer(pg_cluster["admin_dsn"], "prod-revoked")
    revoke_producer(pg_cluster["admin_dsn"], "prod-revoked")

    # 1. Least-privilege PostgreSQL role checks
    with psycopg.connect(pg_cluster["ingestor_dsn"], autocommit=True) as con:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            con.execute("DELETE FROM obs_exports")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            con.execute("UPDATE obs_exports SET fact_count = 0")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            con.execute("TRUNCATE obs_exports")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            con.execute("INSERT INTO obs_producers (producer_id, token_sha256, allowed_streams) VALUES ('x','y',ARRAY['invocations'])")

    with psycopg.connect(pg_cluster["reader_dsn"], autocommit=True) as con:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            con.execute("SELECT * FROM obs_producers")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            con.execute(
                "INSERT INTO obs_exports (export_id, producer_id, incarnation, reader_revision, "
                "since_seq, cutoff_h, fact_count, manifest_digest, content_digest, prefix_status, receipt_json) "
                "VALUES ('x','prod-auth-1','i','r',0,0,0,'m','c','COMPLETE','{}')"
            )

    # 2. Producer authentication & binding checks
    store = PostgresCentralIngestStore(pg_cluster["ingestor_dsn"])
    env_p1 = _make_sealed_batch(
        "prod-auth-1",
        "inc-auth",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-auth-1", "kind": "invocation", "state": "succeeded"}],
    )
    with pytest.raises(ProducerAuthError):
        store.ingest(env_p1, bearer_token="")
    with pytest.raises(ProducerAuthError):
        store.ingest(env_p1, bearer_token="bogus-token")
    with pytest.raises(ProducerAuthError):
        store.ingest(env_p1, bearer_token=tok_p2)  # cross-producer spoofing refused
    with pytest.raises(ProducerAuthError):
        store.ingest(
            _make_sealed_batch("prod-revoked", "inc-rev", 0, 0, []),
            bearer_token=tok_revoked,
        )

    # Valid authenticated ingest succeeds
    ack = store.ingest(env_p1, bearer_token=tok_p1)
    assert ack["status"] == "accepted" and ack["count"] == 1
    assert store.read_export_facts(env_p1["export_id"]) == env_p1["facts"]


def test_pg_concurrent_equal_and_unequal_overlap(pg_cluster) -> None:
    provision_central_schema(
        pg_cluster["admin_dsn"],
        ingestor_role="obs_ingestor",
        reader_role="obs_reader",
    )
    tok = enroll_producer(pg_cluster["admin_dsn"], "prod-conc")
    store = PostgresCentralIngestStore(pg_cluster["ingestor_dsn"])

    # 1. Equal concurrent overlap on seq=3: BOTH succeed, no double-counting
    batch_a = _make_sealed_batch(
        "prod-conc",
        "inc-eq",
        0,
        3,
        [
            {"seq": 2, "invocation_id": "A", "kind": "invocation", "state": "running"},
            {"seq": 3, "invocation_id": "A", "kind": "invocation", "state": "succeeded"},
        ],
    )
    batch_b = _make_sealed_batch(
        "prod-conc",
        "inc-eq",
        2,
        4,
        [
            {"seq": 3, "invocation_id": "A", "kind": "invocation", "state": "succeeded"},
            {"seq": 4, "invocation_id": "B", "kind": "invocation", "state": "running"},
        ],
    )
    barrier_eq = threading.Barrier(2)
    eq_results: list[dict] = []
    eq_errors: list[BaseException] = []
    lock = threading.Lock()

    def run_eq(env: dict) -> None:
        try:
            barrier_eq.wait(timeout=5)
            res = store.ingest(env, bearer_token=tok)
            with lock:
                eq_results.append(res)
        except BaseException as exc:  # pragma: no cover - asserted empty
            with lock:
                eq_errors.append(exc)

    t1 = threading.Thread(target=run_eq, args=(batch_a,))
    t2 = threading.Thread(target=run_eq, args=(batch_b,))
    t1.start()
    t2.start()
    t1.join(timeout=15)
    t2.join(timeout=15)

    assert not eq_errors
    assert len(eq_results) == 2
    assert all(r["status"] == "accepted" and r["count"] == 2 for r in eq_results)
    with psycopg.connect(pg_cluster["reader_dsn"]) as con:
        rep_n = con.execute(
            "SELECT COUNT(*) FROM obs_canonical_facts WHERE producer_id='prod-conc' AND incarnation='inc-eq'"
        ).fetchone()[0]
        mem_n = con.execute(
            "SELECT COUNT(*) FROM obs_export_memberships WHERE producer_id='prod-conc' AND incarnation='inc-eq'"
        ).fetchone()[0]
    assert rep_n == 3
    assert mem_n == 4

    # 2. Unequal concurrent overlap on seq=3: EXACTLY ONE commits, the other rolls back atomically
    bad_a = _make_sealed_batch(
        "prod-conc",
        "inc-uneq",
        0,
        3,
        [
            {"seq": 1, "invocation_id": "ONLY-A", "kind": "invocation", "state": "running"},
            {"seq": 3, "invocation_id": "SHARED", "kind": "invocation", "state": "succeeded"},
        ],
    )
    bad_b = _make_sealed_batch(
        "prod-conc",
        "inc-uneq",
        2,
        4,
        [
            {"seq": 3, "invocation_id": "SHARED", "kind": "invocation", "state": "failed"},
            {"seq": 4, "invocation_id": "ONLY-B", "kind": "invocation", "state": "running"},
        ],
    )
    barrier_uneq = threading.Barrier(2)
    uneq_ok: list[dict] = []
    uneq_conflict: list[IngestConflictError] = []

    def run_uneq(env: dict) -> None:
        barrier_uneq.wait(timeout=5)
        try:
            res = store.ingest(env, bearer_token=tok)
            with lock:
                uneq_ok.append(res)
        except IngestConflictError as exc:
            with lock:
                uneq_conflict.append(exc)

    t3 = threading.Thread(target=run_uneq, args=(bad_a,))
    t4 = threading.Thread(target=run_uneq, args=(bad_b,))
    t3.start()
    t4.start()
    t3.join(timeout=15)
    t4.join(timeout=15)

    assert len(uneq_ok) == 1
    assert len(uneq_conflict) == 1
    # Verify zero leaked partial facts or orphan receipts from the rolled-back batch
    with psycopg.connect(pg_cluster["reader_dsn"]) as con:
        exp_n = con.execute(
            "SELECT COUNT(*) FROM obs_exports WHERE producer_id='prod-conc' AND incarnation='inc-uneq'"
        ).fetchone()[0]
        rep_n = con.execute(
            "SELECT COUNT(*) FROM obs_canonical_facts WHERE producer_id='prod-conc' AND incarnation='inc-uneq'"
        ).fetchone()[0]
    assert exp_n == 1
    assert rep_n == 2


def test_pg_fixture_runtime_invocation_lost_ack_and_isolated_restore_qualification(
    pg_cluster, gateway, catalog, tmp_path: Path
) -> None:
    provision_central_schema(
        pg_cluster["admin_dsn"],
        ingestor_role="obs_ingestor",
        reader_role="obs_reader",
    )
    tok = enroll_producer(pg_cluster["admin_dsn"], "fixture-runtime")
    store = PostgresCentralIngestStore(pg_cluster["ingestor_dsn"])

    # 1. Execute ONE actual Custodium fixture runtime invocation
    res = gateway.execute(
        ALICE,
        {
            "program_id": "items.titles",
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 2, "page_size": 2},
        },
    )
    assert res["state"] == "succeeded"
    assert res["result"]["titles"] == ["Synthetic task 1", "Synthetic task 2"]

    cat_path = Path(catalog.path)
    con_cat = sqlite3.connect(str(cat_path))
    inv_count_before = con_cat.execute("SELECT COUNT(*) FROM invocations").fetchone()[0]
    obs_count_before = con_cat.execute("SELECT COUNT(*) FROM invocation_observations").fetchone()[0]
    con_cat.close()
    assert inv_count_before == 1
    assert obs_count_before >= 1

    # 2. Capture fixed-H spool from the actual fixture runtime catalog
    spool_dir = tmp_path / "fixture_spool"
    spool_path, payload = capture_export_spool(
        cat_path,
        spool_dir,
        producer_id="fixture-runtime",
        incarnation="fixture-inc-1",
        since=0,
    )
    assert payload["count"] == obs_count_before
    assert spool_path.is_file()

    # 3. Simulate lost ACK: central PG commits 'accepted', transport drops response -> spool retained,
    #    business call is NOT repeated. Retry sends exact retained spool -> 'duplicate_converged'.
    first_ack_lost = store.ingest(payload, bearer_token=tok)
    assert first_ack_lost["status"] == "accepted"
    assert spool_path.is_file()  # not released because ACK was lost

    replay_ack = store.ingest(payload, bearer_token=tok)
    assert replay_ack["status"] == "duplicate_converged"
    verify_exact_ack(spool_path, replay_ack)

    # Prove the fixture business invocation was NOT repeated
    con_cat = sqlite3.connect(str(cat_path))
    assert con_cat.execute("SELECT COUNT(*) FROM invocations").fetchone()[0] == 1
    con_cat.close()

    # Durable readback from central PG matches exact fixture observations
    readback = store.read_export_facts(payload["export_id"])
    assert readback == payload["facts"]

    # 4. Isolated pg_dump -> pg_restore into a second fresh PostgreSQL database + read-only verifier
    dump_file = tmp_path / "obs_central.dump"
    subprocess.run(
        [
            pg_cluster["pg_dump"],
            "-Fc",
            "-h",
            str(pg_cluster["sock_dir"]),
            "-U",
            "obs_admin",
            "-d",
            "obs_central",
            "-f",
            str(dump_file),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            pg_cluster["pg_restore"],
            "--no-owner",
            "--no-privileges",
            "-h",
            str(pg_cluster["sock_dir"]),
            "-U",
            "obs_admin",
            "-d",
            "obs_restored",
            str(dump_file),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    # Apply least-privilege reader grant on the restored DB and verify invariants as obs_reader
    provision_central_schema(pg_cluster["restored_admin_dsn"], reader_role="obs_reader")
    receipt = verify_central_invariants(
        pg_cluster["restored_reader_dsn"],
        expected_spools=[spool_path],
    )
    assert receipt["ok"] is True
    assert receipt["spools_verified"] == 1
    assert receipt["exports_checked"] >= 1

    # 5. Negative tamper control on restored DB: modifying a restored fact fails invariant verifier
    with psycopg.connect(pg_cluster["restored_admin_dsn"], autocommit=True) as con:
        con.execute(
            "UPDATE obs_canonical_facts SET fact_json = '{\"tampered\":true}' "
            "WHERE producer_id = 'fixture-runtime' AND seq = 1"
        )
    with pytest.raises(InvariantViolationError, match="fact_digest_mismatch"):
        verify_central_invariants(
            pg_cluster["restored_reader_dsn"],
            expected_spools=[spool_path],
        )


def test_pg_c260_c133_prefix_only_tamper_and_content_coverage_labels(pg_cluster) -> None:
    provision_central_schema(
        pg_cluster["admin_dsn"],
        ingestor_role="obs_ingestor",
        reader_role="obs_reader",
    )
    tok = enroll_producer(pg_cluster["admin_dsn"], "prod-prefix")
    store = PostgresCentralIngestStore(pg_cluster["ingestor_dsn"])

    env = _make_sealed_batch(
        "prod-prefix",
        "inc-prefix",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-p1", "kind": "invocation", "state": "succeeded"}],
    )
    assert store.ingest(env, bearer_token=tok)["status"] == "accepted"

    # Without expected_spools, verifier MUST explicitly label full content-digest coverage NOT_VERIFIED
    rec_no_spools = verify_central_invariants(pg_cluster["reader_dsn"])
    assert rec_no_spools["ok"] is True
    assert rec_no_spools["snapshot_isolation"] == "REPEATABLE READ READ ONLY"
    assert rec_no_spools["content_digest_coverage"] == "NOT_VERIFIED"

    # Prefix-only tamper (receipt_json, manifest_digest, content_digest, and facts unchanged):
    # BOTH live duplicate replay AND spool-backed invariant verifier MUST refuse!
    with psycopg.connect(pg_cluster["admin_dsn"], autocommit=True) as con:
        con.execute(
            "UPDATE obs_exports SET prefix_status = 'TAMPERED_PREFIX' WHERE export_id = %s",
            (env["export_id"],),
        )
    try:
        with pytest.raises(IngestConflictError, match="persisted_envelope_mismatch.*prefix_status"):
            store.ingest(env, bearer_token=tok)
        with pytest.raises(InvariantViolationError, match="persisted_envelope_mismatch.*prefix_status"):
            verify_central_invariants(pg_cluster["reader_dsn"], expected_spools=[env])
    finally:
        # Restore original prefix_status so subsequent tests in module-scoped DB remain clean
        with psycopg.connect(pg_cluster["admin_dsn"], autocommit=True) as con:
            con.execute(
                "UPDATE obs_exports SET prefix_status = %s WHERE export_id = %s",
                (env["prefix_status"], env["export_id"]),
            )


def test_pg_c260_c133_repeatable_read_interleaved_ingest_coherence(pg_cluster) -> None:
    provision_central_schema(
        pg_cluster["admin_dsn"],
        ingestor_role="obs_ingestor",
        reader_role="obs_reader",
    )
    tok = enroll_producer(pg_cluster["admin_dsn"], "prod-snap")
    store = PostgresCentralIngestStore(pg_cluster["ingestor_dsn"])

    before_receipt = verify_central_invariants(pg_cluster["reader_dsn"])
    interleaved_env = _make_sealed_batch(
        "prod-snap",
        "inc-snap",
        0,
        2,
        [
            {"seq": 1, "invocation_id": "inv-s1", "kind": "invocation", "state": "running"},
            {"seq": 2, "invocation_id": "inv-s1", "kind": "invocation", "state": "succeeded"},
        ],
    )
    hook_ran = []

    def interleave_write() -> None:
        ack = store.ingest(interleaved_env, bearer_token=tok)
        assert ack["status"] == "accepted"
        hook_ran.append(ack["export_id"])

    # Under REPEATABLE READ READ ONLY, interleaved commit after obs_exports enumeration MUST NOT
    # skew counters or trigger false orphan_canonical_facts in this snapshot!
    snap_receipt = verify_central_invariants(
        pg_cluster["reader_dsn"],
        _after_exports_enum_hook=interleave_write,
    )
    assert hook_ran == [interleaved_env["export_id"]]
    assert snap_receipt["ok"] is True
    assert snap_receipt["exports_checked"] == before_receipt["exports_checked"]
    assert snap_receipt["memberships_checked"] == before_receipt["memberships_checked"]
    assert snap_receipt["representations_checked"] == before_receipt["representations_checked"]

    # Subsequent read sees the committed interleaved batch coherently
    after_receipt = verify_central_invariants(pg_cluster["reader_dsn"], expected_spools=[interleaved_env])
    assert after_receipt["exports_checked"] == before_receipt["exports_checked"] + 1
    assert after_receipt["representations_checked"] == before_receipt["representations_checked"] + 2
    assert after_receipt["spools_verified"] == 1


def test_pg_c133_blocked_ingest_linearized_with_concurrent_revocation(pg_cluster) -> None:
    import time
    from custodium.obs_central_pg import _advisory_lock_key

    provision_central_schema(
        pg_cluster["admin_dsn"],
        ingestor_role="obs_ingestor",
        reader_role="obs_reader",
    )
    tok = enroll_producer(pg_cluster["admin_dsn"], "prod-lin")
    store = PostgresCentralIngestStore(pg_cluster["ingestor_dsn"])
    env = _make_sealed_batch(
        "prod-lin",
        "inc-lin",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-lin-1", "kind": "invocation", "state": "succeeded"}],
    )
    ns_k1, ns_k2 = _advisory_lock_key("prod-lin", "invocations", "inc-lin", "obs-export/1")

    errors: list[BaseException] = []
    results: list[dict] = []

    def blocked_ingest() -> None:
        try:
            results.append(store.ingest(env, bearer_token=tok))
        except BaseException as exc:
            errors.append(exc)

    # Force role-level default_transaction_isolation = 'repeatable read' to prove ingest's explicit
    # READ COMMITTED prevents stale pre-lock auth snapshots (C134/C283), and assert waiting_observed!
    with psycopg.connect(pg_cluster["admin_dsn"], autocommit=True) as con:
        con.execute("ALTER ROLE obs_ingestor SET default_transaction_isolation = 'repeatable read'")

    waiting_observed = False
    try:
        # Hold the namespace advisory lock so the ingest passes pre-lock auth and blocks waiting on the lock
        with psycopg.connect(pg_cluster["admin_dsn"], autocommit=False) as holder:
            with holder.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(%s, %s)", (ns_k1, ns_k2))
            t = threading.Thread(target=blocked_ingest)
            t.start()
            # Wait until the ingest session is actually blocked waiting on the advisory lock
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                with psycopg.connect(pg_cluster["admin_dsn"], autocommit=True) as probe:
                    waiting = probe.execute(
                        "SELECT COUNT(*) FROM pg_locks "
                        "WHERE locktype = 'advisory' AND NOT granted AND classid = %s AND objid = %s",
                        (ns_k1 & 0xFFFFFFFF, ns_k2 & 0xFFFFFFFF),
                    ).fetchone()[0]
                    if waiting >= 1:
                        waiting_observed = True
                        break
                time.sleep(0.05)

            assert waiting_observed is True, "did not observe blocked ingest waiting on advisory lock"
            # Concurrently revoke the producer while ingest is blocked waiting for the namespace lock
            revoke_producer(pg_cluster["admin_dsn"], "prod-lin")
            # Release namespace lock so blocked ingest proceeds to post-lock auth recheck
            holder.rollback()

        t.join(timeout=10)
    finally:
        with psycopg.connect(pg_cluster["admin_dsn"], autocommit=True) as con:
            con.execute("ALTER ROLE obs_ingestor RESET default_transaction_isolation")

    assert not results
    assert len(errors) == 1 and isinstance(errors[0], ProducerAuthError)
    assert "revoked" in str(errors[0])
    # Zero rows committed for the revoked producer
    with psycopg.connect(pg_cluster["reader_dsn"]) as con:
        assert con.execute("SELECT COUNT(*) FROM obs_exports WHERE producer_id = 'prod-lin'").fetchone()[0] == 0
        assert (
            con.execute("SELECT COUNT(*) FROM obs_canonical_facts WHERE producer_id = 'prod-lin'").fetchone()[0] == 0
        )


def test_pg_c142_timeout_parameter_validation(pg_cluster) -> None:
    store = PostgresCentralIngestStore(pg_cluster["ingestor_dsn"])
    assert store.statement_timeout_ms == DEFAULT_STATEMENT_TIMEOUT_MS == 8000
    assert store.lock_timeout_ms == DEFAULT_LOCK_TIMEOUT_MS == 2000

    for bad in (0, -1, -100, True, False, 1.5, "100", None):
        with pytest.raises(ValueError, match="statement_timeout_ms"):
            PostgresCentralIngestStore(pg_cluster["ingestor_dsn"], statement_timeout_ms=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="lock_timeout_ms"):
            PostgresCentralIngestStore(pg_cluster["ingestor_dsn"], lock_timeout_ms=bad)  # type: ignore[arg-type]


def test_pg_c142_lock_and_statement_timeout_abort_and_spool_replay_converges(
    pg_cluster, gateway, catalog, tmp_path: Path
) -> None:
    from custodium.obs_central_pg import _advisory_lock_key

    # Use an isolated database in the same PG 16 cluster so verify_central_invariants
    # can prove full VERIFIED_AGAINST_SPOOLS coverage cleanly.
    admin_base = f"host={pg_cluster['sock_dir']} user=obs_admin dbname=postgres"
    with psycopg.connect(admin_base, autocommit=True) as con:
        con.execute("CREATE DATABASE obs_c142_pg OWNER obs_admin")
    c142_admin_dsn = f"host={pg_cluster['sock_dir']} user=obs_admin dbname=obs_c142_pg"
    c142_ingestor_dsn = f"host={pg_cluster['sock_dir']} user=obs_ingestor dbname=obs_c142_pg"
    c142_reader_dsn = f"host={pg_cluster['sock_dir']} user=obs_reader dbname=obs_c142_pg"

    provision_central_schema(
        c142_admin_dsn,
        ingestor_role="obs_ingestor",
        reader_role="obs_reader",
    )
    tok = enroll_producer(c142_admin_dsn, "prod-c142-pg")

    # 1. Execute ONE actual Custodium fixture runtime invocation and capture fixed-H spool
    res = gateway.execute(
        ALICE,
        {
            "program_id": "items.titles",
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 2, "page_size": 2},
        },
    )
    assert res["state"] == "succeeded"

    cat_path = Path(catalog.path)
    con_cat = sqlite3.connect(str(cat_path))
    inv_before = con_cat.execute("SELECT COUNT(*) FROM invocations").fetchone()[0]
    con_cat.close()
    assert inv_before == 1

    spool_dir = tmp_path / "c142_pg_spool"
    spool_path, payload = capture_export_spool(
        cat_path,
        spool_dir,
        producer_id="prod-c142-pg",
        incarnation="inc-c142-pg-1",
        since=0,
    )
    assert spool_path.is_file()

    ns_k1, ns_k2 = _advisory_lock_key(
        payload["producer_id"],
        payload.get("stream", "invocations"),
        payload["incarnation"],
        payload["reader_revision"],
    )

    # 2. Hold conflicting namespace advisory lock in a separate PG connection:
    #    a) lock_timeout (55P03) triggers first when lock_timeout_ms < statement_timeout_ms
    #    b) statement_timeout (57014) triggers first when statement_timeout_ms < lock_timeout_ms
    store_lock_to = PostgresCentralIngestStore(
        c142_ingestor_dsn,
        statement_timeout_ms=2000,
        lock_timeout_ms=150,
    )
    store_stmt_to = PostgresCentralIngestStore(
        c142_ingestor_dsn,
        statement_timeout_ms=150,
        lock_timeout_ms=2000,
    )
    with psycopg.connect(c142_admin_dsn, autocommit=False) as holder:
        with holder.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s, %s)", (ns_k1, ns_k2))

        with pytest.raises(IngestTimeoutError, match="55P03"):
            store_lock_to.ingest(payload, bearer_token=tok)

        with pytest.raises(IngestTimeoutError, match="57014"):
            store_stmt_to.ingest(payload, bearer_token=tok)

        # Zero unauthorized writes committed while locked/aborted
        with psycopg.connect(c142_reader_dsn) as con:
            assert con.execute("SELECT COUNT(*) FROM obs_exports").fetchone()[0] == 0
            assert con.execute("SELECT COUNT(*) FROM obs_canonical_facts").fetchone()[0] == 0
            assert con.execute("SELECT COUNT(*) FROM obs_export_memberships").fetchone()[0] == 0

        # Release conflicting lock
        holder.rollback()

    # 3. Replay exact same retained spool -> converges cleanly with zero business redispatch
    ack = store_lock_to.ingest(payload, bearer_token=tok)
    assert ack["status"] == "accepted"
    verify_exact_ack(spool_path, ack)

    # Idempotent second replay also converges cleanly
    replay_ack = store_lock_to.ingest(payload, bearer_token=tok)
    assert replay_ack["status"] == "duplicate_converged"
    verify_exact_ack(spool_path, replay_ack)

    # Prove zero business redispatch
    con_cat = sqlite3.connect(str(cat_path))
    assert con_cat.execute("SELECT COUNT(*) FROM invocations").fetchone()[0] == 1
    con_cat.close()

    # Independent read-only invariant verifier confirms VERIFIED_AGAINST_SPOOLS
    inv_receipt = verify_central_invariants(
        c142_reader_dsn,
        expected_spools=[spool_path],
    )
    assert inv_receipt["ok"] is True
    assert inv_receipt["content_digest_coverage"] == "VERIFIED_AGAINST_SPOOLS"
    assert inv_receipt["spools_verified"] == 1
    assert inv_receipt["exports_checked"] == 1

