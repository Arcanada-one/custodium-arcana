"""OBS-01 private authenticated HTTP ingest integration tests (C136/C285).

Spins up an isolated, ephemeral local PostgreSQL 16 instance over a Unix socket in tmp_path
(zero root, zero network ports) and tests create_obs_ingest_app via Starlette TestClient:
1. Health endpoint + authorized first ingest from ONE real Custodium fixture Gateway.execute
   capture (200 accepted) + lost-ACK same-spool retry (200 duplicate_converged, verify_exact_ack
   PASS, fixture catalog invocations == 1 unchanged).
2. Missing/malformed/unknown bearer token (401, zero DB writes).
3. Wrong producer/namespace and unauthorized stream (403, zero DB writes).
4. Revoked producer (403, zero DB writes).
5. Altered payload at same export_id (409, zero DB mutation) + invalid JSON / non-object (400).
6. Oversize payload refusal (413, both via Content-Length and chunked/streaming over
   max_body_bytes, before JSON parse, zero DB writes).
7. Remote producer never holds DB credentials (obs_ingestor DSN stays inside the ASGI app and
   never leaks in responses or app attributes).
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest
from starlette.testclient import TestClient

psycopg = pytest.importorskip("psycopg")

from conftest import ALICE
import custodium.obs_ingest_http as obs_ingest_http
from custodium.obs_central_pg import (
    enroll_producer,
    provision_central_schema,
    revoke_producer,
    verify_central_invariants,
)
from custodium.obs_export import (
    OBS_EXPORT_SCHEMA,
    capture_export_spool,
    compute_content_digest,
    compute_export_id,
    compute_manifest_digest,
    verify_exact_ack,
)
from custodium.obs_ingest_http import create_obs_ingest_app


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
    if not all((initdb, pg_ctl)):
        pytest.skip("PostgreSQL 14+ binaries (initdb/pg_ctl) not available")

    root = tmp_path_factory.mktemp("obs_http_pg16")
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
        admin_dsn = f"host={sock_dir} user=obs_admin dbname=obs_central"
        ingestor_dsn = f"host={sock_dir} user=obs_ingestor dbname=obs_central"
        reader_dsn = f"host={sock_dir} user=obs_reader dbname=obs_central"
        provision_central_schema(
            admin_dsn,
            ingestor_role="obs_ingestor",
            reader_role="obs_reader",
        )
        yield {
            "sock_dir": sock_dir,
            "admin_dsn": admin_dsn,
            "ingestor_dsn": ingestor_dsn,
            "reader_dsn": reader_dsn,
        }
    finally:
        subprocess.run(
            [pg_ctl, "-D", str(data_dir), "-m", "immediate", "stop"],
            check=False,
            capture_output=True,
            text=True,
        )


def _db_counts(reader_dsn: str) -> tuple[int, int, int]:
    with psycopg.connect(reader_dsn) as con:
        exp_n = con.execute("SELECT COUNT(*) FROM obs_exports").fetchone()[0]
        fact_n = con.execute("SELECT COUNT(*) FROM obs_canonical_facts").fetchone()[0]
        mem_n = con.execute("SELECT COUNT(*) FROM obs_export_memberships").fetchone()[0]
    return int(exp_n), int(fact_n), int(mem_n)


def _make_sealed_batch(
    producer_id: str,
    incarnation: str,
    since: int,
    cutoff_h: int,
    facts: list[dict],
    *,
    stream: str = "invocations",
    reader_revision: str = "obs-export/1",
    prefix_status: str = "COMPLETE_FROM_ORIGIN",
) -> dict:
    env = {
        "schema": OBS_EXPORT_SCHEMA,
        "producer_id": producer_id,
        "stream": stream,
        "incarnation": incarnation,
        "reader_revision": reader_revision,
        "since": since,
        "cutoff_h": cutoff_h,
        "count": len(facts),
        "prefix_status": prefix_status,
        "facts": facts,
        "totals": {"rows": len(facts)},
    }
    env["export_id"] = compute_export_id(producer_id, incarnation, reader_revision, since, cutoff_h)
    env["manifest_digest"] = compute_manifest_digest(facts)
    env["content_digest"] = compute_content_digest(env)
    return env


def test_http_health_and_fixture_gateway_ingest_and_lost_ack_replay(
    pg_cluster, gateway, catalog, tmp_path: Path
) -> None:
    tok = enroll_producer(pg_cluster["admin_dsn"], "http-fixture-runtime")
    app = create_obs_ingest_app(pg_cluster["ingestor_dsn"])
    client = TestClient(app)

    # Health endpoint
    h = client.get("/health")
    assert h.status_code == 200
    assert h.json() == {"ok": True, "service": "custodium-obs-ingest"}

    # 1. Execute ONE real Custodium fixture Gateway.execute invocation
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
    inv_before = con_cat.execute("SELECT COUNT(*) FROM invocations").fetchone()[0]
    obs_before = con_cat.execute("SELECT COUNT(*) FROM invocation_observations").fetchone()[0]
    con_cat.close()
    assert inv_before == 1
    assert obs_before >= 1

    # 2. Capture fixed-H spool from the actual fixture catalog
    spool_dir = tmp_path / "http_fixture_spool"
    spool_path, payload = capture_export_spool(
        cat_path,
        spool_dir,
        producer_id="http-fixture-runtime",
        incarnation="http-fixture-inc-1",
        since=0,
    )
    assert payload["count"] == obs_before
    assert spool_path.is_file()

    # 3. Authorized first ingest over HTTP -> 200 accepted (simulate lost ACK: spool retained)
    raw_spool = spool_path.read_bytes()
    headers = {
        "Authorization": f"Bearer {tok}",
        "Content-Type": "application/json",
    }
    resp1 = client.post("/v1/obs/exports", content=raw_spool, headers=headers)
    assert resp1.status_code == 200
    ack1 = resp1.json()
    assert ack1["status"] == "accepted"
    verify_exact_ack(spool_path, ack1)
    assert spool_path.is_file()  # retained because ACK was simulated as lost

    # 4. Lost-ACK same-spool retry over HTTP -> 200 duplicate_converged, verify_exact_ack PASS
    resp2 = client.post("/v1/obs/exports", content=raw_spool, headers=headers)
    assert resp2.status_code == 200
    ack2 = resp2.json()
    assert ack2["status"] == "duplicate_converged"
    verify_exact_ack(spool_path, ack2)

    # Business invocation in fixture catalog MUST remain 1 (never repeated)
    con_cat = sqlite3.connect(str(cat_path))
    assert con_cat.execute("SELECT COUNT(*) FROM invocations").fetchone()[0] == 1
    con_cat.close()

    # Independent read-only central PG invariant verification against retained spool
    inv_receipt = verify_central_invariants(
        pg_cluster["reader_dsn"],
        expected_spools=[spool_path],
    )
    assert inv_receipt["ok"] is True
    assert inv_receipt["spools_verified"] == 1


def test_http_missing_malformed_and_unknown_bearer_token_401_zero_writes(pg_cluster) -> None:
    enroll_producer(pg_cluster["admin_dsn"], "http-auth-401")
    app = create_obs_ingest_app(pg_cluster["ingestor_dsn"])
    client = TestClient(app)

    batch = _make_sealed_batch(
        "http-auth-401",
        "inc-401",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-401", "kind": "invocation", "state": "succeeded"}],
    )
    before = _db_counts(pg_cluster["reader_dsn"])

    # Missing Authorization header
    r_missing = client.post("/v1/obs/exports", json=batch)
    assert r_missing.status_code == 401
    assert r_missing.json()["error"] == "unauthorized"
    assert r_missing.headers.get("www-authenticate") == "Bearer"

    # Malformed Authorization headers
    for bad_header in ("Basic dXNlcjpwYXNz", "Bearer", "Bearer   ", "Bearer tok1 tok2"):
        r_bad = client.post("/v1/obs/exports", json=batch, headers={"Authorization": bad_header})
        assert r_bad.status_code == 401
        assert r_bad.json()["error"] == "unauthorized"

    # Unknown bearer token
    r_unknown = client.post(
        "/v1/obs/exports",
        json=batch,
        headers={"Authorization": f"Bearer {secrets.token_hex(16)}"},  # fresh unknown token: no token-shaped literal in the tree
    )
    assert r_unknown.status_code == 401
    assert r_unknown.json()["error"] == "unauthorized"
    assert r_unknown.headers.get("www-authenticate") == "Bearer"

    # Zero DB writes across all 401 refusals
    assert _db_counts(pg_cluster["reader_dsn"]) == before


def test_http_wrong_producer_and_wrong_stream_403_zero_writes(pg_cluster) -> None:
    tok_a = enroll_producer(pg_cluster["admin_dsn"], "http-prod-a", allowed_streams=("invocations",))
    enroll_producer(pg_cluster["admin_dsn"], "http-prod-b", allowed_streams=("invocations",))
    tok_other_stream = enroll_producer(
        pg_cluster["admin_dsn"], "http-prod-stream", allowed_streams=("other-stream",)
    )
    app = create_obs_ingest_app(pg_cluster["ingestor_dsn"])
    client = TestClient(app)

    before = _db_counts(pg_cluster["reader_dsn"])

    # Cross-producer spoofing: token for prod-a submitting payload claiming prod-b
    spoof_batch = _make_sealed_batch(
        "http-prod-b",
        "inc-spoof",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-spoof", "kind": "invocation", "state": "succeeded"}],
    )
    r_spoof = client.post(
        "/v1/obs/exports",
        json=spoof_batch,
        headers={"Authorization": f"Bearer {tok_a}"},
    )
    assert r_spoof.status_code == 403
    body_spoof = r_spoof.json()
    assert body_spoof["error"] == "forbidden"
    assert "http-prod-a" in body_spoof["detail"]

    # Unauthorized stream: producer only allowed "other-stream", payload uses "invocations"
    stream_batch = _make_sealed_batch(
        "http-prod-stream",
        "inc-stream",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-stream", "kind": "invocation", "state": "succeeded"}],
        stream="invocations",
    )
    r_stream = client.post(
        "/v1/obs/exports",
        json=stream_batch,
        headers={"Authorization": f"Bearer {tok_other_stream}"},
    )
    assert r_stream.status_code == 403
    body_stream = r_stream.json()
    assert body_stream["error"] == "forbidden"
    assert "not authorized for stream" in body_stream["detail"]

    assert _db_counts(pg_cluster["reader_dsn"]) == before


def test_http_revoked_producer_403_zero_writes(pg_cluster) -> None:
    tok_rev = enroll_producer(pg_cluster["admin_dsn"], "http-prod-revoked")
    revoke_producer(pg_cluster["admin_dsn"], "http-prod-revoked")
    app = create_obs_ingest_app(pg_cluster["ingestor_dsn"])
    client = TestClient(app)

    before = _db_counts(pg_cluster["reader_dsn"])

    batch = _make_sealed_batch(
        "http-prod-revoked",
        "inc-rev",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-rev", "kind": "invocation", "state": "succeeded"}],
    )
    resp = client.post(
        "/v1/obs/exports",
        json=batch,
        headers={"Authorization": f"Bearer {tok_rev}"},
    )
    assert resp.status_code == 403
    body = resp.json()
    assert body["error"] == "forbidden"
    assert "revoked" in body["detail"]
    assert _db_counts(pg_cluster["reader_dsn"]) == before


def test_http_altered_payload_same_export_id_409_zero_mutation_and_invalid_json_400(pg_cluster) -> None:
    tok = enroll_producer(pg_cluster["admin_dsn"], "http-prod-conflict")
    app = create_obs_ingest_app(pg_cluster["ingestor_dsn"])
    client = TestClient(app)
    auth = {"Authorization": f"Bearer {tok}"}

    # 1. Invalid JSON and non-object JSON -> 400 invalid_json, zero DB writes
    before = _db_counts(pg_cluster["reader_dsn"])
    r_bad_utf8 = client.post("/v1/obs/exports", content=b"\xff\xfe", headers=auth)
    assert r_bad_utf8.status_code == 400
    assert r_bad_utf8.json() == {"error": "invalid_json"}

    r_bad_json = client.post("/v1/obs/exports", content=b"{not-valid-json", headers=auth)
    assert r_bad_json.status_code == 400
    assert r_bad_json.json() == {"error": "invalid_json"}

    r_non_obj = client.post("/v1/obs/exports", content=b"[1, 2, 3]", headers=auth)
    assert r_non_obj.status_code == 400
    assert r_non_obj.json() == {"error": "invalid_json"}
    assert _db_counts(pg_cluster["reader_dsn"]) == before

    # 2. First valid ingest succeeds
    batch_v1 = _make_sealed_batch(
        "http-prod-conflict",
        "inc-conf",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-c1", "kind": "invocation", "state": "succeeded"}],
    )
    r1 = client.post("/v1/obs/exports", json=batch_v1, headers=auth)
    assert r1.status_code == 200
    assert r1.json()["status"] == "accepted"

    counts_after_v1 = _db_counts(pg_cluster["reader_dsn"])
    with psycopg.connect(pg_cluster["reader_dsn"]) as con:
        stored_export_before = con.execute(
            "SELECT manifest_digest, content_digest, prefix_status, receipt_json "
            "FROM obs_exports WHERE export_id = %s",
            (batch_v1["export_id"],),
        ).fetchone()
        stored_fact_before = con.execute(
            "SELECT fact_digest, fact_json FROM obs_canonical_facts "
            "WHERE producer_id = 'http-prod-conflict' AND incarnation = 'inc-conf' AND seq = 1"
        ).fetchone()

    # 3. Altered payload at the SAME export_id -> 409 conflict, zero DB mutation
    batch_altered = _make_sealed_batch(
        "http-prod-conflict",
        "inc-conf",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-c1", "kind": "invocation", "state": "failed"}],
    )
    assert batch_altered["export_id"] == batch_v1["export_id"]
    assert batch_altered["content_digest"] != batch_v1["content_digest"]

    r_conflict = client.post("/v1/obs/exports", json=batch_altered, headers=auth)
    assert r_conflict.status_code == 409
    body_conflict = r_conflict.json()
    assert body_conflict["error"] == "conflict"
    assert body_conflict["detail"]

    # Prove ZERO DB mutation
    assert _db_counts(pg_cluster["reader_dsn"]) == counts_after_v1
    with psycopg.connect(pg_cluster["reader_dsn"]) as con:
        stored_export_after = con.execute(
            "SELECT manifest_digest, content_digest, prefix_status, receipt_json "
            "FROM obs_exports WHERE export_id = %s",
            (batch_v1["export_id"],),
        ).fetchone()
        stored_fact_after = con.execute(
            "SELECT fact_digest, fact_json FROM obs_canonical_facts "
            "WHERE producer_id = 'http-prod-conflict' AND incarnation = 'inc-conf' AND seq = 1"
        ).fetchone()
    assert stored_export_after == stored_export_before
    assert stored_fact_after == stored_fact_before


def test_http_oversize_payload_413_content_length_and_streaming_before_json_parse(
    pg_cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    tok = enroll_producer(pg_cluster["admin_dsn"], "http-prod-oversize")
    max_bytes = 256
    app = create_obs_ingest_app(pg_cluster["ingestor_dsn"], max_body_bytes=max_bytes)
    client = TestClient(app)
    auth = {"Authorization": f"Bearer {tok}"}

    before = _db_counts(pg_cluster["reader_dsn"])

    # Spy on json.loads inside obs_ingest_http to prove oversize requests are rejected BEFORE JSON parse
    parse_calls = 0
    real_loads = json.loads

    def spy_loads(*args, **kwargs):
        nonlocal parse_calls
        parse_calls += 1
        return real_loads(*args, **kwargs)

    monkeypatch.setattr(obs_ingest_http.json, "loads", spy_loads)

    # 1. Oversize via Content-Length (also invalid JSON to double-prove 413 precedes JSON parse)
    oversize_bytes = b"NOT-JSON-" + (b"x" * (max_bytes + 64))
    r_cl = client.post(
        "/v1/obs/exports",
        content=oversize_bytes,
        headers={**auth, "Content-Length": str(len(oversize_bytes))},
    )
    assert parse_calls == 0
    assert r_cl.status_code == 413
    assert real_loads(r_cl.content) == {"error": "payload_too_large"}

    # 2. Oversize via chunked/streaming body (NO Content-Length header; invalid JSON chunks)
    def chunk_stream():
        for _ in range(8):
            yield b"NOT-JSON-" + (b"y" * 64)  # 8 * 73 = 584 > 256

    r_stream = client.post(
        "/v1/obs/exports",
        content=chunk_stream(),
        headers=auth,
    )
    assert parse_calls == 0
    assert r_stream.status_code == 413
    assert real_loads(r_stream.content) == {"error": "payload_too_large"}

    # Zero DB writes
    assert _db_counts(pg_cluster["reader_dsn"]) == before


def test_http_remote_producer_never_holds_db_credentials(pg_cluster) -> None:
    tok = enroll_producer(pg_cluster["admin_dsn"], "http-prod-cred-iso")
    ingestor_dsn = pg_cluster["ingestor_dsn"]
    sock_dir_str = str(pg_cluster["sock_dir"])
    app = create_obs_ingest_app(ingestor_dsn)

    # App public state/attributes must not expose ingestor_dsn
    assert ingestor_dsn not in repr(vars(app))
    assert ingestor_dsn not in repr(vars(app.state))

    client = TestClient(app)

    # Remote producer function receives ONLY HTTP client + bearer token (never any DB DSN)
    def remote_producer_submit(http_client: TestClient, bearer_token: str, payload: dict):
        return http_client.post(
            "/v1/obs/exports",
            json=payload,
            headers={"Authorization": f"Bearer {bearer_token}"},
        )

    batch = _make_sealed_batch(
        "http-prod-cred-iso",
        "inc-iso",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-iso-1", "kind": "invocation", "state": "succeeded"}],
    )
    responses = [
        client.get("/health"),
        remote_producer_submit(client, tok, batch),
        remote_producer_submit(client, tok, batch),
        remote_producer_submit(client, "bad-token", batch),
        client.post("/v1/obs/exports", content=b"not-json", headers={"Authorization": f"Bearer {tok}"}),
    ]
    assert responses[0].status_code == 200
    assert responses[1].status_code == 200 and responses[1].json()["status"] == "accepted"
    assert responses[2].status_code == 200 and responses[2].json()["status"] == "duplicate_converged"
    assert responses[3].status_code == 401
    assert responses[4].status_code == 400

    # None of the responses may leak DSN, role name, or PG socket path
    for resp in responses:
        text = resp.text
        assert ingestor_dsn not in text
        assert "obs_ingestor" not in text
        assert sock_dir_str not in text


def test_http_max_rows_cap_413_and_zero_db_writes(pg_cluster) -> None:
    tok = enroll_producer(pg_cluster["admin_dsn"], "http-prod-maxrows")
    app = create_obs_ingest_app(pg_cluster["ingestor_dsn"], max_rows=2)
    client = TestClient(app)
    auth = {"Authorization": f"Bearer {tok}"}

    before = _db_counts(pg_cluster["reader_dsn"])
    facts = [
        {"seq": i, "invocation_id": f"inv-mr-{i}", "kind": "invocation", "state": "succeeded"}
        for i in (1, 2, 3)
    ]
    batch = _make_sealed_batch("http-prod-maxrows", "inc-mr", 0, 3, facts)
    resp = client.post("/v1/obs/exports", json=batch, headers=auth)
    assert resp.status_code == 413
    assert resp.json() == {"error": "too_many_rows", "max_rows": 2}
    assert _db_counts(pg_cluster["reader_dsn"]) == before


def test_http_request_timeout_504_and_zero_db_writes(pg_cluster, monkeypatch: pytest.MonkeyPatch) -> None:
    import time as _time

    tok = enroll_producer(pg_cluster["admin_dsn"], "http-prod-timeout")

    def slow_ingest(self, payload, *, bearer_token):
        _time.sleep(0.25)
        raise AssertionError("should have timed out before returning")

    monkeypatch.setattr(obs_ingest_http.PostgresCentralIngestStore, "ingest", slow_ingest)
    app = create_obs_ingest_app(pg_cluster["ingestor_dsn"], request_timeout_s=0.05)
    client = TestClient(app)
    auth = {"Authorization": f"Bearer {tok}"}

    before = _db_counts(pg_cluster["reader_dsn"])
    batch = _make_sealed_batch(
        "http-prod-timeout",
        "inc-to",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-to-1", "kind": "invocation", "state": "succeeded"}],
    )
    resp = client.post("/v1/obs/exports", json=batch, headers=auth)
    assert resp.status_code == 504
    assert resp.json() == {"error": "request_timeout", "outcome": "unknown"}
    assert _db_counts(pg_cluster["reader_dsn"]) == before


def test_http_c142_timeout_and_concurrency_parameter_validation(pg_cluster) -> None:
    dsn = pg_cluster["ingestor_dsn"]
    for bad in (0, -1, True, False, 1.5, "8", None):
        with pytest.raises(ValueError, match="statement_timeout_ms"):
            create_obs_ingest_app(dsn, statement_timeout_ms=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="lock_timeout_ms"):
            create_obs_ingest_app(dsn, lock_timeout_ms=bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="max_concurrent_ingests"):
            create_obs_ingest_app(dsn, max_concurrent_ingests=bad)  # type: ignore[arg-type]


def test_http_c142_real_pg_lock_timeout_504_unknown_and_spool_replay(
    pg_cluster, gateway, catalog, tmp_path: Path
) -> None:
    from custodium.obs_central_pg import _advisory_lock_key

    admin_base = f"host={pg_cluster['sock_dir']} user=obs_admin dbname=postgres"
    with psycopg.connect(admin_base, autocommit=True) as con:
        con.execute("CREATE DATABASE obs_c142_http OWNER obs_admin")
    c142_admin_dsn = f"host={pg_cluster['sock_dir']} user=obs_admin dbname=obs_c142_http"
    c142_ingestor_dsn = f"host={pg_cluster['sock_dir']} user=obs_ingestor dbname=obs_c142_http"
    c142_reader_dsn = f"host={pg_cluster['sock_dir']} user=obs_reader dbname=obs_c142_http"

    provision_central_schema(
        c142_admin_dsn,
        ingestor_role="obs_ingestor",
        reader_role="obs_reader",
    )
    tok = enroll_producer(c142_admin_dsn, "http-c142-prod")

    # 1. Execute ONE actual Custodium fixture Gateway.execute invocation and capture fixed-H spool
    res = gateway.execute(
        ALICE,
        {
            "program_id": "items.titles",
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 2, "page_size": 2},
        },
    )
    assert res["state"] == "succeeded"

    cat_path = Path(catalog.path)
    spool_dir = tmp_path / "http_c142_spool"
    spool_path, payload = capture_export_spool(
        cat_path,
        spool_dir,
        producer_id="http-c142-prod",
        incarnation="http-c142-inc-1",
        since=0,
    )
    raw_spool = spool_path.read_bytes()
    headers = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}

    app = create_obs_ingest_app(
        c142_ingestor_dsn,
        request_timeout_s=5.0,
        statement_timeout_ms=2000,
        lock_timeout_ms=150,
        max_concurrent_ingests=2,
    )
    client = TestClient(app)

    ns_k1, ns_k2 = _advisory_lock_key(
        payload["producer_id"],
        payload.get("stream", "invocations"),
        payload["incarnation"],
        payload["reader_revision"],
    )

    # 2. Hold conflicting PG advisory lock -> real SET LOCAL lock_timeout aborts in PG -> HTTP 504 unknown
    with psycopg.connect(c142_admin_dsn, autocommit=False) as holder:
        with holder.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s, %s)", (ns_k1, ns_k2))

        resp_to = client.post("/v1/obs/exports", content=raw_spool, headers=headers)
        assert resp_to.status_code == 504
        assert resp_to.json() == {"error": "request_timeout", "outcome": "unknown"}
        assert _db_counts(c142_reader_dsn) == (0, 0, 0)
        assert spool_path.is_file()

        holder.rollback()

    # 3. Release lock and replay exact retained spool -> 200 accepted, exact ACK, VERIFIED_AGAINST_SPOOLS
    resp_ok = client.post("/v1/obs/exports", content=raw_spool, headers=headers)
    assert resp_ok.status_code == 200
    ack = resp_ok.json()
    assert ack["status"] == "accepted"
    verify_exact_ack(spool_path, ack)

    # Zero business redispatch
    con_cat = sqlite3.connect(str(cat_path))
    assert con_cat.execute("SELECT COUNT(*) FROM invocations").fetchone()[0] == 1
    con_cat.close()

    inv_receipt = verify_central_invariants(
        c142_reader_dsn,
        expected_spools=[spool_path],
    )
    assert inv_receipt["ok"] is True
    assert inv_receipt["content_digest_coverage"] == "VERIFIED_AGAINST_SPOOLS"
    assert inv_receipt["spools_verified"] == 1


def test_http_c142_bounded_concurrency_semaphore_and_504_unknown(
    pg_cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio
    import threading
    import httpx

    tok = enroll_producer(pg_cluster["admin_dsn"], "http-c142-conc")
    entered_first = threading.Event()
    release_first = threading.Event()
    active_count = 0
    max_observed = 0
    count_lock = threading.Lock()
    real_ingest = obs_ingest_http.PostgresCentralIngestStore.ingest

    def guarded_ingest(self, payload, *, bearer_token):
        nonlocal active_count, max_observed
        with count_lock:
            active_count += 1
            if active_count > max_observed:
                max_observed = active_count
        try:
            if payload["incarnation"] == "inc-conc-1":
                entered_first.set()
                release_first.wait(timeout=3.0)
            return real_ingest(self, payload, bearer_token=bearer_token)
        finally:
            with count_lock:
                active_count -= 1

    monkeypatch.setattr(obs_ingest_http.PostgresCentralIngestStore, "ingest", guarded_ingest)

    app = create_obs_ingest_app(
        pg_cluster["ingestor_dsn"],
        request_timeout_s=0.18,
        statement_timeout_ms=2000,
        lock_timeout_ms=500,
        max_concurrent_ingests=1,
    )
    auth = {"Authorization": f"Bearer {tok}"}
    batch1 = _make_sealed_batch(
        "http-c142-conc",
        "inc-conc-1",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-c1", "kind": "invocation", "state": "succeeded"}],
    )
    batch2 = _make_sealed_batch(
        "http-c142-conc",
        "inc-conc-2",
        0,
        1,
        [{"seq": 1, "invocation_id": "inv-c2", "kind": "invocation", "state": "succeeded"}],
    )

    async def _run_concurrent():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            t1 = asyncio.create_task(ac.post("/v1/obs/exports", json=batch1, headers=auth))
            while not entered_first.is_set():
                await asyncio.sleep(0.01)
            # Second request must wait on max_concurrent_ingests=1 semaphore and time out -> 504 unknown
            r2 = await ac.post("/v1/obs/exports", json=batch2, headers=auth)
            release_first.set()
            r1 = await t1
            return r1, r2

    r1, r2 = asyncio.run(_run_concurrent())
    assert max_observed == 1
    assert r2.status_code == 504
    assert r2.json() == {"error": "request_timeout", "outcome": "unknown"}
    # Request 1 either returned 200 or 504 depending on timing, and after release batch2 converges cleanly
    assert r1.status_code in (200, 504)
    if r1.status_code == 504:
        assert r1.json() == {"error": "request_timeout", "outcome": "unknown"}

    # Replay batch2 once slot is free -> 200 accepted
    client = TestClient(app)
    r2_replay = client.post("/v1/obs/exports", json=batch2, headers=auth)
    assert r2_replay.status_code == 200
    assert r2_replay.json()["status"] == "accepted"
