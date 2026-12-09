"""End-to-end verification of FILE-01-1..4 for ScopedFileAdapter through Gateway + AuthArcanaAuthPort."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from pathlib import Path

import pytest

from custodium.adapters_file import ScopedFileAdapter, build_file_project_card
from custodium.auth_arcana_port import AuthArcanaAuthPort
from custodium.catalog import Catalog
from custodium.errors import (
    AUTHZ_DENIED,
    BUDGET_EXCEEDED,
    INVALID_ARGUMENTS,
    NOT_FOUND,
    CustodiumError,
)
from custodium.gateway import Gateway
from custodium.ports import FilePolicy, MemorySecrets


def _direct_req(op: dict, args: dict | None = None, idem_key: str | None = None) -> dict:
    cr = {
        "schema_version": "1",
        "request_id": str(uuid.uuid4()),
        "trace_id": str(uuid.uuid4()),
        "operation_id": op["operation_id"],
        "operation_version": op["version"],
        "contract_digest": op["contract_digest"],
        "context": {
            "project_id": op["project_id"],
            "environment": "test",
            "purpose": "file01-verification",
        },
        "input": {} if args is None else args,
        "mandate_ref": None,
    }
    if idem_key is not None:
        cr["idempotency_key"] = idem_key
    return {"capability_request": cr}


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _err_of(fn) -> CustodiumError:
    with pytest.raises(CustodiumError) as ei:
        fn()
    return ei.value


@pytest.fixture
def file01_env(tmp_path: Path):
    alice_primary = tmp_path / "alice_primary"
    alice_archive = tmp_path / "alice_archive"
    bob_root = tmp_path / "bob_root"
    outside = tmp_path / "outside"

    for d in (
        alice_primary / "docs",
        alice_primary / "empty_dir",
        alice_primary / "secret",
        alice_archive,
        bob_root,
        outside,
    ):
        d.mkdir(parents=True, exist_ok=True)

    # Alice primary workspace files
    (alice_primary / "alpha.txt").write_text("line1\nline2\nline3\n", encoding="utf-8")
    (alice_primary / "beta.md").write_text("# Heading\nBody line\n", encoding="utf-8")
    (alice_primary / "report.csv").write_text(
        "id,name,score\n1,ada,98\n2,grace,99\n3,alan,97\n4,linus,95\n5,margaret,100\n",
        encoding="utf-8",
    )
    (alice_primary / "blob.bin").write_bytes(bytes(range(20)))
    (alice_primary / "items.json").write_text(
        json.dumps([{"k": "a", "v": 1}, {"k": "b", "v": 2}, {"k": "c", "v": 3}]),
        encoding="utf-8",
    )
    (alice_primary / "docs" / "note.txt").write_text("nested note\n", encoding="utf-8")
    # Forbidden file inside Alice's root
    (alice_primary / "secret" / "vault.txt").write_text("classified-content", encoding="utf-8")

    # Alice secondary authorized scope
    (alice_archive / "summary.txt").write_text("archive-v1\n", encoding="utf-8")

    # Bob's tenant root
    (bob_root / "bob_only.txt").write_text("bob-private-data\n", encoding="utf-8")

    # Outside file for symlink escape and traversal tests
    outside_secret = outside / "host_secret.txt"
    outside_secret.write_text("outside-host-data", encoding="utf-8")

    # Symlinks inside Alice's root
    os.symlink(outside_secret, alice_primary / "escape_existing.txt")
    os.symlink(outside / "does_not_exist.txt", alice_primary / "escape_missing.txt")
    os.symlink(alice_primary / "secret" / "vault.txt", alice_primary / "link_to_forbidden.txt")

    adapter = ScopedFileAdapter(
        roots={
            "arcana/alice": {
                "default": alice_primary,
                "archive": alice_archive,
            },
            "arcana/bob": {
                "tenant-bob": bob_root,
            },
        },
        forbidden_paths={
            "arcana/alice": ["secret", "secret/*"],
        },
        default_max_page_size=4,
        default_max_bytes=256,
        default_max_rows=10,
        allowed_export_mimes=("text/plain", "text/markdown", "text/csv", "application/json"),
    )

    cat = Catalog(tmp_path / "catalog.db")
    card = build_file_project_card(
        project_id="scoped-files",
        namespace="arcana",
        max_page_size=4,
        max_bytes=256,
        max_rows=10,
        allowed_export_mimes=("text/plain", "text/markdown", "text/csv", "application/json"),
    )
    cat.register_project(card)

    auth = AuthArcanaAuthPort(default_namespace="arcana")
    tok_alice = "tok-file01-alice-ephemeral"
    tok_bob = "tok-file01-bob-ephemeral"
    auth.register_binding(tok_alice, actor_id="alice", namespace="arcana")
    auth.register_binding(tok_bob, actor_id="bob", namespace="arcana")

    base_policy = FilePolicy(
        actors={
            "arcana/alice": {"projects": {"scoped-files": ["read"]}, "programs": []},
            "arcana/bob": {"projects": {"scoped-files": ["read"]}, "programs": []},
        }
    )
    policy = auth.wrap_policy(base_policy)
    gw = Gateway(cat, policy, MemorySecrets({}), {"file": adapter})

    alice = auth.authenticate(tok_alice)
    bob = auth.authenticate(tok_bob)
    assert alice is not None and bob is not None

    return {
        "gw": gw,
        "cat": cat,
        "auth": auth,
        "alice": alice,
        "bob": bob,
        "tok_alice": tok_alice,
        "tok_bob": tok_bob,
        "tmp_path": tmp_path,
        "alice_primary": alice_primary,
        "alice_archive": alice_archive,
        "bob_root": bob_root,
    }


# =====================================================================
# FILE-01-1: Admitted bounded typed operations & distinct contracts
# =====================================================================


def test_file01_1_admitted_operations_and_distinct_blob_vs_export_contracts(file01_env):
    gw = file01_env["gw"]
    cat = file01_env["cat"]
    alice = file01_env["alice"]

    found = gw.search(alice, "scoped", kinds=["operation"], project_ids=["scoped-files"])
    op_ids = {item["id"] for item in found["items"]}
    assert op_ids == {
        "scoped-files:files.list",
        "scoped-files:files.stat",
        "scoped-files:files.blob_read",
        "scoped-files:files.document_export",
    }

    desc_blob = gw.describe(alice, "scoped-files:files.blob_read", ["summary", "input", "output", "effects"])["object"]
    desc_exp = gw.describe(alice, "scoped-files:files.document_export", ["summary", "input", "output", "effects"])["object"]

    # Distinct interfaces & distinct schemas
    assert desc_blob["summary"]["interface"] == "file.blob_read/v1"
    assert desc_exp["summary"]["interface"] == "file.document_export/v1"
    assert "encoding" in desc_blob["input_schema"]["properties"]
    assert "offset" in desc_blob["input_schema"]["properties"]
    assert "export_mime" not in desc_blob["input_schema"]["properties"]
    assert "export_mime" in desc_exp["input_schema"]["properties"]
    assert "max_rows" in desc_exp["input_schema"]["properties"]
    assert "encoding" not in desc_exp["input_schema"]["properties"]
    assert desc_blob["effects"]["risk_class"] == "read"
    assert desc_exp["effects"]["risk_class"] == "read"

    # Closed input schema rejects undeclared fields
    op_blob = cat.operation("scoped-files", "files.blob_read")
    err = _err_of(lambda: gw.execute(alice, _direct_req(op_blob, {"path": "blob.bin", "export_mime": "text/plain"})))
    assert err.code == INVALID_ARGUMENTS

    # Binary blob succeeds on blob_read (base64) and is rejected on document_export
    op_exp = cat.operation("scoped-files", "files.document_export")
    blob_out = gw.execute(alice, _direct_req(op_blob, {"path": "blob.bin", "encoding": "base64"}))
    assert blob_out["state"] == "succeeded"
    assert blob_out["result"]["contract"] == "file.blob_read/v1"
    assert base64.b64decode(blob_out["result"]["content"]) == bytes(range(20))

    exp_err = _err_of(lambda: gw.execute(alice, _direct_req(op_exp, {"path": "blob.bin", "export_mime": "text/plain"})))
    assert exp_err.code == INVALID_ARGUMENTS


# =====================================================================
# FILE-01-2: Authorized account exercises all 4 ops with exact SHA-256 & receipt
# =====================================================================


def test_file01_2_all_four_operations_preserve_sha256_revision_and_scoped_receipt(file01_env):
    gw = file01_env["gw"]
    cat = file01_env["cat"]
    alice = file01_env["alice"]
    csv_raw = (file01_env["alice_primary"] / "report.csv").read_bytes()
    expected_sha = _sha256(csv_raw)
    host_prefix = str(file01_env["tmp_path"])

    op_list = cat.operation("scoped-files", "files.list")
    op_stat = cat.operation("scoped-files", "files.stat")
    op_blob = cat.operation("scoped-files", "files.blob_read")
    op_exp = cat.operation("scoped-files", "files.document_export")

    r_list = gw.execute(alice, _direct_req(op_list, {"page_size": 4}))
    r_stat = gw.execute(alice, _direct_req(op_stat, {"path": "report.csv"}))
    r_blob = gw.execute(alice, _direct_req(op_blob, {"path": "report.csv", "encoding": "utf-8"}))
    r_exp = gw.execute(alice, _direct_req(op_exp, {"path": "report.csv", "export_mime": "application/json"}))

    for env_out, kind in (
        (r_list, "list"),
        (r_stat, "stat"),
        (r_blob, "blob_read"),
        (r_exp, "document_export"),
    ):
        assert env_out["state"] == "succeeded"
        assert env_out["effects"]["applied"] == []
        assert env_out["effects"]["possible"] == []
        assert len(env_out["effects"]["none"]) == 1
        rec = env_out["result"]["receipt"]
        assert rec["principal"] == "arcana/alice"
        assert rec["scope"] == "default"
        assert rec["invocation_id"] == env_out["invocation_id"]
        assert rec["operation_kind"] == kind
        assert rec["source_revision"].startswith("sha256:")
        # Host absolute filesystem path must never leak into results or receipts
        assert host_prefix not in json.dumps(env_out)

    # Exact SHA-256 source revision matches across stat, blob_read, document_export, and receipts
    assert r_stat["result"]["sha256"] == expected_sha
    assert r_stat["result"]["source_revision"] == expected_sha
    assert r_stat["result"]["receipt"]["source_revision"] == expected_sha

    assert r_blob["result"]["source_sha256"] == expected_sha
    assert r_blob["result"]["source_revision"] == expected_sha
    assert r_blob["result"]["receipt"]["source_revision"] == expected_sha
    assert r_blob["result"]["content"] == csv_raw.decode("utf-8")

    assert r_exp["result"]["source_sha256"] == expected_sha
    assert r_exp["result"]["source_revision"] == expected_sha
    assert r_exp["result"]["receipt"]["source_revision"] == expected_sha
    exported_rows = json.loads(r_exp["result"]["exported_content"])
    assert len(exported_rows) == 5
    assert exported_rows[0] == {"id": "1", "name": "ada", "score": "98"}


# =====================================================================
# FILE-01-3: Reusable family + uniform non-disclosing denials
# =====================================================================


def test_file01_3_reusable_family_two_parameter_sets_and_current_resource(file01_env):
    gw = file01_env["gw"]
    cat = file01_env["cat"]
    alice = file01_env["alice"]
    op_blob = cat.operation("scoped-files", "files.blob_read")

    first = gw.execute(alice, _direct_req(op_blob, {"path": "alpha.txt", "scope": "default", "encoding": "utf-8"}))
    second = gw.execute(alice, _direct_req(op_blob, {"path": "summary.txt", "scope": "archive", "encoding": "utf-8"}))

    assert first["state"] == second["state"] == "succeeded"
    assert first["request"]["contract_digest"] == second["request"]["contract_digest"]
    assert first["result"]["content"] == "line1\nline2\nline3\n"
    assert second["result"]["content"] == "archive-v1\n"
    assert first["result"]["source_revision"] != second["result"]["source_revision"]
    assert first["result"]["scope"] == "default"
    assert second["result"]["scope"] == "archive"

    # Mutate file on disk and verify the same operation returns the current resource & new digest
    archive_file = file01_env["alice_archive"] / "summary.txt"
    archive_file.write_text("archive-v2-updated\n", encoding="utf-8")
    refreshed = gw.execute(alice, _direct_req(op_blob, {"path": "summary.txt", "scope": "archive", "encoding": "utf-8"}))
    assert refreshed["result"]["content"] == "archive-v2-updated\n"
    assert refreshed["result"]["source_revision"] == _sha256(b"archive-v2-updated\n")
    assert refreshed["result"]["source_revision"] != second["result"]["source_revision"]


def test_file01_3_uniform_non_disclosing_denial_for_forbidden_cross_tenant_symlink_traversal(file01_env):
    gw = file01_env["gw"]
    cat = file01_env["cat"]
    alice = file01_env["alice"]
    bob = file01_env["bob"]

    op_stat = cat.operation("scoped-files", "files.stat")
    op_blob = cat.operation("scoped-files", "files.blob_read")
    op_list = cat.operation("scoped-files", "files.list")

    def normalized_error(actor, op, args):
        err = _err_of(lambda: gw.execute(actor, _direct_req(op, args)))
        extra = {k: v for k, v in err.details.items() if k != "invocation_id"}
        return (err.code, err.message, extra)

    baseline = normalized_error(alice, op_stat, {"path": "truly-missing.txt"})
    assert baseline == (NOT_FOUND, "resource is not accessible", {})

    cases = [
        # Forbidden existing vs forbidden nonexistent
        (alice, op_stat, {"path": "secret/vault.txt"}),
        (alice, op_stat, {"path": "secret/does-not-exist.txt"}),
        (alice, op_blob, {"path": "secret/vault.txt"}),
        # Cross-tenant scope (existing file in Bob's tenant vs missing file in Bob's tenant)
        (alice, op_stat, {"path": "bob_only.txt", "scope": "tenant-bob"}),
        (alice, op_stat, {"path": "no_such_file.txt", "scope": "tenant-bob"}),
        (bob, op_stat, {"path": "alpha.txt", "scope": "default"}),
        # Symlink escape (existing target outside root vs missing target outside root)
        (alice, op_stat, {"path": "escape_existing.txt"}),
        (alice, op_stat, {"path": "escape_missing.txt"}),
        (alice, op_blob, {"path": "escape_existing.txt"}),
        # In-root symlink to forbidden file
        (alice, op_stat, {"path": "link_to_forbidden.txt"}),
        (alice, op_blob, {"path": "link_to_forbidden.txt"}),
        # Path traversal & absolute path & NUL byte
        (alice, op_stat, {"path": "../outside/host_secret.txt"}),
        (alice, op_stat, {"path": "docs/../../outside/host_secret.txt"}),
        (alice, op_stat, {"path": "/etc/passwd"}),
        (alice, op_stat, {"path": "alpha.txt\x00.png"}),
    ]

    for actor, op, args in cases:
        assert normalized_error(actor, op, args) == baseline

    # Listing omits forbidden entries and symlink escapes without disclosing them
    listed = gw.execute(alice, _direct_req(op_list, {"page_size": 4, "recursive": True}))
    all_paths: list[str] = [it["path"] for it in listed["result"]["items"]]
    cursor = listed["result"]["next_cursor"]
    while cursor is not None:
        nxt = gw.execute(alice, _direct_req(op_list, {"page_size": 4, "recursive": True, "cursor": cursor}))
        all_paths.extend(it["path"] for it in nxt["result"]["items"])
        cursor = nxt["result"]["next_cursor"]

    for hidden in ("secret", "secret/vault.txt", "escape_existing.txt", "escape_missing.txt", "link_to_forbidden.txt"):
        assert hidden not in all_paths
    assert "alpha.txt" in all_paths
    assert "docs/note.txt" in all_paths


# =====================================================================
# FILE-01-4: Empty/incomplete pages, unsupported MIME, byte/row limits, auth protection
# =====================================================================


def test_file01_4_empty_and_incomplete_pages_with_cursor_continuation(file01_env):
    gw = file01_env["gw"]
    cat = file01_env["cat"]
    alice = file01_env["alice"]
    op_list = cat.operation("scoped-files", "files.list")

    # Empty directory -> honest empty page
    empty = gw.execute(alice, _direct_req(op_list, {"path": "empty_dir"}))
    assert empty["state"] == "succeeded"
    assert empty["result"]["items"] == []
    assert empty["result"]["returned_count"] == 0
    assert empty["result"]["total_visible"] == 0
    assert empty["result"]["complete"] is True
    assert empty["result"]["next_cursor"] is None

    # Cursor past end -> honest empty page
    past = gw.execute(alice, _direct_req(op_list, {"cursor": "999"}))
    assert past["result"]["items"] == []
    assert past["result"]["complete"] is True
    assert past["result"]["next_cursor"] is None

    # Incomplete page pagination across Alice's root (7 visible non-recursive entries:
    # alpha.txt, beta.md, blob.bin, docs, empty_dir, items.json, report.csv)
    p1 = gw.execute(alice, _direct_req(op_list, {"page_size": 3}))
    assert p1["result"]["returned_count"] == 3
    assert p1["result"]["complete"] is False
    assert p1["result"]["next_cursor"] == "3"

    p2 = gw.execute(alice, _direct_req(op_list, {"page_size": 3, "cursor": p1["result"]["next_cursor"]}))
    assert p2["result"]["returned_count"] == 3
    assert p2["result"]["complete"] is False
    assert p2["result"]["next_cursor"] == "6"

    p3 = gw.execute(alice, _direct_req(op_list, {"page_size": 3, "cursor": p2["result"]["next_cursor"]}))
    assert p3["result"]["returned_count"] == 1
    assert p3["result"]["complete"] is True
    assert p3["result"]["next_cursor"] is None

    seen = [i["path"] for p in (p1, p2, p3) for i in p["result"]["items"]]
    assert seen == sorted(seen)
    assert len(seen) == p1["result"]["total_visible"] == 7


def test_file01_4_blob_chunking_export_row_byte_limits_and_unsupported_mime(file01_env):
    gw = file01_env["gw"]
    cat = file01_env["cat"]
    alice = file01_env["alice"]

    op_list = cat.operation("scoped-files", "files.list")
    op_blob = cat.operation("scoped-files", "files.blob_read")
    op_exp = cat.operation("scoped-files", "files.document_export")

    # Unsupported export MIME type
    mime_err = _err_of(
        lambda: gw.execute(alice, _direct_req(op_exp, {"path": "report.csv", "export_mime": "application/pdf"}))
    )
    assert mime_err.code == INVALID_ARGUMENTS
    assert "allowed_export_mimes" in mime_err.details

    # Capability ceiling breaches raise BUDGET_EXCEEDED
    assert _err_of(lambda: gw.execute(alice, _direct_req(op_list, {"page_size": 5}))).code == BUDGET_EXCEEDED
    assert _err_of(lambda: gw.execute(alice, _direct_req(op_blob, {"path": "blob.bin", "max_bytes": 257}))).code == BUDGET_EXCEEDED
    assert _err_of(
        lambda: gw.execute(alice, _direct_req(op_exp, {"path": "report.csv", "export_mime": "text/csv", "max_rows": 11}))
    ).code == BUDGET_EXCEEDED
    assert _err_of(
        lambda: gw.execute(alice, _direct_req(op_exp, {"path": "report.csv", "export_mime": "text/csv", "max_bytes": 257}))
    ).code == BUDGET_EXCEEDED

    # Bounded blob_read chunking preserves honest completeness & full-file source_revision
    full_blob = bytes(range(20))
    c1 = gw.execute(alice, _direct_req(op_blob, {"path": "blob.bin", "offset": 0, "max_bytes": 8}))
    assert c1["result"]["complete"] is False
    assert c1["result"]["truncated"] is True
    assert c1["result"]["next_cursor"] == "8"
    assert c1["result"]["source_revision"] == _sha256(full_blob)
    assert c1["result"]["chunk_sha256"] == _sha256(full_blob[:8])

    c2 = gw.execute(alice, _direct_req(op_blob, {"path": "blob.bin", "offset": 8, "max_bytes": 8}))
    assert c2["result"]["complete"] is False
    assert c2["result"]["next_cursor"] == "16"

    c3 = gw.execute(alice, _direct_req(op_blob, {"path": "blob.bin", "offset": 16, "max_bytes": 8}))
    assert c3["result"]["complete"] is True
    assert c3["result"]["truncated"] is False
    assert c3["result"]["next_cursor"] is None
    reassembled = b"".join(base64.b64decode(c["result"]["content"]) for c in (c1, c2, c3))
    assert reassembled == full_blob

    # Bounded document_export row pagination + empty tail page
    e1 = gw.execute(alice, _direct_req(op_exp, {"path": "report.csv", "export_mime": "text/csv", "max_rows": 2}))
    assert e1["result"]["rows_returned"] == 2
    assert e1["result"]["total_rows"] == 5
    assert e1["result"]["complete"] is False
    assert e1["result"]["truncated"] is True
    assert e1["result"]["next_cursor"] == "2"

    e2 = gw.execute(
        alice,
        _direct_req(op_exp, {"path": "report.csv", "export_mime": "text/csv", "max_rows": 2, "cursor": "2"}),
    )
    assert e2["result"]["rows_returned"] == 2
    assert e2["result"]["complete"] is False
    assert e2["result"]["next_cursor"] == "4"

    e3 = gw.execute(
        alice,
        _direct_req(op_exp, {"path": "report.csv", "export_mime": "text/csv", "max_rows": 2, "cursor": "4"}),
    )
    assert e3["result"]["rows_returned"] == 1
    assert e3["result"]["complete"] is True
    assert e3["result"]["truncated"] is False
    assert e3["result"]["next_cursor"] is None

    e_empty = gw.execute(
        alice,
        _direct_req(op_exp, {"path": "report.csv", "export_mime": "text/csv", "cursor": "50"}),
    )
    assert e_empty["result"]["rows_returned"] == 0
    assert e_empty["result"]["complete"] is True
    assert e_empty["result"]["next_cursor"] is None

    # Byte limit smaller than a single row raises BUDGET_EXCEEDED
    tiny_err = _err_of(
        lambda: gw.execute(alice, _direct_req(op_exp, {"path": "report.csv", "export_mime": "application/json", "max_bytes": 5}))
    )
    assert tiny_err.code == BUDGET_EXCEEDED

    # Byte limit that fits a subset of rows honestly truncates with next_cursor
    byte_capped = gw.execute(
        alice,
        _direct_req(op_exp, {"path": "report.csv", "export_mime": "text/csv", "max_rows": 5, "max_bytes": 36}),
    )
    assert byte_capped["result"]["complete"] is False
    assert byte_capped["result"]["truncated"] is True
    assert 1 <= byte_capped["result"]["rows_returned"] < 5
    assert byte_capped["result"]["bytes_returned"] <= 36
    assert byte_capped["result"]["next_cursor"] == str(byte_capped["result"]["rows_returned"])


def test_file01_4_empty_export_enforces_max_bytes_boundary(file01_env):
    """C157 regression: empty/past-end document_export enforces effective max_bytes on UTF-8 output."""
    gw = file01_env["gw"]
    cat = file01_env["cat"]
    alice = file01_env["alice"]
    op_exp = cat.operation("scoped-files", "files.document_export")

    (file01_env["alice_primary"] / "c157.csv").write_text("id,name\n1,A\n", encoding="utf-8")

    # json_empty_under_budget: "[]" is 2 UTF-8 bytes > max_bytes=1 -> BUDGET_EXCEEDED
    json_under = _err_of(
        lambda: gw.execute(
            alice,
            _direct_req(
                op_exp,
                {"path": "c157.csv", "cursor": "50", "export_mime": "application/json", "max_bytes": 1},
            ),
        )
    )
    assert json_under.code == BUDGET_EXCEEDED

    # json_empty_exact_budget: "[]" is 2 UTF-8 bytes == max_bytes=2 -> success
    json_exact = gw.execute(
        alice,
        _direct_req(
            op_exp,
            {"path": "c157.csv", "cursor": "50", "export_mime": "application/json", "max_bytes": 2},
        ),
    )
    assert json_exact["state"] == "succeeded"
    assert json_exact["result"]["bytes_returned"] == 2
    assert json_exact["result"]["rows_returned"] == 0
    assert json_exact["result"]["complete"] is True
    assert json_exact["result"]["truncated"] is False
    assert json_exact["result"]["next_cursor"] is None
    assert json_exact["result"]["exported_content"] == "[]"

    # csv_empty_under_budget: "id,name\n" is 8 UTF-8 bytes > max_bytes=7 -> BUDGET_EXCEEDED
    csv_under = _err_of(
        lambda: gw.execute(
            alice,
            _direct_req(
                op_exp,
                {"path": "c157.csv", "cursor": "50", "export_mime": "text/csv", "max_bytes": 7},
            ),
        )
    )
    assert csv_under.code == BUDGET_EXCEEDED

    # csv_empty_exact_budget: "id,name\n" is 8 UTF-8 bytes == max_bytes=8 -> success
    csv_exact = gw.execute(
        alice,
        _direct_req(
            op_exp,
            {"path": "c157.csv", "cursor": "50", "export_mime": "text/csv", "max_bytes": 8},
        ),
    )
    assert csv_exact["state"] == "succeeded"
    assert csv_exact["result"]["bytes_returned"] == 8
    assert csv_exact["result"]["rows_returned"] == 0
    assert csv_exact["result"]["complete"] is True
    assert csv_exact["result"]["truncated"] is False
    assert csv_exact["result"]["next_cursor"] is None
    assert csv_exact["result"]["exported_content"] == "id,name\n"


def test_file01_4_protected_artifact_access_under_auth_revocation_and_cross_actor_status(file01_env):
    gw = file01_env["gw"]
    cat = file01_env["cat"]
    auth = file01_env["auth"]
    alice = file01_env["alice"]
    bob = file01_env["bob"]
    op_blob = cat.operation("scoped-files", "files.blob_read")

    inv = gw.execute(alice, _direct_req(op_blob, {"path": "alpha.txt", "encoding": "utf-8"}))
    assert inv["state"] == "succeeded"
    inv_id = inv["invocation_id"]

    # Bob cannot inspect or release Alice's invocation receipt
    bob_err = _err_of(lambda: gw.execute(bob, {"mode": "status", "invocation_id": inv_id}))
    assert bob_err.code == NOT_FOUND

    # Revoking Alice immediately denies both status release of prior artifact and any new execution
    auth.revoke("arcana/alice")
    assert auth.authenticate(file01_env["tok_alice"]) is None

    status_err = _err_of(lambda: gw.execute(alice, {"mode": "status", "invocation_id": inv_id}))
    assert status_err.code in (NOT_FOUND, AUTHZ_DENIED)

    new_err = _err_of(lambda: gw.execute(alice, _direct_req(op_blob, {"path": "alpha.txt", "encoding": "utf-8"})))
    assert new_err.code in (NOT_FOUND, AUTHZ_DENIED)
