"""End-to-end verification of FILE-01-1..4 for ScopedFileAdapter through Gateway + AuthArcanaAuthPort."""

from __future__ import annotations

import base64
import builtins
import hashlib
import json
import os
import uuid
from pathlib import Path

import pytest

import custodium.adapters_file as adapters_file_mod
from custodium.adapters_file import (
    DRIVE_LIVE_EXECUTION_STATUS,
    DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
    ScopedFileAdapter,
    build_drive_project_card,
    build_file_project_card,
    drive_blob_read_contract,
    drive_document_export_contract,
    drive_list_contract,
    drive_stat_contract,
)
from custodium.auth_arcana_port import AuthArcanaAuthPort
from custodium.catalog import Catalog
from custodium.errors import (
    AUTHZ_DENIED,
    BUDGET_EXCEEDED,
    INVALID_ARGUMENTS,
    NOT_FOUND,
    UNAVAILABLE,
    UPSTREAM_ERROR,
    CustodiumError,
)
from custodium.gateway import Gateway
from custodium.ports import FilePolicy, MemorySecrets
from custodium.schemas import closed_validator, schema_problem


@pytest.fixture
def tmp_path(tmp_path_factory) -> Path:
    """pytest names the folder after the test; with a word such as ``token`` in that name every root below it is refused."""
    return tmp_path_factory.mktemp("box")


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


# =====================================================================
# C144 regressions: bounded pagination work & fail-closed OSError handling
# =====================================================================


def test_c144_pagination_does_not_read_or_hash_unreturned_files(file01_env, monkeypatch):
    """C144 regression: listing pagination must NOT read/hash unreturned files and must bound traversal."""
    gw = file01_env["gw"]
    cat = file01_env["cat"]
    alice = file01_env["alice"]
    alice_primary = file01_env["alice_primary"]
    op_list = cat.operation("scoped-files", "files.list")
    op_stat = cat.operation("scoped-files", "files.stat")

    many_dir = alice_primary / "many"
    many_dir.mkdir()
    for idx in range(10):
        (many_dir / f"f{idx:02d}.txt").write_text(f"payload-{idx:02d}\n", encoding="utf-8")
    many_real = os.path.realpath(many_dir)

    hashed_rel_paths: list[str] = []
    opened_many_files: list[str] = []
    orig_hash = adapters_file_mod._hash_file_bytes
    orig_open = builtins.open

    def spy_hash(real_path: str, rel_path: str, **kwargs) -> tuple[str, int]:
        hashed_rel_paths.append(rel_path)
        return orig_hash(real_path, rel_path, **kwargs)

    def spy_open(file, *args, **kwargs):
        try:
            fspath = os.fspath(file)
        except TypeError:
            fspath = None
        if isinstance(fspath, str) and os.path.realpath(fspath).startswith(many_real + os.sep):
            opened_many_files.append(os.path.basename(fspath))
        return orig_open(file, *args, **kwargs)

    monkeypatch.setattr(adapters_file_mod, "_hash_file_bytes", spy_hash)
    monkeypatch.setattr(builtins, "open", spy_open)

    # Page 1 (2 of 10 files): ONLY f00.txt and f01.txt may be opened/hashed
    p1 = gw.execute(alice, _direct_req(op_list, {"path": "many", "page_size": 2}))
    assert p1["state"] == "succeeded"
    assert [it["path"] for it in p1["result"]["items"]] == ["many/f00.txt", "many/f01.txt"]
    assert p1["result"]["total_visible"] == 10
    assert p1["result"]["complete"] is False
    assert p1["result"]["next_cursor"] == "2"
    assert p1["result"]["items"][0]["sha256"] == _sha256(b"payload-00\n")
    assert hashed_rel_paths == ["many/f00.txt", "many/f01.txt"]
    assert opened_many_files == ["f00.txt", "f01.txt"]

    # Tail page (cursor="8"): ONLY f08.txt and f09.txt may be opened/hashed
    hashed_rel_paths.clear()
    opened_many_files.clear()
    p_tail = gw.execute(alice, _direct_req(op_list, {"path": "many", "page_size": 2, "cursor": "8"}))
    assert p_tail["state"] == "succeeded"
    assert [it["path"] for it in p_tail["result"]["items"]] == ["many/f08.txt", "many/f09.txt"]
    assert p_tail["result"]["complete"] is True
    assert p_tail["result"]["next_cursor"] is None
    assert hashed_rel_paths == ["many/f08.txt", "many/f09.txt"]
    assert opened_many_files == ["f08.txt", "f09.txt"]

    # Past-end cursor: ZERO files opened or hashed
    hashed_rel_paths.clear()
    opened_many_files.clear()
    p_past = gw.execute(alice, _direct_req(op_list, {"path": "many", "page_size": 2, "cursor": "999"}))
    assert p_past["state"] == "succeeded"
    assert p_past["result"]["items"] == []
    assert p_past["result"]["complete"] is True
    assert hashed_rel_paths == []
    assert opened_many_files == []

    # Directory stat: ZERO files opened or hashed
    hashed_rel_paths.clear()
    opened_many_files.clear()
    d_stat = gw.execute(alice, _direct_req(op_stat, {"path": "many"}))
    assert d_stat["state"] == "succeeded"
    assert d_stat["result"]["kind"] == "directory"
    assert d_stat["result"]["source_revision"].startswith("sha256:")
    assert hashed_rel_paths == []
    assert opened_many_files == []

    # Bounded traversal cap: directory exceeding max_traversal_entries fails closed with BUDGET_EXCEEDED
    hashed_rel_paths.clear()
    opened_many_files.clear()
    bounded_adapter = ScopedFileAdapter(
        roots={"arcana/alice": {"default": alice_primary}},
        default_max_page_size=4,
        default_max_traversal_entries=5,
    )
    bounded_cat = Catalog(file01_env["tmp_path"] / "bounded_catalog.db")
    bounded_cat.register_project(
        build_file_project_card(
            project_id="bounded-files",
            namespace="arcana",
            max_page_size=4,
            max_traversal_entries=5,
        )
    )
    bounded_policy = file01_env["auth"].wrap_policy(
        FilePolicy(actors={"arcana/alice": {"projects": {"bounded-files": ["read"]}, "programs": []}})
    )
    bounded_gw = Gateway(bounded_cat, bounded_policy, MemorySecrets({}), {"file": bounded_adapter})
    bounded_op = bounded_cat.operation("bounded-files", "files.list")

    cap_err = _err_of(lambda: bounded_gw.execute(alice, _direct_req(bounded_op, {"path": "many", "page_size": 2})))
    assert cap_err.code == BUDGET_EXCEEDED
    assert cap_err.details["limit_name"] == "max_traversal_entries"
    assert cap_err.details["maximum"] == 5
    assert hashed_rel_paths == []
    assert opened_many_files == []


def test_c144_unreadable_dir_and_file_oserror_not_silently_dropped(file01_env, monkeypatch):
    """C144 regression: OSError during traversal or page hashing fails closed and never masquerades as complete."""
    gw = file01_env["gw"]
    cat = file01_env["cat"]
    alice = file01_env["alice"]
    alice_primary = file01_env["alice_primary"]
    host_prefix = str(file01_env["tmp_path"])

    op_list = cat.operation("scoped-files", "files.list")
    op_stat = cat.operation("scoped-files", "files.stat")
    op_blob = cat.operation("scoped-files", "files.blob_read")
    op_exp = cat.operation("scoped-files", "files.document_export")

    locked_dir = alice_primary / "locked_dir"
    locked_dir.mkdir()
    (locked_dir / "hidden_by_perm.txt").write_text("cannot-read-parent\n", encoding="utf-8")

    unreadable_case = alice_primary / "unreadable_case"
    unreadable_case.mkdir()
    (unreadable_case / "a_ok.txt").write_text("readable\n", encoding="utf-8")
    locked_file = unreadable_case / "b_locked.txt"
    locked_file.write_text("unreadable-content\n", encoding="utf-8")

    broken_case = alice_primary / "z_broken_case"
    broken_case.mkdir()
    os.symlink(broken_case / "missing_in_root_target.txt", broken_case / "dangling.txt")

    secret_dir = alice_primary / "secret"

    locked_dir_real = os.path.realpath(locked_dir)
    locked_file_real = os.path.realpath(locked_file)

    try:
        os.chmod(locked_dir, 0o000)
        os.chmod(locked_file, 0o000)
        os.chmod(secret_dir, 0o000)

        # Fallback only if the test suite is ever executed as uid 0 (non-root dev hits kernel EACCES directly)
        if os.geteuid() == 0:
            orig_listdir = os.listdir
            orig_open = builtins.open

            def guarded_listdir(path="."):
                if os.path.realpath(os.fspath(path)) == locked_dir_real:
                    raise PermissionError(13, "Permission denied", os.fspath(path))
                return orig_listdir(path)

            def guarded_open(file, *args, **kwargs):
                try:
                    fspath = os.fspath(file)
                except TypeError:
                    fspath = None
                if isinstance(fspath, str) and os.path.realpath(fspath) == locked_file_real:
                    raise PermissionError(13, "Permission denied", fspath)
                return orig_open(file, *args, **kwargs)

            monkeypatch.setattr(os, "listdir", guarded_listdir)
            monkeypatch.setattr(builtins, "open", guarded_open)

        # 1. Listing an unreadable directory fails closed (never returns items=[], complete=True)
        err_locked = _err_of(lambda: gw.execute(alice, _direct_req(op_list, {"path": "locked_dir"})))
        assert err_locked.code == UPSTREAM_ERROR
        assert err_locked.details.get("resource_path") == "locked_dir"
        assert host_prefix not in err_locked.message
        assert host_prefix not in json.dumps(err_locked.details)

        # 2. Recursive listing hitting an unreadable subdirectory fails closed
        err_rec = _err_of(lambda: gw.execute(alice, _direct_req(op_list, {"path": "", "recursive": True})))
        assert err_rec.code == UPSTREAM_ERROR
        assert err_rec.details.get("resource_path") == "locked_dir"
        assert host_prefix not in json.dumps(err_rec.details)

        # 3. Directory stat on unreadable directory fails closed
        err_dstat = _err_of(lambda: gw.execute(alice, _direct_req(op_stat, {"path": "locked_dir"})))
        assert err_dstat.code == UPSTREAM_ERROR

        # 4. Unreadable file: page 1 (a_ok.txt only) succeeds without touching b_locked.txt;
        #    page 2 (reaching b_locked.txt) fails closed rather than silently dropping it
        p1 = gw.execute(alice, _direct_req(op_list, {"path": "unreadable_case", "page_size": 1}))
        assert p1["state"] == "succeeded"
        assert [it["path"] for it in p1["result"]["items"]] == ["unreadable_case/a_ok.txt"]
        assert p1["result"]["complete"] is False
        assert p1["result"]["next_cursor"] == "1"

        err_p2 = _err_of(
            lambda: gw.execute(alice, _direct_req(op_list, {"path": "unreadable_case", "page_size": 1, "cursor": "1"}))
        )
        assert err_p2.code == UPSTREAM_ERROR
        assert err_p2.details.get("resource_path") == "unreadable_case/b_locked.txt"
        assert host_prefix not in json.dumps(err_p2.details)

        # 5. Direct stat/blob_read/document_export on unreadable file fail closed with zero host path leakage
        for op_target, req_args in (
            (op_stat, {"path": "unreadable_case/b_locked.txt"}),
            (op_blob, {"path": "unreadable_case/b_locked.txt", "encoding": "utf-8"}),
            (op_exp, {"path": "unreadable_case/b_locked.txt", "export_mime": "text/plain"}),
        ):
            io_err = _err_of(lambda: gw.execute(alice, _direct_req(op_target, req_args)))
            assert io_err.code == UPSTREAM_ERROR
            assert io_err.details.get("resource_path") == "unreadable_case/b_locked.txt"
            assert host_prefix not in io_err.message
            assert host_prefix not in json.dumps(io_err.details)

        # 6. Broken in-root visible symlink (os.stat OSError) is NOT silently dropped as complete
        err_broken = _err_of(lambda: gw.execute(alice, _direct_req(op_list, {"path": "z_broken_case"})))
        assert err_broken.code == UPSTREAM_ERROR
        assert err_broken.details.get("resource_path") == "z_broken_case/dangling.txt"
        assert host_prefix not in json.dumps(err_broken.details)

        # 7. Forbidden unreadable directory stays silently omitted (non-disclosing) once visible errors are removed
        os.chmod(locked_dir, 0o755)
        (broken_case / "dangling.txt").unlink()
        ok_rec = gw.execute(alice, _direct_req(op_list, {"path": "", "recursive": True, "page_size": 4}))
        assert ok_rec["state"] == "succeeded"
        assert "secret" not in [it["path"] for it in ok_rec["result"]["items"]]
    finally:
        for p, mode in ((locked_dir, 0o755), (locked_file, 0o644), (secret_dir, 0o755)):
            if p.exists():
                os.chmod(p, mode)


# =====================================================================
# FILE-01-1: Explicit typed Google Drive contracts (live Drive NOT_MEASURED)
# =====================================================================


def _assert_all_objects_closed(schema: dict, path: str = "$") -> None:
    if isinstance(schema, dict):
        typ = schema.get("type")
        if typ == "object" or (isinstance(typ, list) and "object" in typ):
            assert schema.get("additionalProperties") is False, f"open object schema at {path}"
        for k, v in schema.items():
            if isinstance(v, dict):
                _assert_all_objects_closed(v, f"{path}.{k}")
            elif isinstance(v, list):
                for idx, item in enumerate(v):
                    if isinstance(item, dict):
                        _assert_all_objects_closed(item, f"{path}.{k}[{idx}]")


def test_file01_1_google_drive_contracts_validate_and_register_cleanly(tmp_path: Path):
    """FILE-01-1: Drive list/stat/blob_read/document_export contracts validate under Draft 2020-12."""
    assert DRIVE_WORKSPACE_EXPORT_MAX_BYTES == 10 * 1024 * 1024 == 10_485_760
    assert DRIVE_LIVE_EXECUTION_STATUS == "NOT_MEASURED"

    # Workspace export helper refuses caps above Google Drive's hard 10 MB export ceiling
    with pytest.raises(ValueError, match="10 MB"):
        drive_document_export_contract(max_bytes=DRIVE_WORKSPACE_EXPORT_MAX_BYTES + 1)

    contracts = [
        drive_list_contract(),
        drive_stat_contract(),
        drive_blob_read_contract(),
        drive_document_export_contract(),
    ]

    for op in contracts:
        ex = op["exec"]
        assert ex["risk_class"] == "read"
        assert ex["idempotency"] == "read_only"
        assert ex["adapter"]["kind"] == "google_drive"
        assert ex["adapter"]["config"]["live_execution_status"] == "NOT_MEASURED"
        assert schema_problem(ex["input_schema"]) is None
        assert schema_problem(ex["output_schema"]) is None
        _assert_all_objects_closed(ex["input_schema"], f"{op['operation_id']}.input")
        _assert_all_objects_closed(ex["output_schema"], f"{op['operation_id']}.output")

    # Register full Google Drive project card in Catalog and inspect via Gateway search/describe
    cat = Catalog(tmp_path / "drive_catalog.db")
    card = build_drive_project_card(project_id="google-drive-files", namespace="arcana")
    cat.register_project(card)

    auth = AuthArcanaAuthPort(default_namespace="arcana")
    tok = "tok-drive-contract-alice"
    auth.register_binding(tok, actor_id="alice", namespace="arcana")
    alice = auth.authenticate(tok)
    assert alice is not None
    policy = auth.wrap_policy(
        FilePolicy(actors={"arcana/alice": {"projects": {"google-drive-files": ["read"]}, "programs": []}})
    )
    gw = Gateway(cat, policy, MemorySecrets({}), {})

    found = gw.search(alice, "Google Drive", kinds=["operation"], project_ids=["google-drive-files"])
    assert {item["id"] for item in found["items"]} == {
        "google-drive-files:drive.list",
        "google-drive-files:drive.stat",
        "google-drive-files:drive.blob_read",
        "google-drive-files:drive.document_export",
    }

    desc_list = gw.describe(alice, "google-drive-files:drive.list", ["summary", "input", "output"])["object"]
    desc_stat = gw.describe(alice, "google-drive-files:drive.stat", ["summary", "input", "output"])["object"]
    desc_blob = gw.describe(alice, "google-drive-files:drive.blob_read", ["summary", "input", "output"])["object"]
    desc_exp = gw.describe(alice, "google-drive-files:drive.document_export", ["summary", "input", "output"])["object"]

    # Distinct blob vs Workspace export contracts
    assert desc_list["summary"]["interface"] == "drive.list/v1"
    assert desc_stat["summary"]["interface"] == "drive.stat/v1"
    assert desc_blob["summary"]["interface"] == "drive.blob_read/v1"
    assert desc_exp["summary"]["interface"] == "drive.document_export/v1"
    assert "offset" in desc_blob["input_schema"]["properties"]
    assert "export_mime" not in desc_blob["input_schema"]["properties"]
    assert "export_mime" in desc_exp["input_schema"]["properties"]
    assert "offset" not in desc_exp["input_schema"]["properties"]

    # Validate explicit Drive v3 semantics with closed Draft 2020-12 validators
    v_list_out = closed_validator(desc_list["output_schema"])
    v_stat_out = closed_validator(desc_stat["output_schema"])
    v_blob_in = closed_validator(desc_blob["input_schema"])
    v_blob_out = closed_validator(desc_blob["output_schema"])
    v_exp_in = closed_validator(desc_exp["input_schema"])
    v_exp_out = closed_validator(desc_exp["output_schema"])

    # 1. drive.list output: opaque nextPageToken + incompleteSearch + capabilities.canDownload
    list_sample = {
        "contract": "drive.list/v1",
        "scope": "drive-default",
        "folder_id": "1FolderIdExample",
        "files": [
            {
                "file_id": "1FileIdExample",
                "name": "Q4 Plan",
                "mime_type": "application/vnd.google-apps.document",
                "is_workspace_document": True,
                "size_bytes": None,
                "md5_checksum": None,
                "sha256_checksum": None,
                "version": "12",
                "head_revision_id": "rev-12",
                "modified_time": "2026-12-09T12:00:00Z",
                "capabilities": {"canDownload": True, "canListChildren": False},
            }
        ],
        "returned_count": 1,
        "nextPageToken": "opaque-token-abc123",
        "incompleteSearch": True,
        "complete": False,
        "limits": {"max_page_size": 100},
        "receipt": {
            "principal": "arcana/alice",
            "scope": "drive-default",
            "invocation_id": "inv-1",
            "call_key": "ck-1",
            "provider": "google_drive",
            "operation_kind": "list",
            "file_id": "1FolderIdExample",
            "source_revision": "drive-list-rev-1",
            "limits_applied": {"max_page_size": 100},
        },
    }
    assert list(v_list_out.iter_errors(list_sample)) == []
    assert list(v_list_out.iter_errors({**list_sample, "undeclared_field": True})) != []
    bad_list_missing_incomplete = {k: v for k, v in list_sample.items() if k != "incompleteSearch"}
    assert list(v_list_out.iter_errors(bad_list_missing_incomplete)) != []

    # 2. drive.stat output: canDownload + 10 MB Workspace export cap enforced
    stat_sample = {
        "contract": "drive.stat/v1",
        "scope": "drive-default",
        "file_id": "1FileIdExample",
        "name": "Q4 Plan",
        "mime_type": "application/vnd.google-apps.document",
        "kind": "workspace_document",
        "size_bytes": None,
        "md5_checksum": None,
        "sha256_checksum": None,
        "version": "12",
        "head_revision_id": "rev-12",
        "source_revision": "rev-12",
        "modified_time": "2026-12-09T12:00:00Z",
        "capabilities": {"canDownload": False, "canCopy": False, "canListChildren": False},
        "exportable_mimes": ["text/plain", "application/pdf"],
        "export_max_bytes": DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
        "limits": {
            "allowed_export_mimes": ["text/plain", "application/pdf"],
            "workspace_export_cap_bytes": DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
        },
        "receipt": {
            "principal": "arcana/alice",
            "scope": "drive-default",
            "invocation_id": "inv-2",
            "call_key": "ck-2",
            "provider": "google_drive",
            "operation_kind": "stat",
            "file_id": "1FileIdExample",
            "source_revision": "rev-12",
            "limits_applied": {
                "allowed_export_mimes": ["text/plain", "application/pdf"],
                "workspace_export_cap_bytes": DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
            },
        },
    }
    assert list(v_stat_out.iter_errors(stat_sample)) == []
    assert list(v_stat_out.iter_errors({**stat_sample, "export_max_bytes": DRIVE_WORKSPACE_EXPORT_MAX_BYTES + 1})) != []

    # 3. drive.blob_read: requires canDownload=True and closed input rejects export_mime
    assert list(v_blob_in.iter_errors({"file_id": "1BlobId", "offset": 0, "max_bytes": 4096})) == []
    assert list(v_blob_in.iter_errors({"file_id": "1BlobId", "export_mime": "text/plain"})) != []
    blob_sample = {
        "contract": "drive.blob_read/v1",
        "scope": "drive-default",
        "file_id": "1BlobId",
        "mime_type": "application/pdf",
        "canDownload": True,
        "encoding": "base64",
        "content": "JVBERi0=",
        "offset": 0,
        "bytes_returned": 5,
        "total_bytes": 5,
        "complete": True,
        "truncated": False,
        "next_offset": None,
        "source_revision": "rev-blob-1",
        "source_sha256": _sha256(b"%PDF-"),
        "chunk_sha256": _sha256(b"%PDF-"),
        "limits": {"max_bytes": 1_048_576, "require_can_download": True},
        "receipt": {
            "principal": "arcana/alice",
            "scope": "drive-default",
            "invocation_id": "inv-3",
            "call_key": "ck-3",
            "provider": "google_drive",
            "operation_kind": "blob_read",
            "file_id": "1BlobId",
            "source_revision": "rev-blob-1",
            "limits_applied": {"max_bytes": 1_048_576, "require_can_download": True},
        },
    }
    assert list(v_blob_out.iter_errors(blob_sample)) == []
    assert list(v_blob_out.iter_errors({**blob_sample, "canDownload": False})) != []

    # 4. drive.document_export: enforces 10 MB cap, Workspace source_mime, and canDownload=True
    assert list(
        v_exp_in.iter_errors(
            {"file_id": "1DocId", "export_mime": "text/plain", "max_bytes": DRIVE_WORKSPACE_EXPORT_MAX_BYTES}
        )
    ) == []
    assert (
        list(
            v_exp_in.iter_errors(
                {"file_id": "1DocId", "export_mime": "text/plain", "max_bytes": DRIVE_WORKSPACE_EXPORT_MAX_BYTES + 1}
            )
        )
        != []
    )
    exp_sample = {
        "contract": "drive.document_export/v1",
        "scope": "drive-default",
        "file_id": "1DocId",
        "source_mime": "application/vnd.google-apps.document",
        "export_mime": "text/plain",
        "canDownload": True,
        "encoding": "utf-8",
        "exported_content": "hello workspace",
        "bytes_returned": 15,
        "complete": True,
        "truncated": False,
        "source_revision": "rev-doc-9",
        "export_sha256": _sha256(b"hello workspace"),
        "limits": {
            "max_bytes": DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
            "workspace_export_cap_bytes": DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
            "allowed_export_mimes": ["text/plain"],
            "require_can_download": True,
        },
        "receipt": {
            "principal": "arcana/alice",
            "scope": "drive-default",
            "invocation_id": "inv-4",
            "call_key": "ck-4",
            "provider": "google_drive",
            "operation_kind": "document_export",
            "file_id": "1DocId",
            "source_revision": "rev-doc-9",
            "limits_applied": {
                "max_bytes": DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
                "workspace_export_cap_bytes": DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
                "allowed_export_mimes": ["text/plain"],
                "require_can_download": True,
            },
        },
    }
    assert list(v_exp_out.iter_errors(exp_sample)) == []
    assert list(v_exp_out.iter_errors({**exp_sample, "source_mime": "application/pdf"})) != []
    assert list(v_exp_out.iter_errors({**exp_sample, "canDownload": False})) != []
    assert list(v_exp_out.iter_errors({**exp_sample, "bytes_returned": DRIVE_WORKSPACE_EXPORT_MAX_BYTES + 1})) != []

    # 5. Live Drive execution remains honestly unbound/NOT_MEASURED until Vault Drive OAuth adapter is provisioned
    op_drive_list = cat.operation("google-drive-files", "drive.list")
    unavail = _err_of(lambda: gw.execute(alice, _direct_req(op_drive_list, {"page_size": 10})))
    assert unavail.code == UNAVAILABLE


# =====================================================================
# FILE-01 r2 Hardening Tests (DEVIL #17625 F1, F2, F3)
# =====================================================================


def test_file01_f1_cli_wiring_opt_in_and_fail_closed(tmp_path: Path):
    """F1: CLI serve binds 'file' adapter only when --file-config is passed."""
    from custodium.cli import FILE_CONFIG_SCHEMA, _build_parser, _build_serve_runtime

    root = tmp_path / "alice_root"
    root.mkdir()
    (root / "hello.txt").write_text("hello-from-cli\n", encoding="utf-8")

    cat_db = tmp_path / "catalog.db"
    cat = Catalog(cat_db)
    card = build_file_project_card(project_id="scoped-files", namespace="arcana")
    cat.register_project(card)

    tok_raw = "tok-cli-file01-alice"
    tok_digest = hashlib.sha256(tok_raw.encode("utf-8")).hexdigest()
    tokens_path = tmp_path / "tokens.json"
    tokens_path.write_text(
        json.dumps({"tokens": {tok_digest: {"namespace": "arcana", "actor_id": "alice"}}}),
        encoding="utf-8",
    )
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps({"actors": {"arcana/alice": {"projects": {"scoped-files": ["read"]}, "programs": []}}}),
        encoding="utf-8",
    )
    file_cfg_path = tmp_path / "file-config.json"
    file_cfg_path.write_text(
        json.dumps({"schema": FILE_CONFIG_SCHEMA, "roots": {"arcana/alice": {"default": str(root)}}}),
        encoding="utf-8",
    )

    parser = _build_parser()
    args_off = parser.parse_args(
        ["serve", "--catalog", str(cat_db), "--policy", str(policy_path), "--tokens", str(tokens_path)]
    )
    _app_off, gw_off, _auth_off = _build_serve_runtime(args_off)
    assert "file" not in gw_off.adapters

    args_on = parser.parse_args(
        [
            "serve",
            "--catalog",
            str(cat_db),
            "--policy",
            str(policy_path),
            "--tokens",
            str(tokens_path),
            "--file-config",
            str(file_cfg_path),
        ]
    )
    _app_on, gw_on, auth_on = _build_serve_runtime(args_on)
    assert "file" in gw_on.adapters
    alice = auth_on.authenticate(tok_raw)
    assert alice is not None
    op = cat.operation("scoped-files", "files.blob_read")
    out = gw_on.execute(alice, _direct_req(op, {"path": "hello.txt", "encoding": "utf-8"}))
    assert out["state"] == "succeeded"
    assert out["result"]["content"] == "hello-from-cli\n"


def test_file01_f2_streaming_blob_read_bounded_memory_and_max_file_bytes(tmp_path: Path):
    """F2: blob_read streams without buffering whole file; max_file_bytes cap fails closed."""
    import tracemalloc

    root = tmp_path / "mem_root"
    root.mkdir()
    big_path = root / "big12m.bin"
    chunk_1m = b"A" * (1024 * 1024)
    expected_hash = hashlib.sha256()
    with open(big_path, "wb") as fh:
        for i in range(12):
            block = bytes([65 + i]) + chunk_1m[1:]
            fh.write(block)
            expected_hash.update(block)
    expected_digest = "sha256:" + expected_hash.hexdigest()

    adapter = ScopedFileAdapter(
        roots={"arcana/alice": root},
        default_max_bytes=256,
        default_max_file_bytes=16 * 1024 * 1024,
    )
    cat = Catalog(tmp_path / "cat.db")
    cat.register_project(build_file_project_card(project_id="scoped-files", namespace="arcana", max_bytes=256))
    auth = AuthArcanaAuthPort(default_namespace="arcana")
    auth.register_binding("tok-mem", actor_id="alice", namespace="arcana")
    alice = auth.authenticate("tok-mem")
    assert alice is not None
    policy = auth.wrap_policy(
        FilePolicy(actors={"arcana/alice": {"projects": {"scoped-files": ["read"]}, "programs": []}})
    )
    gw = Gateway(cat, policy, MemorySecrets({}), {"file": adapter})
    op_blob = cat.operation("scoped-files", "files.blob_read")

    tracemalloc.start()
    try:
        out = gw.execute(alice, _direct_req(op_blob, {"path": "big12m.bin", "offset": 0, "max_bytes": 16}))
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert out["state"] == "succeeded"
    res = out["result"]
    assert res["total_bytes"] == 12 * 1024 * 1024
    assert res["bytes_returned"] == 16
    assert res["source_sha256"] == expected_digest
    assert peak < 2 * 1024 * 1024, f"Expected peak < 2 MiB for 12 MiB file, got {peak}"

    capped = ScopedFileAdapter(
        roots={"arcana/alice": root},
        default_max_bytes=256,
        default_max_file_bytes=1024,
    )
    (root / "oversized.txt").write_text("x" * 2048, encoding="utf-8")
    gw_cap = Gateway(cat, policy, MemorySecrets({}), {"file": capped})
    for op_name, args in (
        ("files.stat", {"path": "oversized.txt"}),
        ("files.blob_read", {"path": "oversized.txt", "max_bytes": 16}),
        ("files.document_export", {"path": "oversized.txt", "export_mime": "text/plain"}),
    ):
        op = cat.operation("scoped-files", op_name)
        err = _err_of(lambda o=op, a=args: gw_cap.execute(alice, _direct_req(o, a)))
        assert err.code == BUDGET_EXCEEDED
        assert err.details.get("limit_name") == "max_file_bytes"


def test_file01_f3_builtin_immutable_sensitive_file_refusals(tmp_path: Path):
    """F3: Dotfiles, credentials/secrets dirs, and private key extensions are refused even with forbidden_paths=None."""
    root = tmp_path / "f3_root"
    (root / ".git").mkdir(parents=True)
    (root / "nested").mkdir(parents=True)
    (root / "credentials").mkdir(parents=True)
    (root / "keys").mkdir(parents=True)
    (root / "safe.txt").write_text("public-ok\n", encoding="utf-8")
    (root / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (root / "nested" / ".env.production").write_text("SECRET=2\n", encoding="utf-8")
    (root / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (root / "credentials" / "token.json").write_text("{\"k\":\"v\"}\n", encoding="utf-8")
    (root / "keys" / "server.pem").write_text("-----BEGIN " + "PRIVATE KEY-----\n", encoding="utf-8")
    (root / "keys" / "id_ed25519").write_text("PRIVATE\n", encoding="utf-8")

    adapter = ScopedFileAdapter(roots={"arcana/alice": root}, forbidden_paths=None)
    cat = Catalog(tmp_path / "cat_f3.db")
    cat.register_project(build_file_project_card(project_id="scoped-files", namespace="arcana"))
    auth = AuthArcanaAuthPort(default_namespace="arcana")
    auth.register_binding("tok-f3", actor_id="alice", namespace="arcana")
    alice = auth.authenticate("tok-f3")
    assert alice is not None
    policy = auth.wrap_policy(
        FilePolicy(actors={"arcana/alice": {"projects": {"scoped-files": ["read"]}, "programs": []}})
    )
    gw = Gateway(cat, policy, MemorySecrets({}), {"file": adapter})

    op_list = cat.operation("scoped-files", "files.list")
    listed = gw.execute(alice, _direct_req(op_list, {"path": "", "recursive": True}))
    assert listed["state"] == "succeeded"
    listed_paths = [item["path"] for item in listed["result"]["items"]]
    assert "safe.txt" in listed_paths
    for bad in (".env", "nested/.env.production", ".git", ".git/config", "credentials", "credentials/token.json", "keys/server.pem", "keys/id_ed25519"):
        assert bad not in listed_paths

    op_stat = cat.operation("scoped-files", "files.stat")
    op_blob = cat.operation("scoped-files", "files.blob_read")
    for bad in (".env", "nested/.env.production", ".git/config", "credentials/token.json", "keys/server.pem", "keys/id_ed25519"):
        e1 = _err_of(lambda p=bad: gw.execute(alice, _direct_req(op_stat, {"path": p})))
        e2 = _err_of(lambda p=bad: gw.execute(alice, _direct_req(op_blob, {"path": p})))
        assert e1.code == NOT_FOUND and e1.message == "resource is not accessible"
        assert e2.code == NOT_FOUND and e2.message == "resource is not accessible"


# =====================================================================
# FILE-01 r3 hardening: root and config validation, wider built-in refusals, oversized entries in a listing
# =====================================================================


class _Caller:
    principal = "arcana/alice"


class _Ctx:
    actor = _Caller()
    invocation_id = "inv-r3"
    call_key = "ck-r3"


def _read(adapter: ScopedFileAdapter, action: str, args: dict, **card: object) -> dict:
    op = {"exec": {"risk_class": "read", "adapter": {"config": {"action": action, **card}}}}
    return adapter.invoke(op, args, _Ctx())


def _load_via_cli(tmp_path: Path, roots: object, **extra: object) -> ScopedFileAdapter:
    from custodium.cli import FILE_CONFIG_SCHEMA, load_file_adapter_from_config

    cfg = tmp_path / "file-config.json"
    cfg.write_text(json.dumps({"schema": FILE_CONFIG_SCHEMA, "roots": roots, **extra}), encoding="utf-8")
    return load_file_adapter_from_config(cfg)


@pytest.mark.parametrize(
    "case", ["relative", "filesystem_root", "resolves_to_filesystem_root", "missing", "not_a_directory", "nul_byte", "not_a_path"]
)
def test_file01_r3_unusable_root_is_refused_at_load_time(tmp_path: Path, monkeypatch, case: str):
    base = tmp_path / "base"
    (base / "data").mkdir(parents=True)
    monkeypatch.chdir(base)  # the relative root exists, so only the missing leading slash can refuse it
    (base / "plain.txt").write_text("root-file-content", encoding="utf-8")
    os.symlink("/", base / "slash")
    root = {
        "relative": "data",
        "filesystem_root": "/",
        "resolves_to_filesystem_root": str(base / "slash"),
        "missing": str(base / "none"),
        "not_a_directory": str(base / "plain.txt"),
        "nul_byte": str(base / "data") + "\x00",
        "not_a_path": 7,
    }[case]
    good = str(base / "data")
    for build in (
        lambda: ScopedFileAdapter(roots={"arcana/alice": root}),
        lambda: ScopedFileAdapter(roots={"arcana/bob": good, "arcana/alice": {"default": good, "work": root}}),
        lambda: _load_via_cli(tmp_path, {"arcana/alice": root}),
    ):
        with pytest.raises(ValueError) as ei:
            build()
        assert "'arcana/alice'" in str(ei.value) and "scope" in str(ei.value)
        assert "root-file-content" not in str(ei.value)
    # the same config with a safe root loads and serves
    assert _read(_load_via_cli(tmp_path, {"arcana/alice": good}), "list", {"path": ""})["items"] == []


def _both_ways(tmp_path: Path, roots: dict, **extra: object):
    """The same config given to the constructor and to the config loader: both have to give the same verdict."""
    return (lambda: ScopedFileAdapter(roots=roots, **extra), lambda: _load_via_cli(tmp_path, roots, **extra))


@pytest.mark.parametrize("linked", [False, True], ids=["direct", "through_a_link"])
@pytest.mark.parametrize("name, rule", [
    # the root's own name
    (".hidden", "a hidden name"), ("credentials", "'credentials'"), ("Secrets", "'secrets'"),
    ("api-token-store", "'*token*'"), ("dump.sql", "'*.sql'"), ("old-secrets", "'*secret*'"),
    # a folder above the root
    (".ssh/inner", "a hidden name"), ("credentials/inner/deep", "'credentials'"), ("SECRETS/inner", "'secrets'"),
    ("my-tokens/current", "'*token*'"), ("Vault-Tokens/a/b", "'*token*'"), ("old-secrets/current", "'*secret*'"),
    ("aws-credential/current", "'*credential*'"), ("ssh-keys/current", "'*key*'"), ("old_id_rsa.d/current", "'*id_rsa*'"),
    ("old_id_ed25519.d/current", "'*id_ed25519*'"), ("old_id_ecdsa.d/current", "'*id_ecdsa*'"),
    ("old_id_dsa.d/current", "'*id_dsa*'"),
])
def test_file01_r3_root_on_a_secret_named_path_is_refused_at_load_time(tmp_path: Path, name: str, rule: str, linked: bool):
    base = tmp_path / "base"
    (base / "data").mkdir(parents=True)
    real = base / name
    real.mkdir(parents=True)
    (real / "a.txt").write_text("root-file-content", encoding="utf-8")
    os.symlink(real, base / "public")  # a harmless name that leads to the refused folder
    good, bad = str(base / "data"), str(base / "public" if linked else real)
    for roots, scope in (({"arcana/alice": bad}, "'default'"), ({"arcana/alice": {"default": good, "work": bad}}, "'work'")):
        for build in _both_ways(tmp_path, roots):
            with pytest.raises(ValueError) as ei:
                build()
            assert "'arcana/alice'" in str(ei.value) and scope in str(ei.value) and rule in str(ei.value)
            assert "root-file-content" not in str(ei.value)


@pytest.mark.parametrize("name", ["credentials", ".current", "vault-token"])
def test_file01_r3_token_or_credentials_link_to_a_harmless_folder_is_accepted(tmp_path: Path, name: str):
    """Only the resolved path is checked. The test's own name holds ``token``: see the ``tmp_path`` fixture."""
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "a.txt").write_text("fine", encoding="utf-8")
    os.symlink("data", tmp_path / name)
    for build in _both_ways(tmp_path, {"arcana/alice": str(tmp_path / name)}):
        assert _read(build(), "stat", {"path": "a.txt"})["sha256"] == _sha256(b"fine")


@pytest.mark.parametrize("name", ["dump.sql/data", "server.pem/data", "prod.env/data"])
def test_file01_r3_extension_patterns_do_not_refuse_a_folder_above_the_root(tmp_path: Path, name: str):
    root = tmp_path / name
    root.mkdir(parents=True)
    (root / "a.txt").write_text("fine", encoding="utf-8")
    for build in _both_ways(tmp_path, {"arcana/alice": str(root)}):
        assert _read(build(), "stat", {"path": "a.txt"})["sha256"] == _sha256(b"fine")


NOT_A_RULE_LIST = ("own", "", 7, {"own": 1}, [""], ["own", 5], [["own"]], ["/"], ["/own"], ["own", "//own"])


@pytest.mark.parametrize("rules", [*NOT_A_RULE_LIST, None], ids=repr)
@pytest.mark.parametrize("principal", ["arcana/alice", "*"])
def test_file01_r3_rule_that_is_not_a_list_of_paths_is_refused_at_load_time(tmp_path: Path, principal: str, rules):
    root = tmp_path / "root"
    root.mkdir()
    for build in _both_ways(tmp_path, {"arcana/alice": str(root)}, forbidden_paths={principal: rules}):
        with pytest.raises(ValueError) as ei:
            build()
        assert "'forbidden_paths'" in str(ei.value) and repr(principal) in str(ei.value)


@pytest.mark.parametrize("rules", [["own"], "own", []], ids=repr)
def test_file01_r3_rules_that_name_no_principal_are_refused_at_load_time(tmp_path: Path, rules):
    root = tmp_path / "root"
    root.mkdir()
    for build in _both_ways(tmp_path, {"arcana/alice": str(root)}, forbidden_paths=rules):
        with pytest.raises(ValueError, match="'forbidden_paths'"):
            build()


@pytest.mark.parametrize("principal", ["arcana/bob", "arcana/Alice", "alice"])
def test_file01_r3_rule_for_a_principal_without_a_root_is_refused_at_load_time(tmp_path: Path, principal: str):
    root = tmp_path / "root"
    root.mkdir()
    rules = {"arcana/alice": ["own"], principal: ["own"]}
    for build in _both_ways(tmp_path, {"arcana/alice": str(root)}, forbidden_paths=rules):
        with pytest.raises(ValueError) as ei:
            build()
        assert "'forbidden_paths'" in str(ei.value) and repr(principal) in str(ei.value)


def _root_with_own_folder(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    (root / "own").mkdir(parents=True)
    (root / "own" / "x.txt").write_text("protected", encoding="utf-8")
    (root / "ok.txt").write_text("fine", encoding="utf-8")
    return root


@pytest.mark.parametrize("rules", [["own"], ("own",)], ids=repr)
@pytest.mark.parametrize("principal", ["arcana/alice", "*"])
def test_file01_r3_rule_given_as_a_list_protects_its_folder(tmp_path: Path, principal: str, rules):
    """The accepted twin of the refused bare string ``"own"``."""
    root = _root_with_own_folder(tmp_path)
    for build in _both_ways(tmp_path, {"arcana/alice": str(root)}, forbidden_paths={principal: rules}):
        adapter = build()
        assert [it["path"] for it in _read(adapter, "list", {"path": "", "recursive": True})["items"]] == ["ok.txt"]
        assert _err_of(lambda a=adapter: _read(a, "blob_read", {"path": "own/x.txt"})).code == NOT_FOUND


READS = (("list", {}), ("stat", {}), ("blob_read", {}), ("document_export", {"export_mime": "text/plain"}))


@pytest.mark.parametrize("rules", NOT_A_RULE_LIST, ids=repr)
def test_file01_r3_operation_card_with_unusable_rules_serves_nothing(tmp_path: Path, rules):
    adapter = ScopedFileAdapter(roots={"arcana/alice": _root_with_own_folder(tmp_path)})
    for action, extra in READS:
        for path in ("", "own", "own/x.txt", "ok.txt", "no-such-file.txt"):
            err = _err_of(lambda a=action, p=path, x=extra: _read(adapter, a, {"path": p, **x}, forbidden_paths=rules))
            assert err.to_dict() == {"code": NOT_FOUND, "message": "resource is not accessible"}


@pytest.mark.parametrize("rules, hidden", [(["own"], True), (("own",), True), ([], False), (None, False)], ids=repr)
def test_file01_r3_operation_card_rules_add_to_the_configured_ones(tmp_path: Path, rules, hidden: bool):
    root = _root_with_own_folder(tmp_path)
    (root / "kept.txt").write_text("configured", encoding="utf-8")
    adapter = ScopedFileAdapter(roots={"arcana/alice": root}, forbidden_paths={"*": ["kept.txt"]})
    listed = _read(adapter, "list", {"path": "", "recursive": True}, forbidden_paths=rules)
    assert [it["path"] for it in listed["items"]] == (["ok.txt"] if hidden else ["ok.txt", "own", "own/x.txt"])
    for action, extra in READS[1:]:
        assert _read(adapter, action, {"path": "ok.txt", **extra}, forbidden_paths=rules)
        assert _err_of(lambda a=action, x=extra: _read(adapter, a, {"path": "kept.txt", **x}, forbidden_paths=rules)).code == NOT_FOUND
        if hidden:
            assert _err_of(lambda a=action, x=extra: _read(adapter, a, {"path": "own/x.txt", **x}, forbidden_paths=rules)).code == NOT_FOUND


@pytest.mark.parametrize("spec", [7, None, ["data"], {"default": 7}, {"default": None}, {"default": {"a": "b"}}], ids=repr)
def test_file01_r3_root_that_is_not_a_path_or_a_map_of_paths_is_refused_at_load_time(tmp_path: Path, spec):
    for build in _both_ways(tmp_path, {"arcana/alice": spec}):
        with pytest.raises(ValueError) as ei:
            build()
        assert "'roots'" in str(ei.value) and "'arcana/alice'" in str(ei.value)


def test_file01_r3_unknown_config_key_is_refused_at_load_time(tmp_path: Path):
    root = tmp_path / "root"
    root.mkdir()
    with pytest.raises(ValueError, match="forbiden_paths"):
        _load_via_cli(tmp_path, {"arcana/alice": str(root)}, forbiden_paths={"*": ["own"]})


R3_REFUSED_NAMES = (
    "credentials.json", "service-account.json", "service_account.json", "secrets.yml", "secrets.yaml", "my_id_ecdsa.bak",
    "id_dsa", "keystore.p8", "x.ppk", "vault-token", "token.txt", "server.key.txt", "dump.sql", "dump.sql.gz", "db.dump",
    "prod.env.bak", "server.pem.txt", "credentials.yaml", "credentials.yml", "secrets.json",
)


@pytest.mark.parametrize("name", [n for low in R3_REFUSED_NAMES for n in (low, low.swapcase())])
def test_file01_r3_secret_like_name_is_never_served(tmp_path: Path, name: str):
    root = tmp_path / "root"
    (root / "sub" / name).mkdir(parents=True)
    (root / "sub" / name / "inner.txt").write_text("inner", encoding="utf-8")
    (root / name).write_text("SECRET", encoding="utf-8")
    (root / "ok.txt").write_text("fine", encoding="utf-8")
    os.symlink(name, root / "alias.txt")
    adapter = ScopedFileAdapter(roots={"arcana/alice": root})

    listed = _read(adapter, "list", {"path": "", "recursive": True})
    assert [it["path"] for it in listed["items"]] == ["ok.txt", "sub"]
    assert listed["total_visible"] == 2
    absent = _err_of(lambda: _read(adapter, "stat", {"path": "no-such-file.txt"}))
    for path in (name, f"sub/{name}/inner.txt", "alias.txt"):
        for action, extra in (("stat", {}), ("blob_read", {}), ("document_export", {"export_mime": "text/plain"})):
            err = _err_of(lambda a=action, p=path, x=extra: _read(adapter, a, {"path": p, **x}))
            assert err.to_dict() == absent.to_dict() == {"code": NOT_FOUND, "message": "resource is not accessible"}


def test_file01_r3_oversized_file_does_not_fail_its_folder_listing(tmp_path: Path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "a.txt").write_bytes(b"small-a")
    (root / "big.md").write_bytes(b"x" * 65)
    (root / "z.txt").write_bytes(b"z" * 64)  # exactly at the cap
    adapter = ScopedFileAdapter(roots={"arcana/alice": root}, default_max_file_bytes=64)

    listed = _read(adapter, "list", {"path": ""})
    assert listed["complete"] is True and listed["returned_count"] == listed["total_visible"] == 3
    a, big, z = listed["items"]
    assert (a["path"], a["sha256"]) == ("a.txt", _sha256(b"small-a"))
    assert big == {"path": "big.md", "name": "big.md", "kind": "file", "size_bytes": 65, "sha256": None,
                   "mime_type": "text/markdown"}
    assert (z["path"], z["sha256"]) == ("z.txt", _sha256(b"z" * 64))
    # the answer fits the closed output schema of the registered operation
    cat = Catalog(tmp_path / "catalog.db")
    cat.register_project(build_file_project_card(project_id="scoped-files", namespace="arcana"))
    schema = cat.operation("scoped-files", "files.list")["exec"]["output_schema"]
    assert list(closed_validator(schema).iter_errors(listed)) == []

    for action, extra in (("stat", {}), ("blob_read", {"max_bytes": 1}), ("document_export", {"export_mime": "text/markdown"})):
        err = _err_of(lambda a=action, x=extra: _read(adapter, a, {"path": "big.md", **x}))
        assert err.code == BUDGET_EXCEEDED and err.details["limit_name"] == "max_file_bytes"


def test_file01_r3_gateway_lists_a_folder_that_holds_an_oversized_file(tmp_path: Path):
    """The same listing through the Gateway, where the result also passes the output schema of the registered card."""
    root = tmp_path / "root"
    root.mkdir()
    (root / "a.txt").write_bytes(b"small-a")
    (root / "big.txt").write_bytes(b"x" * 65)
    cat = Catalog(tmp_path / "catalog.db")
    cat.register_project(build_file_project_card(project_id="scoped-files", namespace="arcana"))
    auth = AuthArcanaAuthPort(default_namespace="arcana")
    auth.register_binding("tok-r3-list", actor_id="alice", namespace="arcana")
    alice = auth.authenticate("tok-r3-list")
    policy = auth.wrap_policy(FilePolicy(actors={"arcana/alice": {"projects": {"scoped-files": ["read"]}, "programs": []}}))
    adapter = ScopedFileAdapter(roots={"arcana/alice": root}, default_max_file_bytes=64)
    gw = Gateway(cat, policy, MemorySecrets({}), {"file": adapter})

    out = gw.execute(alice, _direct_req(cat.operation("scoped-files", "files.list"), {"path": ""}))
    assert out["state"] == "succeeded"
    assert [(it["path"], it["size_bytes"], it["sha256"]) for it in out["result"]["items"]] == [
        ("a.txt", 7, _sha256(b"small-a")), ("big.txt", 65, None)]


def test_file01_r3_listing_still_fails_closed_on_an_unreadable_file(tmp_path: Path, monkeypatch):
    """Only the size cap is answered with a null digest; any other read failure still fails the listing."""
    root = tmp_path / "root"
    root.mkdir()
    (root / "a.txt").write_text("a", encoding="utf-8")
    adapter = ScopedFileAdapter(roots={"arcana/alice": root})

    def broken_open(*_args, **_kwargs):
        raise PermissionError("synthetic")

    monkeypatch.setattr(builtins, "open", broken_open)
    err = _err_of(lambda: _read(adapter, "list", {"path": ""}))
    monkeypatch.undo()
    assert err.code == UPSTREAM_ERROR
