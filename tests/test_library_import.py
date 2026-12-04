"""LIB-02 import slice (C68 items 1-2): a custodium.library-package/1 revision read from a pinned Git commit,
projected by one fixed mapping, published atomically with its provenance, and refused for anything it cannot enforce.

Each refusal case starts from a fresh valid package and changes exactly one thing, so only one check can fire.
"""

import copy
import hashlib
import json
import os
import signal
import subprocess
import threading
import time
from importlib import resources

import pytest

from custodium import library_import
from custodium.bootstrap import fixtures_dir, load_tree
from custodium.catalog import Catalog
from custodium.errors import CustodiumError
from custodium.gateway import Gateway
from custodium.library_import import import_package
from custodium.ports import FilePolicy, MemorySecrets
from conftest import ALICE, POLICY

PKG = "programs/items/items.titles/revisions/1"
OWNER = "arcanada-custodium-fixture"
PROJECTED_CONTRACT = "sha256:794fe0dba05d95caa95256e1e7d454c491f2a4687f9e4f647274ddca66911b8c"
SEEDED_CONTRACT = "sha256:6d5cbe21712d58cdbcb5270e9d36647b5ce80b0163c8e69faa8896d538720e0a"
CODE_DIGEST = "sha256:f9bd1abd4e633eeb16cec82d14e8ce5a0e9a6df2c9e800e6de41130c7f759a21"


def _git(repo, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_GLOBAL": os.devnull}
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env).stdout.decode().strip()


def _record(files):
    seeded = json.loads((fixtures_dir() / "programs" / "items.titles.json").read_text())
    return {
        "schema": "custodium.library-package/1", "program_id": "items.titles", "revision": "1", "semver": "1.0.0",
        "title": seeded["title"], "purpose": seeded["purpose"] + ".", "tags": seeded["tags"],
        "use_cases": seeded["use_cases"], "runtime": {"profile": "pure-step/1", "abi": "step(input,state)"},
        "entrypoint": "program.js",
        "source_closure": [{"path": p, "sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b),
                            "media_type": "text/javascript" if p.endswith(".js") else "application/schema+json"}
                           for p, b in files.items()],
        "input_schema": "input.schema.json", "output_schema": "output.schema.json",
        "dependencies": [{"kind": "interface", "ref": "items.list/1"}],
        "effects": {"max_risk_class": "read", "kinds": ["read"]},
        "budgets": dict(seeded["limits"]),
        "provenance": {"authoring_basis": "human", "license": "MIT"},
    }


def _files():
    seeded = json.loads((fixtures_dir() / "programs" / "items.titles.json").read_text())
    return {"program.js": (fixtures_dir() / "programs" / "items.titles.js").read_bytes(),
            "input.schema.json": (json.dumps(seeded["input_schema"], indent=2) + "\n").encode(),
            "output.schema.json": (json.dumps(seeded["output_schema"], indent=2) + "\n").encode()}


class Library:
    """A throwaway library repository; write() commits a new state and returns its commit id."""

    def __init__(self, root):
        self.root = root
        root.mkdir()
        _git(root, "init", "-q")
        schema = resources.files("custodium").joinpath("library/package-v1.schema.json").read_bytes()
        (root / "schemas/library-package").mkdir(parents=True)
        (root / library_import.PACKAGE_SCHEMA_PATH).write_bytes(schema)

    def write(self, record=None, files=None, extra=None, symlink=None, raw_record=None):
        files = _files() if files is None else files
        record = _record(files) if record is None else record
        pkg = self.root / PKG
        if pkg.exists():
            _git(self.root, "rm", "-r", "-q", PKG)
        pkg.mkdir(parents=True, exist_ok=True)
        for p, b in {**files, **(extra or {})}.items():
            (pkg / p).parent.mkdir(parents=True, exist_ok=True)
            (pkg / p).write_bytes(b)
        if symlink:
            os.symlink(symlink[1], pkg / symlink[0])
        (pkg / "manifest.json").write_bytes(raw_record if raw_record is not None else
                                            (json.dumps(record, indent=2) + "\n").encode())
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-q", "--allow-empty", "-m", "state")
        return _git(self.root, "rev-parse", "HEAD")


@pytest.fixture
def lib(tmp_path):
    return Library(tmp_path / "library")


@pytest.fixture
def iso(tmp_path):
    """Interfaces and the two synthetic projects, no programs: the isolated first-import catalog."""
    c = Catalog(tmp_path / "iso.db")
    for f in sorted((fixtures_dir() / "interfaces").glob("*.json")):
        c.register_interface(json.loads(f.read_text()))
    for f in sorted((fixtures_dir() / "projects").glob("*.json")):
        c.register_project(json.loads(f.read_text()))
    return c


def state(c):
    return (c.catalog_revision(), len(c.events_since(0)),
            [(p["program_id"], p["revision"], p["contract_digest"]) for p in c.programs()],
            c._q("SELECT COUNT(*) AS n FROM program_imports").fetchone()["n"])


def refused(c, lib, commit, match, package=PKG, owner=OWNER):
    before = state(c)
    with pytest.raises(CustodiumError) as ei:
        import_package(c, str(lib.root), commit, package, owner)
    assert ei.value.code == "INVALID_REQUEST" and match in ei.value.message, ei.value.message
    assert state(c) == before
    return ei.value


# ---------------------------------------------------------------- positive path
def test_first_import_publishes_projected_contract_with_provenance(iso, lib):
    commit = lib.write()
    events = len(iso.events_since(0))
    out = import_package(iso, str(lib.root), commit, PKG, OWNER)
    assert out["changed"] is True and out["contract_digest"] == PROJECTED_CONTRACT and out["code_digest"] == CODE_DIGEST
    prog = iso.program("items.titles", "1")
    assert prog["contract_digest"] == PROJECTED_CONTRACT and prog["code_digest"] == CODE_DIGEST
    assert prog["manifest"]["purpose"].endswith(".") and "description" not in prog["manifest"]
    assert "max_rounds" not in prog["manifest"]["limits"]
    prov = iso.program_import("items.titles", "1")
    assert prov["owner"] == OWNER and prov["source_commit"] == commit and prov["package_path"] == PKG
    raw = _git(lib.root, "cat-file", "blob", f"{commit}:{PKG}/manifest.json").encode() + b"\n"
    assert prov["manifest_sha256"] == hashlib.sha256(raw).hexdigest() and prov["package_record"].encode() == raw
    new = iso.events_since(0)[events:]
    assert [e["kind"] for e in new] == ["program_published"] and new[0]["contract_digest"] == PROJECTED_CONTRACT


def test_repeat_import_is_a_no_op_even_from_a_later_commit(iso, lib):
    first = lib.write()
    import_package(iso, str(lib.root), first, PKG, OWNER)
    before = state(iso)
    assert import_package(iso, str(lib.root), first, PKG, OWNER)["changed"] is False
    (lib.root / "README.md").write_text("unrelated\n")
    _git(lib.root, "add", "README.md")
    _git(lib.root, "commit", "-q", "-m", "readme")
    later = _git(lib.root, "rev-parse", "HEAD")
    out = import_package(iso, str(lib.root), later, PKG, OWNER)
    assert out["changed"] is False and out["source_commit"] == first
    assert state(iso) == before


def test_same_identity_with_another_owner_or_record_is_refused(iso, lib):
    import_package(iso, str(lib.root), lib.write(), PKG, OWNER)
    refused(iso, lib, lib.write(), "different owner", owner="someone-else")
    record = _record(_files())
    record["semver"] = "1.0.1"  # outside the runtime contract, inside the package record
    refused(iso, lib, lib.write(record=record), "different owner, package record or contract")


def test_imported_program_runs_with_parameters_and_refuses_bad_arguments(iso, lib):
    import_package(iso, str(lib.root), lib.write(), PKG, OWNER)
    from custodium.adapters import FixtureAdapter
    from test_schema_policy import CountingAdapter
    counter = CountingAdapter(FixtureAdapter.from_dir(fixtures_dir() / "datasets"))
    gw = Gateway(iso, FilePolicy(copy.deepcopy(POLICY)), MemorySecrets({}), {"fixture": counter})
    a = gw.execute(ALICE, {"program_id": "items.titles",
                           "arguments": {"project_id": "demo-work", "state": "open", "limit": 2, "page_size": 1}})
    b = gw.execute(ALICE, {"program_id": "items.titles",
                           "arguments": {"project_id": "demo-notes", "state": "closed", "limit": 1}})
    assert a["state"] == b["state"] == "succeeded"
    assert a["result"]["titles"] == ["Synthetic task 1", "Synthetic task 2"] and a["result"]["complete"] is False
    assert b["result"]["titles"] == ["Synthetic note 2"] and b["result"]["project_id"] == "demo-notes"
    assert a["request"] == {**b["request"]} and a["request"]["contract_digest"] == PROJECTED_CONTRACT
    assert a["arguments_digest"] != b["arguments_digest"] and a["invocation_id"] != b["invocation_id"]
    assert {s["operation_id"] for s in a["evidence"]} == {"tasks.list"} and len(a["evidence"]) == 2
    assert {s["operation_id"] for s in b["evidence"]} == {"notes.list"}
    calls = counter.calls
    for bad in ({"project_id": "demo-work", "state": "open", "limit": 2, "extra": 1},
                {"project_id": "demo-work", "state": "open", "limit": 201}):
        with pytest.raises(CustodiumError) as ei:
            gw.execute(ALICE, {"program_id": "items.titles", "arguments": bad})
        assert ei.value.code == "INVALID_ARGUMENTS"
    assert counter.calls == calls


# ---------------------------------------------------------------- collision with the seeded catalog
def test_seeded_legacy_row_is_an_immutable_conflict(tmp_path, lib):
    seeded = Catalog(tmp_path / "seeded.db")
    load_tree(seeded, fixtures_dir())
    assert seeded.catalog_revision() == "7"
    assert seeded.program("items.titles", "1")["contract_digest"] == SEEDED_CONTRACT
    refused(seeded, lib, lib.write(), "exists outside the library import")
    assert seeded.program("items.titles", "1")["contract_digest"] == SEEDED_CONTRACT
    assert seeded.program_import("items.titles", "1") is None


def test_provenance_failure_rolls_back_the_program_row(iso, lib, monkeypatch):
    commit = lib.write()
    real = iso.import_program
    monkeypatch.setattr(iso, "import_program", lambda m, s, p: real(m, s, {k: v for k, v in p.items() if k != "package_record"}))
    before = state(iso)
    with pytest.raises(KeyError):
        import_package(iso, str(lib.root), commit, PKG, OWNER)
    assert state(iso) == before


# ---------------------------------------------------------------- closure and record refusals
def test_mutated_byte_with_stale_digest_is_refused(iso, lib):
    files = _files()
    record = _record(files)
    files["program.js"] = files["program.js"].replace(b"titles", b"titleZ", 1)
    refused(iso, lib, lib.write(record=record, files=files), "program.js does not match its declared size or sha256")


def test_size_mismatch_is_refused(iso, lib):
    record = _record(_files())
    record["source_closure"][1]["bytes"] += 1
    refused(iso, lib, lib.write(record=record), "input.schema.json does not match")


def test_unlisted_file_is_refused(iso, lib):
    refused(iso, lib, lib.write(extra={"notes/extra.md": b"x\n"}), "unlisted ['notes/extra.md']")


def test_listed_missing_file_is_refused(iso, lib):
    files = _files()
    record = _record(files)
    del files["output.schema.json"]
    refused(iso, lib, lib.write(record=record, files=files), "missing ['output.schema.json']")


def test_duplicate_closure_path_is_refused(iso, lib):
    record = _record(_files())
    record["source_closure"].append(copy.deepcopy(record["source_closure"][0]))
    refused(iso, lib, lib.write(record=record), "more than once")


def test_symlink_is_refused(iso, lib):
    refused(iso, lib, lib.write(symlink=("link.js", "program.js")), "link.js is not a regular file (mode 120000)")


def test_entrypoint_media_type_is_enforced(iso, lib):
    record = _record(_files())
    record["entrypoint"] = "input.schema.json"
    refused(iso, lib, lib.write(record=record), "entrypoint must be a text/javascript closure member")


def test_package_path_must_match_identity(iso, lib):
    record = _record(_files())
    record["revision"] = "2"
    refused(iso, lib, lib.write(record=record), "!= package path items.titles/1")


def test_record_outside_the_package_schema_is_refused(iso, lib):
    record = _record(_files())
    record["namespace"] = "anyone"
    refused(iso, lib, lib.write(record=record), "Additional properties are not allowed")


def test_record_that_is_not_json_is_refused(iso, lib):
    refused(iso, lib, lib.write(raw_record=b"{not json"), "manifest.json is not JSON")


def test_drifted_package_schema_is_refused(iso, lib):
    lib.write()
    (lib.root / library_import.PACKAGE_SCHEMA_PATH).write_bytes(b"{}\n")
    _git(lib.root, "commit", "-q", "-am", "drift")
    refused(iso, lib, _git(lib.root, "rev-parse", "HEAD"), "is not the package schema this importer supports")


@pytest.mark.parametrize("package", ["programs/items/items.titles/revisions/01", "programs/items/items.titles/revisions/1a",
                                     "programs/items/items.titles/1", "../x/items.titles/revisions/1", ""])
def test_package_path_and_revision_format(iso, lib, package):
    refused(iso, lib, lib.write(), "package path must be", package=package)


@pytest.mark.parametrize("commit", ["HEAD", "main", "0" * 39, "0" * 40])
def test_commit_must_be_a_full_existing_id(iso, lib, commit):
    lib.write()
    refused(iso, lib, commit, "commit")


def test_missing_package_is_refused(iso, lib):
    commit = lib.write()
    refused(iso, lib, commit, "does not exist", package="programs/items/items.other/revisions/1")


# ---------------------------------------------------------------- semantics this slice cannot enforce
@pytest.mark.parametrize("change, match", [
    ({"dependencies": [{"kind": "interface", "ref": "items.list/1"}, {"kind": "operation", "ref": "items.list/1"}]},
     "dependency kind ['operation']"),
    ({"dependencies": [{"kind": "program", "ref": "items.titles/1"}]}, "dependency kind ['program']"),
    ({"effects": {"max_risk_class": "write_reversible", "kinds": ["read"]}}, "admits read-only packages"),
    ({"effects": {"max_risk_class": "read", "kinds": ["read", "write"]}}, "admits read-only packages"),
    ({"effects": {"max_risk_class": "external_message", "kinds": ["message"]}}, "admits read-only packages"),
    ({"budgets": {"max_calls": 1001, "wall_time_ms": 5000, "memory_mib": 32, "max_output_bytes": 65536}},
     "budgets/max_calls"),
])
def test_unsupported_semantics_are_refused_not_dropped(iso, lib, change, match):
    record = {**_record(_files()), **change}
    refused(iso, lib, lib.write(record=record), match)


def test_schema_outside_the_policy_is_refused(iso, lib):
    files = _files()
    files["output.schema.json"] = json.dumps({"$ref": "https://example.invalid/s.json"}).encode()
    refused(iso, lib, lib.write(files=files), "does not resolve inside the schema")


def test_annotated_tag_id_is_not_accepted_as_the_commit(iso, lib):
    """A 40-hex tag object id peels to a commit with another id; the recorded commit must be the commit itself."""
    lib.write()
    _git(lib.root, "tag", "-a", "-m", "t", "v1")
    tag = _git(lib.root, "rev-parse", "v1")
    assert tag != _git(lib.root, "rev-parse", "v1^{commit}")
    refused(iso, lib, tag, "is not a commit in the library repository")


# ---------------------------------------------------------------- C76: the pinned commit's own objects, never a replacement
def _replaced_title_record():
    record = _record(_files())
    record["title"] = "Replacement title"
    return record


@pytest.mark.parametrize("what", ["commit", "manifest blob"])
def test_replacement_objects_are_not_followed(iso, lib, what):
    """A local refs/replace entry makes ls-tree/cat-file read other bytes while rev-parse still names the original
    commit. The replacement here is an otherwise valid package, so only object identity can tell them apart."""
    original = lib.write()
    replacement = lib.write(record=_replaced_title_record())
    if what == "commit":
        _git(lib.root, "replace", original, replacement)
    else:
        _git(lib.root, "replace", _git(lib.root, "rev-parse", f"{original}:{PKG}/manifest.json"),
             _git(lib.root, "rev-parse", f"{replacement}:{PKG}/manifest.json"))
    assert "Replacement title" in _git(lib.root, "cat-file", "blob", f"{original}:{PKG}/manifest.json")
    out = import_package(iso, str(lib.root), original, PKG, OWNER)
    raw = subprocess.run(["git", "--no-replace-objects", "-C", str(lib.root), "cat-file", "blob",
                          f"{original}:{PKG}/manifest.json"], check=True, capture_output=True).stdout
    assert out["contract_digest"] == PROJECTED_CONTRACT and out["manifest_sha256"] == hashlib.sha256(raw).hexdigest()
    prov = iso.program_import("items.titles", "1")
    assert prov["source_commit"] == original and prov["package_record"].encode() == raw
    assert iso.program("items.titles", "1")["manifest"]["title"] != "Replacement title"


# ---------------------------------------------------------------- C77: strict JSON before any schema or projection
def _member(files, record, path, data):
    files[path] = data
    for c in record["source_closure"]:
        if c["path"] == path:
            c["bytes"], c["sha256"] = len(data), hashlib.sha256(data).hexdigest()


def test_duplicate_member_in_the_record_is_refused(iso, lib):
    raw = (json.dumps(_record(_files()), indent=2)[:-2] + ',\n  "effects": {"max_risk_class": "read", "kinds": ["read"]}\n}\n').encode()
    refused(iso, lib, lib.write(raw_record=raw), "manifest.json is not strict JSON: duplicate member 'effects'")


def test_nested_duplicate_in_the_record_is_refused(iso, lib):
    text = json.dumps(_record(_files()), indent=2)
    text = text.replace('"max_risk_class": "read"', '"max_risk_class": "write_reversible", "max_risk_class": "read"', 1)
    refused(iso, lib, lib.write(raw_record=text.encode()), "duplicate member 'max_risk_class'")


@pytest.mark.parametrize("key, body, match", [
    ("input_schema", None, "duplicate member 'additionalProperties'"),
    ("output_schema", '{"type": "object", "properties": {"a": {}, "\\u0061": {}}}', "duplicate member 'a'"),
    ("input_schema", '{"type": "object", "properties": {"limit": {"type": "integer", "maximum": NaN}}}', "non-JSON constant NaN"),
    ("input_schema", '{"type": "object", "properties": {"limit": {"type": "integer", "maximum": Infinity}}}', "non-JSON constant Infinity"),
    ("input_schema", '{"type": "object", "properties": {"limit": {"type": "integer", "minimum": -Infinity}}}', "non-JSON constant -Infinity"),
    ("input_schema", '{"type": "object", "properties": {"limit": {"type": "integer", "maximum": 1e999}}}', "non-finite number 1e999"),
])
def test_schema_member_outside_strict_json_is_refused(iso, lib, key, body, match):
    files = _files()
    record = _record(files)
    if body is None:
        body = files[record[key]].decode().replace('"additionalProperties": false',
                                                   '"additionalProperties": false, "additionalProperties": true', 1)
        assert "true" in body
    _member(files, record, record[key], body.encode())
    refused(iso, lib, lib.write(record=record, files=files), f"{record[key]} is not strict JSON: {match}")


def test_record_in_another_unicode_encoding_is_refused(iso, lib):
    """json.loads(bytes) silently accepts UTF-16/32; the raw bytes recorded as provenance must be the UTF-8 text."""
    raw = json.dumps(_record(_files()), indent=2).encode("utf-16")
    refused(iso, lib, lib.write(raw_record=raw), "manifest.json is not UTF-8")


def test_strict_json_valid_control_keeps_the_contract(iso, lib):
    files = _files()
    record = _record(files)
    _member(files, record, "input.schema.json", json.dumps(json.loads(files["input.schema.json"]), indent=4).encode())
    out = import_package(iso, str(lib.root), lib.write(record=record, files=files), PKG, OWNER)
    assert out["changed"] is True and out["contract_digest"] == PROJECTED_CONTRACT


# ---------------------------------------------------------------- C213: bounds hold before untrusted bytes are read
class Spy:
    """Every git argv the importer starts, to show which objects were never read."""

    def __init__(self, monkeypatch):
        self.argv = []
        real = subprocess.Popen

        def popen(argv, *a, **k):
            self.argv.append(list(argv))
            return real(argv, *a, **k)
        monkeypatch.setattr(library_import.subprocess, "Popen", popen)

    def read_blobs(self):
        return [a[-1] for a in self.argv if "cat-file" in a]


def test_every_git_read_goes_through_the_bounded_reader():
    source = resources.files("custodium").joinpath("library_import.py").read_text()
    assert "subprocess.run" not in source and "check_output" not in source and source.count("subprocess.Popen(") == 1


def _oid(lib, commit, path):
    return _git(lib.root, "rev-parse", f"{commit}:{PKG}/{path}")


def test_member_over_the_size_bound_is_refused_before_any_read(iso, lib, monkeypatch):
    files = _files()
    record = _record(files)  # declares the small original program.js
    files["program.js"] = b"//" + b"x" * (library_import.MEMBER_MAX + 1) + b"\n"
    commit = lib.write(record=record, files=files)
    spy = Spy(monkeypatch)
    refused(iso, lib, commit, f"program.js is {library_import.MEMBER_MAX + 4} bytes, over the {library_import.MEMBER_MAX}-byte bound")
    assert spy.read_blobs() == [f"{commit}:{library_import.PACKAGE_SCHEMA_PATH}"]


def test_member_size_differing_from_the_declaration_is_refused_before_its_read(iso, lib, monkeypatch):
    files = _files()
    record = _record(files)
    files["program.js"] += b"// padding\n" * 400
    commit = lib.write(record=record, files=files)
    spy = Spy(monkeypatch)
    refused(iso, lib, commit, "program.js does not match its declared size")
    assert _oid(lib, commit, "program.js") not in spy.read_blobs()
    assert _oid(lib, commit, "manifest.json") in spy.read_blobs()


def test_manifest_over_its_bound_is_refused_before_its_read(iso, lib, monkeypatch):
    raw = json.dumps(_record(_files()), indent=2).encode() + b" " * library_import.MANIFEST_MAX + b"\n"
    commit = lib.write(raw_record=raw)
    spy = Spy(monkeypatch)
    refused(iso, lib, commit, f"manifest.json is {len(raw)} bytes, over the {library_import.MANIFEST_MAX}-byte bound")
    assert _oid(lib, commit, "manifest.json") not in spy.read_blobs()


def test_tree_over_its_entry_bound_is_refused_before_any_member_read(iso, lib, monkeypatch):
    commit = lib.write(extra={f"extra/{i:02d}.md": b"x\n" for i in range(library_import.TREE_MAX_ENTRIES)})
    spy = Spy(monkeypatch)
    refused(iso, lib, commit, f"more than {library_import.TREE_MAX_ENTRIES} entries")
    assert spy.read_blobs() == [f"{commit}:{library_import.PACKAGE_SCHEMA_PATH}"]


def test_git_output_is_read_with_a_hard_cap(lib):
    commit = lib.write()
    oid = _oid(lib, commit, "program.js")
    assert len(library_import._git(str(lib.root), "cat-file", "blob", oid, limit=1064)) == 1064
    with pytest.raises(CustodiumError) as ei:
        library_import._git(str(lib.root), "cat-file", "blob", oid, limit=1063)
    assert "git cat-file output exceeds 1063 bytes" in ei.value.message


def test_git_subprocess_has_a_time_bound(lib, monkeypatch):
    monkeypatch.setattr(library_import, "GIT", ["sh", "-c", "sleep 5", "git"])
    monkeypatch.setattr(library_import, "GIT_TIMEOUT_S", 0.3)
    box, elapsed = _within(WATCHDOG_S, lambda: library_import._git(str(lib.root), "cat-file", "blob", "x", limit=10))
    assert "git cat-file did not finish within 0.3 s" in box["error"].message
    assert 0.3 <= elapsed < 0.3 + MARGIN_S, elapsed


# C81/C214: the deadline is measured as elapsed return and owned cleanup, with a descendant that inherited the pipes.
# MARGIN_S is scheduling slack on the shared, niced development host (the measured return is ~0.01 s over the
# deadline); WATCHDOG_S is the external bound the reader must beat: the pre-C81 reader stayed blocked for the
# descendant's full 30 s sleep.
DEADLINE_S, MARGIN_S, WATCHDOG_S = 0.5, 1.5, 5.0


def _within(seconds, fn):
    """Run fn in a thread and fail if it has not returned after seconds: the watchdog is outside the reader."""
    box = {}

    def run():
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - handed back to the test
            box["error"] = exc
    t = threading.Thread(target=run, daemon=True)
    start = time.monotonic()
    t.start()
    t.join(seconds)
    elapsed = time.monotonic() - start
    assert not t.is_alive(), f"watchdog: the reader was still blocked after {seconds} s"
    return box, elapsed


def _gone(pid, within=2.0):
    """True once pid no longer exists or is a zombie (killed, awaiting its reaper)."""
    end = time.monotonic() + within
    while time.monotonic() < end:
        try:
            with open(f"/proc/{pid}/stat") as f:
                if f.read().rsplit(")", 1)[1].split()[0] == "Z":
                    return True
        except (FileNotFoundError, ProcessLookupError):  # gone between open and read
            return True
        time.sleep(0.02)
    return False


@pytest.mark.parametrize("script,outcome", [
    # git still running, a descendant holds both pipes: refused at the deadline, both processes killed
    ("sleep 30 & echo $! $$ > \"$PIDS\"; wait", "timeout"),
    # git already exited with its output, a descendant still holds the pipes: the output is returned at once
    ("sleep 30 & echo $! $$ > \"$PIDS\"; printf ok", "ok"),
    # a descendant that left the session is outside the owned group: not killed, but it cannot delay the return
    ("setsid sleep 30 & echo $! $$ > \"$PIDS\"; wait", "escaped"),
    # C366: git already exited 0 with its output, a descendant outside the session still holds the pipes. The read
    # never reaches end of file, so the output is not accepted: refused at the deadline, the outsider not killed
    # (the leader waits for the outsider's marker: one that has not left the session yet is still killed with the group)
    ("setsid sh -c 'echo up > \"$PIDS.up\"; exec sleep 30' & echo $! $$ > \"$PIDS\"; "
     "while [ ! -s \"$PIDS.up\" ]; do sleep 0.01; done; printf ok", "escaped"),
])
def test_deadline_holds_with_a_descendant_owning_the_pipes(lib, monkeypatch, tmp_path, script, outcome):
    pids_file = tmp_path / "pids"
    monkeypatch.setenv("PIDS", str(pids_file))
    monkeypatch.setattr(library_import, "GIT", ["sh", "-c", script, "git"])
    monkeypatch.setattr(library_import, "GIT_TIMEOUT_S", DEADLINE_S)
    pids = []
    try:
        box, elapsed = _within(WATCHDOG_S, lambda: library_import._git(str(lib.root), "cat-file", "blob", "x", limit=10))
        pids = [int(p) for p in pids_file.read_text().split()]
        child, leader = pids
        assert _gone(leader)
        if outcome == "ok":
            assert box["value"] == b"ok" and elapsed < MARGIN_S, (box, elapsed)
            assert _gone(child)
        else:
            assert f"did not finish within {DEADLINE_S} s" in box["error"].message
            assert DEADLINE_S <= elapsed < DEADLINE_S + MARGIN_S, elapsed
            assert _gone(child) is (outcome == "timeout")
    finally:
        for pid in pids or ([int(p) for p in pids_file.read_text().split()] if pids_file.exists() else []):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def test_platform_without_pidfd_is_refused_before_git_starts(lib, monkeypatch):
    """C366: the reader is Linux only; elsewhere it refuses instead of failing after the spawn."""
    started = []
    monkeypatch.setattr(library_import.subprocess, "Popen", lambda *a, **k: started.append(a))
    monkeypatch.delattr(library_import.os, "pidfd_open")
    with pytest.raises(CustodiumError) as ei:
        library_import._git(str(lib.root), "cat-file", "blob", "x", limit=10)
    assert "needs Linux" in ei.value.message and started == []


def test_integral_number_size_declaration_is_admitted(iso, lib):
    """C214: bytes written as 1064.0 is schema-valid; the read limit is the integer object-header size, so the
    package is admitted with its record bytes unchanged instead of failing inside the reader."""
    record = _record(_files())
    for c in record["source_closure"]:
        c["bytes"] = float(c["bytes"])
    raw = (json.dumps(record, indent=2) + "\n").encode()
    assert b'"bytes": 1064.0' in raw
    commit = lib.write(raw_record=raw)
    out = import_package(iso, str(lib.root), commit, PKG, OWNER)
    assert out["changed"] is True and out["contract_digest"] == PROJECTED_CONTRACT and out["code_digest"] == CODE_DIGEST
    assert out["manifest_sha256"] == hashlib.sha256(raw).hexdigest()


def test_bounded_import_keeps_the_valid_package_and_its_repeat(iso, lib, monkeypatch):
    commit = lib.write()
    Spy(monkeypatch)
    assert import_package(iso, str(lib.root), commit, PKG, OWNER)["contract_digest"] == PROJECTED_CONTRACT
    before = state(iso)
    assert import_package(iso, str(lib.root), commit, PKG, OWNER)["changed"] is False and state(iso) == before


def test_both_replacement_switches_and_a_clean_git_environment(lib, monkeypatch):
    """--no-replace-objects and GIT_NO_REPLACE_OBJECTS each disable replacements alone; both are kept so neither a
    caller's environment nor a later edit of one of them re-enables them. An inherited GIT_DIR is dropped."""
    assert library_import.GIT[:2] == ["git", "--no-replace-objects"]
    commit = lib.write()
    monkeypatch.setenv("GIT_DIR", "/nonexistent")
    monkeypatch.setenv("GIT_REPLACE_REF_BASE", "refs/other/")
    env = library_import._git_env()
    assert env["GIT_NO_REPLACE_OBJECTS"] == "1" and [k for k in env if k.startswith("GIT_")] == ["GIT_NO_REPLACE_OBJECTS"]
    assert library_import._git(str(lib.root), "rev-parse", "HEAD", limit=128).decode().strip() == commit


def test_git_output_beyond_the_cap_is_never_read(lib, monkeypatch):
    """The cap bounds what is read from the pipe, not only what is accepted afterwards."""
    big = lib.root / "big.bin"
    big.write_bytes(b"y" * 4_000_000)
    oid = _git(lib.root, "hash-object", "-w", str(big))
    seen, fds = [], []
    real_popen, real_read = subprocess.Popen, library_import._read_fd

    def popen(argv, *a, **k):
        proc = real_popen(argv, *a, **k)
        fds.append(proc.stdout.fileno())
        return proc

    def counting(fd, n):
        chunk = real_read(fd, n)
        if fd in fds:
            seen.append(len(chunk))
        return chunk
    monkeypatch.setattr(library_import.subprocess, "Popen", popen)
    monkeypatch.setattr(library_import, "_read_fd", counting)
    with pytest.raises(CustodiumError):
        library_import._git(str(lib.root), "cat-file", "blob", oid, limit=1000)
    assert sum(seen) == 1001


def test_git_stderr_is_kept_bounded(lib, monkeypatch):
    monkeypatch.setattr(library_import, "GIT", ["sh", "-c", "head -c 100000 /dev/zero | tr '\\0' e >&2; exit 3", "git"])
    with pytest.raises(CustodiumError) as ei:
        library_import._git(str(lib.root), "cat-file", "blob", "x", limit=10)
    assert "git cat-file failed: " in ei.value.message and ei.value.message.count("e" * 10) and len(ei.value.message) < 300


# ---------------------------------------------------------------- C83/C216/C199/C84: closed input at import admission
def _input_variant(schema):
    files = _files()
    if schema is not None:
        files["input.schema.json"] = (json.dumps(schema, indent=2) + "\n").encode()
    return files, _record(files)


def _seeded_input():
    return json.loads(_files()["input.schema.json"])


def _without_closure():
    s = _seeded_input()
    del s["additionalProperties"]
    return s


@pytest.mark.parametrize("schema", [
    True, False,                                         # boolean input schema
    "omitted",                                           # object, additionalProperties omitted
    {"additionalProperties": True},                      # object, explicitly open
    {"additionalProperties": {}},                        # object, open through an empty subschema
    {"type": ["object"], "additionalProperties": False},  # closed, but type is not exactly "object"
], ids=["true", "false", "omitted", "explicit-true", "empty-subschema", "type-list"])
def test_library_input_must_be_a_closed_object(iso, lib, schema):
    """The library contract (validate.py: dict, type object, additionalProperties exactly false) holds at the import
    boundary before any catalog mutation; the shared core check for interfaces and operations is not tightened."""
    if schema == "omitted":
        schema = _without_closure()
    elif isinstance(schema, dict):
        schema = {**_seeded_input(), **schema}
    files, record = _input_variant(schema)
    refused(iso, lib, lib.write(record=record, files=files), "input_schema must be a closed object")


def test_closed_input_control_keeps_exact_bytes_and_contract(iso, lib):
    files, record = _input_variant(None)
    commit = lib.write(record=record, files=files)
    out = import_package(iso, str(lib.root), commit, PKG, OWNER)
    assert out["changed"] is True and out["contract_digest"] == PROJECTED_CONTRACT
    assert _git(lib.root, "show", f"{commit}:{PKG}/input.schema.json").encode() == files["input.schema.json"].rstrip(b"\n")


@pytest.mark.parametrize("schema", [True, False], ids=["true", "false"])
def test_boolean_output_schema_keeps_its_existing_policy(iso, lib, schema):
    """Control pinned on 03bd95db before the change: a boolean output schema is admitted. The closed-input rule does
    not reach output schemas, so this stays as it was."""
    files = _files()
    files["output.schema.json"] = (json.dumps(schema) + "\n").encode()
    out = import_package(iso, str(lib.root), lib.write(record=_record(files), files=files), PKG, OWNER)
    assert out["changed"] is True and out["contract_digest"] != PROJECTED_CONTRACT


# ---------------------------------------------------------------- C216/C84: setup after spawn is under cleanup
def test_setup_failure_after_spawn_kills_and_reaps_the_group(lib, monkeypatch):
    """A failure between Popen and the read loop (selector construction here) keeps the original error, kills the
    group, closes both pipes and reaps the leader within the bound."""
    monkeypatch.setattr(library_import, "GIT", ["sh", "-c", "sleep 30", "git"])
    procs, real_popen = [], subprocess.Popen

    def popen(argv, *a, **k):
        procs.append(real_popen(argv, *a, **k))
        return procs[-1]

    def broken_selector():
        raise OSError("injected selector failure")
    monkeypatch.setattr(library_import.subprocess, "Popen", popen)
    monkeypatch.setattr(library_import.selectors, "DefaultSelector", broken_selector)
    try:
        box, elapsed = _within(WATCHDOG_S, lambda: library_import._git(str(lib.root), "cat-file", "blob", "x", limit=10))
        (proc,) = procs
        assert isinstance(box.get("error"), OSError) and "injected selector failure" in str(box["error"]), box
        assert proc.stdout.closed and proc.stderr.closed
        assert proc.returncode is not None and _gone(proc.pid)
        assert elapsed < MARGIN_S, elapsed
    finally:
        for p in procs:
            if p.returncode is None:
                p.kill()
                p.wait()


# ---------------------------------------------------------------- C540: completion observed after the deadline
def test_completion_observed_after_the_deadline_is_refused(lib, monkeypatch):
    """Strict contract: a ready batch returned at or after the deadline is not accepted, even when it completes the
    read. The first select is delayed inside the deadline (the output and exit are then pending), every later one
    past it, so the batch that would finish the read is observed late."""
    monkeypatch.setattr(library_import, "GIT", ["sh", "-c", "printf ok", "git"])
    monkeypatch.setattr(library_import, "GIT_TIMEOUT_S", DEADLINE_S)
    real = library_import.selectors.DefaultSelector
    calls = []

    class LateSelector:
        def __init__(self):
            self.inner = real()

        def __getattr__(self, name):
            return getattr(self.inner, name)

        def select(self, timeout=None):
            calls.append(timeout)
            time.sleep(0.2 if len(calls) == 1 else DEADLINE_S)
            return self.inner.select(0)
    monkeypatch.setattr(library_import.selectors, "DefaultSelector", LateSelector)
    box, elapsed = _within(WATCHDOG_S, lambda: library_import._git(str(lib.root), "cat-file", "blob", "x", limit=10))
    assert len(calls) >= 2, calls
    assert "value" not in box and f"did not finish within {DEADLINE_S} s" in box["error"].message, box
