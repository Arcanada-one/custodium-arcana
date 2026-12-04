"""Import one custodium.library-package/1 revision from a pinned Git commit into the catalog.

Explicit only: nothing calls this at start-up, bootstrap or deploy, and merging library source activates nothing.
Every byte is read from the named commit's Git objects, never from a working tree, so the recorded commit is the
one whose bytes were verified. The package record is projected into the existing runtime manifest by one fixed
mapping; a declared semantic this importer cannot enforce is refused, never dropped.

Supported slice: runtime pure-step/1, interface dependencies only, read effects only, self-contained schemas that pass
the shared schema policy. Operation or program dependencies, write or message effects are refused.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from importlib import resources

from . import schemas
from .catalog import Catalog, _check_id
from .errors import INVALID_REQUEST, CustodiumError

PACKAGE_SCHEMA_PATH = "schemas/library-package/v1.schema.json"
PACKAGE_SCHEMA_SHA256 = "ed29d51865074f0fd8eb7be2c3155b81cca1af9e309084d95a5bad78e47bfe1b"
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
PACKAGE_RE = re.compile(r"^(?:[a-z0-9][a-z0-9._-]*/)*([a-z][a-z0-9_.]*)/revisions/([1-9][0-9]{0,8})$")
REGULAR = {"100644", "100755"}
SUPPORTED_DEPENDENCY_KINDS = {"interface"}
SUPPORTED_EFFECTS = {"max_risk_class": {"read"}, "kinds": {"read"}}


def _refuse(message: str) -> CustodiumError:
    return CustodiumError(INVALID_REQUEST, f"library import: {message}")


def _package_schema() -> dict:
    raw = resources.files("custodium").joinpath("library/package-v1.schema.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != PACKAGE_SCHEMA_SHA256:
        raise _refuse("the bundled package schema does not match its pinned digest")
    return json.loads(raw)


# Every lookup reads the named objects themselves: refs/replace (and the GIT_* environment that could point git at
# another repository or object store) must not substitute other bytes under the pinned commit id (C76).
GIT = ["git", "--no-replace-objects"]


def _git_env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return env


def _git(library: str, *args: str) -> bytes:
    run = subprocess.run([*GIT, "-C", library, *args], capture_output=True, env=_git_env())
    if run.returncode != 0:
        raise _refuse(f"git {args[0]} failed: {run.stderr.decode(errors='replace').strip()[:200]}")
    return run.stdout


def _tree(library: str, commit: str, package: str) -> dict[str, tuple[str, str]]:
    """path relative to the package -> (mode, blob id), for every entry under the package at that commit."""
    out = {}
    for entry in _git(library, "ls-tree", "-r", "-z", "--full-tree", commit, "--", package + "/").split(b"\0"):
        if not entry:
            continue
        meta, path = entry.decode().split("\t", 1)
        mode, kind, oid = meta.split()
        out[path[len(package) + 1:]] = (mode, oid if kind == "blob" else "")
    return out


def _strict(what: str, raw: bytes):
    """Strict JSON (schemas.strict_loads) before any schema validation, projection or catalog write."""
    try:
        return schemas.strict_loads(raw)
    except UnicodeDecodeError:
        raise _refuse(f"{what} is not UTF-8") from None
    except json.JSONDecodeError as exc:
        raise _refuse(f"{what} is not JSON: {exc}") from None
    except (ValueError, RecursionError) as exc:
        raise _refuse(f"{what} is not strict JSON: {exc}") from None


def project(record: dict, files: dict[str, bytes], parsed: dict[str, object]) -> tuple[dict, str]:
    """The one fixed mapping from a package record to the runtime manifest and source. No defaults are added.
    parsed holds the strictly parsed schema members, keyed by closure path."""
    manifest = {k: record[k] for k in ("program_id", "revision", "title", "purpose", "tags", "use_cases") if k in record}
    manifest["requires"] = [d["ref"] for d in record["dependencies"]]
    manifest["max_risk_class"] = record["effects"]["max_risk_class"]
    manifest["limits"] = dict(record["budgets"])
    for key in ("input_schema", "output_schema"):
        manifest[key] = parsed[record[key]]
    try:
        source = files[record["entrypoint"]].decode("utf-8")
    except UnicodeDecodeError:
        raise _refuse("the entrypoint is not UTF-8") from None
    return manifest, source


def import_package(catalog: Catalog, library: str, commit: str, package: str, owner: str) -> dict:
    owner = _check_id(owner, "owner")
    if not COMMIT_RE.match(commit or ""):
        raise _refuse("the source commit must be a full 40-hex commit id")
    try:
        resolved = _git(library, "rev-parse", "--verify", "--end-of-options", commit + "^{commit}").decode().strip()
    except CustodiumError:
        resolved = None
    if resolved != commit:
        raise _refuse(f"{commit} is not a commit in the library repository")
    m = PACKAGE_RE.match(package or "")
    if not m:
        raise _refuse("the package path must be <...>/<family>/revisions/<numeric revision>")
    family, revision = m.groups()

    if hashlib.sha256(_git(library, "cat-file", "blob", f"{commit}:{PACKAGE_SCHEMA_PATH}")).hexdigest() != PACKAGE_SCHEMA_SHA256:
        raise _refuse(f"{PACKAGE_SCHEMA_PATH} at {commit[:12]} is not the package schema this importer supports")
    tree = _tree(library, commit, package)
    if "manifest.json" not in tree:
        raise _refuse(f"{package}/manifest.json does not exist at {commit[:12]}")
    for path, (mode, _) in sorted(tree.items()):
        if mode not in REGULAR:
            raise _refuse(f"{path} is not a regular file (mode {mode})")
    raw_record = _git(library, "cat-file", "blob", tree["manifest.json"][1])
    record = _strict("manifest.json", raw_record)
    errors = sorted(schemas.closed_validator(_package_schema()).iter_errors(record), key=lambda e: list(e.path))
    if errors:
        e = errors[0]
        raise _refuse(f"manifest.json {'/'.join(map(str, e.path)) or '<root>'}: {e.message}")
    if (record["program_id"], record["revision"]) != (family, revision):
        raise _refuse(f"program_id/revision {record['program_id']}/{record['revision']} != package path {family}/{revision}")

    listed = [c["path"] for c in record["source_closure"]]
    if len(set(listed)) != len(listed):
        raise _refuse("the source closure lists a path more than once")
    on_tree = set(tree) - {"manifest.json"}
    if set(listed) != on_tree:
        extra, missing = sorted(on_tree - set(listed)), sorted(set(listed) - on_tree)
        raise _refuse(f"the source closure does not match the package: unlisted {extra}, missing {missing}")
    files = {}
    for c in record["source_closure"]:
        data = _git(library, "cat-file", "blob", tree[c["path"]][1])
        if len(data) != c["bytes"] or hashlib.sha256(data).hexdigest() != c["sha256"]:
            raise _refuse(f"{c['path']} does not match its declared size or sha256")
        files[c["path"]] = data
    media = {c["path"]: c["media_type"] for c in record["source_closure"]}
    if media.get(record["entrypoint"]) != "text/javascript":
        raise _refuse("the entrypoint must be a text/javascript closure member")
    for key in ("input_schema", "output_schema"):
        if media.get(record[key]) != "application/schema+json":
            raise _refuse(f"{key} must be an application/schema+json closure member")

    parsed = {record[key]: _strict(record[key], files[record[key]]) for key in ("input_schema", "output_schema")}

    kinds = sorted({d["kind"] for d in record["dependencies"]} - SUPPORTED_DEPENDENCY_KINDS)
    if kinds:
        raise _refuse(f"dependency kind {kinds} is not supported; only interface dependencies are dispatched")
    effects = record["effects"]
    if effects["max_risk_class"] not in SUPPORTED_EFFECTS["max_risk_class"] or set(effects["kinds"]) - SUPPORTED_EFFECTS["kinds"]:
        raise _refuse(f"effects {effects} are not supported; this importer admits read-only packages")

    manifest, source = project(record, files, parsed)
    provenance = {"owner": owner, "source_commit": commit, "package_path": package,
                  "manifest_sha256": hashlib.sha256(raw_record).hexdigest(),
                  "package_record": raw_record.decode("utf-8")}
    result = catalog.import_program(manifest, source, provenance)
    return {**result, "owner": owner, "package_path": package, "manifest_sha256": provenance["manifest_sha256"],
            "code_digest": "sha256:" + hashlib.sha256(source.encode("utf-8")).hexdigest()}
