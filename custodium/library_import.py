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
import selectors
import signal
import subprocess
import time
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

# Pre-read bounds (C213), all checked from object headers before a body is read, and enforced again as hard caps
# on every git read. MEMBER_MAX, TREE_MAX_ENTRIES (32 closure members + manifest.json) and PATH_MAX are the package
# schema's own limits; MANIFEST_MAX and PACKAGE_SCHEMA_MAX are this importer's choice (the published records are
# 1-2 KiB and the schema is 4950 bytes).
MEMBER_MAX = 262144
MANIFEST_MAX = 262144
PACKAGE_SCHEMA_MAX = 65536
TREE_MAX_ENTRIES = 33
PATH_MAX = 200
TREE_ENTRY_OVERHEAD = 160  # mode, type, object id (sha1 or sha256), padded size, separators
GIT_TIMEOUT_S = 30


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


_read_fd = os.read  # one indirection so a test can count the bytes taken from each pipe


def _git_env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return env


def _kill_group(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _git(library: str, *args: str, limit: int) -> bytes:
    """Run git and return at most limit bytes of stdout; more output, a timeout or a non-zero exit is a refusal.

    One monotonic deadline (GIT_TIMEOUT_S) covers reading stdout and stderr and waiting for exit (C81/C214). Reads
    never block: both pipes and the child's exit (a pidfd, which does not reap it) are multiplexed, so a descendant
    that inherited a pipe cannot hold the reader past the deadline. git runs in its own session; on every exit path
    the whole process group is killed before the leader is reaped, so the group id cannot have been recycled.
    A descendant that leaves the session is outside this group and is not killed. If it holds a pipe open, the read
    never reaches end of file, so the call is refused at the deadline even when git itself has already exited 0 with
    its output: output without an end of file is not accepted as complete (C366). The return is bounded either way.
    The body is read in bounded chunks and never truncated-then-parsed; stderr keeps its first 200 bytes.

    Linux only: the exit is observed through os.pidfd_open (Linux 5.3+). Elsewhere the import is refused before git
    is started; nothing else in the gateway depends on it."""
    if not hasattr(os, "pidfd_open"):
        raise _refuse("library import needs Linux (os.pidfd_open); this platform is not supported")
    deadline = time.monotonic() + GIT_TIMEOUT_S
    proc = subprocess.Popen([*GIT, "-C", library, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=_git_env(), start_new_session=True)
    out, err, timed_out, exited = bytearray(), bytearray(), False, False
    sel, pidfd = None, None
    try:  # everything after the spawn, setup included, runs under the cleanup below (C216/C84)
        sel = selectors.DefaultSelector()
        out_fd, err_fd = proc.stdout.fileno(), proc.stderr.fileno()
        for fd in (out_fd, err_fd):
            os.set_blocking(fd, False)
            sel.register(fd, selectors.EVENT_READ)
        pidfd = os.pidfd_open(proc.pid)
        sel.register(pidfd, selectors.EVENT_READ)
        open_pipes = {out_fd, err_fd}
        while (open_pipes or not exited) and len(out) <= limit:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            ready = sel.select(remaining)
            if time.monotonic() >= deadline:
                # a batch observed at or after the deadline is not accepted, even if it would finish the read (C540)
                timed_out = True
                break
            for key, _ in ready:
                fd = key.fd
                if fd == pidfd:
                    # git has exited (not yet reaped): end its descendants now, so one that inherited a pipe cannot
                    # turn a finished read into a timeout; what is already in the pipes is still read to EOF.
                    exited = True
                    sel.unregister(pidfd)
                    _kill_group(proc.pid)
                    continue
                try:
                    chunk = _read_fd(fd, min(65536, limit + 1 - len(out)) if fd == out_fd else 4096)
                except BlockingIOError:
                    continue
                if not chunk:
                    open_pipes.discard(fd)
                    sel.unregister(fd)
                elif fd == out_fd:
                    out.extend(chunk)
                else:
                    err.extend(chunk[:max(0, 200 - len(err))])
    finally:
        _kill_group(proc.pid)  # the unreaped leader still holds the group id
        if sel is not None:
            sel.close()
        for f in (proc.stdout, proc.stderr):
            f.close()
        if pidfd is not None:
            os.close(pidfd)
        code = proc.wait()
    if timed_out:
        raise _refuse(f"git {args[0]} did not finish within {GIT_TIMEOUT_S} s")
    if len(out) > limit:
        raise _refuse(f"git {args[0]} output exceeds {limit} bytes")
    if code != 0:
        raise _refuse(f"git {args[0]} failed: {bytes(err).decode(errors='replace').strip()}")
    return bytes(out)


def _tree(library: str, commit: str, package: str) -> dict[str, tuple[str, str, int | None]]:
    """path relative to the package -> (mode, blob id, size from the object header), for every entry under the
    package at that commit. The listing itself is bounded in bytes and entries before any blob is read."""
    cap = (TREE_MAX_ENTRIES + 1) * (TREE_ENTRY_OVERHEAD + len(package) + 1 + PATH_MAX)
    out = {}
    for entry in _git(library, "ls-tree", "-r", "-l", "-z", "--full-tree", commit, "--", package + "/", limit=cap).split(b"\0"):
        if not entry:
            continue
        if len(out) == TREE_MAX_ENTRIES:
            raise _refuse(f"{package} at {commit[:12]} has more than {TREE_MAX_ENTRIES} entries")
        meta, path = entry.decode().split("\t", 1)
        mode, kind, oid, size = meta.split()
        out[path[len(package) + 1:]] = (mode, oid if kind == "blob" else "", int(size) if size.isdigit() else None)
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
        resolved = _git(library, "rev-parse", "--verify", "--end-of-options", commit + "^{commit}", limit=128).decode().strip()
    except CustodiumError:
        resolved = None
    if resolved != commit:
        raise _refuse(f"{commit} is not a commit in the library repository")
    m = PACKAGE_RE.match(package or "")
    if not m:
        raise _refuse("the package path must be <...>/<family>/revisions/<numeric revision>")
    family, revision = m.groups()

    package_schema = _git(library, "cat-file", "blob", f"{commit}:{PACKAGE_SCHEMA_PATH}", limit=PACKAGE_SCHEMA_MAX)
    if hashlib.sha256(package_schema).hexdigest() != PACKAGE_SCHEMA_SHA256:
        raise _refuse(f"{PACKAGE_SCHEMA_PATH} at {commit[:12]} is not the package schema this importer supports")
    tree = _tree(library, commit, package)
    if "manifest.json" not in tree:
        raise _refuse(f"{package}/manifest.json does not exist at {commit[:12]}")
    for path, (mode, _, size) in sorted(tree.items()):
        if mode not in REGULAR:
            raise _refuse(f"{path} is not a regular file (mode {mode})")
        bound = MANIFEST_MAX if path == "manifest.json" else MEMBER_MAX
        if size > bound:
            raise _refuse(f"{path} is {size} bytes, over the {bound}-byte bound")
    raw_record = _git(library, "cat-file", "blob", tree["manifest.json"][1], limit=MANIFEST_MAX)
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
    for c in record["source_closure"]:
        if tree[c["path"]][2] != c["bytes"]:
            raise _refuse(f"{c['path']} does not match its declared size ({tree[c['path']][2]} bytes, declared {c['bytes']})")
    files = {}
    for c in record["source_closure"]:
        # The transport limit is the integer object-header size, already equal to the declaration: a schema-valid
        # declaration written as 1064.0 is a JSON number, not a byte count to pass to a read (C214).
        data = _git(library, "cat-file", "blob", tree[c["path"]][1], limit=tree[c["path"]][2])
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
    # The library contract (tools/validate.py) admits only a closed input object. It is enforced here, at the import
    # boundary, before any catalog write; the shared core check used by interfaces and operations is unchanged and
    # output schemas keep their existing policy (C83/C216/C199/C84).
    entry = parsed[record["input_schema"]]
    if not (isinstance(entry, dict) and entry.get("type") == "object" and entry.get("additionalProperties") is False):
        raise _refuse("input_schema must be a closed object: type object and additionalProperties false")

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
