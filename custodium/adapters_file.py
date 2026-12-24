"""Scoped read-only file adapter for Custodium (FILE-01).

Provides bounded, typed ``list``, ``stat``, ``blob_read``, and ``document_export`` operations
with per-actor/per-tenant root confinement, ``os.path.realpath`` escape prevention, uniform
non-disclosing denials, explicit byte/row/page/MIME capability limits, honest completeness
and continuation cursors, exact SHA-256 source revision digests, and scoped artifact receipts.
"""

from __future__ import annotations

import base64
import csv
import fnmatch
import hashlib
import io
import json
import mimetypes
import os
import stat
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .errors import BUDGET_EXCEEDED, INVALID_ARGUMENTS, NOT_FOUND, UPSTREAM_ERROR, CustodiumError
from .ports import CallContext

DEFAULT_MAX_PAGE_SIZE = 50
DEFAULT_MAX_BYTES = 65536
DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB bounded streaming cap
DEFAULT_MAX_ROWS = 200
DEFAULT_MAX_TRAVERSAL_ENTRIES = 10_000
_HASH_CHUNK_BYTES = 65536

# Built-in immutable sensitive path segments and filename globs (F3).
# Callers and configs may add extra forbidden patterns but can never weaken these.
BUILTIN_FORBIDDEN_SEGMENTS: frozenset[str] = frozenset(
    {
        "credentials",
        "secrets",
        "credentials.json",
        "credentials.yaml",
        "credentials.yml",
        "service-account.json",
        "service_account.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
    }
)
BUILTIN_FORBIDDEN_PATTERNS: tuple[str, ...] = (
    "*.env",
    ".env*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.kdbx",
    "*id_rsa*",
    "*id_ed25519*",
    "*id_ecdsa*",
    "*id_dsa*",
    "*.p8",
    "*.ppk",
    "*token*",
    "*.key.*",
    "*.env.*",
    "*.pem.*",
    "*.sql",
    "*.sql.gz",
    "*.dump",
)
# Every folder on the resolved path of a root is tested by these, the root's own name also by the patterns above. They
# are wide on purpose: a root is configured once, and a refusal stops the start where the administrator sees it. The
# extension patterns are left out above the root: a folder named ``dump.sql`` says nothing about what lies below it.
ROOT_PATH_FORBIDDEN_PATTERNS: tuple[str, ...] = (
    "*token*",
    "*secret*",
    "*credential*",
    "*key*",
    "*id_rsa*",
    "*id_ed25519*",
    "*id_ecdsa*",
    "*id_dsa*",
)
DEFAULT_ALLOWED_EXPORT_MIMES: tuple[str, ...] = (
    "text/plain",
    "text/markdown",
    "text/csv",
    "application/json",
)

# Google Drive v3 FILE-01-1 contract constants (live Drive API execution remains
# NOT_MEASURED until Google Drive OAuth credentials are provisioned in Vault).
DRIVE_WORKSPACE_EXPORT_MAX_BYTES = 10 * 1024 * 1024  # 10 MB hard Google Workspace export cap
DRIVE_DEFAULT_MAX_PAGE_SIZE = 100
DRIVE_MAX_PAGE_SIZE_CAP = 1000
DRIVE_DEFAULT_BLOB_MAX_BYTES = 1_048_576
DRIVE_WORKSPACE_MIME_PREFIX = "application/vnd.google-apps."
DRIVE_ALLOWED_EXPORT_MIMES: tuple[str, ...] = (
    "application/pdf",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "text/csv",
    "text/markdown",
    "text/plain",
)
DRIVE_LIVE_EXECUTION_STATUS = "NOT_MEASURED"

FILE_ACTIONS: tuple[str, ...] = ("list", "stat", "blob_read", "document_export")

_UNIFORM_DENIAL_MESSAGE = "resource is not accessible"

_MIME_BY_EXT: dict[str, str] = {
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".markdown": "text/markdown",
    ".csv": "text/csv",
    ".json": "application/json",
    ".bin": "application/octet-stream",
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
}


def _deny_resource() -> CustodiumError:
    """Uniform non-disclosing denial for missing, forbidden, cross-tenant, traversal, or symlink-escape targets."""
    return CustodiumError(NOT_FOUND, _UNIFORM_DENIAL_MESSAGE)


def _sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _check_file_size_cap(size_bytes: int, max_file_bytes: int | None) -> None:
    if max_file_bytes is not None and size_bytes > max_file_bytes:
        raise CustodiumError(
            BUDGET_EXCEEDED,
            f"file size ({size_bytes}) exceeds max_file_bytes limit ({max_file_bytes})",
            limit_name="max_file_bytes",
            requested=size_bytes,
            maximum=max_file_bytes,
        )


def _hash_file_bytes(
    real_path: str,
    rel_path: str,
    *,
    max_file_bytes: int | None = None,
) -> tuple[str, int]:
    """Stream-hash a confined file with an explicit byte cap and without exposing host paths."""
    hasher = hashlib.sha256()
    total_bytes = 0
    try:
        st = os.stat(real_path)
        _check_file_size_cap(st.st_size, max_file_bytes)
        with open(real_path, "rb") as fh:
            while True:
                chunk = fh.read(_HASH_CHUNK_BYTES)
                if not chunk:
                    break
                total_bytes += len(chunk)
                _check_file_size_cap(total_bytes, max_file_bytes)
                hasher.update(chunk)
    except CustodiumError:
        raise
    except OSError as exc:
        raise CustodiumError(
            UPSTREAM_ERROR,
            "file entry could not be read",
            resource_path=rel_path,
            error_kind=type(exc).__name__,
        ) from None
    return "sha256:" + hasher.hexdigest(), total_bytes


def _read_file_bytes(
    real_path: str,
    rel_path: str,
    *,
    max_file_bytes: int | None = None,
) -> bytes:
    """Read a confined file's bytes with an explicit byte cap, failing closed on OSError."""
    try:
        st = os.stat(real_path)
        _check_file_size_cap(st.st_size, max_file_bytes)
        buf = bytearray()
        with open(real_path, "rb") as fh:
            while True:
                chunk = fh.read(_HASH_CHUNK_BYTES)
                if not chunk:
                    break
                _check_file_size_cap(len(buf) + len(chunk), max_file_bytes)
                buf.extend(chunk)
        return bytes(buf)
    except CustodiumError:
        raise
    except OSError as exc:
        raise CustodiumError(
            UPSTREAM_ERROR,
            "resource could not be read",
            resource_path=rel_path,
            error_kind=type(exc).__name__,
        ) from None


def _read_file_range_and_hash(
    real_path: str,
    rel_path: str,
    *,
    offset: int,
    max_bytes: int,
    max_file_bytes: int | None = None,
) -> tuple[bytes, str, int]:
    """Stream-hash a confined file while buffering only the requested [offset, offset+max_bytes) slice.

    Peak memory is O(max_bytes + _HASH_CHUNK_BYTES), never O(total_bytes).
    """
    hasher = hashlib.sha256()
    selected = bytearray()
    total_bytes = 0
    slice_end = offset + max_bytes
    try:
        st = os.stat(real_path)
        _check_file_size_cap(st.st_size, max_file_bytes)
        with open(real_path, "rb") as fh:
            while True:
                chunk = fh.read(_HASH_CHUNK_BYTES)
                if not chunk:
                    break
                chunk_start = total_bytes
                chunk_end = chunk_start + len(chunk)
                _check_file_size_cap(chunk_end, max_file_bytes)
                hasher.update(chunk)
                if chunk_end > offset and chunk_start < slice_end:
                    lo = max(0, offset - chunk_start)
                    hi = min(len(chunk), slice_end - chunk_start)
                    selected.extend(chunk[lo:hi])
                total_bytes = chunk_end
    except CustodiumError:
        raise
    except OSError as exc:
        raise CustodiumError(
            UPSTREAM_ERROR,
            "resource could not be read",
            resource_path=rel_path,
            error_kind=type(exc).__name__,
        ) from None
    return bytes(selected), "sha256:" + hasher.hexdigest(), total_bytes


@dataclass(frozen=True)
class _EntryMeta:
    rel_path: str
    real_path: str
    is_dir: bool
    size_bytes: int
    mtime_ns: int


def _detect_mime(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in _MIME_BY_EXT:
        return _MIME_BY_EXT[ext]
    guessed, _ = mimetypes.guess_type(path.name)
    return guessed or "application/octet-stream"


def _is_text_exportable_mime(mime: str) -> bool:
    return mime in ("text/plain", "text/markdown", "text/csv", "application/json") or mime.startswith("text/")


def _normalize_relative_path(raw: Any, *, allow_empty: bool) -> str:
    """Validate and normalize a relative POSIX path without touching the filesystem."""
    if raw is None:
        if allow_empty:
            return ""
        raise _deny_resource()
    if not isinstance(raw, str):
        raise _deny_resource()
    if "\x00" in raw or "\\" in raw:
        raise _deny_resource()
    if raw.startswith("/"):
        raise _deny_resource()
    stripped = raw.strip()
    if stripped in ("", "."):
        if allow_empty:
            return ""
        raise _deny_resource()
    parts: list[str] = []
    for seg in stripped.split("/"):
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            raise _deny_resource()
        parts.append(seg)
    if not parts:
        if allow_empty:
            return ""
        raise _deny_resource()
    return PurePosixPath(*parts).as_posix()


def _parse_cursor(cursor: Any) -> int:
    if cursor is None or cursor == "":
        return 0
    if not isinstance(cursor, str) or not cursor.isdigit():
        raise CustodiumError(INVALID_ARGUMENTS, "cursor must be a non-negative integer string")
    return int(cursor)


def _positive_int_limit(value: Any, name: str, ceiling: int) -> int:
    if value is None:
        return ceiling
    if type(value) is not int or value < 1:
        raise CustodiumError(INVALID_ARGUMENTS, f"{name} must be a positive integer")
    if value > ceiling:
        raise CustodiumError(
            BUDGET_EXCEEDED,
            f"requested {name} ({value}) exceeds capability limit ({ceiling})",
            limit_name=name,
            requested=value,
            maximum=ceiling,
        )
    return value


def _builtin_refusal(seg: str, patterns: tuple[str, ...] = BUILTIN_FORBIDDEN_PATTERNS) -> str | None:
    """Name the built-in rule that refuses one path segment; ``None`` when no rule does."""
    low = seg.lower()
    if seg.startswith("."):
        return "a hidden name"
    if low in BUILTIN_FORBIDDEN_SEGMENTS:
        return f"the name {low!r}"
    for pat in patterns:
        if fnmatch.fnmatch(low, pat):
            return f"the pattern {pat!r}"
    return None


def _matches_builtin_forbidden(rel_posix: str) -> bool:
    return any(_builtin_refusal(seg) for seg in rel_posix.split("/") if seg)


def _matches_forbidden(rel_posix: str, patterns: tuple[str, ...]) -> bool:
    if not rel_posix:
        return False
    if _matches_builtin_forbidden(rel_posix):
        return True
    if not patterns:
        return False
    norm = rel_posix.strip("/")
    for pat in patterns:
        p = pat.strip("/")
        if not p:
            continue
        if norm == p or norm.startswith(p + "/") or fnmatch.fnmatch(norm, p):
            return True
    return False


def _validated_root(principal: str, scope: str, raw: Any) -> str:
    """Resolve one configured root, or refuse it with ``ValueError`` before the adapter exists."""

    def refused(why: str) -> ValueError:
        return ValueError(f"'roots' entry of principal {principal!r}, scope {scope!r} is refused: {why}")

    if not isinstance(raw, (str, Path)) or "\x00" in str(raw):
        raise refused("it is not a path")
    if not os.path.isabs(raw):
        raise refused("the path must be absolute")
    real = os.path.realpath(raw)
    if real == os.path.sep:
        raise refused("it resolves to the filesystem root")
    if not os.path.isdir(real):
        raise refused("it is not an existing directory")
    # Only the resolved path is judged: a link counts by where it leads, not by its name.
    folders = real.strip(os.path.sep).split(os.path.sep)
    rules = [_builtin_refusal(seg, ROOT_PATH_FORBIDDEN_PATTERNS) for seg in folders] + [_builtin_refusal(folders[-1])]
    for rule in filter(None, rules):
        raise refused(f"a folder on its resolved path matches a built-in refusal rule, {rule}")
    return real


def _is_rule_list(raw: Any) -> bool:
    """A list of non-empty relative paths. A bare string would be read as a list of single characters."""
    return isinstance(raw, (list, tuple)) and all(isinstance(p, str) and p and not p.startswith("/") for p in raw)


def _validated_forbidden(raw: Any, roots: Mapping[str, Mapping[str, str]]) -> dict[str, tuple[str, ...]]:
    """Check the shape of the extra refusal rules, so that a rule list which protects nothing stops the start."""
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ValueError("'forbidden_paths' must map a principal, or '*' for all of them, to a list of paths")
    rules: dict[str, tuple[str, ...]] = {}
    for principal, paths in raw.items():
        where = f"'forbidden_paths' entry of principal {principal!r} is refused: "
        if principal != "*" and not roots.get(principal):
            raise ValueError(where + "the principal has no root")
        if not _is_rule_list(paths):
            raise ValueError(where + "it must be a list of non-empty relative paths")
        rules[principal] = tuple(paths)
    return rules


class ScopedFileAdapter:
    """Confined read-only filesystem adapter supporting ``list``, ``stat``, ``blob_read``, and ``document_export``.

    ``roots`` maps each caller principal (``"<namespace>/<actor_id>"``) either to a single root
    directory path (exposed under scope ``"default"``) or to a mapping ``{scope_name: root_dir}``.
    Every target path is resolved with ``os.path.realpath`` and verified to remain inside the
    caller's authorized root; missing files, forbidden files, cross-tenant scopes, path traversal,
    and symlink escapes all raise the same non-disclosing ``NOT_FOUND`` error.

    Roots and ``forbidden_paths`` are checked when the adapter is built. ``ValueError`` is raised for a root
    that is relative, missing, not a directory, the filesystem root, or whose resolved path holds a folder with
    a hidden or secret-like name, and for rules that are not a list of relative paths or that name a principal
    without a root (``"*"`` means every principal). An operation card may add ``forbidden_paths`` of its own;
    when they are not such a list, that operation answers ``NOT_FOUND`` for every path.
    """

    def __init__(
        self,
        roots: Mapping[str, str | Path | Mapping[str, str | Path]],
        *,
        forbidden_paths: Mapping[str, list[str] | tuple[str, ...]] | None = None,
        default_max_page_size: int = DEFAULT_MAX_PAGE_SIZE,
        default_max_bytes: int = DEFAULT_MAX_BYTES,
        default_max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        default_max_rows: int = DEFAULT_MAX_ROWS,
        default_max_traversal_entries: int = DEFAULT_MAX_TRAVERSAL_ENTRIES,
        allowed_export_mimes: Iterable[str] = DEFAULT_ALLOWED_EXPORT_MIMES,
    ) -> None:
        if int(default_max_traversal_entries) < 1:
            raise ValueError("default_max_traversal_entries must be >= 1")
        if int(default_max_file_bytes) < 1:
            raise ValueError("default_max_file_bytes must be >= 1")
        self._roots: dict[str, dict[str, str]] = {}
        for principal, spec in roots.items():
            if isinstance(spec, Mapping):
                self._roots[principal] = {
                    str(scope): _validated_root(principal, str(scope), path)
                    for scope, path in spec.items()
                }
            else:
                self._roots[principal] = {"default": _validated_root(principal, "default", spec)}
        self._forbidden = _validated_forbidden(forbidden_paths, self._roots)
        self._default_max_page_size = int(default_max_page_size)
        self._default_max_bytes = int(default_max_bytes)
        self._default_max_file_bytes = int(default_max_file_bytes)
        self._default_max_rows = int(default_max_rows)
        self._default_max_traversal_entries = int(default_max_traversal_entries)
        self._allowed_export_mimes = tuple(sorted(set(allowed_export_mimes)))

    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any:
        ex = operation["exec"]
        if ex.get("risk_class") != "read":
            raise CustodiumError(UPSTREAM_ERROR, "the scoped file adapter performs reads only")
        cfg = (ex.get("adapter") or {}).get("config") or {}
        action = cfg.get("action")
        if action not in FILE_ACTIONS:
            raise CustodiumError(UPSTREAM_ERROR, f"file adapter action {action!r} is not defined")

        scope_name, root_real = self._resolve_scope_root(ctx.actor.principal, args, cfg)
        forbidden = self._forbidden_for(ctx.actor.principal, cfg)

        if action == "list":
            return self._do_list(root_real, scope_name, forbidden, args, cfg, ctx)
        if action == "stat":
            return self._do_stat(root_real, scope_name, forbidden, args, cfg, ctx)
        if action == "blob_read":
            return self._do_blob_read(root_real, scope_name, forbidden, args, cfg, ctx)
        return self._do_document_export(root_real, scope_name, forbidden, args, cfg, ctx)

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)

    # ------------------------------------------------------------------ confinement

    def _resolve_scope_root(self, principal: str, args: dict, cfg: dict) -> tuple[str, str]:
        actor_scopes = self._roots.get(principal)
        if not actor_scopes:
            raise _deny_resource()
        requested_scope = args.get("scope") if args.get("scope") is not None else cfg.get("scope")
        if requested_scope is None:
            if "default" in actor_scopes:
                scope_name = "default"
            elif len(actor_scopes) == 1:
                scope_name = next(iter(actor_scopes))
            else:
                raise _deny_resource()
        else:
            if not isinstance(requested_scope, str) or requested_scope not in actor_scopes:
                raise _deny_resource()
            scope_name = requested_scope
        return scope_name, actor_scopes[scope_name]

    def _forbidden_for(self, principal: str, cfg: dict) -> tuple[str, ...]:
        combined: list[str] = []
        combined.extend(self._forbidden.get("*", ()))
        combined.extend(self._forbidden.get(principal, ()))
        own = cfg.get("forbidden_paths")
        if own is not None:
            if not _is_rule_list(own):
                raise _deny_resource()
            combined.extend(own)
        return tuple(combined)

    def _confine(
        self,
        root_real: str,
        raw_path: Any,
        forbidden: tuple[str, ...],
        *,
        allow_empty: bool,
    ) -> tuple[str, str]:
        """Return ``(canonical_rel_posix, resolved_real_path)`` or raise uniform ``NOT_FOUND``."""
        rel_posix = _normalize_relative_path(raw_path, allow_empty=allow_empty)
        if _matches_forbidden(rel_posix, forbidden):
            raise _deny_resource()
        candidate = root_real if rel_posix == "" else os.path.join(root_real, rel_posix)
        real = os.path.realpath(candidate)
        try:
            common = os.path.commonpath([root_real, real])
        except ValueError:
            raise _deny_resource() from None
        if common != root_real:
            raise _deny_resource()
        canon_rel = "" if real == root_real else Path(os.path.relpath(real, root_real)).as_posix()
        if _matches_forbidden(canon_rel, forbidden):
            raise _deny_resource()
        return canon_rel, real

    def _receipt(
        self,
        ctx: CallContext,
        *,
        scope: str,
        operation_kind: str,
        resource_path: str,
        source_revision: str,
        limits_applied: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "principal": ctx.actor.principal,
            "scope": scope,
            "invocation_id": ctx.invocation_id,
            "call_key": ctx.call_key,
            "operation_kind": operation_kind,
            "resource_path": resource_path,
            "source_revision": source_revision,
            "limits_applied": limits_applied,
        }

    # ------------------------------------------------------------------ list

    def _collect_entries(
        self,
        root_real: str,
        dir_real: str,
        forbidden: tuple[str, ...],
        *,
        recursive: bool,
        max_entries: int | None = None,
    ) -> list[_EntryMeta]:
        """Collect sorted lightweight metadata without reading file contents.

        Enforces bounded traversal work via ``max_entries`` (raising ``BUDGET_EXCEEDED`` if
        exceeded) and fails closed with ``UPSTREAM_ERROR`` on any ``OSError`` encountered on
        visible confined entries so unreadable files or directories never silently masquerade
        as complete listings.
        """
        entry_cap = self._default_max_traversal_entries if max_entries is None else int(max_entries)
        if entry_cap < 1:
            raise CustodiumError(INVALID_ARGUMENTS, "max_traversal_entries must be a positive integer")

        collected: list[_EntryMeta] = []
        visited_dirs: set[tuple[int, int]] = set()

        def walk(current_dir: str, current_rel: str) -> None:
            try:
                dir_stat = os.stat(current_dir)
                names = sorted(os.listdir(current_dir))
            except OSError as exc:
                raise CustodiumError(
                    UPSTREAM_ERROR,
                    "directory listing failed on an unreadable entry",
                    resource_path=current_rel,
                    error_kind=type(exc).__name__,
                ) from None
            dir_key = (dir_stat.st_dev, dir_stat.st_ino)
            if dir_key in visited_dirs:
                return
            visited_dirs.add(dir_key)

            for name in names:
                if name in (".", ".."):
                    continue
                child = os.path.join(current_dir, name)
                child_rel = Path(os.path.relpath(child, root_real)).as_posix()
                if _matches_forbidden(child_rel, forbidden):
                    continue
                child_real = os.path.realpath(child)
                try:
                    if os.path.commonpath([root_real, child_real]) != root_real:
                        continue
                except ValueError:
                    continue
                canon_rel = "" if child_real == root_real else Path(os.path.relpath(child_real, root_real)).as_posix()
                if _matches_forbidden(canon_rel, forbidden):
                    continue
                try:
                    st = os.stat(child_real)
                except OSError as exc:
                    raise CustodiumError(
                        UPSTREAM_ERROR,
                        "directory entry metadata could not be read",
                        resource_path=child_rel,
                        error_kind=type(exc).__name__,
                    ) from None
                if stat.S_ISDIR(st.st_mode):
                    if len(collected) >= entry_cap:
                        raise CustodiumError(
                            BUDGET_EXCEEDED,
                            f"directory traversal exceeds max_traversal_entries limit ({entry_cap})",
                            limit_name="max_traversal_entries",
                            maximum=entry_cap,
                        )
                    collected.append(_EntryMeta(child_rel, child_real, True, 0, st.st_mtime_ns))
                    if recursive and not os.path.islink(child):
                        walk(child_real, child_rel)
                elif stat.S_ISREG(st.st_mode):
                    if len(collected) >= entry_cap:
                        raise CustodiumError(
                            BUDGET_EXCEEDED,
                            f"directory traversal exceeds max_traversal_entries limit ({entry_cap})",
                            limit_name="max_traversal_entries",
                            maximum=entry_cap,
                        )
                    collected.append(_EntryMeta(child_rel, child_real, False, st.st_size, st.st_mtime_ns))

        start_rel = "" if dir_real == root_real else Path(os.path.relpath(dir_real, root_real)).as_posix()
        walk(dir_real, start_rel)
        collected.sort(key=lambda item: item.rel_path)
        return collected

    def _materialize_list_entry(
        self,
        entry: _EntryMeta,
        *,
        max_file_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Compute content digest lazily only for entries in the returned page.

        A file over ``max_file_bytes`` is listed with ``sha256: None`` instead of failing its whole folder.
        """
        if entry.is_dir:
            return {
                "path": entry.rel_path,
                "name": PurePosixPath(entry.rel_path).name,
                "kind": "directory",
                "size_bytes": 0,
                "sha256": None,
                "mime_type": None,
            }
        digest_hex: str | None
        try:
            digest_hex, byte_len = _hash_file_bytes(
                entry.real_path,
                entry.rel_path,
                max_file_bytes=max_file_bytes,
            )
        except CustodiumError as exc:
            if exc.code != BUDGET_EXCEEDED:
                raise
            digest_hex, byte_len = None, entry.size_bytes
        return {
            "path": entry.rel_path,
            "name": PurePosixPath(entry.rel_path).name,
            "kind": "file",
            "size_bytes": byte_len,
            "sha256": digest_hex,
            "mime_type": _detect_mime(Path(entry.real_path)),
        }

    def _do_list(
        self,
        root_real: str,
        scope_name: str,
        forbidden: tuple[str, ...],
        args: dict,
        cfg: dict,
        ctx: CallContext,
    ) -> dict[str, Any]:
        rel_dir, real_dir = self._confine(root_real, args.get("path", ""), forbidden, allow_empty=True)
        if not os.path.isdir(real_dir):
            raise _deny_resource()

        max_page_size = int(cfg.get("max_page_size", self._default_max_page_size))
        max_traversal_entries = int(cfg.get("max_traversal_entries", self._default_max_traversal_entries))
        max_file_bytes = int(cfg.get("max_file_bytes", self._default_max_file_bytes))
        page_size = _positive_int_limit(args.get("page_size"), "page_size", max_page_size)
        offset = _parse_cursor(args.get("cursor"))
        recursive = bool(args.get("recursive", False))

        all_entries = self._collect_entries(
            root_real,
            real_dir,
            forbidden,
            recursive=recursive,
            max_entries=max_traversal_entries,
        )
        total_visible = len(all_entries)
        page_entries = all_entries[offset : offset + page_size]
        page = [self._materialize_list_entry(entry, max_file_bytes=max_file_bytes) for entry in page_entries]
        next_offset = offset + len(page)
        complete = next_offset >= total_visible
        next_cursor = None if complete else str(next_offset)

        snapshot_payload = json.dumps(
            [
                (e.rel_path, "directory" if e.is_dir else "file", e.size_bytes, e.mtime_ns)
                for e in all_entries
            ],
            separators=(",", ":"),
        ).encode("utf-8")
        source_revision = _sha256_bytes(snapshot_payload)
        limits = {
            "max_page_size": max_page_size,
            "max_traversal_entries": max_traversal_entries,
        }

        return {
            "contract": "file.list/v1",
            "scope": scope_name,
            "path": rel_dir,
            "items": page,
            "returned_count": len(page),
            "total_visible": total_visible,
            "complete": complete,
            "next_cursor": next_cursor,
            "limits": limits,
            "receipt": self._receipt(
                ctx,
                scope=scope_name,
                operation_kind="list",
                resource_path=rel_dir,
                source_revision=source_revision,
                limits_applied=limits,
            ),
        }

    # ------------------------------------------------------------------ stat

    def _do_stat(
        self,
        root_real: str,
        scope_name: str,
        forbidden: tuple[str, ...],
        args: dict,
        cfg: dict,
        ctx: CallContext,
    ) -> dict[str, Any]:
        rel_path, real_path = self._confine(root_real, args.get("path"), forbidden, allow_empty=False)
        if not os.path.exists(real_path):
            raise _deny_resource()

        allowed_mimes = tuple(sorted(set(cfg.get("allowed_export_mimes", self._allowed_export_mimes))))
        max_traversal_entries = int(cfg.get("max_traversal_entries", self._default_max_traversal_entries))
        if os.path.isdir(real_path):
            entries = self._collect_entries(
                root_real,
                real_path,
                forbidden,
                recursive=False,
                max_entries=max_traversal_entries,
            )
            snap = json.dumps(
                [
                    (e.rel_path, "directory" if e.is_dir else "file", e.size_bytes, e.mtime_ns)
                    for e in entries
                ],
                separators=(",", ":"),
            ).encode("utf-8")
            rev = _sha256_bytes(snap)
            return {
                "contract": "file.stat/v1",
                "scope": scope_name,
                "path": rel_path,
                "kind": "directory",
                "size_bytes": 0,
                "mime_type": None,
                "sha256": None,
                "source_revision": rev,
                "exportable_mimes": [],
                "receipt": self._receipt(
                    ctx,
                    scope=scope_name,
                    operation_kind="stat",
                    resource_path=rel_path,
                    source_revision=rev,
                    limits_applied={"allowed_export_mimes": list(allowed_mimes)},
                ),
            }

        if not os.path.isfile(real_path):
            raise _deny_resource()

        max_file_bytes = int(cfg.get("max_file_bytes", self._default_max_file_bytes))
        digest_hex, byte_len = _hash_file_bytes(real_path, rel_path, max_file_bytes=max_file_bytes)
        mime = _detect_mime(Path(real_path))
        exportable = list(allowed_mimes) if _is_text_exportable_mime(mime) else []

        return {
            "contract": "file.stat/v1",
            "scope": scope_name,
            "path": rel_path,
            "kind": "file",
            "size_bytes": byte_len,
            "mime_type": mime,
            "sha256": digest_hex,
            "source_revision": digest_hex,
            "exportable_mimes": exportable,
            "receipt": self._receipt(
                ctx,
                scope=scope_name,
                operation_kind="stat",
                resource_path=rel_path,
                source_revision=digest_hex,
                limits_applied={"allowed_export_mimes": list(allowed_mimes)},
            ),
        }

    # ------------------------------------------------------------------ blob_read

    def _do_blob_read(
        self,
        root_real: str,
        scope_name: str,
        forbidden: tuple[str, ...],
        args: dict,
        cfg: dict,
        ctx: CallContext,
    ) -> dict[str, Any]:
        rel_path, real_path = self._confine(root_real, args.get("path"), forbidden, allow_empty=False)
        if not os.path.isfile(real_path):
            raise _deny_resource()

        max_bytes_cap = int(cfg.get("max_bytes", self._default_max_bytes))
        effective_max_bytes = _positive_int_limit(args.get("max_bytes"), "max_bytes", max_bytes_cap)
        offset = args.get("offset", 0)
        if type(offset) is not int or offset < 0:
            raise CustodiumError(INVALID_ARGUMENTS, "offset must be a non-negative integer")
        encoding = args.get("encoding", "base64")
        if encoding not in ("base64", "utf-8"):
            raise CustodiumError(INVALID_ARGUMENTS, "encoding must be 'base64' or 'utf-8'")

        allowed_blob_mimes = cfg.get("allowed_blob_mimes")
        mime = _detect_mime(Path(real_path))
        if allowed_blob_mimes is not None and mime not in allowed_blob_mimes:
            raise CustodiumError(
                INVALID_ARGUMENTS,
                f"blob MIME type {mime!r} is not permitted by this operation",
                allowed_blob_mimes=sorted(allowed_blob_mimes),
            )

        max_file_bytes = int(cfg.get("max_file_bytes", self._default_max_file_bytes))
        chunk, source_sha, total_bytes = _read_file_range_and_hash(
            real_path,
            rel_path,
            offset=offset,
            max_bytes=effective_max_bytes,
            max_file_bytes=max_file_bytes,
        )
        chunk_sha = _sha256_bytes(chunk)

        if encoding == "base64":
            encoded = base64.b64encode(chunk).decode("ascii")
        else:
            try:
                encoded = chunk.decode("utf-8")
            except UnicodeDecodeError:
                raise CustodiumError(
                    INVALID_ARGUMENTS,
                    "blob bytes are not valid UTF-8; use base64 encoding",
                ) from None

        next_offset = offset + len(chunk)
        complete = next_offset >= total_bytes
        truncated = not complete
        next_cursor = None if complete else str(next_offset)
        limits = {"max_bytes": max_bytes_cap}

        return {
            "contract": "file.blob_read/v1",
            "scope": scope_name,
            "path": rel_path,
            "mime_type": mime,
            "encoding": encoding,
            "content": encoded,
            "offset": offset,
            "bytes_returned": len(chunk),
            "total_bytes": total_bytes,
            "complete": complete,
            "truncated": truncated,
            "next_cursor": next_cursor,
            "source_sha256": source_sha,
            "source_revision": source_sha,
            "chunk_sha256": chunk_sha,
            "limits": limits,
            "receipt": self._receipt(
                ctx,
                scope=scope_name,
                operation_kind="blob_read",
                resource_path=rel_path,
                source_revision=source_sha,
                limits_applied=limits,
            ),
        }

    # ------------------------------------------------------------------ document_export

    def _do_document_export(
        self,
        root_real: str,
        scope_name: str,
        forbidden: tuple[str, ...],
        args: dict,
        cfg: dict,
        ctx: CallContext,
    ) -> dict[str, Any]:
        allowed_mimes = tuple(sorted(set(cfg.get("allowed_export_mimes", self._allowed_export_mimes))))
        export_mime = args.get("export_mime")
        if not isinstance(export_mime, str) or export_mime not in allowed_mimes:
            raise CustodiumError(
                INVALID_ARGUMENTS,
                f"unsupported export MIME type: {export_mime!r}",
                allowed_export_mimes=list(allowed_mimes),
            )

        max_rows_cap = int(cfg.get("max_rows", self._default_max_rows))
        max_bytes_cap = int(cfg.get("max_bytes", self._default_max_bytes))
        effective_max_rows = _positive_int_limit(args.get("max_rows"), "max_rows", max_rows_cap)
        effective_max_bytes = _positive_int_limit(args.get("max_bytes"), "max_bytes", max_bytes_cap)
        start_row = _parse_cursor(args.get("cursor"))

        rel_path, real_path = self._confine(root_real, args.get("path"), forbidden, allow_empty=False)
        if not os.path.isfile(real_path):
            raise _deny_resource()

        max_file_bytes = int(cfg.get("max_file_bytes", self._default_max_file_bytes))
        raw = _read_file_bytes(real_path, rel_path, max_file_bytes=max_file_bytes)
        source_sha = _sha256_bytes(raw)
        source_mime = _detect_mime(Path(real_path))
        if not _is_text_exportable_mime(source_mime):
            raise CustodiumError(
                INVALID_ARGUMENTS,
                "source resource is not a text/document format; use blob_read for binary blobs",
            )
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise CustodiumError(
                INVALID_ARGUMENTS,
                "source resource is not valid UTF-8 text; use blob_read for binary blobs",
            ) from None

        rows, headers = _parse_document_rows(text, source_mime)
        total_rows = len(rows)

        if start_row >= total_rows:
            exported_text = _serialize_export([], headers, export_mime)
            rows_returned = 0
            complete = True
            truncated = False
            next_cursor = None
        else:
            candidate_rows = rows[start_row : start_row + effective_max_rows]
            # Fit as many rows as stay within effective_max_bytes
            chosen: list[Any] = []
            exported_text = ""
            for row in candidate_rows:
                trial = chosen + [row]
                rendered = _serialize_export(trial, headers, export_mime)
                if len(rendered.encode("utf-8")) > effective_max_bytes:
                    break
                chosen = trial
                exported_text = rendered
            if not chosen:
                raise CustodiumError(
                    BUDGET_EXCEEDED,
                    f"single exported row exceeds max_bytes limit ({effective_max_bytes})",
                    limit_name="max_bytes",
                    maximum=effective_max_bytes,
                )
            rows_returned = len(chosen)
            next_row = start_row + rows_returned
            complete = next_row >= total_rows
            truncated = not complete
            next_cursor = None if complete else str(next_row)

        export_bytes = exported_text.encode("utf-8")
        if len(export_bytes) > effective_max_bytes:
            raise CustodiumError(
                BUDGET_EXCEEDED,
                f"exported content ({len(export_bytes)} bytes) exceeds max_bytes limit ({effective_max_bytes})",
                limit_name="max_bytes",
                maximum=effective_max_bytes,
            )
        export_sha = _sha256_bytes(export_bytes)
        limits = {
            "max_rows": max_rows_cap,
            "max_bytes": max_bytes_cap,
            "allowed_export_mimes": list(allowed_mimes),
        }

        return {
            "contract": "file.document_export/v1",
            "scope": scope_name,
            "path": rel_path,
            "source_mime": source_mime,
            "export_mime": export_mime,
            "exported_content": exported_text,
            "rows_returned": rows_returned,
            "total_rows": total_rows,
            "bytes_returned": len(export_bytes),
            "complete": complete,
            "truncated": truncated,
            "next_cursor": next_cursor,
            "source_sha256": source_sha,
            "source_revision": source_sha,
            "export_sha256": export_sha,
            "limits": limits,
            "receipt": self._receipt(
                ctx,
                scope=scope_name,
                operation_kind="document_export",
                resource_path=rel_path,
                source_revision=source_sha,
                limits_applied=limits,
            ),
        }


def _parse_document_rows(text: str, source_mime: str) -> tuple[list[Any], list[str] | None]:
    """Parse a text/CSV/JSON document into row units for bounded export."""
    if source_mime == "text/csv":
        reader = list(csv.reader(io.StringIO(text)))
        if not reader:
            return [], []
        return reader[1:], reader[0]
    if source_mime == "application/json":
        try:
            parsed = json.loads(text)
        except ValueError:
            return text.splitlines(), None
        if isinstance(parsed, list):
            return parsed, None
        return [parsed], None
    return text.splitlines(), None


def _serialize_export(rows: list[Any], headers: list[str] | None, export_mime: str) -> str:
    if export_mime == "application/json":
        if headers is not None:
            objs = [dict(zip(headers, r)) for r in rows]
            return json.dumps(objs, sort_keys=True, separators=(",", ":"))
        return json.dumps(rows, sort_keys=True, separators=(",", ":"))
    if export_mime == "text/csv":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        if headers is not None:
            writer.writerow(headers)
            for r in rows:
                writer.writerow(r if isinstance(r, list) else [r])
        elif rows and isinstance(rows[0], dict):
            cols = sorted({k for r in rows if isinstance(r, dict) for k in r.keys()})
            writer.writerow(cols)
            for r in rows:
                writer.writerow([r.get(c, "") if isinstance(r, dict) else r for c in cols])
        else:
            for r in rows:
                writer.writerow([r] if not isinstance(r, list) else r)
        return buf.getvalue()
    if export_mime == "text/markdown":
        if headers is not None:
            lines = [
                "| " + " | ".join(headers) + " |",
                "| " + " | ".join("---" for _ in headers) + " |",
            ]
            for r in rows:
                vals = [str(v) for v in (r if isinstance(r, list) else [r])]
                lines.append("| " + " | ".join(vals) + " |")
            return "\n".join(lines)
        return "\n".join(r if isinstance(r, str) else json.dumps(r, sort_keys=True) for r in rows)
    # text/plain
    if headers is not None:
        lines = ["\t".join(headers)]
        for r in rows:
            vals = [str(v) for v in (r if isinstance(r, list) else [r])]
            lines.append("\t".join(vals))
        return "\n".join(lines)
    return "\n".join(r if isinstance(r, str) else json.dumps(r, sort_keys=True) for r in rows)


# ------------------------------------------------------------------ admitted card builder

_RECEIPT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": [
        "principal",
        "scope",
        "invocation_id",
        "call_key",
        "operation_kind",
        "resource_path",
        "source_revision",
        "limits_applied",
    ],
    "properties": {
        "principal": {"type": "string"},
        "scope": {"type": "string"},
        "invocation_id": {"type": "string"},
        "call_key": {"type": "string"},
        "operation_kind": {"type": "string", "enum": list(FILE_ACTIONS)},
        "resource_path": {"type": "string"},
        "source_revision": {"type": "string"},
        "limits_applied": {"type": "object"},
    },
    "additionalProperties": False,
}


def build_file_project_card(
    project_id: str = "scoped-files",
    *,
    namespace: str = "arcana",
    version: str = "1",
    max_page_size: int = DEFAULT_MAX_PAGE_SIZE,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_rows: int = DEFAULT_MAX_ROWS,
    max_traversal_entries: int = DEFAULT_MAX_TRAVERSAL_ENTRIES,
    allowed_export_mimes: Iterable[str] = DEFAULT_ALLOWED_EXPORT_MIMES,
    direct_call: bool = True,
    owner_route: str = "arcana-swe",
) -> dict[str, Any]:
    """Build an admitted project card exposing bounded typed ``list``, ``stat``, ``blob_read``,
    and ``document_export`` operations backed by ``ScopedFileAdapter`` (adapter kind ``"file"``).
    """
    mimes = sorted(set(allowed_export_mimes))
    return {
        "project_id": project_id,
        "namespace": namespace,
        "title": "Scoped File Access",
        "operations": [
            {
                "operation_id": "files.list",
                "version": version,
                "doc": {
                    "title": "List scoped directory entries",
                    "purpose": "Bounded paginated directory listing inside the caller's confined root",
                    "description": "Lists visible files and subdirectories with honest completeness and cursor pagination.",
                    "tags": ["file", "list", "scoped"],
                    "use_cases": ["list files in scoped workspace"],
                    "owner_route": owner_route,
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": direct_call,
                    "implements": "file.list/v1",
                    "input_schema": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "scope": {"type": "string"},
                            "cursor": {"type": ["string", "null"]},
                            "page_size": {"type": "integer", "minimum": 1},
                            "recursive": {"type": "boolean"},
                        },
                        "additionalProperties": False,
                    },
                    "output_schema": {
                        "type": "object",
                        "required": [
                            "contract",
                            "scope",
                            "path",
                            "items",
                            "returned_count",
                            "total_visible",
                            "complete",
                            "next_cursor",
                            "limits",
                            "receipt",
                        ],
                        "properties": {
                            "contract": {"const": "file.list/v1"},
                            "scope": {"type": "string"},
                            "path": {"type": "string"},
                            "items": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "required": ["path", "name", "kind", "size_bytes", "sha256", "mime_type"],
                                    "properties": {
                                        "path": {"type": "string"},
                                        "name": {"type": "string"},
                                        "kind": {"type": "string", "enum": ["file", "directory"]},
                                        "size_bytes": {"type": "integer", "minimum": 0},
                                        "sha256": {"type": ["string", "null"]},
                                        "mime_type": {"type": ["string", "null"]},
                                    },
                                    "additionalProperties": False,
                                },
                            },
                            "returned_count": {"type": "integer", "minimum": 0},
                            "total_visible": {"type": "integer", "minimum": 0},
                            "complete": {"type": "boolean"},
                            "next_cursor": {"type": ["string", "null"]},
                            "limits": {
                                "type": "object",
                                "required": ["max_page_size", "max_traversal_entries"],
                                "properties": {
                                    "max_page_size": {"type": "integer", "minimum": 1},
                                    "max_traversal_entries": {"type": "integer", "minimum": 1},
                                },
                                "additionalProperties": False,
                            },
                            "receipt": _RECEIPT_SCHEMA,
                        },
                        "additionalProperties": False,
                    },
                    "adapter": {
                        "kind": "file",
                        "config": {
                            "action": "list",
                            "max_page_size": max_page_size,
                            "max_traversal_entries": max_traversal_entries,
                        },
                    },
                },
            },
            {
                "operation_id": "files.stat",
                "version": version,
                "doc": {
                    "title": "Stat scoped resource",
                    "purpose": "Return metadata, MIME type, and exact SHA-256 source revision for a scoped file or directory",
                    "description": "Inspects a confined resource without returning its body.",
                    "tags": ["file", "stat", "scoped"],
                    "use_cases": ["inspect file metadata and revision digest"],
                    "owner_route": owner_route,
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": direct_call,
                    "implements": "file.stat/v1",
                    "input_schema": {
                        "type": "object",
                        "required": ["path"],
                        "properties": {
                            "path": {"type": "string", "minLength": 1},
                            "scope": {"type": "string"},
                        },
                        "additionalProperties": False,
                    },
                    "output_schema": {
                        "type": "object",
                        "required": [
                            "contract",
                            "scope",
                            "path",
                            "kind",
                            "size_bytes",
                            "mime_type",
                            "sha256",
                            "source_revision",
                            "exportable_mimes",
                            "receipt",
                        ],
                        "properties": {
                            "contract": {"const": "file.stat/v1"},
                            "scope": {"type": "string"},
                            "path": {"type": "string"},
                            "kind": {"type": "string", "enum": ["file", "directory"]},
                            "size_bytes": {"type": "integer", "minimum": 0},
                            "mime_type": {"type": ["string", "null"]},
                            "sha256": {"type": ["string", "null"]},
                            "source_revision": {"type": "string"},
                            "exportable_mimes": {"type": "array", "items": {"type": "string"}},
                            "receipt": _RECEIPT_SCHEMA,
                        },
                        "additionalProperties": False,
                    },
                    "adapter": {
                        "kind": "file",
                        "config": {
                            "action": "stat",
                            "allowed_export_mimes": mimes,
                            "max_traversal_entries": max_traversal_entries,
                        },
                    },
                },
            },
            {
                "operation_id": "files.blob_read",
                "version": version,
                "doc": {
                    "title": "Read scoped binary/raw blob",
                    "purpose": "Bounded byte-range read of a scoped file with exact full-file and chunk SHA-256 digests",
                    "description": "Distinct raw blob contract with explicit byte limits and honest truncation/continuation.",
                    "tags": ["file", "blob", "read", "scoped"],
                    "use_cases": ["read raw file bytes with byte limit"],
                    "owner_route": owner_route,
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": direct_call,
                    "implements": "file.blob_read/v1",
                    "input_schema": {
                        "type": "object",
                        "required": ["path"],
                        "properties": {
                            "path": {"type": "string", "minLength": 1},
                            "scope": {"type": "string"},
                            "offset": {"type": "integer", "minimum": 0},
                            "max_bytes": {"type": "integer", "minimum": 1},
                            "encoding": {"type": "string", "enum": ["base64", "utf-8"]},
                        },
                        "additionalProperties": False,
                    },
                    "output_schema": {
                        "type": "object",
                        "required": [
                            "contract",
                            "scope",
                            "path",
                            "mime_type",
                            "encoding",
                            "content",
                            "offset",
                            "bytes_returned",
                            "total_bytes",
                            "complete",
                            "truncated",
                            "next_cursor",
                            "source_sha256",
                            "source_revision",
                            "chunk_sha256",
                            "limits",
                            "receipt",
                        ],
                        "properties": {
                            "contract": {"const": "file.blob_read/v1"},
                            "scope": {"type": "string"},
                            "path": {"type": "string"},
                            "mime_type": {"type": "string"},
                            "encoding": {"type": "string", "enum": ["base64", "utf-8"]},
                            "content": {"type": "string"},
                            "offset": {"type": "integer", "minimum": 0},
                            "bytes_returned": {"type": "integer", "minimum": 0},
                            "total_bytes": {"type": "integer", "minimum": 0},
                            "complete": {"type": "boolean"},
                            "truncated": {"type": "boolean"},
                            "next_cursor": {"type": ["string", "null"]},
                            "source_sha256": {"type": "string"},
                            "source_revision": {"type": "string"},
                            "chunk_sha256": {"type": "string"},
                            "limits": {
                                "type": "object",
                                "required": ["max_bytes"],
                                "properties": {"max_bytes": {"type": "integer", "minimum": 1}},
                                "additionalProperties": False,
                            },
                            "receipt": _RECEIPT_SCHEMA,
                        },
                        "additionalProperties": False,
                    },
                    "adapter": {
                        "kind": "file",
                        "config": {
                            "action": "blob_read",
                            "max_bytes": max_bytes,
                        },
                    },
                },
            },
            {
                "operation_id": "files.document_export",
                "version": version,
                "doc": {
                    "title": "Export scoped document",
                    "purpose": "Bounded typed document export with MIME capability checks, row/byte limits, and exact source revision",
                    "description": "Distinct document export contract converting text/CSV/JSON documents into admitted export MIME types.",
                    "tags": ["file", "document", "export", "scoped"],
                    "use_cases": ["export document rows to admitted MIME type"],
                    "owner_route": owner_route,
                },
                "exec": {
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "direct_call": direct_call,
                    "implements": "file.document_export/v1",
                    "input_schema": {
                        "type": "object",
                        "required": ["path", "export_mime"],
                        "properties": {
                            "path": {"type": "string", "minLength": 1},
                            "scope": {"type": "string"},
                            "export_mime": {"type": "string", "minLength": 1},
                            "cursor": {"type": ["string", "null"]},
                            "max_rows": {"type": "integer", "minimum": 1},
                            "max_bytes": {"type": "integer", "minimum": 1},
                        },
                        "additionalProperties": False,
                    },
                    "output_schema": {
                        "type": "object",
                        "required": [
                            "contract",
                            "scope",
                            "path",
                            "source_mime",
                            "export_mime",
                            "exported_content",
                            "rows_returned",
                            "total_rows",
                            "bytes_returned",
                            "complete",
                            "truncated",
                            "next_cursor",
                            "source_sha256",
                            "source_revision",
                            "export_sha256",
                            "limits",
                            "receipt",
                        ],
                        "properties": {
                            "contract": {"const": "file.document_export/v1"},
                            "scope": {"type": "string"},
                            "path": {"type": "string"},
                            "source_mime": {"type": "string"},
                            "export_mime": {"type": "string"},
                            "exported_content": {"type": "string"},
                            "rows_returned": {"type": "integer", "minimum": 0},
                            "total_rows": {"type": "integer", "minimum": 0},
                            "bytes_returned": {"type": "integer", "minimum": 0},
                            "complete": {"type": "boolean"},
                            "truncated": {"type": "boolean"},
                            "next_cursor": {"type": ["string", "null"]},
                            "source_sha256": {"type": "string"},
                            "source_revision": {"type": "string"},
                            "export_sha256": {"type": "string"},
                            "limits": {
                                "type": "object",
                                "required": ["max_rows", "max_bytes", "allowed_export_mimes"],
                                "properties": {
                                    "max_rows": {"type": "integer", "minimum": 1},
                                    "max_bytes": {"type": "integer", "minimum": 1},
                                    "allowed_export_mimes": {
                                        "type": "array",
                                        "items": {"type": "string"},
                                    },
                                },
                                "additionalProperties": False,
                            },
                            "receipt": _RECEIPT_SCHEMA,
                        },
                        "additionalProperties": False,
                    },
                    "adapter": {
                        "kind": "file",
                        "config": {
                            "action": "document_export",
                            "max_rows": max_rows,
                            "max_bytes": max_bytes,
                            "allowed_export_mimes": mimes,
                        },
                    },
                },
            },
        ],
    }


# ------------------------------------------------------------------ Google Drive FILE-01-1 contracts


def _drive_receipt_schema(limits_schema: dict[str, Any]) -> dict[str, Any]:
    """Closed Draft 2020-12 receipt schema for Google Drive FILE-01-1 operations."""
    return {
        "type": "object",
        "required": [
            "principal",
            "scope",
            "invocation_id",
            "call_key",
            "provider",
            "operation_kind",
            "file_id",
            "source_revision",
            "limits_applied",
        ],
        "properties": {
            "principal": {"type": "string", "minLength": 1},
            "scope": {"type": "string", "minLength": 1},
            "invocation_id": {"type": "string", "minLength": 1},
            "call_key": {"type": "string", "minLength": 1},
            "provider": {"const": "google_drive"},
            "operation_kind": {"type": "string", "enum": list(FILE_ACTIONS)},
            "file_id": {"type": ["string", "null"]},
            "source_revision": {"type": "string", "minLength": 1},
            "limits_applied": limits_schema,
        },
        "additionalProperties": False,
    }


def drive_list_contract(
    *,
    version: str = "1",
    max_page_size: int = DRIVE_DEFAULT_MAX_PAGE_SIZE,
    direct_call: bool = True,
    owner_route: str = "arcana-swe",
) -> dict[str, Any]:
    """Build the FILE-01-1 typed Google Drive ``list`` contract descriptor.

    Declares opaque ``nextPageToken`` pagination, explicit ``incompleteSearch`` honesty,
    per-file ``capabilities.canDownload``, and bounded ``page_size``. Live Google Drive
    API execution remains ``NOT_MEASURED`` pending Vault Drive OAuth provisioning.
    """
    cap = int(max_page_size)
    if cap < 1 or cap > DRIVE_MAX_PAGE_SIZE_CAP:
        raise ValueError(f"max_page_size must be between 1 and {DRIVE_MAX_PAGE_SIZE_CAP}")
    limits_schema: dict[str, Any] = {
        "type": "object",
        "required": ["max_page_size"],
        "properties": {
            "max_page_size": {"type": "integer", "minimum": 1, "maximum": cap},
        },
        "additionalProperties": False,
    }
    return {
        "operation_id": "drive.list",
        "version": version,
        "doc": {
            "title": "List Google Drive files",
            "purpose": "Bounded Google Drive listing with opaque nextPageToken continuation and incompleteSearch honesty",
            "description": (
                "Typed FILE-01-1 Google Drive v3 files.list contract. Surfaces opaque nextPageToken, "
                "incompleteSearch, and per-file capabilities.canDownload. Live Google Drive API execution "
                "remains NOT_MEASURED pending Vault Drive OAuth."
            ),
            "tags": ["file", "drive", "list", "google-drive"],
            "use_cases": ["list files inside an authorized Google Drive scope"],
            "owner_route": owner_route,
        },
        "exec": {
            "risk_class": "read",
            "idempotency": "read_only",
            "direct_call": direct_call,
            "implements": "drive.list/v1",
            "input_schema": {
                "type": "object",
                "properties": {
                    "folder_id": {"type": ["string", "null"], "minLength": 1},
                    "scope": {"type": "string", "minLength": 1},
                    "page_size": {"type": "integer", "minimum": 1, "maximum": cap},
                    "page_token": {"type": ["string", "null"], "minLength": 1},
                    "corpora": {"type": "string", "enum": ["user", "drive", "allDrives"]},
                    "drive_id": {"type": ["string", "null"], "minLength": 1},
                    "include_items_from_all_drives": {"type": "boolean"},
                    "q_filter": {"type": ["string", "null"], "maxLength": 512},
                },
                "additionalProperties": False,
            },
            "output_schema": {
                "type": "object",
                "required": [
                    "contract",
                    "scope",
                    "folder_id",
                    "files",
                    "returned_count",
                    "nextPageToken",
                    "incompleteSearch",
                    "complete",
                    "limits",
                    "receipt",
                ],
                "properties": {
                    "contract": {"const": "drive.list/v1"},
                    "scope": {"type": "string", "minLength": 1},
                    "folder_id": {"type": ["string", "null"]},
                    "files": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": [
                                "file_id",
                                "name",
                                "mime_type",
                                "is_workspace_document",
                                "size_bytes",
                                "md5_checksum",
                                "sha256_checksum",
                                "version",
                                "head_revision_id",
                                "modified_time",
                                "capabilities",
                            ],
                            "properties": {
                                "file_id": {"type": "string", "minLength": 1},
                                "name": {"type": "string"},
                                "mime_type": {"type": "string", "minLength": 1},
                                "is_workspace_document": {"type": "boolean"},
                                "size_bytes": {"type": ["integer", "null"], "minimum": 0},
                                "md5_checksum": {"type": ["string", "null"]},
                                "sha256_checksum": {"type": ["string", "null"]},
                                "version": {"type": ["string", "null"]},
                                "head_revision_id": {"type": ["string", "null"]},
                                "modified_time": {"type": ["string", "null"]},
                                "capabilities": {
                                    "type": "object",
                                    "required": ["canDownload", "canListChildren"],
                                    "properties": {
                                        "canDownload": {"type": "boolean"},
                                        "canListChildren": {"type": "boolean"},
                                    },
                                    "additionalProperties": False,
                                },
                            },
                            "additionalProperties": False,
                        },
                    },
                    "returned_count": {"type": "integer", "minimum": 0, "maximum": cap},
                    "nextPageToken": {"type": ["string", "null"], "minLength": 1},
                    "incompleteSearch": {"type": "boolean"},
                    "complete": {"type": "boolean"},
                    "limits": limits_schema,
                    "receipt": _drive_receipt_schema(limits_schema),
                },
                "additionalProperties": False,
            },
            "adapter": {
                "kind": "google_drive",
                "config": {
                    "action": "list",
                    "max_page_size": cap,
                    "live_execution_status": DRIVE_LIVE_EXECUTION_STATUS,
                    "credential_ref": "vault:google-drive-oauth",
                },
            },
        },
    }


def drive_stat_contract(
    *,
    version: str = "1",
    allowed_export_mimes: Iterable[str] = DRIVE_ALLOWED_EXPORT_MIMES,
    direct_call: bool = True,
    owner_route: str = "arcana-swe",
) -> dict[str, Any]:
    """Build the FILE-01-1 typed Google Drive ``stat`` contract descriptor.

    Distinguishes raw blobs, Google Workspace documents, and folders; surfaces exact revision
    metadata, ``capabilities.canDownload``, admitted ``exportable_mimes``, and the 10 MB
    Workspace export cap. Live Google Drive API execution remains ``NOT_MEASURED`` pending
    Vault Drive OAuth provisioning.
    """
    mimes = sorted(set(allowed_export_mimes))
    if not mimes:
        raise ValueError("allowed_export_mimes must not be empty")
    limits_schema: dict[str, Any] = {
        "type": "object",
        "required": ["allowed_export_mimes", "workspace_export_cap_bytes"],
        "properties": {
            "allowed_export_mimes": {
                "type": "array",
                "items": {"type": "string", "minLength": 1},
            },
            "workspace_export_cap_bytes": {"const": DRIVE_WORKSPACE_EXPORT_MAX_BYTES},
        },
        "additionalProperties": False,
    }
    return {
        "operation_id": "drive.stat",
        "version": version,
        "doc": {
            "title": "Stat Google Drive file",
            "purpose": "Inspect Google Drive file metadata, revision identity, canDownload capability, and export eligibility",
            "description": (
                "Typed FILE-01-1 Google Drive v3 files.get metadata contract without body download. "
                "Reports kind (blob, workspace_document, folder), capabilities.canDownload, and the "
                "10 MB Workspace export cap. Live Google Drive API execution remains NOT_MEASURED "
                "pending Vault Drive OAuth."
            ),
            "tags": ["file", "drive", "stat", "google-drive"],
            "use_cases": ["inspect Google Drive file metadata and download/export capabilities"],
            "owner_route": owner_route,
        },
        "exec": {
            "risk_class": "read",
            "idempotency": "read_only",
            "direct_call": direct_call,
            "implements": "drive.stat/v1",
            "input_schema": {
                "type": "object",
                "required": ["file_id"],
                "properties": {
                    "file_id": {"type": "string", "minLength": 1},
                    "scope": {"type": "string", "minLength": 1},
                    "supports_all_drives": {"type": "boolean"},
                },
                "additionalProperties": False,
            },
            "output_schema": {
                "type": "object",
                "required": [
                    "contract",
                    "scope",
                    "file_id",
                    "name",
                    "mime_type",
                    "kind",
                    "size_bytes",
                    "md5_checksum",
                    "sha256_checksum",
                    "version",
                    "head_revision_id",
                    "source_revision",
                    "modified_time",
                    "capabilities",
                    "exportable_mimes",
                    "export_max_bytes",
                    "limits",
                    "receipt",
                ],
                "properties": {
                    "contract": {"const": "drive.stat/v1"},
                    "scope": {"type": "string", "minLength": 1},
                    "file_id": {"type": "string", "minLength": 1},
                    "name": {"type": "string"},
                    "mime_type": {"type": "string", "minLength": 1},
                    "kind": {"type": "string", "enum": ["blob", "workspace_document", "folder"]},
                    "size_bytes": {"type": ["integer", "null"], "minimum": 0},
                    "md5_checksum": {"type": ["string", "null"]},
                    "sha256_checksum": {"type": ["string", "null"]},
                    "version": {"type": ["string", "null"]},
                    "head_revision_id": {"type": ["string", "null"]},
                    "source_revision": {"type": "string", "minLength": 1},
                    "modified_time": {"type": ["string", "null"]},
                    "capabilities": {
                        "type": "object",
                        "required": ["canDownload", "canCopy", "canListChildren"],
                        "properties": {
                            "canDownload": {"type": "boolean"},
                            "canCopy": {"type": "boolean"},
                            "canListChildren": {"type": "boolean"},
                        },
                        "additionalProperties": False,
                    },
                    "exportable_mimes": {
                        "type": "array",
                        "items": {"type": "string", "enum": mimes},
                    },
                    "export_max_bytes": {
                        "type": ["integer", "null"],
                        "minimum": 1,
                        "maximum": DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
                    },
                    "limits": limits_schema,
                    "receipt": _drive_receipt_schema(limits_schema),
                },
                "additionalProperties": False,
            },
            "adapter": {
                "kind": "google_drive",
                "config": {
                    "action": "stat",
                    "allowed_export_mimes": mimes,
                    "workspace_export_cap_bytes": DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
                    "live_execution_status": DRIVE_LIVE_EXECUTION_STATUS,
                    "credential_ref": "vault:google-drive-oauth",
                },
            },
        },
    }


def drive_blob_read_contract(
    *,
    version: str = "1",
    max_bytes: int = DRIVE_DEFAULT_BLOB_MAX_BYTES,
    direct_call: bool = True,
    owner_route: str = "arcana-swe",
) -> dict[str, Any]:
    """Build the FILE-01-1 typed Google Drive raw ``blob_read`` contract descriptor.

    Distinct from ``drive.document_export``: downloads bounded byte ranges of non-Workspace
    blobs (``alt=media``) only when ``capabilities.canDownload`` is true. Live Google Drive
    API execution remains ``NOT_MEASURED`` pending Vault Drive OAuth provisioning.
    """
    cap = int(max_bytes)
    if cap < 1:
        raise ValueError("max_bytes must be >= 1")
    limits_schema: dict[str, Any] = {
        "type": "object",
        "required": ["max_bytes", "require_can_download"],
        "properties": {
            "max_bytes": {"type": "integer", "minimum": 1, "maximum": cap},
            "require_can_download": {"const": True},
        },
        "additionalProperties": False,
    }
    return {
        "operation_id": "drive.blob_read",
        "version": version,
        "doc": {
            "title": "Read Google Drive raw blob",
            "purpose": "Bounded byte-range download of a non-Workspace Drive blob enforcing capabilities.canDownload",
            "description": (
                "Typed FILE-01-1 Google Drive v3 alt=media blob download contract. Distinct from "
                "Workspace document export: rejects Google Workspace MIME types and requires "
                "capabilities.canDownload=true. Live Google Drive API execution remains NOT_MEASURED "
                "pending Vault Drive OAuth."
            ),
            "tags": ["file", "drive", "blob", "read", "google-drive"],
            "use_cases": ["download bounded byte ranges from a Google Drive binary or raw file"],
            "owner_route": owner_route,
        },
        "exec": {
            "risk_class": "read",
            "idempotency": "read_only",
            "direct_call": direct_call,
            "implements": "drive.blob_read/v1",
            "input_schema": {
                "type": "object",
                "required": ["file_id"],
                "properties": {
                    "file_id": {"type": "string", "minLength": 1},
                    "scope": {"type": "string", "minLength": 1},
                    "offset": {"type": "integer", "minimum": 0},
                    "max_bytes": {"type": "integer", "minimum": 1, "maximum": cap},
                    "encoding": {"type": "string", "enum": ["base64", "utf-8"]},
                    "supports_all_drives": {"type": "boolean"},
                },
                "additionalProperties": False,
            },
            "output_schema": {
                "type": "object",
                "required": [
                    "contract",
                    "scope",
                    "file_id",
                    "mime_type",
                    "canDownload",
                    "encoding",
                    "content",
                    "offset",
                    "bytes_returned",
                    "total_bytes",
                    "complete",
                    "truncated",
                    "next_offset",
                    "source_revision",
                    "source_sha256",
                    "chunk_sha256",
                    "limits",
                    "receipt",
                ],
                "properties": {
                    "contract": {"const": "drive.blob_read/v1"},
                    "scope": {"type": "string", "minLength": 1},
                    "file_id": {"type": "string", "minLength": 1},
                    "mime_type": {"type": "string", "minLength": 1},
                    "canDownload": {"const": True},
                    "encoding": {"type": "string", "enum": ["base64", "utf-8"]},
                    "content": {"type": "string"},
                    "offset": {"type": "integer", "minimum": 0},
                    "bytes_returned": {"type": "integer", "minimum": 0, "maximum": cap},
                    "total_bytes": {"type": "integer", "minimum": 0},
                    "complete": {"type": "boolean"},
                    "truncated": {"type": "boolean"},
                    "next_offset": {"type": ["integer", "null"], "minimum": 0},
                    "source_revision": {"type": "string", "minLength": 1},
                    "source_sha256": {"type": ["string", "null"]},
                    "chunk_sha256": {"type": "string", "minLength": 1},
                    "limits": limits_schema,
                    "receipt": _drive_receipt_schema(limits_schema),
                },
                "additionalProperties": False,
            },
            "adapter": {
                "kind": "google_drive",
                "config": {
                    "action": "blob_read",
                    "max_bytes": cap,
                    "require_can_download": True,
                    "disallow_workspace_mime_prefix": DRIVE_WORKSPACE_MIME_PREFIX,
                    "live_execution_status": DRIVE_LIVE_EXECUTION_STATUS,
                    "credential_ref": "vault:google-drive-oauth",
                },
            },
        },
    }


def drive_document_export_contract(
    *,
    version: str = "1",
    max_bytes: int = DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
    allowed_export_mimes: Iterable[str] = DRIVE_ALLOWED_EXPORT_MIMES,
    direct_call: bool = True,
    owner_route: str = "arcana-swe",
) -> dict[str, Any]:
    """Build the FILE-01-1 typed Google Workspace ``document_export`` contract descriptor.

    Distinct from ``drive.blob_read``: exports Google Workspace documents
    (``application/vnd.google-apps.*``) to an admitted export MIME type, enforcing
    ``capabilities.canDownload`` and the hard 10 MB (10,485,760 bytes) Google Workspace
    export ceiling. Live Google Drive API execution remains ``NOT_MEASURED`` pending
    Vault Drive OAuth provisioning.
    """
    cap = int(max_bytes)
    if cap < 1 or cap > DRIVE_WORKSPACE_EXPORT_MAX_BYTES:
        raise ValueError(
            f"max_bytes must be between 1 and {DRIVE_WORKSPACE_EXPORT_MAX_BYTES} (10 MB Workspace export cap)"
        )
    mimes = sorted(set(allowed_export_mimes))
    if not mimes:
        raise ValueError("allowed_export_mimes must not be empty")
    limits_schema: dict[str, Any] = {
        "type": "object",
        "required": [
            "max_bytes",
            "workspace_export_cap_bytes",
            "allowed_export_mimes",
            "require_can_download",
        ],
        "properties": {
            "max_bytes": {"type": "integer", "minimum": 1, "maximum": cap},
            "workspace_export_cap_bytes": {"const": DRIVE_WORKSPACE_EXPORT_MAX_BYTES},
            "allowed_export_mimes": {
                "type": "array",
                "items": {"type": "string", "minLength": 1},
            },
            "require_can_download": {"const": True},
        },
        "additionalProperties": False,
    }
    return {
        "operation_id": "drive.document_export",
        "version": version,
        "doc": {
            "title": "Export Google Workspace document",
            "purpose": "Bounded Google Workspace document export enforcing MIME allowlist, canDownload, and 10 MB cap",
            "description": (
                "Typed FILE-01-1 Google Drive v3 files.export contract for Workspace documents "
                "(application/vnd.google-apps.*). Enforces the 10 MB (10485760 bytes) Workspace "
                "export limit, capabilities.canDownload=true, and explicit export_mime allowlist. "
                "Live Google Drive API execution remains NOT_MEASURED pending Vault Drive OAuth."
            ),
            "tags": ["file", "drive", "document", "export", "workspace", "google-drive"],
            "use_cases": ["export a Google Docs, Sheets, or Slides document to an admitted MIME format"],
            "owner_route": owner_route,
        },
        "exec": {
            "risk_class": "read",
            "idempotency": "read_only",
            "direct_call": direct_call,
            "implements": "drive.document_export/v1",
            "input_schema": {
                "type": "object",
                "required": ["file_id", "export_mime"],
                "properties": {
                    "file_id": {"type": "string", "minLength": 1},
                    "scope": {"type": "string", "minLength": 1},
                    "export_mime": {"type": "string", "enum": mimes},
                    "max_bytes": {"type": "integer", "minimum": 1, "maximum": cap},
                    "encoding": {"type": "string", "enum": ["base64", "utf-8"]},
                    "supports_all_drives": {"type": "boolean"},
                },
                "additionalProperties": False,
            },
            "output_schema": {
                "type": "object",
                "required": [
                    "contract",
                    "scope",
                    "file_id",
                    "source_mime",
                    "export_mime",
                    "canDownload",
                    "encoding",
                    "exported_content",
                    "bytes_returned",
                    "complete",
                    "truncated",
                    "source_revision",
                    "export_sha256",
                    "limits",
                    "receipt",
                ],
                "properties": {
                    "contract": {"const": "drive.document_export/v1"},
                    "scope": {"type": "string", "minLength": 1},
                    "file_id": {"type": "string", "minLength": 1},
                    "source_mime": {
                        "type": "string",
                        "pattern": r"^application/vnd\.google-apps\.",
                    },
                    "export_mime": {"type": "string", "enum": mimes},
                    "canDownload": {"const": True},
                    "encoding": {"type": "string", "enum": ["base64", "utf-8"]},
                    "exported_content": {"type": "string"},
                    "bytes_returned": {"type": "integer", "minimum": 0, "maximum": cap},
                    "complete": {"type": "boolean"},
                    "truncated": {"type": "boolean"},
                    "source_revision": {"type": "string", "minLength": 1},
                    "export_sha256": {"type": "string", "minLength": 1},
                    "limits": limits_schema,
                    "receipt": _drive_receipt_schema(limits_schema),
                },
                "additionalProperties": False,
            },
            "adapter": {
                "kind": "google_drive",
                "config": {
                    "action": "document_export",
                    "max_bytes": cap,
                    "workspace_export_cap_bytes": DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
                    "allowed_export_mimes": mimes,
                    "require_can_download": True,
                    "require_workspace_mime_prefix": DRIVE_WORKSPACE_MIME_PREFIX,
                    "live_execution_status": DRIVE_LIVE_EXECUTION_STATUS,
                    "credential_ref": "vault:google-drive-oauth",
                },
            },
        },
    }


def build_drive_project_card(
    project_id: str = "google-drive-files",
    *,
    namespace: str = "arcana",
    version: str = "1",
    max_page_size: int = DRIVE_DEFAULT_MAX_PAGE_SIZE,
    blob_max_bytes: int = DRIVE_DEFAULT_BLOB_MAX_BYTES,
    export_max_bytes: int = DRIVE_WORKSPACE_EXPORT_MAX_BYTES,
    allowed_export_mimes: Iterable[str] = DRIVE_ALLOWED_EXPORT_MIMES,
    direct_call: bool = True,
    owner_route: str = "arcana-swe",
) -> dict[str, Any]:
    """Build an admitted FILE-01-1 project card registering the four Google Drive contracts.

    Registers typed ``drive.list``, ``drive.stat``, ``drive.blob_read``, and
    ``drive.document_export`` contracts. Live Google Drive API execution remains
    ``NOT_MEASURED`` until a Vault-backed Google Drive OAuth adapter is bound.
    """
    return {
        "project_id": project_id,
        "namespace": namespace,
        "title": "Google Drive Scoped Access (FILE-01-1 Contracts)",
        "operations": [
            drive_list_contract(
                version=version,
                max_page_size=max_page_size,
                direct_call=direct_call,
                owner_route=owner_route,
            ),
            drive_stat_contract(
                version=version,
                allowed_export_mimes=allowed_export_mimes,
                direct_call=direct_call,
                owner_route=owner_route,
            ),
            drive_blob_read_contract(
                version=version,
                max_bytes=blob_max_bytes,
                direct_call=direct_call,
                owner_route=owner_route,
            ),
            drive_document_export_contract(
                version=version,
                max_bytes=export_max_bytes,
                allowed_export_mimes=allowed_export_mimes,
                direct_call=direct_call,
                owner_route=owner_route,
            ),
        ],
    }
