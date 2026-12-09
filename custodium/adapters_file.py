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
from collections.abc import Iterable, Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from .errors import BUDGET_EXCEEDED, INVALID_ARGUMENTS, NOT_FOUND, UPSTREAM_ERROR, CustodiumError
from .ports import CallContext

DEFAULT_MAX_PAGE_SIZE = 50
DEFAULT_MAX_BYTES = 65536
DEFAULT_MAX_ROWS = 200
DEFAULT_ALLOWED_EXPORT_MIMES: tuple[str, ...] = (
    "text/plain",
    "text/markdown",
    "text/csv",
    "application/json",
)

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


def _matches_forbidden(rel_posix: str, patterns: tuple[str, ...]) -> bool:
    if not patterns or not rel_posix:
        return False
    norm = rel_posix.strip("/")
    for pat in patterns:
        p = pat.strip("/")
        if not p:
            continue
        if norm == p or norm.startswith(p + "/") or fnmatch.fnmatch(norm, p):
            return True
    return False


class ScopedFileAdapter:
    """Confined read-only filesystem adapter supporting ``list``, ``stat``, ``blob_read``, and ``document_export``.

    ``roots`` maps each caller principal (``"<namespace>/<actor_id>"``) either to a single root
    directory path (exposed under scope ``"default"``) or to a mapping ``{scope_name: root_dir}``.
    Every target path is resolved with ``os.path.realpath`` and verified to remain inside the
    caller's authorized root; missing files, forbidden files, cross-tenant scopes, path traversal,
    and symlink escapes all raise the same non-disclosing ``NOT_FOUND`` error.
    """

    def __init__(
        self,
        roots: Mapping[str, str | Path | Mapping[str, str | Path]],
        *,
        forbidden_paths: Mapping[str, Iterable[str]] | None = None,
        default_max_page_size: int = DEFAULT_MAX_PAGE_SIZE,
        default_max_bytes: int = DEFAULT_MAX_BYTES,
        default_max_rows: int = DEFAULT_MAX_ROWS,
        allowed_export_mimes: Iterable[str] = DEFAULT_ALLOWED_EXPORT_MIMES,
    ) -> None:
        self._roots: dict[str, dict[str, str]] = {}
        for principal, spec in roots.items():
            if isinstance(spec, Mapping):
                self._roots[principal] = {
                    str(scope): os.path.realpath(os.fspath(path))
                    for scope, path in spec.items()
                }
            else:
                self._roots[principal] = {"default": os.path.realpath(os.fspath(spec))}
        self._forbidden: dict[str, tuple[str, ...]] = {
            k: tuple(str(p) for p in v) for k, v in (forbidden_paths or {}).items()
        }
        self._default_max_page_size = int(default_max_page_size)
        self._default_max_bytes = int(default_max_bytes)
        self._default_max_rows = int(default_max_rows)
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
        for p in cfg.get("forbidden_paths") or ():
            combined.append(str(p))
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
    ) -> list[dict[str, Any]]:
        collected: list[tuple[str, str, bool]] = []

        def walk(current_dir: str) -> None:
            try:
                names = sorted(os.listdir(current_dir))
            except OSError:
                return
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
                canon_rel = Path(os.path.relpath(child_real, root_real)).as_posix()
                if _matches_forbidden(canon_rel, forbidden):
                    continue
                if os.path.isdir(child_real):
                    collected.append((child_rel, child_real, True))
                    if recursive and not os.path.islink(child):
                        walk(child_real)
                elif os.path.isfile(child_real):
                    collected.append((child_rel, child_real, False))

        walk(dir_real)
        collected.sort(key=lambda item: item[0])

        items: list[dict[str, Any]] = []
        for rel, real, is_dir in collected:
            if is_dir:
                items.append(
                    {
                        "path": rel,
                        "name": PurePosixPath(rel).name,
                        "kind": "directory",
                        "size_bytes": 0,
                        "sha256": None,
                        "mime_type": None,
                    }
                )
            else:
                raw = Path(real).read_bytes()
                items.append(
                    {
                        "path": rel,
                        "name": PurePosixPath(rel).name,
                        "kind": "file",
                        "size_bytes": len(raw),
                        "sha256": _sha256_bytes(raw),
                        "mime_type": _detect_mime(Path(real)),
                    }
                )
        return items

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
        page_size = _positive_int_limit(args.get("page_size"), "page_size", max_page_size)
        offset = _parse_cursor(args.get("cursor"))
        recursive = bool(args.get("recursive", False))

        all_items = self._collect_entries(root_real, real_dir, forbidden, recursive=recursive)
        total_visible = len(all_items)
        page = all_items[offset : offset + page_size]
        next_offset = offset + len(page)
        complete = next_offset >= total_visible
        next_cursor = None if complete else str(next_offset)

        snapshot_payload = json.dumps(
            [(it["path"], it["kind"], it["sha256"]) for it in all_items],
            separators=(",", ":"),
        ).encode("utf-8")
        source_revision = _sha256_bytes(snapshot_payload)
        limits = {"max_page_size": max_page_size}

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
        if os.path.isdir(real_path):
            entries = self._collect_entries(root_real, real_path, forbidden, recursive=False)
            snap = json.dumps([(e["path"], e["kind"], e["sha256"]) for e in entries], separators=(",", ":")).encode("utf-8")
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

        raw = Path(real_path).read_bytes()
        digest_hex = _sha256_bytes(raw)
        mime = _detect_mime(Path(real_path))
        exportable = list(allowed_mimes) if _is_text_exportable_mime(mime) else []

        return {
            "contract": "file.stat/v1",
            "scope": scope_name,
            "path": rel_path,
            "kind": "file",
            "size_bytes": len(raw),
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

        raw = Path(real_path).read_bytes()
        total_bytes = len(raw)
        source_sha = _sha256_bytes(raw)
        chunk = raw[offset : offset + effective_max_bytes]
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

        raw = Path(real_path).read_bytes()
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
                                "required": ["max_page_size"],
                                "properties": {"max_page_size": {"type": "integer", "minimum": 1}},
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
