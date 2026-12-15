"""Fail-closed documentation sanitization and deterministic doc digests (RFC v2 Stage 1).

Rejects invisible, bidirectional, Unicode tag, and control characters (``unicodedata.category`` in
``Cf``, ``Cc``, ``Cs``) across every documentation field, allowing ``\\n`` and ``\\t`` ONLY inside
``description`` fields. Enforces strict field and total-payload length caps before any catalog or
seed admission, and computes canonical ``doc_digest()`` values matching ``custodium.digest.digest``.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any

from .digest import canonical, digest
from .errors import INVALID_REQUEST, CustodiumError

FORBIDDEN_UNICODE_CATEGORIES: frozenset[str] = frozenset({"Cf", "Cc", "Cs"})
DESCRIPTION_ALLOWED_CONTROLS: frozenset[str] = frozenset({"\n", "\t"})

MAX_TITLE_LEN = 120
MAX_PURPOSE_LEN = 280
MAX_DESCRIPTION_LEN = 1024
MAX_TAGS = 12
MAX_TAG_LEN = 64
MAX_USE_CASES = 12
MAX_USE_CASE_LEN = 280
MAX_DOC_BYTES = 2048  # 2 KiB strict cap on canonical UTF-8 doc JSON

DOC_FIELD_KEYS: tuple[str, ...] = ("title", "purpose", "description", "tags", "use_cases", "owner_route")


class DocSanitizationError(CustodiumError):
    """Raised fail-closed when documentation metadata contains forbidden Unicode or exceeds caps."""

    def __init__(self, message: str, *, field: str, reason: str, **details: Any) -> None:
        super().__init__(INVALID_REQUEST, message, field=field, reason=reason, **details)
        self.field = field
        self.reason = reason


def check_text(
    value: Any,
    *,
    field: str,
    allow_newlines: bool = False,
    max_length: int | None = None,
    allow_empty: bool = False,
) -> str:
    """Validate a single documentation string fail-closed.

    Rejects any character whose ``unicodedata.category`` is in ``Cf``, ``Cc``, or ``Cs``, except
    ``\\n`` and ``\\t`` when ``allow_newlines=True`` (which is permitted only for ``description``).
    Never strips, normalizes, or silently repairs invalid input.
    """
    if not isinstance(value, str):
        raise DocSanitizationError(
            f"{field} must be a string",
            field=field,
            reason="invalid_type",
        )
    if not allow_empty and not value.strip():
        raise DocSanitizationError(
            f"{field} must be a non-empty string",
            field=field,
            reason="empty_string",
        )
    for idx, ch in enumerate(value):
        cat = unicodedata.category(ch)
        if cat in FORBIDDEN_UNICODE_CATEGORIES:
            if allow_newlines and ch in DESCRIPTION_ALLOWED_CONTROLS:
                continue
            codepoint = f"U+{ord(ch):04X}"
            raise DocSanitizationError(
                f"{field} contains forbidden Unicode character {codepoint} (category {cat}) at offset {idx}",
                field=field,
                reason="forbidden_unicode",
                codepoint=codepoint,
                category=cat,
                offset=idx,
            )
    if max_length is not None and len(value) > max_length:
        raise DocSanitizationError(
            f"{field} exceeds maximum length of {max_length} characters (got {len(value)})",
            field=field,
            reason="length_exceeded",
            limit=max_length,
            actual=len(value),
        )
    return value


def _scan_recursive(value: Any, *, field: str, allow_newlines: bool = False) -> None:
    """Recursively reject forbidden Unicode in any nested string key or value inside a doc object."""
    if isinstance(value, str):
        check_text(value, field=field, allow_newlines=allow_newlines, allow_empty=True)
        return
    if isinstance(value, Mapping):
        for k, v in value.items():
            if not isinstance(k, str):
                raise DocSanitizationError(
                    f"{field} contains a non-string key",
                    field=field,
                    reason="invalid_key_type",
                )
            check_text(k, field=f"{field}.<key:{k!r}>", allow_newlines=False, allow_empty=False)
            child_allow = allow_newlines and k == "description"
            _scan_recursive(v, field=f"{field}.{k}", allow_newlines=child_allow)
        return
    if isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            _scan_recursive(item, field=f"{field}[{i}]", allow_newlines=False)


def _check_string_list(
    value: Any,
    *,
    field: str,
    max_items: int,
    max_item_len: int,
) -> list[str]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise DocSanitizationError(
            f"{field} must be a list of strings",
            field=field,
            reason="invalid_type",
        )
    if len(value) > max_items:
        raise DocSanitizationError(
            f"{field} exceeds maximum of {max_items} items (got {len(value)})",
            field=field,
            reason="count_exceeded",
            limit=max_items,
            actual=len(value),
        )
    out: list[str] = []
    for idx, item in enumerate(value):
        out.append(
            check_text(
                item,
                field=f"{field}[{idx}]",
                allow_newlines=False,
                max_length=max_item_len,
                allow_empty=False,
            )
        )
    return out


def validate_doc(
    doc: Mapping[str, Any],
    *,
    require_title_purpose: bool = False,
    context: str = "doc",
    max_bytes: int = MAX_DOC_BYTES,
) -> dict[str, Any]:
    """Validate a documentation mapping fail-closed against Unicode and size caps.

    Enforces:
      - ``title`` <= 120 chars (no Cf/Cc/Cs, including no newlines/tabs)
      - ``purpose`` <= 280 chars (no Cf/Cc/Cs, including no newlines/tabs)
      - ``description`` <= 1024 chars (no Cf/Cc/Cs except ``\\n`` and ``\\t``)
      - ``tags`` <= 12 items, each <= 64 chars (no Cf/Cc/Cs)
      - ``use_cases`` <= 12 items, each <= 280 chars (no Cf/Cc/Cs)
      - Every other nested key/string free of Cf/Cc/Cs
      - Canonical UTF-8 JSON size <= ``max_bytes`` (default 2048 bytes / 2 KiB)
    """
    if not isinstance(doc, Mapping):
        raise DocSanitizationError(
            f"{context} must be a mapping",
            field=context,
            reason="invalid_type",
        )
    doc_dict = dict(doc)

    # Check individual known fields first so specific Unicode/length violations report clearly.
    if require_title_purpose or "title" in doc_dict:
        if "title" not in doc_dict:
            raise DocSanitizationError(f"{context}.title is required", field=f"{context}.title", reason="missing_field")
        check_text(
            doc_dict["title"],
            field=f"{context}.title",
            allow_newlines=False,
            max_length=MAX_TITLE_LEN,
            allow_empty=False,
        )

    if require_title_purpose or "purpose" in doc_dict:
        if "purpose" not in doc_dict:
            raise DocSanitizationError(
                f"{context}.purpose is required", field=f"{context}.purpose", reason="missing_field"
            )
        check_text(
            doc_dict["purpose"],
            field=f"{context}.purpose",
            allow_newlines=False,
            max_length=MAX_PURPOSE_LEN,
            allow_empty=False,
        )

    if "description" in doc_dict and doc_dict["description"] is not None:
        check_text(
            doc_dict["description"],
            field=f"{context}.description",
            allow_newlines=True,
            max_length=MAX_DESCRIPTION_LEN,
            allow_empty=True,
        )

    if "tags" in doc_dict and doc_dict["tags"] is not None:
        _check_string_list(
            doc_dict["tags"],
            field=f"{context}.tags",
            max_items=MAX_TAGS,
            max_item_len=MAX_TAG_LEN,
        )

    if "use_cases" in doc_dict and doc_dict["use_cases"] is not None:
        _check_string_list(
            doc_dict["use_cases"],
            field=f"{context}.use_cases",
            max_items=MAX_USE_CASES,
            max_item_len=MAX_USE_CASE_LEN,
        )

    # Recursively scan every key and nested string so no extra field can smuggle invisible Unicode.
    for k, v in doc_dict.items():
        if not isinstance(k, str):
            raise DocSanitizationError(
                f"{context} contains a non-string key",
                field=context,
                reason="invalid_key_type",
            )
        check_text(k, field=f"{context}.<key:{k!r}>", allow_newlines=False, allow_empty=False)
        if k in ("title", "purpose", "description", "tags", "use_cases"):
            continue
        _scan_recursive(v, field=f"{context}.{k}", allow_newlines=False)

    # Enforce strict total UTF-8 byte cap on the canonical serialized doc object.
    try:
        encoded = canonical(doc_dict)
    except (TypeError, ValueError) as exc:
        raise DocSanitizationError(
            f"{context} is not JSON-serializable: {exc}",
            field=context,
            reason="not_serializable",
        ) from None
    if len(encoded) > max_bytes:
        raise DocSanitizationError(
            f"{context} exceeds maximum size of {max_bytes} bytes (got {len(encoded)} bytes)",
            field=context,
            reason="size_exceeded",
            limit=max_bytes,
            actual=len(encoded),
        )
    return doc_dict


def doc_digest(
    doc: Mapping[str, Any],
    *,
    require_title_purpose: bool = False,
    context: str = "doc",
    max_bytes: int = MAX_DOC_BYTES,
) -> str:
    """Validate ``doc`` fail-closed and return its deterministic canonical ``sha256:...`` digest."""
    validated = validate_doc(
        doc,
        require_title_purpose=require_title_purpose,
        context=context,
        max_bytes=max_bytes,
    )
    return digest(validated)


def sanitize_project_card(card: Mapping[str, Any]) -> dict[str, Any]:
    """Validate project card top-level doc fields and every operation's ``doc`` section fail-closed."""
    if not isinstance(card, Mapping):
        raise DocSanitizationError("project card must be a mapping", field="project", reason="invalid_type")
    pid = card.get("project_id", "<project>")
    top_doc = {k: card[k] for k in DOC_FIELD_KEYS if k in card}
    if top_doc:
        validate_doc(top_doc, require_title_purpose=False, context=f"project({pid}).doc")
    ops = card.get("operations")
    if isinstance(ops, list):
        for idx, op in enumerate(ops):
            if not isinstance(op, Mapping):
                continue
            oid = op.get("operation_id", f"op[{idx}]")
            op_doc = op.get("doc")
            if isinstance(op_doc, Mapping):
                validate_doc(op_doc, require_title_purpose=True, context=f"{oid}.doc")
    return dict(card)


def sanitize_program_manifest(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Validate program manifest documentation fields (top-level and nested ``doc`` if present) fail-closed."""
    if not isinstance(manifest, Mapping):
        raise DocSanitizationError("program manifest must be a mapping", field="program", reason="invalid_type")
    pid = manifest.get("program_id", "<program>")
    top_doc = {k: manifest[k] for k in DOC_FIELD_KEYS if k in manifest}
    if top_doc:
        validate_doc(top_doc, require_title_purpose=False, context=f"program({pid}).doc")
    nested_doc = manifest.get("doc")
    if nested_doc is not None:
        validate_doc(nested_doc, require_title_purpose=False, context=f"program({pid}).doc")
    return dict(manifest)


def sanitize_interface_body(body: Mapping[str, Any]) -> dict[str, Any]:
    """Validate optional documentation fields on an interface definition fail-closed."""
    if not isinstance(body, Mapping):
        raise DocSanitizationError("interface body must be a mapping", field="interface", reason="invalid_type")
    iid = body.get("interface_id", "<interface>")
    top_doc = {k: body[k] for k in DOC_FIELD_KEYS if k in body}
    if top_doc:
        validate_doc(top_doc, require_title_purpose=False, context=f"interface({iid}).doc")
    nested_doc = body.get("doc")
    if nested_doc is not None:
        validate_doc(nested_doc, require_title_purpose=False, context=f"interface({iid}).doc")
    return dict(body)
