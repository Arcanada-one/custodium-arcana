"""Scoped read-only Collective Mailbox adapter, Gmail contract declarations, and MAIL-01 harness.

Implements the Collective Mailbox half of frozen C137 MAIL-01 (MAIL-01-1, MAIL-01-2, MAIL-01-4)
plus explicit Gmail provider-contract schema declarations ready for Gmail OAuth binding without
fabricating live Gmail execution (MAIL-01-3 remains ``NOT_MEASURED`` /
``BLOCKED_EXTERNAL_CREDENTIAL``):

- **MAIL-01-1 (Typed Bounded Contracts):**
  - Collective Mailbox operations: ``mail.mailbox.list``, ``mail.mailbox.unread``,
    ``mail.mailbox.get``, ``mail.mailbox.lookup``, ``mail.mailbox.attachment_read``.
  - Explicit provider semantics (``peek=True`` default and non-mutation enforcement,
    ``implicit_mark_read=False``, bounded ``limit``/``max_bytes``, principal- and query-bound
    opaque HMAC pagination cursors, scoped attachment artifact receipts).
  - Explicit Gmail provider-contract schemas (``mail.gmail.list``, ``mail.gmail.unread``,
    ``mail.gmail.get``, ``mail.gmail.lookup``, ``mail.gmail.attachment_read``) declaring
    ``gmail.readonly`` semantics (never clears ``UNREAD`` label), opaque ``nextPageToken``,
    ``resultSizeEstimate`` vs exact ``returned_count``, bounded ``max_bytes`` / 25 MiB cap, and
    per-principal OAuth2 binding with zero shared fallback.
- **MAIL-01-2 (Multi-Principal Scoped Access):**
  - Two distinct admitted personal principals exercise Collective Mailbox read/lookup through
    the served 3-tool Streamable HTTP MCP gateway (``custodium.search``, ``custodium.describe``,
    ``custodium.execute``) with ``AuthArcanaAuthPort`` + ``AuthBackedPolicy``, attributable
    scoped ``mailbox_identity``, and zero shared credential fallback.
- **MAIL-01-3 (Live Gmail OAuth):**
  - Explicitly ``NOT_MEASURED`` / ``BLOCKED_EXTERNAL_CREDENTIAL``. ``GmailUnboundAdapter`` fails
    closed with ``UNAVAILABLE`` and ``0`` backend reads.
- **MAIL-01-4 (Isolation, Non-Mutation, Fresh Data, Same-Method Parameter Reuse):**
  - Cross-principal, unauthorized-thread, cross-attachment, stolen-cursor, and out-of-scope
    collective attempts are refused (``AUTHZ_DENIED`` / ``NOT_FOUND``) with ``0`` backend reads.
  - Independent out-of-band before/after read-state snapshots prove ``peek=True`` leaves
    ``unread_count`` and per-message ``read_state`` byte-identical before and after every read
    (accompanied by a non-vacuity mutation control).
  - Live fresh-message injection and same-method parameter reuse across distinct parameter sets
    (both direct operations and an admitted reusable QuickJS program via ``mode="reuse"``) run
    end-to-end over served ``/mcp``.

CLI entrypoint:
    python -m custodium.adapters_mailbox --out /tmp/custodium-swarm-mail01/mail01-mailbox-receipt.json
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import copy
import hashlib
import hmac
import json
import os
import secrets as py_secrets
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from . import PROFILE, TOOL_NAMES, __version__
from .adapters import caller_binding
from .auth_arcana_port import AuthArcanaAuthPort
from .catalog import Catalog, now, signature
from .digest import digest
from .errors import (
    AUTHZ_DENIED,
    BUDGET_EXCEEDED,
    IDEMPOTENCY_CONFLICT,
    INVALID_ARGUMENTS,
    NOT_FOUND,
    UNAVAILABLE,
    UPSTREAM_ERROR,
    CustodiumError,
)
from .gateway import Gateway
from .ports import CallContext, FilePolicy, MemorySecrets
from .schemas import admit as admit_schema
from .server import create_app


# --------------------------------------------------------------------------- Constants

MAILBOX_ADAPTER_KIND = "mailbox"
GMAIL_ADAPTER_KIND = "gmail"

QUAL_RECEIPT_SCHEMA = "custodium.mail01-mailbox-qualification-receipt/1"
NOT_MEASURED = "NOT_MEASURED"
BLOCKED_EXTERNAL_CREDENTIAL = "BLOCKED_EXTERNAL_CREDENTIAL"

MAILBOX_READ_SCOPE = "mail.mailbox:read"
GMAIL_READONLY_OAUTH_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"

COLLECTIVE_MAILBOX_OPERATIONS: tuple[str, ...] = (
    "mail.mailbox.list",
    "mail.mailbox.unread",
    "mail.mailbox.get",
    "mail.mailbox.lookup",
    "mail.mailbox.attachment_read",
)

GMAIL_CONTRACT_OPERATIONS: tuple[str, ...] = (
    "mail.gmail.list",
    "mail.gmail.unread",
    "mail.gmail.get",
    "mail.gmail.lookup",
    "mail.gmail.attachment_read",
)

MAILBOX_ACTIONS: tuple[str, ...] = ("list", "unread", "get", "lookup", "attachment_read")

DEFAULT_LIMIT = 20
DEFAULT_MAX_LIMIT = 50
MAX_LIMIT_CEILING = 100

DEFAULT_MAX_BODY_BYTES = 65536
MAX_BODY_BYTES_CEILING = 262144

DEFAULT_MAX_ATTACHMENT_BYTES = 65536
MAX_ATTACHMENT_BYTES_CEILING = 1048576

GMAIL_MAX_RESULTS_CAP = 100
GMAIL_MAX_BODY_BYTES = 262144
GMAIL_MAX_READ_BYTES = 1048576
GMAIL_MAX_ATTACHMENT_BYTES = 26214400  # 25 MiB Gmail attachment ceiling

MAX_QUERY_LEN = 256
MAX_ID_LEN = 128

_UNIFORM_RESOURCE_DENIAL = "mailbox resource is not accessible"
_UNIFORM_SCOPE_DENIAL = "caller is not authorized for this mailbox scope"


# --------------------------------------------------------------------------- Helpers


def _sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _truncate_utf8(text: str, max_bytes: int) -> tuple[str, int, bool]:
    """Truncate ``text`` to at most ``max_bytes`` UTF-8 bytes on a valid codepoint boundary."""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text, len(raw), False
    cut = raw[:max_bytes]
    while cut:
        try:
            decoded = cut.decode("utf-8")
            return decoded, len(cut), True
        except UnicodeDecodeError:
            cut = cut[:-1]
    return "", 0, True


def _validate_positive_bound(value: Any, name: str, *, default: int, ceiling: int) -> int:
    if value is None:
        return min(default, ceiling)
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


def _validate_non_negative_int(value: Any, name: str, *, default: int = 0) -> int:
    if value is None:
        return default
    if type(value) is not int or value < 0:
        raise CustodiumError(INVALID_ARGUMENTS, f"{name} must be a non-negative integer")
    return value


def _enforce_peek_true(args: Mapping[str, Any]) -> bool:
    """Explicit non-mutation enforcement: peek defaults to True and False is always refused."""
    peek = args.get("peek", True)
    if peek is None:
        return True
    if peek is not True:
        raise CustodiumError(
            INVALID_ARGUMENTS,
            "non-mutating mailbox reads require peek=true; implicit or caller mark-read is refused",
            field="peek",
        )
    return True


def _actor_scopes(actor: Any) -> tuple[str, ...]:
    attrs = getattr(actor, "attributes", None)
    if not isinstance(attrs, Mapping):
        return ()
    scopes = attrs.get("_auth_scopes")
    if isinstance(scopes, (tuple, list)):
        return tuple(str(s) for s in scopes)
    return ()


def _actor_binding_epoch(actor: Any) -> int | None:
    attrs = getattr(actor, "attributes", None)
    if not isinstance(attrs, Mapping):
        return None
    ep = attrs.get("_auth_binding_epoch")
    return ep if type(ep) is int else None


# --------------------------------------------------------------------------- Provider Semantics & Schemas


def collective_mailbox_provider_semantics() -> dict[str, Any]:
    """Explicit provider semantics for Collective Mailbox read contracts (MAIL-01-1)."""
    return {
        "provider": "collective_mailbox",
        "auth_model": "per_principal_personal_binding",
        "shared_credential_fallback": False,
        "required_scope": MAILBOX_READ_SCOPE,
        "peek_default": True,
        "peek_required": True,
        "implicit_mark_read": False,
        "read_state_mutation": "none",
        "continuation_model": "opaque_hmac_principal_bound_cursor",
        "completeness_model": "exact_complete_boolean",
        "limits": {
            "max_limit_ceiling": MAX_LIMIT_CEILING,
            "max_body_bytes_ceiling": MAX_BODY_BYTES_CEILING,
            "max_attachment_bytes_ceiling": MAX_ATTACHMENT_BYTES_CEILING,
        },
        "isolation": {
            "principal_scoped": True,
            "collective_scoped": True,
            "thread_scoped": True,
            "attachment_scoped": True,
            "zero_backend_reads_on_refusal": True,
        },
    }


def gmail_provider_semantics() -> dict[str, Any]:
    """Explicit provider semantics for Gmail read contracts (MAIL-01-1).

    Declares exact provider-specific differences from Collective Mailbox without fabricating
    live Gmail API execution (MAIL-01-3 remains NOT_MEASURED / BLOCKED_EXTERNAL_CREDENTIAL).
    """
    return {
        "provider": "gmail",
        "auth_model": "per_principal_oauth2",
        "shared_credential_fallback": False,
        "required_oauth_scope": GMAIL_READONLY_OAUTH_SCOPE,
        "peek_semantics": "gmail_readonly_never_clears_UNREAD_label",
        "implicit_mark_read": False,
        "read_state_mutation": "none",
        "unread_filter_model": "labelIds_UNREAD",
        "continuation_model": "opaque_nextPageToken",
        "completeness_model": "next_page_token_is_none_with_result_size_estimate",
        "limits": {
            "max_results_cap": GMAIL_MAX_RESULTS_CAP,
            "max_body_bytes": GMAIL_MAX_BODY_BYTES,
            "max_read_bytes": GMAIL_MAX_READ_BYTES,
            "max_attachment_bytes_cap": GMAIL_MAX_ATTACHMENT_BYTES,
        },
        "live_execution_status": NOT_MEASURED,
        "credential_status": BLOCKED_EXTERNAL_CREDENTIAL,
    }


def _message_header_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "message_id",
            "thread_id",
            "collective",
            "owner_principal",
            "folder",
            "sender",
            "recipients",
            "subject",
            "created_at",
            "read_state",
            "attachment_count",
            "content_sha256",
            "revision",
        ],
        "properties": {
            "message_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
            "thread_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
            "collective": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
            "owner_principal": {"type": "string", "minLength": 1, "maxLength": 256},
            "folder": {"type": "string", "enum": ["inbox", "archive"]},
            "sender": {"type": "string", "minLength": 1, "maxLength": 256},
            "recipients": {
                "type": "array",
                "items": {"type": "string", "minLength": 1, "maxLength": 256},
            },
            "subject": {"type": "string", "maxLength": 512},
            "created_at": {"type": "string", "minLength": 1, "maxLength": 64},
            "read_state": {"type": "string", "enum": ["unread", "read"]},
            "attachment_count": {"type": "integer", "minimum": 0},
            "content_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            "revision": {"type": "integer", "minimum": 1},
        },
    }


def _attachment_meta_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "attachment_id",
            "filename",
            "mime_type",
            "size_bytes",
            "content_sha256",
            "readable",
        ],
        "properties": {
            "attachment_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
            "filename": {"type": "string", "minLength": 1, "maxLength": 256},
            "mime_type": {"type": "string", "minLength": 1, "maxLength": 128},
            "size_bytes": {"type": "integer", "minimum": 0},
            "content_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            "readable": {"type": "boolean"},
        },
    }


# --------------------------------------------------------------------------- Collective Mailbox Contract Schemas


def mailbox_list_input_schema(*, max_limit: int = DEFAULT_MAX_LIMIT) -> dict[str, Any]:
    return admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "collective": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "folder": {"type": "string", "enum": ["inbox", "archive", "all"], "default": "inbox"},
                "thread_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "sender": {"type": "string", "minLength": 1, "maxLength": 256},
                "unread_only": {"type": "boolean", "default": False},
                "peek": {"type": "boolean", "const": True, "default": True},
                "limit": {"type": "integer", "minimum": 1, "maximum": max_limit, "default": DEFAULT_LIMIT},
                "cursor": {"type": ["string", "null"], "maxLength": 512},
            },
        },
        "mail.mailbox.list input_schema",
    )


def mailbox_list_output_schema() -> dict[str, Any]:
    return admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "provider",
                "principal",
                "mailbox_identity",
                "collective",
                "folder",
                "peek",
                "implicit_mark_read",
                "items",
                "returned_count",
                "unread_count",
                "has_more",
                "next_cursor",
                "complete",
                "snapshot_digest",
            ],
            "properties": {
                "provider": {"type": "string", "const": "collective_mailbox"},
                "principal": {"type": "string", "minLength": 1},
                "mailbox_identity": {"type": "string", "minLength": 1},
                "collective": {"type": "string", "minLength": 1},
                "folder": {"type": "string", "enum": ["inbox", "archive", "all"]},
                "peek": {"type": "boolean", "const": True},
                "implicit_mark_read": {"type": "boolean", "const": False},
                "items": {"type": "array", "items": _message_header_schema()},
                "returned_count": {"type": "integer", "minimum": 0},
                "unread_count": {"type": "integer", "minimum": 0},
                "has_more": {"type": "boolean"},
                "next_cursor": {"type": ["string", "null"]},
                "complete": {"type": "boolean"},
                "snapshot_digest": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            },
        },
        "mail.mailbox.list output_schema",
    )


def mailbox_unread_input_schema(*, max_limit: int = DEFAULT_MAX_LIMIT) -> dict[str, Any]:
    return admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "collective": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "thread_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "peek": {"type": "boolean", "const": True, "default": True},
                "limit": {"type": "integer", "minimum": 1, "maximum": max_limit, "default": DEFAULT_LIMIT},
                "cursor": {"type": ["string", "null"], "maxLength": 512},
            },
        },
        "mail.mailbox.unread input_schema",
    )


def mailbox_unread_output_schema() -> dict[str, Any]:
    return admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "provider",
                "principal",
                "mailbox_identity",
                "collective",
                "peek",
                "implicit_mark_read",
                "unread_count",
                "remaining_unread",
                "items",
                "returned_count",
                "has_more",
                "next_cursor",
                "complete",
                "snapshot_digest",
            ],
            "properties": {
                "provider": {"type": "string", "const": "collective_mailbox"},
                "principal": {"type": "string", "minLength": 1},
                "mailbox_identity": {"type": "string", "minLength": 1},
                "collective": {"type": "string", "minLength": 1},
                "peek": {"type": "boolean", "const": True},
                "implicit_mark_read": {"type": "boolean", "const": False},
                "unread_count": {"type": "integer", "minimum": 0},
                "remaining_unread": {"type": "integer", "minimum": 0},
                "items": {"type": "array", "items": _message_header_schema()},
                "returned_count": {"type": "integer", "minimum": 0},
                "has_more": {"type": "boolean"},
                "next_cursor": {"type": ["string", "null"]},
                "complete": {"type": "boolean"},
                "snapshot_digest": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            },
        },
        "mail.mailbox.unread output_schema",
    )


def mailbox_get_input_schema(*, max_bytes: int = DEFAULT_MAX_BODY_BYTES) -> dict[str, Any]:
    return admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["message_id"],
            "properties": {
                "message_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "collective": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "peek": {"type": "boolean", "const": True, "default": True},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": max_bytes, "default": max_bytes},
                "include_attachments_metadata": {"type": "boolean", "default": True},
            },
        },
        "mail.mailbox.get input_schema",
    )


def mailbox_get_output_schema() -> dict[str, Any]:
    return admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "provider",
                "principal",
                "mailbox_identity",
                "collective",
                "message_id",
                "thread_id",
                "in_reply_to",
                "owner_principal",
                "folder",
                "sender",
                "recipients",
                "subject",
                "body",
                "body_bytes",
                "total_body_bytes",
                "truncated",
                "body_sha256",
                "returned_sha256",
                "created_at",
                "read_state",
                "peek",
                "implicit_mark_read",
                "attachments",
                "revision",
                "snapshot_digest",
            ],
            "properties": {
                "provider": {"type": "string", "const": "collective_mailbox"},
                "principal": {"type": "string", "minLength": 1},
                "mailbox_identity": {"type": "string", "minLength": 1},
                "collective": {"type": "string", "minLength": 1},
                "message_id": {"type": "string", "minLength": 1},
                "thread_id": {"type": "string", "minLength": 1},
                "in_reply_to": {"type": ["string", "null"]},
                "owner_principal": {"type": "string", "minLength": 1},
                "folder": {"type": "string", "enum": ["inbox", "archive"]},
                "sender": {"type": "string", "minLength": 1},
                "recipients": {"type": "array", "items": {"type": "string"}},
                "subject": {"type": "string"},
                "body": {"type": "string"},
                "body_bytes": {"type": "integer", "minimum": 0},
                "total_body_bytes": {"type": "integer", "minimum": 0},
                "truncated": {"type": "boolean"},
                "body_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "returned_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "created_at": {"type": "string", "minLength": 1},
                "read_state": {"type": "string", "enum": ["unread", "read"]},
                "peek": {"type": "boolean", "const": True},
                "implicit_mark_read": {"type": "boolean", "const": False},
                "attachments": {"type": "array", "items": _attachment_meta_schema()},
                "revision": {"type": "integer", "minimum": 1},
                "snapshot_digest": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            },
        },
        "mail.mailbox.get output_schema",
    )


def mailbox_lookup_input_schema(*, max_limit: int = DEFAULT_MAX_LIMIT) -> dict[str, Any]:
    return admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "collective": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "query": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY_LEN},
                "thread_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "sender": {"type": "string", "minLength": 1, "maxLength": 256},
                "subject_contains": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY_LEN},
                "folder": {"type": "string", "enum": ["inbox", "archive", "all"], "default": "all"},
                "unread_only": {"type": "boolean", "default": False},
                "peek": {"type": "boolean", "const": True, "default": True},
                "limit": {"type": "integer", "minimum": 1, "maximum": max_limit, "default": DEFAULT_LIMIT},
                "cursor": {"type": ["string", "null"], "maxLength": 512},
            },
        },
        "mail.mailbox.lookup input_schema",
    )


def mailbox_lookup_output_schema() -> dict[str, Any]:
    return admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "provider",
                "principal",
                "mailbox_identity",
                "collective",
                "peek",
                "implicit_mark_read",
                "query_fingerprint",
                "items",
                "matched_total",
                "returned_count",
                "has_more",
                "next_cursor",
                "complete",
                "snapshot_digest",
            ],
            "properties": {
                "provider": {"type": "string", "const": "collective_mailbox"},
                "principal": {"type": "string", "minLength": 1},
                "mailbox_identity": {"type": "string", "minLength": 1},
                "collective": {"type": "string", "minLength": 1},
                "peek": {"type": "boolean", "const": True},
                "implicit_mark_read": {"type": "boolean", "const": False},
                "query_fingerprint": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "items": {"type": "array", "items": _message_header_schema()},
                "matched_total": {"type": "integer", "minimum": 0},
                "returned_count": {"type": "integer", "minimum": 0},
                "has_more": {"type": "boolean"},
                "next_cursor": {"type": ["string", "null"]},
                "complete": {"type": "boolean"},
                "snapshot_digest": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            },
        },
        "mail.mailbox.lookup output_schema",
    )


def mailbox_attachment_read_input_schema(*, max_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES) -> dict[str, Any]:
    return admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["message_id", "attachment_id"],
            "properties": {
                "message_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "attachment_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "collective": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "peek": {"type": "boolean", "const": True, "default": True},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": max_bytes, "default": max_bytes},
            },
        },
        "mail.mailbox.attachment_read input_schema",
    )


def mailbox_attachment_read_output_schema() -> dict[str, Any]:
    return admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "provider",
                "principal",
                "mailbox_identity",
                "collective",
                "message_id",
                "thread_id",
                "attachment_id",
                "filename",
                "mime_type",
                "total_bytes",
                "offset",
                "returned_bytes",
                "truncated",
                "has_more",
                "next_offset",
                "content_b64",
                "slice_sha256",
                "artifact_sha256",
                "peek",
                "implicit_mark_read",
                "read_state",
                "artifact_receipt",
                "snapshot_digest",
            ],
            "properties": {
                "provider": {"type": "string", "const": "collective_mailbox"},
                "principal": {"type": "string", "minLength": 1},
                "mailbox_identity": {"type": "string", "minLength": 1},
                "collective": {"type": "string", "minLength": 1},
                "message_id": {"type": "string", "minLength": 1},
                "thread_id": {"type": "string", "minLength": 1},
                "attachment_id": {"type": "string", "minLength": 1},
                "filename": {"type": "string", "minLength": 1},
                "mime_type": {"type": "string", "minLength": 1},
                "total_bytes": {"type": "integer", "minimum": 0},
                "offset": {"type": "integer", "minimum": 0},
                "returned_bytes": {"type": "integer", "minimum": 0},
                "truncated": {"type": "boolean"},
                "has_more": {"type": "boolean"},
                "next_offset": {"type": ["integer", "null"], "minimum": 0},
                "content_b64": {"type": "string"},
                "slice_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "artifact_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "peek": {"type": "boolean", "const": True},
                "implicit_mark_read": {"type": "boolean", "const": False},
                "read_state": {"type": "string", "enum": ["unread", "read"]},
                "artifact_receipt": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "artifact_id",
                        "principal",
                        "collective",
                        "message_id",
                        "attachment_id",
                        "sha256",
                        "size_bytes",
                        "read_only",
                    ],
                    "properties": {
                        "artifact_id": {"type": "string", "minLength": 1},
                        "principal": {"type": "string", "minLength": 1},
                        "collective": {"type": "string", "minLength": 1},
                        "message_id": {"type": "string", "minLength": 1},
                        "attachment_id": {"type": "string", "minLength": 1},
                        "sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                        "size_bytes": {"type": "integer", "minimum": 0},
                        "read_only": {"type": "boolean", "const": True},
                    },
                },
                "snapshot_digest": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            },
        },
        "mail.mailbox.attachment_read output_schema",
    )


# --------------------------------------------------------------------------- Explicit Gmail Contract Schemas (MAIL-01-1)


def _gmail_message_ref_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["id", "thread_id", "label_ids", "snippet", "internal_date_ms", "is_unread"],
        "properties": {
            "id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
            "thread_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
            "label_ids": {"type": "array", "items": {"type": "string", "minLength": 1}},
            "snippet": {"type": "string", "maxLength": 1024},
            "internal_date_ms": {"type": "integer", "minimum": 0},
            "is_unread": {"type": "boolean"},
        },
    }


def gmail_list_contract(*, callers: Mapping[str, dict[str, Any]], version: str = "1") -> dict[str, Any]:
    """Explicit Gmail ``mail.gmail.list`` contract declaration ready for per-principal OAuth2 binding."""
    input_schema = admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "q": {"type": "string", "maxLength": MAX_QUERY_LEN},
                "label_ids": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1, "maxLength": 64},
                    "maxItems": 16,
                },
                "include_spam_trash": {"type": "boolean", "default": False},
                "max_results": {"type": "integer", "minimum": 1, "maximum": GMAIL_MAX_RESULTS_CAP, "default": 20},
                "page_token": {"type": ["string", "null"], "maxLength": 512},
            },
        },
        "mail.gmail.list input_schema",
    )
    output_schema = admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "provider",
                "principal",
                "account_email",
                "oauth_scope",
                "implicit_mark_read",
                "messages",
                "returned_count",
                "result_size_estimate",
                "next_page_token",
                "complete",
            ],
            "properties": {
                "provider": {"type": "string", "const": "gmail"},
                "principal": {"type": "string", "minLength": 1},
                "account_email": {"type": "string", "minLength": 3},
                "oauth_scope": {"type": "string", "const": GMAIL_READONLY_OAUTH_SCOPE},
                "implicit_mark_read": {"type": "boolean", "const": False},
                "messages": {"type": "array", "items": _gmail_message_ref_schema()},
                "returned_count": {"type": "integer", "minimum": 0},
                "result_size_estimate": {"type": "integer", "minimum": 0},
                "next_page_token": {"type": ["string", "null"]},
                "complete": {"type": "boolean"},
            },
        },
        "mail.gmail.list output_schema",
    )
    return {
        "operation_id": "mail.gmail.list",
        "version": version,
        "doc": {
            "title": "Gmail bounded message list",
            "purpose": "List Gmail messages for the authenticated principal with gmail.readonly (no UNREAD mutation)",
            "description": (
                "Provider-specific Gmail list contract using users.messages.list with opaque nextPageToken, "
                "resultSizeEstimate vs returned_count, and gmail.readonly non-mutating semantics."
            ),
            "tags": ["mail", "gmail", "list", "readonly"],
            "use_cases": ["list gmail messages with bounded pagination"],
            "provider_semantics": gmail_provider_semantics(),
        },
        "exec": {
            "implements": "mail.gmail.list/1",
            "direct_call": True,
            "risk_class": "read",
            "idempotency": "read_only",
            "data_class": "personal",
            "input_schema": input_schema,
            "output_schema": output_schema,
            "adapter": {
                "kind": GMAIL_ADAPTER_KIND,
                "config": {
                    "action": "list",
                    "provider": "gmail",
                    "required_oauth_scope": GMAIL_READONLY_OAUTH_SCOPE,
                    "max_results_cap": GMAIL_MAX_RESULTS_CAP,
                    "implicit_mark_read": False,
                    "auth": {
                        "identity_field": "account_email",
                        "callers": copy.deepcopy(dict(callers)),
                    },
                },
            },
        },
    }


def gmail_unread_contract(*, callers: Mapping[str, dict[str, Any]], version: str = "1") -> dict[str, Any]:
    """Explicit Gmail ``mail.gmail.unread`` contract declaration (fixed UNREAD label filter)."""
    input_schema = admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "q": {"type": "string", "maxLength": MAX_QUERY_LEN},
                "max_results": {"type": "integer", "minimum": 1, "maximum": GMAIL_MAX_RESULTS_CAP, "default": 20},
                "page_token": {"type": ["string", "null"], "maxLength": 512},
            },
        },
        "mail.gmail.unread input_schema",
    )
    output_schema = admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "provider",
                "principal",
                "account_email",
                "oauth_scope",
                "fixed_label_filter",
                "implicit_mark_read",
                "unread_label_preserved",
                "messages",
                "returned_count",
                "result_size_estimate",
                "next_page_token",
                "complete",
            ],
            "properties": {
                "provider": {"type": "string", "const": "gmail"},
                "principal": {"type": "string", "minLength": 1},
                "account_email": {"type": "string", "minLength": 3},
                "oauth_scope": {"type": "string", "const": GMAIL_READONLY_OAUTH_SCOPE},
                "fixed_label_filter": {"type": "string", "const": "UNREAD"},
                "implicit_mark_read": {"type": "boolean", "const": False},
                "unread_label_preserved": {"type": "boolean", "const": True},
                "messages": {"type": "array", "items": _gmail_message_ref_schema()},
                "returned_count": {"type": "integer", "minimum": 0},
                "result_size_estimate": {"type": "integer", "minimum": 0},
                "next_page_token": {"type": ["string", "null"]},
                "complete": {"type": "boolean"},
            },
        },
        "mail.gmail.unread output_schema",
    )
    return {
        "operation_id": "mail.gmail.unread",
        "version": version,
        "doc": {
            "title": "Gmail bounded unread message list",
            "purpose": "List Gmail UNREAD messages without clearing the UNREAD label",
            "description": (
                "Provider-specific Gmail unread contract filtering by fixed labelIds=['UNREAD'] "
                "under gmail.readonly scope with opaque nextPageToken continuation."
            ),
            "tags": ["mail", "gmail", "unread", "readonly"],
            "use_cases": ["list unread gmail messages without mutating UNREAD label"],
            "provider_semantics": gmail_provider_semantics(),
        },
        "exec": {
            "implements": "mail.gmail.unread/1",
            "direct_call": True,
            "risk_class": "read",
            "idempotency": "read_only",
            "data_class": "personal",
            "input_schema": input_schema,
            "output_schema": output_schema,
            "adapter": {
                "kind": GMAIL_ADAPTER_KIND,
                "config": {
                    "action": "unread",
                    "provider": "gmail",
                    "fixed_label_ids": ["UNREAD"],
                    "required_oauth_scope": GMAIL_READONLY_OAUTH_SCOPE,
                    "max_results_cap": GMAIL_MAX_RESULTS_CAP,
                    "implicit_mark_read": False,
                    "auth": {
                        "identity_field": "account_email",
                        "callers": copy.deepcopy(dict(callers)),
                    },
                },
            },
        },
    }


def gmail_get_contract(*, callers: Mapping[str, dict[str, Any]], version: str = "1") -> dict[str, Any]:
    """Explicit Gmail ``mail.gmail.get`` contract declaration (bounded format/max_bytes)."""
    input_schema = admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["message_id"],
            "properties": {
                "message_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "format": {"type": "string", "enum": ["minimal", "metadata", "full"], "default": "metadata"},
                "metadata_headers": {
                    "type": "array",
                    "items": {"type": "string", "minLength": 1, "maxLength": 64},
                    "maxItems": 16,
                },
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": GMAIL_MAX_BODY_BYTES, "default": 65536},
            },
        },
        "mail.gmail.get input_schema",
    )
    output_schema = admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "provider",
                "principal",
                "account_email",
                "oauth_scope",
                "message_id",
                "thread_id",
                "history_id",
                "label_ids",
                "is_unread",
                "implicit_mark_read",
                "unread_label_preserved",
                "headers",
                "body_text",
                "body_bytes",
                "truncated",
                "body_sha256",
                "attachments",
            ],
            "properties": {
                "provider": {"type": "string", "const": "gmail"},
                "principal": {"type": "string", "minLength": 1},
                "account_email": {"type": "string", "minLength": 3},
                "oauth_scope": {"type": "string", "const": GMAIL_READONLY_OAUTH_SCOPE},
                "message_id": {"type": "string", "minLength": 1},
                "thread_id": {"type": "string", "minLength": 1},
                "history_id": {"type": "string", "minLength": 1},
                "label_ids": {"type": "array", "items": {"type": "string"}},
                "is_unread": {"type": "boolean"},
                "implicit_mark_read": {"type": "boolean", "const": False},
                "unread_label_preserved": {"type": "boolean", "const": True},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body_text": {"type": "string"},
                "body_bytes": {"type": "integer", "minimum": 0},
                "truncated": {"type": "boolean"},
                "body_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "attachments": {"type": "array", "items": _attachment_meta_schema()},
            },
        },
        "mail.gmail.get output_schema",
    )
    return {
        "operation_id": "mail.gmail.get",
        "version": version,
        "doc": {
            "title": "Gmail bounded message get",
            "purpose": "Fetch one Gmail message by ID with bounded bytes and zero UNREAD label mutation",
            "description": (
                "Provider-specific Gmail users.messages.get contract with explicit format selection, "
                "max_bytes bound, attachment metadata inventory, and gmail.readonly non-mutation."
            ),
            "tags": ["mail", "gmail", "get", "readonly"],
            "use_cases": ["read a single gmail message without marking read"],
            "provider_semantics": gmail_provider_semantics(),
        },
        "exec": {
            "implements": "mail.gmail.get/1",
            "direct_call": True,
            "risk_class": "read",
            "idempotency": "read_only",
            "data_class": "personal",
            "input_schema": input_schema,
            "output_schema": output_schema,
            "adapter": {
                "kind": GMAIL_ADAPTER_KIND,
                "config": {
                    "action": "get",
                    "provider": "gmail",
                    "required_oauth_scope": GMAIL_READONLY_OAUTH_SCOPE,
                    "max_bytes": GMAIL_MAX_BODY_BYTES,
                    "implicit_mark_read": False,
                    "auth": {
                        "identity_field": "account_email",
                        "callers": copy.deepcopy(dict(callers)),
                    },
                },
            },
        },
    }


def gmail_lookup_contract(*, callers: Mapping[str, dict[str, Any]], version: str = "1") -> dict[str, Any]:
    """Explicit Gmail ``mail.gmail.lookup`` contract declaration (bounded search query)."""
    input_schema = admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "query": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY_LEN},
                "thread_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "from_address": {"type": "string", "minLength": 1, "maxLength": 256},
                "subject": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY_LEN},
                "max_results": {"type": "integer", "minimum": 1, "maximum": GMAIL_MAX_RESULTS_CAP, "default": 20},
                "page_token": {"type": ["string", "null"], "maxLength": 512},
            },
        },
        "mail.gmail.lookup input_schema",
    )
    output_schema = admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "provider",
                "principal",
                "account_email",
                "oauth_scope",
                "implicit_mark_read",
                "query_fingerprint",
                "messages",
                "returned_count",
                "result_size_estimate",
                "next_page_token",
                "complete",
            ],
            "properties": {
                "provider": {"type": "string", "const": "gmail"},
                "principal": {"type": "string", "minLength": 1},
                "account_email": {"type": "string", "minLength": 3},
                "oauth_scope": {"type": "string", "const": GMAIL_READONLY_OAUTH_SCOPE},
                "implicit_mark_read": {"type": "boolean", "const": False},
                "query_fingerprint": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "messages": {"type": "array", "items": _gmail_message_ref_schema()},
                "returned_count": {"type": "integer", "minimum": 0},
                "result_size_estimate": {"type": "integer", "minimum": 0},
                "next_page_token": {"type": ["string", "null"]},
                "complete": {"type": "boolean"},
            },
        },
        "mail.gmail.lookup output_schema",
    )
    return {
        "operation_id": "mail.gmail.lookup",
        "version": version,
        "doc": {
            "title": "Gmail bounded message lookup",
            "purpose": "Search Gmail messages for the authenticated principal with bounded results and nextPageToken",
            "description": (
                "Provider-specific Gmail lookup contract compiling typed search parameters into a "
                "bounded users.messages.list query under gmail.readonly without implicit mark-read."
            ),
            "tags": ["mail", "gmail", "lookup", "search", "readonly"],
            "use_cases": ["lookup gmail messages by thread, sender, or query"],
            "provider_semantics": gmail_provider_semantics(),
        },
        "exec": {
            "implements": "mail.gmail.lookup/1",
            "direct_call": True,
            "risk_class": "read",
            "idempotency": "read_only",
            "data_class": "personal",
            "input_schema": input_schema,
            "output_schema": output_schema,
            "adapter": {
                "kind": GMAIL_ADAPTER_KIND,
                "config": {
                    "action": "lookup",
                    "provider": "gmail",
                    "required_oauth_scope": GMAIL_READONLY_OAUTH_SCOPE,
                    "max_results_cap": GMAIL_MAX_RESULTS_CAP,
                    "implicit_mark_read": False,
                    "auth": {
                        "identity_field": "account_email",
                        "callers": copy.deepcopy(dict(callers)),
                    },
                },
            },
        },
    }


def gmail_attachment_read_contract(*, callers: Mapping[str, dict[str, Any]], version: str = "1") -> dict[str, Any]:
    """Explicit Gmail ``mail.gmail.attachment_read`` contract declaration (scoped artifact receipt)."""
    input_schema = admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["message_id", "attachment_id"],
            "properties": {
                "message_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "attachment_id": {"type": "string", "minLength": 1, "maxLength": 256},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": GMAIL_MAX_READ_BYTES, "default": 65536},
            },
        },
        "mail.gmail.attachment_read input_schema",
    )
    output_schema = admit_schema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "provider",
                "principal",
                "account_email",
                "oauth_scope",
                "message_id",
                "attachment_id",
                "filename",
                "mime_type",
                "total_bytes",
                "offset",
                "returned_bytes",
                "truncated",
                "has_more",
                "next_offset",
                "content_b64",
                "slice_sha256",
                "artifact_sha256",
                "implicit_mark_read",
                "artifact_receipt",
            ],
            "properties": {
                "provider": {"type": "string", "const": "gmail"},
                "principal": {"type": "string", "minLength": 1},
                "account_email": {"type": "string", "minLength": 3},
                "oauth_scope": {"type": "string", "const": GMAIL_READONLY_OAUTH_SCOPE},
                "message_id": {"type": "string", "minLength": 1},
                "attachment_id": {"type": "string", "minLength": 1},
                "filename": {"type": "string", "minLength": 1},
                "mime_type": {"type": "string", "minLength": 1},
                "total_bytes": {"type": "integer", "minimum": 0},
                "offset": {"type": "integer", "minimum": 0},
                "returned_bytes": {"type": "integer", "minimum": 0},
                "truncated": {"type": "boolean"},
                "has_more": {"type": "boolean"},
                "next_offset": {"type": ["integer", "null"], "minimum": 0},
                "content_b64": {"type": "string"},
                "slice_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "artifact_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                "implicit_mark_read": {"type": "boolean", "const": False},
                "artifact_receipt": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "artifact_id",
                        "principal",
                        "account_email",
                        "message_id",
                        "attachment_id",
                        "sha256",
                        "size_bytes",
                        "read_only",
                    ],
                    "properties": {
                        "artifact_id": {"type": "string", "minLength": 1},
                        "principal": {"type": "string", "minLength": 1},
                        "account_email": {"type": "string", "minLength": 3},
                        "message_id": {"type": "string", "minLength": 1},
                        "attachment_id": {"type": "string", "minLength": 1},
                        "sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                        "size_bytes": {"type": "integer", "minimum": 0},
                        "read_only": {"type": "boolean", "const": True},
                    },
                },
            },
        },
        "mail.gmail.attachment_read output_schema",
    )
    return {
        "operation_id": "mail.gmail.attachment_read",
        "version": version,
        "doc": {
            "title": "Gmail bounded attachment read",
            "purpose": "Read a permitted Gmail attachment slice with scoped artifact receipt and 25 MiB cap",
            "description": (
                "Provider-specific Gmail users.messages.attachments.get contract returning bounded "
                "slices, SHA-256 digests, and a scoped artifact receipt without mutating message labels."
            ),
            "tags": ["mail", "gmail", "attachment", "artifact", "readonly"],
            "use_cases": ["read a gmail attachment slice with digest and scoped artifact receipt"],
            "provider_semantics": gmail_provider_semantics(),
        },
        "exec": {
            "implements": "mail.gmail.attachment_read/1",
            "direct_call": True,
            "risk_class": "read",
            "idempotency": "read_only",
            "data_class": "personal",
            "input_schema": input_schema,
            "output_schema": output_schema,
            "adapter": {
                "kind": GMAIL_ADAPTER_KIND,
                "config": {
                    "action": "attachment_read",
                    "provider": "gmail",
                    "required_oauth_scope": GMAIL_READONLY_OAUTH_SCOPE,
                    "max_bytes": GMAIL_MAX_READ_BYTES,
                    "max_attachment_bytes_cap": GMAIL_MAX_ATTACHMENT_BYTES,
                    "implicit_mark_read": False,
                    "auth": {
                        "identity_field": "account_email",
                        "callers": copy.deepcopy(dict(callers)),
                    },
                },
            },
        },
    }


def build_gmail_project_card(
    *,
    project_id: str = "gmail-personal",
    namespace: str = "arcana",
    callers: Mapping[str, dict[str, Any]],
    version: str = "1",
) -> dict[str, Any]:
    """Build a registerable Custodium project card declaring all 5 typed Gmail contracts."""
    return {
        "project_id": project_id,
        "namespace": namespace,
        "title": "Gmail Personal Mail Contracts (OAuth2 Read-Only)",
        "description": (
            "Typed bounded Gmail read contracts ready for per-principal OAuth2 binding; "
            "live Gmail execution remains NOT_MEASURED / BLOCKED_EXTERNAL_CREDENTIAL until provisioned."
        ),
        "operations": [
            gmail_list_contract(callers=callers, version=version),
            gmail_unread_contract(callers=callers, version=version),
            gmail_get_contract(callers=callers, version=version),
            gmail_lookup_contract(callers=callers, version=version),
            gmail_attachment_read_contract(callers=callers, version=version),
        ],
    }


def build_mailbox_project_card(
    *,
    project_id: str = "collective-mailbox",
    namespace: str = "arcana",
    callers: Mapping[str, dict[str, Any]],
    version: str = "1",
    max_limit: int = DEFAULT_MAX_LIMIT,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
    required_scope: str | None = MAILBOX_READ_SCOPE,
) -> dict[str, Any]:
    """Build a registerable Custodium project card declaring all 5 Collective Mailbox read contracts."""
    sem = collective_mailbox_provider_semantics()
    auth_block = {
        "identity_field": "mailbox_identity",
        "callers": copy.deepcopy(dict(callers)),
    }

    def _op(
        op_id: str,
        action: str,
        title: str,
        purpose: str,
        description: str,
        tags: list[str],
        use_cases: list[str],
        in_schema: dict[str, Any],
        out_schema: dict[str, Any],
        extra_cfg: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cfg: dict[str, Any] = {
            "action": action,
            "provider": "collective_mailbox",
            "peek_default": True,
            "implicit_mark_read": False,
            "required_scope": required_scope,
            "auth": copy.deepcopy(auth_block),
        }
        if extra_cfg:
            cfg.update(extra_cfg)
        return {
            "operation_id": op_id,
            "version": version,
            "doc": {
                "title": title,
                "purpose": purpose,
                "description": description,
                "tags": tags,
                "use_cases": use_cases,
                "provider_semantics": sem,
            },
            "exec": {
                "implements": f"{op_id}/1",
                "direct_call": True,
                "risk_class": "read",
                "idempotency": "read_only",
                "data_class": "personal",
                "input_schema": in_schema,
                "output_schema": out_schema,
                "adapter": {
                    "kind": MAILBOX_ADAPTER_KIND,
                    "config": cfg,
                },
            },
        }

    return {
        "project_id": project_id,
        "namespace": namespace,
        "title": "Collective Mailbox (Scoped Non-Mutating Read)",
        "description": (
            "Typed bounded Collective Mailbox list, unread, get, lookup, and attachment_read contracts "
            "with per-principal scoping, opaque cursors, and peek=true non-mutation enforcement."
        ),
        "operations": [
            _op(
                "mail.mailbox.list",
                "list",
                "Collective Mailbox bounded list",
                "List messages in the caller's authorized collective mailbox with peek=true non-mutation",
                "Bounded paginated listing of caller-scoped mailbox messages; never mutates read_state.",
                ["mail", "mailbox", "collective", "list", "peek"],
                ["list collective mailbox messages with opaque pagination"],
                mailbox_list_input_schema(max_limit=max_limit),
                mailbox_list_output_schema(),
                {"max_limit": max_limit},
            ),
            _op(
                "mail.mailbox.unread",
                "unread",
                "Collective Mailbox bounded unread peek",
                "Peek unread messages and exact unread_count without marking any message read",
                "Bounded non-mutating unread peek (peek=true required) scoped to the verified caller.",
                ["mail", "mailbox", "collective", "unread", "peek"],
                ["peek unread collective mailbox messages without marking read"],
                mailbox_unread_input_schema(max_limit=max_limit),
                mailbox_unread_output_schema(),
                {"max_limit": max_limit},
            ),
            _op(
                "mail.mailbox.get",
                "get",
                "Collective Mailbox bounded message get",
                "Read a single authorized message with UTF-8 max_bytes bound and peek=true non-mutation",
                "Fetches one message owned by the verified caller without altering its read_state.",
                ["mail", "mailbox", "collective", "get", "peek"],
                ["read a single collective mailbox message with peek=true"],
                mailbox_get_input_schema(max_bytes=max_body_bytes),
                mailbox_get_output_schema(),
                {"max_bytes": max_body_bytes},
            ),
            _op(
                "mail.mailbox.lookup",
                "lookup",
                "Collective Mailbox bounded lookup",
                "Lookup caller-owned messages by query, thread_id, sender, or subject with peek=true",
                "Bounded principal- and thread-scoped lookup with opaque continuation cursor.",
                ["mail", "mailbox", "collective", "lookup", "search", "peek"],
                ["lookup messages in collective mailbox by thread or query"],
                mailbox_lookup_input_schema(max_limit=max_limit),
                mailbox_lookup_output_schema(),
                {"max_limit": max_limit},
            ),
            _op(
                "mail.mailbox.attachment_read",
                "attachment_read",
                "Collective Mailbox bounded attachment read",
                "Read a bounded slice of a permitted attachment with scoped artifact receipt and peek=true",
                "Reads attachment bytes in bounded chunks with SHA-256 digests and zero read-state mutation.",
                ["mail", "mailbox", "collective", "attachment", "artifact", "peek"],
                ["read a bounded attachment slice with scoped artifact receipt"],
                mailbox_attachment_read_input_schema(max_bytes=max_attachment_bytes),
                mailbox_attachment_read_output_schema(),
                {"max_bytes": max_attachment_bytes},
            ),
        ],
    }


def register_mailbox_interfaces(catalog: Catalog, card: Mapping[str, Any]) -> list[str]:
    """Publish interface signatures for every operation in a mailbox or gmail project card."""
    published: list[str] = []
    for op in card["operations"]:
        ex = op["exec"]
        iid = ex.get("implements")
        if iid:
            catalog.register_interface(
                {
                    "interface_id": iid,
                    "title": op["doc"]["title"],
                    "purpose": op["doc"]["purpose"],
                    "input_schema": ex["input_schema"],
                    "output_schema": ex["output_schema"],
                    "risk_class": ex["risk_class"],
                    "idempotency": ex["idempotency"],
                }
            )
            published.append(iid)
    return published


# --------------------------------------------------------------------------- Reusable QuickJS Program (MAIL-01-4)

MAILBOX_LOOKUP_REUSE_PROGRAM_ID = "mail.mailbox.lookup_summary"

MAILBOX_LOOKUP_REUSE_SOURCE = """
function step(input, state) {
  if (state.round === 0) {
    var callArgs = {
      folder: input.folder || "all",
      limit: input.limit || 10,
      peek: true
    };
    if (input.collective) { callArgs.collective = input.collective; }
    if (input.query) { callArgs.query = input.query; }
    if (input.thread_id) { callArgs.thread_id = input.thread_id; }
    if (input.sender) { callArgs.sender = input.sender; }
    if (input.subject_contains) { callArgs.subject_contains = input.subject_contains; }
    return {
      calls: [{
        interface: "mail.mailbox.lookup/1",
        project_id: input.project_id,
        args: callArgs
      }],
      memo: { project_id: input.project_id }
    };
  }
  var res = state.results[0];
  var ids = [];
  var subjects = [];
  for (var i = 0; i < res.items.length; i++) {
    ids.push(res.items[i].message_id);
    subjects.push(res.items[i].subject);
  }
  return {
    result: {
      provider: res.provider,
      principal: res.principal,
      mailbox_identity: res.mailbox_identity,
      collective: res.collective,
      peek: res.peek,
      implicit_mark_read: res.implicit_mark_read,
      message_ids: ids,
      subjects: subjects,
      matched_total: res.matched_total,
      complete: res.complete,
      snapshot_digest: res.snapshot_digest
    }
  };
}
""".strip()


def register_mailbox_reuse_program(
    catalog: Catalog,
    *,
    project_id: str = "collective-mailbox",
    revision: str = "1",
) -> dict[str, Any]:
    """Register an admitted reusable QuickJS program over ``mail.mailbox.lookup/1``."""
    lookup_op = catalog.operation(project_id, "mail.mailbox.lookup")
    if lookup_op is None:
        raise CustodiumError(NOT_FOUND, f"operation {project_id}:mail.mailbox.lookup must be registered first")
    lookup_sig_digest = digest(signature(lookup_op["exec"]))
    manifest = {
        "program_id": MAILBOX_LOOKUP_REUSE_PROGRAM_ID,
        "revision": revision,
        "title": "Mailbox Lookup Summary (Reusable)",
        "purpose": "Reusable parameterized mailbox lookup returning bounded IDs, subjects, and non-mutation metadata",
        "description": "Demonstrates same-method parameter reuse over mail.mailbox.lookup/1 with peek=true.",
        "tags": ["mail", "mailbox", "lookup", "reuse", "peek"],
        "use_cases": ["reuse one admitted lookup program across distinct thread or query parameter sets"],
        "requires": ["mail.mailbox.lookup/1"],
        "interface_signatures": {"mail.mailbox.lookup/1": lookup_sig_digest},
        "max_risk_class": "read",
        "limits": {
            "max_calls": 4,
            "wall_time_ms": 4000,
            "memory_mib": 64,
            "max_output_bytes": 65536,
        },
        "input_schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["project_id"],
            "properties": {
                "project_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "collective": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "query": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY_LEN},
                "thread_id": {"type": "string", "minLength": 1, "maxLength": MAX_ID_LEN},
                "sender": {"type": "string", "minLength": 1, "maxLength": 256},
                "subject_contains": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY_LEN},
                "folder": {"type": "string", "enum": ["inbox", "archive", "all"], "default": "all"},
                "limit": {"type": "integer", "minimum": 1, "maximum": DEFAULT_MAX_LIMIT, "default": 10},
            },
        },
        "output_schema": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "provider",
                "principal",
                "mailbox_identity",
                "collective",
                "peek",
                "implicit_mark_read",
                "message_ids",
                "subjects",
                "matched_total",
                "complete",
                "snapshot_digest",
            ],
            "properties": {
                "provider": {"type": "string", "const": "collective_mailbox"},
                "principal": {"type": "string", "minLength": 1},
                "mailbox_identity": {"type": "string", "minLength": 1},
                "collective": {"type": "string", "minLength": 1},
                "peek": {"type": "boolean", "const": True},
                "implicit_mark_read": {"type": "boolean", "const": False},
                "message_ids": {"type": "array", "items": {"type": "string"}},
                "subjects": {"type": "array", "items": {"type": "string"}},
                "matched_total": {"type": "integer", "minimum": 0},
                "complete": {"type": "boolean"},
                "snapshot_digest": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            },
        },
    }
    return catalog.register_program(manifest, MAILBOX_LOOKUP_REUSE_SOURCE)


# --------------------------------------------------------------------------- Data Model & Store


@dataclass(frozen=True)
class MailboxAttachment:
    """Immutable attachment record belonging to one Collective Mailbox message."""

    attachment_id: str
    filename: str
    mime_type: str
    content: bytes
    readable: bool = True

    @property
    def size_bytes(self) -> int:
        return len(self.content)

    @property
    def content_sha256(self) -> str:
        return _sha256_prefixed(self.content)

    def metadata(self) -> dict[str, Any]:
        return {
            "attachment_id": self.attachment_id,
            "filename": self.filename,
            "mime_type": self.mime_type,
            "size_bytes": self.size_bytes,
            "content_sha256": self.content_sha256,
            "readable": self.readable,
        }


@dataclass
class MailboxMessage:
    """One Collective Mailbox message owned by a single principal inside a collective."""

    message_id: str
    thread_id: str
    collective: str
    owner_principal: str
    folder: str
    sender: str
    recipients: tuple[str, ...]
    subject: str
    body: str
    created_at: str
    read_state: str = "unread"
    in_reply_to: str | None = None
    attachments: dict[str, MailboxAttachment] = field(default_factory=dict)
    revision: int = 1

    def __post_init__(self) -> None:
        if self.folder not in ("inbox", "archive"):
            raise ValueError(f"invalid folder {self.folder!r}")
        if self.read_state not in ("unread", "read"):
            raise ValueError(f"invalid read_state {self.read_state!r}")

    @property
    def body_bytes(self) -> bytes:
        return self.body.encode("utf-8")

    @property
    def body_sha256(self) -> str:
        return _sha256_prefixed(self.body_bytes)

    @property
    def content_sha256(self) -> str:
        return _sha256_prefixed(
            _canonical_json_bytes(
                {
                    "message_id": self.message_id,
                    "thread_id": self.thread_id,
                    "subject": self.subject,
                    "body_sha256": self.body_sha256,
                    "sender": self.sender,
                    "recipients": list(self.recipients),
                }
            )
        )

    def header_dict(self) -> dict[str, Any]:
        return {
            "message_id": self.message_id,
            "thread_id": self.thread_id,
            "collective": self.collective,
            "owner_principal": self.owner_principal,
            "folder": self.folder,
            "sender": self.sender,
            "recipients": list(self.recipients),
            "subject": self.subject,
            "created_at": self.created_at,
            "read_state": self.read_state,
            "attachment_count": len(self.attachments),
            "content_sha256": self.content_sha256,
            "revision": self.revision,
        }


@dataclass(frozen=True)
class PrincipalMailboxProfile:
    """Authorized mailbox identity and collective membership for a single principal."""

    principal: str
    mailbox_identity: str
    default_collective: str
    collectives: tuple[str, ...]
    denied_threads: tuple[str, ...] = ()


class CollectiveMailboxStore:
    """In-process Collective Mailbox store with strict ACL index and independent read-state snapshots.

    Separates authorization metadata checks (ACL index) from actual backend data reads so that
    unauthorized cross-principal, cross-thread, cross-attachment, or out-of-scope collective
    requests increment ``backend_read_count`` by exactly ``0``.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._profiles: dict[str, PrincipalMailboxProfile] = {}
        self._messages: dict[tuple[str, str], MailboxMessage] = {}  # (collective, message_id) -> msg
        self._backend_read_count = 0
        self._backend_reads: list[dict[str, Any]] = []
        self._authz_refusal_count = 0

    # ------------------------------------------------------------------ setup & live injection

    def register_principal(
        self,
        principal: str,
        *,
        mailbox_identity: str,
        collectives: Iterable[str],
        default_collective: str | None = None,
        denied_threads: Iterable[str] = (),
    ) -> PrincipalMailboxProfile:
        cols = tuple(dict.fromkeys(str(c) for c in collectives))
        if not cols:
            raise ValueError("principal must belong to at least one collective")
        default_col = default_collective or cols[0]
        if default_col not in cols:
            raise ValueError("default_collective must be in collectives")
        profile = PrincipalMailboxProfile(
            principal=principal,
            mailbox_identity=mailbox_identity,
            default_collective=default_col,
            collectives=cols,
            denied_threads=tuple(sorted(set(str(t) for t in denied_threads))),
        )
        with self._lock:
            self._profiles[principal] = profile
        return profile

    def add_message(self, msg: MailboxMessage) -> None:
        """Seed or live-inject a message without incrementing backend_read_count."""
        with self._lock:
            key = (msg.collective, msg.message_id)
            if key in self._messages:
                raise ValueError(f"duplicate message {key!r}")
            self._messages[key] = msg

    def admin_mark_read(self, *, collective: str, message_id: str) -> None:
        """Explicit administrative mutation used ONLY for negative-control snapshot testing."""
        with self._lock:
            msg = self._messages[(collective, message_id)]
            msg.read_state = "read"
            msg.revision += 1

    # ------------------------------------------------------------------ counters & audit

    @property
    def backend_read_count(self) -> int:
        with self._lock:
            return self._backend_read_count

    @property
    def authz_refusal_count(self) -> int:
        with self._lock:
            return self._authz_refusal_count

    def backend_reads_snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._backend_reads)

    def record_refusal(self) -> None:
        with self._lock:
            self._authz_refusal_count += 1

    # ------------------------------------------------------------------ independent read-state snapshot

    def capture_read_state_snapshot(self, *, principal: str | None = None) -> dict[str, Any]:
        """Independent out-of-band read-state snapshot (does NOT use adapter read paths or increment read count).

        Captures exact ``unread_count``, ``total_count``, and per-message ``read_state`` / ``revision``
        across every principal (or a single named principal) plus the SHA-256 of the canonical JSON bytes.
        """
        with self._lock:
            principals = sorted(self._profiles.keys()) if principal is None else [principal]
            per_principal: dict[str, Any] = {}
            for p in principals:
                owned = sorted(
                    (m for m in self._messages.values() if m.owner_principal == p),
                    key=lambda m: (m.collective, m.created_at, m.message_id),
                )
                msg_states = {
                    f"{m.collective}/{m.message_id}": {
                        "collective": m.collective,
                        "message_id": m.message_id,
                        "thread_id": m.thread_id,
                        "folder": m.folder,
                        "read_state": m.read_state,
                        "revision": m.revision,
                    }
                    for m in owned
                }
                unread_count = sum(1 for m in owned if m.read_state == "unread")
                per_principal[p] = {
                    "unread_count": unread_count,
                    "total_count": len(owned),
                    "messages": msg_states,
                }
            body = {"per_principal": per_principal}
            raw = _canonical_json_bytes(body)
            return {
                "per_principal": per_principal,
                "canonical_sha256": _sha256_prefixed(raw),
                "canonical_bytes_len": len(raw),
            }

    # ------------------------------------------------------------------ ACL pre-checks (0 backend reads)

    def resolve_profile_and_collective(
        self,
        principal: str,
        requested_collective: str | None,
        *,
        expected_identity: str | None = None,
    ) -> tuple[PrincipalMailboxProfile, str]:
        with self._lock:
            profile = self._profiles.get(principal)
        if profile is None:
            self.record_refusal()
            raise CustodiumError(AUTHZ_DENIED, _UNIFORM_SCOPE_DENIAL)
        if expected_identity is not None and profile.mailbox_identity != expected_identity:
            self.record_refusal()
            raise CustodiumError(AUTHZ_DENIED, "verified mailbox identity does not match bound caller identity")
        collective = requested_collective if requested_collective is not None else profile.default_collective
        if collective not in profile.collectives:
            self.record_refusal()
            raise CustodiumError(
                AUTHZ_DENIED,
                _UNIFORM_SCOPE_DENIAL,
                collective=collective,
            )
        return profile, collective

    def authorize_thread_filter(self, profile: PrincipalMailboxProfile, collective: str, thread_id: str) -> None:
        """Check thread ownership/ACL BEFORE touching backend message data."""
        if thread_id in profile.denied_threads:
            self.record_refusal()
            raise CustodiumError(NOT_FOUND, _UNIFORM_RESOURCE_DENIAL)
        with self._lock:
            in_col = [m for m in self._messages.values() if m.collective == collective and m.thread_id == thread_id]
            in_any = [m for m in self._messages.values() if m.thread_id == thread_id]
        if in_col:
            if not any(m.owner_principal == profile.principal for m in in_col):
                self.record_refusal()
                raise CustodiumError(NOT_FOUND, _UNIFORM_RESOURCE_DENIAL)
        elif in_any:
            # Thread exists in another collective or belongs to another principal: deny with 0 backend reads
            self.record_refusal()
            raise CustodiumError(NOT_FOUND, _UNIFORM_RESOURCE_DENIAL)

    def authorize_message_access(
        self,
        profile: PrincipalMailboxProfile,
        collective: str,
        message_id: str,
    ) -> None:
        """Check message ownership/thread ACL BEFORE executing any backend content read."""
        with self._lock:
            msg = self._messages.get((collective, message_id))
        if msg is None:
            self.record_refusal()
            raise CustodiumError(NOT_FOUND, _UNIFORM_RESOURCE_DENIAL)
        if msg.owner_principal != profile.principal or msg.thread_id in profile.denied_threads:
            self.record_refusal()
            raise CustodiumError(NOT_FOUND, _UNIFORM_RESOURCE_DENIAL)

    def authorize_attachment_access(
        self,
        profile: PrincipalMailboxProfile,
        collective: str,
        message_id: str,
        attachment_id: str,
    ) -> None:
        """Check message + attachment ACL BEFORE executing any backend attachment byte read."""
        self.authorize_message_access(profile, collective, message_id)
        with self._lock:
            msg = self._messages[(collective, message_id)]
            att = msg.attachments.get(attachment_id)
        if att is None or not att.readable:
            self.record_refusal()
            raise CustodiumError(NOT_FOUND, _UNIFORM_RESOURCE_DENIAL)

    # ------------------------------------------------------------------ authorized backend reads

    def _record_backend_read(self, *, action: str, principal: str, collective: str, detail: str) -> None:
        self._backend_read_count += 1
        self._backend_reads.append(
            {
                "seq": self._backend_read_count,
                "action": action,
                "principal": principal,
                "collective": collective,
                "detail": detail,
            }
        )

    def read_owned_messages(
        self,
        profile: PrincipalMailboxProfile,
        collective: str,
        *,
        action: str,
        detail: str,
    ) -> tuple[list[MailboxMessage], int, str]:
        """Authorized backend read returning (owned_messages_sorted, unread_count, snapshot_digest).

        Strictly read-only: returns shallow views and never modifies ``read_state`` or ``revision``.
        """
        with self._lock:
            self._record_backend_read(
                action=action,
                principal=profile.principal,
                collective=collective,
                detail=detail,
            )
            owned = [
                m
                for m in self._messages.values()
                if m.collective == collective
                and m.owner_principal == profile.principal
                and m.thread_id not in profile.denied_threads
            ]
            owned.sort(key=lambda m: (m.created_at, m.message_id))
            unread_count = sum(1 for m in owned if m.read_state == "unread")
            snap_digest = self.capture_read_state_snapshot(principal=profile.principal)["canonical_sha256"]
            return owned, unread_count, snap_digest

    def read_message_content(
        self,
        profile: PrincipalMailboxProfile,
        collective: str,
        message_id: str,
    ) -> tuple[MailboxMessage, str]:
        """Authorized single-message read (never mutates read_state)."""
        with self._lock:
            msg = self._messages.get((collective, message_id))
            if msg is None or msg.owner_principal != profile.principal or msg.thread_id in profile.denied_threads:
                self.record_refusal()
                raise CustodiumError(NOT_FOUND, _UNIFORM_RESOURCE_DENIAL)
            self._record_backend_read(
                action="get",
                principal=profile.principal,
                collective=collective,
                detail=message_id,
            )
            snap_digest = self.capture_read_state_snapshot(principal=profile.principal)["canonical_sha256"]
            return msg, snap_digest

    def read_attachment_bytes(
        self,
        profile: PrincipalMailboxProfile,
        collective: str,
        message_id: str,
        attachment_id: str,
    ) -> tuple[MailboxMessage, MailboxAttachment, str]:
        """Authorized attachment read (never mutates parent message read_state)."""
        with self._lock:
            msg = self._messages.get((collective, message_id))
            if msg is None or msg.owner_principal != profile.principal or msg.thread_id in profile.denied_threads:
                self.record_refusal()
                raise CustodiumError(NOT_FOUND, _UNIFORM_RESOURCE_DENIAL)
            att = msg.attachments.get(attachment_id)
            if att is None or not att.readable:
                self.record_refusal()
                raise CustodiumError(NOT_FOUND, _UNIFORM_RESOURCE_DENIAL)
            self._record_backend_read(
                action="attachment_read",
                principal=profile.principal,
                collective=collective,
                detail=f"{message_id}/{attachment_id}",
            )
            snap_digest = self.capture_read_state_snapshot(principal=profile.principal)["canonical_sha256"]
            return msg, att, snap_digest


def verify_read_state_unchanged(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
) -> dict[str, Any]:
    """Compare two independent read-state snapshots and assert byte-for-byte non-mutation."""
    before_bytes = _canonical_json_bytes(before["per_principal"])
    after_bytes = _canonical_json_bytes(after["per_principal"])
    before_sha = _sha256_prefixed(before_bytes)
    after_sha = _sha256_prefixed(after_bytes)
    byte_identical = before_bytes == after_bytes and before_sha == after_sha

    unread_before = {p: rec["unread_count"] for p, rec in before["per_principal"].items()}
    unread_after = {p: rec["unread_count"] for p, rec in after["per_principal"].items()}

    diffs: list[str] = []
    if set(before["per_principal"]) != set(after["per_principal"]):
        diffs.append("principal_set_changed")
    else:
        for p, rec_b in before["per_principal"].items():
            rec_a = after["per_principal"][p]
            if rec_b["unread_count"] != rec_a["unread_count"]:
                diffs.append(f"{p}:unread_count:{rec_b['unread_count']}->{rec_a['unread_count']}")
            if rec_b["messages"] != rec_a["messages"]:
                diffs.append(f"{p}:message_read_state_mutated")

    return {
        "byte_identical": byte_identical and not diffs,
        "before_sha256": before_sha,
        "after_sha256": after_sha,
        "principals_checked": sorted(before["per_principal"].keys()),
        "messages_checked": sum(rec["total_count"] for rec in before["per_principal"].values()),
        "unread_counts_before": unread_before,
        "unread_counts_after": unread_after,
        "diffs": diffs,
    }


# --------------------------------------------------------------------------- Adapters


class ScopedMailboxAdapter:
    """Scoped read-only Collective Mailbox adapter implementing Custodium ``Adapter`` protocol.

    Enforces:
    - Personal binding verification (``caller_binding`` + secret resolution, no shared fallback)
    - Required scope check (when configured on the operation)
    - Explicit ``peek=True`` default & non-mutation enforcement (``peek=False`` refused)
    - Principal, collective, thread, message, and attachment isolation BEFORE any backend read
    - Principal- and query-bound HMAC-signed opaque pagination cursors
    - Bounded ``limit`` and ``max_bytes`` caps with UTF-8 safe truncation and scoped artifact receipts
    """

    def __init__(
        self,
        store: CollectiveMailboxStore,
        *,
        cursor_secret: bytes | None = None,
        default_max_limit: int = DEFAULT_MAX_LIMIT,
        default_max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        default_max_attachment_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
    ) -> None:
        self.store = store
        self._cursor_secret = cursor_secret or py_secrets.token_bytes(32)
        self._default_max_limit = min(int(default_max_limit), MAX_LIMIT_CEILING)
        self._default_max_body_bytes = min(int(default_max_body_bytes), MAX_BODY_BYTES_CEILING)
        self._default_max_attachment_bytes = min(int(default_max_attachment_bytes), MAX_ATTACHMENT_BYTES_CEILING)

    # ------------------------------------------------------------------ opaque HMAC cursors

    def _encode_cursor(
        self,
        *,
        principal: str,
        collective: str,
        action: str,
        query_fp: str,
        offset: int,
    ) -> str:
        payload = _canonical_json_bytes(
            {
                "v": 1,
                "p": principal,
                "c": collective,
                "a": action,
                "q": query_fp,
                "o": offset,
            }
        )
        mac = hmac.new(self._cursor_secret, payload, hashlib.sha256).hexdigest()[:24]
        encoded = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
        return f"mbx1.{encoded}.{mac}"

    def _decode_cursor(
        self,
        cursor: Any,
        *,
        principal: str,
        collective: str,
        action: str,
        query_fp: str,
    ) -> int:
        if cursor is None or cursor == "":
            return 0
        if not isinstance(cursor, str) or not cursor.startswith("mbx1."):
            self.store.record_refusal()
            raise CustodiumError(INVALID_ARGUMENTS, "cursor is not a valid opaque mailbox pagination token")
        parts = cursor.split(".")
        if len(parts) != 3:
            self.store.record_refusal()
            raise CustodiumError(INVALID_ARGUMENTS, "cursor format is invalid")
        _, encoded, mac = parts
        try:
            pad = "=" * (-len(encoded) % 4)
            payload = base64.urlsafe_b64decode(encoded + pad)
        except Exception:
            self.store.record_refusal()
            raise CustodiumError(INVALID_ARGUMENTS, "cursor encoding is invalid") from None
        expected_mac = hmac.new(self._cursor_secret, payload, hashlib.sha256).hexdigest()[:24]
        if not hmac.compare_digest(mac, expected_mac):
            self.store.record_refusal()
            raise CustodiumError(INVALID_ARGUMENTS, "cursor integrity check failed")
        try:
            data = json.loads(payload.decode("utf-8"))
        except Exception:
            self.store.record_refusal()
            raise CustodiumError(INVALID_ARGUMENTS, "cursor payload is invalid") from None
        if not isinstance(data, dict) or data.get("v") != 1:
            self.store.record_refusal()
            raise CustodiumError(INVALID_ARGUMENTS, "cursor version is unsupported")
        if data.get("p") != principal:
            self.store.record_refusal()
            raise CustodiumError(AUTHZ_DENIED, "cursor belongs to a different principal")
        if data.get("c") != collective or data.get("a") != action or data.get("q") != query_fp:
            self.store.record_refusal()
            raise CustodiumError(INVALID_ARGUMENTS, "cursor does not match the current query or collective")
        offset = data.get("o")
        if type(offset) is not int or offset < 0:
            self.store.record_refusal()
            raise CustodiumError(INVALID_ARGUMENTS, "cursor offset is invalid")
        return offset

    # ------------------------------------------------------------------ adapter invoke

    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any:
        ex = operation["exec"]
        if ex.get("risk_class") != "read":
            raise CustodiumError(UPSTREAM_ERROR, "the scoped mailbox adapter performs reads only")
        cfg = (ex.get("adapter") or {}).get("config") or {}
        action = cfg.get("action")
        if action not in MAILBOX_ACTIONS:
            raise CustodiumError(UPSTREAM_ERROR, f"mailbox adapter action {action!r} is not defined")

        # 1. Explicit peek=True non-mutation gate (before any backend read)
        _enforce_peek_true(args)

        # 2. Scope check (when configured on the operation)
        required_scope = cfg.get("required_scope")
        if required_scope:
            scopes = _actor_scopes(ctx.actor)
            if required_scope not in scopes:
                self.store.record_refusal()
                raise CustodiumError(
                    AUTHZ_DENIED,
                    f"caller lacks required scope {required_scope!r}",
                    required_scope=required_scope,
                )

        # 3. Personal binding check (no shared credential fallback)
        personal = caller_binding(operation, ctx.actor)
        expected_identity: str | None = None
        if personal is not None:
            try:
                _ = ctx.secrets.resolve(personal["secret_ref"])
            except KeyError:
                self.store.record_refusal()
                raise CustodiumError(UNAVAILABLE, "the caller's personal mailbox credential could not be resolved") from None
            expected_identity = personal["identity"]

        # 4. Principal & collective authorization (0 backend reads on refusal)
        profile, collective = self.store.resolve_profile_and_collective(
            ctx.actor.principal,
            args.get("collective"),
            expected_identity=expected_identity,
        )

        if action == "list":
            return self._do_list(profile, collective, args, cfg)
        if action == "unread":
            return self._do_unread(profile, collective, args, cfg)
        if action == "get":
            return self._do_get(profile, collective, args, cfg)
        if action == "lookup":
            return self._do_lookup(profile, collective, args, cfg)
        return self._do_attachment_read(profile, collective, args, cfg)

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)

    # ------------------------------------------------------------------ operations

    def _do_list(
        self,
        profile: PrincipalMailboxProfile,
        collective: str,
        args: Mapping[str, Any],
        cfg: Mapping[str, Any],
    ) -> dict[str, Any]:
        folder = args.get("folder") or "inbox"
        if folder not in ("inbox", "archive", "all"):
            raise CustodiumError(INVALID_ARGUMENTS, "folder must be one of inbox, archive, all")
        thread_id = args.get("thread_id")
        sender = args.get("sender")
        unread_only = bool(args.get("unread_only", False))
        ceiling = min(int(cfg.get("max_limit", self._default_max_limit)), MAX_LIMIT_CEILING)
        limit = _validate_positive_bound(args.get("limit"), "limit", default=DEFAULT_LIMIT, ceiling=ceiling)

        if thread_id is not None:
            self.store.authorize_thread_filter(profile, collective, str(thread_id))

        query_fp = _sha256_prefixed(
            _canonical_json_bytes(
                {
                    "action": "list",
                    "collective": collective,
                    "folder": folder,
                    "thread_id": thread_id,
                    "sender": sender,
                    "unread_only": unread_only,
                }
            )
        )
        offset = self._decode_cursor(
            args.get("cursor"),
            principal=profile.principal,
            collective=collective,
            action="list",
            query_fp=query_fp,
        )

        owned, unread_count, snap_digest = self.store.read_owned_messages(
            profile,
            collective,
            action="list",
            detail=f"folder={folder}",
        )
        filtered = [
            m
            for m in owned
            if (folder == "all" or m.folder == folder)
            and (thread_id is None or m.thread_id == thread_id)
            and (sender is None or m.sender.lower() == str(sender).lower())
            and (not unread_only or m.read_state == "unread")
        ]
        page = filtered[offset : offset + limit]
        has_more = (offset + limit) < len(filtered)
        next_cursor = (
            self._encode_cursor(
                principal=profile.principal,
                collective=collective,
                action="list",
                query_fp=query_fp,
                offset=offset + limit,
            )
            if has_more
            else None
        )
        return {
            "provider": "collective_mailbox",
            "principal": profile.principal,
            "mailbox_identity": profile.mailbox_identity,
            "collective": collective,
            "folder": folder,
            "peek": True,
            "implicit_mark_read": False,
            "items": [m.header_dict() for m in page],
            "returned_count": len(page),
            "unread_count": unread_count,
            "has_more": has_more,
            "next_cursor": next_cursor,
            "complete": not has_more,
            "snapshot_digest": snap_digest,
        }

    def _do_unread(
        self,
        profile: PrincipalMailboxProfile,
        collective: str,
        args: Mapping[str, Any],
        cfg: Mapping[str, Any],
    ) -> dict[str, Any]:
        thread_id = args.get("thread_id")
        ceiling = min(int(cfg.get("max_limit", self._default_max_limit)), MAX_LIMIT_CEILING)
        limit = _validate_positive_bound(args.get("limit"), "limit", default=DEFAULT_LIMIT, ceiling=ceiling)

        if thread_id is not None:
            self.store.authorize_thread_filter(profile, collective, str(thread_id))

        query_fp = _sha256_prefixed(
            _canonical_json_bytes(
                {
                    "action": "unread",
                    "collective": collective,
                    "thread_id": thread_id,
                }
            )
        )
        offset = self._decode_cursor(
            args.get("cursor"),
            principal=profile.principal,
            collective=collective,
            action="unread",
            query_fp=query_fp,
        )

        owned, unread_count, snap_digest = self.store.read_owned_messages(
            profile,
            collective,
            action="unread",
            detail=f"thread={thread_id or '*'}",
        )
        unread_msgs = [
            m
            for m in owned
            if m.read_state == "unread" and (thread_id is None or m.thread_id == thread_id)
        ]
        page = unread_msgs[offset : offset + limit]
        has_more = (offset + limit) < len(unread_msgs)
        remaining = max(0, len(unread_msgs) - (offset + len(page)))
        next_cursor = (
            self._encode_cursor(
                principal=profile.principal,
                collective=collective,
                action="unread",
                query_fp=query_fp,
                offset=offset + limit,
            )
            if has_more
            else None
        )
        return {
            "provider": "collective_mailbox",
            "principal": profile.principal,
            "mailbox_identity": profile.mailbox_identity,
            "collective": collective,
            "peek": True,
            "implicit_mark_read": False,
            "unread_count": unread_count,
            "remaining_unread": remaining,
            "items": [m.header_dict() for m in page],
            "returned_count": len(page),
            "has_more": has_more,
            "next_cursor": next_cursor,
            "complete": not has_more,
            "snapshot_digest": snap_digest,
        }

    def _do_get(
        self,
        profile: PrincipalMailboxProfile,
        collective: str,
        args: Mapping[str, Any],
        cfg: Mapping[str, Any],
    ) -> dict[str, Any]:
        message_id = args.get("message_id")
        if not isinstance(message_id, str) or not message_id:
            raise CustodiumError(INVALID_ARGUMENTS, "message_id is required")
        ceiling = min(int(cfg.get("max_bytes", self._default_max_body_bytes)), MAX_BODY_BYTES_CEILING)
        max_bytes = _validate_positive_bound(args.get("max_bytes"), "max_bytes", default=ceiling, ceiling=ceiling)
        include_att = bool(args.get("include_attachments_metadata", True))

        # ACL check before any backend read
        self.store.authorize_message_access(profile, collective, message_id)
        msg, snap_digest = self.store.read_message_content(profile, collective, message_id)
        body_slice, returned_len, truncated = _truncate_utf8(msg.body, max_bytes)
        att_list = (
            [msg.attachments[aid].metadata() for aid in sorted(msg.attachments)]
            if include_att
            else []
        )
        return {
            "provider": "collective_mailbox",
            "principal": profile.principal,
            "mailbox_identity": profile.mailbox_identity,
            "collective": collective,
            "message_id": msg.message_id,
            "thread_id": msg.thread_id,
            "in_reply_to": msg.in_reply_to,
            "owner_principal": msg.owner_principal,
            "folder": msg.folder,
            "sender": msg.sender,
            "recipients": list(msg.recipients),
            "subject": msg.subject,
            "body": body_slice,
            "body_bytes": returned_len,
            "total_body_bytes": len(msg.body_bytes),
            "truncated": truncated,
            "body_sha256": msg.body_sha256,
            "returned_sha256": _sha256_prefixed(body_slice.encode("utf-8")),
            "created_at": msg.created_at,
            "read_state": msg.read_state,
            "peek": True,
            "implicit_mark_read": False,
            "attachments": att_list,
            "revision": msg.revision,
            "snapshot_digest": snap_digest,
        }

    def _do_lookup(
        self,
        profile: PrincipalMailboxProfile,
        collective: str,
        args: Mapping[str, Any],
        cfg: Mapping[str, Any],
    ) -> dict[str, Any]:
        query = args.get("query")
        thread_id = args.get("thread_id")
        sender = args.get("sender")
        subject_contains = args.get("subject_contains")
        folder = args.get("folder") or "all"
        unread_only = bool(args.get("unread_only", False))

        if all(v is None for v in (query, thread_id, sender, subject_contains)):
            self.store.record_refusal()
            raise CustodiumError(
                INVALID_ARGUMENTS,
                "lookup requires at least one criterion: query, thread_id, sender, or subject_contains",
            )
        if folder not in ("inbox", "archive", "all"):
            raise CustodiumError(INVALID_ARGUMENTS, "folder must be one of inbox, archive, all")
        ceiling = min(int(cfg.get("max_limit", self._default_max_limit)), MAX_LIMIT_CEILING)
        limit = _validate_positive_bound(args.get("limit"), "limit", default=DEFAULT_LIMIT, ceiling=ceiling)

        if thread_id is not None:
            self.store.authorize_thread_filter(profile, collective, str(thread_id))

        query_fp = _sha256_prefixed(
            _canonical_json_bytes(
                {
                    "action": "lookup",
                    "collective": collective,
                    "query": query,
                    "thread_id": thread_id,
                    "sender": sender,
                    "subject_contains": subject_contains,
                    "folder": folder,
                    "unread_only": unread_only,
                }
            )
        )
        offset = self._decode_cursor(
            args.get("cursor"),
            principal=profile.principal,
            collective=collective,
            action="lookup",
            query_fp=query_fp,
        )

        owned, _, snap_digest = self.store.read_owned_messages(
            profile,
            collective,
            action="lookup",
            detail=query_fp[:19],
        )

        q_low = str(query).lower() if query is not None else None
        subj_low = str(subject_contains).lower() if subject_contains is not None else None
        sender_low = str(sender).lower() if sender is not None else None

        matched = [
            m
            for m in owned
            if (folder == "all" or m.folder == folder)
            and (thread_id is None or m.thread_id == thread_id)
            and (sender_low is None or m.sender.lower() == sender_low)
            and (subj_low is None or subj_low in m.subject.lower())
            and (not unread_only or m.read_state == "unread")
            and (q_low is None or q_low in m.subject.lower() or q_low in m.body.lower())
        ]
        page = matched[offset : offset + limit]
        has_more = (offset + limit) < len(matched)
        next_cursor = (
            self._encode_cursor(
                principal=profile.principal,
                collective=collective,
                action="lookup",
                query_fp=query_fp,
                offset=offset + limit,
            )
            if has_more
            else None
        )
        return {
            "provider": "collective_mailbox",
            "principal": profile.principal,
            "mailbox_identity": profile.mailbox_identity,
            "collective": collective,
            "peek": True,
            "implicit_mark_read": False,
            "query_fingerprint": query_fp,
            "items": [m.header_dict() for m in page],
            "matched_total": len(matched),
            "returned_count": len(page),
            "has_more": has_more,
            "next_cursor": next_cursor,
            "complete": not has_more,
            "snapshot_digest": snap_digest,
        }

    def _do_attachment_read(
        self,
        profile: PrincipalMailboxProfile,
        collective: str,
        args: Mapping[str, Any],
        cfg: Mapping[str, Any],
    ) -> dict[str, Any]:
        message_id = args.get("message_id")
        attachment_id = args.get("attachment_id")
        if not isinstance(message_id, str) or not message_id:
            raise CustodiumError(INVALID_ARGUMENTS, "message_id is required")
        if not isinstance(attachment_id, str) or not attachment_id:
            raise CustodiumError(INVALID_ARGUMENTS, "attachment_id is required")
        ceiling = min(int(cfg.get("max_bytes", self._default_max_attachment_bytes)), MAX_ATTACHMENT_BYTES_CEILING)
        max_bytes = _validate_positive_bound(args.get("max_bytes"), "max_bytes", default=ceiling, ceiling=ceiling)
        offset = _validate_non_negative_int(args.get("offset"), "offset", default=0)

        # ACL check before any backend read
        self.store.authorize_attachment_access(profile, collective, message_id, attachment_id)
        msg, att, snap_digest = self.store.read_attachment_bytes(profile, collective, message_id, attachment_id)

        if offset > att.size_bytes:
            raise CustodiumError(
                INVALID_ARGUMENTS,
                f"offset ({offset}) exceeds attachment size ({att.size_bytes})",
                offset=offset,
                total_bytes=att.size_bytes,
            )
        chunk = att.content[offset : offset + max_bytes]
        end_pos = offset + len(chunk)
        has_more = end_pos < att.size_bytes
        truncated = has_more or offset > 0
        artifact_id = f"art:{collective}:{msg.message_id}:{att.attachment_id}:{att.content_sha256[7:19]}"
        return {
            "provider": "collective_mailbox",
            "principal": profile.principal,
            "mailbox_identity": profile.mailbox_identity,
            "collective": collective,
            "message_id": msg.message_id,
            "thread_id": msg.thread_id,
            "attachment_id": att.attachment_id,
            "filename": att.filename,
            "mime_type": att.mime_type,
            "total_bytes": att.size_bytes,
            "offset": offset,
            "returned_bytes": len(chunk),
            "truncated": truncated,
            "has_more": has_more,
            "next_offset": end_pos if has_more else None,
            "content_b64": base64.b64encode(chunk).decode("ascii"),
            "slice_sha256": _sha256_prefixed(chunk),
            "artifact_sha256": att.content_sha256,
            "peek": True,
            "implicit_mark_read": False,
            "read_state": msg.read_state,
            "artifact_receipt": {
                "artifact_id": artifact_id,
                "principal": profile.principal,
                "collective": collective,
                "message_id": msg.message_id,
                "attachment_id": att.attachment_id,
                "sha256": att.content_sha256,
                "size_bytes": att.size_bytes,
                "read_only": True,
            },
            "snapshot_digest": snap_digest,
        }


class GmailUnboundAdapter:
    """Fail-closed adapter for Gmail contract declarations when live OAuth is not provisioned.

    Never fabricates live Gmail execution: every invocation raises ``CustodiumError(UNAVAILABLE)``
    with explicit ``BLOCKED_EXTERNAL_CREDENTIAL`` / ``NOT_MEASURED`` metadata and 0 backend reads.
    """

    def __init__(self) -> None:
        self.backend_read_count = 0

    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any:
        raise CustodiumError(
            UNAVAILABLE,
            "live Gmail OAuth credential is not provisioned; contract is registered for schema binding only",
            provider="gmail",
            criterion="MAIL-01-3",
            reason=BLOCKED_EXTERNAL_CREDENTIAL,
            verdict=NOT_MEASURED,
        )

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)


# --------------------------------------------------------------------------- Qualification Fixture & Served MCP Runner


QUAL_PROJECT_ID = "collective-mailbox"
QUAL_GMAIL_PROJECT_ID = "gmail-personal"
QUAL_NAMESPACE = "arcana"
QUAL_ALICE_ID = "alice"
QUAL_BOB_ID = "bob"
QUAL_CHARLIE_ID = "charlie"
QUAL_ALICE_PRINCIPAL = f"{QUAL_NAMESPACE}/{QUAL_ALICE_ID}"
QUAL_BOB_PRINCIPAL = f"{QUAL_NAMESPACE}/{QUAL_BOB_ID}"
QUAL_CHARLIE_PRINCIPAL = f"{QUAL_NAMESPACE}/{QUAL_CHARLIE_ID}"


def build_qualification_store() -> CollectiveMailboxStore:
    """Build a deterministic two-principal, two-collective mailbox fixture for MAIL-01 qualification."""
    store = CollectiveMailboxStore()
    store.register_principal(
        QUAL_ALICE_PRINCIPAL,
        mailbox_identity="mbx-alice",
        collectives=("col-alpha",),
        default_collective="col-alpha",
        denied_threads=("thr-restricted-9",),
    )
    store.register_principal(
        QUAL_BOB_PRINCIPAL,
        mailbox_identity="mbx-bob",
        collectives=("col-alpha", "col-beta"),
        default_collective="col-alpha",
        denied_threads=("thr-restricted-9",),
    )

    alice_report_bytes = b"Alice Q4 Ledger Summary: 42 items reconciled cleanly.\nEnd of attachment."
    bob_secret_bytes = b"Bob confidential collective-beta dossier: do not disclose to alice."

    # Alice messages in col-alpha (3 unread inbox, 1 read archive)
    store.add_message(
        MailboxMessage(
            message_id="msg-alice-001",
            thread_id="thr-alice-1",
            collective="col-alpha",
            owner_principal=QUAL_ALICE_PRINCIPAL,
            folder="inbox",
            sender="ops@collective.invalid",
            recipients=("alice@collective.invalid",),
            subject="Quarterly budget sync",
            body="Quarterly budget sync notes for Alice: review items A and B.",
            created_at="2026-12-09T10:00:00Z",
            read_state="unread",
            attachments={
                "att-alice-1": MailboxAttachment(
                    attachment_id="att-alice-1",
                    filename="q4-ledger.txt",
                    mime_type="text/plain",
                    content=alice_report_bytes,
                )
            },
        )
    )
    store.add_message(
        MailboxMessage(
            message_id="msg-alice-002",
            thread_id="thr-alice-1",
            in_reply_to="msg-alice-001",
            collective="col-alpha",
            owner_principal=QUAL_ALICE_PRINCIPAL,
            folder="inbox",
            sender="cfo@collective.invalid",
            recipients=("alice@collective.invalid",),
            subject="Re: Quarterly budget sync",
            # Multibyte UTF-8 characters expressed via pure-ASCII escapes for truncation testing
            body="Approved caf\u00e9 budget line \u2603 plus appendix notes for quarterly review.",
            created_at="2026-12-09T10:05:00Z",
            read_state="unread",
        )
    )
    store.add_message(
        MailboxMessage(
            message_id="msg-alice-003",
            thread_id="thr-alice-2",
            collective="col-alpha",
            owner_principal=QUAL_ALICE_PRINCIPAL,
            folder="inbox",
            sender="security@collective.invalid",
            recipients=("alice@collective.invalid",),
            subject="Audit checklist ready",
            body="Independent audit checklist ready for Alice verification.",
            created_at="2026-12-09T10:10:00Z",
            read_state="unread",
        )
    )
    store.add_message(
        MailboxMessage(
            message_id="msg-alice-004",
            thread_id="thr-alice-archive",
            collective="col-alpha",
            owner_principal=QUAL_ALICE_PRINCIPAL,
            folder="archive",
            sender="ops@collective.invalid",
            recipients=("alice@collective.invalid",),
            subject="Prior sprint archive",
            body="Archived sprint notes already read earlier.",
            created_at="2026-12-08T09:00:00Z",
            read_state="read",
        )
    )

    # Restricted thread in col-alpha owned by another role (neither Alice nor Bob)
    store.add_message(
        MailboxMessage(
            message_id="msg-restricted-900",
            thread_id="thr-restricted-9",
            collective="col-alpha",
            owner_principal="arcana/auditor-root",
            folder="inbox",
            sender="board@collective.invalid",
            recipients=("auditor-root@collective.invalid",),
            subject="Restricted board deliberation",
            body="Restricted board thread inaccessible to Alice and Bob.",
            created_at="2026-12-09T10:15:00Z",
            read_state="unread",
        )
    )

    # Bob messages in col-alpha (2 unread inbox) and col-beta (1 unread inbox, out of scope for Alice)
    store.add_message(
        MailboxMessage(
            message_id="msg-bob-001",
            thread_id="thr-bob-1",
            collective="col-alpha",
            owner_principal=QUAL_BOB_PRINCIPAL,
            folder="inbox",
            sender="ops@collective.invalid",
            recipients=("bob@collective.invalid",),
            subject="Bob deployment readiness",
            body="Deployment readiness packet exclusively for Bob.",
            created_at="2026-12-09T11:00:00Z",
            read_state="unread",
            attachments={
                "att-bob-1": MailboxAttachment(
                    attachment_id="att-bob-1",
                    filename="bob-dossier.txt",
                    mime_type="text/plain",
                    content=bob_secret_bytes,
                )
            },
        )
    )
    store.add_message(
        MailboxMessage(
            message_id="msg-bob-002",
            thread_id="thr-bob-2",
            collective="col-alpha",
            owner_principal=QUAL_BOB_PRINCIPAL,
            folder="inbox",
            sender="cfo@collective.invalid",
            recipients=("bob@collective.invalid",),
            subject="Bob quarterly forecast",
            body="Quarterly forecast prepared for Bob.",
            created_at="2026-12-09T11:05:00Z",
            read_state="unread",
        )
    )
    store.add_message(
        MailboxMessage(
            message_id="msg-bob-beta-001",
            thread_id="thr-bob-beta-1",
            collective="col-beta",
            owner_principal=QUAL_BOB_PRINCIPAL,
            folder="inbox",
            sender="beta-lead@collective.invalid",
            recipients=("bob@collective.invalid",),
            subject="Beta collective private update",
            body="Private message inside col-beta out of scope for Alice.",
            created_at="2026-12-09T11:10:00Z",
            read_state="unread",
        )
    )
    return store


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _ServedMcpContext:
    """Ephemeral loopback uvicorn server hosting ``custodium.server.create_app``."""

    def __init__(self, gateway: Gateway, auth: AuthArcanaAuthPort) -> None:
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._app = create_app(gateway, auth)
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "_ServedMcpContext":
        cfg = uvicorn.Config(self._app, host="127.0.0.1", port=self.port, log_level="error")
        self._server = uvicorn.Server(cfg)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"{self.base_url}/health", timeout=0.5)
                if r.status_code == 200:
                    return self
            except Exception:
                pass
            time.sleep(0.05)
        raise RuntimeError("timed out waiting for served Custodium MCP server")

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)


def _parse_mcp_result(res: Any) -> tuple[bool, dict[str, Any]]:
    texts = [getattr(c, "text", "") for c in (res.content or []) if hasattr(c, "text")]
    raw = "".join(texts).strip()
    if not raw:
        return bool(res.isError), {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        idx = raw.find("{")
        parsed = json.loads(raw[idx:]) if idx != -1 else {"raw": raw}
    return bool(res.isError), parsed


def _v1_request(
    op: Mapping[str, Any],
    *,
    input_data: dict[str, Any],
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    req: dict[str, Any] = {
        "schema_version": "1",
        "request_id": str(uuid.uuid4()),
        "trace_id": str(uuid.uuid4()),
        "operation_id": op["operation_id"],
        "operation_version": op["version"],
        "contract_digest": op["contract_digest"],
        "context": {
            "project_id": op["project_id"],
            "environment": "test",
            "purpose": "mail-01 mailbox qualification",
        },
        "input": input_data,
        "mandate_ref": None,
    }
    if idempotency_key is not None:
        req["idempotency_key"] = idempotency_key
    return req


def _repo_head() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(Path(__file__).resolve().parent.parent),
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


async def _mcp_call(
    base_url: str,
    bearer: str,
    tool_name: str,
    arguments: dict[str, Any],
) -> tuple[bool, dict[str, Any]]:
    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {bearer}"}, timeout=15.0) as client:
        async with streamable_http_client(f"{base_url}/mcp", http_client=client) as (read_s, write_s, _):
            async with ClientSession(read_s, write_s) as session:
                await session.initialize()
                res = await session.call_tool(tool_name, arguments)
                return _parse_mcp_result(res)


async def _mcp_list_tools(base_url: str, bearer: str) -> list[str]:
    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {bearer}"}, timeout=15.0) as client:
        async with streamable_http_client(f"{base_url}/mcp", http_client=client) as (read_s, write_s, _):
            async with ClientSession(read_s, write_s) as session:
                await session.initialize()
                listed = await session.list_tools()
                return sorted(t.name for t in listed.tools)


def run_mail01_mailbox_qualification() -> dict[str, Any]:
    """Run the complete reproducible MAIL-01 Collective Mailbox qualification over served 3-tool MCP."""
    # Ephemeral synthetic tokens generated at runtime, never emitted in receipts
    alice_bearer = "mbx-qual-alice-" + py_secrets.token_hex(8)
    bob_bearer = "mbx-qual-bob-" + py_secrets.token_hex(8)
    charlie_bearer = "mbx-qual-charlie-" + py_secrets.token_hex(8)
    no_scope_bearer = "mbx-qual-noscope-" + py_secrets.token_hex(8)
    secret_sentinels = [
        alice_bearer,
        bob_bearer,
        charlie_bearer,
        no_scope_bearer,
        "synth-alice-mbx-cred",
        "synth-bob-mbx-cred",
    ]

    with tempfile.TemporaryDirectory(prefix="custodium-mail01-qual-") as tmp:
        cat_path = Path(tmp) / "catalog.db"
        catalog = Catalog(cat_path)
        store = build_qualification_store()
        mbx_adapter = ScopedMailboxAdapter(store)
        gmail_adapter = GmailUnboundAdapter()

        mbx_callers = {
            QUAL_ALICE_PRINCIPAL: {
                "secret_ref": "mbx_alice_ref",
                "identity": "mbx-alice",
                "epoch": 1,
            },
            QUAL_BOB_PRINCIPAL: {
                "secret_ref": "mbx_bob_ref",
                "identity": "mbx-bob",
                "epoch": 1,
            },
        }
        gmail_callers = {
            QUAL_ALICE_PRINCIPAL: {
                "secret_ref": "gmail_alice_oauth_ref",
                "identity": "alice@synthetic.invalid",
                "epoch": 1,
            },
        }

        mbx_card = build_mailbox_project_card(
            project_id=QUAL_PROJECT_ID,
            namespace=QUAL_NAMESPACE,
            callers=mbx_callers,
            version="1",
            max_limit=DEFAULT_MAX_LIMIT,
            max_body_bytes=DEFAULT_MAX_BODY_BYTES,
            max_attachment_bytes=DEFAULT_MAX_ATTACHMENT_BYTES,
            required_scope=MAILBOX_READ_SCOPE,
        )
        gmail_card = build_gmail_project_card(
            project_id=QUAL_GMAIL_PROJECT_ID,
            namespace=QUAL_NAMESPACE,
            callers=gmail_callers,
            version="1",
        )
        register_mailbox_interfaces(catalog, mbx_card)
        register_mailbox_interfaces(catalog, gmail_card)
        catalog.register_project(mbx_card)
        catalog.register_project(gmail_card)
        prog_reg = register_mailbox_reuse_program(catalog, project_id=QUAL_PROJECT_ID, revision="1")

        auth = AuthArcanaAuthPort(default_namespace=QUAL_NAMESPACE)
        auth.register_binding(
            alice_bearer,
            actor_id=QUAL_ALICE_ID,
            namespace=QUAL_NAMESPACE,
            expected_identity="mbx-alice",
            scopes=[MAILBOX_READ_SCOPE],
        )
        auth.register_binding(
            bob_bearer,
            actor_id=QUAL_BOB_ID,
            namespace=QUAL_NAMESPACE,
            expected_identity="mbx-bob",
            scopes=[MAILBOX_READ_SCOPE],
        )
        auth.register_binding(
            charlie_bearer,
            actor_id=QUAL_CHARLIE_ID,
            namespace=QUAL_NAMESPACE,
            expected_identity="mbx-charlie",
            scopes=[MAILBOX_READ_SCOPE],
        )
        auth.register_binding(
            no_scope_bearer,
            actor_id="dave",
            namespace=QUAL_NAMESPACE,
            expected_identity="mbx-dave",
            scopes=["unrelated:read"],
        )

        base_policy = FilePolicy(
            {
                QUAL_ALICE_PRINCIPAL: {
                    "projects": {QUAL_PROJECT_ID: ["read"], QUAL_GMAIL_PROJECT_ID: ["read"]},
                    "programs": [MAILBOX_LOOKUP_REUSE_PROGRAM_ID],
                },
                QUAL_BOB_PRINCIPAL: {
                    "projects": {QUAL_PROJECT_ID: ["read"]},
                    "programs": [MAILBOX_LOOKUP_REUSE_PROGRAM_ID],
                },
                QUAL_CHARLIE_PRINCIPAL: {
                    "projects": {QUAL_PROJECT_ID: ["read"]},
                    "programs": [MAILBOX_LOOKUP_REUSE_PROGRAM_ID],
                },
                f"{QUAL_NAMESPACE}/dave": {
                    "projects": {QUAL_PROJECT_ID: ["read"]},
                    "programs": [],
                },
            }
        )
        policy = auth.wrap_policy(base_policy)
        secrets_port = MemorySecrets(
            {
                "mbx_alice_ref": "synth-alice-mbx-cred",
                "mbx_bob_ref": "synth-bob-mbx-cred",
            }
        )
        gateway = Gateway(
            catalog,
            policy,
            secrets_port,
            {
                MAILBOX_ADAPTER_KIND: mbx_adapter,
                GMAIL_ADAPTER_KIND: gmail_adapter,
            },
        )

        ops = {op_id: catalog.operation(QUAL_PROJECT_ID, op_id) for op_id in COLLECTIVE_MAILBOX_OPERATIONS}
        gmail_ops = {op_id: catalog.operation(QUAL_GMAIL_PROJECT_ID, op_id) for op_id in GMAIL_CONTRACT_OPERATIONS}
        assert all(ops.values()) and all(gmail_ops.values())

        async def _execute_qualification(base_url: str) -> dict[str, Any]:
            # 0. Served 3-tool MCP surface checks
            health_r = httpx.get(f"{base_url}/health", timeout=5.0)
            unauth_r = httpx.post(f"{base_url}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, timeout=5.0)
            tools = await _mcp_list_tools(base_url, alice_bearer)
            assert health_r.status_code == 200
            assert unauth_r.status_code == 401
            assert tools == sorted(TOOL_NAMES)

            # Independent baseline read-state snapshot BEFORE any MCP calls
            snap_initial = store.capture_read_state_snapshot()

            # ---- MAIL-01-1: Describe all 5 Collective Mailbox + 5 Gmail contracts via served MCP
            mbx_described: dict[str, str] = {}
            for op_id in COLLECTIVE_MAILBOX_OPERATIONS:
                is_err, body = await _mcp_call(
                    base_url,
                    alice_bearer,
                    "custodium.describe",
                    {"id": f"{QUAL_PROJECT_ID}:{op_id}", "sections": ["summary", "input", "output", "effects"]},
                )
                assert not is_err, body
                assert body["object"]["input_schema"]["additionalProperties"] is False
                assert body["object"]["output_schema"]["additionalProperties"] is False
                assert body["object"]["effects"]["risk_class"] == "read"
                assert body["object"]["effects"]["idempotency"] == "read_only"
                mbx_described[op_id] = body["object"]["contract_digest"]

            gmail_described: dict[str, str] = {}
            for op_id in GMAIL_CONTRACT_OPERATIONS:
                is_err, body = await _mcp_call(
                    base_url,
                    alice_bearer,
                    "custodium.describe",
                    {"id": f"{QUAL_GMAIL_PROJECT_ID}:{op_id}", "sections": ["summary", "input", "output", "effects"]},
                )
                assert not is_err, body
                assert body["object"]["input_schema"]["additionalProperties"] is False
                assert body["object"]["output_schema"]["additionalProperties"] is False
                gmail_described[op_id] = body["object"]["contract_digest"]

            # Prove Gmail execution fails closed (BLOCKED_EXTERNAL_CREDENTIAL / NOT_MEASURED) with 0 reads
            g_err, g_body = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(gmail_ops["mail.gmail.list"], input_data={"max_results": 5})},
            )
            assert g_err is True
            assert g_body["error"]["code"] == UNAVAILABLE
            assert g_body["error"]["details"]["reason"] == BLOCKED_EXTERNAL_CREDENTIAL
            assert gmail_adapter.backend_read_count == 0

            # Prove peek=false is refused with 0 backend reads
            reads_before_peek_false = store.backend_read_count
            pf_err, pf_body = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.get"], input_data={"message_id": "msg-alice-001", "peek": False})},
            )
            assert pf_err is True
            assert pf_body["error"]["code"] == INVALID_ARGUMENTS
            assert store.backend_read_count == reads_before_peek_false

            # ---- MAIL-01-2: Two distinct admitted personal principals (Alice & Bob) via served MCP
            # Alice exercises all 5 operations
            alice_unread_req = _v1_request(
                ops["mail.mailbox.unread"],
                input_data={"limit": 2},
                idempotency_key="mail01-alice-unread-1",
            )
            err, a_unread = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": alice_unread_req},
            )
            assert not err, a_unread
            assert a_unread["result"]["principal"] == QUAL_ALICE_PRINCIPAL
            assert a_unread["result"]["mailbox_identity"] == "mbx-alice"
            assert a_unread["result"]["unread_count"] == 3
            assert a_unread["result"]["remaining_unread"] == 1
            assert a_unread["result"]["peek"] is True
            assert a_unread["result"]["implicit_mark_read"] is False
            assert a_unread["result"]["has_more"] is True
            assert a_unread["result"]["next_cursor"] is not None

            # Exact replay check for Alice (same request, same invocation_id, 0 additional backend reads)
            reads_before_replay = store.backend_read_count
            err, a_replay = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": copy.deepcopy(alice_unread_req)},
            )
            assert not err, a_replay
            assert a_replay["replayed"] is True
            assert a_replay["invocation_id"] == a_unread["invocation_id"]
            assert store.backend_read_count == reads_before_replay

            # Changed args under same idempotency key -> IDEMPOTENCY_CONFLICT
            conflict_req = copy.deepcopy(alice_unread_req)
            conflict_req["input"] = {"limit": 1}
            err, a_conflict = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": conflict_req},
            )
            assert err is True and a_conflict["error"]["code"] == IDEMPOTENCY_CONFLICT

            # Alice unread page 2 via opaque cursor
            err, a_unread_p2 = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.unread"], input_data={"limit": 2, "cursor": a_unread["result"]["next_cursor"]})},
            )
            assert not err, a_unread_p2
            assert a_unread_p2["result"]["complete"] is True
            assert a_unread_p2["result"]["remaining_unread"] == 0
            alice_unread_ids = [m["message_id"] for m in a_unread["result"]["items"] + a_unread_p2["result"]["items"]]
            assert alice_unread_ids == ["msg-alice-001", "msg-alice-002", "msg-alice-003"]

            # Bob exercises unread, list (col-alpha + col-beta), get, lookup, attachment_read
            err, b_unread = await _mcp_call(
                base_url,
                bob_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.unread"], input_data={"limit": 10})},
            )
            assert not err, b_unread
            assert b_unread["result"]["principal"] == QUAL_BOB_PRINCIPAL
            assert b_unread["result"]["mailbox_identity"] == "mbx-bob"
            assert b_unread["result"]["unread_count"] == 2
            assert [m["message_id"] for m in b_unread["result"]["items"]] == ["msg-bob-001", "msg-bob-002"]

            err, b_lookup = await _mcp_call(
                base_url,
                bob_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.lookup"], input_data={"query": "deployment"})},
            )
            assert not err, b_lookup
            assert [m["message_id"] for m in b_lookup["result"]["items"]] == ["msg-bob-001"]

            err, b_beta = await _mcp_call(
                base_url,
                bob_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.list"], input_data={"collective": "col-beta", "limit": 5})},
            )
            assert not err, b_beta
            assert [m["message_id"] for m in b_beta["result"]["items"]] == ["msg-bob-beta-001"]

            # Unbound principal Charlie -> AUTHZ_DENIED, 0 backend reads
            reads_before_charlie = store.backend_read_count
            err, c_denied = await _mcp_call(
                base_url,
                charlie_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.unread"], input_data={"limit": 5})},
            )
            assert err is True and c_denied["error"]["code"] == AUTHZ_DENIED
            assert store.backend_read_count == reads_before_charlie

            # ---- MAIL-01-4a: Same-method parameter reuse across distinct parameter sets
            # 1) mail.mailbox.list: inbox page 1 -> inbox page 2 (opaque cursor) -> archive
            err, list_p1 = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.list"], input_data={"folder": "inbox", "limit": 2})},
            )
            assert not err, list_p1
            assert [m["message_id"] for m in list_p1["result"]["items"]] == ["msg-alice-001", "msg-alice-002"]
            assert list_p1["result"]["has_more"] is True

            err, list_p2 = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.list"], input_data={"folder": "inbox", "limit": 2, "cursor": list_p1["result"]["next_cursor"]})},
            )
            assert not err, list_p2
            assert [m["message_id"] for m in list_p2["result"]["items"]] == ["msg-alice-003"]
            assert list_p2["result"]["complete"] is True

            err, list_arch = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.list"], input_data={"folder": "archive", "limit": 5})},
            )
            assert not err, list_arch
            assert [m["message_id"] for m in list_arch["result"]["items"]] == ["msg-alice-004"]

            # 2) mail.mailbox.get: full body vs UTF-8 bounded max_bytes truncation
            err, get_full = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.get"], input_data={"message_id": "msg-alice-001"})},
            )
            assert not err, get_full
            assert get_full["result"]["truncated"] is False
            assert get_full["result"]["read_state"] == "unread"
            assert len(get_full["result"]["attachments"]) == 1

            err, get_trunc = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.get"], input_data={"message_id": "msg-alice-002", "max_bytes": 16})},
            )
            assert not err, get_trunc
            assert get_trunc["result"]["truncated"] is True
            assert get_trunc["result"]["body_bytes"] <= 16
            assert get_trunc["result"]["read_state"] == "unread"

            # 3) mail.mailbox.attachment_read: chunk 1 (offset=0, max_bytes=20) + chunk 2 (offset=20)
            err, att_c1 = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.attachment_read"], input_data={"message_id": "msg-alice-001", "attachment_id": "att-alice-1", "offset": 0, "max_bytes": 20})},
            )
            assert not err, att_c1
            assert att_c1["result"]["has_more"] is True
            assert att_c1["result"]["next_offset"] == 20
            assert att_c1["result"]["read_state"] == "unread"

            err, att_c2 = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.attachment_read"], input_data={"message_id": "msg-alice-001", "attachment_id": "att-alice-1", "offset": 20, "max_bytes": 256})},
            )
            assert not err, att_c2
            assert att_c2["result"]["has_more"] is False
            reassembled = base64.b64decode(att_c1["result"]["content_b64"]) + base64.b64decode(att_c2["result"]["content_b64"])
            assert _sha256_prefixed(reassembled) == att_c1["result"]["artifact_sha256"]

            # 4) Reusable admitted QuickJS program via mode="run" + mode="reuse" with expected_contract_digest
            prog_desc_err, prog_desc = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.describe",
                {"id": MAILBOX_LOOKUP_REUSE_PROGRAM_ID, "sections": ["summary", "input", "output"]},
            )
            assert not prog_desc_err, prog_desc
            prog_digest = prog_desc["object"]["contract_digest"]

            err, reuse_set_1 = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {
                    "mode": "run",
                    "program_id": MAILBOX_LOOKUP_REUSE_PROGRAM_ID,
                    "arguments": {"project_id": QUAL_PROJECT_ID, "thread_id": "thr-alice-1"},
                },
            )
            assert not err, reuse_set_1
            assert reuse_set_1["result"]["message_ids"] == ["msg-alice-001", "msg-alice-002"]

            err, reuse_set_2 = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {
                    "mode": "reuse",
                    "program_id": MAILBOX_LOOKUP_REUSE_PROGRAM_ID,
                    "expected_contract_digest": prog_digest,
                    "arguments": {"project_id": QUAL_PROJECT_ID, "sender": "security@collective.invalid"},
                },
            )
            assert not err, reuse_set_2
            assert reuse_set_2["result"]["message_ids"] == ["msg-alice-003"]
            assert reuse_set_1["request"]["contract_digest"] == reuse_set_2["request"]["contract_digest"] == prog_digest

            # ---- MAIL-01-4b: Focused cross-principal / thread / attachment / collective / cursor refusals (0 backend reads!)
            reads_before_refusals = store.backend_read_count
            refusal_cases: list[tuple[str, str, dict[str, Any], set[str]]] = [
                ("cross_principal_get", "mail.mailbox.get", {"message_id": "msg-bob-001"}, {NOT_FOUND, AUTHZ_DENIED}),
                ("cross_principal_thread_list", "mail.mailbox.list", {"thread_id": "thr-bob-1"}, {NOT_FOUND, AUTHZ_DENIED}),
                ("cross_principal_thread_unread", "mail.mailbox.unread", {"thread_id": "thr-bob-1"}, {NOT_FOUND, AUTHZ_DENIED}),
                ("cross_principal_thread_lookup", "mail.mailbox.lookup", {"thread_id": "thr-bob-1"}, {NOT_FOUND, AUTHZ_DENIED}),
                ("cross_principal_attachment", "mail.mailbox.attachment_read", {"message_id": "msg-bob-001", "attachment_id": "att-bob-1"}, {NOT_FOUND, AUTHZ_DENIED}),
                ("cross_attachment_on_own_msg", "mail.mailbox.attachment_read", {"message_id": "msg-alice-001", "attachment_id": "att-bob-1"}, {NOT_FOUND, AUTHZ_DENIED}),
                ("restricted_thread_list", "mail.mailbox.list", {"thread_id": "thr-restricted-9"}, {NOT_FOUND, AUTHZ_DENIED}),
                ("restricted_thread_lookup", "mail.mailbox.lookup", {"thread_id": "thr-restricted-9"}, {NOT_FOUND, AUTHZ_DENIED}),
                ("restricted_msg_get", "mail.mailbox.get", {"message_id": "msg-restricted-900"}, {NOT_FOUND, AUTHZ_DENIED}),
                ("out_of_scope_collective_list", "mail.mailbox.list", {"collective": "col-beta"}, {AUTHZ_DENIED}),
                ("out_of_scope_collective_unread", "mail.mailbox.unread", {"collective": "col-beta"}, {AUTHZ_DENIED}),
                ("out_of_scope_collective_get", "mail.mailbox.get", {"collective": "col-beta", "message_id": "msg-bob-beta-001"}, {AUTHZ_DENIED}),
                ("out_of_scope_collective_lookup", "mail.mailbox.lookup", {"collective": "col-beta", "query": "private"}, {AUTHZ_DENIED}),
                ("out_of_scope_collective_attachment", "mail.mailbox.attachment_read", {"collective": "col-beta", "message_id": "msg-bob-beta-001", "attachment_id": "att-bob-1"}, {AUTHZ_DENIED}),
            ]
            refusal_results: dict[str, str] = {}
            for label, op_id, inp, expected_codes in refusal_cases:
                r_err, r_body = await _mcp_call(
                    base_url,
                    alice_bearer,
                    "custodium.execute",
                    {"capability_request": _v1_request(ops[op_id], input_data=inp)},
                )
                assert r_err is True, f"{label} unexpectedly succeeded: {r_body}"
                code = r_body["error"]["code"]
                assert code in expected_codes, f"{label}: got {code}, expected {expected_codes}"
                refusal_results[label] = code

            # Stolen cursor replay: Bob tries to use Alice's opaque pagination cursor -> AUTHZ_DENIED, 0 reads
            sc_err, sc_body = await _mcp_call(
                base_url,
                bob_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.list"], input_data={"folder": "inbox", "limit": 2, "cursor": list_p1["result"]["next_cursor"]})},
            )
            assert sc_err is True and sc_body["error"]["code"] == AUTHZ_DENIED
            refusal_results["stolen_cursor_cross_principal"] = sc_body["error"]["code"]

            # Missing scope caller -> AUTHZ_DENIED, 0 reads
            ns_err, ns_body = await _mcp_call(
                base_url,
                no_scope_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.list"], input_data={"limit": 5})},
            )
            assert ns_err is True and ns_body["error"]["code"] == AUTHZ_DENIED
            refusal_results["missing_scope_caller"] = ns_body["error"]["code"]

            refusal_backend_reads = store.backend_read_count - reads_before_refusals
            assert refusal_backend_reads == 0

            # Independent BEFORE/AFTER read-state snapshot verification across ALL reads & refusals
            snap_after_reads = store.capture_read_state_snapshot()
            nonmutation_before_fresh = verify_read_state_unchanged(snap_initial, snap_after_reads)
            assert nonmutation_before_fresh["byte_identical"] is True

            # ---- MAIL-01-4c: Fresh-data verification on live served server (zero restart)
            fresh_msg = MailboxMessage(
                message_id="msg-alice-fresh-005",
                thread_id="thr-alice-fresh",
                collective="col-alpha",
                owner_principal=QUAL_ALICE_PRINCIPAL,
                folder="inbox",
                sender="alerts@collective.invalid",
                recipients=("alice@collective.invalid",),
                subject="Fresh live arrival verification",
                body="Live injected fresh message body verified through served MCP.",
                created_at="2026-12-09T12:00:00Z",
                read_state="unread",
            )
            store.add_message(fresh_msg)
            snap_after_inject = store.capture_read_state_snapshot()
            assert snap_after_inject["per_principal"][QUAL_ALICE_PRINCIPAL]["unread_count"] == 4
            assert snap_after_inject["per_principal"][QUAL_BOB_PRINCIPAL]["unread_count"] == 3

            err, fresh_unread = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.unread"], input_data={"limit": 10})},
            )
            assert not err, fresh_unread
            assert fresh_unread["result"]["unread_count"] == 4
            assert "msg-alice-fresh-005" in [m["message_id"] for m in fresh_unread["result"]["items"]]

            err, fresh_get = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.get"], input_data={"message_id": "msg-alice-fresh-005"})},
            )
            assert not err, fresh_get
            assert fresh_get["result"]["body_sha256"] == fresh_msg.body_sha256
            assert fresh_get["result"]["read_state"] == "unread"

            # Same-method reuse on fresh message via admitted QuickJS program
            err, fresh_reuse = await _mcp_call(
                base_url,
                alice_bearer,
                "custodium.execute",
                {
                    "mode": "reuse",
                    "program_id": MAILBOX_LOOKUP_REUSE_PROGRAM_ID,
                    "expected_contract_digest": prog_digest,
                    "arguments": {"project_id": QUAL_PROJECT_ID, "query": "live arrival"},
                },
            )
            assert not err, fresh_reuse
            assert fresh_reuse["result"]["message_ids"] == ["msg-alice-fresh-005"]

            # Bob's unread count in col-alpha remains unaffected by Alice's fresh arrival
            err, bob_after_fresh = await _mcp_call(
                base_url,
                bob_bearer,
                "custodium.execute",
                {"capability_request": _v1_request(ops["mail.mailbox.unread"], input_data={"limit": 10})},
            )
            assert not err, bob_after_fresh
            assert bob_after_fresh["result"]["unread_count"] == 2
            assert "msg-alice-fresh-005" not in [m["message_id"] for m in bob_after_fresh["result"]["items"]]

            # Independent AFTER fresh-reads snapshot: still byte-identical to post-inject snapshot
            snap_after_fresh_reads = store.capture_read_state_snapshot()
            nonmutation_after_fresh = verify_read_state_unchanged(snap_after_inject, snap_after_fresh_reads)
            assert nonmutation_after_fresh["byte_identical"] is True

            # Non-vacuity control: an explicit admin mark_read DOES change the snapshot digest
            store.admin_mark_read(collective="col-alpha", message_id="msg-alice-fresh-005")
            snap_after_admin_mut = store.capture_read_state_snapshot()
            mut_check = verify_read_state_unchanged(snap_after_fresh_reads, snap_after_admin_mut)
            assert mut_check["byte_identical"] is False
            assert mut_check["unread_counts_before"][QUAL_ALICE_PRINCIPAL] == 4
            assert mut_check["unread_counts_after"][QUAL_ALICE_PRINCIPAL] == 3

            # Revocation check: revoking Bob immediately blocks /mcp (HTTP 401) and prior invocation release
            auth.revoke(QUAL_BOB_PRINCIPAL)
            reads_before_revoked = store.backend_read_count
            rev_http = httpx.post(
                f"{base_url}/mcp",
                headers={"Authorization": f"Bearer {bob_bearer}"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                timeout=5.0,
            )
            assert rev_http.status_code == 401
            assert store.backend_read_count == reads_before_revoked

            return {
                "served_mcp": {
                    "health_status": health_r.status_code,
                    "unauthenticated_status": unauth_r.status_code,
                    "tools": tools,
                    "collective_mailbox_operations": list(COLLECTIVE_MAILBOX_OPERATIONS),
                    "gmail_contract_operations": list(GMAIL_CONTRACT_OPERATIONS),
                    "reusable_program_id": MAILBOX_LOOKUP_REUSE_PROGRAM_ID,
                    "reusable_program_contract_digest": prog_reg["contract_digest"],
                },
                "mail01_1": {
                    "verdict": "PASS_CONTRACTS_REGISTERED_AND_VALIDATED",
                    "collective_mailbox_contracts": mbx_described,
                    "collective_mailbox_semantics": collective_mailbox_provider_semantics(),
                    "gmail_contracts": gmail_described,
                    "gmail_semantics": gmail_provider_semantics(),
                    "peek_false_refused_code": pf_body["error"]["code"],
                    "peek_false_backend_reads": 0,
                    "gmail_unbound_fail_closed_code": g_body["error"]["code"],
                    "gmail_unbound_backend_reads": gmail_adapter.backend_read_count,
                },
                "mail01_2": {
                    "verdict": "PASS",
                    "principals": [
                        {
                            "principal": QUAL_ALICE_PRINCIPAL,
                            "mailbox_identity": a_unread["result"]["mailbox_identity"],
                            "unread_count": a_unread["result"]["unread_count"],
                            "unread_ids_paginated": alice_unread_ids,
                            "invocation_id": a_unread["invocation_id"],
                        },
                        {
                            "principal": QUAL_BOB_PRINCIPAL,
                            "mailbox_identity": b_unread["result"]["mailbox_identity"],
                            "unread_count_col_alpha": b_unread["result"]["unread_count"],
                            "lookup_ids": [m["message_id"] for m in b_lookup["result"]["items"]],
                            "col_beta_ids": [m["message_id"] for m in b_beta["result"]["items"]],
                            "invocation_id": b_unread["invocation_id"],
                        },
                    ],
                    "exact_replay_verified": True,
                    "idempotency_conflict_code": a_conflict["error"]["code"],
                    "unbound_principal_refusal_code": c_denied["error"]["code"],
                    "unbound_principal_backend_reads": 0,
                    "revoked_principal_http_status": rev_http.status_code,
                    "revoked_principal_backend_reads": 0,
                },
                "mail01_3": {
                    "verdict": NOT_MEASURED,
                    "reason": BLOCKED_EXTERNAL_CREDENTIAL,
                    "gmail_contracts_registered_count": len(gmail_described),
                    "live_gmail_execution_attempts": 0,
                    "note": "Live Gmail OAuth credentials are not provisioned; contract schemas are registered and fail closed.",
                },
                "mail01_4": {
                    "verdict": "PASS",
                    "refusal_cases_count": len(refusal_results),
                    "refusal_results": refusal_results,
                    "refusal_backend_reads": refusal_backend_reads,
                    "read_state_nonmutation_initial": nonmutation_before_fresh,
                    "read_state_nonmutation_after_fresh": nonmutation_after_fresh,
                    "snapshot_nonvacuity_mutation_detected": not mut_check["byte_identical"],
                    "parameter_reuse": {
                        "direct_list_pages_disjoint": True,
                        "direct_list_archive_distinct": True,
                        "direct_get_utf8_truncation_verified": get_trunc["result"]["truncated"],
                        "direct_attachment_chunk_sha256_verified": True,
                        "program_reuse_contract_digest": prog_digest,
                        "program_reuse_param_set_1_ids": reuse_set_1["result"]["message_ids"],
                        "program_reuse_param_set_2_ids": reuse_set_2["result"]["message_ids"],
                        "program_reuse_fresh_param_set_ids": fresh_reuse["result"]["message_ids"],
                    },
                    "fresh_data": {
                        "injected_message_id": fresh_msg.message_id,
                        "alice_unread_before": 3,
                        "alice_unread_after_inject": fresh_unread["result"]["unread_count"],
                        "fresh_body_sha256_matched": fresh_get["result"]["body_sha256"] == fresh_msg.body_sha256,
                        "bob_unaffected": bob_after_fresh["result"]["unread_count"] == 2,
                    },
                },
            }

        with _ServedMcpContext(gateway, auth) as srv:
            results = asyncio.run(_execute_qualification(srv.base_url))

    receipt: dict[str, Any] = {
        "schema": QUAL_RECEIPT_SCHEMA,
        "capability": "MAIL-01",
        "work_item_id": "2f110fca-9276-493a-a53c-8cd332a073cf",
        "repo": "Arcanada-one/custodium-arcana",
        "repo_head": _repo_head(),
        "custodium_version": __version__,
        "profile": PROFILE,
        "source_class": "scoped_collective_mailbox_fixture_and_gmail_contract_schemas",
        "results": results,
        "honest_boundaries": {
            "mail01_3_live_gmail_oauth": NOT_MEASURED,
            "mail01_3_reason": BLOCKED_EXTERNAL_CREDENTIAL,
            "live_collective_mailbox_production_service": NOT_MEASURED,
            "deployed_cli_mailbox_binding": NOT_MEASURED,
            "gmail_contract_schemas_registered_and_validated": True,
            "secrets_present": False,
            "notes": [
                "Collective Mailbox contracts (MAIL-01-1), multi-principal checks (MAIL-01-2), and isolation/"
                "nonmutation/fresh-data/parameter-reuse checks (MAIL-01-4) ran over served 3-tool Streamable HTTP "
                "MCP /mcp with AuthArcanaAuthPort.",
                "Gmail provider-contract schemas are declared, admitted, registered, and fail-closed verified; "
                "live Gmail OAuth execution (MAIL-01-3) is NOT_MEASURED / BLOCKED_EXTERNAL_CREDENTIAL.",
            ],
        },
        "verdict": "PASS_COLLECTIVE_MAILBOX_SERVED_MCP_QUALIFICATION_GMAIL_NOT_MEASURED",
    }

    serialized = json.dumps(receipt, sort_keys=True)
    for sentinel in secret_sentinels:
        if sentinel in serialized:
            raise RuntimeError("secret or bearer token leaked into qualification receipt")
    return receipt


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m custodium.adapters_mailbox",
        description="Run reproducible MAIL-01 Collective Mailbox qualification over served 3-tool MCP.",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output JSON receipt path.",
    )
    args = ap.parse_args(argv)
    receipt = run_mail01_mailbox_qualification()
    text = json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        os.chmod(args.out, 0o644)
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
