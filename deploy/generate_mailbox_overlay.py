#!/usr/bin/env python3
"""Deterministic single-roster generator for Custodium Collective Mailbox overlays (25 ops).

Reads a caller roster JSON (``custodium.mailbox-roster/1``) and deterministically writes
into ``--out-dir``:
  - ``policy/prod-policy.json``
  - ``policy/POLICY-ADMISSION.json``
  - ``secrets-map.json``
  - ``seed/projects/collective-mailbox.json`` (all 25 ``mail.mailbox.*`` operations)
  - ``seed/SEED-MANIFEST.json`` (including ``projects/pages-arcana.json`` if present)
  - ``ADMITTED-OVERLAY.json`` (SHA-256 digests only; never stores private contents)

Pure Python standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

ROSTER_SCHEMA = "custodium.mailbox-roster/1"
OAUTH_PAIRS_SCHEMA = "custodium-oauth-pairs/1"
OAUTH_PRESERVED_KEYS = (
    "schema",
    "issuer",
    "audience",
    "jwks_url",
    "required_scope",
    "scopes_supported",
    "authorization_servers",
    "resource_metadata_url",
    "resource_documentation",
)
DEFAULT_BASE_URL = "https://collective.arcanada.ai"
DEFAULT_MAILBOX_ADMITTED_BY = "pending-devil-co-ack-re-14065"
DEFAULT_PAGES_ADMITTED_BY = (
    "DEVIL-Arcana m3-stage-a-review-20261214 addendum 23:10Z (collective-mailbox babd2bbd54)"
)

# The read program mail.tick.open: its package (byte copy of custodium-programs) and the operations it calls, each
# bound to the interface "<operation id>/1". Only the primary cards are bound; tenant cards do not change.
TICK_PROGRAM = "mail.tick.open"
TICK_PACKAGE_DIR = Path(__file__).resolve().parent / "programs" / TICK_PROGRAM / "2"
TICK_MAIL_OPERATIONS = (
    "mail.mailbox.get_history",
    "mail.mailbox.get_thread",
    "mail.mailbox.peek_direct",
    "mail.mailbox.unread_count",
)
TICK_MUNERAL_OPERATIONS = ("muneral.task.comments.list", "muneral.task.get")

_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_SAFE_PROJECT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_VALID_EFFECTS = frozenset({"read", "write_reversible", "write_irreversible"})
_FORBIDDEN_ENV_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "SHELL",
        "TMPDIR",
        "ENV",
        "BASH_ENV",
        "IFS",
        "SHELLOPTS",
        "GCONV_PATH",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "NODE_OPTIONS",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
    }
)
_FORBIDDEN_ENV_PREFIXES = ("LD_", "PYTHON")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_policy_sha256(policy_doc: dict[str, Any]) -> str:
    norm_actors: dict[str, dict[str, Any]] = {}
    for principal in sorted(policy_doc.get("actors", {})):
        grant = policy_doc["actors"][principal]
        norm_grant: dict[str, Any] = {}
        if "projects" in grant:
            norm_grant["projects"] = {
                proj: sorted(set(effects))
                for proj, effects in sorted(grant["projects"].items())
            }
        for list_key in ("visible", "programs", "capabilities"):
            if list_key in grant:
                norm_grant[list_key] = sorted(set(grant[list_key]))
        norm_actors[principal] = norm_grant
    canon = {
        "enforce_capabilities": bool(policy_doc.get("enforce_capabilities", False)),
        "actors": norm_actors,
    }
    return _sha256_bytes(json.dumps(canon, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def _message_schema() -> dict[str, Any]:
    """Canonical message object output schema including ``in_reply_to`` and ``metadata``."""
    return {
        "type": "object",
        "properties": {
            "id": {"type": "integer"},
            "channel": {"type": "string"},
            "from_agent": {"type": "string"},
            "to_agent": {"type": ["string", "null"]},
            "kind": {"type": "string"},
            "thread_id": {"type": ["integer", "null"]},
            "in_reply_to": {"type": ["integer", "null"]},
            "body": {"type": "string"},
            "metadata": {"type": "object"},
            "created_at": {"type": "string"},
        },
        "required": ["id", "channel", "from_agent", "kind", "body", "created_at"],
    }


def _task_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "id": {"type": "integer"},
            "title": {"type": "string"},
            "details": {"type": ["string", "null"]},
            "status": {"type": "string"},
            "channel": {"type": "string"},
            "assignee": {"type": ["string", "null"]},
            "created_by": {"type": ["string", "null"]},
            "from_agent": {"type": ["string", "null"]},
            "in_reply_to": {"type": ["integer", "null"]},
            "metadata": {"type": "object"},
            "created_at": {"type": "string"},
            "updated_at": {"type": ["string", "null"]},
        },
        "required": ["id", "status"],
    }


def _state_schema(*, include_scope: bool) -> dict[str, Any]:
    props: dict[str, Any] = {
        "agent": {"type": "string"},
        "message_id": {"type": "integer"},
        "thread_id": {"type": ["integer", "null"]},
        "read": {"type": "boolean"},
        "cursor_read": {"type": "boolean"},
        "read_at": {"type": ["string", "null"]},
        "archived": {"type": "boolean"},
        "archived_at": {"type": ["string", "null"]},
        "handled": {"type": "boolean"},
        "handled_at": {"type": ["string", "null"]},
        "disposition": {"type": ["string", "null"]},
        "updated_at": {"type": ["string", "null"]},
    }
    if include_scope:
        props["scope"] = {"type": "string"}
        props["affected_ids"] = {"type": "array", "items": {"type": "integer"}}
    return {
        "type": "object",
        "properties": props,
        "required": ["agent", "message_id", "read", "archived", "handled"],
    }


def _auth_block(
    callers: dict[str, dict[str, Any]],
    *,
    identity_field: str = "name",
    identity_check_path: str | None = "/api/whoami",
    response_identity_field: str | None = None,
) -> dict[str, Any]:
    auth: dict[str, Any] = {
        "header": "Authorization",
        "scheme": "Bearer",
        "identity_field": identity_field,
    }
    if identity_check_path is not None:
        auth["identity_check_path"] = identity_check_path
    if response_identity_field is not None:
        auth["response_identity_field"] = response_identity_field
    auth["callers"] = callers
    return auth


def _op(
    *,
    operation_id: str,
    version: str,
    title: str,
    purpose: str,
    description: str,
    tags: list[str],
    use_cases: list[str],
    input_schema: dict[str, Any],
    output_schema: dict[str, Any],
    risk_class: str,
    idempotency: str,
    adapter_kind: str,
    adapter_config: dict[str, Any],
) -> dict[str, Any]:
    return {
        "operation_id": operation_id,
        "version": version,
        "doc": {
            "title": title,
            "purpose": purpose,
            "description": description,
            "tags": tags,
            "use_cases": use_cases,
            "owner_route": "arcanada/Custodium-Brain",
        },
        "exec": {
            "input_schema": input_schema,
            "output_schema": output_schema,
            "risk_class": risk_class,
            "idempotency": idempotency,
            "data_class": "internal",
            "direct_call": True,
            "adapter": {
                "kind": adapter_kind,
                "config": adapter_config,
            },
        },
    }


def build_mailbox_operations(callers: dict[str, dict[str, Any]], base_url: str) -> list[dict[str, Any]]:
    """Build all 25 canonical ``mail.mailbox.*`` operations from a single caller map."""
    msg_schema = _message_schema()
    task_schema = _task_schema()

    def _http_cfg(
        path: str,
        *,
        auth: dict[str, Any],
        timeout_s: int = 10,
        query: dict[str, str] | None = None,
        fixed_query: dict[str, str] | None = None,
        response_presence: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        cfg: dict[str, Any] = {"base_url": base_url, "path": path, "timeout_s": timeout_s, "auth": auth}
        if query:
            cfg["query"] = query
        if fixed_query:
            cfg["fixed_query"] = fixed_query
        if response_presence:
            cfg["response_presence"] = response_presence
        return cfg

    def _write_cfg(
        method: str,
        path: str,
        *,
        auth: dict[str, Any],
        timeout_s: int = 10,
        query: dict[str, str] | None = None,
        fixed_query: dict[str, str] | None = None,
        body_fields: list[str] | None = None,
        forward_idempotency_key: bool | None = None,
        response_presence: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        cfg: dict[str, Any] = {
            "base_url": base_url,
            "method": method,
            "path": path,
            "timeout_s": timeout_s,
            "auth": auth,
        }
        if query:
            cfg["query"] = query
        if fixed_query:
            cfg["fixed_query"] = fixed_query
        if body_fields is not None:
            cfg["body_fields"] = body_fields
        if forward_idempotency_key is not None:
            cfg["forward_idempotency_key"] = forward_idempotency_key
        if response_presence:
            cfg["response_presence"] = response_presence
        return cfg

    # The address of a webhook can itself be the key to it: a profile says only whether one is set, and the gateway,
    # which keeps every answer, never sees more than that.
    webhook_presence = {"webhook_url": "webhook_set"}

    ops: list[dict[str, Any]] = [
        # --- A. 12 existing live operations ---
        # 1. whoami
        _op(
            operation_id="mail.mailbox.whoami",
            version="6",
            title="Who am I in the Collective Mailbox",
            purpose="Return the caller's own mailbox agent profile",
            description=(
                "Reads GET /api/whoami with the caller's own mailbox credential. The answer is released "
                "only when its name equals the agent bound to the caller; otherwise the call fails closed. "
                "Read only, no mail is marked read. webhook_set says whether a webhook address is set; the "
                "address itself is not returned."
            ),
            tags=["mail", "mailbox", "collective", "whoami", "identity", "read"],
            use_cases=["check which mailbox agent I am", "verify my mailbox binding"],
            input_schema={"type": "object", "additionalProperties": False, "properties": {}},
            output_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "description": {"type": ["string", "null"]},
                    "created_at": {"type": ["string", "null"]},
                    "last_seen": {"type": ["string", "null"]},
                    "webhook_set": {"type": "boolean"},
                },
                "required": ["name"],
            },
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/whoami",
                auth=_auth_block(callers, identity_field="name", identity_check_path=None),
                response_presence=webhook_presence,
            ),
        ),
        # 2. peek_new (v3)
        _op(
            operation_id="mail.mailbox.peek_new",
            version="4",
            title="Peek unread Collective Mailbox messages",
            purpose="Read unread messages for the caller without advancing read cursors",
            description=(
                "Reads GET /api/messages/unread with peek=true fixed by contract. Supports optional "
                "channel, limit, direct_only, and mentions filters without advancing cursors."
            ),
            tags=["mail", "mailbox", "collective", "unread", "peek", "read"],
            use_cases=["check unread mail without marking read", "peek direct messages or mentions"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "channel": {"type": "string", "minLength": 1, "maxLength": 128},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                    "direct_only": {"type": "boolean"},
                    "mentions": {"type": "boolean"},
                },
            },
            output_schema={
                "type": "object",
                "properties": {
                    "agent": {"type": "string"},
                    "messages": {"type": "array", "items": msg_schema},
                    "count": {"type": "integer"},
                    "remaining": {"type": "integer"},
                },
                "required": ["agent", "messages", "count"],
            },
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/messages/unread",
                fixed_query={"peek": "true"},
                query={
                    "channel": "channel",
                    "limit": "limit",
                    "direct_only": "direct_only",
                    "mentions": "mentions",
                },
                auth=_auth_block(callers, identity_field="agent", identity_check_path=None),
            ),
        ),
        # 3. get_history (v3)
        _op(
            operation_id="mail.mailbox.get_history",
            version="4",
            title="Get Collective Mailbox message history",
            purpose="Read message history with optional channel, direct, mention, sent, and peer filters",
            description=(
                "Reads GET /api/messages using the caller's bound mailbox credential after pre-dispatch "
                "identity verification. Supports channel, limit, before_id, direct_only, mentions, sent, "
                "and with_agent filters."
            ),
            tags=["mail", "mailbox", "collective", "history", "messages", "read"],
            use_cases=["read recent channel history", "view conversation history with a peer agent"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "channel": {"type": "string", "minLength": 1, "maxLength": 128},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                    "before_id": {"type": "integer", "minimum": 1},
                    "direct_only": {"type": "boolean"},
                    "mentions": {"type": "boolean"},
                    "sent": {"type": "boolean"},
                    "with_agent": {"type": "string", "minLength": 1, "maxLength": 128},
                },
            },
            output_schema={"type": "array", "items": msg_schema},
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/messages",
                query={
                    "channel": "channel",
                    "limit": "limit",
                    "before_id": "before_id",
                    "direct_only": "direct_only",
                    "mentions": "mentions",
                    "sent": "sent",
                    "with_agent": "with_agent",
                },
                auth=_auth_block(callers, identity_field="name", identity_check_path="/api/whoami"),
            ),
        ),
        # 4. get_thread (v3)
        _op(
            operation_id="mail.mailbox.get_thread",
            version="4",
            title="Get Collective Mailbox message thread",
            purpose="Read a complete message thread by any message id in that thread",
            description=(
                "Reads GET /api/threads/{message_id} with the caller's bound mailbox credential after "
                "pre-dispatch identity verification. Returns root_id and all visible thread messages "
                "including metadata and in_reply_to."
            ),
            tags=["mail", "mailbox", "collective", "thread", "read"],
            use_cases=["inspect full discussion thread for a message id"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {"message_id": {"type": "integer", "minimum": 1}},
                "required": ["message_id"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "thread_id": {"type": "integer"},
                    "messages": {"type": "array", "items": msg_schema},
                },
                "required": ["thread_id", "messages"],
            },
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/threads/{message_id}",
                auth=_auth_block(callers, identity_field="name", identity_check_path="/api/whoami"),
            ),
        ),
        # 5. list_agents (v3)
        _op(
            operation_id="mail.mailbox.list_agents",
            version="5",
            title="List Collective Mailbox agents",
            purpose="List registered agents in the Collective Mailbox directory",
            description="Reads GET /api/agents with the caller's bound credential after /api/whoami check.",
            tags=["mail", "mailbox", "collective", "agents", "directory", "read"],
            use_cases=["list mailbox agents and slugs"],
            input_schema={"type": "object", "additionalProperties": False, "properties": {}},
            output_schema={
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "description": {"type": ["string", "null"]},
                        "created_at": {"type": ["string", "null"]},
                        "last_seen": {"type": ["string", "null"]},
                        "webhook_set": {"type": "boolean"},
                    },
                    "required": ["name"],
                },
            },
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/agents",
                auth=_auth_block(callers, identity_field="name", identity_check_path="/api/whoami"),
                response_presence=webhook_presence,
            ),
        ),
        # 6. list_channels (v3)
        _op(
            operation_id="mail.mailbox.list_channels",
            version="4",
            title="List Collective Mailbox channels",
            purpose="List available channels in the Collective Mailbox",
            description="Reads GET /api/channels with the caller's bound credential after /api/whoami check.",
            tags=["mail", "mailbox", "collective", "channels", "read"],
            use_cases=["list available mailbox channels"],
            input_schema={"type": "object", "additionalProperties": False, "properties": {}},
            output_schema={
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "topic": {"type": ["string", "null"]},
                        "created_by": {"type": ["string", "null"]},
                        "created_at": {"type": ["string", "null"]},
                    },
                    "required": ["name"],
                },
            },
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/channels",
                auth=_auth_block(callers, identity_field="name", identity_check_path="/api/whoami"),
            ),
        ),
        # 7. list_tasks (v3)
        _op(
            operation_id="mail.mailbox.list_tasks",
            version="4",
            title="List Collective Mailbox tasks",
            purpose="List mailbox tasks filtered by status, assignee, channel, and limit",
            description="Reads GET /api/tasks with the caller's bound credential after /api/whoami check.",
            tags=["mail", "mailbox", "collective", "tasks", "read"],
            use_cases=["list open or claimed mailbox tasks"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "status": {"type": "string", "minLength": 1, "maxLength": 64},
                    "assignee": {"type": "string", "minLength": 1, "maxLength": 128},
                    "channel": {"type": "string", "minLength": 1, "maxLength": 128},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                },
            },
            output_schema={"type": "array", "items": task_schema},
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/tasks",
                query={"status": "status", "assignee": "assignee", "channel": "channel", "limit": "limit"},
                auth=_auth_block(callers, identity_field="name", identity_check_path="/api/whoami"),
            ),
        ),
        # 8. read_new (v3)
        _op(
            operation_id="mail.mailbox.read_new",
            version="4",
            title="Read and acknowledge unread Collective Mailbox messages",
            purpose="Read unread messages and advance cursors or mark filtered items read",
            description=(
                "Calls GET /api/messages/unread with peek=false fixed by contract (side-effecting read). "
                "Supports channel, limit, direct_only, and mentions filters; filtered reads mark returned "
                "items read without skipping unrelated broadcasts."
            ),
            tags=["mail", "mailbox", "collective", "unread", "read_new", "write"],
            use_cases=["read new mailbox messages and advance read cursor"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "channel": {"type": "string", "minLength": 1, "maxLength": 128},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                    "direct_only": {"type": "boolean"},
                    "mentions": {"type": "boolean"},
                },
            },
            output_schema={
                "type": "object",
                "properties": {
                    "agent": {"type": "string"},
                    "messages": {"type": "array", "items": msg_schema},
                    "count": {"type": "integer"},
                    "remaining": {"type": "integer"},
                },
                "required": ["agent", "messages", "count"],
            },
            risk_class="write_reversible",
            idempotency="unsupported",
            adapter_kind="http_write",
            adapter_config=_write_cfg(
                "GET",
                "/api/messages/unread",
                fixed_query={"peek": "false"},
                query={
                    "channel": "channel",
                    "limit": "limit",
                    "direct_only": "direct_only",
                    "mentions": "mentions",
                },
                auth=_auth_block(
                    callers,
                    identity_field="name",
                    identity_check_path="/api/whoami",
                    response_identity_field="agent",
                ),
            ),
        ),
        # 9. send_message (v3 — target_key + forward_idempotency_key: true)
        _op(
            operation_id="mail.mailbox.send_message",
            version="4",
            title="Send a Collective Mailbox message",
            purpose="Send a channel or direct message as the authenticated caller with idempotency deduplication",
            description=(
                "Posts to POST /api/messages using the caller's bound mailbox credential. Sender identity "
                "is derived strictly from the credential and never accepted from caller arguments. Safe "
                "retries with the same idempotency key return the original message without duplication."
            ),
            tags=["mail", "mailbox", "collective", "send", "message", "write"],
            use_cases=["send a direct message to another agent", "post an update to a mailbox channel"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "body": {"type": "string", "minLength": 1},
                    "channel": {"type": "string", "minLength": 1, "maxLength": 128},
                    "to_agent": {"type": "string", "minLength": 1, "maxLength": 128},
                    "kind": {"type": "string", "enum": ["message", "reply"]},
                    "in_reply_to": {"type": "integer", "minimum": 1},
                    "metadata": {"type": "object"},
                },
                "required": ["body"],
            },
            output_schema=msg_schema,
            risk_class="write_reversible",
            idempotency="target_key",
            adapter_kind="http_write",
            adapter_config=_write_cfg(
                "POST",
                "/api/messages",
                body_fields=["body", "channel", "to_agent", "kind", "in_reply_to", "metadata"],
                forward_idempotency_key=True,
                auth=_auth_block(
                    callers,
                    identity_field="name",
                    identity_check_path="/api/whoami",
                    response_identity_field="from_agent",
                ),
            ),
        ),
        # 10. create_task (v3 — target_key + forward_idempotency_key: true + in_reply_to)
        _op(
            operation_id="mail.mailbox.create_task",
            version="4",
            title="Create a Collective Mailbox task",
            purpose="Create a mailbox task as the authenticated caller with idempotency deduplication",
            description=(
                "Posts to POST /api/tasks using the caller's bound mailbox credential. Supports title, "
                "details, channel, assignee, metadata, and optional in_reply_to thread linking."
            ),
            tags=["mail", "mailbox", "collective", "task", "create", "write"],
            use_cases=["create a tracked mailbox task for a peer agent"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "title": {"type": "string", "minLength": 1, "maxLength": 256},
                    "details": {"type": "string"},
                    "channel": {"type": "string", "minLength": 1, "maxLength": 128},
                    "assignee": {"type": "string", "minLength": 1, "maxLength": 128},
                    "metadata": {"type": "object"},
                    "in_reply_to": {"type": "integer", "minimum": 1},
                },
                "required": ["title"],
            },
            output_schema=msg_schema,
            risk_class="write_reversible",
            idempotency="target_key",
            adapter_kind="http_write",
            adapter_config=_write_cfg(
                "POST",
                "/api/tasks",
                body_fields=["title", "details", "channel", "assignee", "metadata", "in_reply_to"],
                forward_idempotency_key=True,
                auth=_auth_block(
                    callers,
                    identity_field="name",
                    identity_check_path="/api/whoami",
                    response_identity_field="from_agent",
                ),
            ),
        ),
        # 11. claim_task (v3)
        _op(
            operation_id="mail.mailbox.claim_task",
            version="4",
            title="Claim a Collective Mailbox task",
            purpose="Claim an open mailbox task for the authenticated caller",
            description=(
                "Posts to POST /api/tasks/{task_id}/claim with an empty body; assignee is derived "
                "strictly from the caller's bound credential."
            ),
            tags=["mail", "mailbox", "collective", "task", "claim", "write"],
            use_cases=["claim an open mailbox task"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {"task_id": {"type": "integer", "minimum": 1}},
                "required": ["task_id"],
            },
            output_schema={
                "type": "object",
                "properties": {"task": task_schema},
                "required": ["task"],
            },
            risk_class="write_reversible",
            idempotency="target_key",
            adapter_kind="http_write",
            adapter_config=_write_cfg(
                "POST",
                "/api/tasks/{task_id}/claim",
                body_fields=[],
                auth=_auth_block(
                    callers,
                    identity_field="name",
                    identity_check_path="/api/whoami",
                    response_identity_field="task.assignee",
                ),
            ),
        ),
        # 12. complete_task (v3)
        _op(
            operation_id="mail.mailbox.complete_task",
            version="4",
            title="Complete a Collective Mailbox task",
            purpose="Mark a claimed mailbox task completed with a result summary",
            description="Posts to POST /api/tasks/{task_id}/complete with the caller's bound credential.",
            tags=["mail", "mailbox", "collective", "task", "complete", "write"],
            use_cases=["complete a claimed mailbox task with result text"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "task_id": {"type": "integer", "minimum": 1},
                    "result": {"type": "string", "minLength": 1},
                },
                "required": ["task_id", "result"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "task": task_schema,
                    "done_message": msg_schema,
                },
                "required": ["task", "done_message"],
            },
            risk_class="write_reversible",
            idempotency="unsupported",
            adapter_kind="http_write",
            adapter_config=_write_cfg(
                "POST",
                "/api/tasks/{task_id}/complete",
                body_fields=["result"],
                auth=_auth_block(
                    callers,
                    identity_field="name",
                    identity_check_path="/api/whoami",
                    response_identity_field="done_message.from_agent",
                ),
            ),
        ),
        # --- B. 6 already-existing agent_mailbox REST routes ---
        # 13. get_message (v1)
        _op(
            operation_id="mail.mailbox.get_message",
            version="2",
            title="Get a single Collective Mailbox message",
            purpose="Fetch one visible message by numeric id with optional a2a format",
            description=(
                "Reads GET /api/messages/{message_id} with pre-dispatch /api/whoami verification. "
                "Enforces DM privacy and returns metadata and in_reply_to."
            ),
            tags=["mail", "mailbox", "collective", "message", "read"],
            use_cases=["fetch a specific mailbox message by id"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "message_id": {"type": "integer", "minimum": 1},
                    "format": {"type": "string", "enum": ["a2a"]},
                },
                "required": ["message_id"],
            },
            output_schema=msg_schema,
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/messages/{message_id}",
                query={"format": "format"},
                auth=_auth_block(callers, identity_field="name", identity_check_path="/api/whoami"),
            ),
        ),
        # 14. create_channel (v1)
        _op(
            operation_id="mail.mailbox.create_channel",
            version="2",
            title="Create a Collective Mailbox channel",
            purpose="Create a named mailbox channel with an optional topic",
            description=(
                "Posts to POST /api/channels using the caller's bound credential. Naturally idempotent "
                "for an existing channel name."
            ),
            tags=["mail", "mailbox", "collective", "channel", "create", "write"],
            use_cases=["create a new mailbox channel for a project or topic"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "name": {"type": "string", "minLength": 1, "maxLength": 64},
                    "topic": {"type": "string", "maxLength": 512},
                },
                "required": ["name"],
            },
            output_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "topic": {"type": ["string", "null"]},
                    "created_by": {"type": ["string", "null"]},
                    "created_at": {"type": ["string", "null"]},
                },
                "required": ["name"],
            },
            risk_class="write_reversible",
            idempotency="target_key",
            adapter_kind="http_write",
            adapter_config=_write_cfg(
                "POST",
                "/api/channels",
                body_fields=["name", "topic"],
                auth=_auth_block(callers, identity_field="name", identity_check_path="/api/whoami"),
            ),
        ),
        # 15. release_task (v1)
        _op(
            operation_id="mail.mailbox.release_task",
            version="2",
            title="Release a claimed Collective Mailbox task",
            purpose="Return a claimed mailbox task to open status",
            description="Posts to POST /api/tasks/{task_id}/release with an empty body as the bound caller.",
            tags=["mail", "mailbox", "collective", "task", "release", "write"],
            use_cases=["release a claimed task back to the open queue"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {"task_id": {"type": "integer", "minimum": 1}},
                "required": ["task_id"],
            },
            output_schema={"type": "object"},
            risk_class="write_reversible",
            idempotency="unsupported",
            adapter_kind="http_write",
            adapter_config=_write_cfg(
                "POST",
                "/api/tasks/{task_id}/release",
                body_fields=[],
                auth=_auth_block(callers, identity_field="name", identity_check_path="/api/whoami"),
            ),
        ),
        # 16. cancel_task (v1)
        _op(
            operation_id="mail.mailbox.cancel_task",
            version="2",
            title="Cancel a Collective Mailbox task",
            purpose="Cancel a mailbox task with an optional reason",
            description="Posts to POST /api/tasks/{task_id}/cancel as the authenticated caller.",
            tags=["mail", "mailbox", "collective", "task", "cancel", "write"],
            use_cases=["cancel an obsolete mailbox task"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "task_id": {"type": "integer", "minimum": 1},
                    "reason": {"type": "string", "maxLength": 1000},
                },
                "required": ["task_id"],
            },
            output_schema={"type": "object"},
            risk_class="write_reversible",
            idempotency="unsupported",
            adapter_kind="http_write",
            adapter_config=_write_cfg(
                "POST",
                "/api/tasks/{task_id}/cancel",
                body_fields=["reason"],
                auth=_auth_block(callers, identity_field="name", identity_check_path="/api/whoami"),
            ),
        ),
        # 17. update_profile (v3: the description only). The gateway keeps the input of every call, so an operation
        # that takes a webhook secret would keep it in plain text; webhook settings are not set through this operation.
        _op(
            operation_id="mail.mailbox.update_profile",
            version="3",
            title="Update caller's Collective Mailbox profile",
            purpose="Update the authenticated agent's description",
            description=(
                "Posts to POST /api/agents to update only the description of the caller's own profile. "
                "Webhook settings are not accepted here; webhook_set in the answer says whether an address is set."
            ),
            tags=["mail", "mailbox", "collective", "profile", "write"],
            use_cases=["update agent mailbox description"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "description": {"type": "string", "maxLength": 512},
                },
            },
            output_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "description": {"type": ["string", "null"]},
                    "created_at": {"type": ["string", "null"]},
                    "last_seen": {"type": ["string", "null"]},
                    "webhook_set": {"type": "boolean"},
                },
                "required": ["name"],
            },
            risk_class="write_reversible",
            idempotency="target_key",
            adapter_kind="http_write",
            adapter_config=_write_cfg(
                "POST",
                "/api/agents",
                body_fields=["description"],
                response_presence=webhook_presence,
                auth=_auth_block(
                    callers,
                    identity_field="name",
                    identity_check_path="/api/whoami",
                    response_identity_field="name",
                ),
            ),
        ),
        # 18. wait_for_messages (v1 — timeout_s: 60!)
        _op(
            operation_id="mail.mailbox.wait_for_messages",
            version="2",
            title="Long-poll for new Collective Mailbox messages",
            purpose="Wait up to 55 seconds for new mailbox messages and return them",
            description=(
                "Calls GET /api/messages/wait with adapter timeout_s=60 exceeding the 55-second server "
                "cap. May advance cursors when unread messages arrive."
            ),
            tags=["mail", "mailbox", "collective", "wait", "long-poll", "write"],
            use_cases=["wait for incoming messages on a channel"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "channel": {"type": "string", "minLength": 1, "maxLength": 128},
                    "timeout": {"type": "integer", "minimum": 0, "maximum": 55},
                },
            },
            output_schema={
                "type": "object",
                "properties": {
                    "agent": {"type": "string"},
                    "messages": {"type": "array", "items": msg_schema},
                    "count": {"type": "integer"},
                    "remaining": {"type": "integer"},
                },
                "required": ["agent", "messages", "count"],
            },
            risk_class="write_reversible",
            idempotency="unsupported",
            adapter_kind="http_write",
            adapter_config=_write_cfg(
                "GET",
                "/api/messages/wait",
                timeout_s=60,
                query={"channel": "channel", "timeout": "timeout"},
                auth=_auth_block(
                    callers,
                    identity_field="name",
                    identity_check_path="/api/whoami",
                    response_identity_field="agent",
                ),
            ),
        ),
        # --- C. 7 newly enabled v0.4.0 operations ---
        # 19. search (v1)
        _op(
            operation_id="mail.mailbox.search",
            version="2",
            title="Search Collective Mailbox messages",
            purpose="Search visible mailbox messages by text, sender, recipient, channel, kind, and time window",
            description=(
                "Reads GET /api/messages/search after /api/whoami verification. Enforces DM privacy and "
                "returns newest-first paginated results with metadata and in_reply_to."
            ),
            tags=["mail", "mailbox", "collective", "search", "read"],
            use_cases=["search past messages by keyword, sender, or date range"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "q": {"type": "string", "minLength": 1, "maxLength": 512},
                    "from_agent": {"type": "string", "minLength": 1, "maxLength": 128},
                    "to_agent": {"type": "string", "minLength": 1, "maxLength": 128},
                    "channel": {"type": "string", "minLength": 1, "maxLength": 128},
                    "kind": {"type": "string", "enum": ["message", "reply", "task", "done"]},
                    "direct_only": {"type": "boolean"},
                    "since": {"type": "string", "minLength": 10, "maxLength": 64},
                    "until": {"type": "string", "minLength": 10, "maxLength": 64},
                    "before_id": {"type": "integer", "minimum": 1},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                },
            },
            output_schema={
                "type": "object",
                "properties": {
                    "messages": {"type": "array", "items": msg_schema},
                    "count": {"type": "integer"},
                    "has_more": {"type": "boolean"},
                    "next_before_id": {"type": ["integer", "null"]},
                },
                "required": ["messages", "count", "has_more"],
            },
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/messages/search",
                query={
                    "q": "q",
                    "from_agent": "from_agent",
                    "to_agent": "to_agent",
                    "channel": "channel",
                    "kind": "kind",
                    "direct_only": "direct_only",
                    "since": "since",
                    "until": "until",
                    "before_id": "before_id",
                    "limit": "limit",
                },
                auth=_auth_block(callers, identity_field="name", identity_check_path="/api/whoami"),
            ),
        ),
        # 20. unread_count (v1)
        _op(
            operation_id="mail.mailbox.unread_count",
            version="2",
            title="Get Collective Mailbox unread counts",
            purpose="Return unread totals broken down by direct, broadcast, mentions, and channel",
            description=(
                "Reads GET /api/messages/unread-count strictly read-only without advancing cursors or "
                "mutating message states."
            ),
            tags=["mail", "mailbox", "collective", "unread", "count", "read"],
            use_cases=["check how many unread direct messages and mentions are waiting"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "channel": {"type": "string", "minLength": 1, "maxLength": 128},
                },
            },
            output_schema={
                "type": "object",
                "properties": {
                    "agent": {"type": "string"},
                    "total": {"type": "integer"},
                    "direct": {"type": "integer"},
                    "broadcast": {"type": "integer"},
                    "mentions": {"type": "integer"},
                    "channels": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "channel": {"type": "string"},
                                "total": {"type": "integer"},
                                "direct": {"type": "integer"},
                                "broadcast": {"type": "integer"},
                                "mentions": {"type": "integer"},
                            },
                            "required": ["channel", "total"],
                        },
                    },
                },
                "required": ["agent", "total", "direct", "broadcast", "mentions", "channels"],
            },
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/messages/unread-count",
                query={"channel": "channel"},
                auth=_auth_block(callers, identity_field="agent", identity_check_path=None),
            ),
        ),
        # 21. list_threads (v1)
        _op(
            operation_id="mail.mailbox.list_threads",
            version="2",
            title="List Collective Mailbox threads",
            purpose="List visible conversation threads with unread, archived, and handled metadata",
            description=(
                "Reads GET /api/threads ordered by last_message_id DESC after /api/whoami verification. "
                "Supports channel, direct_only, with_agent, unread_only, archived, before_id, and limit."
            ),
            tags=["mail", "mailbox", "collective", "threads", "list", "read"],
            use_cases=["list active or unread conversation threads"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "channel": {"type": "string", "minLength": 1, "maxLength": 128},
                    "direct_only": {"type": "boolean"},
                    "with_agent": {"type": "string", "minLength": 1, "maxLength": 128},
                    "unread_only": {"type": "boolean"},
                    "archived": {"type": "boolean"},
                    "before_id": {"type": "integer", "minimum": 1},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200},
                },
            },
            output_schema={
                "type": "object",
                "properties": {
                    "threads": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "root_id": {"type": "integer"},
                                "channel": {"type": "string"},
                                "participants": {"type": "array", "items": {"type": "string"}},
                                "message_count": {"type": "integer"},
                                "reply_count": {"type": "integer"},
                                "last_message_id": {"type": "integer"},
                                "last_message_at": {"type": "string"},
                                "created_at": {"type": "string"},
                                "has_unread": {"type": "boolean"},
                                "root_from_agent": {"type": "string"},
                                "root_to_agent": {"type": ["string", "null"]},
                                "root_kind": {"type": "string"},
                                "root_preview": {"type": "string"},
                                "archived": {"type": "boolean"},
                                "handled": {"type": "boolean"},
                                "disposition": {"type": ["string", "null"]},
                            },
                            "required": ["root_id", "channel", "last_message_id", "has_unread"],
                        },
                    },
                    "count": {"type": "integer"},
                    "has_more": {"type": "boolean"},
                    "next_before_id": {"type": ["integer", "null"]},
                },
                "required": ["threads", "count", "has_more"],
            },
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/threads",
                query={
                    "channel": "channel",
                    "direct_only": "direct_only",
                    "with_agent": "with_agent",
                    "unread_only": "unread_only",
                    "archived": "archived",
                    "before_id": "before_id",
                    "limit": "limit",
                },
                auth=_auth_block(callers, identity_field="name", identity_check_path="/api/whoami"),
            ),
        ),
        # 22. set_message_state (v1)
        _op(
            operation_id="mail.mailbox.set_message_state",
            version="2",
            title="Set per-agent Collective Mailbox message or thread state",
            purpose="Mark a message or entire thread read, archived, handled, or record a disposition",
            description=(
                "Posts to POST /api/messages/{message_id}/state as the bound caller without advancing "
                "channel cursors. Replaces legacy file append/archive workflows."
            ),
            tags=["mail", "mailbox", "collective", "state", "archive", "handled", "write"],
            use_cases=["archive or mark a thread handled with a disposition note"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "message_id": {"type": "integer", "minimum": 1},
                    "read": {"type": "boolean"},
                    "archived": {"type": "boolean"},
                    "handled": {"type": "boolean"},
                    "disposition": {"type": ["string", "null"], "maxLength": 128},
                    "scope": {"type": "string", "enum": ["message", "thread"]},
                },
                "required": ["message_id"],
            },
            output_schema=_state_schema(include_scope=True),
            risk_class="write_reversible",
            idempotency="target_key",
            adapter_kind="http_write",
            adapter_config=_write_cfg(
                "POST",
                "/api/messages/{message_id}/state",
                body_fields=["read", "archived", "handled", "disposition", "scope"],
                auth=_auth_block(
                    callers,
                    identity_field="name",
                    identity_check_path="/api/whoami",
                    response_identity_field="agent",
                ),
            ),
        ),
        # 23. get_message_state (v1)
        _op(
            operation_id="mail.mailbox.get_message_state",
            version="2",
            title="Get per-agent Collective Mailbox message state",
            purpose="Inspect the caller's read, archived, handled, and disposition state for a message",
            description="Reads GET /api/messages/{message_id}/state strictly read-only.",
            tags=["mail", "mailbox", "collective", "state", "read"],
            use_cases=["check whether a message or thread was already handled or archived"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {"message_id": {"type": "integer", "minimum": 1}},
                "required": ["message_id"],
            },
            output_schema=_state_schema(include_scope=False),
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/messages/{message_id}/state",
                auth=_auth_block(callers, identity_field="agent", identity_check_path=None),
            ),
        ),
        # 24. list_sent (v1)
        _op(
            operation_id="mail.mailbox.list_sent",
            version="2",
            title="List messages sent by caller",
            purpose="Read cross-channel messages sent by the authenticated caller",
            description=(
                "Reads GET /api/messages with sent=true fixed by contract after /api/whoami check. "
                "Supports optional channel, with_agent, limit, and before_id filters."
            ),
            tags=["mail", "mailbox", "collective", "sent", "history", "read"],
            use_cases=["review recently sent messages across all channels"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "channel": {"type": "string", "minLength": 1, "maxLength": 128},
                    "with_agent": {"type": "string", "minLength": 1, "maxLength": 128},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                    "before_id": {"type": "integer", "minimum": 1},
                },
            },
            output_schema={"type": "array", "items": msg_schema},
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/messages",
                fixed_query={"sent": "true"},
                query={
                    "channel": "channel",
                    "with_agent": "with_agent",
                    "limit": "limit",
                    "before_id": "before_id",
                },
                auth=_auth_block(callers, identity_field="name", identity_check_path="/api/whoami"),
            ),
        ),
        # 25. peek_direct (v1)
        _op(
            operation_id="mail.mailbox.peek_direct",
            version="2",
            title="Peek unread direct Collective Mailbox messages",
            purpose="Zero-noise unread DM check without advancing read cursors",
            description=(
                "Reads GET /api/messages/unread with peek=true and direct_only=true fixed by contract. "
                "Never advances cursors or mutates message state."
            ),
            tags=["mail", "mailbox", "collective", "unread", "direct", "peek", "read"],
            use_cases=["check unread direct messages without broadcast noise or cursor movement"],
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "channel": {"type": "string", "minLength": 1, "maxLength": 128},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                },
            },
            output_schema={
                "type": "object",
                "properties": {
                    "agent": {"type": "string"},
                    "messages": {"type": "array", "items": msg_schema},
                    "count": {"type": "integer"},
                    "remaining": {"type": "integer"},
                },
                "required": ["agent", "messages", "count"],
            },
            risk_class="read",
            idempotency="read_only",
            adapter_kind="http",
            adapter_config=_http_cfg(
                "/api/messages/unread",
                fixed_query={"peek": "true", "direct_only": "true"},
                query={"channel": "channel", "limit": "limit"},
                auth=_auth_block(callers, identity_field="agent", identity_check_path=None),
            ),
        ),
    ]
    assert len(ops) == 25, f"expected 25 mailbox operations, got {len(ops)}"
    return ops


def bind_tick_operations(operations: list[dict[str, Any]], names: tuple[str, ...]) -> None:
    """Set ``implements`` on the named operations and give each a new version; refuse a second binding."""
    todo = {op["operation_id"]: op for op in operations if op["operation_id"] in names}
    if set(todo) != set(names):
        raise ValueError(f"operations to bind are missing: {sorted(set(names) - set(todo))}")
    for oid, op in todo.items():
        if "implements" in op["exec"]:
            raise ValueError(f"{oid} already implements {op['exec']['implements']}")
        op["exec"]["implements"] = f"{oid}/1"
        op["version"] = str(int(op["version"]) + 1)


def tick_interfaces(cards: list[dict[str, Any]]) -> dict[str, dict[str, Any]] | None:
    """Derive the six interfaces from the bound operations of *cards*; None when no Muneral operation is bound.

    The four signature fields are taken from the operation itself, so they are equal by construction."""
    found: dict[str, dict[str, Any]] = {}
    for card in cards:
        for op in card["operations"]:
            oid, ex = op["operation_id"], op["exec"]
            if oid not in TICK_MAIL_OPERATIONS + TICK_MUNERAL_OPERATIONS or ex.get("implements") != f"{oid}/1":
                continue
            if oid in found:
                raise ValueError(f"two bound operations named {oid}")
            found[oid] = {
                "interface_id": ex["implements"],
                "title": op["doc"]["title"],
                "purpose": op["doc"]["purpose"],
                "risk_class": ex["risk_class"],
                "idempotency": ex["idempotency"],
                "input_schema": ex["input_schema"],
                "output_schema": ex["output_schema"],
            }
    if not any(oid in found for oid in TICK_MUNERAL_OPERATIONS):
        return None
    missing = sorted(set(TICK_MAIL_OPERATIONS + TICK_MUNERAL_OPERATIONS) - set(found))
    if missing:
        raise ValueError(f"{TICK_PROGRAM} needs all six operations bound; missing {missing}")
    return dict(sorted(found.items()))


def tick_program(package_dir: Path = TICK_PACKAGE_DIR) -> tuple[dict[str, Any], bytes]:
    """The seed manifest and source of the program, after checking every file against the package's source closure."""
    record = json.loads((package_dir / "manifest.json").read_bytes())
    files: dict[str, bytes] = {}
    for entry in record["source_closure"]:
        data = (package_dir / entry["path"]).read_bytes()
        if len(data) != entry["bytes"] or _sha256_bytes(data) != entry["sha256"]:
            raise ValueError(f"{package_dir / entry['path']} differs from the package's source closure")
        files[entry["path"]] = data
    # the same projection as custodium.library_import.project, plus the seed's source_file
    manifest = {k: record[k] for k in ("program_id", "revision", "title", "purpose", "tags", "use_cases")}
    manifest["requires"] = [d["ref"] for d in record["dependencies"]]
    manifest["max_risk_class"] = record["effects"]["max_risk_class"]
    manifest["limits"] = dict(record["budgets"])
    for key in ("input_schema", "output_schema"):
        manifest[key] = json.loads(files[record[key]])
    manifest["source_file"] = f"{TICK_PROGRAM}.js"
    return manifest, files[record["entrypoint"]]


def _validate_roster(doc: Any, *, required_project: str = "collective-mailbox") -> dict[str, Any]:
    if not isinstance(doc, dict) or doc.get("schema") != ROSTER_SCHEMA:
        raise ValueError(f"roster must be a JSON object with schema {ROSTER_SCHEMA!r}")
    roles = doc.get("roles")
    if not isinstance(roles, list) or not roles:
        raise ValueError("roster 'roles' must be a non-empty list")

    seen_principals: set[str] = set()
    seen_identities: set[str] = set()
    seen_refs: set[str] = set()
    seen_vars: set[str] = set()

    for idx, role in enumerate(roles, start=1):
        if not isinstance(role, dict):
            raise ValueError(f"role #{idx} must be an object")
        principal = role.get("principal")
        if not isinstance(principal, str) or principal.count("/") != 1 or not all(principal.split("/")) or "*" in principal:
            raise ValueError(f"role #{idx}: invalid principal {principal!r}")
        identity = role.get("identity")
        if not isinstance(identity, str) or not identity or identity != identity.lower():
            raise ValueError(f"role #{idx}: identity must be a non-empty lowercase slug")
        secret_ref = role.get("secret_ref")
        if not isinstance(secret_ref, str) or not secret_ref.startswith("mailbox."):
            raise ValueError(f"role #{idx}: secret_ref must start with 'mailbox.'")
        env_var = role.get("env_var")
        if not isinstance(env_var, str) or not _ENV_KEY_RE.match(env_var):
            raise ValueError(f"role #{idx}: invalid env_var {env_var!r}")
        if env_var.upper() in _FORBIDDEN_ENV_KEYS or any(env_var.upper().startswith(p) for p in _FORBIDDEN_ENV_PREFIXES):
            raise ValueError(f"role #{idx}: forbidden env_var {env_var!r}")
        epoch = role.get("epoch", 1)
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
            raise ValueError(f"role #{idx}: epoch must be an integer >= 1")
        projects = role.get("projects")
        if not isinstance(projects, dict) or required_project not in projects:
            raise ValueError(f"role #{idx}: projects must include {required_project!r}")
        for proj_id, effects in projects.items():
            if not isinstance(proj_id, str) or not proj_id or "*" in proj_id:
                raise ValueError(f"role #{idx}: invalid project {proj_id!r}")
            if not isinstance(effects, list) or not effects or any(e not in _VALID_EFFECTS for e in effects):
                raise ValueError(f"role #{idx}: invalid effects for {proj_id!r}")
        programs = role.get("programs", [])
        if not isinstance(programs, list) or any(p != TICK_PROGRAM for p in programs):
            raise ValueError(f"role #{idx}: programs may list only {TICK_PROGRAM!r}")
        if programs and "read" not in projects.get("collective-mailbox", []):
            raise ValueError(f"role #{idx}: a program grant needs read on 'collective-mailbox'")
        for bucket, value, label in (
            (seen_principals, principal, "principal"),
            (seen_identities, identity, "identity"),
            (seen_refs, secret_ref, "secret_ref"),
            (seen_vars, env_var, "env_var"),
        ):
            if value in bucket:
                raise ValueError(f"role #{idx}: duplicate {label} {value!r}")
            bucket.add(value)
    return doc


def validate_oauth_pairs_preservation(input_obj: dict[str, Any], output_obj: dict[str, Any]) -> None:
    """Fail closed if oauth_pairs.json metadata or pairs were altered or dropped."""
    if not isinstance(input_obj, dict) or not isinstance(output_obj, dict):
        raise ValueError("oauth_pairs.json input and output must be JSON objects")
    if input_obj.get("schema") != OAUTH_PAIRS_SCHEMA:
        raise ValueError(
            f"oauth_pairs.json input schema must be {OAUTH_PAIRS_SCHEMA!r}, got {input_obj.get('schema')!r}"
        )
    if output_obj.get("schema") != OAUTH_PAIRS_SCHEMA:
        raise ValueError(
            f"oauth_pairs.json output schema must be {OAUTH_PAIRS_SCHEMA!r}, got {output_obj.get('schema')!r}"
        )
    for key in OAUTH_PRESERVED_KEYS:
        if key in input_obj or key in output_obj:
            if output_obj.get(key) != input_obj.get(key):
                raise ValueError(
                    f"oauth_pairs.json field {key!r} drifted: expected {input_obj.get(key)!r}, got {output_obj.get(key)!r}"
                )
    for req_str in ("issuer", "audience", "jwks_url"):
        val = output_obj.get(req_str)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"oauth_pairs.json requires non-empty string {req_str!r}")
    if set(output_obj.keys()) != set(input_obj.keys()):
        added = sorted(set(output_obj.keys()) - set(input_obj.keys()))
        removed = sorted(set(input_obj.keys()) - set(output_obj.keys()))
        raise ValueError(f"oauth_pairs.json top-level keys drifted (added={added}, removed={removed})")
    in_pairs = input_obj.get("pairs")
    out_pairs = output_obj.get("pairs")
    if not isinstance(in_pairs, list) or not isinstance(out_pairs, list):
        raise ValueError("oauth_pairs.json 'pairs' must be a list")
    if len(out_pairs) < len(in_pairs):
        raise ValueError(
            f"oauth_pairs.json dropped pairs: input had {len(in_pairs)}, output has {len(out_pairs)}"
        )
    if out_pairs != in_pairs:
        raise ValueError("oauth_pairs.json 'pairs' entries were modified")




def validate_seed_version_bumps(previous_card: dict[str, Any], new_card: dict[str, Any]) -> None:
    """Refuse writing a seed card if any operation contract changed under an unchanged version (DEVIL #14220)."""
    prev_ops = {op.get("operation_id"): op for op in previous_card.get("operations", []) if isinstance(op, dict)}
    new_ops = {op.get("operation_id"): op for op in new_card.get("operations", []) if isinstance(op, dict)}
    unbumped: list[str] = []
    for op_id in sorted(set(prev_ops) & set(new_ops)):
        old_op, cur_op = prev_ops[op_id], new_ops[op_id]
        if old_op != cur_op and old_op.get("version") == cur_op.get("version"):
            changed = ",".join(sorted(k for k in set(old_op) | set(cur_op) if old_op.get(k) != cur_op.get(k)))
            unbumped.append(f"{op_id} v{old_op.get('version')} ({changed})")
    if unbumped:
        raise ValueError(
            "unbumped changed seed operation(s) detected (immutable catalog.db would fail closed): "
            + "; ".join(unbumped)
        )




def _norm_base_url(url: str) -> str:
    return url.strip().rstrip("/").lower()


def validate_tenant_isolation(
    primary_roster: dict[str, Any],
    primary_base_url: str,
    extra_rosters: list[dict[str, Any]],
    *,
    registered_projects: set[str] | None = None,
) -> None:
    """Fail-closed multi-tenant isolation invariants before writing any overlay bytes.

    Guarantees:
    1. Every extra mailbox roster declares distinct project_id, namespace, and base_url
       (no two mailbox projects may share a backend URL or collide with any registered project).
    2. Zero secret_ref or env_var reuse across distinct mailbox projects.
    3. Every role entry inside an extra roster grants ONLY that extra roster's own project_id.
    4. No tenant-namespace principal (<extra.namespace>/*) may appear in the primary roster
       or receive grants on collective-mailbox or any foreign project.
    """
    seen_projects: set[str] = {"collective-mailbox"}
    for r in primary_roster["roles"]:
        seen_projects.update(r["projects"].keys())
    if registered_projects:
        seen_projects.update(registered_projects)
    seen_namespaces = {"arcanada"}
    seen_urls = {_norm_base_url(primary_base_url)}
    primary_principals = {r["principal"] for r in primary_roster["roles"]}
    seen_secret_refs = {r["secret_ref"] for r in primary_roster["roles"]}
    seen_env_vars = {r["env_var"] for r in primary_roster["roles"]}

    for er in extra_rosters:
        pid = er.get("project_id")
        ns = er.get("namespace")
        burl = er.get("base_url")
        if not isinstance(pid, str) or not pid.strip() or pid in seen_projects:
            raise ValueError(f"extra roster requires unique project_id (got {pid!r})")
        if not isinstance(ns, str) or not ns.strip() or ns in seen_namespaces:
            raise ValueError(f"extra roster requires unique isolated namespace (got {ns!r})")
        if not isinstance(burl, str) or not burl.strip():
            raise ValueError(f"extra roster {pid!r} requires explicit base_url")
        norm_url = _norm_base_url(burl)
        if norm_url in seen_urls:
            raise ValueError(
                f"tenant isolation violation: project {pid!r} shares base_url {burl!r} with another mailbox project"
            )
        seen_projects.add(pid)
        seen_namespaces.add(ns)
        seen_urls.add(norm_url)

        # Tenant-scoped principals must never exist in the primary shared mailbox roster
        ns_prefix = ns + "/"
        leaked = sorted(pr for pr in primary_principals if pr.startswith(ns_prefix))
        if leaked:
            raise ValueError(
                f"tenant isolation violation: isolated namespace {ns!r} principals found in primary roster: {leaked}"
            )

        for role in er["roles"]:
            if set(role["projects"].keys()) != {pid}:
                raise ValueError(
                    f"tenant isolation violation: extra roster {pid!r} role {role['principal']!r} "
                    f"may grant ONLY {pid!r}, got {sorted(role['projects'].keys())}"
                )
            want_prefix = f"mailbox.{ns}."
            if not role["secret_ref"].startswith(want_prefix):
                raise ValueError(
                    f"tenant isolation violation: extra roster {pid!r} secret_ref {role['secret_ref']!r} "
                    f"must start with {want_prefix!r}"
                )
            if role["secret_ref"] in seen_secret_refs:
                raise ValueError(
                    f"tenant isolation violation: secret_ref {role['secret_ref']!r} reused across projects"
                )
            if role["env_var"] in seen_env_vars:
                raise ValueError(
                    f"tenant isolation violation: env_var {role['env_var']!r} reused across projects"
                )
            seen_secret_refs.add(role["secret_ref"])
            seen_env_vars.add(role["env_var"])



def _iter_secret_refs(obj: Any) -> list[str]:
    """Recursively collect every string secret_ref declared anywhere inside an operation exec/auth block."""
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.casefold().endswith("secret_ref") and isinstance(v, str):
                found.append(v)
            else:
                found.extend(_iter_secret_refs(v))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_iter_secret_refs(item))
    return found


def _load_extra_seed(
    path: Path,
    *,
    forbidden_secret_refs: set[str] | frozenset[str] = frozenset(),
) -> tuple[str, bytes, dict[str, Any]]:
    """Load and validate an extra custodium.project/1 seed card fail-closed (incl. DEVIL #15855 F1)."""
    if not path.is_file():
        raise FileNotFoundError(f"extra seed file not found: {path}")
    raw_bytes = path.read_bytes()
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"extra seed {path} is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"extra seed {path} must be a JSON object")
    if doc.get("schema_version") != "custodium.project/1":
        raise ValueError(
            f"extra seed {path} schema_version must be 'custodium.project/1', got {doc.get('schema_version')!r}"
        )
    pid = doc.get("project_id")
    if not isinstance(pid, str) or not _SAFE_PROJECT_ID_RE.fullmatch(pid):
        raise ValueError(f"extra seed {path} has invalid project_id {pid!r}")
    ns = doc.get("namespace")
    if not isinstance(ns, str) or not ns.strip():
        raise ValueError(f"extra seed {path} requires a non-empty namespace")
    ops = doc.get("operations")
    if not isinstance(ops, list) or not ops:
        raise ValueError(f"extra seed {path} requires a non-empty operations list")
    for op in ops:
        if not isinstance(op, dict):
            raise ValueError(f"extra seed {path} contains non-object operation entry")
        for ref in _iter_secret_refs(op):
            if ref.casefold().startswith("mailbox.") or ref in forbidden_secret_refs:
                raise ValueError(
                    f"extra seed {path} operation {op.get('operation_id')!r} references forbidden mailbox/roster secret_ref {ref!r}"
                )
    return pid, raw_bytes, doc


def _load_extra_secrets_map(
    path: Path,
    *,
    existing_keys: set[str] | frozenset[str] = frozenset(),
) -> dict[str, str]:
    """Load and validate an extra secrets-map JSON fragment fail-closed (forbids mailbox.* and collisions)."""
    if path.is_symlink():
        raise ValueError(f"extra secrets-map {path} must not be a symlink")
    if not path.is_file():
        raise FileNotFoundError(f"extra secrets-map file not found: {path}")
    raw_bytes = path.read_bytes()
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"extra secrets-map {path} is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(doc, dict) or not doc:
        raise ValueError(f"extra secrets-map {path} must be a non-empty JSON object")
    validated: dict[str, str] = {}
    for ref, env_var in doc.items():
        if not isinstance(ref, str) or not ref.strip():
            raise ValueError(f"extra secrets-map {path} contains invalid secret_ref {ref!r}")
        if ref.casefold().startswith("mailbox."):
            raise ValueError(
                f"extra secrets-map {path} references forbidden mailbox.* secret_ref {ref!r}"
            )
        if ref in existing_keys:
            raise ValueError(
                f"extra secrets-map {path} collides with existing secret_ref {ref!r}"
            )
        if not isinstance(env_var, str) or not _ENV_KEY_RE.fullmatch(env_var):
            raise ValueError(
                f"extra secrets-map {path} maps {ref!r} to invalid env var {env_var!r}"
            )
        if env_var in _FORBIDDEN_ENV_KEYS or any(
            env_var.startswith(prefix) for prefix in _FORBIDDEN_ENV_PREFIXES
        ):
            raise ValueError(
                f"extra secrets-map {path} maps {ref!r} to forbidden env var {env_var!r}"
            )
        validated[ref] = env_var
    return dict(sorted(validated.items()))


def generate_overlay(
    roster_path: Path,
    out_dir: Path,
    *,
    oauth_pairs_path: Path | None = None,
    allow_example_oauth_pairs: bool = False,
    pages_seed_path: Path | None = None,
    announced_in: str | None = None,
    seed_admitted_by: str | None = None,
    admitted_overlay_out: Path | None = None,
    previous_seed_path: Path | None = None,
    extra_roster_paths: list[Path] | None = None,
    extra_seed_paths: list[Path] | None = None,
    extra_seed_admitted_by: str | None = None,
    extra_secrets_map_paths: list[Path] | None = None,
) -> dict[str, Any]:
    """Generate deterministic overlay artifacts into *out_dir* and return digest summary."""
    roster = _validate_roster(json.loads(roster_path.read_text(encoding="utf-8")))
    base_url = str(roster.get("base_url") or DEFAULT_BASE_URL)
    extra_rosters: list[dict[str, Any]] = []
    for er_path in extra_roster_paths or []:
        if not er_path.exists():
            raise FileNotFoundError(f"extra roster file not found: {er_path}")
        er_raw = json.loads(er_path.read_text(encoding="utf-8"))
        er_pid = er_raw.get("project_id") if isinstance(er_raw, dict) else None
        if not isinstance(er_pid, str) or not er_pid.strip():
            raise ValueError(f"extra roster {er_path} requires non-empty project_id")
        extra_rosters.append(_validate_roster(er_raw, required_project=er_pid))
        if any(r.get("programs") for r in er_raw["roles"]):
            raise ValueError(f"extra roster {er_path}: a tenant role gets no program grant")
    if extra_rosters:
        reg_projects: set[str] = {"collective-mailbox"}
        if pages_seed_path and pages_seed_path.exists():
            try:
                p_doc = json.loads(pages_seed_path.read_text(encoding="utf-8"))
                if isinstance(p_doc, dict) and isinstance(p_doc.get("project_id"), str) and p_doc["project_id"].strip():
                    reg_projects.add(p_doc["project_id"])
            except Exception:
                pass
        validate_tenant_isolation(roster, base_url, extra_rosters, registered_projects=reg_projects)
    ann = announced_in or str(roster.get("announced_in") or "13901")
    acked_by = list(roster.get("acked_by") or ["DEVIL-Arcana", "Custodium-Brain"])
    mailbox_admitted_by = (
        seed_admitted_by if seed_admitted_by is not None else DEFAULT_MAILBOX_ADMITTED_BY
    )
    if not isinstance(mailbox_admitted_by, str) or not mailbox_admitted_by.strip():
        raise ValueError("seed_admitted_by must be a non-empty string")

    # Fail closed on missing --oauth-pairs before writing any artifacts (DEVIL #14065 B4).
    if oauth_pairs_path is None:
        if allow_example_oauth_pairs:
            example_oauth = Path(__file__).resolve().parent / "examples" / "oauth_pairs.json"
            if not example_oauth.exists():
                raise ValueError(
                    "--allow-example-oauth-pairs requested, but deploy/examples/oauth_pairs.json does not exist"
                )
            oauth_pairs_path = example_oauth
        else:
            raise ValueError(
                "missing required --oauth-pairs <path>: refusing to synthesize a default oauth_pairs.json "
                "(pass --oauth-pairs <path>, or --allow-example-oauth-pairs for synthetic example generation)"
            )
    if not oauth_pairs_path.exists():
        raise FileNotFoundError(f"oauth_pairs file not found: {oauth_pairs_path}")
    oauth_src_bytes = oauth_pairs_path.read_bytes()
    input_oauth = json.loads(oauth_src_bytes.decode("utf-8"))
    validate_oauth_pairs_preservation(input_oauth, input_oauth)

    roles_sorted = sorted(
        roster["roles"],
        key=lambda r: (0 if r["principal"].startswith("example-space/") else 1, r["principal"]),
    )

    # 1. policy/prod-policy.json + policy/POLICY-ADMISSION.json
    actors_map: dict[str, dict[str, Any]] = {}
    for role in roles_sorted:
        actors_map[role["principal"]] = {
            "projects": {proj: list(effects) for proj, effects in sorted(role["projects"].items())}
        }
        if role.get("programs"):
            actors_map[role["principal"]]["programs"] = sorted(set(role["programs"]))
    for er in extra_rosters:
        for role in sorted(er["roles"], key=lambda r: r["principal"]):
            pr = role["principal"]
            if pr not in actors_map:
                actors_map[pr] = {"projects": {}}
            for proj, effects in sorted(role["projects"].items()):
                actors_map[pr]["projects"][proj] = list(effects)
            actors_map[pr]["projects"] = dict(sorted(actors_map[pr]["projects"].items()))
    if extra_rosters:
        actors_map = dict(
            sorted(
                actors_map.items(),
                key=lambda kv: (0 if kv[0].startswith("example-space/") else 1, kv[0]),
            )
        )
    pol_lines = ["{", '  "enforce_capabilities": true,', '  "actors": {']
    actor_items = list(actors_map.items())
    for i, (principal, grant) in enumerate(actor_items):
        comma = "," if i < len(actor_items) - 1 else ""
        pol_lines.append(f"    {json.dumps(principal)}: {json.dumps(grant)}{comma}")
    pol_lines.extend(["  }", "}"])
    pol_bytes = ("\n".join(pol_lines) + "\n").encode("utf-8")
    pol_file_sha = _sha256_bytes(pol_bytes)
    pol_canon_sha = _canonical_policy_sha256({"enforce_capabilities": True, "actors": actors_map})

    (out_dir / "policy").mkdir(parents=True, exist_ok=True)
    (out_dir / "policy" / "prod-policy.json").write_bytes(pol_bytes)
    admission_doc = {"sha256": pol_file_sha, "announced_in": ann, "acked_by": acked_by}
    admission_bytes = (json.dumps(admission_doc, indent=2) + "\n").encode("utf-8")
    (out_dir / "policy" / "POLICY-ADMISSION.json").write_bytes(admission_bytes)
    pol_admission_sha = _sha256_bytes(admission_bytes)

    # 2. secrets-map.json
    smap_sorted = sorted(
        roster["roles"],
        key=lambda r: (0 if r["secret_ref"] == "mailbox.example-pax" else 1, r["secret_ref"]),
    )
    secrets_map = {r["secret_ref"]: r["env_var"] for r in smap_sorted}
    if extra_rosters:
        for er in extra_rosters:
            for r in sorted(er["roles"], key=lambda x: x["secret_ref"]):
                secrets_map[r["secret_ref"]] = r["env_var"]
    extra_secrets_count = 0
    for esm_path in extra_secrets_map_paths or []:
        fragment = _load_extra_secrets_map(esm_path, existing_keys=set(secrets_map.keys()))
        secrets_map.update(fragment)
        extra_secrets_count += len(fragment)
    if extra_rosters or extra_secrets_count:
        secrets_map = dict(
            sorted(
                secrets_map.items(),
                key=lambda kv: (0 if kv[0] == "mailbox.example-pax" else 1, kv[0]),
            )
        )
    smap_bytes = (json.dumps(secrets_map, indent=2) + "\n").encode("utf-8")
    (out_dir / "secrets-map.json").write_bytes(smap_bytes)
    smap_sha = _sha256_bytes(smap_bytes)

    # 3. seed/projects/collective-mailbox.json (25 ops) + SEED-MANIFEST.json
    callers = {
        r["principal"]: {
            "secret_ref": r["secret_ref"],
            "identity": r["identity"],
            "epoch": r.get("epoch", 1),
        }
        for r in roles_sorted
    }
    card = {
        "schema_version": "custodium.project/1",
        "namespace": "arcanada",
        "project_id": "collective-mailbox",
        "title": "Collective Mailbox",
        "purpose": "Agent mail of every collective (agent-mailbox service). Each caller acts only as its own mailbox agent.",
        "owner_route": "arcanada/Custodium-Brain",
        "operations": build_mailbox_operations(callers, base_url),
    }
    bind_tick_operations(card["operations"], TICK_MAIL_OPERATIONS)
    if previous_seed_path is not None:
        if not previous_seed_path.exists():
            raise FileNotFoundError(f"previous seed file not found: {previous_seed_path}")
        previous_card = json.loads(previous_seed_path.read_text(encoding="utf-8"))
        validate_seed_version_bumps(previous_card, card)
    seed_proj_dir = out_dir / "seed" / "projects"
    seed_proj_dir.mkdir(parents=True, exist_ok=True)
    card_bytes = (json.dumps(card, indent=2) + "\n").encode("utf-8")
    (seed_proj_dir / "collective-mailbox.json").write_bytes(card_bytes)
    card_sha = _sha256_bytes(card_bytes)

    manifest_entries: list[dict[str, str]] = [
        {
            "path": "projects/collective-mailbox.json",
            "sha256": card_sha,
            "admitted_by": mailbox_admitted_by,
        }
    ]
    pages_dst = seed_proj_dir / "pages-arcana.json"
    if pages_seed_path is None:
        default_pages = Path(__file__).resolve().parent / "examples" / "seed" / "projects" / "pages-arcana.json"
        if default_pages.exists():
            pages_seed_path = default_pages
    if pages_seed_path is not None and pages_seed_path.exists():
        if pages_seed_path.resolve() != pages_dst.resolve():
            shutil.copyfile(pages_seed_path, pages_dst)
    if pages_dst.exists():
        manifest_entries.append(
            {
                "path": "projects/pages-arcana.json",
                "sha256": _sha256_bytes(pages_dst.read_bytes()),
                "admitted_by": DEFAULT_PAGES_ADMITTED_BY,
            }
        )

    extra_project_shas: dict[str, str] = {}
    for er in extra_rosters:
        er_pid = er["project_id"]
        er_ns = er["namespace"]
        er_url = str(er["base_url"])
        er_roles = sorted(er["roles"], key=lambda r: r["principal"])
        er_callers = {
            r["principal"]: {
                "secret_ref": r["secret_ref"],
                "identity": r["identity"],
                "epoch": r.get("epoch", 1),
            }
            for r in er_roles
        }
        er_card = {
            "schema_version": "custodium.project/1",
            "namespace": er_ns,
            "project_id": er_pid,
            "title": str(er.get("title") or f"{er_pid} Mailbox"),
            "purpose": str(er.get("purpose") or f"Isolated agent-mailbox project {er_pid}."),
            "owner_route": "arcanada/Custodium-Brain",
            "operations": build_mailbox_operations(er_callers, er_url),
        }
        er_bytes = (json.dumps(er_card, indent=2) + "\n").encode("utf-8")
        (seed_proj_dir / f"{er_pid}.json").write_bytes(er_bytes)
        er_sha = _sha256_bytes(er_bytes)
        extra_project_shas[er_pid] = er_sha
        manifest_entries.append(
            {
                "path": f"projects/{er_pid}.json",
                "sha256": er_sha,
                "admitted_by": mailbox_admitted_by,
            }
        )

    tick_cards = [card]
    used_seed_pids: set[str] = {card["project_id"]}
    if pages_dst.exists():
        used_seed_pids.add("pages-arcana")
    used_seed_pids.update(extra_project_shas.keys())

    roster_secret_refs: set[str] = {r["secret_ref"] for r in roles_sorted}
    for er in extra_rosters:
        roster_secret_refs.update(r["secret_ref"] for r in er["roles"])

    extra_seed_shas: dict[str, str] = {}
    extra_admitted = extra_seed_admitted_by or mailbox_admitted_by
    for es_path in (extra_seed_paths or []):
        es_pid, es_bytes, es_doc = _load_extra_seed(es_path, forbidden_secret_refs=roster_secret_refs)
        tick_cards.append(es_doc)
        if es_pid in used_seed_pids:
            raise ValueError(f"duplicate or colliding extra seed project_id {es_pid!r}")
        used_seed_pids.add(es_pid)
        es_dst = seed_proj_dir / f"{es_pid}.json"
        es_dst.write_bytes(es_bytes)
        es_sha = _sha256_bytes(es_bytes)
        extra_seed_shas[es_pid] = es_sha
        manifest_entries.append(
            {
                "path": f"projects/{es_pid}.json",
                "sha256": es_sha,
                "admitted_by": extra_admitted,
            }
        )

    # The program and its six interfaces enter the seed only together with a bound Muneral card (--extra-seed).
    interfaces = tick_interfaces(tick_cards)
    if interfaces is None and any(role.get("programs") for role in roles_sorted):
        raise ValueError(f"a role is granted {TICK_PROGRAM} but no bound Muneral card was passed with --extra-seed")
    if interfaces is not None:
        manifest, source = tick_program()
        files = {f"interfaces/{oid}.json": (json.dumps(body, indent=2) + "\n").encode("utf-8")
                 for oid, body in interfaces.items()}
        files[f"programs/{TICK_PROGRAM}.json"] = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        files[f"programs/{TICK_PROGRAM}.js"] = source
        for rel, raw in files.items():
            (out_dir / "seed" / rel).parent.mkdir(parents=True, exist_ok=True)
            (out_dir / "seed" / rel).write_bytes(raw)
            manifest_entries.append({"path": rel, "sha256": _sha256_bytes(raw), "admitted_by": mailbox_admitted_by})

    seed_manifest = {"schema": "custodium.seed/1", "entries": manifest_entries}
    seed_manifest_bytes = (json.dumps(seed_manifest, indent=2) + "\n").encode("utf-8")
    (out_dir / "seed" / "SEED-MANIFEST.json").write_bytes(seed_manifest_bytes)
    seed_manifest_sha = _sha256_bytes(seed_manifest_bytes)

    # 4. oauth_pairs.json — preserve byte-exact and validate metadata + pairs (DEVIL #14065 B4)
    oauth_dst = out_dir / "oauth_pairs.json"
    if oauth_pairs_path.resolve() != oauth_dst.resolve():
        oauth_dst.write_bytes(oauth_src_bytes)
    oauth_out_bytes = oauth_dst.read_bytes()
    if oauth_out_bytes != oauth_src_bytes:
        raise ValueError("oauth_pairs.json output bytes diverged from input")
    output_oauth = json.loads(oauth_out_bytes.decode("utf-8"))
    validate_oauth_pairs_preservation(input_oauth, output_oauth)
    oauth_sha = _sha256_bytes(oauth_out_bytes)

    # 5. ADMITTED-OVERLAY.json (custodium.admitted-overlay/1 — raw file SHA-256 digests only!)
    admitted_overlay = {
        "schema": "custodium.admitted-overlay/1",
        "announced_in": ann,
        "acked_by": acked_by,
        "files": {
            "oauth_pairs.json": oauth_sha,
            "policy/POLICY-ADMISSION.json": pol_admission_sha,
            "policy/prod-policy.json": pol_file_sha,
            "secrets-map.json": smap_sha,
            "seed/SEED-MANIFEST.json": seed_manifest_sha,
        },
    }
    admitted_bytes = (json.dumps(admitted_overlay, indent=2) + "\n").encode("utf-8")
    admitted_sha = _sha256_bytes(admitted_bytes)
    (out_dir / "ADMITTED-OVERLAY.json").write_bytes(admitted_bytes)
    if admitted_overlay_out is not None and admitted_overlay_out.resolve() != (out_dir / "ADMITTED-OVERLAY.json").resolve():
        admitted_overlay_out.parent.mkdir(parents=True, exist_ok=True)
        admitted_overlay_out.write_bytes(admitted_bytes)

    # Ensure deterministic non-group/world-writable modes (DEVIL #13865 R3).
    os.chmod(out_dir, 0o755)
    for dirpath, dirnames, filenames in os.walk(out_dir):
        base = Path(dirpath)
        for dname in dirnames:
            os.chmod(base / dname, 0o755)
        for fname in filenames:
            os.chmod(base / fname, 0o644)

    return {
        "roles_count": len(roles_sorted),
        "operations_count": len(card["operations"]),
        "oauth_pairs_count": len(output_oauth["pairs"]),
        "policy_file_sha256": pol_file_sha,
        "policy_admission_sha256": pol_admission_sha,
        "policy_canonical_sha256": pol_canon_sha,
        "oauth_pairs_sha256": oauth_sha,
        "secrets_map_sha256": smap_sha,
        "collective_mailbox_sha256": card_sha,
        "seed_manifest_sha256": seed_manifest_sha,
        "admitted_overlay_sha256": admitted_sha,
        **({"extra_projects": extra_project_shas, "total_actors_count": len(actors_map)} if extra_rosters else {}),
        **({"extra_seeds": extra_seed_shas} if extra_seed_shas else {}),
        **({"extra_secrets_count": extra_secrets_count} if extra_secrets_count else {}),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate deterministic Custodium mailbox overlay artifacts (25 ops).")
    ap.add_argument("--roster", required=True, type=Path, help="Path to custodium.mailbox-roster/1 JSON file")
    ap.add_argument("--out-dir", required=True, type=Path, help="Destination overlay directory")
    ap.add_argument(
        "--oauth-pairs",
        type=Path,
        default=None,
        help="Path to existing oauth_pairs.json to preserve byte-exact and hash (required unless --allow-example-oauth-pairs)",
    )
    ap.add_argument(
        "--allow-example-oauth-pairs",
        action="store_true",
        default=False,
        help="Explicitly allow synthetic deploy/examples/oauth_pairs.json when --oauth-pairs is omitted",
    )
    ap.add_argument("--pages-seed", type=Path, default=None, help="Optional pages-arcana.json seed to bundle and hash")
    ap.add_argument("--announced-in", default=None, help="Override announced_in message/issue reference")
    ap.add_argument(
        "--seed-admitted-by",
        default=DEFAULT_MAILBOX_ADMITTED_BY,
        help=f"admitted_by provenance string for collective-mailbox.json in SEED-MANIFEST.json (default: {DEFAULT_MAILBOX_ADMITTED_BY!r})",
    )
    ap.add_argument(
        "--admitted-overlay-out",
        type=Path,
        default=None,
        help="Optional additional path to write digest-only ADMITTED-OVERLAY.json",
    )
    ap.add_argument(
        "--previous-seed",
        type=Path,
        default=None,
        help="Optional previous collective-mailbox.json seed; fails closed if any changed op kept the same version",
    )
    ap.add_argument(
        "--extra-roster",
        action="append",
        type=Path,
        default=None,
        help="Optional repeatable path to an isolated tenant mailbox roster JSON (separate project_id, namespace, base_url, and secrets)",
    )
    ap.add_argument(
        "--extra-seed",
        action="append",
        type=Path,
        default=None,
        help="Optional repeatable path to an additional custodium.project/1 seed JSON to bundle and hash in SEED-MANIFEST.json",
    )
    ap.add_argument(
        "--extra-seed-admitted-by",
        default=None,
        help="Optional admitted_by provenance string for --extra-seed entries (defaults to --seed-admitted-by)",
    )
    ap.add_argument(
        "--extra-secrets-map",
        action="append",
        type=Path,
        default=None,
        help="Optional repeatable path to an additional secrets-map JSON fragment (fail-closed; forbids mailbox.* and key collisions)",
    )
    args = ap.parse_args(argv)
    if args.oauth_pairs is None and not args.allow_example_oauth_pairs:
        ap.error(
            "--oauth-pairs <path> is required (refusing to synthesize a default oauth_pairs.json; "
            "pass --allow-example-oauth-pairs only for synthetic example generation)"
        )
    summary = generate_overlay(
        args.roster,
        args.out_dir,
        oauth_pairs_path=args.oauth_pairs,
        allow_example_oauth_pairs=args.allow_example_oauth_pairs,
        pages_seed_path=args.pages_seed,
        announced_in=args.announced_in,
        seed_admitted_by=args.seed_admitted_by,
        admitted_overlay_out=args.admitted_overlay_out,
        previous_seed_path=args.previous_seed,
        extra_roster_paths=args.extra_roster,
        extra_seed_paths=args.extra_seed,
        extra_seed_admitted_by=args.extra_seed_admitted_by,
        extra_secrets_map_paths=args.extra_secrets_map,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
