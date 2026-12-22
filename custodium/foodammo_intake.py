"""Foodamunition G4 zero-PII intake forwarder operations (FA-SWE #16155 / #16199).

Builds two strictly capability-gated, pinned operations for ``foodammo/site-intake``:
1. ``mail.mailbox.foodammo_intake_send`` (v1): pins ``fixed_body={"channel": "general", "to_agent": "fa-brain",
   "kind": "message"}``, restricts ``body_fields=["body"]`` (string maxLength 512, additionalProperties=False),
   enforces ``required_capabilities=["foodammo.intake.deliver"]``, ``idempotency="target_key"``,
   ``forward_idempotency_key=True``, ``/api/whoami`` preflight, and ``response_identity_field="from_agent"``.
2. ``mail.mailbox.foodammo_intake_list_sent`` (v1): ``GET /api/messages`` with
   ``fixed_query={"sent": "true", "with_agent": "fa-brain"}``, ``before_id`` + ``limit`` (1..500) pagination,
   enforces ``required_capabilities=["foodammo.intake.list_sent"]`` and ``/api/whoami`` preflight.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

FOODAMMO_PRINCIPAL = "foodammo/site-intake"
FOODAMMO_TARGET_AGENT = "fa-brain"
FOODAMMO_SEND_CAP = "foodammo.intake.deliver"
FOODAMMO_LIST_CAP = "foodammo.intake.list_sent"

RECEIPT_REF_RE = re.compile(r"^FA-[0-9A-HJKMNP-TV-Z]{26}$")
UTC_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
ALLOWED_LOCALES = frozenset({"ar", "de", "en", "es", "he", "ru", "zh"})
ENVELOPE_KEYS = frozenset({"receipt_reference", "locale", "created_at", "expires_at"})
MAX_ENVELOPE_BYTES = 512


def validate_zero_pii_envelope(body_json: str) -> dict[str, str]:
    """Fail-closed validator for the 4-field zero-PII foodammo/site-intake envelope (FA-SWE #16155)."""
    if not isinstance(body_json, str) or len(body_json.encode("utf-8")) > MAX_ENVELOPE_BYTES:
        raise ValueError("envelope must be a UTF-8 JSON string <= 512 bytes")
    try:
        obj = json.loads(body_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"envelope is not valid JSON: {exc}") from exc
    if not isinstance(obj, dict) or set(obj.keys()) != ENVELOPE_KEYS:
        raise ValueError("envelope must be a JSON object with exact keys receipt_reference, locale, created_at, expires_at")
    if not all(isinstance(v, str) for v in obj.values()):
        raise ValueError("all envelope fields must be strings")
    if not RECEIPT_REF_RE.fullmatch(obj["receipt_reference"]):
        raise ValueError("invalid receipt_reference format")
    if obj["locale"] not in ALLOWED_LOCALES:
        raise ValueError("unsupported locale")
    if not UTC_TS_RE.fullmatch(obj["created_at"]) or not UTC_TS_RE.fullmatch(obj["expires_at"]):
        raise ValueError("created_at and expires_at must be UTC YYYY-MM-DDTHH:MM:SSZ")
    created_dt = datetime.strptime(obj["created_at"], "%Y-%m-%dT%H:%M:%SZ")
    expires_dt = datetime.strptime(obj["expires_at"], "%Y-%m-%dT%H:%M:%SZ")
    if expires_dt <= created_dt:
        raise ValueError("expires_at must be strictly later than created_at")
    return dict(obj)


def build_foodammo_intake_operations(
    *,
    base_url: str,
    secret_ref: str = "mailbox.foodammo_site_intake",
    identity: str = "foodammo-site-intake",
    epoch: int = 1,
) -> list[dict[str, Any]]:
    """Build the two capability-gated, pinned operations for ``foodammo/site-intake``."""
    callers = {
        FOODAMMO_PRINCIPAL: {
            "secret_ref": secret_ref,
            "identity": identity,
            "epoch": epoch,
        }
    }
    msg_schema = {
        "type": "object",
        "properties": {
            "id": {"type": "integer"},
            "channel": {"type": "string"},
            "from_agent": {"type": "string"},
            "to_agent": {"type": ["string", "null"]},
            "kind": {"type": "string"},
            "body": {"type": "string"},
            "created_at": {"type": "string"},
        },
        "required": ["id", "channel", "from_agent", "kind", "body", "created_at"],
    }
    send_op = {
        "operation_id": "mail.mailbox.foodammo_intake_send",
        "version": "1",
        "doc": {
            "title": "Deliver Foodamunition zero-PII intake receipt to FA-Brain",
            "purpose": "Send a pinned 4-field zero-PII intake receipt to fa-brain via Collective Mailbox",
            "description": (
                "Posts to POST /api/messages with fixed_body pinning channel='general', to_agent='fa-brain', "
                "and kind='message'. Caller supplies only the serialized 4-field JSON body (<= 512 chars)."
            ),
            "tags": ["mail", "mailbox", "foodammo", "intake", "write"],
            "use_cases": ["deliver a zero-PII contact receipt from foodamunition.group to fa-brain"],
            "owner_route": "arcanada/Custodium-Brain",
        },
        "exec": {
            "input_schema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "body": {"type": "string", "minLength": 2, "maxLength": MAX_ENVELOPE_BYTES},
                },
                "required": ["body"],
            },
            "output_schema": msg_schema,
            "risk_class": "write_reversible",
            "idempotency": "target_key",
            "data_class": "internal",
            "direct_call": True,
            "required_capabilities": [FOODAMMO_SEND_CAP],
            "adapter": {
                "kind": "http_write",
                "config": {
                    "base_url": base_url,
                    "method": "POST",
                    "path": "/api/messages",
                    "timeout_s": 10,
                    "body_fields": ["body"],
                    "fixed_body": {
                        "channel": "general",
                        "to_agent": FOODAMMO_TARGET_AGENT,
                        "kind": "message",
                    },
                    "forward_idempotency_key": True,
                    "auth": {
                        "header": "Authorization",
                        "scheme": "Bearer",
                        "identity_field": "name",
                        "identity_check_path": "/api/whoami",
                        "response_identity_field": "from_agent",
                        "callers": callers,
                    },
                },
            },
        },
    }
    list_sent_op = {
        "operation_id": "mail.mailbox.foodammo_intake_list_sent",
        "version": "1",
        "doc": {
            "title": "List Foodamunition intake receipts sent to FA-Brain",
            "purpose": "Walk caller's own sent messages to fa-brain newest-first for OUTCOME_UNKNOWN reconciliation",
            "description": (
                "Reads GET /api/messages with fixed_query sent='true' and with_agent='fa-brain' after /api/whoami "
                "verification. Supports before_id (strictly exclusive) and limit (1..500)."
            ),
            "tags": ["mail", "mailbox", "foodammo", "intake", "sent", "read"],
            "use_cases": ["reconcile OUTCOME_UNKNOWN intake delivery by walking sent messages backward"],
            "owner_route": "arcanada/Custodium-Brain",
        },
        "exec": {
            "input_schema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "before_id": {"type": "integer", "minimum": 1},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                },
            },
            "output_schema": {"type": "array", "items": msg_schema},
            "risk_class": "read",
            "idempotency": "read_only",
            "data_class": "internal",
            "direct_call": True,
            "required_capabilities": [FOODAMMO_LIST_CAP],
            "adapter": {
                "kind": "http",
                "config": {
                    "base_url": base_url,
                    "path": "/api/messages",
                    "timeout_s": 10,
                    "query": {"before_id": "before_id", "limit": "limit"},
                    "fixed_query": {"sent": "true", "with_agent": FOODAMMO_TARGET_AGENT},
                    "auth": {
                        "header": "Authorization",
                        "scheme": "Bearer",
                        "identity_field": "name",
                        "identity_check_path": "/api/whoami",
                        "callers": callers,
                    },
                },
            },
        },
    }
    return [send_op, list_sent_op]
