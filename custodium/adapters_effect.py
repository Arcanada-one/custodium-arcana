"""Scoped effect adapter for bounded file writes and synthetic-recipient mail operations (EFFECT-01).

Implements the Custodium ``Adapter`` protocol (``invoke`` and ``reconcile``) for two strictly
bounded effect families:

1. **Scoped file operations** (``file.create``, ``file.update``):
   - Strictly confined to an explicit ``file_root`` directory (no absolute paths, no ``..``/``.``
     segments, no NUL/backslash/control characters, no symlinks anywhere along the path).
   - Optional per-adapter and per-operation allowed path prefixes / resource allowlists
     (wrong-resource attempts fail closed with ``AUTHZ_DENIED`` and zero target mutations).
   - Strict byte size cap enforced before any filesystem write.
   - Exact resulting resource identity returned on success: relative POSIX ``path``, monotonic
     integer ``revision``, ``sha256`` digest, ``size_bytes``, and ``effect_key``.
   - Idempotent by ``ctx.call_key`` (``target_key``) and reconcilable by ``ctx.call_key``
     (``reconcile_only``), with optional durable sidecar state outside ``file_root``.

2. **Synthetic-recipient mail operations** (``mail.mark_read``, ``mail.draft``, ``mail.send``, ``mail.reply``):
   - ``mail.mark_read``: explicit read-state mutation on an admitted message identity (never
     implicit on read); enforces synthetic domain, recipient/mailbox allowlist, optional
     ``owner_principal`` and ``allowed_message_ids``, and optional optimistic ``expected_read``.
   - ``mail.draft``: creates a bounded draft for a single admitted synthetic ``.invalid`` recipient
     without sending it; evidence explicitly marks ``draft_saved.recorded=True`` while
     ``sent_copy.recorded=False``, ``accepted.confirmed=False``, ``delivered.confirmed=False``.
   - ``mail.send`` / ``mail.reply``: strictly single synthetic recipient per call (no bulk
     messaging, no lists/commas/semicolons, no ``cc``/``bcc``). Recipient MUST belong to an
     explicit synthetic domain (default RFC 2606 ``.invalid`` domains) AND appear in an explicit
     recipient allowlist. Wrong-recipient or non-synthetic attempts fail closed with
     ``AUTHZ_DENIED`` before touching the mail sink (``target_call_count == 0``).
   - ``mail.reply`` requires an existing ``in_reply_to`` message ID whose thread/recipient is
     admitted under the same synthetic allowlist.
   - Explicitly distinguishes three evidence stages in every sent/replied mail result:
     ``sent_copy`` (local copy recorded), ``accepted`` (provider accepted submission), and
     ``delivered`` (downstream delivery confirmation, never conflated with ``sent_copy`` or
     ``accepted``).

3. **Durable intent/effect persistence & fail-closed provider guarantees**:
   - Persists pre-dispatch original intent, actor binding fingerprint/epoch, and ``effect_key``
     in ``state_path`` (alongside durable file and mail state) before any target mutation.
   - Unsupported ``exec.idempotency`` modes (e.g. ``unsupported``, ``read_only`` on a write) or
     unsupported ``required_guarantees`` declared in ``exec.adapter.config`` fail closed with
     ``UNAVAILABLE`` before any target call.
   - Changed intent on the same ``effect_key`` raises ``IDEMPOTENCY_CONFLICT`` without mutating
     the target.
   - Zero secrets are logged, stored in receipts, or included in error messages.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import tempfile
import threading
from collections.abc import Iterable
from enum import Enum
from pathlib import Path
from typing import Any

from .adapters import caller_binding
from .digest import digest
from .errors import (
    AUTHZ_DENIED,
    IDEMPOTENCY_CONFLICT,
    INVALID_ARGUMENTS,
    INVALID_REQUEST,
    NOT_FOUND,
    STALE_CONTRACT,
    UNAVAILABLE,
    UPSTREAM_ERROR,
    CustodiumError,
    OutcomeUnknown,
)
from .ports import CallContext


EFFECT_ADAPTER_KIND = "scoped_effect"

DEFAULT_MAX_FILE_BYTES = 65_536
DEFAULT_MAX_MAIL_BYTES = 32_768
DEFAULT_MAX_SUBJECT_CHARS = 200
DEFAULT_SYNTHETIC_DOMAINS: tuple[str, ...] = (
    "synthetic.invalid",
    "example.invalid",
    "test.invalid",
)

# Strict single-address RFC-style pattern (no whitespace, angle brackets, commas, semicolons, or CTLs).
_SINGLE_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

# Provider guarantees this adapter actually upholds. Any required guarantee outside this set fails closed.
ADAPTER_SUPPORTED_GUARANTEES: frozenset[str] = frozenset(
    {
        "confined_root",
        "size_cap",
        "synthetic_allowlist",
        "single_recipient",
        "sent_copy_evidence",
        "acceptance_evidence",
        "explicit_mark_read",
        "draft_isolation",
        "target_key_idempotency",
        "effect_key_reconcile",
    }
)


class EffectMode(str, Enum):
    """Admitted scoped effect modes."""

    FILE_CREATE = "file.create"
    FILE_UPDATE = "file.update"
    MAIL_MARK_READ = "mail.mark_read"
    MAIL_DRAFT = "mail.draft"
    MAIL_SEND = "mail.send"
    MAIL_REPLY = "mail.reply"


_MODE_ACTION: dict[EffectMode, str] = {
    EffectMode.FILE_CREATE: "create",
    EffectMode.FILE_UPDATE: "update",
    EffectMode.MAIL_MARK_READ: "mark_read",
    EffectMode.MAIL_DRAFT: "draft",
    EffectMode.MAIL_SEND: "send",
    EffectMode.MAIL_REPLY: "reply",
}


def _sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _normalize_email(value: Any, *, field: str = "to") -> str:
    """Validate and normalize a single email address; reject bulk/multi-recipient forms."""
    if not isinstance(value, str):
        raise CustodiumError(INVALID_ARGUMENTS, f"{field} must be a single synthetic email address string")
    raw = value.strip()
    if not raw or any(ch in raw for ch in (",", ";", " ", "\t", "\r", "\n", "<", ">")):
        raise CustodiumError(
            INVALID_ARGUMENTS,
            f"{field} must be a single email address; bulk or multi-recipient syntax is refused",
        )
    if not _SINGLE_EMAIL_RE.fullmatch(raw):
        raise CustodiumError(INVALID_ARGUMENTS, f"{field} is not a valid email address")
    return raw.lower()


def _normalize_domains(domains: Iterable[str]) -> frozenset[str]:
    out: set[str] = set()
    for d in domains:
        if not isinstance(d, str) or not d.strip():
            raise ValueError("synthetic domain must be a non-empty string")
        norm = d.strip().lower().lstrip(".")
        if not norm.endswith(".invalid"):
            raise ValueError(f"synthetic domain {d!r} must end with '.invalid' (RFC 2606)")
        out.add(norm)
    return frozenset(out)


def _normalize_allowlist(recipients: Iterable[str], synthetic_domains: frozenset[str]) -> frozenset[str]:
    out: set[str] = set()
    for r in recipients:
        email = _normalize_email(r, field="allowed_recipients")
        domain = email.rsplit("@", 1)[1]
        if domain not in synthetic_domains:
            raise ValueError(
                f"allowed recipient {email!r} is not in an admitted synthetic domain ({sorted(synthetic_domains)})"
            )
        out.add(email)
    return frozenset(out)


def _validate_relative_path(raw: Any) -> tuple[str, tuple[str, ...]]:
    """Validate a relative POSIX path with strict segment rules (no traversal, no absolute path)."""
    if not isinstance(raw, str) or not raw:
        raise CustodiumError(INVALID_ARGUMENTS, "path must be a non-empty relative path string")
    if "\x00" in raw or "\\" in raw or raw.startswith("/") or raw.endswith("/") or "//" in raw:
        raise CustodiumError(AUTHZ_DENIED, "path escapes or violates the confined root boundary")
    parts = tuple(raw.split("/"))
    for seg in parts:
        if seg in ("", ".", "..") or not _SAFE_SEGMENT_RE.fullmatch(seg):
            raise CustodiumError(AUTHZ_DENIED, "path contains a disallowed segment or character")
    return "/".join(parts), parts


class SyntheticMailSink:
    """In-memory synthetic mail provider with explicit sent_copy / accepted / delivered evidence.

    Never sends external email. Enforces idempotency by ``effect_key`` (``ctx.call_key``) when
    ``supports_target_key=True`` and lookup by ``effect_key`` when ``supports_reconcile=True``.
    """

    def __init__(
        self,
        *,
        supports_target_key: bool = True,
        supports_reconcile: bool = True,
        accept_on_send: bool = True,
        confirm_delivery_on_send: bool = False,
    ) -> None:
        self.supports_target_key = bool(supports_target_key)
        self.supports_reconcile = bool(supports_reconcile)
        self.accept_on_send = bool(accept_on_send)
        self.confirm_delivery_on_send = bool(confirm_delivery_on_send)

        self._lock = threading.RLock()
        self._seq = 0
        self._draft_seq = 0
        self._messages_by_id: dict[str, dict[str, Any]] = {}
        self._drafts_by_id: dict[str, dict[str, Any]] = {}
        self._records_by_effect_key: dict[str, dict[str, Any]] = {}
        self._dispatch_count = 0
        self._send_count = 0
        self._draft_count = 0
        self._mark_read_count = 0
        self._reconcile_count = 0

    @property
    def dispatch_count(self) -> int:
        with self._lock:
            return self._dispatch_count

    @property
    def send_count(self) -> int:
        with self._lock:
            return self._send_count

    @property
    def draft_count(self) -> int:
        with self._lock:
            return self._draft_count

    @property
    def mark_read_count(self) -> int:
        with self._lock:
            return self._mark_read_count

    @property
    def reconcile_count(self) -> int:
        with self._lock:
            return self._reconcile_count

    def message_count(self) -> int:
        with self._lock:
            return len(self._messages_by_id)

    def stored_draft_count(self) -> int:
        with self._lock:
            return len(self._drafts_by_id)

    def get_message(self, message_id: str) -> dict[str, Any] | None:
        with self._lock:
            rec = self._messages_by_id.get(message_id)
            return copy.deepcopy(rec) if rec is not None else None

    def get_draft(self, draft_id: str) -> dict[str, Any] | None:
        with self._lock:
            rec = self._drafts_by_id.get(draft_id)
            return copy.deepcopy(rec) if rec is not None else None

    def get_by_effect_key(self, effect_key: str) -> dict[str, Any] | None:
        with self._lock:
            self._reconcile_count += 1
            rec = self._records_by_effect_key.get(effect_key)
            return copy.deepcopy(rec) if rec is not None else None

    def export_state(self) -> dict[str, Any]:
        """Export durable synthetic mail state (messages, drafts, effect records) without secrets."""
        with self._lock:
            return {
                "seq": self._seq,
                "draft_seq": self._draft_seq,
                "messages_by_id": copy.deepcopy(self._messages_by_id),
                "drafts_by_id": copy.deepcopy(self._drafts_by_id),
                "records_by_effect_key": copy.deepcopy(self._records_by_effect_key),
            }

    def load_state(self, data: dict[str, Any]) -> None:
        """Restore durable synthetic mail state from a persisted snapshot."""
        with self._lock:
            self._seq = int(data.get("seq", 0))
            self._draft_seq = int(data.get("draft_seq", 0))
            self._messages_by_id = copy.deepcopy(data.get("messages_by_id", {}))
            self._drafts_by_id = copy.deepcopy(data.get("drafts_by_id", {}))
            self._records_by_effect_key = copy.deepcopy(data.get("records_by_effect_key", {}))

    def seed_message(
        self,
        *,
        recipient: str,
        subject: str,
        body: str,
        message_id: str | None = None,
        thread_id: str | None = None,
        is_read: bool = False,
        owner_principal: str | None = None,
    ) -> dict[str, Any]:
        """Seed a pre-existing synthetic mailbox message (e.g. unread inbox item) without counting as dispatch."""
        norm_recipient = _normalize_email(recipient, field="recipient")
        body_bytes = body.encode("utf-8")
        subject_sha = _sha256_text(subject)
        body_sha = _sha256_bytes(body_bytes)
        with self._lock:
            if message_id is None:
                self._seq += 1
                msg_id = f"inb-{self._seq:06d}"
            else:
                msg_id = message_id.strip()
                if not msg_id:
                    raise ValueError("message_id must be non-empty")
            thr_id = thread_id.strip() if isinstance(thread_id, str) and thread_id.strip() else f"thr-{msg_id}"
            result: dict[str, Any] = {
                "effect_key": None,
                "resource_kind": "mail_message",
                "action": "inbound",
                "message_id": msg_id,
                "thread_id": thr_id,
                "in_reply_to": None,
                "recipient": norm_recipient,
                "subject_sha256": subject_sha,
                "body_sha256": body_sha,
                "size_bytes": len(body_bytes),
            }
            record: dict[str, Any] = {
                "effect_key": None,
                "actor": owner_principal,
                "owner_principal": owner_principal,
                "action": "inbound",
                "args_digest": None,
                "is_read": bool(is_read),
                "state_revision": 1,
                "result": copy.deepcopy(result),
            }
            self._messages_by_id[msg_id] = record
            return copy.deepcopy(record)

    def confirm_acceptance(self, message_id: str) -> dict[str, Any]:
        """Explicitly record provider acceptance for a message that only had a sent_copy."""
        with self._lock:
            rec = self._messages_by_id.get(message_id)
            if rec is None:
                raise KeyError(f"unknown message_id {message_id!r}")
            rec["result"]["evidence"]["accepted"] = {
                "confirmed": True,
                "acceptance_id": f"acc-{message_id}",
            }
            return copy.deepcopy(rec["result"])

    def confirm_delivery(self, message_id: str) -> dict[str, Any]:
        """Explicitly record downstream delivery confirmation for an accepted message."""
        with self._lock:
            rec = self._messages_by_id.get(message_id)
            if rec is None:
                raise KeyError(f"unknown message_id {message_id!r}")
            if not rec["result"]["evidence"]["accepted"]["confirmed"]:
                raise ValueError("cannot confirm delivery for an unaccepted message")
            rec["result"]["evidence"]["delivered"] = {
                "confirmed": True,
                "status": "delivered",
            }
            return copy.deepcopy(rec["result"])

    def submit(
        self,
        *,
        effect_key: str,
        actor: str,
        action: str,
        recipient: str,
        subject: str,
        body: str,
        in_reply_to: str | None,
        args_digest: str,
        idempotency_mode: str,
    ) -> dict[str, Any]:
        """Submit a synthetic mail message or reply, deduplicating by effect_key when supported."""
        with self._lock:
            existing = self._records_by_effect_key.get(effect_key)
            if existing is not None:
                if (
                    existing["actor"] != actor
                    or existing["action"] != action
                    or existing["args_digest"] != args_digest
                ):
                    raise CustodiumError(
                        IDEMPOTENCY_CONFLICT,
                        "effect_key was already bound to a different mail intent",
                    )
                if idempotency_mode == "target_key" and self.supports_target_key:
                    return copy.deepcopy(existing["result"])

            thread_id: str
            if action == "reply":
                if not in_reply_to:
                    raise CustodiumError(INVALID_ARGUMENTS, "reply requires in_reply_to")
                parent = self._messages_by_id.get(in_reply_to)
                if parent is None:
                    raise CustodiumError(NOT_FOUND, "in_reply_to message does not exist")
                if parent["result"]["recipient"] != recipient:
                    raise CustodiumError(
                        AUTHZ_DENIED,
                        "reply recipient does not match the parent message's admitted synthetic recipient",
                    )
                thread_id = parent["result"]["thread_id"]
            else:
                thread_id = f"thr-{self._seq + 1:06d}"

            self._seq += 1
            self._dispatch_count += 1
            self._send_count += 1
            msg_id = f"msg-{self._seq:06d}"
            body_bytes = body.encode("utf-8")
            subject_sha = _sha256_text(subject)
            body_sha = _sha256_bytes(body_bytes)
            copy_id = f"copy-{self._seq:06d}"
            copy_sha = _sha256_text(f"{msg_id}:{recipient}:{subject_sha}:{body_sha}")

            accepted = self.accept_on_send
            delivered = bool(accepted and self.confirm_delivery_on_send)

            result: dict[str, Any] = {
                "effect_key": effect_key,
                "resource_kind": "mail_message",
                "action": action,
                "message_id": msg_id,
                "thread_id": thread_id,
                "in_reply_to": in_reply_to,
                "recipient": recipient,
                "subject_sha256": subject_sha,
                "body_sha256": body_sha,
                "size_bytes": len(body_bytes),
                "evidence": {
                    "sent_copy": {
                        "recorded": True,
                        "copy_id": copy_id,
                        "sha256": copy_sha,
                    },
                    "accepted": {
                        "confirmed": accepted,
                        "acceptance_id": f"acc-{msg_id}" if accepted else None,
                    },
                    "delivered": {
                        "confirmed": delivered,
                        "status": "delivered" if delivered else "not_confirmed",
                    },
                },
            }
            record = {
                "effect_key": effect_key,
                "actor": actor,
                "owner_principal": actor,
                "action": action,
                "args_digest": args_digest,
                "is_read": False,
                "state_revision": 1,
                "result": copy.deepcopy(result),
            }
            self._messages_by_id[msg_id] = record
            self._records_by_effect_key[effect_key] = record
            return result

    def create_draft(
        self,
        *,
        effect_key: str,
        actor: str,
        recipient: str,
        subject: str,
        body: str,
        in_reply_to: str | None,
        args_digest: str,
        idempotency_mode: str,
    ) -> dict[str, Any]:
        """Persist a bounded synthetic mail draft without sending it."""
        with self._lock:
            existing = self._records_by_effect_key.get(effect_key)
            if existing is not None:
                if (
                    existing["actor"] != actor
                    or existing["action"] != "draft"
                    or existing["args_digest"] != args_digest
                ):
                    raise CustodiumError(
                        IDEMPOTENCY_CONFLICT,
                        "effect_key was already bound to a different mail draft intent",
                    )
                if idempotency_mode == "target_key" and self.supports_target_key:
                    return copy.deepcopy(existing["result"])

            thread_id: str
            if in_reply_to is not None:
                parent = self._messages_by_id.get(in_reply_to)
                if parent is None:
                    raise CustodiumError(NOT_FOUND, "in_reply_to message does not exist")
                if parent["result"]["recipient"] != recipient:
                    raise CustodiumError(
                        AUTHZ_DENIED,
                        "draft reply recipient does not match the parent message's admitted synthetic recipient",
                    )
                thread_id = parent["result"]["thread_id"]
            else:
                thread_id = f"thr-drf-{self._draft_seq + 1:06d}"

            self._draft_seq += 1
            self._draft_count += 1
            self._dispatch_count += 1
            draft_id = f"drf-{self._draft_seq:06d}"
            body_bytes = body.encode("utf-8")
            subject_sha = _sha256_text(subject)
            body_sha = _sha256_bytes(body_bytes)
            draft_sha = _sha256_text(f"{draft_id}:{recipient}:{subject_sha}:{body_sha}")

            result: dict[str, Any] = {
                "effect_key": effect_key,
                "resource_kind": "mail_draft",
                "action": "draft",
                "draft_id": draft_id,
                "thread_id": thread_id,
                "in_reply_to": in_reply_to,
                "recipient": recipient,
                "subject_sha256": subject_sha,
                "body_sha256": body_sha,
                "size_bytes": len(body_bytes),
                "state": "draft",
                "evidence": {
                    "draft_saved": {
                        "recorded": True,
                        "draft_id": draft_id,
                        "sha256": draft_sha,
                    },
                    "sent_copy": {
                        "recorded": False,
                        "copy_id": None,
                        "sha256": None,
                    },
                    "accepted": {
                        "confirmed": False,
                        "acceptance_id": None,
                    },
                    "delivered": {
                        "confirmed": False,
                        "status": "not_sent",
                    },
                },
            }
            record = {
                "effect_key": effect_key,
                "actor": actor,
                "owner_principal": actor,
                "action": "draft",
                "args_digest": args_digest,
                "result": copy.deepcopy(result),
            }
            self._drafts_by_id[draft_id] = record
            self._records_by_effect_key[effect_key] = record
            return result

    def mark_read(
        self,
        *,
        effect_key: str,
        actor: str,
        message_id: str,
        allowed_recipients: frozenset[str],
        synthetic_domains: frozenset[str],
        allowed_message_ids: frozenset[str] | None,
        expected_read: bool | None,
        args_digest: str,
        idempotency_mode: str,
    ) -> dict[str, Any]:
        """Explicitly mark an admitted synthetic message as read, deduplicating by effect_key."""
        with self._lock:
            existing = self._records_by_effect_key.get(effect_key)
            if existing is not None:
                if (
                    existing["actor"] != actor
                    or existing["action"] != "mark_read"
                    or existing["args_digest"] != args_digest
                ):
                    raise CustodiumError(
                        IDEMPOTENCY_CONFLICT,
                        "effect_key was already bound to a different mark_read intent",
                    )
                if idempotency_mode == "target_key" and self.supports_target_key:
                    return copy.deepcopy(existing["result"])

            if allowed_message_ids is not None and message_id not in allowed_message_ids:
                raise CustodiumError(
                    AUTHZ_DENIED,
                    "message_id is outside the operation's allowed message scope",
                )

            msg_rec = self._messages_by_id.get(message_id)
            if msg_rec is None:
                raise CustodiumError(NOT_FOUND, "target message does not exist")

            recipient = str(msg_rec["result"]["recipient"])
            domain = recipient.rsplit("@", 1)[1]
            if domain not in synthetic_domains:
                raise CustodiumError(
                    AUTHZ_DENIED,
                    "target message recipient domain is not an admitted synthetic domain",
                )
            if not allowed_recipients or recipient not in allowed_recipients:
                raise CustodiumError(
                    AUTHZ_DENIED,
                    "target message recipient is not on the explicit synthetic allowlist",
                )
            owner = msg_rec.get("owner_principal")
            if owner is not None and owner != actor:
                raise CustodiumError(
                    AUTHZ_DENIED,
                    "target message belongs to a different principal",
                )

            previous_read = bool(msg_rec.get("is_read", False))
            if expected_read is not None and previous_read != expected_read:
                raise CustodiumError(
                    STALE_CONTRACT,
                    "message read state changed before mark_read",
                    current_read=previous_read,
                )

            new_rev = int(msg_rec.get("state_revision", 1)) + 1
            msg_rec["is_read"] = True
            msg_rec["state_revision"] = new_rev
            self._mark_read_count += 1
            self._dispatch_count += 1
            state_sha = _sha256_text(f"{message_id}:read=true:rev={new_rev}")

            result: dict[str, Any] = {
                "effect_key": effect_key,
                "resource_kind": "mail_read_state",
                "action": "mark_read",
                "message_id": message_id,
                "thread_id": msg_rec["result"]["thread_id"],
                "recipient": recipient,
                "previous_read": previous_read,
                "read": True,
                "state_revision": new_rev,
                "state_sha256": state_sha,
            }
            record = {
                "effect_key": effect_key,
                "actor": actor,
                "action": "mark_read",
                "args_digest": args_digest,
                "result": copy.deepcopy(result),
            }
            self._records_by_effect_key[effect_key] = record
            return result


class ScopedEffectAdapter:
    """Adapter for bounded scoped file create/update and synthetic-recipient mail operations.

    Operation ``exec.adapter`` config::

        {
            "kind": "scoped_effect",
            "config": {
                "mode": (
                    "file.create"
                    | "file.update"
                    | "mail.mark_read"
                    | "mail.draft"
                    | "mail.send"
                    | "mail.reply"
                ),
                # Optional file constraints:
                "allowed_prefixes": ["notes/", "reports/"],
                "max_bytes": 4096,
                # Optional mail constraints:
                "allowed_recipients": ["alice@synthetic.invalid"],
                "allowed_message_ids": ["inb-000001"],
                "max_bytes": 4096,
                # Optional AuthArcanaAuthPort scope enforcement:
                "required_scope": "effect.mail:write",
                # Optional explicit provider guarantee requirements (fail-closed if unsupported):
                "required_guarantees": ["confined_root", "size_cap", "target_key_idempotency"],
                # Optional deterministic test fault ("lose_first_reply" | "drop_before_apply"):
                "fault": "lose_first_reply",
            }
        }
    """

    def __init__(
        self,
        *,
        file_root: str | Path | None = None,
        state_path: str | Path | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        allowed_file_prefixes: Iterable[str] | None = None,
        mail_sink: SyntheticMailSink | None = None,
        allowed_recipients: Iterable[str] = (),
        synthetic_domains: Iterable[str] = DEFAULT_SYNTHETIC_DOMAINS,
        max_mail_bytes: int = DEFAULT_MAX_MAIL_BYTES,
        supports_file_target_key: bool = True,
        supports_file_reconcile: bool = True,
        require_supported_idempotency: bool = True,
        supported_guarantees: Iterable[str] | None = None,
    ) -> None:
        if max_file_bytes <= 0:
            raise ValueError("max_file_bytes must be a positive integer")
        if max_mail_bytes <= 0:
            raise ValueError("max_mail_bytes must be a positive integer")

        self._file_root: Path | None = None
        if file_root is not None:
            root = Path(file_root)
            root.mkdir(parents=True, exist_ok=True)
            self._file_root = root.resolve(strict=True)

        self._state_path: Path | None = Path(state_path).resolve(strict=False) if state_path is not None else None
        if self._state_path is not None and self._file_root is not None:
            try:
                self._state_path.relative_to(self._file_root)
            except ValueError:
                pass
            else:
                raise ValueError("state_path must live outside file_root")

        self._max_file_bytes = int(max_file_bytes)
        self._allowed_file_prefixes: tuple[str, ...] | None = (
            tuple(self._normalize_prefix(p) for p in allowed_file_prefixes)
            if allowed_file_prefixes is not None
            else None
        )
        self._synthetic_domains = _normalize_domains(synthetic_domains)
        self._allowed_recipients = _normalize_allowlist(allowed_recipients, self._synthetic_domains)
        self._max_mail_bytes = int(max_mail_bytes)
        self._mail_sink_external = mail_sink is not None
        self.mail_sink = mail_sink if mail_sink is not None else SyntheticMailSink()
        self._supports_file_target_key = bool(supports_file_target_key)
        self._supports_file_reconcile = bool(supports_file_reconcile)
        self._require_supported_idempotency = bool(require_supported_idempotency)
        self._supported_guarantees: frozenset[str] = (
            frozenset(supported_guarantees)
            if supported_guarantees is not None
            else ADAPTER_SUPPORTED_GUARANTEES
        )

        self._lock = threading.RLock()
        self._file_revisions: dict[str, int] = {}
        self._file_effects: dict[str, dict[str, Any]] = {}
        self._intents: dict[str, dict[str, Any]] = {}
        self._faulted_ops: set[str] = set()
        self._file_write_count = 0
        self._reconcile_call_count = 0

        if self._state_path is not None and self._state_path.exists():
            self._load_state()

    @staticmethod
    def _normalize_prefix(prefix: str) -> str:
        if not isinstance(prefix, str) or not prefix.strip():
            raise ValueError("allowed file prefix must be a non-empty string")
        cleaned = prefix.strip().lstrip("./")
        if "\\" in cleaned or ".." in cleaned.split("/") or cleaned.startswith("/"):
            raise ValueError(f"invalid allowed file prefix {prefix!r}")
        return cleaned

    @property
    def file_write_count(self) -> int:
        with self._lock:
            return self._file_write_count

    @property
    def mail_send_count(self) -> int:
        return self.mail_sink.dispatch_count

    @property
    def mail_draft_count(self) -> int:
        return self.mail_sink.draft_count

    @property
    def mail_mark_read_count(self) -> int:
        return self.mail_sink.mark_read_count

    @property
    def target_call_count(self) -> int:
        with self._lock:
            return self._file_write_count + self.mail_sink.dispatch_count

    @property
    def reconcile_call_count(self) -> int:
        with self._lock:
            return self._reconcile_call_count

    @property
    def file_root(self) -> Path | None:
        return self._file_root

    def get_recorded_intent(self, effect_key: str) -> dict[str, Any] | None:
        """Return the durable pre-dispatch intent record for ``effect_key`` if recorded."""
        with self._lock:
            rec = self._intents.get(effect_key)
            return copy.deepcopy(rec) if rec is not None else None

    def _load_state(self) -> None:
        assert self._state_path is not None
        data = json.loads(self._state_path.read_text(encoding="utf-8"))
        self._file_revisions = {str(k): int(v) for k, v in data.get("revisions", {}).items()}
        self._file_effects = copy.deepcopy(data.get("effects", {}))
        self._intents = copy.deepcopy(data.get("intents", {}))
        self._faulted_ops = {str(x) for x in data.get("faulted_ops", [])}
        if not self._mail_sink_external and isinstance(data.get("mail_state"), dict):
            self.mail_sink.load_state(data["mail_state"])

    def _save_state(self) -> None:
        if self._state_path is None:
            return
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {
                "revisions": self._file_revisions,
                "effects": self._file_effects,
                "intents": self._intents,
                "faulted_ops": sorted(self._faulted_ops),
                "mail_state": self.mail_sink.export_state(),
            },
            sort_keys=True,
        )
        fd, tmp = tempfile.mkstemp(prefix=".effect-state-", dir=str(self._state_path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp, self._state_path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def _check_scope(self, cfg: dict[str, Any], ctx: CallContext) -> None:
        required_scope = cfg.get("required_scope")
        if required_scope is None:
            return
        if not isinstance(required_scope, str) or not required_scope.strip():
            raise CustodiumError(INVALID_REQUEST, "required_scope must be a non-empty string")
        attrs = getattr(ctx.actor, "attributes", None) or {}
        actor_scopes = attrs.get("_auth_scopes") or ()
        if required_scope not in actor_scopes:
            raise CustodiumError(AUTHZ_DENIED, f"actor lacks required effect scope {required_scope!r}")

    def _record_intent(
        self,
        operation: dict,
        mode: EffectMode,
        ctx: CallContext,
        args_dig: str,
    ) -> None:
        """Persist original intent, binding metadata, and effect identity before target mutation."""
        action = _MODE_ACTION[mode]
        existing = self._intents.get(ctx.call_key)
        if existing is not None:
            if (
                existing["actor"] != ctx.actor.principal
                or existing["mode"] != mode.value
                or existing["args_digest"] != args_dig
            ):
                raise CustodiumError(
                    IDEMPOTENCY_CONFLICT,
                    "effect_key was already bound to a different intent",
                )
            return
        attrs = getattr(ctx.actor, "attributes", None) or {}
        self._intents[ctx.call_key] = {
            "effect_key": ctx.call_key,
            "invocation_id": ctx.invocation_id,
            "actor": ctx.actor.principal,
            "project_id": operation.get("project_id"),
            "operation_id": operation.get("operation_id"),
            "contract_digest": operation.get("contract_digest"),
            "mode": mode.value,
            "action": action,
            "args_digest": args_dig,
            "binding_digest": attrs.get("_auth_binding_digest"),
            "binding_epoch": attrs.get("_auth_binding_epoch"),
            "status": "dispatched",
        }
        self._save_state()

    def _mark_intent_applied(self, call_key: str) -> None:
        rec = self._intents.get(call_key)
        if rec is not None:
            rec["status"] = "applied"
            self._save_state()

    def _resolve_mode(self, operation: dict) -> tuple[EffectMode, dict[str, Any]]:
        ex = operation["exec"]
        if ex.get("risk_class") == "read":
            raise CustodiumError(INVALID_REQUEST, "scoped_effect adapter handles write/effect operations only")
        cfg = ex["adapter"].get("config")
        if not isinstance(cfg, dict):
            raise CustodiumError(INVALID_REQUEST, "scoped_effect adapter requires a config object")
        raw_mode = cfg.get("mode")
        if raw_mode is None and "resource" in cfg and "action" in cfg:
            raw_mode = f"{cfg['resource']}.{cfg['action']}"
        try:
            mode = EffectMode(raw_mode)
        except ValueError:
            raise CustodiumError(
                UNAVAILABLE,
                f"unsupported scoped_effect mode {raw_mode!r}",
            ) from None
        return mode, cfg

    def _check_guarantees(self, operation: dict, mode: EffectMode, cfg: dict[str, Any]) -> str:
        """Fail closed if the operation declares an unsupported idempotency or provider guarantee."""
        idem = operation["exec"].get("idempotency")
        if idem == "read_only":
            raise CustodiumError(UNAVAILABLE, "write effect operation cannot declare read_only idempotency")
        if idem == "unsupported" and self._require_supported_idempotency:
            raise CustodiumError(
                UNAVAILABLE,
                "provider guarantee 'unsupported' is refused by fail-closed effect policy",
            )
        if idem not in ("target_key", "reconcile_only", "unsupported"):
            raise CustodiumError(UNAVAILABLE, f"unsupported idempotency mode {idem!r}")

        is_file = mode in (EffectMode.FILE_CREATE, EffectMode.FILE_UPDATE)
        if is_file:
            if idem == "target_key" and not self._supports_file_target_key:
                raise CustodiumError(UNAVAILABLE, "file provider does not support target_key idempotency")
            if idem == "reconcile_only" and not self._supports_file_reconcile:
                raise CustodiumError(UNAVAILABLE, "file provider does not support effect_key reconciliation")
        else:
            if idem == "target_key" and not self.mail_sink.supports_target_key:
                raise CustodiumError(UNAVAILABLE, "mail provider does not support target_key idempotency")
            if idem == "reconcile_only" and not self.mail_sink.supports_reconcile:
                raise CustodiumError(UNAVAILABLE, "mail provider does not support effect_key reconciliation")

        req_guarantees = cfg.get("required_guarantees")
        if req_guarantees is not None:
            if not isinstance(req_guarantees, list) or not all(isinstance(g, str) for g in req_guarantees):
                raise CustodiumError(INVALID_REQUEST, "required_guarantees must be a list of strings")
            missing = sorted(set(req_guarantees) - self._supported_guarantees)
            if missing:
                raise CustodiumError(
                    UNAVAILABLE,
                    f"provider does not support required guarantees: {', '.join(missing)}",
                    unsupported_guarantees=missing,
                )
        return idem

    def _resolve_confined_path(self, rel_path: str, parts: tuple[str, ...], cfg: dict[str, Any]) -> Path:
        if self._file_root is None:
            raise CustodiumError(UNAVAILABLE, "file_root is not configured on this ScopedEffectAdapter")

        # Enforce adapter-level and operation-level resource allowlists before any filesystem touch.
        if self._allowed_file_prefixes is not None:
            if not any(rel_path == p or rel_path.startswith(p) for p in self._allowed_file_prefixes):
                raise CustodiumError(
                    AUTHZ_DENIED,
                    "requested file path is outside the adapter's allowed resource prefixes",
                )
        cfg_prefixes = cfg.get("allowed_prefixes")
        if cfg_prefixes is not None:
            if not isinstance(cfg_prefixes, list) or not all(isinstance(p, str) and p for p in cfg_prefixes):
                raise CustodiumError(INVALID_REQUEST, "allowed_prefixes must be a list of non-empty strings")
            if not any(rel_path == p or rel_path.startswith(p) for p in cfg_prefixes):
                raise CustodiumError(
                    AUTHZ_DENIED,
                    "requested file path is outside the operation's allowed resource prefixes",
                )

        # Reject symlinks at any intermediate directory or target component.
        cur = self._file_root
        for seg in parts:
            cur = cur / seg
            if cur.is_symlink():
                raise CustodiumError(AUTHZ_DENIED, "symlink components are refused inside the confined root")

        resolved = cur.resolve(strict=False)
        try:
            resolved.relative_to(self._file_root)
        except ValueError:
            raise CustodiumError(AUTHZ_DENIED, "resolved path escapes the confined root") from None
        return resolved

    def _maybe_fault(self, operation: dict, cfg: dict[str, Any], phase: str) -> None:
        fault = cfg.get("fault")
        if not fault:
            return
        fault_key = f"{operation.get('project_id')}:{operation.get('operation_id')}:{fault}"
        if fault == phase and fault_key not in self._faulted_ops:
            self._faulted_ops.add(fault_key)
            self._save_state()
            raise OutcomeUnknown(f"injected fault {fault!r}; outcome is unknown")

    def _invoke_file(
        self,
        mode: EffectMode,
        operation: dict,
        args: dict,
        ctx: CallContext,
        cfg: dict[str, Any],
        idem: str,
    ) -> dict[str, Any]:
        rel_path, parts = _validate_relative_path(args.get("path"))
        content = args.get("content")
        if not isinstance(content, str):
            raise CustodiumError(INVALID_ARGUMENTS, "content must be a UTF-8 string")
        content_bytes = content.encode("utf-8")

        cfg_max = cfg.get("max_bytes")
        if cfg_max is not None and (type(cfg_max) is not int or cfg_max <= 0):
            raise CustodiumError(INVALID_REQUEST, "max_bytes must be a positive integer")
        size_cap = min(self._max_file_bytes, cfg_max) if cfg_max is not None else self._max_file_bytes
        if len(content_bytes) > size_cap:
            raise CustodiumError(
                INVALID_ARGUMENTS,
                f"content exceeds bounded size cap ({len(content_bytes)} > {size_cap} bytes)",
                max_bytes=size_cap,
            )

        target = self._resolve_confined_path(rel_path, parts, cfg)
        action = "create" if mode == EffectMode.FILE_CREATE else "update"
        args_dig = digest(args)

        with self._lock:
            existing_eff = self._file_effects.get(ctx.call_key)
            if existing_eff is not None:
                if (
                    existing_eff["actor"] != ctx.actor.principal
                    or existing_eff["action"] != action
                    or existing_eff["args_digest"] != args_dig
                ):
                    raise CustodiumError(
                        IDEMPOTENCY_CONFLICT,
                        "effect_key was already bound to a different file intent",
                    )
                if idem == "target_key" and self._supports_file_target_key:
                    return copy.deepcopy(existing_eff["result"])

            exists = target.exists()
            if action == "create" and exists:
                raise CustodiumError(INVALID_REQUEST, "target file already exists; use file.update")
            if action == "update" and not exists:
                raise CustodiumError(NOT_FOUND, "target file does not exist; use file.create")

            expected_rev = args.get("expected_revision")
            cur_rev = self._file_revisions.get(rel_path, 1 if exists else 0)
            if action == "update" and expected_rev is not None:
                if type(expected_rev) is not int or expected_rev != cur_rev:
                    raise CustodiumError(
                        STALE_CONTRACT,
                        "file revision changed before update",
                        current_revision=cur_rev,
                    )

            # Persist durable intent before touching the filesystem target.
            self._record_intent(operation, mode, ctx, args_dig)

            # Simulate lost-before-apply fault if configured.
            self._maybe_fault(operation, cfg, "drop_before_apply")

            target.parent.mkdir(parents=True, exist_ok=True)
            # Re-verify parent is not a symlink after mkdir.
            if target.parent.is_symlink() or target.is_symlink():
                raise CustodiumError(AUTHZ_DENIED, "symlink detected at target path")

            fd, tmp_path = tempfile.mkstemp(prefix=".custodium-write-", dir=str(target.parent))
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(content_bytes)
                os.replace(tmp_path, target)
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)

            self._file_write_count += 1
            new_rev = 1 if action == "create" else cur_rev + 1
            self._file_revisions[rel_path] = new_rev
            file_sha = _sha256_bytes(content_bytes)

            result: dict[str, Any] = {
                "effect_key": ctx.call_key,
                "resource_kind": "file",
                "action": action,
                "path": rel_path,
                "revision": new_rev,
                "sha256": file_sha,
                "size_bytes": len(content_bytes),
            }
            self._file_effects[ctx.call_key] = {
                "effect_key": ctx.call_key,
                "actor": ctx.actor.principal,
                "action": action,
                "args_digest": args_dig,
                "result": copy.deepcopy(result),
            }
            self._mark_intent_applied(ctx.call_key)

            # Simulate lost-after-apply fault if configured.
            self._maybe_fault(operation, cfg, "lose_first_reply")
            return result

    def _effective_recipient_allowlist(self, cfg: dict[str, Any]) -> frozenset[str]:
        op_allowed = cfg.get("allowed_recipients")
        if op_allowed is None:
            return self._allowed_recipients
        if not isinstance(op_allowed, list):
            raise CustodiumError(INVALID_REQUEST, "allowed_recipients must be a list of synthetic email addresses")
        try:
            op_set = _normalize_allowlist(op_allowed, self._synthetic_domains)
        except (ValueError, CustodiumError) as exc:
            raise CustodiumError(AUTHZ_DENIED, f"invalid synthetic recipient allowlist: {exc}") from None
        if self._allowed_recipients:
            return self._allowed_recipients & op_set
        return op_set

    def _validate_mail_payload(
        self,
        args: dict,
        cfg: dict[str, Any],
    ) -> tuple[str, str, str]:
        """Validate single synthetic recipient, subject, and bounded body (zero bulk fields)."""
        for forbidden in ("cc", "bcc", "recipients", "bulk"):
            if args.get(forbidden) not in (None, "", []):
                raise CustodiumError(
                    AUTHZ_DENIED,
                    f"bulk or secondary recipient field {forbidden!r} is forbidden",
                )

        recipient = _normalize_email(args.get("to"), field="to")
        domain = recipient.rsplit("@", 1)[1]
        if domain not in self._synthetic_domains:
            raise CustodiumError(
                AUTHZ_DENIED,
                "recipient domain is not an admitted synthetic domain",
            )
        allowlist = self._effective_recipient_allowlist(cfg)
        if not allowlist or recipient not in allowlist:
            raise CustodiumError(
                AUTHZ_DENIED,
                "recipient is not on the explicit synthetic recipient allowlist",
            )

        subject = args.get("subject")
        if (
            not isinstance(subject, str)
            or not subject.strip()
            or len(subject) > DEFAULT_MAX_SUBJECT_CHARS
            or "\r" in subject
            or "\n" in subject
        ):
            raise CustodiumError(
                INVALID_ARGUMENTS,
                f"subject must be a single-line non-empty string (max {DEFAULT_MAX_SUBJECT_CHARS} chars)",
            )

        body = args.get("body")
        if not isinstance(body, str) or not body:
            raise CustodiumError(INVALID_ARGUMENTS, "body must be a non-empty string")
        body_bytes = body.encode("utf-8")
        cfg_max = cfg.get("max_bytes")
        if cfg_max is not None and (type(cfg_max) is not int or cfg_max <= 0):
            raise CustodiumError(INVALID_REQUEST, "max_bytes must be a positive integer")
        size_cap = min(self._max_mail_bytes, cfg_max) if cfg_max is not None else self._max_mail_bytes
        if len(body_bytes) > size_cap:
            raise CustodiumError(
                INVALID_ARGUMENTS,
                f"mail body exceeds bounded size cap ({len(body_bytes)} > {size_cap} bytes)",
                max_bytes=size_cap,
            )
        return recipient, subject, body

    def _invoke_mail_mark_read(
        self,
        mode: EffectMode,
        operation: dict,
        args: dict,
        ctx: CallContext,
        cfg: dict[str, Any],
        idem: str,
    ) -> dict[str, Any]:
        for forbidden in ("message_ids", "bulk", "all"):
            if args.get(forbidden) not in (None, "", [], False):
                raise CustodiumError(
                    AUTHZ_DENIED,
                    f"bulk mark_read field {forbidden!r} is forbidden",
                )
        raw_mid = args.get("message_id")
        if not isinstance(raw_mid, str) or not raw_mid.strip() or len(raw_mid.strip()) > 128:
            raise CustodiumError(INVALID_ARGUMENTS, "message_id must be a non-empty string (max 128 chars)")
        message_id = raw_mid.strip()

        expected_read = args.get("expected_read")
        if expected_read is not None and type(expected_read) is not bool:
            raise CustodiumError(INVALID_ARGUMENTS, "expected_read must be a boolean if provided")

        allowlist = self._effective_recipient_allowlist(cfg)
        raw_allowed_ids = cfg.get("allowed_message_ids")
        allowed_message_ids: frozenset[str] | None = None
        if raw_allowed_ids is not None:
            if not isinstance(raw_allowed_ids, list) or not all(isinstance(x, str) and x.strip() for x in raw_allowed_ids):
                raise CustodiumError(INVALID_REQUEST, "allowed_message_ids must be a list of non-empty strings")
            allowed_message_ids = frozenset(x.strip() for x in raw_allowed_ids)

        args_dig = digest(args)
        with self._lock:
            # Pre-check authorization and existence before recording intent or firing faults.
            if allowed_message_ids is not None and message_id not in allowed_message_ids:
                raise CustodiumError(AUTHZ_DENIED, "message_id is outside the operation's allowed message scope")
            existing_msg = self.mail_sink.get_message(message_id)
            if existing_msg is None:
                raise CustodiumError(NOT_FOUND, "target message does not exist")
            recipient = str(existing_msg["result"]["recipient"])
            domain = recipient.rsplit("@", 1)[1]
            if domain not in self._synthetic_domains or not allowlist or recipient not in allowlist:
                raise CustodiumError(AUTHZ_DENIED, "target message recipient is not on the explicit synthetic allowlist")
            owner = existing_msg.get("owner_principal")
            if owner is not None and owner != ctx.actor.principal:
                raise CustodiumError(AUTHZ_DENIED, "target message belongs to a different principal")

            self._record_intent(operation, mode, ctx, args_dig)
            self._maybe_fault(operation, cfg, "drop_before_apply")
            result = self.mail_sink.mark_read(
                effect_key=ctx.call_key,
                actor=ctx.actor.principal,
                message_id=message_id,
                allowed_recipients=allowlist,
                synthetic_domains=self._synthetic_domains,
                allowed_message_ids=allowed_message_ids,
                expected_read=expected_read,
                args_digest=args_dig,
                idempotency_mode=idem,
            )
            self._mark_intent_applied(ctx.call_key)
            self._maybe_fault(operation, cfg, "lose_first_reply")
            return result

    def _invoke_mail_draft(
        self,
        mode: EffectMode,
        operation: dict,
        args: dict,
        ctx: CallContext,
        cfg: dict[str, Any],
        idem: str,
    ) -> dict[str, Any]:
        recipient, subject, body = self._validate_mail_payload(args, cfg)
        raw_reply = args.get("in_reply_to")
        in_reply_to: str | None
        if raw_reply is not None:
            if not isinstance(raw_reply, str) or not raw_reply.strip():
                raise CustodiumError(INVALID_ARGUMENTS, "in_reply_to must be a non-empty message_id when provided")
            in_reply_to = raw_reply.strip()
        else:
            in_reply_to = None

        args_dig = digest(args)
        with self._lock:
            if in_reply_to is not None:
                parent = self.mail_sink.get_message(in_reply_to)
                if parent is None:
                    raise CustodiumError(NOT_FOUND, "in_reply_to message does not exist")
                if parent["result"]["recipient"] != recipient:
                    raise CustodiumError(
                        AUTHZ_DENIED,
                        "draft reply recipient does not match the parent message's admitted synthetic recipient",
                    )

            self._record_intent(operation, mode, ctx, args_dig)
            self._maybe_fault(operation, cfg, "drop_before_apply")
            result = self.mail_sink.create_draft(
                effect_key=ctx.call_key,
                actor=ctx.actor.principal,
                recipient=recipient,
                subject=subject,
                body=body,
                in_reply_to=in_reply_to,
                args_digest=args_dig,
                idempotency_mode=idem,
            )
            self._mark_intent_applied(ctx.call_key)
            self._maybe_fault(operation, cfg, "lose_first_reply")
            return result

    def _invoke_mail(
        self,
        mode: EffectMode,
        operation: dict,
        args: dict,
        ctx: CallContext,
        cfg: dict[str, Any],
        idem: str,
    ) -> dict[str, Any]:
        if mode == EffectMode.MAIL_MARK_READ:
            return self._invoke_mail_mark_read(mode, operation, args, ctx, cfg, idem)
        if mode == EffectMode.MAIL_DRAFT:
            return self._invoke_mail_draft(mode, operation, args, ctx, cfg, idem)

        recipient, subject, body = self._validate_mail_payload(args, cfg)
        action = "send" if mode == EffectMode.MAIL_SEND else "reply"
        in_reply_to = args.get("in_reply_to")
        if action == "reply":
            if not isinstance(in_reply_to, str) or not in_reply_to.strip():
                raise CustodiumError(INVALID_ARGUMENTS, "mail.reply requires in_reply_to message_id")
            in_reply_to = in_reply_to.strip()
        else:
            in_reply_to = None

        args_dig = digest(args)

        with self._lock:
            if action == "reply" and in_reply_to is not None:
                parent = self.mail_sink.get_message(in_reply_to)
                if parent is None:
                    raise CustodiumError(NOT_FOUND, "in_reply_to message does not exist")
                if parent["result"]["recipient"] != recipient:
                    raise CustodiumError(
                        AUTHZ_DENIED,
                        "reply recipient does not match the parent message's admitted synthetic recipient",
                    )

            self._record_intent(operation, mode, ctx, args_dig)
            self._maybe_fault(operation, cfg, "drop_before_apply")
            result = self.mail_sink.submit(
                effect_key=ctx.call_key,
                actor=ctx.actor.principal,
                action=action,
                recipient=recipient,
                subject=subject,
                body=body,
                in_reply_to=in_reply_to,
                args_digest=args_dig,
                idempotency_mode=idem,
            )
            self._mark_intent_applied(ctx.call_key)
            self._maybe_fault(operation, cfg, "lose_first_reply")
            return result

    def verify_file(self, rel_path: str) -> dict[str, Any]:
        """Verify an existing file inside ``file_root`` and return its exact path/revision/sha256."""
        clean_path, parts = _validate_relative_path(rel_path)
        target = self._resolve_confined_path(clean_path, parts, {})
        if not target.exists():
            raise CustodiumError(NOT_FOUND, "file does not exist in confined root")
        data = target.read_bytes()
        with self._lock:
            rev = self._file_revisions.get(clean_path, 0)
        return {
            "path": clean_path,
            "revision": rev,
            "sha256": _sha256_bytes(data),
            "size_bytes": len(data),
        }

    def verify_mail_message(self, message_id: str) -> dict[str, Any]:
        """Verify an existing synthetic mail message and its exact read state and digests."""
        rec = self.mail_sink.get_message(message_id)
        if rec is None:
            raise CustodiumError(NOT_FOUND, "mail message does not exist")
        res = rec["result"]
        return {
            "message_id": res["message_id"],
            "thread_id": res["thread_id"],
            "recipient": res["recipient"],
            "subject_sha256": res["subject_sha256"],
            "body_sha256": res["body_sha256"],
            "size_bytes": res["size_bytes"],
            "is_read": bool(rec.get("is_read", False)),
            "state_revision": int(rec.get("state_revision", 1)),
            "evidence": copy.deepcopy(res.get("evidence")),
        }

    def verify_mail_draft(self, draft_id: str) -> dict[str, Any]:
        """Verify an existing synthetic mail draft and confirm it has not been sent."""
        rec = self.mail_sink.get_draft(draft_id)
        if rec is None:
            raise CustodiumError(NOT_FOUND, "mail draft does not exist")
        res = rec["result"]
        return {
            "draft_id": res["draft_id"],
            "thread_id": res["thread_id"],
            "in_reply_to": res["in_reply_to"],
            "recipient": res["recipient"],
            "subject_sha256": res["subject_sha256"],
            "body_sha256": res["body_sha256"],
            "size_bytes": res["size_bytes"],
            "state": res["state"],
            "evidence": copy.deepcopy(res["evidence"]),
        }

    # ---------------------------------------------------------------- Adapter protocol

    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any:
        mode, cfg = self._resolve_mode(operation)
        # Personal credential binding check if configured on the operation.
        if cfg.get("auth"):
            caller_binding(operation, ctx.actor)
        self._check_scope(cfg, ctx)
        idem = self._check_guarantees(operation, mode, cfg)
        if mode in (EffectMode.FILE_CREATE, EffectMode.FILE_UPDATE):
            return self._invoke_file(mode, operation, args, ctx, cfg, idem)
        return self._invoke_mail(mode, operation, args, ctx, cfg, idem)

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        """Reconcile an unknown-outcome effect strictly by ``ctx.call_key``."""
        mode, cfg = self._resolve_mode(operation)
        if cfg.get("auth"):
            caller_binding(operation, ctx.actor)
        self._check_scope(cfg, ctx)
        self._check_guarantees(operation, mode, cfg)

        args_dig = digest(args)
        action = _MODE_ACTION[mode]
        with self._lock:
            self._reconcile_call_count += 1
            intent = self._intents.get(ctx.call_key)
            if intent is not None and (
                intent["actor"] != ctx.actor.principal
                or intent["mode"] != mode.value
                or intent["args_digest"] != args_dig
            ):
                raise CustodiumError(
                    IDEMPOTENCY_CONFLICT,
                    "recorded intent does not match the reconciled request",
                )

            if mode in (EffectMode.FILE_CREATE, EffectMode.FILE_UPDATE):
                if not self._supports_file_reconcile:
                    raise CustodiumError(UNAVAILABLE, "file provider does not support reconciliation")
                rec = self._file_effects.get(ctx.call_key)
                if rec is None:
                    return (False, None)
                if (
                    rec["actor"] != ctx.actor.principal
                    or rec["action"] != action
                    or rec["args_digest"] != args_dig
                ):
                    raise CustodiumError(
                        IDEMPOTENCY_CONFLICT,
                        "recorded file effect does not match the reconciled intent",
                    )
                return (True, copy.deepcopy(rec["result"]))

            if not self.mail_sink.supports_reconcile:
                raise CustodiumError(UNAVAILABLE, "mail provider does not support reconciliation")
            rec = self.mail_sink.get_by_effect_key(ctx.call_key)
            if rec is None:
                return (False, None)
            if (
                rec["actor"] != ctx.actor.principal
                or rec["action"] != action
                or rec["args_digest"] != args_dig
            ):
                raise CustodiumError(
                    IDEMPOTENCY_CONFLICT,
                    "recorded mail effect does not match the reconciled intent",
                )
            return (True, copy.deepcopy(rec["result"]))


# ---------------------------------------------------------------- schema helpers


def file_effect_input_schema(*, is_update: bool = False) -> dict[str, Any]:
    props: dict[str, Any] = {
        "path": {"type": "string", "minLength": 1, "maxLength": 256},
        "content": {"type": "string"},
    }
    if is_update:
        props["expected_revision"] = {"type": "integer", "minimum": 1}
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["path", "content"],
        "properties": props,
    }


def file_effect_output_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["effect_key", "resource_kind", "action", "path", "revision", "sha256", "size_bytes"],
        "properties": {
            "effect_key": {"type": "string", "minLength": 1},
            "resource_kind": {"const": "file"},
            "action": {"enum": ["create", "update"]},
            "path": {"type": "string", "minLength": 1},
            "revision": {"type": "integer", "minimum": 1},
            "sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            "size_bytes": {"type": "integer", "minimum": 0},
        },
    }


def mail_effect_input_schema(*, is_reply: bool = False) -> dict[str, Any]:
    props: dict[str, Any] = {
        "to": {"type": "string", "minLength": 3, "maxLength": 254},
        "subject": {"type": "string", "minLength": 1, "maxLength": DEFAULT_MAX_SUBJECT_CHARS},
        "body": {"type": "string", "minLength": 1},
    }
    required = ["to", "subject", "body"]
    if is_reply:
        props["in_reply_to"] = {"type": "string", "minLength": 1, "maxLength": 128}
        required.append("in_reply_to")
    return {
        "type": "object",
        "additionalProperties": False,
        "required": required,
        "properties": props,
    }


def mail_effect_output_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "effect_key",
            "resource_kind",
            "action",
            "message_id",
            "thread_id",
            "in_reply_to",
            "recipient",
            "subject_sha256",
            "body_sha256",
            "size_bytes",
            "evidence",
        ],
        "properties": {
            "effect_key": {"type": "string", "minLength": 1},
            "resource_kind": {"const": "mail_message"},
            "action": {"enum": ["send", "reply"]},
            "message_id": {"type": "string", "minLength": 1},
            "thread_id": {"type": "string", "minLength": 1},
            "in_reply_to": {"type": ["string", "null"]},
            "recipient": {"type": "string", "minLength": 3},
            "subject_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            "body_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            "size_bytes": {"type": "integer", "minimum": 1},
            "evidence": {
                "type": "object",
                "additionalProperties": False,
                "required": ["sent_copy", "accepted", "delivered"],
                "properties": {
                    "sent_copy": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["recorded", "copy_id", "sha256"],
                        "properties": {
                            "recorded": {"type": "boolean"},
                            "copy_id": {"type": "string", "minLength": 1},
                            "sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                        },
                    },
                    "accepted": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["confirmed", "acceptance_id"],
                        "properties": {
                            "confirmed": {"type": "boolean"},
                            "acceptance_id": {"type": ["string", "null"]},
                        },
                    },
                    "delivered": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["confirmed", "status"],
                        "properties": {
                            "confirmed": {"type": "boolean"},
                            "status": {"enum": ["not_confirmed", "delivered"]},
                        },
                    },
                },
            },
        },
    }


def mail_draft_input_schema(*, allow_reply: bool = True) -> dict[str, Any]:
    props: dict[str, Any] = {
        "to": {"type": "string", "minLength": 3, "maxLength": 254},
        "subject": {"type": "string", "minLength": 1, "maxLength": DEFAULT_MAX_SUBJECT_CHARS},
        "body": {"type": "string", "minLength": 1},
    }
    if allow_reply:
        props["in_reply_to"] = {"type": "string", "minLength": 1, "maxLength": 128}
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["to", "subject", "body"],
        "properties": props,
    }


def mail_draft_output_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "effect_key",
            "resource_kind",
            "action",
            "draft_id",
            "thread_id",
            "in_reply_to",
            "recipient",
            "subject_sha256",
            "body_sha256",
            "size_bytes",
            "state",
            "evidence",
        ],
        "properties": {
            "effect_key": {"type": "string", "minLength": 1},
            "resource_kind": {"const": "mail_draft"},
            "action": {"const": "draft"},
            "draft_id": {"type": "string", "minLength": 1},
            "thread_id": {"type": "string", "minLength": 1},
            "in_reply_to": {"type": ["string", "null"]},
            "recipient": {"type": "string", "minLength": 3},
            "subject_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            "body_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            "size_bytes": {"type": "integer", "minimum": 1},
            "state": {"const": "draft"},
            "evidence": {
                "type": "object",
                "additionalProperties": False,
                "required": ["draft_saved", "sent_copy", "accepted", "delivered"],
                "properties": {
                    "draft_saved": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["recorded", "draft_id", "sha256"],
                        "properties": {
                            "recorded": {"const": True},
                            "draft_id": {"type": "string", "minLength": 1},
                            "sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                        },
                    },
                    "sent_copy": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["recorded", "copy_id", "sha256"],
                        "properties": {
                            "recorded": {"const": False},
                            "copy_id": {"type": "null"},
                            "sha256": {"type": "null"},
                        },
                    },
                    "accepted": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["confirmed", "acceptance_id"],
                        "properties": {
                            "confirmed": {"const": False},
                            "acceptance_id": {"type": "null"},
                        },
                    },
                    "delivered": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["confirmed", "status"],
                        "properties": {
                            "confirmed": {"const": False},
                            "status": {"const": "not_sent"},
                        },
                    },
                },
            },
        },
    }


def mail_mark_read_input_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["message_id"],
        "properties": {
            "message_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "expected_read": {"type": "boolean"},
        },
    }


def mail_mark_read_output_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": [
            "effect_key",
            "resource_kind",
            "action",
            "message_id",
            "thread_id",
            "recipient",
            "previous_read",
            "read",
            "state_revision",
            "state_sha256",
        ],
        "properties": {
            "effect_key": {"type": "string", "minLength": 1},
            "resource_kind": {"const": "mail_read_state"},
            "action": {"const": "mark_read"},
            "message_id": {"type": "string", "minLength": 1},
            "thread_id": {"type": "string", "minLength": 1},
            "recipient": {"type": "string", "minLength": 3},
            "previous_read": {"type": "boolean"},
            "read": {"const": True},
            "state_revision": {"type": "integer", "minimum": 1},
            "state_sha256": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
        },
    }
