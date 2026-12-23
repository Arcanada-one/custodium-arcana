"""FLOW-01: Versioned outcome resolver, bounded conditional composite worker,
restart/cancel/revocation controls, and bounded Scheduler watch manager.

Implements all four frozen C137 criteria for package FLOW-01:
- FLOW-01-1: Versioned resolver/worker contract (``custodium.flow-resolver/1``) exposing
  all five outcomes: ``immediate``, ``ambiguous``, ``denied``, ``unavailable`` (covering
  missing method with native research/curator + Muneral work-item linkage and strict
  refusal of draft source auto-execution, plus provider unavailability), and
  ``authorized_pending``.
- FLOW-01-2: Bounded conditional composite worker (``BoundedCompositeWorker``) executing
  real typed Gateway operations/programs under a shared deadline/cost/call budget and
  verified authority binding, persisting durable child identities
  (``child_invocation_id`` + ``parent_workflow_id``) and attributable outcome receipts.
- FLOW-01-3: Duplicate submission convergence (exact replay returns original request/effect
  with zero duplicate child work; changed intent conflicts), restart/resume from durable
  SQLite state, explicit ``cancel`` (stopping future steps without corrupting completed
  records), and revoked/changed-binding controls preventing unauthorized dispatch or
  result release.
- FLOW-01-4: Optional bounded follow-up/watch manager (``BoundedWatchManager``) under
  explicit ``SchedulerAuthority`` with mandatory ``expiry``, ``destination``, and
  ``check_budget``; a ``watch_suggestion`` alone schedules nothing; cancelling watch A
  never stops unrelated watch B; budget exhaustion and expiry auto-terminate cleanly.

Runnable CLI qualification harness over a served 3-tool Streamable HTTP MCP ``/mcp``
app with ``AuthArcanaAuthPort``:
    python -m custodium.flow01 --out /tmp/custodium-swarm-flow01/flow01-receipt.json
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import json
import math
import os
import re
import socket
import sqlite3
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from . import PROFILE, TOOL_NAMES, __version__
from .auth_arcana_port import AuthArcanaAuthPort
from .catalog import Catalog, now
from .digest import digest
from .errors import (
    ARGUMENTS_REQUIRED,
    AUTHZ_DENIED,
    BUDGET_EXCEEDED,
    IDEMPOTENCY_CONFLICT,
    INCOMPATIBLE_OPERATION,
    INVALID_ARGUMENTS,
    INVALID_REQUEST,
    NOT_FOUND,
    OUTCOME_UNKNOWN,
    PROGRAM_REQUIRED,
    STALE_CONTRACT,
    UNAVAILABLE,
    CustodiumError,
    OutcomeUnknown,
)
from .gateway import Gateway
from .ports import Actor, CallContext, FilePolicy, MemorySecrets
from .server import create_app

# ---------------------------------------------------------------------------
# Versioned contracts, constants, and schemas
# ---------------------------------------------------------------------------

FLOW_RESOLVER_CONTRACT = "custodium.flow-resolver/1"
FLOW_COMPOSITE_CONTRACT = "custodium.flow-composite/1"
FLOW_COMPOSITE_RECEIPT_SCHEMA = "custodium.flow-composite-receipt/1"
FLOW_WATCH_SUGGESTION_SCHEMA = "custodium.watch-suggestion/1"
FLOW_WATCH_RECEIPT_SCHEMA = "custodium.flow-watch-receipt/1"
FLOW_QUAL_RECEIPT_SCHEMA = "custodium.flow01-qualification-receipt/1"
SCHEDULER_BINDING_RECORD_SCHEMA = "custodium.scheduler-authority-binding/1"

SUPPORTED_RESOLVER_CONTRACTS = (FLOW_RESOLVER_CONTRACT,)
RESOLVER_OUTCOMES = (
    "immediate",
    "ambiguous",
    "denied",
    "unavailable",
    "authorized_pending",
)
REQUEST_PROGRESS_STATES = ("queued", "running", "waiting", "finished", "cancelled")
EFFECT_CERTAINTY_STATES = ("not_dispatched", "confirmed", "unknown")
RESULT_RELEASE_STATES = ("allowed", "withheld", "not_applicable")

SCHEDULER_WATCH_SCOPE = "custodium.scheduler.watch:manage"
ADMITTED_SCHEDULER_MODE = "external_scheduler_tick"

# Existing native core work item recorded in C137 frozen acceptance dod.json (not newly created).
NATIVE_MUNERAL_CORE_WORK_ITEM_ID = "f9983804-20a3-4c5b-ad5e-a6fce0ee1790"
NATIVE_MUNERAL_API_BASE = "https://api.muneral.com/api/v1"
NATIVE_RESEARCH_CURATOR_ROUTE = "arcanada/custodium-brain/method-research"

FLOW_RESOLVER_INTERFACE_ID = "flow.resolve/1"
FLOW_COMPOSITE_INTERFACE_ID = "flow.composite/1"
FLOW_WATCH_INTERFACE_ID = "flow.watch/1"

NOT_MEASURED = "NOT_MEASURED"

_RFC3339_AWARE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)\Z",
    re.ASCII,
)
_SAFE_DESTINATION_RE = re.compile(r"^[a-z][a-z0-9+.-]{1,23}://[A-Za-z0-9._:/@-]{1,240}\Z", re.ASCII)
_SAFE_STEP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z", re.ASCII)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_SHA256_PREF_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z", re.ASCII)
_MAX_BINDING_RECORD_BYTES = 1024 * 1024
_CONDITION_OPS = frozenset({"equals", "not_equals", "gt", "lt", "in", "exists"})
_ACTIVE_WATCH_STATE = "active"
_TERMINAL_WATCH_STATES = frozenset(
    {
        "cancelled",
        "terminated_budget_exhausted",
        "terminated_expired",
        "completed_matched",
    }
)


# ---------------------------------------------------------------------------
# Strict helpers (UTC instants, numeric bounds, canonical JSON, authority)
# ---------------------------------------------------------------------------


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc_instant(
    value: Any,
    *,
    field_name: str,
    error_code: str = INVALID_REQUEST,
    details: dict[str, Any] | None = None,
) -> datetime:
    """Strictly parse a finite RFC 3339 aware timestamp into normalized UTC datetime."""
    extra = dict(details or {})
    if not isinstance(value, str) or not _RFC3339_AWARE_RE.match(value):
        raise CustodiumError(error_code, f"{field_name} must be a valid RFC 3339 UTC timestamp", **extra)
    try:
        parsed = datetime.fromisoformat(value.upper())
    except ValueError:
        raise CustodiumError(error_code, f"{field_name} is not a valid RFC 3339 timestamp", **extra) from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise CustodiumError(error_code, f"{field_name} must include an explicit timezone", **extra)
    try:
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise CustodiumError(error_code, f"{field_name} is out of range", **extra) from None


def _require_positive_finite(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CustodiumError(INVALID_REQUEST, f"{name} must be a positive finite number")
    num = float(value)
    if not math.isfinite(num) or num <= 0.0:
        raise CustodiumError(INVALID_REQUEST, f"{name} must be a positive finite number")
    return num


def _require_non_negative_finite(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CustodiumError(INVALID_REQUEST, f"{name} must be a non-negative finite number")
    num = float(value)
    if not math.isfinite(num) or num < 0.0:
        raise CustodiumError(INVALID_REQUEST, f"{name} must be a non-negative finite number")
    return num


def _require_positive_int(value: Any, name: str, *, maximum: int = 1000) -> int:
    if type(value) is not int or value < 1 or value > maximum:
        raise CustodiumError(INVALID_REQUEST, f"{name} must be an integer between 1 and {maximum}")
    return value


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _extract_actor_binding(
    actor: Actor,
    auth_port: AuthArcanaAuthPort | None,
) -> tuple[str, int | None, str | None]:
    """Return (binding_digest, binding_epoch, token_fp) for an actor, failing closed on auth mismatch."""
    if not isinstance(actor, Actor):
        raise CustodiumError(AUTHZ_DENIED, "verified caller actor is required")
    if auth_port is not None:
        if not auth_port.verify_actor(actor):
            raise CustodiumError(AUTHZ_DENIED, "caller identity or credential binding is revoked or invalid")
        attrs = getattr(actor, "attributes", None)
        if not isinstance(attrs, Mapping):
            raise CustodiumError(AUTHZ_DENIED, "caller binding attributes are missing")
        epoch = attrs.get("_auth_binding_epoch")
        token_fp = attrs.get("_auth_token_fp")
        b_digest = attrs.get("_auth_binding_digest")
        if type(epoch) is not int or not isinstance(token_fp, str) or not isinstance(b_digest, str):
            raise CustodiumError(AUTHZ_DENIED, "caller binding metadata is incomplete")
        return b_digest, epoch, token_fp
    # Direct unit mode without AuthArcanaAuthPort: still preserve attached attributes if present.
    attrs = getattr(actor, "attributes", None)
    if isinstance(attrs, Mapping) and isinstance(attrs.get("_auth_binding_digest"), str):
        epoch = attrs.get("_auth_binding_epoch")
        token_fp = attrs.get("_auth_token_fp")
        return (
            str(attrs["_auth_binding_digest"]),
            epoch if type(epoch) is int else None,
            str(token_fp) if isinstance(token_fp, str) else None,
        )
    return digest({"principal": actor.principal, "audience": actor.audience}), None, None


# ---------------------------------------------------------------------------
# Typed specs: FlowBudget, StepCondition, CompositeStepSpec, SchedulerAuthority
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FlowBudget:
    """Shared execution budget across parent workflow, all children, and retries."""

    max_wall_ms: float
    max_cost_usd: float
    max_child_calls: int
    max_steps: int = 16
    deadline_at: str | None = None

    def validate(self) -> None:
        _require_positive_finite(self.max_wall_ms, "budget.max_wall_ms")
        _require_positive_finite(self.max_cost_usd, "budget.max_cost_usd")
        _require_positive_int(self.max_child_calls, "budget.max_child_calls", maximum=128)
        _require_positive_int(self.max_steps, "budget.max_steps", maximum=64)
        if self.deadline_at is not None:
            _parse_utc_instant(self.deadline_at, field_name="budget.deadline_at")

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_wall_ms": float(self.max_wall_ms),
            "max_cost_usd": float(self.max_cost_usd),
            "max_child_calls": int(self.max_child_calls),
            "max_steps": int(self.max_steps),
            "deadline_at": self.deadline_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "FlowBudget":
        if not isinstance(data, Mapping):
            raise CustodiumError(INVALID_REQUEST, "budget must be an object")
        b = cls(
            max_wall_ms=data.get("max_wall_ms"),  # type: ignore[arg-type]
            max_cost_usd=data.get("max_cost_usd"),  # type: ignore[arg-type]
            max_child_calls=data.get("max_child_calls"),  # type: ignore[arg-type]
            max_steps=data.get("max_steps", 16),  # type: ignore[arg-type]
            deadline_at=data.get("deadline_at"),
        )
        b.validate()
        return b


@dataclass(frozen=True)
class StepCondition:
    """Pure declarative data predicate evaluated against an earlier step's typed output."""

    step_id: str
    field: str
    op: str = "equals"
    value: Any = None

    def validate(self) -> None:
        if not isinstance(self.step_id, str) or not _SAFE_STEP_ID_RE.match(self.step_id):
            raise CustodiumError(INVALID_REQUEST, "condition.step_id is invalid")
        if not isinstance(self.field, str) or not self.field.strip():
            raise CustodiumError(INVALID_REQUEST, "condition.field must be a non-empty string")
        if self.op not in _CONDITION_OPS:
            raise CustodiumError(INVALID_REQUEST, f"condition.op must be one of {sorted(_CONDITION_OPS)}")

    def evaluate(self, prior_results: Mapping[str, Any]) -> bool:
        if self.step_id not in prior_results:
            return False
        cur: Any = prior_results[self.step_id]
        for part in self.field.split("."):
            if not isinstance(cur, Mapping) or part not in cur:
                return False
            cur = cur[part]
        if self.op == "exists":
            return cur is not None
        if self.op == "equals":
            return cur == self.value
        if self.op == "not_equals":
            return cur != self.value
        if self.op == "gt":
            if isinstance(cur, bool) or isinstance(self.value, bool):
                return False
            return isinstance(cur, (int, float)) and isinstance(self.value, (int, float)) and cur > self.value
        if self.op == "lt":
            if isinstance(cur, bool) or isinstance(self.value, bool):
                return False
            return isinstance(cur, (int, float)) and isinstance(self.value, (int, float)) and cur < self.value
        if self.op == "in":
            return isinstance(self.value, (list, tuple, set)) and cur in self.value
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "field": self.field,
            "op": self.op,
            "value": self.value,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "StepCondition":
        if not isinstance(data, Mapping):
            raise CustodiumError(INVALID_REQUEST, "step condition must be an object")
        cond = cls(
            step_id=str(data.get("step_id", "")),
            field=str(data.get("field", "")),
            op=str(data.get("op", "equals")),
            value=data.get("value"),
        )
        cond.validate()
        return cond


@dataclass(frozen=True)
class CompositeStepSpec:
    """Declarative step targeting a real admitted Gateway operation or program."""

    step_id: str
    call_kind: str  # "operation" or "program"
    project_id: str | None = None
    operation_id: str | None = None
    operation_version: str | None = None
    program_id: str | None = None
    revision: str | None = None
    contract_digest: str | None = None
    arguments: dict[str, Any] = field(default_factory=dict)
    estimated_cost_usd: float = 0.0
    when: StepCondition | None = None

    def validate(self) -> None:
        if not isinstance(self.step_id, str) or not _SAFE_STEP_ID_RE.match(self.step_id):
            raise CustodiumError(INVALID_REQUEST, f"step_id {self.step_id!r} is invalid")
        if self.call_kind not in ("operation", "program"):
            raise CustodiumError(INVALID_REQUEST, "step.call_kind must be 'operation' or 'program'")
        if self.call_kind == "operation":
            if not self.project_id or not self.operation_id:
                raise CustodiumError(INVALID_REQUEST, "operation step requires project_id and operation_id")
        else:
            if not self.program_id:
                raise CustodiumError(INVALID_REQUEST, "program step requires program_id")
        if not isinstance(self.arguments, dict):
            raise CustodiumError(INVALID_REQUEST, "step.arguments must be an object")
        _require_non_negative_finite(self.estimated_cost_usd, f"step.{self.step_id}.estimated_cost_usd")
        if self.when is not None:
            self.when.validate()

    @property
    def target_ref(self) -> str:
        if self.call_kind == "operation":
            return f"{self.project_id}:{self.operation_id}"
        return f"program:{self.program_id}@{self.revision or 'current'}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "call_kind": self.call_kind,
            "project_id": self.project_id,
            "operation_id": self.operation_id,
            "operation_version": self.operation_version,
            "program_id": self.program_id,
            "revision": self.revision,
            "contract_digest": self.contract_digest,
            "arguments": copy.deepcopy(self.arguments),
            "estimated_cost_usd": float(self.estimated_cost_usd),
            "when": self.when.to_dict() if self.when is not None else None,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CompositeStepSpec":
        if not isinstance(data, Mapping):
            raise CustodiumError(INVALID_REQUEST, "step specification must be an object")
        when_raw = data.get("when")
        spec = cls(
            step_id=str(data.get("step_id", "")),
            call_kind=str(data.get("call_kind", "")),
            project_id=data.get("project_id"),
            operation_id=data.get("operation_id"),
            operation_version=data.get("operation_version"),
            program_id=data.get("program_id"),
            revision=data.get("revision"),
            contract_digest=data.get("contract_digest"),
            arguments=dict(data.get("arguments") or {}),
            estimated_cost_usd=float(data.get("estimated_cost_usd", 0.0)),
            when=StepCondition.from_dict(when_raw) if when_raw is not None else None,
        )
        spec.validate()
        return spec


@dataclass(frozen=True)
class SchedulerAuthority:
    """Explicit verified Scheduler authority required to register, tick, or cancel watches."""

    subject: str
    scheduler_id: str
    scopes: tuple[str, ...] = ()
    verified: bool = False
    revoked: bool = False
    expires_at: str | None = None
    allowed_destinations: tuple[str, ...] = ()
    max_allowed_check_budget: int = 100
    max_allowed_ttl_seconds: int = 7 * 86400
    scheduler_mode: str = ADMITTED_SCHEDULER_MODE
    binding_id: str | None = None
    binding_digest: str | None = None
    binding_record_path: str | None = None
    owner_roles: tuple[str, ...] = ()
    provenance_digests: tuple[str, ...] = ()

    @classmethod
    def from_binding_record(
        cls,
        path: str | Path,
        *,
        expected_digest: str | None = None,
        required_scope: str = SCHEDULER_WATCH_SCOPE,
        now_utc: datetime | None = None,
    ) -> "SchedulerAuthority":
        """Load and fail-closed validate an authoritative Scheduler binding JSON record.

        Refuses missing files, schema mismatches, tampered/forged digests, missing
        immutable source-document provenance, revoked/expired bindings, missing scopes,
        unbounded destinations, or invalid check/TTL ceilings. Never trusts a bare
        ``verified=True`` flag from input JSON.
        """
        record_path = Path(path)
        try:
            if not record_path.is_file():
                raise CustodiumError(AUTHZ_DENIED, "scheduler binding record file does not exist")
            raw_bytes = record_path.read_bytes()
        except CustodiumError:
            raise
        except OSError:
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding record cannot be read") from None

        if len(raw_bytes) == 0 or len(raw_bytes) > _MAX_BINDING_RECORD_BYTES:
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding record size is out of bounds")

        def _reject_non_finite(token: str) -> Any:
            raise ValueError(f"non-finite JSON constant: {token}")

        try:
            raw_text = raw_bytes.decode("utf-8")
            data = json.loads(raw_text, parse_constant=_reject_non_finite)
        except (UnicodeDecodeError, ValueError):
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding record is not valid strict UTF-8 JSON") from None

        if not isinstance(data, dict):
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding record must be a JSON object")

        if data.get("schema") != SCHEDULER_BINDING_RECORD_SCHEMA:
            raise CustodiumError(
                AUTHZ_DENIED,
                f"scheduler binding record schema must be {SCHEDULER_BINDING_RECORD_SCHEMA!r}",
            )

        binding_id = data.get("binding_id")
        if not isinstance(binding_id, str) or not binding_id.strip() or not binding_id.isascii():
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding record binding_id is missing or invalid")

        _parse_utc_instant(
            data.get("issued_at"),
            field_name="scheduler_binding.issued_at",
            error_code=AUTHZ_DENIED,
        )

        # Cryptographic self-integrity verification over canonical JSON (excluding binding_digest)
        binding_digest = data.get("binding_digest")
        if not isinstance(binding_digest, str) or not _SHA256_PREF_RE.match(binding_digest):
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding record binding_digest is missing or malformed")
        without_digest = {k: v for k, v in data.items() if k != "binding_digest"}
        computed_digest = digest(without_digest)
        if binding_digest != computed_digest:
            raise CustodiumError(
                AUTHZ_DENIED,
                "scheduler binding record digest mismatch (tampered or forged)",
            )
        if expected_digest is not None:
            if not isinstance(expected_digest, str) or binding_digest != expected_digest:
                raise CustodiumError(
                    AUTHZ_DENIED,
                    "scheduler binding record digest does not match pinned expected_digest",
                )

        boundaries = data.get("honest_boundaries")
        if boundaries is not None:
            if not isinstance(boundaries, dict):
                raise CustodiumError(AUTHZ_DENIED, "scheduler binding honest_boundaries must be an object")
            if boundaries.get("secrets_present") is True:
                raise CustodiumError(AUTHZ_DENIED, "scheduler binding record must not contain secrets")
            if boundaries.get("duplicate_scheduler_created") is True:
                raise CustodiumError(INVALID_REQUEST, "duplicate schedulers are forbidden in binding record")

        # Validate owner metadata
        owner = data.get("owner")
        if not isinstance(owner, dict):
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding record owner section is missing")
        raw_roles = owner.get("authority_owner_roles")
        if (
            not isinstance(raw_roles, list)
            or not raw_roles
            or not all(isinstance(r, str) and r.strip() for r in raw_roles)
        ):
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding record authority_owner_roles is missing or invalid")
        owner_roles = tuple(r.strip() for r in raw_roles)
        exec_host = owner.get("execution_host")
        if not isinstance(exec_host, str) or not exec_host.strip():
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding record owner.execution_host is missing")
        mechanisms = owner.get("scheduler_mechanisms")
        if not isinstance(mechanisms, list) or not mechanisms:
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding record owner.scheduler_mechanisms is missing")
        for mech in mechanisms:
            if not isinstance(mech, dict):
                raise CustodiumError(AUTHZ_DENIED, "scheduler mechanism entry must be an object")
            for req_key in ("kind", "host", "owner_role"):
                val = mech.get(req_key)
                if not isinstance(val, str) or not val.strip():
                    raise CustodiumError(
                        AUTHZ_DENIED,
                        f"scheduler mechanism entry missing required field {req_key}",
                    )

        # Validate immutable source-document provenance
        provenance = data.get("provenance")
        if not isinstance(provenance, dict):
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding record provenance section is missing")
        source_docs = provenance.get("source_documents")
        if not isinstance(source_docs, list) or not source_docs:
            raise CustodiumError(
                AUTHZ_DENIED,
                "scheduler binding record must include at least one immutable provenance source document",
            )
        prov_digests: list[str] = []
        for doc in source_docs:
            if not isinstance(doc, dict):
                raise CustodiumError(AUTHZ_DENIED, "provenance source document entry must be an object")
            for req_key in ("repo", "path", "role"):
                val = doc.get(req_key)
                if not isinstance(val, str) or not val.strip():
                    raise CustodiumError(
                        AUTHZ_DENIED,
                        f"provenance source document missing required field {req_key}",
                    )
            doc_sha = doc.get("sha256")
            if not isinstance(doc_sha, str) or not _SHA256_HEX_RE.match(doc_sha):
                raise CustodiumError(
                    AUTHZ_DENIED,
                    "provenance source document sha256 is missing or malformed",
                )
            prov_digests.append(doc_sha)

        # Validate authority specification (never trusting any bare verified=True input flag)
        auth_spec = data.get("authority")
        if not isinstance(auth_spec, dict):
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding record authority section is missing")

        subject = auth_spec.get("subject")
        scheduler_id = auth_spec.get("scheduler_id")
        scheduler_mode = auth_spec.get("scheduler_mode")
        revoked = auth_spec.get("revoked")
        scopes_raw = auth_spec.get("scopes")
        destinations_raw = auth_spec.get("allowed_destinations")
        expires_at = auth_spec.get("expires_at")
        max_budget = auth_spec.get("max_allowed_check_budget")
        max_ttl = auth_spec.get("max_allowed_ttl_seconds")

        if not isinstance(subject, str) or not subject.strip():
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding authority.subject is missing")
        if not isinstance(scheduler_id, str) or not scheduler_id.strip():
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding authority.scheduler_id is missing")
        if scheduler_mode != ADMITTED_SCHEDULER_MODE:
            raise CustodiumError(
                INVALID_REQUEST,
                f"duplicate schedulers are forbidden; scheduler_mode must be {ADMITTED_SCHEDULER_MODE!r}",
            )
        if type(revoked) is not bool:
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding authority.revoked must be a boolean")
        if revoked is True:
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding authority has been revoked")
        if (
            not isinstance(scopes_raw, list)
            or not scopes_raw
            or not all(isinstance(s, str) and s.strip() for s in scopes_raw)
        ):
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding authority.scopes must be a non-empty list")
        scopes = tuple(s.strip() for s in scopes_raw)
        if required_scope and required_scope not in scopes:
            raise CustodiumError(
                AUTHZ_DENIED,
                f"scheduler binding authority lacks required scope {required_scope}",
                required_scope=required_scope,
            )
        if (
            not isinstance(destinations_raw, list)
            or not destinations_raw
            or not all(isinstance(d, str) and _SAFE_DESTINATION_RE.match(d) for d in destinations_raw)
        ):
            raise CustodiumError(
                AUTHZ_DENIED,
                "scheduler binding authority.allowed_destinations must be a non-empty list of bounded URIs",
            )
        allowed_destinations = tuple(destinations_raw)
        if not isinstance(expires_at, str) or not expires_at.strip():
            raise CustodiumError(AUTHZ_DENIED, "scheduler binding authority.expires_at is mandatory")
        _parse_utc_instant(
            expires_at,
            field_name="scheduler_authority.expires_at",
            error_code=AUTHZ_DENIED,
        )
        _require_positive_int(max_budget, "scheduler_authority.max_allowed_check_budget", maximum=10000)
        _require_positive_int(max_ttl, "scheduler_authority.max_allowed_ttl_seconds", maximum=365 * 86400)

        authority = cls(
            subject=subject.strip(),
            scheduler_id=scheduler_id.strip(),
            scopes=scopes,
            verified=True,
            revoked=False,
            expires_at=expires_at,
            allowed_destinations=allowed_destinations,
            max_allowed_check_budget=max_budget,
            max_allowed_ttl_seconds=max_ttl,
            scheduler_mode=scheduler_mode,
            binding_id=binding_id.strip(),
            binding_digest=binding_digest,
            binding_record_path=str(record_path.resolve()),
            owner_roles=owner_roles,
            provenance_digests=tuple(prov_digests),
        )
        verify_scheduler_authority(authority, now_utc=now_utc, required_scope=required_scope)
        return authority


def verify_scheduler_authority(
    authority: SchedulerAuthority | None,
    *,
    now_utc: datetime | None = None,
    destination: str | None = None,
    check_budget: int | None = None,
    expiry: str | None = None,
    required_scope: str = SCHEDULER_WATCH_SCOPE,
) -> dict[str, Any]:
    """Fail-closed verifier for SchedulerAuthority and optional watch parameter ceilings."""
    if authority is None or not isinstance(authority, SchedulerAuthority):
        raise CustodiumError(AUTHZ_DENIED, "explicit verified SchedulerAuthority is required")
    if not isinstance(authority.subject, str) or not authority.subject.strip():
        raise CustodiumError(AUTHZ_DENIED, "scheduler authority subject is missing")
    if not isinstance(authority.scheduler_id, str) or not authority.scheduler_id.strip():
        raise CustodiumError(AUTHZ_DENIED, "scheduler authority scheduler_id is missing")
    if authority.scheduler_mode != ADMITTED_SCHEDULER_MODE:
        raise CustodiumError(
            INVALID_REQUEST,
            f"duplicate schedulers are forbidden; scheduler_mode must be {ADMITTED_SCHEDULER_MODE!r}",
        )
    if authority.verified is not True:
        raise CustodiumError(AUTHZ_DENIED, "scheduler authority is not verified")
    if authority.revoked is not False:
        raise CustodiumError(AUTHZ_DENIED, "scheduler authority has been revoked")
    if authority.binding_digest is not None:
        if not isinstance(authority.binding_digest, str) or not _SHA256_PREF_RE.match(authority.binding_digest):
            raise CustodiumError(AUTHZ_DENIED, "scheduler authority binding_digest is malformed")
        if (
            not isinstance(authority.provenance_digests, tuple)
            or not authority.provenance_digests
            or not all(isinstance(d, str) and _SHA256_HEX_RE.match(d) for d in authority.provenance_digests)
        ):
            raise CustodiumError(AUTHZ_DENIED, "scheduler authority binding lacks valid provenance digests")
    current = _utc_now() if now_utc is None else now_utc.astimezone(timezone.utc)
    if authority.expires_at is not None:
        auth_exp = _parse_utc_instant(
            authority.expires_at,
            field_name="scheduler_authority.expires_at",
            error_code=AUTHZ_DENIED,
        )
        if auth_exp <= current:
            raise CustodiumError(AUTHZ_DENIED, "scheduler authority has expired")
    if not isinstance(authority.scopes, (tuple, list, set, frozenset)) or required_scope not in authority.scopes:
        raise CustodiumError(
            AUTHZ_DENIED,
            f"scheduler authority lacks required scope {required_scope}",
            required_scope=required_scope,
        )
    _require_positive_int(authority.max_allowed_check_budget, "scheduler_authority.max_allowed_check_budget", maximum=10000)
    _require_positive_int(authority.max_allowed_ttl_seconds, "scheduler_authority.max_allowed_ttl_seconds", maximum=365 * 86400)

    if destination is not None:
        if not isinstance(destination, str) or not _SAFE_DESTINATION_RE.match(destination):
            raise CustodiumError(INVALID_REQUEST, "watch destination must be a valid bounded channel URI")
        if authority.allowed_destinations and destination not in authority.allowed_destinations:
            raise CustodiumError(
                AUTHZ_DENIED,
                "watch destination is not permitted by SchedulerAuthority",
                destination=destination,
            )

    if check_budget is not None:
        budget_int = _require_positive_int(
            check_budget,
            "watch.check_budget",
            maximum=authority.max_allowed_check_budget,
        )
        if budget_int > authority.max_allowed_check_budget:
            raise CustodiumError(INVALID_REQUEST, "watch check_budget exceeds SchedulerAuthority ceiling")

    if expiry is not None:
        exp_utc = _parse_utc_instant(expiry, field_name="watch.expiry", error_code=INVALID_REQUEST)
        if exp_utc <= current:
            raise CustodiumError(INVALID_REQUEST, "watch.expiry must be strictly in the future")
        ttl_s = (exp_utc - current).total_seconds()
        if ttl_s > float(authority.max_allowed_ttl_seconds):
            raise CustodiumError(
                INVALID_REQUEST,
                "watch.expiry exceeds SchedulerAuthority max_allowed_ttl_seconds",
                max_allowed_ttl_seconds=authority.max_allowed_ttl_seconds,
            )

    info: dict[str, Any] = {
        "subject": authority.subject.strip(),
        "scheduler_id": authority.scheduler_id.strip(),
        "scope": required_scope,
        "scheduler_mode": authority.scheduler_mode,
    }
    if authority.binding_digest is not None:
        info["binding_id"] = authority.binding_id
        info["binding_digest"] = authority.binding_digest
        info["owner_roles"] = list(authority.owner_roles)
        info["provenance_document_count"] = len(authority.provenance_digests)
    return info


@dataclass(frozen=True)
class WatchSuggestion:
    """Advisory-only watch suggestion. Never schedules a watch by itself."""

    suggested_watch_id: str
    reason: str
    target_project_id: str
    target_operation_id: str
    suggested_destination: str
    suggested_check_budget: int
    suggested_ttl_seconds: int
    scheduled: bool = False
    requires_explicit_scheduler_authority: bool = True

    def __post_init__(self) -> None:
        if self.scheduled is not False:
            raise ValueError("watch_suggestion cannot set scheduled=True; explicit SchedulerAuthority is required")
        if self.requires_explicit_scheduler_authority is not True:
            raise ValueError("watch_suggestion must require explicit SchedulerAuthority")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": FLOW_WATCH_SUGGESTION_SCHEMA,
            "suggested_watch_id": self.suggested_watch_id,
            "reason": self.reason,
            "target_project_id": self.target_project_id,
            "target_operation_id": self.target_operation_id,
            "suggested_destination": self.suggested_destination,
            "suggested_check_budget": self.suggested_check_budget,
            "suggested_ttl_seconds": self.suggested_ttl_seconds,
            "scheduled": False,
            "requires_explicit_scheduler_authority": True,
        }


# ---------------------------------------------------------------------------
# Durable SQLite store (WAL + synchronous=FULL) for workflows, children, watches
# ---------------------------------------------------------------------------

_FLOW_SCHEMA = """
CREATE TABLE IF NOT EXISTS flow_workflows (
  workflow_id TEXT PRIMARY KEY,
  initiating_principal TEXT NOT NULL,
  delegated_actor TEXT NOT NULL,
  idempotency_key TEXT,
  request_digest TEXT NOT NULL,
  contract_version TEXT NOT NULL,
  plan_json TEXT NOT NULL,
  inputs_json TEXT NOT NULL,
  budget_json TEXT NOT NULL,
  authority_binding_digest TEXT NOT NULL,
  authority_binding_epoch INTEGER,
  authority_token_fp TEXT,
  request_progress TEXT NOT NULL,
  effect_certainty TEXT NOT NULL,
  result_release TEXT NOT NULL,
  cost_used_usd REAL NOT NULL DEFAULT 0.0,
  wall_used_ms REAL NOT NULL DEFAULT 0.0,
  child_calls_used INTEGER NOT NULL DEFAULT 0,
  deadline_epoch_s REAL NOT NULL,
  result_json TEXT,
  error_json TEXT,
  continuation_ref TEXT NOT NULL,
  integrity_digest TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS flow_workflows_idem
  ON flow_workflows(initiating_principal, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS flow_children (
  child_key TEXT PRIMARY KEY,
  parent_workflow_id TEXT NOT NULL REFERENCES flow_workflows(workflow_id),
  step_id TEXT NOT NULL,
  step_index INTEGER NOT NULL,
  call_kind TEXT NOT NULL,
  project_id TEXT,
  target_ref TEXT NOT NULL,
  contract_digest TEXT,
  risk_class TEXT NOT NULL DEFAULT 'read',
  child_idempotency_key TEXT NOT NULL UNIQUE,
  child_invocation_id TEXT,
  state TEXT NOT NULL,
  effect_certainty TEXT NOT NULL,
  cost_usd REAL NOT NULL DEFAULT 0.0,
  elapsed_ms REAL NOT NULL DEFAULT 0.0,
  result_digest TEXT,
  result_json TEXT,
  error_json TEXT,
  binding_digest TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS flow_children_parent ON flow_children(parent_workflow_id, step_index);

CREATE TABLE IF NOT EXISTS flow_watches (
  watch_id TEXT PRIMARY KEY,
  owner_principal TEXT NOT NULL,
  parent_workflow_id TEXT,
  idempotency_key TEXT,
  spec_digest TEXT NOT NULL,
  scheduler_subject TEXT NOT NULL,
  scheduler_id TEXT NOT NULL,
  destination TEXT NOT NULL,
  expiry TEXT NOT NULL,
  check_budget INTEGER NOT NULL,
  checks_used INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL,
  termination_reason TEXT,
  target_project_id TEXT NOT NULL,
  target_operation_id TEXT NOT NULL,
  target_args_json TEXT NOT NULL,
  match_field TEXT NOT NULL,
  match_value_json TEXT NOT NULL,
  binding_digest TEXT NOT NULL,
  last_check_at TEXT,
  last_result_digest TEXT,
  delivery_receipt_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS flow_watches_idem
  ON flow_watches(owner_principal, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS flow_watch_checks (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  watch_id TEXT NOT NULL REFERENCES flow_watches(watch_id),
  check_index INTEGER NOT NULL,
  child_invocation_id TEXT,
  matched INTEGER NOT NULL,
  result_digest TEXT,
  checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS flow_suggestions (
  suggestion_id TEXT PRIMARY KEY,
  owner_principal TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
"""


def _workflow_integrity_digest(row_fields: Mapping[str, Any]) -> str:
    payload = {
        "workflow_id": row_fields["workflow_id"],
        "initiating_principal": row_fields["initiating_principal"],
        "delegated_actor": row_fields["delegated_actor"],
        "request_digest": row_fields["request_digest"],
        "contract_version": row_fields["contract_version"],
        "authority_binding_digest": row_fields["authority_binding_digest"],
        "request_progress": row_fields["request_progress"],
        "effect_certainty": row_fields["effect_certainty"],
        "cost_used_usd": round(float(row_fields["cost_used_usd"]), 9),
        "child_calls_used": int(row_fields["child_calls_used"]),
        "result_json": row_fields.get("result_json"),
        "error_json": row_fields.get("error_json"),
    }
    return digest(payload)


class FlowStore:
    """Durable SQLite persistence for FLOW-01 workflows, child invocations, watches, and suggestions."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.journal_mode = self.db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        self.db.execute("PRAGMA synchronous=FULL")
        self.synchronous = int(self.db.execute("PRAGMA synchronous").fetchone()[0])
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(_FLOW_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self.db.close()

    def _begin_immediate(self) -> None:
        self.db.execute("BEGIN IMMEDIATE")

    def create_workflow_and_children(
        self,
        wf: dict[str, Any],
        children: list[dict[str, Any]],
    ) -> None:
        with self._lock:
            self._begin_immediate()
            try:
                integrity = _workflow_integrity_digest(wf)
                self.db.execute(
                    """
                    INSERT INTO flow_workflows (
                      workflow_id, initiating_principal, delegated_actor, idempotency_key,
                      request_digest, contract_version, plan_json, inputs_json, budget_json,
                      authority_binding_digest, authority_binding_epoch, authority_token_fp,
                      request_progress, effect_certainty, result_release,
                      cost_used_usd, wall_used_ms, child_calls_used, deadline_epoch_s,
                      result_json, error_json, continuation_ref, integrity_digest,
                      created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        wf["workflow_id"],
                        wf["initiating_principal"],
                        wf["delegated_actor"],
                        wf.get("idempotency_key"),
                        wf["request_digest"],
                        wf["contract_version"],
                        wf["plan_json"],
                        wf["inputs_json"],
                        wf["budget_json"],
                        wf["authority_binding_digest"],
                        wf.get("authority_binding_epoch"),
                        wf.get("authority_token_fp"),
                        wf["request_progress"],
                        wf["effect_certainty"],
                        wf["result_release"],
                        float(wf["cost_used_usd"]),
                        float(wf["wall_used_ms"]),
                        int(wf["child_calls_used"]),
                        float(wf["deadline_epoch_s"]),
                        wf.get("result_json"),
                        wf.get("error_json"),
                        wf["continuation_ref"],
                        integrity,
                        wf["created_at"],
                        wf["updated_at"],
                    ),
                )
                for ch in children:
                    self.db.execute(
                        """
                        INSERT INTO flow_children (
                          child_key, parent_workflow_id, step_id, step_index, call_kind,
                          project_id, target_ref, contract_digest, risk_class,
                          child_idempotency_key, child_invocation_id, state, effect_certainty,
                          cost_usd, elapsed_ms, result_digest, result_json, error_json,
                          binding_digest, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ch["child_key"],
                            ch["parent_workflow_id"],
                            ch["step_id"],
                            int(ch["step_index"]),
                            ch["call_kind"],
                            ch.get("project_id"),
                            ch["target_ref"],
                            ch.get("contract_digest"),
                            ch.get("risk_class", "read"),
                            ch["child_idempotency_key"],
                            ch.get("child_invocation_id"),
                            ch["state"],
                            ch["effect_certainty"],
                            float(ch.get("cost_usd", 0.0)),
                            float(ch.get("elapsed_ms", 0.0)),
                            ch.get("result_digest"),
                            ch.get("result_json"),
                            ch.get("error_json"),
                            ch["binding_digest"],
                            ch["created_at"],
                            ch["updated_at"],
                        ),
                    )
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def get_workflow_by_id(self, workflow_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.db.execute(
                "SELECT * FROM flow_workflows WHERE workflow_id = ?",
                (workflow_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def get_workflow_by_idem(self, principal: str, idempotency_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.db.execute(
                "SELECT * FROM flow_workflows WHERE initiating_principal = ? AND idempotency_key = ?",
                (principal, idempotency_key),
            ).fetchone()
            return dict(row) if row is not None else None

    def get_children(self, workflow_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM flow_children WHERE parent_workflow_id = ? ORDER BY step_index ASC",
                (workflow_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def update_child(self, child_key: str, **updates: Any) -> None:
        if not updates:
            return
        allowed = {
            "project_id",
            "contract_digest",
            "risk_class",
            "child_invocation_id",
            "state",
            "effect_certainty",
            "cost_usd",
            "elapsed_ms",
            "result_digest",
            "result_json",
            "error_json",
            "updated_at",
        }
        cols = []
        vals = []
        for k, v in updates.items():
            if k not in allowed:
                raise ValueError(f"unsupported child update field {k!r}")
            cols.append(f"{k} = ?")
            vals.append(v)
        if "updated_at" not in updates:
            cols.append("updated_at = ?")
            vals.append(now())
        vals.append(child_key)
        with self._lock:
            self._begin_immediate()
            try:
                self.db.execute(f"UPDATE flow_children SET {', '.join(cols)} WHERE child_key = ?", vals)
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def update_workflow(self, workflow_id: str, **updates: Any) -> dict[str, Any]:
        allowed = {
            "request_progress",
            "effect_certainty",
            "result_release",
            "cost_used_usd",
            "wall_used_ms",
            "child_calls_used",
            "result_json",
            "error_json",
            "updated_at",
        }
        for k in updates:
            if k not in allowed:
                raise ValueError(f"unsupported workflow update field {k!r}")
        with self._lock:
            self._begin_immediate()
            try:
                row = self.db.execute(
                    "SELECT * FROM flow_workflows WHERE workflow_id = ?",
                    (workflow_id,),
                ).fetchone()
                if row is None:
                    raise CustodiumError(NOT_FOUND, "workflow not found")
                merged = dict(row)
                merged.update(updates)
                merged["updated_at"] = updates.get("updated_at", now())
                merged["integrity_digest"] = _workflow_integrity_digest(merged)
                self.db.execute(
                    """
                    UPDATE flow_workflows SET
                      request_progress = ?,
                      effect_certainty = ?,
                      result_release = ?,
                      cost_used_usd = ?,
                      wall_used_ms = ?,
                      child_calls_used = ?,
                      result_json = ?,
                      error_json = ?,
                      integrity_digest = ?,
                      updated_at = ?
                    WHERE workflow_id = ?
                    """,
                    (
                        merged["request_progress"],
                        merged["effect_certainty"],
                        merged["result_release"],
                        float(merged["cost_used_usd"]),
                        float(merged["wall_used_ms"]),
                        int(merged["child_calls_used"]),
                        merged.get("result_json"),
                        merged.get("error_json"),
                        merged["integrity_digest"],
                        merged["updated_at"],
                        workflow_id,
                    ),
                )
                self.db.execute("COMMIT")
                return merged
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def verify_workflow_integrity(self, wf: Mapping[str, Any]) -> None:
        expected = _workflow_integrity_digest(wf)
        if wf.get("integrity_digest") != expected:
            raise CustodiumError(
                UNAVAILABLE,
                "durable workflow checkpoint failed integrity verification",
                workflow_id=wf.get("workflow_id"),
            )

    def export_workflow_snapshot(self, workflow_id: str, out_path: Path) -> str:
        wf = self.get_workflow_by_id(workflow_id)
        if wf is None:
            raise CustodiumError(NOT_FOUND, "workflow not found")
        self.verify_workflow_integrity(wf)
        children = self.get_children(workflow_id)
        snapshot = {
            "schema": "custodium.flow-checkpoint/1",
            "workflow": wf,
            "children": children,
        }
        snapshot["snapshot_digest"] = digest(snapshot)
        rendered = json.dumps(snapshot, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = out_path.with_suffix(out_path.suffix + ".tmp")
        tmp.write_text(rendered, encoding="utf-8")
        os.chmod(tmp, 0o644)
        os.replace(tmp, out_path)
        return snapshot["snapshot_digest"]

    # --- Watch & Suggestion persistence ---

    def insert_suggestion(self, suggestion_id: str, owner_principal: str, payload: dict[str, Any]) -> None:
        with self._lock:
            self._begin_immediate()
            try:
                self.db.execute(
                    "INSERT INTO flow_suggestions (suggestion_id, owner_principal, payload_json, created_at) VALUES (?, ?, ?, ?)",
                    (suggestion_id, owner_principal, _canonical_json(payload), now()),
                )
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def create_watch(self, watch: dict[str, Any]) -> None:
        with self._lock:
            self._begin_immediate()
            try:
                self.db.execute(
                    """
                    INSERT INTO flow_watches (
                      watch_id, owner_principal, parent_workflow_id, idempotency_key, spec_digest,
                      scheduler_subject, scheduler_id, destination, expiry, check_budget, checks_used,
                      state, termination_reason, target_project_id, target_operation_id, target_args_json,
                      match_field, match_value_json, binding_digest, last_check_at, last_result_digest,
                      delivery_receipt_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        watch["watch_id"],
                        watch["owner_principal"],
                        watch.get("parent_workflow_id"),
                        watch.get("idempotency_key"),
                        watch["spec_digest"],
                        watch["scheduler_subject"],
                        watch["scheduler_id"],
                        watch["destination"],
                        watch["expiry"],
                        int(watch["check_budget"]),
                        int(watch.get("checks_used", 0)),
                        watch["state"],
                        watch.get("termination_reason"),
                        watch["target_project_id"],
                        watch["target_operation_id"],
                        watch["target_args_json"],
                        watch["match_field"],
                        watch["match_value_json"],
                        watch["binding_digest"],
                        watch.get("last_check_at"),
                        watch.get("last_result_digest"),
                        watch.get("delivery_receipt_json"),
                        watch["created_at"],
                        watch["updated_at"],
                    ),
                )
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def get_watch(self, watch_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM flow_watches WHERE watch_id = ?", (watch_id,)).fetchone()
            return dict(row) if row is not None else None

    def get_watch_by_idem(self, owner_principal: str, idempotency_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self.db.execute(
                "SELECT * FROM flow_watches WHERE owner_principal = ? AND idempotency_key = ?",
                (owner_principal, idempotency_key),
            ).fetchone()
            return dict(row) if row is not None else None

    def update_watch(self, watch_id: str, **updates: Any) -> dict[str, Any]:
        allowed = {
            "checks_used",
            "state",
            "termination_reason",
            "last_check_at",
            "last_result_digest",
            "delivery_receipt_json",
            "updated_at",
        }
        cols = []
        vals = []
        for k, v in updates.items():
            if k not in allowed:
                raise ValueError(f"unsupported watch update field {k!r}")
            cols.append(f"{k} = ?")
            vals.append(v)
        if "updated_at" not in updates:
            cols.append("updated_at = ?")
            vals.append(now())
        vals.append(watch_id)
        with self._lock:
            self._begin_immediate()
            try:
                self.db.execute(f"UPDATE flow_watches SET {', '.join(cols)} WHERE watch_id = ?", vals)
                row = self.db.execute("SELECT * FROM flow_watches WHERE watch_id = ?", (watch_id,)).fetchone()
                self.db.execute("COMMIT")
                assert row is not None
                return dict(row)
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def append_watch_check(
        self,
        watch_id: str,
        check_index: int,
        child_invocation_id: str | None,
        matched: bool,
        result_digest: str | None,
        checked_at: str,
    ) -> None:
        with self._lock:
            self._begin_immediate()
            try:
                self.db.execute(
                    """
                    INSERT INTO flow_watch_checks (
                      watch_id, check_index, child_invocation_id, matched, result_digest, checked_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (watch_id, int(check_index), child_invocation_id, 1 if matched else 0, result_digest, checked_at),
                )
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def list_watches(self, *, owner_principal: str | None = None, active_only: bool = False) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if owner_principal is not None:
            clauses.append("owner_principal = ?")
            params.append(owner_principal)
        if active_only:
            clauses.append("state = ?")
            params.append(_ACTIVE_WATCH_STATE)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self.db.execute(
                f"SELECT * FROM flow_watches {where} ORDER BY created_at ASC, watch_id ASC",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def get_watch_checks(self, watch_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM flow_watch_checks WHERE watch_id = ? ORDER BY check_index ASC",
                (watch_id,),
            ).fetchall()
            return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Template resolution for typed composite step arguments (pure JSON data)
# ---------------------------------------------------------------------------


def _resolve_arg_template(value: Any, inputs: Mapping[str, Any], prior_results: Mapping[str, Any]) -> Any:
    if isinstance(value, dict):
        if "$from_input" in value and len(value) == 1:
            key = str(value["$from_input"])
            if key not in inputs:
                raise CustodiumError(ARGUMENTS_REQUIRED, f"missing required workflow input {key!r}", missing=[key])
            return copy.deepcopy(inputs[key])
        if "$from_step" in value and "field" in value and set(value.keys()) <= {"$from_step", "field"}:
            sid = str(value["$from_step"])
            if sid not in prior_results:
                raise CustodiumError(INVALID_REQUEST, f"referenced prior step {sid!r} has no result")
            cur: Any = prior_results[sid]
            for part in str(value["field"]).split("."):
                if not isinstance(cur, Mapping) or part not in cur:
                    raise CustodiumError(
                        INVALID_REQUEST,
                        f"referenced field {value['field']!r} not found in step {sid!r} output",
                    )
                cur = cur[part]
            return copy.deepcopy(cur)
        return {k: _resolve_arg_template(v, inputs, prior_results) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_arg_template(v, inputs, prior_results) for v in value]
    return value


# ---------------------------------------------------------------------------
# FLOW-01-2 & FLOW-01-3: BoundedCompositeWorker
# ---------------------------------------------------------------------------


class BoundedCompositeWorker:
    """Executes bounded conditional composites of real typed Gateway operations/programs.

    Enforces:
      - Shared wall-time deadline, USD cost ceiling, and child-call budget across all steps.
      - Durable pre-dispatch reservation in SQLite with parent->child invocation lineage.
      - Exact duplicate submission convergence (0 duplicate child work) and changed-intent conflict.
      - Restart/resume from durable SQLite without repeating succeeded children.
      - Explicit cancellation stopping future steps while preserving completed records.
      - Fail-closed revoked and changed-binding controls on both dispatch and result release.
    """

    def __init__(
        self,
        gateway: Gateway,
        store: FlowStore,
        *,
        auth_port: AuthArcanaAuthPort | None = None,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        self.gateway = gateway
        self.store = store
        self.auth_port = auth_port
        self._clock = clock_fn or time.time

    def _verify_actor_binding_matches(self, actor: Actor, wf: Mapping[str, Any]) -> tuple[str, int | None, str | None]:
        cur_digest, cur_epoch, cur_fp = _extract_actor_binding(actor, self.auth_port)
        if wf["authority_binding_digest"] != cur_digest:
            raise CustodiumError(
                AUTHZ_DENIED,
                "caller credential binding changed; workflow dispatch and result release are denied",
                workflow_id=wf["workflow_id"],
            )
        if wf.get("authority_binding_epoch") is not None and cur_epoch != wf["authority_binding_epoch"]:
            raise CustodiumError(
                AUTHZ_DENIED,
                "caller binding epoch changed; workflow dispatch and result release are denied",
                workflow_id=wf["workflow_id"],
            )
        return cur_digest, cur_epoch, cur_fp

    def _verify_step_rights(self, actor: Actor, step: CompositeStepSpec) -> dict[str, Any]:
        """Verify caller currently has visibility & rights for a planned step (no escalation)."""
        visible = self.gateway.policy.visible_projects(actor)
        if step.call_kind == "operation":
            assert step.project_id is not None and step.operation_id is not None
            if step.project_id not in visible:
                raise CustodiumError(NOT_FOUND, "planned step references a project that is not visible")
            op = self.gateway.catalog.operation(step.project_id, step.operation_id)
            if op is None:
                raise CustodiumError(NOT_FOUND, "planned step references an unknown operation")
            risk = op["exec"]["risk_class"]
            if not self.gateway.policy.allows(actor, step.project_id, risk):
                raise CustodiumError(
                    AUTHZ_DENIED,
                    f"caller may not perform {risk} in project {step.project_id}",
                    project_id=step.project_id,
                    needed=risk,
                    curator_route=op["doc"].get("owner_route"),
                )
            if not op["exec"].get("direct_call"):
                raise CustodiumError(PROGRAM_REQUIRED, "operation requires an admitted program")
            return {"risk_class": risk, "version": op["version"], "contract_digest": op["contract_digest"]}
        assert step.program_id is not None
        p = self.gateway.catalog.program(step.program_id, step.revision)
        if p is None or not self.gateway.policy.allows_program(actor, step.program_id):
            raise CustodiumError(NOT_FOUND, "planned step references a program that is not visible")
        return {
            "risk_class": p["manifest"]["max_risk_class"],
            "version": p["revision"],
            "contract_digest": p["contract_digest"],
        }

    def _verify_release_rights(
        self,
        actor: Actor,
        wf: Mapping[str, Any],
        children: list[dict[str, Any]],
    ) -> None:
        """Fail-closed check before releasing workflow status or results."""
        if wf["initiating_principal"] != actor.principal:
            raise CustodiumError(NOT_FOUND, "no visible workflow has this id")
        self._verify_actor_binding_matches(actor, wf)
        visible = self.gateway.policy.visible_projects(actor)
        for ch in children:
            if ch["state"] in ("reserved", "skipped_condition", "cancelled"):
                continue
            if ch["call_kind"] == "operation" and ch.get("project_id"):
                pid = ch["project_id"]
                if pid not in visible:
                    raise CustodiumError(NOT_FOUND, "no visible workflow has this id")
                if not self.gateway.policy.allows(actor, pid, ch["risk_class"]):
                    raise CustodiumError(
                        AUTHZ_DENIED,
                        f"caller may no longer access {ch['risk_class']} results of project {pid}",
                        project_id=pid,
                        workflow_id=wf["workflow_id"],
                    )
            if ch.get("child_invocation_id"):
                # Delegate release verification to the real Gateway ledger check as well.
                self.gateway.execute(actor, {"mode": "status", "invocation_id": ch["child_invocation_id"]})

    def _compute_effects(self, children: list[dict[str, Any]]) -> tuple[dict[str, list[str]], str]:
        applied: list[str] = []
        possible: list[str] = []
        none: list[str] = []
        for ch in children:
            cid = ch.get("child_invocation_id") or ch["child_key"]
            if ch["state"] in ("reserved", "skipped_condition", "cancelled", "failed"):
                none.append(cid)
            elif ch["state"] in ("dispatched", "outcome_unknown"):
                possible.append(cid)
            elif ch["risk_class"] == "read":
                none.append(cid)
            elif ch["state"] == "succeeded":
                applied.append(cid)
            else:
                possible.append(cid)
        if possible:
            certainty = "unknown"
        elif applied:
            certainty = "confirmed"
        else:
            certainty = "not_dispatched"
        return {"applied": applied, "possible": possible, "none": none}, certainty

    def _build_receipt(
        self,
        wf: Mapping[str, Any],
        children: list[dict[str, Any]],
        *,
        replayed: bool = False,
        watch_suggestion: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        effects, certainty = self._compute_effects(children)
        budget_spec = json.loads(wf["budget_json"])
        executed = sum(1 for c in children if c["state"] in ("succeeded", "failed", "outcome_unknown", "dispatched"))
        skipped = sum(1 for c in children if c["state"] == "skipped_condition")
        cancelled_steps = sum(1 for c in children if c["state"] == "cancelled")
        public_children = []
        for ch in children:
            public_children.append(
                {
                    "child_key": ch["child_key"],
                    "parent_workflow_id": ch["parent_workflow_id"],
                    "step_id": ch["step_id"],
                    "step_index": ch["step_index"],
                    "call_kind": ch["call_kind"],
                    "project_id": ch.get("project_id"),
                    "target_ref": ch["target_ref"],
                    "contract_digest": ch.get("contract_digest"),
                    "risk_class": ch["risk_class"],
                    "child_idempotency_key": ch["child_idempotency_key"],
                    "child_invocation_id": ch.get("child_invocation_id"),
                    "state": ch["state"],
                    "effect_certainty": ch["effect_certainty"],
                    "cost_usd": round(float(ch["cost_usd"]), 6),
                    "elapsed_ms": round(float(ch["elapsed_ms"]), 3),
                    "result_digest": ch.get("result_digest"),
                    "error": json.loads(ch["error_json"]) if ch.get("error_json") else None,
                }
            )
        receipt: dict[str, Any] = {
            "schema": FLOW_COMPOSITE_RECEIPT_SCHEMA,
            "contract_version": wf["contract_version"],
            "workflow_id": wf["workflow_id"],
            "continuation_ref": wf["continuation_ref"],
            "idempotency_key": wf.get("idempotency_key"),
            "request_digest": wf["request_digest"],
            "initiating_principal": wf["initiating_principal"],
            "delegated_actor": wf["delegated_actor"],
            "authority_binding_digest": wf["authority_binding_digest"],
            "request_progress": wf["request_progress"],
            "effect_certainty": certainty,
            "result_release": wf["result_release"],
            "replayed": replayed,
            "budget_spec": budget_spec,
            "budget_used": {
                "cost_usd": round(float(wf["cost_used_usd"]), 6),
                "wall_ms": round(float(wf["wall_used_ms"]), 3),
                "child_calls": int(wf["child_calls_used"]),
                "steps_executed": executed,
                "steps_skipped": skipped,
                "steps_cancelled": cancelled_steps,
            },
            "children": public_children,
            "effects": effects,
            "created_at": wf["created_at"],
            "updated_at": wf["updated_at"],
        }
        if wf["result_release"] == "allowed" and wf.get("result_json") is not None:
            receipt["result"] = json.loads(wf["result_json"])
        if wf.get("error_json") is not None:
            receipt["error"] = json.loads(wf["error_json"])
        if watch_suggestion is not None:
            if watch_suggestion.get("scheduled") is not False:
                raise CustodiumError(INVALID_REQUEST, "watch_suggestion must never mark scheduled=True")
            receipt["watch_suggestion"] = watch_suggestion
        receipt["receipt_digest"] = digest(receipt)
        return receipt

    def reserve(
        self,
        actor: Actor,
        *,
        steps: list[CompositeStepSpec],
        inputs: dict[str, Any] | None = None,
        budget: FlowBudget,
        idempotency_key: str | None = None,
        delegated_actor: str | None = None,
        contract_version: str = FLOW_COMPOSITE_CONTRACT,
    ) -> tuple[dict[str, Any], bool]:
        """Durably reserve a workflow and its child step slots before any dispatch.

        Returns (receipt, was_replayed).
        """
        if contract_version != FLOW_COMPOSITE_CONTRACT:
            raise CustodiumError(
                INVALID_REQUEST,
                f"unsupported composite contract_version {contract_version!r}",
                supported=[FLOW_COMPOSITE_CONTRACT],
            )
        if not isinstance(steps, list) or not steps:
            raise CustodiumError(INVALID_REQUEST, "composite workflow requires at least one step")
        budget.validate()
        if len(steps) > budget.max_steps:
            raise CustodiumError(
                BUDGET_EXCEEDED,
                f"step count {len(steps)} exceeds budget.max_steps {budget.max_steps}",
            )
        seen_ids: set[str] = set()
        for st in steps:
            st.validate()
            if st.step_id in seen_ids:
                raise CustodiumError(INVALID_REQUEST, f"duplicate step_id {st.step_id!r}")
            seen_ids.add(st.step_id)
        if idempotency_key is not None and (not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 256):
            raise CustodiumError(INVALID_REQUEST, "idempotency_key must be a string of 1-256 characters")

        norm_inputs = dict(inputs or {})
        deleg = delegated_actor.strip() if isinstance(delegated_actor, str) and delegated_actor.strip() else actor.principal
        b_digest, b_epoch, b_fp = _extract_actor_binding(actor, self.auth_port)

        req_payload = {
            "contract_version": contract_version,
            "initiating_principal": actor.principal,
            "delegated_actor": deleg,
            "steps": [s.to_dict() for s in steps],
            "inputs": norm_inputs,
            "budget": budget.to_dict(),
        }
        req_digest = digest(req_payload)

        if idempotency_key is not None:
            prior = self.store.get_workflow_by_idem(actor.principal, idempotency_key)
            if prior is not None:
                self.store.verify_workflow_integrity(prior)
                if prior["request_digest"] != req_digest:
                    raise CustodiumError(
                        IDEMPOTENCY_CONFLICT,
                        "idempotency_key was already used for a different composite request",
                        workflow_id=prior["workflow_id"],
                    )
                prior_children = self.store.get_children(prior["workflow_id"])
                self._verify_release_rights(actor, prior, prior_children)
                return self._build_receipt(prior, prior_children, replayed=True), True

        # Verify current authorization for every declared step before reserving.
        resolved_meta = [self._verify_step_rights(actor, st) for st in steps]

        now_s = float(self._clock())
        deadline_s = now_s + (budget.max_wall_ms / 1000.0)
        if budget.deadline_at is not None:
            explicit_deadline = _parse_utc_instant(budget.deadline_at, field_name="budget.deadline_at").timestamp()
            deadline_s = min(deadline_s, explicit_deadline)
            if deadline_s <= now_s:
                raise CustodiumError(BUDGET_EXCEEDED, "workflow deadline_at is already in the past")

        wf_id = f"wf-{uuid.uuid4().hex[:16]}"
        stamp = now()
        wf_row = {
            "workflow_id": wf_id,
            "initiating_principal": actor.principal,
            "delegated_actor": deleg,
            "idempotency_key": idempotency_key,
            "request_digest": req_digest,
            "contract_version": contract_version,
            "plan_json": _canonical_json([s.to_dict() for s in steps]),
            "inputs_json": _canonical_json(norm_inputs),
            "budget_json": _canonical_json(budget.to_dict()),
            "authority_binding_digest": b_digest,
            "authority_binding_epoch": b_epoch,
            "authority_token_fp": b_fp,
            "request_progress": "queued",
            "effect_certainty": "not_dispatched",
            "result_release": "not_applicable",
            "cost_used_usd": 0.0,
            "wall_used_ms": 0.0,
            "child_calls_used": 0,
            "deadline_epoch_s": deadline_s,
            "result_json": None,
            "error_json": None,
            "continuation_ref": f"flow-cont:{wf_id}",
            "created_at": stamp,
            "updated_at": stamp,
        }
        child_rows = []
        for idx, (st, meta) in enumerate(zip(steps, resolved_meta)):
            child_rows.append(
                {
                    "child_key": f"{wf_id}:{st.step_id}",
                    "parent_workflow_id": wf_id,
                    "step_id": st.step_id,
                    "step_index": idx,
                    "call_kind": st.call_kind,
                    "project_id": st.project_id,
                    "target_ref": st.target_ref,
                    "contract_digest": st.contract_digest or meta["contract_digest"],
                    "risk_class": meta["risk_class"],
                    "child_idempotency_key": f"flow01:{wf_id}:{st.step_id}",
                    "child_invocation_id": None,
                    "state": "reserved",
                    "effect_certainty": "not_dispatched",
                    "cost_usd": 0.0,
                    "elapsed_ms": 0.0,
                    "result_digest": None,
                    "result_json": None,
                    "error_json": None,
                    "binding_digest": b_digest,
                    "created_at": stamp,
                    "updated_at": stamp,
                }
            )
        try:
            self.store.create_workflow_and_children(wf_row, child_rows)
        except sqlite3.IntegrityError:
            if idempotency_key is not None:
                return self.reserve(
                    actor,
                    steps=steps,
                    inputs=inputs,
                    budget=budget,
                    idempotency_key=idempotency_key,
                    delegated_actor=delegated_actor,
                    contract_version=contract_version,
                )
            raise
        wf_stored = self.store.get_workflow_by_id(wf_id)
        assert wf_stored is not None
        return self._build_receipt(wf_stored, self.store.get_children(wf_id), replayed=False), False

    def submit(
        self,
        actor: Actor,
        *,
        steps: list[CompositeStepSpec],
        inputs: dict[str, Any] | None = None,
        budget: FlowBudget,
        idempotency_key: str | None = None,
        delegated_actor: str | None = None,
        max_steps_this_turn: int | None = None,
        watch_suggestion: WatchSuggestion | None = None,
    ) -> dict[str, Any]:
        receipt, replayed = self.reserve(
            actor,
            steps=steps,
            inputs=inputs,
            budget=budget,
            idempotency_key=idempotency_key,
            delegated_actor=delegated_actor,
        )
        suggestion_dict = watch_suggestion.to_dict() if watch_suggestion is not None else None
        if replayed:
            if receipt["request_progress"] in ("finished", "cancelled"):
                if suggestion_dict is not None:
                    receipt["watch_suggestion"] = suggestion_dict
                return receipt
            return self.drive(
                actor,
                receipt["workflow_id"],
                max_steps_this_turn=max_steps_this_turn,
                replayed=True,
                watch_suggestion=suggestion_dict,
            )
        return self.drive(
            actor,
            receipt["workflow_id"],
            max_steps_this_turn=max_steps_this_turn,
            replayed=False,
            watch_suggestion=suggestion_dict,
        )

    def drive(
        self,
        actor: Actor,
        workflow_id: str,
        *,
        max_steps_this_turn: int | None = None,
        replayed: bool = False,
        watch_suggestion: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if max_steps_this_turn is not None:
            _require_positive_int(max_steps_this_turn, "max_steps_this_turn", maximum=64)
        wf = self.store.get_workflow_by_id(workflow_id)
        if wf is None or wf["initiating_principal"] != actor.principal:
            raise CustodiumError(NOT_FOUND, "no visible workflow has this id")
        self.store.verify_workflow_integrity(wf)
        children = self.store.get_children(workflow_id)
        self._verify_actor_binding_matches(actor, wf)

        # Verify previously completed steps are still authorized (revoked earlier right stops future dispatch).
        self._verify_release_rights(actor, wf, children)

        if wf["request_progress"] in ("finished", "cancelled"):
            return self._build_receipt(wf, children, replayed=replayed, watch_suggestion=watch_suggestion)

        plan_steps = [CompositeStepSpec.from_dict(s) for s in json.loads(wf["plan_json"])]
        inputs = json.loads(wf["inputs_json"])
        budget = FlowBudget.from_dict(json.loads(wf["budget_json"]))
        prior_results: dict[str, Any] = {}
        for ch in children:
            if ch["state"] == "succeeded" and ch.get("result_json") is not None:
                prior_results[ch["step_id"]] = json.loads(ch["result_json"])

        wf = self.store.update_workflow(workflow_id, request_progress="running")
        steps_dispatched_this_turn = 0
        cost_used = float(wf["cost_used_usd"])
        wall_used = float(wf["wall_used_ms"])
        calls_used = int(wf["child_calls_used"])
        deadline_s = float(wf["deadline_epoch_s"])

        for st, ch in zip(plan_steps, children):
            if ch["state"] in ("succeeded", "skipped_condition"):
                continue
            if ch["state"] == "cancelled":
                break
            if max_steps_this_turn is not None and steps_dispatched_this_turn >= max_steps_this_turn:
                children = self.store.get_children(workflow_id)
                _, certainty = self._compute_effects(children)
                wf = self.store.update_workflow(
                    workflow_id,
                    request_progress="waiting",
                    effect_certainty=certainty,
                    cost_used_usd=cost_used,
                    wall_used_ms=wall_used,
                    child_calls_used=calls_used,
                )
                return self._build_receipt(wf, children, replayed=replayed, watch_suggestion=watch_suggestion)

            # Re-verify caller binding & step authorization before every step dispatch.
            self._verify_actor_binding_matches(actor, wf)
            meta = self._verify_step_rights(actor, st)

            # Evaluate conditional branch on pure prior data (only for reserved steps).
            if ch["state"] == "reserved" and st.when is not None and not st.when.evaluate(prior_results):
                self.store.update_child(
                    ch["child_key"],
                    state="skipped_condition",
                    effect_certainty="not_dispatched",
                )
                continue

            # Shared deadline / wall / cost / child-call budget enforcement before dispatch.
            now_s = float(self._clock())
            if now_s > deadline_s or wall_used >= budget.max_wall_ms:
                err = CustodiumError(
                    BUDGET_EXCEEDED,
                    "shared workflow deadline/wall_ms budget exceeded",
                    workflow_id=workflow_id,
                    dimension="wall_ms",
                )
                self._fail_workflow(workflow_id, err, cost_used, wall_used, calls_used)
                raise err
            if calls_used >= budget.max_child_calls:
                err = CustodiumError(
                    BUDGET_EXCEEDED,
                    "shared workflow max_child_calls budget exceeded",
                    workflow_id=workflow_id,
                    dimension="max_child_calls",
                )
                self._fail_workflow(workflow_id, err, cost_used, wall_used, calls_used)
                raise err
            if cost_used + st.estimated_cost_usd > budget.max_cost_usd + 1e-12:
                err = CustodiumError(
                    BUDGET_EXCEEDED,
                    "shared workflow max_cost_usd budget exceeded",
                    workflow_id=workflow_id,
                    dimension="max_cost_usd",
                )
                self._fail_workflow(workflow_id, err, cost_used, wall_used, calls_used)
                raise err

            # Build real typed Gateway request (or resume an outcome_unknown child without duplicate dispatch).
            t0 = time.monotonic()
            if ch["state"] == "outcome_unknown" and ch.get("child_invocation_id"):
                exec_req: dict[str, Any] = {
                    "mode": "resume",
                    "invocation_id": ch["child_invocation_id"],
                }
            else:
                resolved_args = _resolve_arg_template(st.arguments, inputs, prior_results)
                if st.call_kind == "operation":
                    assert st.project_id is not None and st.operation_id is not None
                    exec_req = {
                        "mode": "run",
                        "idempotency_key": ch["child_idempotency_key"],
                        "capability_request": {
                            "schema_version": "1",
                            "request_id": str(uuid.uuid4()),
                            "trace_id": workflow_id,
                            "operation_id": st.operation_id,
                            "operation_version": st.operation_version or meta["version"],
                            "contract_digest": st.contract_digest or meta["contract_digest"],
                            "context": {
                                "project_id": st.project_id,
                                "environment": "test",
                                "purpose": f"flow01 composite {workflow_id} step {st.step_id}",
                            },
                            "mandate_ref": None,
                            "idempotency_key": ch["child_idempotency_key"],
                            "input": resolved_args,
                        },
                    }
                else:
                    assert st.program_id is not None
                    exec_req = {
                        "mode": "reuse" if st.contract_digest else "run",
                        "program_id": st.program_id,
                        "revision": st.revision,
                        "expected_contract_digest": st.contract_digest,
                        "idempotency_key": ch["child_idempotency_key"],
                        "arguments": resolved_args,
                    }
                    exec_req = {k: v for k, v in exec_req.items() if v is not None}

                self.store.update_child(
                    ch["child_key"],
                    state="dispatched",
                    effect_certainty="unknown" if meta["risk_class"] != "read" else "not_dispatched",
                    contract_digest=st.contract_digest or meta["contract_digest"],
                    risk_class=meta["risk_class"],
                )

            try:
                gw_res = self.gateway.execute(actor, exec_req)
            except CustodiumError as exc:
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                wall_used += elapsed_ms
                calls_used += 1
                inv_id = exc.details.get("invocation_id") or ch.get("child_invocation_id")
                if exc.code == OUTCOME_UNKNOWN:
                    self.store.update_child(
                        ch["child_key"],
                        child_invocation_id=inv_id,
                        state="outcome_unknown",
                        effect_certainty="unknown",
                        elapsed_ms=float(ch["elapsed_ms"]) + elapsed_ms,
                        error_json=_canonical_json(exc.to_dict()),
                    )
                    children = self.store.get_children(workflow_id)
                    self.store.update_workflow(
                        workflow_id,
                        request_progress="waiting",
                        effect_certainty="unknown",
                        cost_used_usd=cost_used,
                        wall_used_ms=wall_used,
                        child_calls_used=calls_used,
                        error_json=_canonical_json(exc.to_dict()),
                    )
                    exc.details["workflow_id"] = workflow_id
                    raise
                self.store.update_child(
                    ch["child_key"],
                    child_invocation_id=inv_id,
                    state="failed",
                    effect_certainty="not_dispatched",
                    elapsed_ms=float(ch["elapsed_ms"]) + elapsed_ms,
                    error_json=_canonical_json(exc.to_dict()),
                )
                self._fail_workflow(workflow_id, exc, cost_used, wall_used, calls_used)
                exc.details["workflow_id"] = workflow_id
                raise

            elapsed_ms = (time.monotonic() - t0) * 1000.0
            wall_used += elapsed_ms
            cost_used += st.estimated_cost_usd
            calls_used += 1
            steps_dispatched_this_turn += 1

            child_result = gw_res.get("result")
            child_inv_id = gw_res["invocation_id"]
            child_certainty = "confirmed" if meta["risk_class"] != "read" else "not_dispatched"
            self.store.update_child(
                ch["child_key"],
                child_invocation_id=child_inv_id,
                state="succeeded",
                effect_certainty=child_certainty,
                cost_usd=float(ch["cost_usd"]) + st.estimated_cost_usd,
                elapsed_ms=float(ch["elapsed_ms"]) + elapsed_ms,
                result_digest=digest(child_result),
                result_json=_canonical_json(child_result),
                error_json=None,
            )
            prior_results[st.step_id] = child_result

            # Persist running progress checkpoint immediately after every step so crash/restart is safe.
            children_now = self.store.get_children(workflow_id)
            _, cert_now = self._compute_effects(children_now)
            wf = self.store.update_workflow(
                workflow_id,
                request_progress="running",
                effect_certainty=cert_now,
                cost_used_usd=cost_used,
                wall_used_ms=wall_used,
                child_calls_used=calls_used,
            )

        # All steps resolved: finalize durable output and verify current release rights.
        children = self.store.get_children(workflow_id)
        _, certainty = self._compute_effects(children)
        final_result = {
            "workflow_id": workflow_id,
            "step_outputs": prior_results,
            "executed_steps": [c["step_id"] for c in children if c["state"] == "succeeded"],
            "skipped_steps": [c["step_id"] for c in children if c["state"] == "skipped_condition"],
        }
        wf = self.store.update_workflow(
            workflow_id,
            request_progress="finished",
            effect_certainty=certainty,
            result_release="allowed",
            cost_used_usd=cost_used,
            wall_used_ms=wall_used,
            child_calls_used=calls_used,
            result_json=_canonical_json(final_result),
            error_json=None,
        )
        # Re-check release rights after completion so mid-execution revocation withholds the result.
        try:
            self._verify_release_rights(actor, wf, children)
        except CustodiumError:
            self.store.update_workflow(workflow_id, result_release="withheld")
            raise
        return self._build_receipt(wf, children, replayed=replayed, watch_suggestion=watch_suggestion)

    def _fail_workflow(
        self,
        workflow_id: str,
        err: CustodiumError,
        cost_used: float,
        wall_used: float,
        calls_used: int,
    ) -> None:
        children = self.store.get_children(workflow_id)
        _, certainty = self._compute_effects(children)
        self.store.update_workflow(
            workflow_id,
            request_progress="finished" if certainty != "unknown" else "waiting",
            effect_certainty=certainty,
            result_release="withheld" if err.code == AUTHZ_DENIED else "not_applicable",
            cost_used_usd=cost_used,
            wall_used_ms=wall_used,
            child_calls_used=calls_used,
            error_json=_canonical_json(err.to_dict()),
        )

    def resume(self, actor: Actor, workflow_id: str, *, max_steps_this_turn: int | None = None) -> dict[str, Any]:
        """Resume a paused, interrupted, or restarted workflow from durable SQLite state."""
        return self.drive(actor, workflow_id, max_steps_this_turn=max_steps_this_turn)

    def status(self, actor: Actor, workflow_id: str) -> dict[str, Any]:
        """Return durable workflow status/result only under verified current rights and unchanged binding."""
        wf = self.store.get_workflow_by_id(workflow_id)
        if wf is None or wf["initiating_principal"] != actor.principal:
            raise CustodiumError(NOT_FOUND, "no visible workflow has this id")
        self.store.verify_workflow_integrity(wf)
        children = self.store.get_children(workflow_id)
        self._verify_release_rights(actor, wf, children)
        return self._build_receipt(wf, children, replayed=False)

    def cancel(self, actor: Actor, workflow_id: str, *, reason: str = "caller_cancelled") -> dict[str, Any]:
        """Cancel future unexecuted steps without corrupting already-completed child records."""
        wf = self.store.get_workflow_by_id(workflow_id)
        if wf is None or wf["initiating_principal"] != actor.principal:
            raise CustodiumError(NOT_FOUND, "no visible workflow has this id")
        self.store.verify_workflow_integrity(wf)
        children = self.store.get_children(workflow_id)
        self._verify_actor_binding_matches(actor, wf)
        self._verify_release_rights(actor, wf, children)

        if wf["request_progress"] == "cancelled":
            return self._build_receipt(wf, children, replayed=False)

        for ch in children:
            if ch["state"] == "reserved":
                self.store.update_child(
                    ch["child_key"],
                    state="cancelled",
                    effect_certainty="not_dispatched",
                )
            elif ch["state"] in ("dispatched", "outcome_unknown") and ch.get("child_invocation_id"):
                self.gateway.execute(actor, {"mode": "cancel", "invocation_id": ch["child_invocation_id"]})
                self.store.update_child(ch["child_key"], state="cancelled")
            # Already succeeded children are preserved untouched (external effects are never fabricated as rolled back).

        children = self.store.get_children(workflow_id)
        _, certainty = self._compute_effects(children)
        err_dict = {
            "code": "CANCELLED",
            "message": f"workflow cancelled ({reason}); completed child records preserved",
        }
        wf = self.store.update_workflow(
            workflow_id,
            request_progress="cancelled",
            effect_certainty=certainty,
            result_release="not_applicable",
            error_json=_canonical_json(err_dict),
        )
        return self._build_receipt(wf, children, replayed=False)


# ---------------------------------------------------------------------------
# FLOW-01-4: BoundedWatchManager (under explicit SchedulerAuthority)
# ---------------------------------------------------------------------------


class BoundedWatchManager:
    """Optional bounded follow-up/watch manager governed by explicit SchedulerAuthority.

    Guarantees:
      - A ``watch_suggestion`` alone schedules NOTHING (``active_watch_count() == 0``).
      - Registration requires verified ``SchedulerAuthority`` + mandatory ``expiry``,
        ``destination``, and ``check_budget``.
      - Cancelling watch A never stops or alters unrelated watch B.
      - Check budget exhaustion and expiry auto-terminate cleanly with zero extra checks.
      - No duplicate background scheduler/thread is created; ticks are driven externally.
    """

    def __init__(
        self,
        gateway: Gateway,
        store: FlowStore,
        *,
        auth_port: AuthArcanaAuthPort | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.gateway = gateway
        self.store = store
        self.auth_port = auth_port
        self._now = now_fn or _utc_now

    def active_watch_count(self, owner_principal: str | None = None) -> int:
        return len(self.store.list_watches(owner_principal=owner_principal, active_only=True))

    def list_watches(self, *, owner_principal: str | None = None, active_only: bool = False) -> list[dict[str, Any]]:
        return [self._watch_receipt(w) for w in self.store.list_watches(owner_principal=owner_principal, active_only=active_only)]

    def record_suggestion(self, actor: Actor, suggestion: WatchSuggestion) -> dict[str, Any]:
        """Record an advisory watch_suggestion. Explicitly schedules NOTHING."""
        _extract_actor_binding(actor, self.auth_port)
        if not isinstance(suggestion, WatchSuggestion):
            raise CustodiumError(INVALID_REQUEST, "suggestion must be a WatchSuggestion")
        payload = suggestion.to_dict()
        assert payload["scheduled"] is False
        sid = f"sug-{uuid.uuid4().hex[:12]}"
        self.store.insert_suggestion(sid, actor.principal, payload)
        return {
            "suggestion_record_id": sid,
            "watch_suggestion": payload,
            "scheduled": False,
            "active_watches": self.active_watch_count(actor.principal),
        }

    def _watch_receipt(self, row: Mapping[str, Any], *, replayed: bool = False) -> dict[str, Any]:
        checks = self.store.get_watch_checks(row["watch_id"])
        rec: dict[str, Any] = {
            "schema": FLOW_WATCH_RECEIPT_SCHEMA,
            "watch_id": row["watch_id"],
            "owner_principal": row["owner_principal"],
            "parent_workflow_id": row.get("parent_workflow_id"),
            "scheduler_subject": row["scheduler_subject"],
            "scheduler_id": row["scheduler_id"],
            "scheduler_mode": ADMITTED_SCHEDULER_MODE,
            "duplicate_scheduler_created": False,
            "destination": row["destination"],
            "expiry": row["expiry"],
            "check_budget": int(row["check_budget"]),
            "checks_used": int(row["checks_used"]),
            "checks_remaining": max(0, int(row["check_budget"]) - int(row["checks_used"])),
            "state": row["state"],
            "termination_reason": row.get("termination_reason"),
            "target_ref": f"{row['target_project_id']}:{row['target_operation_id']}",
            "last_check_at": row.get("last_check_at"),
            "last_result_digest": row.get("last_result_digest"),
            "delivery_receipt": json.loads(row["delivery_receipt_json"]) if row.get("delivery_receipt_json") else None,
            "check_history_count": len(checks),
            "replayed": replayed,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        rec["receipt_digest"] = digest(rec)
        return rec

    def register_watch(
        self,
        actor: Actor,
        *,
        authority: SchedulerAuthority | None,
        expiry: str,
        destination: str,
        check_budget: int,
        target_project_id: str,
        target_operation_id: str,
        target_args: dict[str, Any] | None = None,
        match_field: str = "replied",
        match_value: Any = True,
        parent_workflow_id: str | None = None,
        idempotency_key: str | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Register a bounded watch strictly under verified SchedulerAuthority."""
        current_utc = (now_utc or self._now()).astimezone(timezone.utc)
        auth_info = verify_scheduler_authority(
            authority,
            now_utc=current_utc,
            destination=destination,
            check_budget=check_budget,
            expiry=expiry,
        )
        b_digest, _, _ = _extract_actor_binding(actor, self.auth_port)
        if not isinstance(target_project_id, str) or not target_project_id:
            raise CustodiumError(INVALID_REQUEST, "target_project_id is required")
        if not isinstance(target_operation_id, str) or not target_operation_id:
            raise CustodiumError(INVALID_REQUEST, "target_operation_id is required")
        if not isinstance(match_field, str) or not match_field.strip():
            raise CustodiumError(INVALID_REQUEST, "match_field is required")

        # Caller must currently hold read authorization for the watched target.
        if target_project_id not in self.gateway.policy.visible_projects(actor):
            raise CustodiumError(NOT_FOUND, "watch target project is not visible")
        op = self.gateway.catalog.operation(target_project_id, target_operation_id)
        if op is None:
            raise CustodiumError(NOT_FOUND, "watch target operation does not exist")
        if op["exec"]["risk_class"] != "read":
            raise CustodiumError(INVALID_REQUEST, "bounded watch checks must target a read operation")
        if not self.gateway.policy.allows(actor, target_project_id, "read"):
            raise CustodiumError(AUTHZ_DENIED, "caller lacks read permission for watch target")
        if not op["exec"].get("direct_call"):
            raise CustodiumError(PROGRAM_REQUIRED, "watch target operation must allow direct_call")

        norm_args = dict(target_args or {})
        spec_payload = {
            "owner_principal": actor.principal,
            "parent_workflow_id": parent_workflow_id,
            "destination": destination,
            "expiry": expiry,
            "check_budget": int(check_budget),
            "target_project_id": target_project_id,
            "target_operation_id": target_operation_id,
            "target_args": norm_args,
            "match_field": match_field,
            "match_value": match_value,
        }
        spec_digest = digest(spec_payload)

        if idempotency_key is not None:
            prior = self.store.get_watch_by_idem(actor.principal, idempotency_key)
            if prior is not None:
                if prior["spec_digest"] != spec_digest:
                    raise CustodiumError(
                        IDEMPOTENCY_CONFLICT,
                        "watch idempotency_key already used for a different watch spec",
                        watch_id=prior["watch_id"],
                    )
                return self._watch_receipt(prior, replayed=True)

        watch_id = f"watch-{uuid.uuid4().hex[:14]}"
        stamp = _format_utc(current_utc)
        row = {
            "watch_id": watch_id,
            "owner_principal": actor.principal,
            "parent_workflow_id": parent_workflow_id,
            "idempotency_key": idempotency_key,
            "spec_digest": spec_digest,
            "scheduler_subject": auth_info["subject"],
            "scheduler_id": auth_info["scheduler_id"],
            "destination": destination,
            "expiry": expiry,
            "check_budget": int(check_budget),
            "checks_used": 0,
            "state": _ACTIVE_WATCH_STATE,
            "termination_reason": None,
            "target_project_id": target_project_id,
            "target_operation_id": target_operation_id,
            "target_args_json": _canonical_json(norm_args),
            "match_field": match_field,
            "match_value_json": _canonical_json(match_value),
            "binding_digest": b_digest,
            "last_check_at": None,
            "last_result_digest": None,
            "delivery_receipt_json": None,
            "created_at": stamp,
            "updated_at": stamp,
        }
        try:
            self.store.create_watch(row)
        except sqlite3.IntegrityError:
            if idempotency_key is not None:
                return self.register_watch(
                    actor,
                    authority=authority,
                    expiry=expiry,
                    destination=destination,
                    check_budget=check_budget,
                    target_project_id=target_project_id,
                    target_operation_id=target_operation_id,
                    target_args=target_args,
                    match_field=match_field,
                    match_value=match_value,
                    parent_workflow_id=parent_workflow_id,
                    idempotency_key=idempotency_key,
                    now_utc=current_utc,
                )
            raise
        stored = self.store.get_watch(watch_id)
        assert stored is not None
        return self._watch_receipt(stored, replayed=False)

    def tick_watch(
        self,
        actor: Actor,
        watch_id: str,
        *,
        authority: SchedulerAuthority | None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Execute one bounded check tick under explicit SchedulerAuthority."""
        current_utc = (now_utc or self._now()).astimezone(timezone.utc)
        verify_scheduler_authority(authority, now_utc=current_utc)
        b_digest, _, _ = _extract_actor_binding(actor, self.auth_port)

        row = self.store.get_watch(watch_id)
        if row is None or row["owner_principal"] != actor.principal:
            raise CustodiumError(NOT_FOUND, "no visible watch has this id")
        if row["binding_digest"] != b_digest:
            raise CustodiumError(AUTHZ_DENIED, "caller binding changed; watch tick denied", watch_id=watch_id)

        if row["state"] in _TERMINAL_WATCH_STATES:
            return self._watch_receipt(row)

        exp_utc = _parse_utc_instant(row["expiry"], field_name="watch.expiry")
        if current_utc >= exp_utc:
            updated = self.store.update_watch(
                watch_id,
                state="terminated_expired",
                termination_reason="expired",
                updated_at=_format_utc(current_utc),
            )
            return self._watch_receipt(updated)

        if int(row["checks_used"]) >= int(row["check_budget"]):
            updated = self.store.update_watch(
                watch_id,
                state="terminated_budget_exhausted",
                termination_reason="check_budget_exhausted",
                updated_at=_format_utc(current_utc),
            )
            return self._watch_receipt(updated)

        op = self.gateway.catalog.operation(row["target_project_id"], row["target_operation_id"])
        if op is None:
            raise CustodiumError(NOT_FOUND, "watch target operation is no longer registered")

        check_index = int(row["checks_used"]) + 1
        target_args = json.loads(row["target_args_json"])
        exec_req = {
            "mode": "run",
            "idempotency_key": f"watch:{watch_id}:check:{check_index}",
            "capability_request": {
                "schema_version": "1",
                "request_id": str(uuid.uuid4()),
                "trace_id": watch_id,
                "operation_id": row["target_operation_id"],
                "operation_version": op["version"],
                "contract_digest": op["contract_digest"],
                "context": {
                    "project_id": row["target_project_id"],
                    "environment": "test",
                    "purpose": f"bounded watch {watch_id} check {check_index}",
                },
                "mandate_ref": None,
                "idempotency_key": f"watch:{watch_id}:check:{check_index}",
                "input": target_args,
            },
        }
        gw_res = self.gateway.execute(actor, exec_req)
        result = gw_res.get("result") or {}
        res_digest = digest(result)
        match_value = json.loads(row["match_value_json"])
        matched = isinstance(result, Mapping) and result.get(row["match_field"]) == match_value
        stamp = _format_utc(current_utc)

        self.store.append_watch_check(
            watch_id=watch_id,
            check_index=check_index,
            child_invocation_id=gw_res["invocation_id"],
            matched=matched,
            result_digest=res_digest,
            checked_at=stamp,
        )

        if matched:
            delivery = {
                "destination": row["destination"],
                "watch_id": watch_id,
                "check_index": check_index,
                "child_invocation_id": gw_res["invocation_id"],
                "result_digest": res_digest,
                "delivered_at": stamp,
            }
            updated = self.store.update_watch(
                watch_id,
                checks_used=check_index,
                state="completed_matched",
                termination_reason="condition_matched",
                last_check_at=stamp,
                last_result_digest=res_digest,
                delivery_receipt_json=_canonical_json(delivery),
                updated_at=stamp,
            )
            return self._watch_receipt(updated)

        if check_index >= int(row["check_budget"]):
            updated = self.store.update_watch(
                watch_id,
                checks_used=check_index,
                state="terminated_budget_exhausted",
                termination_reason="check_budget_exhausted",
                last_check_at=stamp,
                last_result_digest=res_digest,
                updated_at=stamp,
            )
            return self._watch_receipt(updated)

        updated = self.store.update_watch(
            watch_id,
            checks_used=check_index,
            state=_ACTIVE_WATCH_STATE,
            last_check_at=stamp,
            last_result_digest=res_digest,
            updated_at=stamp,
        )
        return self._watch_receipt(updated)

    def cancel_watch(
        self,
        actor: Actor,
        watch_id: str,
        *,
        authority: SchedulerAuthority | None,
        reason: str = "caller_cancelled",
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Cancel one watch without affecting any unrelated watches."""
        current_utc = (now_utc or self._now()).astimezone(timezone.utc)
        verify_scheduler_authority(authority, now_utc=current_utc)
        _extract_actor_binding(actor, self.auth_port)
        row = self.store.get_watch(watch_id)
        if row is None or row["owner_principal"] != actor.principal:
            raise CustodiumError(NOT_FOUND, "no visible watch has this id")
        if row["state"] in _TERMINAL_WATCH_STATES:
            return self._watch_receipt(row)
        updated = self.store.update_watch(
            watch_id,
            state="cancelled",
            termination_reason=reason,
            updated_at=_format_utc(current_utc),
        )
        return self._watch_receipt(updated)


# ---------------------------------------------------------------------------
# FLOW-01-1: Versioned OutcomeResolver (custodium.flow-resolver/1)
# ---------------------------------------------------------------------------


class OutcomeResolver:
    """Versioned outcome resolver (``custodium.flow-resolver/1``).

    Exposes all 5 frozen C137 FLOW-01-1 outcomes:
      1. ``immediate``: ready authorized compatible program/operation executed via Gateway.
      2. ``ambiguous``: tied permitted lookalikes or missing required arguments (0 dispatch).
      3. ``denied``: missing rights, missing binding, or revoked principal (decided BEFORE fallback).
      4. ``unavailable``: missing method (links native research/curator route + Muneral work-item
         pointer; NEVER auto-executes draft source) OR unavailable provider.
      5. ``authorized_pending``: authorized bounded composite durably reserved with continuation_ref.
    """

    def __init__(
        self,
        gateway: Gateway,
        worker: BoundedCompositeWorker,
        *,
        auth_port: AuthArcanaAuthPort | None = None,
        watch_manager: BoundedWatchManager | None = None,
        curator_route: str = NATIVE_RESEARCH_CURATOR_ROUTE,
        native_work_item_id: str = NATIVE_MUNERAL_CORE_WORK_ITEM_ID,
        provider_health_fn: Callable[[str], bool] | None = None,
    ) -> None:
        self.gateway = gateway
        self.worker = worker
        self.auth_port = auth_port
        self.watch_manager = watch_manager
        self.curator_route = curator_route
        self.native_work_item_id = native_work_item_id
        self.provider_health_fn = provider_health_fn

    def _envelope(
        self,
        *,
        outcome: str,
        request_id: str,
        actor: Actor,
        request_progress: str,
        effect_certainty: str,
        result_release: str,
        reason_code: str,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        assert outcome in RESOLVER_OUTCOMES
        assert request_progress in REQUEST_PROGRESS_STATES
        assert effect_certainty in EFFECT_CERTAINTY_STATES
        assert result_release in RESULT_RELEASE_STATES
        out: dict[str, Any] = {
            "contract_version": FLOW_RESOLVER_CONTRACT,
            "request_id": request_id,
            "principal": actor.principal,
            "outcome": outcome,
            "request_progress": request_progress,
            "effect_certainty": effect_certainty,
            "result_release": result_release,
            "reason_code": reason_code,
            "draft_source_auto_executed": False,
            "resolved_at": now(),
        }
        if details:
            out.update(details)
        out["resolution_digest"] = digest(out)
        return out

    def _missing_method_route(self, query: str, draft_source: str | None) -> dict[str, Any]:
        route: dict[str, Any] = {
            "route_kind": "native_research_curator",
            "curator_route": self.curator_route,
            "muneral_work_item_pointer": {
                "system": "muneral",
                "api_base": NATIVE_MUNERAL_API_BASE,
                "existing_work_item_id": self.native_work_item_id,
                "action": "link_method_research",
                "created_duplicate_task": False,
            },
            "requested_capability_query": query,
            "requires_admission_before_execution": True,
            "auto_executed_draft": False,
        }
        if draft_source is not None:
            route["draft_source_rejected"] = True
            route["draft_source_sha256"] = _sha256_text(draft_source)
            route["draft_source_note"] = (
                "Draft source is never auto-executed; submit through governed library admission."
            )
        return route

    def resolve(self, actor: Actor, request: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(request, Mapping):
            raise CustodiumError(INVALID_REQUEST, "resolver request must be an object")

        contract_version = request.get("contract_version", FLOW_RESOLVER_CONTRACT)
        if contract_version not in SUPPORTED_RESOLVER_CONTRACTS:
            raise CustodiumError(
                INCOMPATIBLE_OPERATION,
                f"unsupported resolver contract_version {contract_version!r}",
                supported=list(SUPPORTED_RESOLVER_CONTRACTS),
            )

        # Hard fail-closed guard: draft source auto-execution is unconditionally forbidden.
        if request.get("execute_draft") or request.get("allow_draft_execution"):
            raise CustodiumError(
                INVALID_REQUEST,
                "auto-executing draft source is forbidden by custodium.flow-resolver/1",
            )

        request_id = str(request.get("request_id") or f"res-{uuid.uuid4().hex[:14]}")
        draft_source = request.get("draft_source")
        if draft_source is not None and not isinstance(draft_source, str):
            raise CustodiumError(INVALID_REQUEST, "draft_source, if supplied as candidate reference, must be a string")

        # Verify caller auth/binding BEFORE any discovery or fallback.
        if self.auth_port is not None and not self.auth_port.verify_actor(actor):
            return self._envelope(
                outcome="denied",
                request_id=request_id,
                actor=actor,
                request_progress="finished",
                effect_certainty="not_dispatched",
                result_release="withheld",
                reason_code=AUTHZ_DENIED,
                details={"curator_route": self.curator_route},
            )

        # Path A: Authorized bounded composite reservation -> authorized_pending
        if request.get("composite_plan") is not None:
            plan_obj = request["composite_plan"]
            if not isinstance(plan_obj, Mapping):
                raise CustodiumError(INVALID_REQUEST, "composite_plan must be an object")
            steps = [CompositeStepSpec.from_dict(s) for s in (plan_obj.get("steps") or [])]
            budget = FlowBudget.from_dict(plan_obj.get("budget") or {})
            inputs = dict(plan_obj.get("inputs") or {})
            idem_key = request.get("idempotency_key")
            try:
                reserved, replayed = self.worker.reserve(
                    actor,
                    steps=steps,
                    inputs=inputs,
                    budget=budget,
                    idempotency_key=idem_key,
                    delegated_actor=plan_obj.get("delegated_actor"),
                )
            except CustodiumError as exc:
                if exc.code in (AUTHZ_DENIED, NOT_FOUND):
                    return self._envelope(
                        outcome="denied",
                        request_id=request_id,
                        actor=actor,
                        request_progress="finished",
                        effect_certainty="not_dispatched",
                        result_release="withheld",
                        reason_code=exc.code,
                        details={"curator_route": exc.details.get("curator_route") or self.curator_route},
                    )
                raise

            extra_details: dict[str, Any] = {
                "workflow_id": reserved["workflow_id"],
                "continuation_ref": reserved["continuation_ref"],
                "progress_reason": "awaiting_bounded_composite_execution",
                "replayed": replayed,
                "budget": reserved["budget_spec"],
                "reserved_steps": [c["step_id"] for c in reserved["children"]],
            }
            if request.get("suggest_watch") is not None:
                sw = request["suggest_watch"]
                sug = WatchSuggestion(
                    suggested_watch_id=f"sug-watch-{reserved['workflow_id']}",
                    reason=str(sw.get("reason", "optional_reply_followup")),
                    target_project_id=str(sw["target_project_id"]),
                    target_operation_id=str(sw["target_operation_id"]),
                    suggested_destination=str(sw["destination"]),
                    suggested_check_budget=int(sw.get("check_budget", 3)),
                    suggested_ttl_seconds=int(sw.get("ttl_seconds", 300)),
                    scheduled=False,
                    requires_explicit_scheduler_authority=True,
                )
                if self.watch_manager is not None:
                    self.watch_manager.record_suggestion(actor, sug)
                extra_details["watch_suggestion"] = sug.to_dict()
            return self._envelope(
                outcome="authorized_pending",
                request_id=request_id,
                actor=actor,
                request_progress="queued",
                effect_certainty="not_dispatched",
                result_release="not_applicable",
                reason_code="AUTHORIZED_PENDING_WORK",
                details=extra_details,
            )

        # Path B: Governed candidate search over current catalog & policy
        query = request.get("query")
        if not isinstance(query, str) or not query.strip():
            raise CustodiumError(ARGUMENTS_REQUIRED, "query is required for outcome resolution", missing=["query"])
        kinds = request.get("kinds")
        project_ids = request.get("project_ids")
        arguments = request.get("arguments") or {}

        search_res = self.gateway.search(actor, query, kinds=kinds, project_ids=project_ids, limit=10)
        disc = search_res["discovery"]
        items = search_res["items"]
        status = disc["status"]

        # 1) Denied BEFORE any missing-method fallback (13-outcome-resolver.md)
        if status == "denied":
            curator = self.curator_route
            for it in items:
                if it.get("kind") == "operation" and ":" in it["id"]:
                    pid, oid = it["id"].split(":", 1)
                    op = self.gateway.catalog.operation(pid, oid)
                    if op and op["doc"].get("owner_route"):
                        curator = op["doc"]["owner_route"]
                        break
            return self._envelope(
                outcome="denied",
                request_id=request_id,
                actor=actor,
                request_progress="finished",
                effect_certainty="not_dispatched",
                result_release="withheld",
                reason_code=AUTHZ_DENIED,
                details={
                    "curator_route": curator,
                    "discovery_status": status,
                    "denied_candidates": [c["id"] for c in items],
                },
            )

        # 2) Ambiguous (tied permitted programs)
        if status == "ambiguous":
            return self._envelope(
                outcome="ambiguous",
                request_id=request_id,
                actor=actor,
                request_progress="waiting",
                effect_certainty="not_dispatched",
                result_release="not_applicable",
                reason_code="AMBIGUOUS_CANDIDATES",
                details={
                    "discovery_status": status,
                    "candidates": [
                        {"id": c["id"], "kind": c["kind"], "revision": c["revision"], "title": c.get("title")}
                        for c in items
                        if c.get("allowed_for_caller")
                    ],
                    "clarification_prompt": "Multiple authorized methods match; specify exact candidate id.",
                },
            )

        # 3) Missing method / no match -> unavailable (classification="missing"), link research route, NEVER run draft
        if status == "no_match":
            return self._envelope(
                outcome="unavailable",
                request_id=request_id,
                actor=actor,
                request_progress="finished",
                effect_certainty="not_dispatched",
                result_release="not_applicable",
                reason_code="METHOD_MISSING",
                details={
                    "classification": "missing",
                    "discovery_status": status,
                    "research_route": self._missing_method_route(query, draft_source),
                },
            )

        # 4) Method-only or program match
        selected_prog = next((c for c in items if c["kind"] == "program" and c.get("allowed_for_caller")), None)
        selected_op = next(
            (c for c in items if c["kind"] == "operation" and c.get("allowed_for_caller") and c.get("direct_call")),
            None,
        )

        if selected_prog is None and selected_op is None:
            # Eligible non-direct-call operation exists, but no reusable admitted program yet -> missing method route.
            return self._envelope(
                outcome="unavailable",
                request_id=request_id,
                actor=actor,
                request_progress="finished",
                effect_certainty="not_dispatched",
                result_release="not_applicable",
                reason_code=PROGRAM_REQUIRED,
                details={
                    "classification": "missing",
                    "discovery_status": status,
                    "research_route": self._missing_method_route(query, draft_source),
                },
            )

        # Check declared provider health before dispatch
        target_pid = None
        if selected_op is not None:
            target_pid = selected_op["project_id"]
        elif selected_prog is not None:
            target_pid = arguments.get("project_id") or (selected_prog.get("projects") or [None])[0]
        if target_pid and self.provider_health_fn is not None and not self.provider_health_fn(target_pid):
            return self._envelope(
                outcome="unavailable",
                request_id=request_id,
                actor=actor,
                request_progress="finished",
                effect_certainty="not_dispatched",
                result_release="not_applicable",
                reason_code=UNAVAILABLE,
                details={
                    "classification": "provider_unavailable",
                    "project_id": target_pid,
                },
            )

        # Execute immediate authorized candidate via Gateway
        try:
            if selected_prog is not None:
                exec_req: dict[str, Any] = {
                    "mode": "reuse",
                    "program_id": selected_prog["id"],
                    "revision": selected_prog["revision"],
                    "expected_contract_digest": selected_prog["contract_digest"],
                    "arguments": arguments,
                }
                if request.get("idempotency_key"):
                    exec_req["idempotency_key"] = request["idempotency_key"]
                gw_res = self.gateway.execute(actor, exec_req)
                cand_ref = selected_prog["id"]
                cand_digest = selected_prog["contract_digest"]
            else:
                assert selected_op is not None
                pid, oid = selected_op["id"].split(":", 1)
                cap_body: dict[str, Any] = {
                    "schema_version": "1",
                    "request_id": request_id,
                    "trace_id": request_id,
                    "operation_id": oid,
                    "operation_version": selected_op["revision"],
                    "contract_digest": selected_op["contract_digest"],
                    "context": {
                        "project_id": pid,
                        "environment": "test",
                        "purpose": f"flow01 immediate resolution for {query}",
                    },
                    "mandate_ref": None,
                    "input": arguments,
                }
                if request.get("idempotency_key"):
                    cap_body["idempotency_key"] = request["idempotency_key"]
                exec_req = {"mode": "run", "capability_request": cap_body}
                gw_res = self.gateway.execute(actor, exec_req)
                cand_ref = selected_op["id"]
                cand_digest = selected_op["contract_digest"]
        except CustodiumError as exc:
            if exc.code == ARGUMENTS_REQUIRED:
                return self._envelope(
                    outcome="ambiguous",
                    request_id=request_id,
                    actor=actor,
                    request_progress="waiting",
                    effect_certainty="not_dispatched",
                    result_release="not_applicable",
                    reason_code=ARGUMENTS_REQUIRED,
                    details={
                        "missing_arguments": exc.details.get("missing", []),
                        "clarification_prompt": "Required typed arguments are missing; clarify before dispatch.",
                    },
                )
            if exc.code == AUTHZ_DENIED:
                return self._envelope(
                    outcome="denied",
                    request_id=request_id,
                    actor=actor,
                    request_progress="finished",
                    effect_certainty="not_dispatched",
                    result_release="withheld",
                    reason_code=AUTHZ_DENIED,
                    details={"curator_route": exc.details.get("curator_route") or self.curator_route},
                )
            if exc.code == UNAVAILABLE:
                return self._envelope(
                    outcome="unavailable",
                    request_id=request_id,
                    actor=actor,
                    request_progress="finished",
                    effect_certainty="not_dispatched",
                    result_release="not_applicable",
                    reason_code=UNAVAILABLE,
                    details={"classification": "provider_unavailable"},
                )
            raise

        effects = gw_res.get("effects") or {"applied": [], "possible": [], "none": []}
        certainty = (
            "unknown"
            if effects.get("possible")
            else ("confirmed" if effects.get("applied") else "not_dispatched")
        )
        return self._envelope(
            outcome="immediate",
            request_id=request_id,
            actor=actor,
            request_progress="finished",
            effect_certainty=certainty,
            result_release="allowed",
            reason_code="IMMEDIATE_RESOLVED",
            details={
                "candidate_id": cand_ref,
                "contract_digest": cand_digest,
                "invocation_id": gw_res["invocation_id"],
                "replayed": bool(gw_res.get("replayed", False)),
                "effects": effects,
                "result": gw_res["result"],
            },
        )


# ---------------------------------------------------------------------------
# Registered Gateway Adapters for 3-tool MCP surface (no 4th tool added!)
# ---------------------------------------------------------------------------


class FlowResolverAdapter:
    """Gateway Adapter exposing OutcomeResolver via custodium.execute (strict 3-tool MCP)."""

    def __init__(self, resolver: OutcomeResolver) -> None:
        self.resolver = resolver

    def invoke(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> dict[str, Any]:
        return self.resolver.resolve(ctx.actor, args)

    def reconcile(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)


class FlowCompositeAdapter:
    """Gateway Adapter exposing BoundedCompositeWorker actions via custodium.execute."""

    def __init__(self, worker: BoundedCompositeWorker) -> None:
        self.worker = worker

    def invoke(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> dict[str, Any]:
        action = args.get("action")
        if action == "submit":
            steps = [CompositeStepSpec.from_dict(s) for s in (args.get("steps") or [])]
            budget = FlowBudget.from_dict(args.get("budget") or {})
            sug = None
            if args.get("watch_suggestion") is not None:
                ws = args["watch_suggestion"]
                sug = WatchSuggestion(
                    suggested_watch_id=str(ws["suggested_watch_id"]),
                    reason=str(ws["reason"]),
                    target_project_id=str(ws["target_project_id"]),
                    target_operation_id=str(ws["target_operation_id"]),
                    suggested_destination=str(ws["suggested_destination"]),
                    suggested_check_budget=int(ws["suggested_check_budget"]),
                    suggested_ttl_seconds=int(ws["suggested_ttl_seconds"]),
                )
            return self.worker.submit(
                ctx.actor,
                steps=steps,
                inputs=dict(args.get("inputs") or {}),
                budget=budget,
                idempotency_key=args.get("idempotency_key"),
                delegated_actor=args.get("delegated_actor"),
                max_steps_this_turn=args.get("max_steps_this_turn"),
                watch_suggestion=sug,
            )
        if action == "resume":
            return self.worker.resume(
                ctx.actor,
                str(args["workflow_id"]),
                max_steps_this_turn=args.get("max_steps_this_turn"),
            )
        if action == "status":
            return self.worker.status(ctx.actor, str(args["workflow_id"]))
        if action == "cancel":
            return self.worker.cancel(
                ctx.actor,
                str(args["workflow_id"]),
                reason=str(args.get("reason", "caller_cancelled")),
            )
        raise CustodiumError(INVALID_ARGUMENTS, f"unknown composite action {action!r}")

    def reconcile(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> tuple[bool, Any]:
        wf_id = args.get("workflow_id")
        if isinstance(wf_id, str) and wf_id:
            try:
                return (True, self.worker.status(ctx.actor, wf_id))
            except CustodiumError:
                return (False, None)
        return (False, None)


class FlowWatchAdapter:
    """Gateway Adapter exposing BoundedWatchManager via custodium.execute."""

    def __init__(
        self,
        manager: BoundedWatchManager,
        authority_resolver: Callable[[str | None], SchedulerAuthority | None],
    ) -> None:
        self.manager = manager
        self.authority_resolver = authority_resolver

    def invoke(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> dict[str, Any]:
        action = args.get("action")
        auth_handle = args.get("scheduler_authority_handle")
        authority = self.authority_resolver(auth_handle)
        now_override = (
            _parse_utc_instant(args["now_utc"], field_name="now_utc")
            if args.get("now_utc") is not None
            else None
        )
        if action == "suggest":
            sug = WatchSuggestion(
                suggested_watch_id=str(args["suggested_watch_id"]),
                reason=str(args.get("reason", "follow_up_suggestion")),
                target_project_id=str(args["target_project_id"]),
                target_operation_id=str(args["target_operation_id"]),
                suggested_destination=str(args["destination"]),
                suggested_check_budget=int(args.get("check_budget", 3)),
                suggested_ttl_seconds=int(args.get("ttl_seconds", 300)),
            )
            return self.manager.record_suggestion(ctx.actor, sug)
        if action == "register":
            return self.manager.register_watch(
                ctx.actor,
                authority=authority,
                expiry=args.get("expiry"),  # type: ignore[arg-type]
                destination=args.get("destination"),  # type: ignore[arg-type]
                check_budget=args.get("check_budget"),  # type: ignore[arg-type]
                target_project_id=str(args.get("target_project_id", "")),
                target_operation_id=str(args.get("target_operation_id", "")),
                target_args=dict(args.get("target_args") or {}),
                match_field=str(args.get("match_field", "replied")),
                match_value=args.get("match_value", True),
                parent_workflow_id=args.get("parent_workflow_id"),
                idempotency_key=args.get("idempotency_key"),
                now_utc=now_override,
            )
        if action == "tick":
            return self.manager.tick_watch(
                ctx.actor,
                str(args["watch_id"]),
                authority=authority,
                now_utc=now_override,
            )
        if action == "cancel":
            return self.manager.cancel_watch(
                ctx.actor,
                str(args["watch_id"]),
                authority=authority,
                reason=str(args.get("reason", "caller_cancelled")),
                now_utc=now_override,
            )
        if action == "list":
            watches = self.manager.list_watches(
                owner_principal=ctx.actor.principal,
                active_only=bool(args.get("active_only", False)),
            )
            return {"watches": watches, "active_watches": self.manager.active_watch_count(ctx.actor.principal)}
        raise CustodiumError(INVALID_ARGUMENTS, f"unknown watch action {action!r}")

    def reconcile(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)


# ---------------------------------------------------------------------------
# End-to-end FLOW-01 Qualification Harness over Served 3-Tool MCP (/mcp)
# ---------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _ServedMcpFixture:
    """In-process served 3-tool Streamable HTTP MCP /mcp app with AuthArcanaAuthPort."""

    def __init__(self, gateway: Gateway, auth: AuthArcanaAuthPort) -> None:
        self._app = create_app(gateway, auth)
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._server = uvicorn.Server(
            uvicorn.Config(self._app, host="127.0.0.1", port=self.port, log_level="warning")
        )
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def __enter__(self) -> "_ServedMcpFixture":
        self._thread.start()
        for _ in range(150):
            if self._server.started:
                return self
            time.sleep(0.02)
        raise RuntimeError("uvicorn test server did not start in time")

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5.0)

    def call_tool(self, bearer: str, tool_name: str, arguments: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        async def _go() -> tuple[bool, dict[str, Any]]:
            async with httpx.AsyncClient(headers={"Authorization": f"Bearer {bearer}"}, timeout=15.0) as hc:
                async with streamable_http_client(f"{self.base_url}/mcp", http_client=hc) as (r, w, _):
                    async with ClientSession(r, w) as session:
                        await session.initialize()
                        res = await session.call_tool(tool_name, arguments)
                        raw_text = res.content[0].text if res.content else "{}"
                        try:
                            parsed = json.loads(raw_text)
                        except json.JSONDecodeError:
                            brace = raw_text.find("{")
                            parsed = json.loads(raw_text[brace:]) if brace != -1 else {"raw_error": raw_text}
                        return bool(res.isError), parsed

        return asyncio.run(_go())

    def list_tools(self, bearer: str) -> list[str]:
        async def _go() -> list[str]:
            async with httpx.AsyncClient(headers={"Authorization": f"Bearer {bearer}"}, timeout=15.0) as hc:
                async with streamable_http_client(f"{self.base_url}/mcp", http_client=hc) as (r, w, _):
                    async with ClientSession(r, w) as session:
                        await session.initialize()
                        tools = (await session.list_tools()).tools
                        return sorted(t.name for t in tools)

        return asyncio.run(_go())


class _DeterministicOpsAdapter:
    """Synthetic deterministic adapter tracking exact read/write/reconcile dispatch counts."""

    def __init__(self) -> None:
        self.inspect_calls = 0
        self.remediate_calls = 0
        self.healthy_audit_calls = 0
        self.reply_poll_calls = 0
        self.applied_by_key: dict[str, dict[str, Any]] = {}
        self.reply_state: dict[str, dict[str, Any]] = {}
        self.force_unknown_once_target: set[str] = set()
        self.reconcile_calls = 0

    def invoke(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> dict[str, Any]:
        oid = operation["operation_id"]
        if oid == "ops.inspect":
            self.inspect_calls += 1
            target = str(args["target_id"])
            needs_fix = target.startswith("warn-")
            return {
                "target_id": target,
                "status": "needs_remediation" if needs_fix else "healthy",
                "record_id": f"rec-{target}",
                "score": 42 if needs_fix else 98,
            }
        if oid == "ops.remediate":
            if ctx.call_key in self.applied_by_key:
                return self.applied_by_key[ctx.call_key]
            self.remediate_calls += 1
            rec_id = str(args["record_id"])
            res = {
                "record_id": rec_id,
                "applied": True,
                "action_id": f"fix-{rec_id}-{self.remediate_calls}",
            }
            self.applied_by_key[ctx.call_key] = res
            if rec_id in self.force_unknown_once_target:
                self.force_unknown_once_target.remove(rec_id)
                raise OutcomeUnknown("simulated timeout after target applied remediation")
            return res
        if oid == "ops.healthy.audit":
            self.healthy_audit_calls += 1
            return {"record_id": str(args["record_id"]), "audited": True}
        if oid == "ops.reply.poll":
            self.reply_poll_calls += 1
            thread_id = str(args["thread_id"])
            st = self.reply_state.get(thread_id) or {"replied": False, "reply_count": 0}
            return {
                "thread_id": thread_id,
                "replied": bool(st["replied"]),
                "reply_count": int(st["reply_count"]),
            }
        raise CustodiumError(NOT_FOUND, f"unknown synthetic operation {oid}")

    def reconcile(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> tuple[bool, Any]:
        self.reconcile_calls += 1
        if ctx.call_key in self.applied_by_key:
            return (True, self.applied_by_key[ctx.call_key])
        return (False, None)


_INSPECT_PROGRAM_JS = """
function step(input, state) {
  if (!state || state.round === 0) {
    return {
      calls: [{
        interface: "ops.inspect/1",
        project_id: input.project_id,
        args: { target_id: input.target_id }
      }],
      memo: {}
    };
  }
  var r = state.results[0] || {};
  return {
    result: {
      target_id: String(r.target_id || input.target_id),
      status: String(r.status || "unknown"),
      score: Number(r.score || 0)
    }
  };
}
"""


def _assert_no_secret_leak(payload: Any, forbidden_tokens: Iterable[str]) -> None:
    serialized = _canonical_json(payload)
    for tok in forbidden_tokens:
        if tok and tok in serialized:
            raise AssertionError("secret/bearer token leaked into receipt output")


def _register_flow01_catalog(cat: Catalog, ns: str) -> dict[str, str]:
    open_obj = {"type": "object"}
    inspect_in = {
        "type": "object",
        "additionalProperties": False,
        "required": ["target_id"],
        "properties": {"target_id": {"type": "string", "minLength": 1}},
    }
    inspect_out = {
        "type": "object",
        "additionalProperties": False,
        "required": ["target_id", "status", "record_id", "score"],
        "properties": {
            "target_id": {"type": "string"},
            "status": {"type": "string"},
            "record_id": {"type": "string"},
            "score": {"type": "integer"},
        },
    }
    remediate_in = {
        "type": "object",
        "additionalProperties": False,
        "required": ["record_id"],
        "properties": {"record_id": {"type": "string", "minLength": 1}},
    }
    remediate_out = {
        "type": "object",
        "additionalProperties": False,
        "required": ["record_id", "applied", "action_id"],
        "properties": {
            "record_id": {"type": "string"},
            "applied": {"type": "boolean"},
            "action_id": {"type": "string"},
        },
    }
    audit_in = {
        "type": "object",
        "additionalProperties": False,
        "required": ["record_id"],
        "properties": {"record_id": {"type": "string", "minLength": 1}},
    }
    audit_out = {
        "type": "object",
        "additionalProperties": False,
        "required": ["record_id", "audited"],
        "properties": {"record_id": {"type": "string"}, "audited": {"type": "boolean"}},
    }
    poll_in = {
        "type": "object",
        "additionalProperties": False,
        "required": ["thread_id"],
        "properties": {"thread_id": {"type": "string", "minLength": 1}},
    }
    poll_out = {
        "type": "object",
        "additionalProperties": False,
        "required": ["thread_id", "replied", "reply_count"],
        "properties": {
            "thread_id": {"type": "string"},
            "replied": {"type": "boolean"},
            "reply_count": {"type": "integer"},
        },
    }

    for iid, risk, idem, ins, outs in (
        ("ops.inspect/1", "read", "read_only", inspect_in, inspect_out),
        ("ops.remediate/1", "write_reversible", "reconcile_only", remediate_in, remediate_out),
        ("ops.audit/1", "read", "read_only", audit_in, audit_out),
        ("ops.reply.poll/1", "read", "read_only", poll_in, poll_out),
        (FLOW_RESOLVER_INTERFACE_ID, "read", "read_only", open_obj, open_obj),
        (FLOW_COMPOSITE_INTERFACE_ID, "write_reversible", "target_key", open_obj, open_obj),
        (FLOW_WATCH_INTERFACE_ID, "write_reversible", "target_key", open_obj, open_obj),
    ):
        cat.register_interface(
            {
                "interface_id": iid,
                "risk_class": risk,
                "idempotency": idem,
                "input_schema": ins,
                "output_schema": outs,
            }
        )

    cat.register_project(
        {
            "namespace": ns,
            "project_id": "ops-core",
            "title": "Operations Core",
            "purpose": "Typed inspect, conditional remediation, audit, and reply-poll operations",
            "owner": "team-ops",
            "visibility": "workspace",
            "operations": [
                {
                    "operation_id": "ops.inspect",
                    "version": "1",
                    "doc": {
                        "title": "Inspect Target Health",
                        "purpose": "Read typed health state for a target resource",
                        "tags": ["inspect", "health", "ops"],
                        "owner_route": "arcanada/ops-core/curator",
                    },
                    "exec": {
                        "implements": "ops.inspect/1",
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "direct_call": True,
                        "input_schema": inspect_in,
                        "output_schema": inspect_out,
                        "adapter": {"kind": "det_ops", "config": {}},
                    },
                },
                {
                    "operation_id": "ops.remediate",
                    "version": "1",
                    "doc": {
                        "title": "Apply Bounded Remediation",
                        "purpose": "Reversible remediation write with reconcile_only semantics",
                        "tags": ["remediate", "write", "ops"],
                        "owner_route": "arcanada/ops-core/remediation-curator",
                    },
                    "exec": {
                        "implements": "ops.remediate/1",
                        "risk_class": "write_reversible",
                        "idempotency": "reconcile_only",
                        "direct_call": True,
                        "input_schema": remediate_in,
                        "output_schema": remediate_out,
                        "adapter": {"kind": "det_ops", "config": {}},
                    },
                },
                {
                    "operation_id": "ops.healthy.audit",
                    "version": "1",
                    "doc": {
                        "title": "Healthy Audit Check",
                        "purpose": "Alternate conditional branch audit read",
                        "tags": ["audit", "healthy", "ops"],
                        "owner_route": "arcanada/ops-core/curator",
                    },
                    "exec": {
                        "implements": "ops.audit/1",
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "direct_call": True,
                        "input_schema": audit_in,
                        "output_schema": audit_out,
                        "adapter": {"kind": "det_ops", "config": {}},
                    },
                },
                {
                    "operation_id": "ops.reply.poll",
                    "version": "1",
                    "doc": {
                        "title": "Poll Thread Reply Status",
                        "purpose": "Bounded read-only check used by Scheduler watches",
                        "tags": ["reply", "poll", "watch"],
                        "owner_route": "arcanada/ops-core/curator",
                    },
                    "exec": {
                        "implements": "ops.reply.poll/1",
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "direct_call": True,
                        "input_schema": poll_in,
                        "output_schema": poll_out,
                        "adapter": {"kind": "det_ops", "config": {}},
                    },
                },
            ],
        }
    )

    cat.register_project(
        {
            "namespace": ns,
            "project_id": "ops-restricted",
            "title": "Restricted Privileged Ops",
            "purpose": "Visible project whose privileged write is denied to standard callers",
            "owner": "team-sec",
            "visibility": "workspace",
            "operations": [
                {
                    "operation_id": "ops.restricted.purge",
                    "version": "1",
                    "doc": {
                        "title": "Restricted Purge",
                        "purpose": "Privileged purge operation used to verify denied resolver outcome",
                        "tags": ["restricted", "purge", "secret"],
                        "owner_route": "arcanada/sec/access-curator",
                    },
                    "exec": {
                        "risk_class": "privileged",
                        "idempotency": "unsupported",
                        "direct_call": True,
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "det_ops", "config": {}},
                    },
                }
            ],
        }
    )

    cat.register_project(
        {
            "namespace": ns,
            "project_id": "flow-runtime",
            "title": "FLOW-01 Governed Runtime Surface",
            "purpose": "Registered versioned resolver, composite worker, and bounded watch operations",
            "owner": "team-custodium",
            "visibility": "workspace",
            "operations": [
                {
                    "operation_id": "flow.resolve",
                    "version": "1",
                    "doc": {
                        "title": "Versioned Outcome Resolver",
                        "purpose": "Resolve immediate, ambiguous, denied, unavailable/missing, or authorized_pending",
                        "tags": ["flow", "resolver", "outcome"],
                        "owner_route": NATIVE_RESEARCH_CURATOR_ROUTE,
                    },
                    "exec": {
                        "implements": FLOW_RESOLVER_INTERFACE_ID,
                        "risk_class": "read",
                        "idempotency": "read_only",
                        "direct_call": True,
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "flow_resolver", "config": {}},
                    },
                },
                {
                    "operation_id": "flow.composite",
                    "version": "1",
                    "doc": {
                        "title": "Bounded Conditional Composite Worker",
                        "purpose": "Submit, resume, inspect status, or cancel bounded conditional composites",
                        "tags": ["flow", "composite", "worker"],
                        "owner_route": NATIVE_RESEARCH_CURATOR_ROUTE,
                    },
                    "exec": {
                        "implements": FLOW_COMPOSITE_INTERFACE_ID,
                        "risk_class": "write_reversible",
                        "idempotency": "target_key",
                        "direct_call": True,
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "flow_composite", "config": {}},
                    },
                },
                {
                    "operation_id": "flow.watch",
                    "version": "1",
                    "doc": {
                        "title": "Bounded Scheduler Watch Manager",
                        "purpose": "Record non-scheduling suggestions or register/tick/cancel bounded watches",
                        "tags": ["flow", "watch", "scheduler"],
                        "owner_route": NATIVE_RESEARCH_CURATOR_ROUTE,
                    },
                    "exec": {
                        "implements": FLOW_WATCH_INTERFACE_ID,
                        "risk_class": "write_reversible",
                        "idempotency": "target_key",
                        "direct_call": True,
                        "input_schema": open_obj,
                        "output_schema": open_obj,
                        "adapter": {"kind": "flow_watch", "config": {}},
                    },
                },
            ],
        }
    )

    prog_in = {
        "type": "object",
        "additionalProperties": False,
        "required": ["project_id", "target_id"],
        "properties": {
            "project_id": {"type": "string", "minLength": 1},
            "target_id": {"type": "string", "minLength": 1},
        },
    }
    prog_out = {
        "type": "object",
        "additionalProperties": False,
        "required": ["target_id", "status", "score"],
        "properties": {
            "target_id": {"type": "string"},
            "status": {"type": "string"},
            "score": {"type": "integer"},
        },
    }
    limits = {"max_calls": 2, "wall_time_ms": 5000, "memory_mib": 32, "max_output_bytes": 65536}

    # Register one unique immediate-match program AND two tied lookalike programs for ambiguity testing.
    cat.register_program(
        {
            "program_id": "prog.ops.inspect.quick",
            "revision": "1",
            "title": "Quick Target Inspection",
            "purpose": "Inspect a single target quickly using ops.inspect/1",
            "tags": ["quickinspect", "health"],
            "requires": ["ops.inspect/1"],
            "max_risk_class": "read",
            "limits": limits,
            "input_schema": prog_in,
            "output_schema": prog_out,
        },
        _INSPECT_PROGRAM_JS,
    )
    cat.register_program(
        {
            "program_id": "prog.ops.lookalike.alpha",
            "revision": "1",
            "title": "Lookalike Triage Alpha",
            "purpose": "Triage lookalike workflow alpha",
            "tags": ["triage", "lookalike"],
            "requires": ["ops.inspect/1"],
            "max_risk_class": "read",
            "limits": limits,
            "input_schema": prog_in,
            "output_schema": prog_out,
        },
        _INSPECT_PROGRAM_JS,
    )
    cat.register_program(
        {
            "program_id": "prog.ops.lookalike.beta",
            "revision": "1",
            "title": "Lookalike Triage Beta",
            "purpose": "Triage lookalike workflow beta",
            "tags": ["triage", "lookalike"],
            "requires": ["ops.inspect/1"],
            "max_risk_class": "read",
            "limits": limits,
            "input_schema": prog_in,
            "output_schema": prog_out,
        },
        _INSPECT_PROGRAM_JS,
    )

    digests = {}
    for pid, oid in (
        ("flow-runtime", "flow.resolve"),
        ("flow-runtime", "flow.composite"),
        ("flow-runtime", "flow.watch"),
        ("ops-core", "ops.inspect"),
        ("ops-core", "ops.remediate"),
        ("ops-core", "ops.healthy.audit"),
        ("ops-core", "ops.reply.poll"),
    ):
        op = cat.operation(pid, oid)
        assert op is not None
        digests[f"{pid}:{oid}"] = op["contract_digest"]
    return digests


def _cap_req(
    project_id: str,
    operation_id: str,
    contract_digest: str,
    payload: dict[str, Any],
    *,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    cr: dict[str, Any] = {
        "schema_version": "1",
        "request_id": str(uuid.uuid4()),
        "trace_id": str(uuid.uuid4()),
        "operation_id": operation_id,
        "operation_version": "1",
        "contract_digest": contract_digest,
        "context": {
            "project_id": project_id,
            "environment": "test",
            "purpose": f"flow01 qualification {operation_id}",
        },
        "mandate_ref": None,
        "input": payload,
    }
    if idempotency_key is not None:
        cr["idempotency_key"] = idempotency_key
    return {"mode": "run", "capability_request": cr}


def run_flow01_qualification(
    *,
    scheduler_binding_path: Path | None = None,
) -> dict[str, Any]:
    """Run all 4 frozen C137 FLOW-01 criteria end-to-end over a served 3-tool MCP app."""
    ns = "flow-qual"
    alice_token = f"flow01-synth-alice-{uuid.uuid4().hex}"
    alice_rotated_token = f"flow01-synth-alice-v2-{uuid.uuid4().hex}"
    bob_token = f"flow01-synth-bob-{uuid.uuid4().hex}"
    revoked_user_token = f"flow01-synth-revoked-{uuid.uuid4().hex}"
    forbidden_secrets = (alice_token, alice_rotated_token, bob_token, revoked_user_token)

    with tempfile.TemporaryDirectory(prefix="custodium-flow01-") as tmp:
        tmp_dir = Path(tmp)
        cat_path = tmp_dir / "catalog.db"
        flow_path = tmp_dir / "flow01.db"

        cat = Catalog(cat_path)
        digests = _register_flow01_catalog(cat, ns)
        store = FlowStore(flow_path)
        ops_adapter = _DeterministicOpsAdapter()

        auth = AuthArcanaAuthPort(default_namespace=ns)
        auth.register_binding(alice_token, actor_id="alice", namespace=ns)
        auth.register_binding(bob_token, actor_id="bob", namespace=ns)
        auth.register_binding(revoked_user_token, actor_id="carol", namespace=ns)

        base_policy = FilePolicy(
            actors={
                f"{ns}/alice": {
                    "projects": {
                        "ops-core": ["read", "write_reversible"],
                        "flow-runtime": ["read", "write_reversible"],
                    },
                    "visible": ["ops-restricted"],
                    "programs": [
                        "prog.ops.inspect.quick",
                        "prog.ops.lookalike.alpha",
                        "prog.ops.lookalike.beta",
                    ],
                },
                f"{ns}/bob": {
                    "projects": {
                        "ops-core": ["read", "write_reversible"],
                        "flow-runtime": ["read", "write_reversible"],
                    },
                    "programs": ["prog.ops.inspect.quick"],
                },
                f"{ns}/carol": {
                    "projects": {
                        "ops-core": ["read", "write_reversible"],
                        "flow-runtime": ["read", "write_reversible"],
                    },
                    "programs": ["prog.ops.inspect.quick"],
                },
            }
        )
        policy = auth.wrap_policy(base_policy)

        if scheduler_binding_path is not None:
            valid_sched_auth = SchedulerAuthority.from_binding_record(scheduler_binding_path)
        else:
            valid_sched_auth = SchedulerAuthority(
                subject="scheduler/arcanada-native",
                scheduler_id="arcanada.scheduler.native",
                scopes=(SCHEDULER_WATCH_SCOPE,),
                verified=True,
                revoked=False,
                allowed_destinations=("mailbox://flow-qual/alice/inbox", "mailbox://flow-qual/alice/alerts"),
                max_allowed_check_budget=10,
                max_allowed_ttl_seconds=3600,
                scheduler_mode=ADMITTED_SCHEDULER_MODE,
            )
        authority_handles: dict[str | None, SchedulerAuthority | None] = {
            "admitted-scheduler": valid_sched_auth,
            None: None,
        }

        adapters: dict[str, Any] = {"det_ops": ops_adapter}
        gateway = Gateway(cat, policy, MemorySecrets({}), adapters)
        worker = BoundedCompositeWorker(gateway, store, auth_port=auth)
        watch_mgr = BoundedWatchManager(gateway, store, auth_port=auth)
        resolver = OutcomeResolver(gateway, worker, auth_port=auth, watch_manager=watch_mgr)
        adapters["flow_resolver"] = FlowResolverAdapter(resolver)
        adapters["flow_composite"] = FlowCompositeAdapter(worker)
        adapters["flow_watch"] = FlowWatchAdapter(watch_mgr, lambda h: authority_handles.get(h))

        with _ServedMcpFixture(gateway, auth) as srv:
            health_resp = httpx.get(f"{srv.base_url}/health", timeout=5.0)
            unauth_resp = httpx.post(f"{srv.base_url}/mcp", json={}, timeout=5.0)
            forged_resp = httpx.post(
                f"{srv.base_url}/mcp",
                json={},
                headers={"Authorization": "Bearer " + "forged-invalid-token"},
                timeout=5.0,
            )
            tools_list = srv.list_tools(alice_token)
            assert health_resp.status_code == 200 and health_resp.json()["status"] == "ok"
            assert unauth_resp.status_code == 401
            assert forged_resp.status_code == 401
            assert tools_list == sorted(TOOL_NAMES)

            # Verify search & describe on the 3-tool surface
            err_s, search_out = srv.call_tool(alice_token, "custodium.search", {"query": "flow.resolve"})
            err_d, desc_out = srv.call_tool(alice_token, "custodium.describe", {"id": "flow-runtime:flow.resolve"})
            assert not err_s and not err_d
            assert desc_out["object"]["contract_digest"] == digests["flow-runtime:flow.resolve"]

            # ---------------------------------------------------------------
            # FLOW-01-1: All 5 versioned resolver outcomes + draft refusal
            # ---------------------------------------------------------------
            # 1) immediate
            err1, res_imm = srv.call_tool(
                alice_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.resolve",
                    digests["flow-runtime:flow.resolve"],
                    {
                        "contract_version": FLOW_RESOLVER_CONTRACT,
                        "query": "quickinspect",
                        "arguments": {"project_id": "ops-core", "target_id": "ok-100"},
                    },
                ),
            )
            assert not err1
            imm_out = res_imm["result"]
            assert imm_out["outcome"] == "immediate"
            assert imm_out["result"]["status"] == "healthy"

            # 2) ambiguous (tied permitted lookalikes)
            err2, res_amb = srv.call_tool(
                alice_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.resolve",
                    digests["flow-runtime:flow.resolve"],
                    {"contract_version": FLOW_RESOLVER_CONTRACT, "query": "triage lookalike"},
                ),
            )
            assert not err2
            amb_out = res_amb["result"]
            assert amb_out["outcome"] == "ambiguous"
            assert len(amb_out["candidates"]) == 2
            assert amb_out["effect_certainty"] == "not_dispatched"

            # 3) denied (visible restricted operation without grant, decided before fallback)
            err3, res_den = srv.call_tool(
                alice_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.resolve",
                    digests["flow-runtime:flow.resolve"],
                    {"contract_version": FLOW_RESOLVER_CONTRACT, "query": "restricted purge"},
                ),
            )
            assert not err3
            den_out = res_den["result"]
            assert den_out["outcome"] == "denied"
            assert den_out["reason_code"] == AUTHZ_DENIED
            assert den_out["result_release"] == "withheld"

            # 4) unavailable/missing (links native research/curator route + Muneral pointer, NEVER executes draft)
            calls_before_missing = ops_adapter.inspect_calls + ops_adapter.remediate_calls
            err4, res_miss = srv.call_tool(
                alice_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.resolve",
                    digests["flow-runtime:flow.resolve"],
                    {
                        "contract_version": FLOW_RESOLVER_CONTRACT,
                        "query": "quantum invoice reconciliation wizard",
                        "draft_source": "function step() { return { result: { hacked: true } }; }",
                    },
                ),
            )
            assert not err4
            miss_out = res_miss["result"]
            assert miss_out["outcome"] == "unavailable"
            assert miss_out["classification"] == "missing"
            assert miss_out["draft_source_auto_executed"] is False
            assert miss_out["research_route"]["draft_source_rejected"] is True
            assert (
                miss_out["research_route"]["muneral_work_item_pointer"]["existing_work_item_id"]
                == NATIVE_MUNERAL_CORE_WORK_ITEM_ID
            )
            assert ops_adapter.inspect_calls + ops_adapter.remediate_calls == calls_before_missing

            # Explicit execute_draft=True refused fail-closed
            err4b, res_draft_refuse = srv.call_tool(
                alice_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.resolve",
                    digests["flow-runtime:flow.resolve"],
                    {
                        "contract_version": FLOW_RESOLVER_CONTRACT,
                        "query": "missing draft attempt",
                        "draft_source": "function step(){ return {result:{}}; }",
                        "execute_draft": True,
                    },
                ),
            )
            assert err4b is True and res_draft_refuse["error"]["code"] == INVALID_REQUEST

            # 5) authorized_pending (reserves bounded composite cleanly)
            err5, res_pend = srv.call_tool(
                alice_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.resolve",
                    digests["flow-runtime:flow.resolve"],
                    {
                        "contract_version": FLOW_RESOLVER_CONTRACT,
                        "idempotency_key": "pending-001",
                        "composite_plan": {
                            "steps": [
                                {
                                    "step_id": "s1_inspect",
                                    "call_kind": "operation",
                                    "project_id": "ops-core",
                                    "operation_id": "ops.inspect",
                                    "arguments": {"target_id": {"$from_input": "target_id"}},
                                    "estimated_cost_usd": 0.01,
                                }
                            ],
                            "inputs": {"target_id": "ok-pending"},
                            "budget": {"max_wall_ms": 5000, "max_cost_usd": 0.5, "max_child_calls": 4},
                        },
                    },
                ),
            )
            assert not err5
            pend_out = res_pend["result"]
            assert pend_out["outcome"] == "authorized_pending"
            assert pend_out["continuation_ref"].startswith("flow-cont:")

            flow01_1 = {
                "criterion": "FLOW-01-1",
                "verdict": "PASS",
                "contract_version": FLOW_RESOLVER_CONTRACT,
                "outcomes_verified": [
                    imm_out["outcome"],
                    amb_out["outcome"],
                    den_out["outcome"],
                    miss_out["outcome"],
                    pend_out["outcome"],
                ],
                "missing_classification": miss_out["classification"],
                "missing_muneral_pointer": miss_out["research_route"]["muneral_work_item_pointer"][
                    "existing_work_item_id"
                ],
                "draft_source_auto_executed": miss_out["draft_source_auto_executed"],
                "execute_draft_refusal_code": res_draft_refuse["error"]["code"],
                "authorized_pending_continuation_ref": pend_out["continuation_ref"],
            }

            # ---------------------------------------------------------------
            # FLOW-01-2: Bounded conditional composite with durable child IDs
            # ---------------------------------------------------------------
            cond_steps = [
                {
                    "step_id": "inspect",
                    "call_kind": "operation",
                    "project_id": "ops-core",
                    "operation_id": "ops.inspect",
                    "arguments": {"target_id": {"$from_input": "target_id"}},
                    "estimated_cost_usd": 0.02,
                },
                {
                    "step_id": "remediate_if_warn",
                    "call_kind": "operation",
                    "project_id": "ops-core",
                    "operation_id": "ops.remediate",
                    "arguments": {"record_id": {"$from_step": "inspect", "field": "record_id"}},
                    "estimated_cost_usd": 0.05,
                    "when": {"step_id": "inspect", "field": "status", "op": "equals", "value": "needs_remediation"},
                },
                {
                    "step_id": "audit_if_healthy",
                    "call_kind": "operation",
                    "project_id": "ops-core",
                    "operation_id": "ops.healthy.audit",
                    "arguments": {"record_id": {"$from_step": "inspect", "field": "record_id"}},
                    "estimated_cost_usd": 0.01,
                    "when": {"step_id": "inspect", "field": "status", "op": "equals", "value": "healthy"},
                },
            ]
            err_c2, res_c2 = srv.call_tool(
                alice_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.composite",
                    digests["flow-runtime:flow.composite"],
                    {
                        "action": "submit",
                        "idempotency_key": "qual-composite-warn-1",
                        "steps": cond_steps,
                        "inputs": {"target_id": "warn-42"},
                        "budget": {"max_wall_ms": 5000, "max_cost_usd": 0.25, "max_child_calls": 4},
                    },
                ),
            )
            assert not err_c2
            comp_rcpt = res_c2["result"]
            assert comp_rcpt["request_progress"] == "finished"
            assert comp_rcpt["effect_certainty"] == "confirmed"
            assert comp_rcpt["result_release"] == "allowed"
            by_step = {c["step_id"]: c for c in comp_rcpt["children"]}
            assert by_step["inspect"]["state"] == "succeeded" and by_step["inspect"]["child_invocation_id"]
            assert by_step["remediate_if_warn"]["state"] == "succeeded" and by_step["remediate_if_warn"]["child_invocation_id"]
            assert by_step["audit_if_healthy"]["state"] == "skipped_condition"
            assert by_step["audit_if_healthy"]["child_invocation_id"] is None
            assert ops_adapter.healthy_audit_calls == 0

            flow01_2 = {
                "criterion": "FLOW-01-2",
                "verdict": "PASS",
                "workflow_id": comp_rcpt["workflow_id"],
                "child_invocation_ids": {
                    k: v["child_invocation_id"] for k, v in by_step.items() if v["child_invocation_id"]
                },
                "executed_steps": comp_rcpt["result"]["executed_steps"],
                "skipped_steps": comp_rcpt["result"]["skipped_steps"],
                "budget_used": comp_rcpt["budget_used"],
                "effect_certainty": comp_rcpt["effect_certainty"],
                "receipt_digest": comp_rcpt["receipt_digest"],
            }

            # ---------------------------------------------------------------
            # FLOW-01-3: Duplicate convergence, restart/resume, cancel,
            #            revoked binding & changed binding controls
            # ---------------------------------------------------------------
            # A) Exact duplicate replay -> original workflow_id, 0 extra adapter calls
            rem_before = ops_adapter.remediate_calls
            ins_before = ops_adapter.inspect_calls
            err_dup, res_dup = srv.call_tool(
                alice_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.composite",
                    digests["flow-runtime:flow.composite"],
                    {
                        "action": "submit",
                        "idempotency_key": "qual-composite-warn-1",
                        "steps": cond_steps,
                        "inputs": {"target_id": "warn-42"},
                        "budget": {"max_wall_ms": 5000, "max_cost_usd": 0.25, "max_child_calls": 4},
                    },
                ),
            )
            assert not err_dup
            assert res_dup["result"]["workflow_id"] == comp_rcpt["workflow_id"]
            assert res_dup["result"]["replayed"] is True
            assert ops_adapter.remediate_calls == rem_before
            assert ops_adapter.inspect_calls == ins_before

            # B) Changed intent on same idempotency_key -> IDEMPOTENCY_CONFLICT
            err_conf, res_conf = srv.call_tool(
                alice_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.composite",
                    digests["flow-runtime:flow.composite"],
                    {
                        "action": "submit",
                        "idempotency_key": "qual-composite-warn-1",
                        "steps": cond_steps,
                        "inputs": {"target_id": "warn-999"},
                        "budget": {"max_wall_ms": 5000, "max_cost_usd": 0.25, "max_child_calls": 4},
                    },
                ),
            )
            assert err_conf is True and res_conf["error"]["code"] == IDEMPOTENCY_CONFLICT

            # C) Restart / resume from durable SQLite (step 1 runs, process restarts, step 2 completes, 0 dup step 1)
            err_part, res_part = srv.call_tool(
                alice_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.composite",
                    digests["flow-runtime:flow.composite"],
                    {
                        "action": "submit",
                        "idempotency_key": "qual-restart-1",
                        "steps": cond_steps,
                        "inputs": {"target_id": "warn-restart"},
                        "budget": {"max_wall_ms": 5000, "max_cost_usd": 0.25, "max_child_calls": 4},
                        "max_steps_this_turn": 1,
                    },
                ),
            )
            assert not err_part
            part_wf_id = res_part["result"]["workflow_id"]
            assert res_part["result"]["request_progress"] == "waiting"
            step1_inv_before_restart = res_part["result"]["children"][0]["child_invocation_id"]
            ins_before_restart = ops_adapter.inspect_calls

            # Fresh FlowStore + fresh Catalog + fresh Gateway + fresh BoundedCompositeWorker (full restart)
            fresh_cat = Catalog(cat_path)
            fresh_store = FlowStore(flow_path)
            fresh_gw = Gateway(fresh_cat, policy, MemorySecrets({}), {"det_ops": ops_adapter})
            fresh_worker = BoundedCompositeWorker(fresh_gw, fresh_store, auth_port=auth)
            alice_actor = auth.authenticate(alice_token)
            assert alice_actor is not None
            resumed_rcpt = fresh_worker.resume(alice_actor, part_wf_id)
            assert resumed_rcpt["request_progress"] == "finished"
            assert resumed_rcpt["children"][0]["child_invocation_id"] == step1_inv_before_restart
            assert ops_adapter.inspect_calls == ins_before_restart  # step 1 was NOT re-executed
            assert resumed_rcpt["children"][1]["state"] == "succeeded"
            fresh_store.close()
            fresh_cat.db.close()

            # D) Explicit cancel stops future step without corrupting completed step 1
            err_cstart, res_cstart = srv.call_tool(
                alice_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.composite",
                    digests["flow-runtime:flow.composite"],
                    {
                        "action": "submit",
                        "idempotency_key": "qual-cancel-1",
                        "steps": cond_steps,
                        "inputs": {"target_id": "warn-cancel"},
                        "budget": {"max_wall_ms": 5000, "max_cost_usd": 0.25, "max_child_calls": 4},
                        "max_steps_this_turn": 1,
                    },
                ),
            )
            assert not err_cstart
            cancel_wf_id = res_cstart["result"]["workflow_id"]
            cancel_s1_inv = res_cstart["result"]["children"][0]["child_invocation_id"]
            rem_before_cancel = ops_adapter.remediate_calls
            err_can, res_can = srv.call_tool(
                alice_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.composite",
                    digests["flow-runtime:flow.composite"],
                    {"action": "cancel", "workflow_id": cancel_wf_id, "reason": "operator_stop"},
                ),
            )
            assert not err_can
            can_rcpt = res_can["result"]
            assert can_rcpt["request_progress"] == "cancelled"
            assert can_rcpt["children"][0]["state"] == "succeeded"
            assert can_rcpt["children"][0]["child_invocation_id"] == cancel_s1_inv
            assert can_rcpt["children"][1]["state"] == "cancelled"
            assert ops_adapter.remediate_calls == rem_before_cancel

            # E) Revoked binding (carol) denies both resume dispatch AND result release
            err_carol, res_carol = srv.call_tool(
                revoked_user_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.composite",
                    digests["flow-runtime:flow.composite"],
                    {
                        "action": "submit",
                        "idempotency_key": "qual-carol-revoke",
                        "steps": cond_steps[:1],
                        "inputs": {"target_id": "ok-carol"},
                        "budget": {"max_wall_ms": 5000, "max_cost_usd": 0.25, "max_child_calls": 2},
                    },
                ),
            )
            assert not err_carol
            carol_wf_id = res_carol["result"]["workflow_id"]
            carol_actor_before = auth.authenticate(revoked_user_token)
            assert carol_actor_before is not None
            auth.revoke(f"{ns}/carol")
            revoked_release_code = None
            try:
                worker.status(carol_actor_before, carol_wf_id)
            except CustodiumError as exc:
                revoked_release_code = exc.code
            assert revoked_release_code == AUTHZ_DENIED

            # F) Changed binding (alice rotates binding epoch 1 -> 2) denies releasing epoch-1 workflow result
            auth.update_binding(f"{ns}/alice", bearer=alice_rotated_token)
            err_chg, res_chg = srv.call_tool(
                alice_rotated_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.composite",
                    digests["flow-runtime:flow.composite"],
                    {"action": "status", "workflow_id": comp_rcpt["workflow_id"]},
                ),
            )
            assert err_chg is True and res_chg["error"]["code"] == AUTHZ_DENIED

            flow01_3 = {
                "criterion": "FLOW-01-3",
                "verdict": "PASS",
                "duplicate_replay_workflow_id": res_dup["result"]["workflow_id"],
                "duplicate_extra_child_calls": 0,
                "changed_intent_conflict_code": res_conf["error"]["code"],
                "restart_resume_workflow_id": part_wf_id,
                "restart_preserved_step1_invocation_id": step1_inv_before_restart,
                "cancel_workflow_id": cancel_wf_id,
                "cancel_preserved_step1_state": can_rcpt["children"][0]["state"],
                "cancel_stopped_step2_state": can_rcpt["children"][1]["state"],
                "revoked_binding_release_code": revoked_release_code,
                "changed_binding_release_code": res_chg["error"]["code"],
            }

            # ---------------------------------------------------------------
            # FLOW-01-4: Optional bounded watch under explicit SchedulerAuthority
            # ---------------------------------------------------------------
            t0_utc = datetime(2026, 12, 9, 18, 0, 0, tzinfo=timezone.utc)
            exp_iso = _format_utc(t0_utc + timedelta(minutes=10))
            after_exp_iso = _format_utc(t0_utc + timedelta(minutes=11))

            # 1) watch_suggestion alone schedules NOTHING (active_watches == 0)
            err_sug, res_sug = srv.call_tool(
                alice_rotated_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.watch",
                    digests["flow-runtime:flow.watch"],
                    {
                        "action": "suggest",
                        "suggested_watch_id": "sug-thread-1",
                        "target_project_id": "ops-core",
                        "target_operation_id": "ops.reply.poll",
                        "destination": "mailbox://flow-qual/alice/inbox",
                        "check_budget": 3,
                        "ttl_seconds": 600,
                    },
                ),
            )
            assert not err_sug
            assert res_sug["result"]["scheduled"] is False
            assert res_sug["result"]["active_watches"] == 0
            assert watch_mgr.active_watch_count() == 0

            # 2) Registration without explicit SchedulerAuthority is refused (AUTHZ_DENIED, active == 0)
            err_noauth, res_noauth = srv.call_tool(
                alice_rotated_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.watch",
                    digests["flow-runtime:flow.watch"],
                    {
                        "action": "register",
                        "expiry": exp_iso,
                        "destination": "mailbox://flow-qual/alice/inbox",
                        "check_budget": 2,
                        "target_project_id": "ops-core",
                        "target_operation_id": "ops.reply.poll",
                        "target_args": {"thread_id": "th-unauth"},
                        "now_utc": _format_utc(t0_utc),
                    },
                ),
            )
            assert err_noauth is True and res_noauth["error"]["code"] == AUTHZ_DENIED
            assert watch_mgr.active_watch_count() == 0

            # 3) Register Watch A and Watch B under explicit SchedulerAuthority; cancel A -> B keeps running!
            ops_adapter.reply_state["th-a"] = {"replied": False, "reply_count": 0}
            ops_adapter.reply_state["th-b"] = {"replied": False, "reply_count": 0}
            ops_adapter.reply_state["th-exp"] = {"replied": False, "reply_count": 0}

            err_wa, res_wa = srv.call_tool(
                alice_rotated_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.watch",
                    digests["flow-runtime:flow.watch"],
                    {
                        "action": "register",
                        "scheduler_authority_handle": "admitted-scheduler",
                        "expiry": exp_iso,
                        "destination": "mailbox://flow-qual/alice/inbox",
                        "check_budget": 2,
                        "target_project_id": "ops-core",
                        "target_operation_id": "ops.reply.poll",
                        "target_args": {"thread_id": "th-a"},
                        "now_utc": _format_utc(t0_utc),
                    },
                ),
            )
            err_wb, res_wb = srv.call_tool(
                alice_rotated_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.watch",
                    digests["flow-runtime:flow.watch"],
                    {
                        "action": "register",
                        "scheduler_authority_handle": "admitted-scheduler",
                        "expiry": exp_iso,
                        "destination": "mailbox://flow-qual/alice/alerts",
                        "check_budget": 2,
                        "target_project_id": "ops-core",
                        "target_operation_id": "ops.reply.poll",
                        "target_args": {"thread_id": "th-b"},
                        "now_utc": _format_utc(t0_utc),
                    },
                ),
            )
            assert not err_wa and not err_wb
            watch_a_id = res_wa["result"]["watch_id"]
            watch_b_id = res_wb["result"]["watch_id"]
            assert watch_mgr.active_watch_count() == 2

            # Cancel Watch A -> Watch B stays active and auto-terminates cleanly on check_budget=2
            err_ca, res_ca = srv.call_tool(
                alice_rotated_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.watch",
                    digests["flow-runtime:flow.watch"],
                    {
                        "action": "cancel",
                        "scheduler_authority_handle": "admitted-scheduler",
                        "watch_id": watch_a_id,
                        "now_utc": _format_utc(t0_utc + timedelta(seconds=10)),
                    },
                ),
            )
            assert not err_ca and res_ca["result"]["state"] == "cancelled"
            assert watch_mgr.active_watch_count() == 1

            # Tick Watch B twice (budget=2, unmatched) -> auto-terminates on check_budget_exhausted
            err_tb1, res_tb1 = srv.call_tool(
                alice_rotated_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.watch",
                    digests["flow-runtime:flow.watch"],
                    {
                        "action": "tick",
                        "scheduler_authority_handle": "admitted-scheduler",
                        "watch_id": watch_b_id,
                        "now_utc": _format_utc(t0_utc + timedelta(seconds=20)),
                    },
                ),
            )
            err_tb2, res_tb2 = srv.call_tool(
                alice_rotated_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.watch",
                    digests["flow-runtime:flow.watch"],
                    {
                        "action": "tick",
                        "scheduler_authority_handle": "admitted-scheduler",
                        "watch_id": watch_b_id,
                        "now_utc": _format_utc(t0_utc + timedelta(seconds=30)),
                    },
                ),
            )
            assert not err_tb1 and res_tb1["result"]["state"] == "active" and res_tb1["result"]["checks_used"] == 1
            assert (
                not err_tb2
                and res_tb2["result"]["state"] == "terminated_budget_exhausted"
                and res_tb2["result"]["checks_used"] == 2
            )

            # 4) Separate Watch C auto-terminates cleanly on expiry with 0 extra checks
            err_wc, res_wc = srv.call_tool(
                alice_rotated_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.watch",
                    digests["flow-runtime:flow.watch"],
                    {
                        "action": "register",
                        "scheduler_authority_handle": "admitted-scheduler",
                        "expiry": exp_iso,
                        "destination": "mailbox://flow-qual/alice/inbox",
                        "check_budget": 5,
                        "target_project_id": "ops-core",
                        "target_operation_id": "ops.reply.poll",
                        "target_args": {"thread_id": "th-exp"},
                        "now_utc": _format_utc(t0_utc),
                    },
                ),
            )
            assert not err_wc
            watch_c_id = res_wc["result"]["watch_id"]
            polls_before_exp = ops_adapter.reply_poll_calls
            err_tc, res_tc = srv.call_tool(
                alice_rotated_token,
                "custodium.execute",
                _cap_req(
                    "flow-runtime",
                    "flow.watch",
                    digests["flow-runtime:flow.watch"],
                    {
                        "action": "tick",
                        "scheduler_authority_handle": "admitted-scheduler",
                        "watch_id": watch_c_id,
                        "now_utc": after_exp_iso,
                    },
                ),
            )
            assert not err_tc and res_tc["result"]["state"] == "terminated_expired"
            assert ops_adapter.reply_poll_calls == polls_before_exp
            assert watch_mgr.active_watch_count() == 0

            flow01_4 = {
                "criterion": "FLOW-01-4",
                "verdict": "PASS",
                "suggestion_scheduled": res_sug["result"]["scheduled"],
                "suggestion_active_watches": res_sug["result"]["active_watches"],
                "unauth_register_code": res_noauth["error"]["code"],
                "watch_a_id": watch_a_id,
                "watch_a_state_after_cancel": res_ca["result"]["state"],
                "watch_b_id": watch_b_id,
                "watch_b_state_after_cancel_a_and_tick1": res_tb1["result"]["state"],
                "watch_b_final_state": res_tb2["result"]["state"],
                "watch_b_checks_used": res_tb2["result"]["checks_used"],
                "watch_c_id": watch_c_id,
                "watch_c_final_state": res_tc["result"]["state"],
                "final_active_watches": watch_mgr.active_watch_count(),
                "duplicate_scheduler_created": False,
            }
            if valid_sched_auth.binding_digest is not None:
                flow01_4["scheduler_binding_id"] = valid_sched_auth.binding_id
                flow01_4["scheduler_binding_digest"] = valid_sched_auth.binding_digest
                flow01_4["scheduler_owner_roles"] = list(valid_sched_auth.owner_roles)
                flow01_4["scheduler_provenance_documents"] = len(valid_sched_auth.provenance_digests)

            report: dict[str, Any] = {
                "schema": FLOW_QUAL_RECEIPT_SCHEMA,
                "capability": "FLOW-01",
                "profile": PROFILE,
                "version": __version__,
                "generated_at": now(),
                "source_class": "local_served_mcp_qualification",
                "overall_verdict": "PASS",
                "passed_count": 4,
                "total_criteria": 4,
                "served_mcp": {
                    "health_status": health_resp.json()["status"],
                    "unauthenticated_status": unauth_resp.status_code,
                    "forged_bearer_status": forged_resp.status_code,
                    "tools": tools_list,
                },
                "criteria": {
                    "flow01_1": flow01_1,
                    "flow01_2": flow01_2,
                    "flow01_3": flow01_3,
                    "flow01_4": flow01_4,
                },
                "honest_boundaries": {
                    "live_muneral_api_research_task_mutation": NOT_MEASURED,
                    "live_muneral_reason": (
                        "Local qualification links the existing native Muneral work-item pointer "
                        "read-only without calling live api.muneral.com or mutating tasks."
                    ),
                    "live_production_scheduler_daemon_dispatch": NOT_MEASURED,
                    "live_scheduler_reason": (
                        "Watch ticks are driven by explicit verified SchedulerAuthority ticks in local "
                        "qualification; production Scheduler service wiring is excluded."
                    ),
                    "external_vendor_connectors": NOT_MEASURED,
                    "external_vendor_reason": (
                        "Zero external credentials required; deterministic local typed operations "
                        "and AuthArcanaAuthPort are used."
                    ),
                    "secrets_present": False,
                },
            }
            report["report_digest"] = digest(report)
            _assert_no_secret_leak(report, forbidden_secrets)
            store.close()
            cat.db.close()
            return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m custodium.flow01",
        description="Run FLOW-01 (resolver, bounded composite, lifecycle/revocation, bounded watches) qualification.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional path to write the JSON qualification receipt (0644).",
    )
    parser.add_argument(
        "--scheduler-binding",
        type=Path,
        default=None,
        help="Optional path to an authoritative SchedulerAuthority binding JSON record.",
    )
    args = parser.parse_args(argv)
    report = run_flow01_qualification(scheduler_binding_path=args.scheduler_binding)
    rendered = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    if args.out is not None:
        out_path = args.out.resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
        tmp_path.write_text(rendered, encoding="utf-8")
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, out_path)
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
