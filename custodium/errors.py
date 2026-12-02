"""Stable denial and failure codes returned by the three tools."""

from __future__ import annotations

from typing import Any

AUTHZ_DENIED = "AUTHZ_DENIED"
NOT_FOUND = "NOT_FOUND"  # also returned for hidden objects: hidden == nonexistent
ARGUMENTS_REQUIRED = "ARGUMENTS_REQUIRED"
INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
PROGRAM_REQUIRED = "PROGRAM_REQUIRED"
STALE_CONTRACT = "STALE_CONTRACT"
INCOMPATIBLE_OPERATION = "INCOMPATIBLE_OPERATION"
OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"
IDEMPOTENCY_CONFLICT = "IDEMPOTENCY_CONFLICT"
UNAVAILABLE = "UNAVAILABLE"
PROGRAM_FAILED = "PROGRAM_FAILED"
BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
UPSTREAM_ERROR = "UPSTREAM_ERROR"
INVALID_REQUEST = "INVALID_REQUEST"
INVOCATION_CLAIMED = "INVOCATION_CLAIMED"  # another call holds or changed this invocation


class CustodiumError(Exception):
    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            out["details"] = self.details
        return out


class OutcomeUnknown(Exception):
    """Raised by an adapter when a request may have reached the target but no answer arrived."""
