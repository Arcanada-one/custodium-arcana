"""Wave 6 Causal Audit Receipts, Replay Metadata & Intermediate-Step Completeness (#91 arXiv:2612.29395v1 + #93 arXiv:2612.31144v1).

Implements:
- Theorem 13 (immutable raw tool-invocation/output receipts distinct from caller summaries,
  hash-chained for tamper-evident auditor verification without storing raw secrets).
- Theorem 14 / Corollary 15(a) (contract & sandbox replay metadata: counterfactual replay
  is allowed ONLY for read-only or dry-run invocations; write ops are fail-closed non-replayable).

Pure Python standard library only. Standalone Wave 6 module (zero prod runtime changes until co-ACK).
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping

SCHEMA_VERSION = "custodium.causal-receipt/1"
VALID_STATUSES = frozenset({"succeeded", "failed", "denied"})
VALID_RISK_CLASSES = frozenset({"read", "write_reversible", "write_irreversible"})
VALID_STEP_KINDS = frozenset({"tool_call", "final_output"})
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_META_FRAGMENTS = ("secret", "token", "password", "authorization", "api_key", "cookie")


def _canon_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _validate_non_empty(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _validate_metadata(meta: Mapping[str, Any] | None) -> dict[str, Any]:
    if meta is None:
        return {}
    if not isinstance(meta, Mapping):
        raise ValueError("metadata must be a mapping")
    cleaned: dict[str, Any] = {}
    for k, v in sorted(meta.items()):
        if not isinstance(k, str) or not k.strip():
            raise ValueError(f"invalid metadata key {k!r}")
        low = k.casefold()
        if any(frag in low for frag in _FORBIDDEN_META_FRAGMENTS):
            raise ValueError(f"forbidden secret-like metadata key {k!r}")
        cleaned[k] = v
    return cleaned


@dataclass(frozen=True)
class ReplayDescriptor:
    """Contract & counterfactual sandbox replay descriptor (Theorem 14 / Corollary 15(a))."""

    operation_id: str
    operation_version: str
    contract_digest: str
    catalog_revision: str
    policy_sha256: str
    adapter_kind: str
    risk_class: str
    dry_run: bool
    sandbox_replayable: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation_id": self.operation_id,
            "operation_version": self.operation_version,
            "contract_digest": self.contract_digest,
            "catalog_revision": self.catalog_revision,
            "policy_sha256": self.policy_sha256,
            "adapter_kind": self.adapter_kind,
            "risk_class": self.risk_class,
            "dry_run": self.dry_run,
            "sandbox_replayable": self.sandbox_replayable,
        }


@dataclass(frozen=True)
class RawInvocationReceipt:
    """Immutable hash-chained raw execution receipt (Theorem 13)."""

    schema_version: str
    seq: int
    invocation_id: str
    request_id: str
    actor_id: str
    status: str
    http_status: int | None
    raw_input_sha256: str
    raw_output_sha256: str
    caller_summary_sha256: str | None
    step_kind: str
    run_id: str | None
    replay: ReplayDescriptor
    metadata: dict[str, Any]
    prev_receipt_sha256: str
    receipt_sha256: str

    def payload_for_hash(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "seq": self.seq,
            "invocation_id": self.invocation_id,
            "request_id": self.request_id,
            "actor_id": self.actor_id,
            "status": self.status,
            "http_status": self.http_status,
            "raw_input_sha256": self.raw_input_sha256,
            "raw_output_sha256": self.raw_output_sha256,
            "caller_summary_sha256": self.caller_summary_sha256,
            "step_kind": self.step_kind,
            "run_id": self.run_id,
            "replay": self.replay.to_dict(),
            "metadata": self.metadata,
            "prev_receipt_sha256": self.prev_receipt_sha256,
        }

    def to_dict(self) -> dict[str, Any]:
        doc = self.payload_for_hash()
        doc["receipt_sha256"] = self.receipt_sha256
        return doc


class CausalAuditLedger:
    """Append-only hash-chained ledger of raw execution receipts and replay descriptors."""

    def __init__(self) -> None:
        self._entries: list[RawInvocationReceipt] = []

    @property
    def entries(self) -> tuple[RawInvocationReceipt, ...]:
        return tuple(self._entries)

    def record(
        self,
        *,
        invocation_id: str,
        request_id: str,
        actor_id: str,
        operation_id: str,
        operation_version: str,
        contract_digest: str,
        catalog_revision: str,
        policy_sha256: str,
        adapter_kind: str,
        risk_class: str,
        status: str,
        raw_input: Any,
        raw_output: Any,
        http_status: int | None = None,
        caller_summary: str | None = None,
        dry_run: bool = False,
        step_kind: str = "tool_call",
        run_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> RawInvocationReceipt:
        inv_id = _validate_non_empty("invocation_id", invocation_id)
        req_id = _validate_non_empty("request_id", request_id)
        act_id = _validate_non_empty("actor_id", actor_id)
        op_id = _validate_non_empty("operation_id", operation_id)
        op_ver = _validate_non_empty("operation_version", operation_version)
        cat_rev = _validate_non_empty("catalog_revision", catalog_revision)
        adp_kind = _validate_non_empty("adapter_kind", adapter_kind)

        if not isinstance(contract_digest, str) or not _DIGEST_RE.fullmatch(contract_digest):
            raise ValueError(f"invalid contract_digest {contract_digest!r}")
        if not isinstance(policy_sha256, str) or not _HEX64_RE.fullmatch(policy_sha256):
            raise ValueError(f"invalid policy_sha256 {policy_sha256!r}")
        if status not in VALID_STATUSES:
            raise ValueError(f"invalid status {status!r}")
        if risk_class not in VALID_RISK_CLASSES:
            raise ValueError(f"invalid risk_class {risk_class!r}")
        if step_kind not in VALID_STEP_KINDS:
            raise ValueError(f"invalid step_kind {step_kind!r}")
        clean_run_id = _validate_non_empty("run_id", run_id) if run_id is not None else None
        if http_status is not None and (
            not isinstance(http_status, int) or isinstance(http_status, bool) or not (100 <= http_status <= 599)
        ):
            raise ValueError(f"invalid http_status {http_status!r}")

        clean_meta = _validate_metadata(metadata)
        replayable = (risk_class == "read") or bool(dry_run)
        replay = ReplayDescriptor(
            operation_id=op_id,
            operation_version=op_ver,
            contract_digest=contract_digest,
            catalog_revision=cat_rev,
            policy_sha256=policy_sha256,
            adapter_kind=adp_kind,
            risk_class=risk_class,
            dry_run=bool(dry_run),
            sandbox_replayable=replayable,
        )

        prev_hash = self._entries[-1].receipt_sha256 if self._entries else "genesis"
        seq = len(self._entries) + 1
        summary_sha = _canon_sha256(caller_summary) if caller_summary is not None else None
        raw_in_sha = _canon_sha256(raw_input)
        raw_out_sha = _canon_sha256(raw_output)

        temp = RawInvocationReceipt(
            schema_version=SCHEMA_VERSION,
            seq=seq,
            invocation_id=inv_id,
            request_id=req_id,
            actor_id=act_id,
            status=status,
            http_status=http_status,
            raw_input_sha256=raw_in_sha,
            raw_output_sha256=raw_out_sha,
            caller_summary_sha256=summary_sha,
            step_kind=step_kind,
            run_id=clean_run_id,
            replay=replay,
            metadata=clean_meta,
            prev_receipt_sha256=prev_hash,
            receipt_sha256="",
        )
        computed = _canon_sha256(temp.payload_for_hash())
        receipt = RawInvocationReceipt(
            schema_version=temp.schema_version,
            seq=temp.seq,
            invocation_id=temp.invocation_id,
            request_id=temp.request_id,
            actor_id=temp.actor_id,
            status=temp.status,
            http_status=temp.http_status,
            raw_input_sha256=temp.raw_input_sha256,
            raw_output_sha256=temp.raw_output_sha256,
            caller_summary_sha256=temp.caller_summary_sha256,
            step_kind=temp.step_kind,
            run_id=temp.run_id,
            replay=temp.replay,
            metadata=temp.metadata,
            prev_receipt_sha256=temp.prev_receipt_sha256,
            receipt_sha256=computed,
        )
        self._entries.append(receipt)
        return receipt

    def verify_chain(self) -> bool:
        expected_prev = "genesis"
        for idx, entry in enumerate(self._entries, 1):
            if entry.seq != idx:
                return False
            if entry.prev_receipt_sha256 != expected_prev:
                return False
            if _canon_sha256(entry.payload_for_hash()) != entry.receipt_sha256:
                return False
            expected_prev = entry.receipt_sha256
        return True

    def verify_intermediate_steps(self, run_id: str) -> bool:
        """Fail-closed #93 Certified Taps check: a run with a final_output MUST have >= 1 prior tool_call receipt."""
        target = _validate_non_empty("run_id", run_id)
        seen_tool_call = False
        seen_final = False
        for entry in self._entries:
            if entry.run_id != target:
                continue
            if entry.step_kind == "tool_call":
                seen_tool_call = True
            elif entry.step_kind == "final_output":
                if not seen_tool_call:
                    return False
                seen_final = True
        return seen_tool_call and seen_final

    def export_auditor_bundle(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "count": len(self._entries),
            "chain_valid": self.verify_chain(),
            "head_receipt_sha256": self._entries[-1].receipt_sha256 if self._entries else "genesis",
            "receipts": [e.to_dict() for e in self._entries],
        }
