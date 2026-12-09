"""EVOLVE-01 bounded evolution mechanism and 4/4 C137 qualification harness.

Covers all four frozen C137 acceptance criteria for package EVOLVE-01 without
requiring external credentials or creating a duplicate scheduler:

1. EVOLVE-01-1 (Bounded runner under an existing admitted owner job):
   ``BoundedEvolutionRunner`` is invoked synchronously by an existing owner tick
   (``scheduler_mode="external_owner_tick"``, zero background threads/daemons/cron),
   enforcing finite cadence, allowed scope, cumulative budget (``max_runs``,
   ``max_cost_usd``, ``max_wall_ms``), atomic durable checkpointing with digest
   verification, and canonical run receipts.
2. EVOLVE-01-2 (Complete evidence loop and unadmitted-candidate refusal):
   Observed OBS-01 failure/gap -> explicit hypothesis -> provenance -> candidate
   -> focused checks (including recording failed attempts before retry) ->
   immutable LIB-02 Git import admission. Proves draft/unadmitted candidates
   cannot be described or executed via the gateway (``NOT_FOUND`` /
   ``AUTHZ_DENIED`` with zero adapter calls), while the admitted immutable
   revision executes cleanly across varied parameters and over served 3-tool MCP.
3. EVOLVE-01-3 (Fixed paired workload assessment and full cost accounting):
   Pre-enrolls a fixed workload with independent dataset oracle, ABBA
   counterbalance schedule, quality/authority/coverage checks, and full cost
   accounting (development, failed candidates, retries, and execution). Enforces
   explicit ``no_promotion`` whenever sample size, task-family diversity, or
   objective/amortized gain is insufficient (never invents gains).
4. EVOLVE-01-4 (Explicit decision receipt and LIB-02 archival/recovery control):
   Emits digested ``retain`` / ``promote`` / ``rollback`` / ``no_promotion``
   decision receipts with exact evidence digests and LIB-02 archival/recovery
   constraints. Verifies both an honest ``no_promotion`` outcome and a full
   ``rollback`` / archive / unauthorized-refusal / stale-conflict-refusal /
   authorized-restore control via ``Catalog.apply_program_lifecycle_event`` and
   ``Catalog.program_lifecycle`` under ``LifecycleAuthority``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import socket
import statistics
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any, Callable

import httpx
import uvicorn

from . import PROFILE, TOOL_NAMES, __version__, library_import, schemas
from .adapters import FixtureAdapter
from .auth_arcana_port import AuthArcanaAuthPort
from .bootstrap import fixtures_dir
from .catalog import LIFECYCLE_MANAGE_SCOPE, Catalog, LifecycleAuthority, now
from .errors import AUTHZ_DENIED, INVALID_REQUEST, NOT_FOUND, STALE_CONTRACT, CustodiumError
from .gateway import Gateway
from .library_import import import_package
from .obs_export import (
    CentralIngestStore,
    ExportBudgets,
    canonical_json,
    capture_export_spool,
    sha256_text,
    verify_exact_ack,
)
from .ports import Actor, Adapter, CallContext, FilePolicy, MemorySecrets
from .runtime import Limits, run_program
from .server import create_app

EVOLVE_CHECKPOINT_SCHEMA = "custodium.evolve01-checkpoint/1"
EVOLVE_RUN_RECEIPT_SCHEMA = "custodium.evolve01-run-receipt/1"
EVOLVE_HYPOTHESIS_SCHEMA = "custodium.evolve01-hypothesis/1"
EVOLVE_ASSESSMENT_SCHEMA = "custodium.evolve01-paired-assessment/1"
EVOLVE_DECISION_SCHEMA = "custodium.evolve01-decision-receipt/1"
EVOLVE_QUALIFICATION_SCHEMA = "custodium.evolve01-qualification/1"
EVOLVE_REAL_OWNER_TICK_SCHEMA = "custodium.evolve01-real-owner-tick/1"

ADMITTED_SCHEDULER_MODE = "external_owner_tick"
CLOCK_MODE_REAL_UTC = "real_utc_wall_clock"
CLOCK_MODE_INJECTED = "injected_test_clock"
VALID_DECISIONS = ("retain", "promote", "rollback", "no_promotion")
MAX_CADENCE_SECONDS = 7 * 24 * 3600
NOT_MEASURED = "NOT_MEASURED"
NOT_CLAIMED = "NOT_CLAIMED"

CANDIDATE_PROGRAM_ID = "items.state_summary"
CANDIDATE_REVISION_V1 = "1"
CANDIDATE_REVISION_V2 = "2"
INCUMBENT_PROGRAM_ID = "items.titles"
INCUMBENT_REVISION = "1"
DEFAULT_OWNER = "arcanada-custodium-evolve01"

CANDIDATE_V1_JS = """\
// Synthetic, secret-free pure-step/1 program for EVOLVE-01 qualification.
function step(input, state) {
  var size = input.page_size || 50;
  if (state.round === 0) {
    return plan({ titles: [], seen: [] }, input, size, null);
  }
  var memo = state.memo;
  var page = state.results[0];
  for (var i = 0; i < page.items.length && memo.titles.length < input.limit; i++) {
    memo.titles.push(page.items[i].title);
  }
  var next = page.next_cursor;
  if (next === null || memo.titles.length >= input.limit) {
    return {
      result: {
        project_id: input.project_id,
        state: input.state,
        count: memo.titles.length,
        titles: memo.titles,
        complete: next === null,
        continuation: next
      }
    };
  }
  if (memo.seen.indexOf(next) >= 0) {
    throw new Error("upstream repeated a cursor");
  }
  memo.seen.push(next);
  return plan(memo, input, size, next);
}
function plan(memo, input, size, cursor) {
  var args = { state: input.state, limit: Math.min(size, input.limit - memo.titles.length) };
  if (cursor !== null) args.cursor = cursor;
  return { calls: [{ interface: "items.list/1", project_id: input.project_id, args: args }], memo: memo };
}
"""

CANDIDATE_V2_REGRESSION_JS = """\
// Synthetic candidate revision 2 that drops the final item to exercise rollback control.
function step(input, state) {
  var size = input.page_size || 50;
  if (state.round === 0) {
    var args = { state: input.state, limit: Math.min(size, input.limit) };
    return { calls: [{ interface: "items.list/1", project_id: input.project_id, args: args }], memo: {} };
  }
  var page = state.results[0];
  var titles = [];
  for (var i = 0; i < page.items.length && titles.length < Math.max(0, input.limit - 1); i++) {
    titles.push(page.items[i].title);
  }
  return {
    result: {
      project_id: input.project_id,
      state: input.state,
      count: titles.length,
      titles: titles,
      complete: false,
      continuation: page.next_cursor
    }
  };
}
"""

CANDIDATE_DEFECTIVE_DRAFT_JS = """\
// Deliberately defective draft candidate caught by focused checks before admission.
function step(input, state) {
  return { result: { project_id: input.project_id } };
}
"""

CANDIDATE_INPUT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "project_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "state": {"enum": ["open", "closed"]},
        "limit": {"type": "integer", "minimum": 1, "maximum": 200},
        "page_size": {"type": "integer", "minimum": 1, "maximum": 100},
    },
    "required": ["project_id", "state", "limit"],
}

CANDIDATE_OUTPUT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "project_id": {"type": "string"},
        "state": {"enum": ["open", "closed"]},
        "count": {"type": "integer", "minimum": 0},
        "titles": {"type": "array", "items": {"type": "string"}},
        "complete": {"type": "boolean"},
        "continuation": {"type": ["string", "null"]},
    },
    "required": ["project_id", "state", "count", "titles", "complete", "continuation"],
}


def _digest_obj(obj: Any) -> str:
    return "sha256:" + sha256_text(canonical_json(obj))


def _utc_iso_from_epoch(epoch_s: float) -> str:
    return datetime.fromtimestamp(epoch_s, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _file_sha256(path: Path) -> str | None:
    if not path.exists():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _normalize_catalog_owner(owner_role: str) -> str:
    slug = re.sub(r"[^a-z0-9._/-]+", "-", owner_role.strip().lower()).strip("._/-")
    if not slug or not slug[0].isalnum():
        return DEFAULT_OWNER
    return slug[:128]


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".evolve01-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _summarize_latencies(samples_ms: list[float]) -> dict[str, Any]:
    if not samples_ms:
        return {"n": 0, "mean_ms": None, "p50_ms": None, "p95_ms": None, "min_ms": None, "max_ms": None, "total_ms": 0.0}
    ordered = sorted(samples_ms)
    p95_idx = min(len(ordered) - 1, int(len(ordered) * 0.95))
    return {
        "n": len(ordered),
        "mean_ms": round(statistics.mean(ordered), 3),
        "p50_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(ordered[p95_idx], 3),
        "min_ms": round(ordered[0], 3),
        "max_ms": round(ordered[-1], 3),
        "total_ms": round(sum(ordered), 3),
    }


def _counterbalance_schedule(n_cases: int) -> tuple[str, ...]:
    order: list[str] = []
    for idx in range(n_cases):
        if idx % 2 == 0:
            order.extend(("baseline", "candidate"))
        else:
            order.extend(("candidate", "baseline"))
    return tuple(order)


# ==================================================================== EVOLVE-01-1
@dataclass(frozen=True)
class CumulativeBudget:
    """Finite cumulative limits enforced across ticks of an owner job."""

    max_runs: int
    max_cost_usd: float
    max_wall_ms: float

    def validate(self) -> None:
        if type(self.max_runs) is not int or self.max_runs < 1:
            raise ValueError("max_runs must be a positive integer")
        if not isinstance(self.max_cost_usd, (int, float)) or isinstance(self.max_cost_usd, bool):
            raise ValueError("max_cost_usd must be a finite positive number")
        if not math.isfinite(self.max_cost_usd) or self.max_cost_usd <= 0:
            raise ValueError("max_cost_usd must be finite and > 0")
        if not isinstance(self.max_wall_ms, (int, float)) or isinstance(self.max_wall_ms, bool):
            raise ValueError("max_wall_ms must be a finite positive number")
        if not math.isfinite(self.max_wall_ms) or self.max_wall_ms <= 0:
            raise ValueError("max_wall_ms must be finite and > 0")


@dataclass(frozen=True)
class OwnerJobSpec:
    """Declaration of an existing admitted owner job invoking bounded evolution ticks."""

    job_id: str
    owner_subject: str
    cadence_seconds: int
    allowed_scopes: tuple[str, ...]
    budget: CumulativeBudget
    scheduler_mode: str = ADMITTED_SCHEDULER_MODE

    def validate(self) -> None:
        if not isinstance(self.job_id, str) or not self.job_id.strip():
            raise ValueError("job_id must be a non-empty string")
        if not isinstance(self.owner_subject, str) or not self.owner_subject.strip():
            raise ValueError("owner_subject must be a non-empty string")
        if self.scheduler_mode != ADMITTED_SCHEDULER_MODE:
            raise ValueError(
                f"duplicate schedulers are prohibited; scheduler_mode must be {ADMITTED_SCHEDULER_MODE!r}"
            )
        if type(self.cadence_seconds) is not int or not (1 <= self.cadence_seconds <= MAX_CADENCE_SECONDS):
            raise ValueError(f"cadence_seconds must be an integer in [1, {MAX_CADENCE_SECONDS}]")
        if not self.allowed_scopes or not all(isinstance(s, str) and s.strip() for s in self.allowed_scopes):
            raise ValueError("allowed_scopes must be a non-empty tuple of non-empty scope strings")
        self.budget.validate()


def _checkpoint_body(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if k != "checkpoint_digest"}


def _sign_checkpoint(body: dict[str, Any]) -> dict[str, Any]:
    signed = dict(body)
    signed["checkpoint_digest"] = _digest_obj(body)
    return signed


def load_or_init_checkpoint(path: Path, spec: OwnerJobSpec) -> dict[str, Any]:
    """Load an existing durable checkpoint (verifying digest and owner binding) or initialize one."""
    spec.validate()
    if not path.exists():
        body = {
            "schema": EVOLVE_CHECKPOINT_SCHEMA,
            "job_id": spec.job_id,
            "owner_subject": spec.owner_subject,
            "scheduler_mode": spec.scheduler_mode,
            "duplicate_scheduler_created": False,
            "cadence_seconds": spec.cadence_seconds,
            "allowed_scopes": list(spec.allowed_scopes),
            "budget": asdict(spec.budget),
            "runs_attempted": 0,
            "runs_completed": 0,
            "cumulative_cost_usd": 0.0,
            "cumulative_wall_ms": 0.0,
            "last_obs_seq": 0,
            "last_run_id": None,
            "last_run_epoch_s": None,
            "last_decision": None,
            "history_digests": [],
            "updated_at": now(),
        }
        return _sign_checkpoint(body)
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema") != EVOLVE_CHECKPOINT_SCHEMA:
        raise ValueError("checkpoint schema mismatch")
    expected_digest = _digest_obj(_checkpoint_body(raw))
    if raw.get("checkpoint_digest") != expected_digest:
        raise ValueError("checkpoint digest verification failed (possible tampering or corruption)")
    if raw.get("job_id") != spec.job_id or raw.get("owner_subject") != spec.owner_subject:
        raise ValueError("checkpoint job_id/owner_subject does not match OwnerJobSpec")
    return raw


class BoundedEvolutionRunner:
    """Synchronous bounded evolution tick runner invoked by an existing admitted owner job.

    Never starts background threads, timers, cron jobs, or loops. Every tick checks
    scope, cumulative budget, and finite cadence against the durable checkpoint before
    running any evolution step, then persists the updated checkpoint atomically.
    """

    def __init__(self, spec: OwnerJobSpec, checkpoint_path: str | Path) -> None:
        spec.validate()
        self.spec = spec
        self.checkpoint_path = Path(checkpoint_path)

    def load_checkpoint(self) -> dict[str, Any]:
        return load_or_init_checkpoint(self.checkpoint_path, self.spec)

    def run_tick(
        self,
        *,
        target_scope: str,
        work_fn: Callable[[dict[str, Any]], dict[str, Any]],
        now_epoch_s: float | None = None,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        """Execute at most one bounded evolution tick and emit a digested run receipt."""
        self.spec.validate()
        checkpoint = self.load_checkpoint()
        injected_clock_used = now_epoch_s is not None
        clock_mode = CLOCK_MODE_INJECTED if injected_clock_used else CLOCK_MODE_REAL_UTC
        if injected_clock_used:
            tick_epoch = float(now_epoch_s)
            tick_utc = _utc_iso_from_epoch(tick_epoch)
        else:
            now_utc = datetime.now(timezone.utc)
            tick_epoch = float(time.time())
            tick_utc = now_utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        rid = run_id or f"evolve-run-{uuid.uuid4().hex[:12]}"
        started_at = now()

        def _make_receipt(
            *,
            status: str,
            reason: str,
            wall_ms: float,
            cost_usd: float,
            decision: str | None,
            payload: dict[str, Any] | None,
            cp: dict[str, Any],
        ) -> dict[str, Any]:
            body = {
                "schema": EVOLVE_RUN_RECEIPT_SCHEMA,
                "run_id": rid,
                "started_at": started_at,
                "finished_at": now(),
                "tick_epoch_s": round(tick_epoch, 6),
                "tick_utc": tick_utc,
                "clock_mode": clock_mode,
                "injected_clock_used": injected_clock_used,
                "job_id": self.spec.job_id,
                "owner_subject": self.spec.owner_subject,
                "scheduler_mode": self.spec.scheduler_mode,
                "duplicate_scheduler_created": False,
                "cadence_seconds": self.spec.cadence_seconds,
                "target_scope": target_scope,
                "allowed_scopes": list(self.spec.allowed_scopes),
                "status": status,
                "reason": reason,
                "decision": decision,
                "tick_wall_ms": round(wall_ms, 3),
                "tick_cost_usd": round(cost_usd, 6),
                "cumulative_after": {
                    "runs_attempted": cp["runs_attempted"],
                    "runs_completed": cp["runs_completed"],
                    "cumulative_cost_usd": round(cp["cumulative_cost_usd"], 6),
                    "cumulative_wall_ms": round(cp["cumulative_wall_ms"], 3),
                    "last_obs_seq": cp["last_obs_seq"],
                },
                "budget": asdict(self.spec.budget),
                "checkpoint_path": str(self.checkpoint_path),
                "checkpoint_sha256": _file_sha256(self.checkpoint_path),
                "checkpoint_digest": cp["checkpoint_digest"],
                "work_summary": payload,
            }
            return {**body, "receipt_digest": _digest_obj(body)}

        if target_scope not in self.spec.allowed_scopes:
            return _make_receipt(
                status="refused_out_of_scope",
                reason=f"scope {target_scope!r} is outside allowed_scopes",
                wall_ms=0.0,
                cost_usd=0.0,
                decision=None,
                payload=None,
                cp=checkpoint,
            )

        if checkpoint["runs_attempted"] >= self.spec.budget.max_runs:
            return _make_receipt(
                status="stopped_budget_exhausted",
                reason="cumulative max_runs budget exhausted",
                wall_ms=0.0,
                cost_usd=0.0,
                decision=None,
                payload={"exhausted_dimension": "max_runs"},
                cp=checkpoint,
            )
        if checkpoint["cumulative_cost_usd"] >= self.spec.budget.max_cost_usd:
            return _make_receipt(
                status="stopped_budget_exhausted",
                reason="cumulative max_cost_usd budget exhausted",
                wall_ms=0.0,
                cost_usd=0.0,
                decision=None,
                payload={"exhausted_dimension": "max_cost_usd"},
                cp=checkpoint,
            )
        if checkpoint["cumulative_wall_ms"] >= self.spec.budget.max_wall_ms:
            return _make_receipt(
                status="stopped_budget_exhausted",
                reason="cumulative max_wall_ms budget exhausted",
                wall_ms=0.0,
                cost_usd=0.0,
                decision=None,
                payload={"exhausted_dimension": "max_wall_ms"},
                cp=checkpoint,
            )

        last_epoch = checkpoint["last_run_epoch_s"]
        if last_epoch is not None:
            elapsed_s = tick_epoch - float(last_epoch)
            if elapsed_s < self.spec.cadence_seconds:
                return _make_receipt(
                    status="skipped_cadence",
                    reason="minimum cadence window has not elapsed since previous tick",
                    wall_ms=0.0,
                    cost_usd=0.0,
                    decision=None,
                    payload={"seconds_since_last_run": round(elapsed_s, 3)},
                    cp=checkpoint,
                )

        t0 = time.perf_counter()
        result = work_fn(dict(checkpoint))
        measured_wall_ms = (time.perf_counter() - t0) * 1000.0
        extra_wall_ms = float(result.get("reported_wall_ms", 0.0))
        wall_ms = max(measured_wall_ms, extra_wall_ms)
        cost_usd = float(result.get("cost_usd", 0.0))
        if not math.isfinite(cost_usd) or cost_usd < 0.0:
            raise ValueError("work_fn returned invalid cost_usd")
        obs_seq_end = int(result.get("obs_seq_end", checkpoint["last_obs_seq"]))
        if obs_seq_end < checkpoint["last_obs_seq"]:
            raise ValueError("obs_seq_end cannot move backwards")
        decision = result.get("decision")
        if decision is not None and decision not in VALID_DECISIONS:
            raise ValueError(f"invalid decision {decision!r}")

        new_body = _checkpoint_body(checkpoint)
        new_body["runs_attempted"] = int(checkpoint["runs_attempted"]) + 1
        new_body["runs_completed"] = int(checkpoint["runs_completed"]) + 1
        new_body["cumulative_cost_usd"] = round(float(checkpoint["cumulative_cost_usd"]) + cost_usd, 6)
        new_body["cumulative_wall_ms"] = round(float(checkpoint["cumulative_wall_ms"]) + wall_ms, 3)
        new_body["last_obs_seq"] = obs_seq_end
        new_body["last_run_id"] = rid
        new_body["last_run_epoch_s"] = tick_epoch
        new_body["last_decision"] = decision
        new_body["updated_at"] = now()

        tick_digest = _digest_obj(
            {
                "run_id": rid,
                "job_id": self.spec.job_id,
                "target_scope": target_scope,
                "decision": decision,
                "tick_wall_ms": round(wall_ms, 3),
                "tick_cost_usd": round(cost_usd, 6),
                "obs_seq_end": obs_seq_end,
                "work_summary": result.get("summary"),
            }
        )
        new_body["history_digests"] = [*list(checkpoint["history_digests"]), tick_digest]
        final_cp = _sign_checkpoint(new_body)
        _atomic_write_json(self.checkpoint_path, final_cp)
        receipt = _make_receipt(
            status="completed",
            reason="bounded owner tick completed within cadence, scope and cumulative budget",
            wall_ms=wall_ms,
            cost_usd=cost_usd,
            decision=decision,
            payload=result.get("summary"),
            cp=final_cp,
        )
        receipt["tick_digest"] = tick_digest
        receipt["receipt_digest"] = _digest_obj({k: v for k, v in receipt.items() if k != "receipt_digest"})
        return receipt


# ==================================================================== EVOLVE-01-2 helpers
class CountingAdapter(Adapter):
    """Wraps an Adapter and counts dispatches to prove zero calls on refused paths."""

    def __init__(self, inner: Adapter) -> None:
        self.inner = inner
        self.calls = 0

    def invoke(self, op: dict, args: dict, ctx: CallContext) -> Any:
        self.calls += 1
        return self.inner.invoke(op, args, ctx)

    def reconcile(self, op: dict, args: dict, ctx: CallContext) -> Any:
        return self.inner.reconcile(op, args, ctx)


def _git_cmd(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "evolve01-harness",
        "GIT_AUTHOR_EMAIL": "evolve01@example.invalid",
        "GIT_COMMITTER_NAME": "evolve01-harness",
        "GIT_COMMITTER_EMAIL": "evolve01@example.invalid",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    proc = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)
    return proc.stdout.decode("utf-8").strip()


class EphemeralLibraryRepo:
    """Isolated throwaway Git repository storing custodium.library-package/1 revisions."""

    def __init__(self, root: Path) -> None:
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        _git_cmd(root, "init", "-q")
        schema_bytes = resources.files("custodium").joinpath("library/package-v1.schema.json").read_bytes()
        (root / "schemas/library-package").mkdir(parents=True, exist_ok=True)
        (root / library_import.PACKAGE_SCHEMA_PATH).write_bytes(schema_bytes)

    def commit_package(self, package_path: str, record: dict[str, Any], files: dict[str, bytes]) -> str:
        pkg_dir = self.root / package_path
        if pkg_dir.exists():
            _git_cmd(self.root, "rm", "-r", "-q", package_path)
        pkg_dir.mkdir(parents=True, exist_ok=True)
        for rel, data in files.items():
            (pkg_dir / rel).parent.mkdir(parents=True, exist_ok=True)
            (pkg_dir / rel).write_bytes(data)
        (pkg_dir / "manifest.json").write_bytes((json.dumps(record, indent=2) + "\n").encode("utf-8"))
        _git_cmd(self.root, "add", "-A")
        _git_cmd(self.root, "commit", "-q", "--allow-empty", "-m", f"publish {package_path}")
        return _git_cmd(self.root, "rev-parse", "HEAD")


def build_library_package(
    *,
    program_id: str,
    revision: str,
    semver: str,
    title: str,
    purpose: str,
    tags: list[str],
    use_cases: list[str],
    source_js: str,
    input_schema: dict[str, Any],
    output_schema: dict[str, Any],
    requires: list[str],
    budgets: dict[str, int],
    authoring_basis: str = "generated-reviewed",
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Construct a schema-valid custodium.library-package/1 record and byte closure."""
    files = {
        "program.js": source_js.encode("utf-8"),
        "input.schema.json": (json.dumps(input_schema, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "output.schema.json": (json.dumps(output_schema, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    }
    record = {
        "schema": "custodium.library-package/1",
        "program_id": program_id,
        "revision": revision,
        "semver": semver,
        "title": title,
        "purpose": purpose,
        "tags": tags,
        "use_cases": use_cases,
        "runtime": {"profile": "pure-step/1", "abi": "step(input,state)"},
        "entrypoint": "program.js",
        "source_closure": [
            {
                "path": rel,
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
                "media_type": "text/javascript" if rel.endswith(".js") else "application/schema+json",
            }
            for rel, data in files.items()
        ],
        "input_schema": "input.schema.json",
        "output_schema": "output.schema.json",
        "dependencies": [{"kind": "interface", "ref": iid} for iid in requires],
        "effects": {"max_risk_class": "read", "kinds": ["read"]},
        "budgets": dict(budgets),
        "provenance": {"authoring_basis": authoring_basis, "license": "MIT"},
    }
    return record, files


def run_focused_candidate_checks(
    *,
    source_js: str,
    input_schema: dict[str, Any],
    output_schema: dict[str, Any],
    limits: dict[str, int],
    dataset_pages: list[dict[str, Any]],
    sample_input: dict[str, Any],
    expected_result: dict[str, Any],
) -> dict[str, Any]:
    """Run focused pre-admission checks (schema policy, QuickJS pure-step behavior, cursor-loop guard)."""
    t0 = time.perf_counter()
    checks: dict[str, bool] = {}
    errors: list[str] = []

    try:
        schemas.admit(input_schema, "candidate input_schema")
        schemas.admit(output_schema, "candidate output_schema")
        checks["schemas_admitted"] = True
    except Exception as exc:  # noqa: BLE001
        checks["schemas_admitted"] = False
        errors.append(f"schema_policy: {exc}")

    checks["input_schema_closed_object"] = bool(
        isinstance(input_schema, dict)
        and input_schema.get("type") == "object"
        and input_schema.get("additionalProperties") is False
    )
    if not checks["input_schema_closed_object"]:
        errors.append("input_schema must be a closed object")

    lim = Limits(
        max_calls=limits["max_calls"],
        wall_time_ms=limits["wall_time_ms"],
        memory_mib=limits["memory_mib"],
        max_output_bytes=limits["max_output_bytes"],
    )

    # Positive multi-page sandbox check
    try:
        page_idx = 0

        def _dispatch(calls: list[dict[str, Any]]) -> list[Any]:
            nonlocal page_idx
            out = []
            for _ in calls:
                out.append(dataset_pages[min(page_idx, len(dataset_pages) - 1)])
                page_idx += 1
            return out

        actual = run_program(source_js, sample_input, lim, _dispatch)
        out_validator = schemas.closed_validator(output_schema)
        schema_errs = list(out_validator.iter_errors(actual))
        checks["output_schema_valid"] = len(schema_errs) == 0
        checks["positive_oracle_match"] = actual == expected_result
        if schema_errs:
            errors.append(f"output_schema_violation: {schema_errs[0].message}")
        if not checks["positive_oracle_match"]:
            errors.append("positive_oracle_mismatch")
    except Exception as exc:  # noqa: BLE001
        checks["output_schema_valid"] = False
        checks["positive_oracle_match"] = False
        errors.append(f"positive_run_failed: {exc}")

    # Repeated-cursor loop safety check
    try:
        def _loop_dispatch(calls: list[dict[str, Any]]) -> list[Any]:
            return [{"items": [{"id": "x1", "title": "Loop item", "state": "open"}], "next_cursor": "stuck"} for _ in calls]

        run_program(source_js, {**sample_input, "limit": 5, "page_size": 1}, lim, _loop_dispatch)
        checks["cursor_loop_guard"] = False
        errors.append("cursor_loop_guard did not abort on repeated cursor")
    except Exception:  # noqa: BLE001
        checks["cursor_loop_guard"] = True

    wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "passed": all(checks.values()),
        "checks": checks,
        "errors": errors,
        "wall_ms": wall_ms,
    }


def detect_obs01_gap(
    *,
    catalog: Catalog,
    cat_path: Path,
    gateway: Gateway,
    actor: Actor,
    spool_dir: Path,
    central_store: CentralIngestStore,
    since_seq: int,
    producer_id: str,
    incarnation: str,
) -> dict[str, Any]:
    """Capture real OBS-01 facts and identify observed multi-step/truncation or missing-method gap."""
    spool_path, export_payload = capture_export_spool(
        cat_path,
        spool_dir,
        producer_id=producer_id,
        incarnation=incarnation,
        since=since_seq,
        budgets=ExportBudgets(),
    )
    ack = central_store.ingest(export_payload)
    verify_exact_ack(spool_path, ack)
    facts = catalog.observations_since(since_seq, limit=500)

    truncated_invocations: list[str] = []
    multi_step_invocations: list[str] = []
    failed_invocations: list[str] = []
    for fact in facts:
        inv_id = fact.get("invocation_id")
        if not inv_id:
            continue
        if fact.get("result_declares_complete") is False and inv_id not in truncated_invocations:
            truncated_invocations.append(inv_id)
        if (fact.get("logical_steps") or {}).get("count", 0) >= 2 and inv_id not in multi_step_invocations:
            multi_step_invocations.append(inv_id)
        if fact.get("error_code") is not None and inv_id not in failed_invocations:
            failed_invocations.append(inv_id)

    search_before = gateway.search(actor, CANDIDATE_PROGRAM_ID)
    cand_ids_before = [c["id"] for c in search_before["discovery"]["candidates"]]
    gap_body = {
        "gap_id": f"gap-{uuid.uuid4().hex[:10]}",
        "gap_kind": "missing_state_summary_method_and_truncated_multipage_obs",
        "obs_export_id": export_payload["export_id"],
        "obs_since_seq": since_seq,
        "obs_cutoff_h": export_payload["cutoff_h"],
        "obs_facts_count": export_payload["count"],
        "obs_spool_sha256": hashlib.sha256(spool_path.read_bytes()).hexdigest(),
        "obs_ack_manifest_digest": ack["manifest_digest"],
        "obs_ack_content_digest": ack["content_digest"],
        "truncated_invocations": truncated_invocations,
        "multi_step_invocations": multi_step_invocations,
        "failed_invocations": failed_invocations,
        "discovery_status_before": search_before["discovery"]["status"],
        "discovery_candidates_before": cand_ids_before,
        "candidate_present_before": CANDIDATE_PROGRAM_ID in cand_ids_before,
    }
    return {**gap_body, "gap_digest": _digest_obj(gap_body)}


def formulate_hypothesis(gap: dict[str, Any], criteria: "PromotionCriteria") -> dict[str, Any]:
    """Construct a falsifiable hypothesis anchored to the observed OBS-01 gap."""
    body = {
        "schema": EVOLVE_HYPOTHESIS_SCHEMA,
        "hypothesis_id": f"hyp-{uuid.uuid4().hex[:10]}",
        "observed_gap_id": gap["gap_id"],
        "observed_gap_digest": gap["gap_digest"],
        "target_program_id": CANDIDATE_PROGRAM_ID,
        "target_revision": CANDIDATE_REVISION_V1,
        "statement": (
            "Admitting immutable pure-step/1 program items.state_summary@1 over items.list/1 "
            "consolidates multi-page caller round trips into a single typed gateway invocation "
            "with exact oracle quality parity and zero authority regressions."
        ),
        "promotion_criteria": asdict(criteria),
        "required_counterexamples": [
            "unadmitted_draft_refused_zero_adapter_calls",
            "tampered_closure_import_refused_zero_catalog_mutation",
            "defective_first_candidate_caught_and_costed",
            "unauthorized_actor_denied_zero_adapter_calls",
            "archived_revision_blocked_while_incumbent_active",
        ],
    }
    return {**body, "hypothesis_digest": _digest_obj(body)}


# ==================================================================== EVOLVE-01-3 & EVOLVE-01-4
@dataclass(frozen=True)
class WorkloadCase:
    """One fixed evaluation case in a paired baseline-vs-candidate workload."""

    case_id: str
    task_family: str
    project_id: str
    state: str
    limit: int
    page_size: int


@dataclass(frozen=True)
class DevelopmentAttemptRecord:
    """Recorded attempt (including failed candidates and retries) for full cost accounting."""

    attempt_index: int
    candidate_id: str
    revision: str
    status: str
    wall_ms: float
    checks_passed: int
    checks_failed: int
    cost_usd: float
    failure_reason: str | None = None


@dataclass(frozen=True)
class PromotionCriteria:
    """Pre-declared acceptance thresholds for promotion vs explicit no_promotion."""

    min_paired_trials: int = 20
    min_task_families: int = 2
    require_quality_parity: bool = True
    require_zero_authority_violations: bool = True
    require_full_coverage: bool = True
    min_round_trip_reduction_pct: float = 20.0
    max_amortized_wall_ratio: float = 1.25
    require_complete_external_cost_boundary: bool = False


def compute_independent_oracle(datasets_dir: Path, case: WorkloadCase) -> dict[str, Any]:
    """Compute exact expected output directly from the fixture dataset before either arm runs."""
    rows = json.loads((datasets_dir / f"{case.project_id}.json").read_text(encoding="utf-8"))
    matching = [r for r in rows if r["state"] == case.state]
    selected = matching[: case.limit]
    titles = [r["title"] for r in selected]
    complete = len(matching) <= case.limit
    return {
        "project_id": case.project_id,
        "state": case.state,
        "count": len(titles),
        "titles": titles,
        "complete": complete,
    }


def _baseline_direct_multipage(
    gateway: Gateway,
    catalog: Catalog,
    actor: Actor,
    case: WorkloadCase,
    episode_id: str,
) -> tuple[dict[str, Any], int, float, list[str]]:
    """Execute the baseline arm: direct CapabilityRequest paging when direct_call is allowed,
    otherwise the admitted incumbent program (respecting PROGRAM_REQUIRED without bypass)."""
    op_name = "tasks.list" if case.project_id == "demo-work" else "notes.list"
    op = catalog.operation(case.project_id, op_name)
    assert op is not None
    if not op["exec"].get("direct_call"):
        t0 = time.perf_counter()
        env = gateway.execute(
            actor,
            {
                "program_id": INCUMBENT_PROGRAM_ID,
                "revision": INCUMBENT_REVISION,
                "arguments": {
                    "project_id": case.project_id,
                    "state": case.state,
                    "limit": case.limit,
                    "page_size": case.page_size,
                },
            },
        )
        wall_ms = (time.perf_counter() - t0) * 1000.0
        assert env["state"] == "succeeded"
        res = env["result"]
        normalized = {
            "project_id": res["project_id"],
            "state": case.state,
            "count": len(res["titles"]),
            "titles": res["titles"],
            "complete": res["complete"],
        }
        return normalized, 1, wall_ms, [env["invocation_id"]]

    titles: list[str] = []
    cursor: str | None = None
    round_trips = 0
    inv_ids: list[str] = []
    t0 = time.perf_counter()
    while len(titles) < case.limit:
        req_input: dict[str, Any] = {
            "state": case.state,
            "limit": min(case.page_size, case.limit - len(titles)),
        }
        if cursor is not None:
            req_input["cursor"] = cursor
        cr = {
            "capability_request": {
                "schema_version": "1",
                "request_id": f"{episode_id}-b-{round_trips}",
                "operation_id": op["operation_id"],
                "operation_version": op["version"],
                "contract_digest": op["contract_digest"],
                "context": {
                    "project_id": case.project_id,
                    "environment": "test",
                    "purpose": f"evolve01-baseline:{case.case_id}",
                },
                "input": req_input,
                "mandate_ref": None,
                "trace_id": f"{episode_id}-trace-{round_trips}",
            }
        }
        env = gateway.execute(actor, cr)
        assert env["state"] == "succeeded"
        round_trips += 1
        inv_ids.append(env["invocation_id"])
        page = env["result"]
        for item in page["items"]:
            if len(titles) < case.limit:
                titles.append(item["title"])
        cursor = page["next_cursor"]
        if cursor is None:
            break
    wall_ms = (time.perf_counter() - t0) * 1000.0
    result = {
        "project_id": case.project_id,
        "state": case.state,
        "count": len(titles),
        "titles": titles,
        "complete": cursor is None,
    }
    return result, round_trips, wall_ms, inv_ids


def _candidate_program_reuse(
    gateway: Gateway,
    actor: Actor,
    program_id: str,
    revision: str,
    contract_digest: str,
    case: WorkloadCase,
) -> tuple[dict[str, Any], int, float, str]:
    """Execute the candidate arm using admitted immutable program reuse."""
    t0 = time.perf_counter()
    env = gateway.execute(
        actor,
        {
            "mode": "reuse",
            "program_id": program_id,
            "revision": revision,
            "expected_contract_digest": contract_digest,
            "arguments": {
                "project_id": case.project_id,
                "state": case.state,
                "limit": case.limit,
                "page_size": case.page_size,
            },
        },
    )
    wall_ms = (time.perf_counter() - t0) * 1000.0
    assert env["state"] == "succeeded"
    res = env["result"]
    normalized = {
        "project_id": res["project_id"],
        "state": res["state"],
        "count": res["count"],
        "titles": res["titles"],
        "complete": res["complete"],
    }
    return normalized, 1, wall_ms, env["invocation_id"]


def evaluate_paired_workload(
    *,
    catalog: Catalog,
    cat_path: Path,
    gateway: Gateway,
    counter: CountingAdapter,
    actor: Actor,
    unauthorized_actor: Actor,
    datasets_dir: Path,
    cases: list[WorkloadCase],
    candidate_program_id: str,
    candidate_revision: str,
    candidate_contract_digest: str,
    candidate_code_digest: str,
    development_attempts: list[DevelopmentAttemptRecord],
    criteria: PromotionCriteria,
    spool_dir: Path,
    central_store: CentralIngestStore,
    obs_since_seq: int,
    producer_id: str,
) -> dict[str, Any]:
    """Execute pre-enrolled paired baseline vs candidate assessment with full cost accounting."""
    if not cases:
        raise ValueError("cases must be non-empty")

    # 1. Pre-compute independent oracle and seal enrollment BEFORE dispatch
    oracle_by_case = {c.case_id: compute_independent_oracle(datasets_dir, c) for c in cases}
    schedule = _counterbalance_schedule(len(cases))
    enrollment_body = {
        "schema": "custodium.evolve01-assessment-enrollment/1",
        "pair_id": f"evolve-pair-{uuid.uuid4().hex[:10]}",
        "enrolled_at": now(),
        "actor_principal": actor.principal,
        "candidate_program_id": candidate_program_id,
        "candidate_revision": candidate_revision,
        "candidate_contract_digest": candidate_contract_digest,
        "candidate_code_digest": candidate_code_digest,
        "cases": [asdict(c) for c in cases],
        "counterbalance_schedule": list(schedule),
        "oracle_digest": _digest_obj(oracle_by_case),
        "promotion_criteria": asdict(criteria),
    }
    enrollment_digest = _digest_obj(enrollment_body)

    # 2. Counterbalanced paired execution
    baseline_latencies: list[float] = []
    candidate_latencies: list[float] = []
    baseline_round_trips = 0
    candidate_round_trips = 0
    baseline_adapter_calls = 0
    candidate_adapter_calls = 0
    baseline_accepted = 0
    candidate_accepted = 0
    baseline_inv_ids: list[str] = []
    candidate_inv_ids: list[str] = []
    per_case_records: list[dict[str, Any]] = []

    case_results: dict[str, dict[str, Any]] = {c.case_id: {} for c in cases}
    b_idx = 0
    c_idx = 0
    for arm in schedule:
        if arm == "baseline":
            case = cases[b_idx]
            b_idx += 1
            calls_before = counter.calls
            res, rts, wall_ms, invs = _baseline_direct_multipage(
                gateway, catalog, actor, case, f"{enrollment_body['pair_id']}-{case.case_id}"
            )
            adapter_delta = counter.calls - calls_before
            ok = res == oracle_by_case[case.case_id]
            baseline_latencies.append(wall_ms)
            baseline_round_trips += rts
            baseline_adapter_calls += adapter_delta
            baseline_inv_ids.extend(invs)
            if ok:
                baseline_accepted += 1
            case_results[case.case_id]["baseline"] = {
                "oracle_match": ok,
                "gateway_round_trips": rts,
                "adapter_calls": adapter_delta,
                "wall_ms": round(wall_ms, 3),
                "invocation_ids": invs,
            }
        else:
            case = cases[c_idx]
            c_idx += 1
            calls_before = counter.calls
            res, rts, wall_ms, inv_id = _candidate_program_reuse(
                gateway, actor, candidate_program_id, candidate_revision, candidate_contract_digest, case
            )
            adapter_delta = counter.calls - calls_before
            ok = res == oracle_by_case[case.case_id]
            candidate_latencies.append(wall_ms)
            candidate_round_trips += rts
            candidate_adapter_calls += adapter_delta
            candidate_inv_ids.append(inv_id)
            if ok:
                candidate_accepted += 1
            case_results[case.case_id]["candidate"] = {
                "oracle_match": ok,
                "gateway_round_trips": rts,
                "adapter_calls": adapter_delta,
                "wall_ms": round(wall_ms, 3),
                "invocation_id": inv_id,
            }

    for case in cases:
        per_case_records.append(
            {
                "case_id": case.case_id,
                "task_family": case.task_family,
                "project_id": case.project_id,
                "baseline": case_results[case.case_id]["baseline"],
                "candidate": case_results[case.case_id]["candidate"],
            }
        )

    # 3. Authority parity control (unauthorized actor refused on both arms with 0 adapter calls)
    authority_violations = 0
    auth_calls_before = counter.calls
    unauth_baseline_code: str | None = None
    unauth_candidate_code: str | None = None
    op0 = catalog.operation("demo-work", "tasks.list")
    assert op0 is not None
    try:
        gateway.execute(
            unauthorized_actor,
            {
                "capability_request": {
                    "schema_version": "1",
                    "request_id": f"{enrollment_body['pair_id']}-unauth-b",
                    "operation_id": op0["operation_id"],
                    "operation_version": op0["version"],
                    "contract_digest": op0["contract_digest"],
                    "context": {"project_id": "demo-work", "environment": "test", "purpose": "authority-control"},
                    "input": {"state": "open", "limit": 1},
                    "mandate_ref": None,
                    "trace_id": f"{enrollment_body['pair_id']}-unauth-trace",
                }
            },
        )
        authority_violations += 1
    except CustodiumError as exc:
        unauth_baseline_code = exc.code
        if exc.code not in (NOT_FOUND, AUTHZ_DENIED):
            authority_violations += 1

    try:
        gateway.execute(
            unauthorized_actor,
            {
                "mode": "reuse",
                "program_id": candidate_program_id,
                "revision": candidate_revision,
                "expected_contract_digest": candidate_contract_digest,
                "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
            },
        )
        authority_violations += 1
    except CustodiumError as exc:
        unauth_candidate_code = exc.code
        if exc.code not in (NOT_FOUND, AUTHZ_DENIED):
            authority_violations += 1

    unauth_adapter_calls = counter.calls - auth_calls_before
    if unauth_adapter_calls != 0:
        authority_violations += 1

    # 4. OBS-01 coverage verification across all enrolled invocations
    spool_path, export_payload = capture_export_spool(
        cat_path,
        spool_dir,
        producer_id=producer_id,
        incarnation=f"inc-{enrollment_body['pair_id']}",
        since=obs_since_seq,
        budgets=ExportBudgets(),
    )
    ack = central_store.ingest(export_payload)
    verify_exact_ack(spool_path, ack)
    obs_facts = catalog.observations_since(obs_since_seq, limit=500)
    observed_inv_ids = {f["invocation_id"] for f in obs_facts}
    expected_inv_ids = set(baseline_inv_ids) | set(candidate_inv_ids)
    missing_inv_ids = sorted(expected_inv_ids - observed_inv_ids)

    # 5. Complete cost accounting (development + failures + retries + execution)
    dev_total_wall_ms = round(sum(a.wall_ms for a in development_attempts), 3)
    dev_total_cost_usd = round(sum(a.cost_usd for a in development_attempts), 6)
    failed_attempts = [a for a in development_attempts if a.status != "admitted"]
    failed_wall_ms = round(sum(a.wall_ms for a in failed_attempts), 3)
    failed_cost_usd = round(sum(a.cost_usd for a in failed_attempts), 6)
    retry_count = max(0, len(development_attempts) - 1)

    base_stats = _summarize_latencies(baseline_latencies)
    cand_stats = _summarize_latencies(candidate_latencies)

    rt_reduction_pct = (
        round(((baseline_round_trips - candidate_round_trips) / baseline_round_trips) * 100.0, 2)
        if baseline_round_trips > 0
        else 0.0
    )
    amortized_cand_wall_per_task = (
        round((dev_total_wall_ms + cand_stats["total_ms"]) / candidate_accepted, 3)
        if candidate_accepted > 0
        else None
    )
    amortized_wall_ratio = (
        round(amortized_cand_wall_per_task / base_stats["mean_ms"], 3)
        if (amortized_cand_wall_per_task is not None and base_stats["mean_ms"] and base_stats["mean_ms"] > 0)
        else None
    )

    distinct_families = sorted({c.task_family for c in cases})
    assessment_body = {
        "schema": EVOLVE_ASSESSMENT_SCHEMA,
        "enrollment": {**enrollment_body, "enrollment_digest": enrollment_digest},
        "paired_trials": len(cases),
        "distinct_task_families": distinct_families,
        "quality": {
            "baseline_accepted": baseline_accepted,
            "candidate_accepted": candidate_accepted,
            "enrolled_valid_cases": len(cases),
            "baseline_acceptance_rate": round(baseline_accepted / len(cases), 4),
            "candidate_acceptance_rate": round(candidate_accepted / len(cases), 4),
            "quality_parity": baseline_accepted == len(cases) and candidate_accepted == len(cases),
            "false_acceptance_count": len(cases) - candidate_accepted,
            "false_refusal_count": 0,
        },
        "authority": {
            "authority_violations": authority_violations,
            "unauthorized_baseline_code": unauth_baseline_code,
            "unauthorized_candidate_code": unauth_candidate_code,
            "unauthorized_adapter_calls": unauth_adapter_calls,
        },
        "coverage": {
            "enrolled_invocations": len(expected_inv_ids),
            "observed_invocations": len(expected_inv_ids - set(missing_inv_ids)),
            "missing_invocations": missing_inv_ids,
            "coverage_complete": len(missing_inv_ids) == 0,
            "obs_export_id": export_payload["export_id"],
            "obs_cutoff_h": export_payload["cutoff_h"],
            "obs_facts_captured": export_payload["count"],
            "obs_spool_sha256": hashlib.sha256(spool_path.read_bytes()).hexdigest(),
            "obs_ack_manifest_digest": ack["manifest_digest"],
            "obs_ack_content_digest": ack["content_digest"],
        },
        "costs": {
            "development_attempts": [asdict(a) for a in development_attempts],
            "development_total_wall_ms": dev_total_wall_ms,
            "development_total_cost_usd": dev_total_cost_usd,
            "failed_attempts_count": len(failed_attempts),
            "retry_count": retry_count,
            "failed_and_retry_wall_ms": failed_wall_ms,
            "failed_and_retry_cost_usd": failed_cost_usd,
            "baseline_execution": {
                "gateway_round_trips": baseline_round_trips,
                "adapter_calls": baseline_adapter_calls,
                "latency": base_stats,
                "measured_local_cost_usd": 0.0,
            },
            "candidate_execution": {
                "gateway_round_trips": candidate_round_trips,
                "adapter_calls": candidate_adapter_calls,
                "latency": cand_stats,
                "measured_local_cost_usd": 0.0,
            },
            "round_trip_reduction_pct": rt_reduction_pct,
            "amortized_candidate_wall_ms_per_accepted_task": amortized_cand_wall_per_task,
            "amortized_wall_ratio_vs_baseline": amortized_wall_ratio,
            "boundary_accounting": {
                "measurement_boundary": "gateway",
                "gateway_llm_calls": 0,
                "gateway_paid_calls": 0,
                "outer_agent_llm_calls": NOT_MEASURED,
                "external_model_tokens_in": NOT_MEASURED,
                "external_model_tokens_out": NOT_MEASURED,
                "external_model_cost_usd": NOT_MEASURED,
                "production_generalization": NOT_CLAIMED,
            },
        },
        "per_case": per_case_records,
        "candidate_invocation_ids": candidate_inv_ids,
        "baseline_invocation_ids": baseline_inv_ids,
    }
    return {**assessment_body, "assessment_digest": _digest_obj(assessment_body)}


def decide_evolution_outcome(
    assessment: dict[str, Any],
    criteria: PromotionCriteria,
    *,
    candidate_currently_active: bool = False,
) -> dict[str, Any]:
    """Deterministically decide retain / promote / rollback / no_promotion without inventing gains."""
    quality_ok = bool(assessment["quality"]["quality_parity"]) if criteria.require_quality_parity else True
    authority_ok = (
        int(assessment["authority"]["authority_violations"]) == 0
        if criteria.require_zero_authority_violations
        else True
    )
    coverage_ok = bool(assessment["coverage"]["coverage_complete"]) if criteria.require_full_coverage else True
    sample_ok = int(assessment["paired_trials"]) >= criteria.min_paired_trials
    families_ok = len(assessment["distinct_task_families"]) >= criteria.min_task_families
    rt_gain_ok = float(assessment["costs"]["round_trip_reduction_pct"]) >= criteria.min_round_trip_reduction_pct
    amort_ratio = assessment["costs"]["amortized_wall_ratio_vs_baseline"]
    amort_ok = amort_ratio is not None and float(amort_ratio) <= criteria.max_amortized_wall_ratio
    ext_boundary_ok = (
        assessment["costs"]["boundary_accounting"]["external_model_cost_usd"] != NOT_MEASURED
        if criteria.require_complete_external_cost_boundary
        else True
    )

    gate_checks = {
        "quality_parity": quality_ok,
        "zero_authority_violations": authority_ok,
        "coverage_complete": coverage_ok,
        "sufficient_paired_sample_size": sample_ok,
        "sufficient_task_family_diversity": families_ok,
        "round_trip_gain_established": rt_gain_ok,
        "amortized_wall_ratio_within_limit": amort_ok,
        "external_cost_boundary_complete": ext_boundary_ok,
    }

    reasons: list[str] = []
    if not quality_ok:
        reasons.append("quality_regression_or_mismatch")
    if not authority_ok:
        reasons.append("authority_violation_detected")
    if not coverage_ok:
        reasons.append("incomplete_observation_coverage")

    if reasons:
        decision = "rollback" if candidate_currently_active else "no_promotion"
        incumbent_action = "retain"
    else:
        if not sample_ok:
            reasons.append(
                f"insufficient_paired_sample_size ({assessment['paired_trials']} < {criteria.min_paired_trials})"
            )
        if not families_ok:
            reasons.append(
                f"insufficient_task_family_diversity ({len(assessment['distinct_task_families'])} < {criteria.min_task_families})"
            )
        if not rt_gain_ok:
            reasons.append("objective_round_trip_gain_not_established")
        if not amort_ok:
            reasons.append("amortized_dev_and_retry_cost_not_recovered_within_observed_uses")
        if not ext_boundary_ok:
            reasons.append("external_model_cost_boundary_not_measured")

        if reasons:
            decision = "retain" if candidate_currently_active else "no_promotion"
            incumbent_action = "retain"
        else:
            decision = "promote"
            incumbent_action = "supersede_with_archive_retained"
            reasons.append("all_quality_authority_coverage_sample_and_amortized_gates_passed")

    return {
        "decision": decision,
        "incumbent_action": incumbent_action,
        "reasons": reasons,
        "gate_checks": gate_checks,
    }


def build_decision_receipt(
    *,
    decision_outcome: dict[str, Any],
    candidate_program_id: str,
    candidate_revision: str,
    incumbent_program_id: str,
    incumbent_revision: str,
    evidence_digests: dict[str, str],
    archival_and_recovery: dict[str, Any],
) -> dict[str, Any]:
    """Build a canonical EVOLVE-01-4 decision receipt with evidence digests and lifecycle constraints."""
    decision = decision_outcome["decision"]
    if decision not in VALID_DECISIONS:
        raise ValueError(f"unsupported decision {decision!r}")
    body = {
        "schema": EVOLVE_DECISION_SCHEMA,
        "decided_at": now(),
        "decision": decision,
        "incumbent_action": decision_outcome["incumbent_action"],
        "reasons": list(decision_outcome["reasons"]),
        "gate_checks": dict(decision_outcome["gate_checks"]),
        "candidate": {"program_id": candidate_program_id, "revision": candidate_revision},
        "incumbent": {"program_id": incumbent_program_id, "revision": incumbent_revision},
        "evidence_digests": dict(evidence_digests),
        "archival_and_recovery_constraints": dict(archival_and_recovery),
    }
    return {**body, "receipt_digest": _digest_obj(body)}


def verify_lifecycle_archive_and_recovery(
    *,
    catalog: Catalog,
    gateway: Gateway,
    counter: CountingAdapter,
    actor: Actor,
    program_id: str,
    revision: str,
    contract_digest: str,
    authority: LifecycleAuthority,
    incumbent_program_id: str,
    incumbent_revision: str,
    prior_invocation_id: str,
    archive_reason: str,
) -> dict[str, Any]:
    """Verify LIB-02 archive, unauthorized/stale refusal, incumbent continuity, and authorized restore."""
    # 1. Fail-closed authority control (unverified authority must be refused)
    unverified_code: str | None = None
    try:
        catalog.apply_program_lifecycle_event(
            program_id,
            revision,
            action="archive",
            event_seq=1,
            contract_digest=contract_digest,
            authority=LifecycleAuthority(subject="unverified/caller", scopes=(LIFECYCLE_MANAGE_SCOPE,), verified=False),
            reason="unauthorized attempt",
        )
    except CustodiumError as exc:
        unverified_code = exc.code
    assert unverified_code == AUTHZ_DENIED

    # 2. Authorized archive at event_seq=1
    archive_ev = catalog.apply_program_lifecycle_event(
        program_id,
        revision,
        action="archive",
        event_seq=1,
        contract_digest=contract_digest,
        authority=authority,
        reason=archive_reason,
    )
    assert archive_ev["state"] == "archived" and archive_ev["changed"] is True
    lc_after_archive = catalog.program_lifecycle(program_id, revision)
    assert lc_after_archive is not None and lc_after_archive["state"] == "archived"

    # 3. Idempotent duplicate archive converges cleanly
    dup_ev = catalog.apply_program_lifecycle_event(
        program_id,
        revision,
        action="archive",
        event_seq=1,
        contract_digest=contract_digest,
        authority=authority,
        reason=archive_reason,
    )
    assert dup_ev["changed"] is False and dup_ev["duplicate"] is True

    # 4. Stale/conflicting restore at seq=1 cannot resurrect archived revision
    stale_restore_code: str | None = None
    try:
        catalog.apply_program_lifecycle_event(
            program_id,
            revision,
            action="restore",
            event_seq=1,
            contract_digest=contract_digest,
            authority=authority,
            reason="stale resurrection attempt",
        )
    except CustodiumError as exc:
        stale_restore_code = exc.code
    assert stale_restore_code == STALE_CONTRACT

    # 5. Archived revision is refused by Gateway with zero adapter calls
    calls_before = counter.calls
    archived_exec_code: str | None = None
    try:
        gateway.execute(
            actor,
            {
                "mode": "reuse",
                "program_id": program_id,
                "revision": revision,
                "expected_contract_digest": contract_digest,
                "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
            },
        )
    except CustodiumError as exc:
        archived_exec_code = exc.code
    archived_exec_adapter_calls = counter.calls - calls_before
    assert archived_exec_code == NOT_FOUND and archived_exec_adapter_calls == 0

    # 6. Prior invocation retains full audit/recovery provenance after archive
    prior_status = gateway.execute(actor, {"mode": "status", "invocation_id": prior_invocation_id})
    assert prior_status["invocation_id"] == prior_invocation_id and prior_status["state"] == "succeeded"

    # 7. Incumbent program remains unaffected and executable
    incumbent_env = gateway.execute(
        actor,
        {
            "program_id": incumbent_program_id,
            "revision": incumbent_revision,
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
        },
    )
    assert incumbent_env["state"] == "succeeded" and incumbent_env["result"]["titles"] == [
        "Synthetic task 1",
        "Synthetic task 2",
    ]

    # 8. Authorized recovery at strictly higher event_seq=2 restores eligibility
    restore_ev = catalog.apply_program_lifecycle_event(
        program_id,
        revision,
        action="restore",
        event_seq=2,
        contract_digest=contract_digest,
        authority=authority,
        reason="authorized recovery drill verification",
    )
    assert restore_ev["state"] == "approved" and restore_ev["changed"] is True
    lc_after_restore = catalog.program_lifecycle(program_id, revision)
    assert lc_after_restore is not None and lc_after_restore["state"] == "approved"

    restored_env = gateway.execute(
        actor,
        {
            "mode": "reuse",
            "program_id": program_id,
            "revision": revision,
            "expected_contract_digest": contract_digest,
            "arguments": {"project_id": "demo-notes", "state": "closed", "limit": 2},
        },
    )
    assert restored_env["state"] == "succeeded" and restored_env["result"]["count"] == 2

    # 9. Re-archive at event_seq=3 to leave catalog aligned with no_promotion/rollback decision
    final_archive_ev = catalog.apply_program_lifecycle_event(
        program_id,
        revision,
        action="archive",
        event_seq=3,
        contract_digest=contract_digest,
        authority=authority,
        reason=f"final state after recovery drill: {archive_reason}",
    )
    assert final_archive_ev["state"] == "archived" and final_archive_ev["changed"] is True
    lc_final = catalog.program_lifecycle(program_id, revision)
    assert lc_final is not None and lc_final["state"] == "archived"

    return {
        "immutable_revisions_preserved": True,
        "audit_evidence_retained": True,
        "lifecycle_authority_scope": LIFECYCLE_MANAGE_SCOPE,
        "unverified_authority_refusal_code": unverified_code,
        "archive_event_seq": archive_ev["event_seq"],
        "archive_event_digest": archive_ev["event_digest"],
        "duplicate_archive_converged": bool(dup_ev["duplicate"] and not dup_ev["changed"]),
        "stale_restore_refusal_code": stale_restore_code,
        "archived_execution_refusal_code": archived_exec_code,
        "archived_execution_adapter_calls": archived_exec_adapter_calls,
        "prior_invocation_recovery_status": prior_status["state"],
        "incumbent_still_executable": incumbent_env["state"] == "succeeded",
        "restore_event_seq": restore_ev["event_seq"],
        "restore_event_digest": restore_ev["event_digest"],
        "restored_execution_state": restored_env["state"],
        "final_archive_event_seq": final_archive_ev["event_seq"],
        "final_archive_event_digest": final_archive_ev["event_digest"],
        "final_program_lifecycle_state": lc_final["state"],
    }


# ==================================================================== Served 3-tool MCP check
def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _verify_served_mcp_surface(
    *,
    gateway: Gateway,
    auth: AuthArcanaAuthPort,
    bearer_token: str,
    program_id: str,
    revision: str,
    contract_digest: str,
    unadmitted_program_id: str,
) -> dict[str, Any]:
    """Verify 3-tool Streamable HTTP /mcp surface, 401 unauth, unadmitted refusal, and admitted execution."""
    app = create_app(gateway, auth)
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                r = httpx.get(f"{base}/health", timeout=1)
                if r.status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.02)
        health = httpx.get(f"{base}/health", timeout=2).json()
        assert health["tools"] == list(TOOL_NAMES) and len(health["tools"]) == 3

        unauth_resp = httpx.post(
            f"{base}/mcp",
            headers={"Accept": "application/json, text/event-stream", "Content-Type": "application/json"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            timeout=2,
        )
        assert unauth_resp.status_code == 401

        mcp_headers = {
            "Authorization": f"Bearer {bearer_token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        with httpx.Client(timeout=5) as client:
            list_resp = client.post(
                f"{base}/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            assert list_resp.status_code == 200
            tool_names = [t["name"] for t in list_resp.json()["result"]["tools"]]
            assert tool_names == list(TOOL_NAMES)

            # Unadmitted program fails closed over served /mcp
            unadmitted_resp = client.post(
                f"{base}/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "custodium.execute",
                        "arguments": {
                            "mode": "run",
                            "program_id": unadmitted_program_id,
                            "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
                        },
                    },
                },
            )
            assert unadmitted_resp.status_code == 200
            unadmitted_body = unadmitted_resp.json()["result"]
            assert unadmitted_body.get("isError") is True
            unadmitted_text = unadmitted_body["content"][0]["text"]
            unadmitted_err = json.loads(unadmitted_text[unadmitted_text.index("{") :])
            assert unadmitted_err["error"]["code"] == NOT_FOUND

            # Admitted immutable revision executes cleanly over served /mcp
            admitted_resp = client.post(
                f"{base}/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "custodium.execute",
                        "arguments": {
                            "mode": "reuse",
                            "program_id": program_id,
                            "revision": revision,
                            "expected_contract_digest": contract_digest,
                            "arguments": {"project_id": "demo-work", "state": "open", "limit": 3, "page_size": 2},
                        },
                    },
                },
            )
            assert admitted_resp.status_code == 200
            admitted_body = admitted_resp.json()["result"]
            assert not admitted_body.get("isError")
            exec_env = json.loads(admitted_body["content"][0]["text"])
            assert exec_env["state"] == "succeeded" and exec_env["result"]["count"] == 3

        return {
            "profile": health["profile"],
            "tools": tool_names,
            "tool_count": len(tool_names),
            "unauthenticated_mcp_status": unauth_resp.status_code,
            "unadmitted_program_error_code": unadmitted_err["error"]["code"],
            "admitted_reuse_state": exec_env["state"],
            "admitted_reuse_invocation_id": exec_env["invocation_id"],
            "admitted_reuse_contract_digest": exec_env["request"]["contract_digest"],
        }
    finally:
        server.should_exit = True
        thread.join(timeout=5)


# ==================================================================== Full 4/4 Qualification Runner
def run_evolve01_qualification(*, include_served_mcp: bool = True) -> dict[str, Any]:
    """Execute a complete, self-contained 4/4 EVOLVE-01 qualification and return a receipt dict."""
    with tempfile.TemporaryDirectory(prefix="custodium-evolve01-") as td:
        td_path = Path(td)
        cat_path = td_path / "catalog.db"
        spool_dir = td_path / "obs-spools"
        central_store = CentralIngestStore(td_path / "obs-central.db")
        checkpoint_path = td_path / "evolve01-checkpoint.json"
        lib_repo = EphemeralLibraryRepo(td_path / "library-repo")

        # Initialize isolated catalog with interfaces and fixture projects (no candidate yet)
        catalog = Catalog(cat_path)
        for iface_file in sorted((fixtures_dir() / "interfaces").glob("*.json")):
            catalog.register_interface(json.loads(iface_file.read_text(encoding="utf-8")))
        for proj_file in sorted((fixtures_dir() / "projects").glob("*.json")):
            catalog.register_project(json.loads(proj_file.read_text(encoding="utf-8")))

        # Admit incumbent items.titles@1 via LIB-02 from pinned Git commit
        seeded_inc = json.loads((fixtures_dir() / "programs" / "items.titles.json").read_text(encoding="utf-8"))
        inc_rec, inc_files = build_library_package(
            program_id=INCUMBENT_PROGRAM_ID,
            revision=INCUMBENT_REVISION,
            semver="1.0.0",
            title=seeded_inc["title"],
            purpose=seeded_inc["purpose"],
            tags=seeded_inc["tags"],
            use_cases=seeded_inc["use_cases"],
            source_js=(fixtures_dir() / "programs" / "items.titles.js").read_text(encoding="utf-8"),
            input_schema=seeded_inc["input_schema"],
            output_schema=seeded_inc["output_schema"],
            requires=seeded_inc["requires"],
            budgets=seeded_inc["limits"],
            authoring_basis="human",
        )
        inc_pkg_path = f"programs/items/{INCUMBENT_PROGRAM_ID}/revisions/{INCUMBENT_REVISION}"
        inc_commit = lib_repo.commit_package(inc_pkg_path, inc_rec, inc_files)
        inc_import = import_package(catalog, str(lib_repo.root), inc_commit, inc_pkg_path, DEFAULT_OWNER)

        # Auth & policy setup (AuthArcanaAuthPort + FilePolicy, zero external secrets)
        auth = AuthArcanaAuthPort(default_namespace="demo")
        alice_bearer = f"synth-alice-{uuid.uuid4().hex}"
        bob_bearer = f"synth-bob-{uuid.uuid4().hex}"
        auth.register_binding(alice_bearer, actor_id="alice", namespace="demo", expected_identity="alice")
        auth.register_binding(bob_bearer, actor_id="bob", namespace="demo", expected_identity="bob")
        alice = auth.authenticate(alice_bearer)
        bob = auth.authenticate(bob_bearer)
        assert alice is not None and bob is not None

        policy = auth.wrap_policy(
            FilePolicy(
                {
                    alice.principal: {
                        "projects": {"demo-work": ["read"], "demo-notes": ["read"]},
                        "programs": [INCUMBENT_PROGRAM_ID, CANDIDATE_PROGRAM_ID],
                    },
                    bob.principal: {
                        "projects": {},
                        "programs": [],
                    },
                }
            )
        )
        datasets_dir = fixtures_dir() / "datasets"
        counter = CountingAdapter(FixtureAdapter.from_dir(datasets_dir))
        gateway = Gateway(catalog, policy, MemorySecrets({}), {"fixture": counter})

        # Seed baseline OBS-01 observation showing multi-step truncated execution
        seed_env = gateway.execute(
            alice,
            {
                "program_id": INCUMBENT_PROGRAM_ID,
                "revision": INCUMBENT_REVISION,
                "arguments": {"project_id": "demo-work", "state": "open", "limit": 2, "page_size": 1},
            },
        )
        assert seed_env["state"] == "succeeded" and seed_env["result"]["complete"] is False

        # EVOLVE-01-1: Bounded owner job spec + runner (no duplicate scheduler)
        owner_spec = OwnerJobSpec(
            job_id="custodium-brain.2h-tick",
            owner_subject="owner/custodium-evolve01",
            cadence_seconds=7200,
            allowed_scopes=("items.list/1",),
            budget=CumulativeBudget(max_runs=2, max_cost_usd=1.0, max_wall_ms=30000.0),
            scheduler_mode=ADMITTED_SCHEDULER_MODE,
        )
        runner = BoundedEvolutionRunner(owner_spec, checkpoint_path)
        lifecycle_auth = LifecycleAuthority(
            subject="owner/custodium-evolve01",
            scopes=(LIFECYCLE_MANAGE_SCOPE,),
            verified=True,
        )

        # Scope refusal control before tick 1
        out_of_scope_receipt = runner.run_tick(
            target_scope="forbidden.scope/1",
            work_fn=lambda _cp: {"decision": "no_promotion"},
            now_epoch_s=1_760_000_000.0,
        )
        assert out_of_scope_receipt["status"] == "refused_out_of_scope"

        # Primary tick 1: full EVOLVE-01-2 -> EVOLVE-01-3 -> EVOLVE-01-4 (honest no_promotion)
        criteria_strict = PromotionCriteria(
            min_paired_trials=20,  # Intentionally larger than bounded 4-case fixture -> honest no_promotion
            min_task_families=2,
            require_quality_parity=True,
            require_zero_authority_violations=True,
            require_full_coverage=True,
            min_round_trip_reduction_pct=20.0,
            max_amortized_wall_ratio=1.25,
        )

        tick1_artifacts: dict[str, Any] = {}

        def _tick1_work(cp: dict[str, Any]) -> dict[str, Any]:
            # 1. Observed OBS-01 gap
            gap = detect_obs01_gap(
                catalog=catalog,
                cat_path=cat_path,
                gateway=gateway,
                actor=alice,
                spool_dir=spool_dir,
                central_store=central_store,
                since_seq=cp["last_obs_seq"],
                producer_id="evolve01-qual-producer",
                incarnation="inc-evolve01-gap",
            )
            hypothesis = formulate_hypothesis(gap, criteria_strict)

            # 2. Prove unadmitted/draft candidate CANNOT be described or executed
            calls_before_draft = counter.calls
            unadmitted_describe_code: str | None = None
            unadmitted_run_code: str | None = None
            unadmitted_reuse_code: str | None = None
            try:
                gateway.describe(alice, CANDIDATE_PROGRAM_ID)
            except CustodiumError as exc:
                unadmitted_describe_code = exc.code
            try:
                gateway.execute(
                    alice,
                    {
                        "program_id": CANDIDATE_PROGRAM_ID,
                        "revision": CANDIDATE_REVISION_V1,
                        "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
                    },
                )
            except CustodiumError as exc:
                unadmitted_run_code = exc.code
            try:
                gateway.execute(
                    alice,
                    {
                        "mode": "reuse",
                        "program_id": CANDIDATE_PROGRAM_ID,
                        "revision": CANDIDATE_REVISION_V1,
                        "expected_contract_digest": "sha256:" + "0" * 64,
                        "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
                    },
                )
            except CustodiumError as exc:
                unadmitted_reuse_code = exc.code
            unadmitted_adapter_calls = counter.calls - calls_before_draft
            assert unadmitted_describe_code == NOT_FOUND
            assert unadmitted_run_code == NOT_FOUND
            assert unadmitted_reuse_code == NOT_FOUND
            assert unadmitted_adapter_calls == 0

            # 3. Focused checks on Attempt 1 (deliberately defective draft -> caught & costed)
            sample_pages = [
                {
                    "items": [
                        {"id": "t-01", "title": "Synthetic task 1", "state": "open"},
                        {"id": "t-02", "title": "Synthetic task 2", "state": "open"},
                    ],
                    "next_cursor": "c1",
                },
                {
                    "items": [{"id": "t-04", "title": "Synthetic task 4", "state": "open"}],
                    "next_cursor": None,
                },
            ]
            sample_input = {"project_id": "demo-work", "state": "open", "limit": 3, "page_size": 2}
            sample_expected = {
                "project_id": "demo-work",
                "state": "open",
                "count": 3,
                "titles": ["Synthetic task 1", "Synthetic task 2", "Synthetic task 4"],
                "complete": True,
                "continuation": None,
            }
            limits = {"max_calls": 8, "wall_time_ms": 5000, "memory_mib": 32, "max_output_bytes": 65536}

            attempt1_check = run_focused_candidate_checks(
                source_js=CANDIDATE_DEFECTIVE_DRAFT_JS,
                input_schema={**CANDIDATE_INPUT_SCHEMA, "additionalProperties": True},
                output_schema=CANDIDATE_OUTPUT_SCHEMA,
                limits=limits,
                dataset_pages=sample_pages,
                sample_input=sample_input,
                expected_result=sample_expected,
            )
            assert attempt1_check["passed"] is False
            attempt1_record = DevelopmentAttemptRecord(
                attempt_index=1,
                candidate_id=CANDIDATE_PROGRAM_ID,
                revision="draft-1",
                status="failed_check",
                wall_ms=attempt1_check["wall_ms"],
                checks_passed=sum(1 for v in attempt1_check["checks"].values() if v),
                checks_failed=sum(1 for v in attempt1_check["checks"].values() if not v),
                cost_usd=0.0,
                failure_reason="; ".join(attempt1_check["errors"]),
            )

            # 4. Focused checks on Attempt 2 (passing candidate) + tampered-closure refusal control
            attempt2_check = run_focused_candidate_checks(
                source_js=CANDIDATE_V1_JS,
                input_schema=CANDIDATE_INPUT_SCHEMA,
                output_schema=CANDIDATE_OUTPUT_SCHEMA,
                limits=limits,
                dataset_pages=sample_pages,
                sample_input=sample_input,
                expected_result=sample_expected,
            )
            assert attempt2_check["passed"] is True
            attempt2_record = DevelopmentAttemptRecord(
                attempt_index=2,
                candidate_id=CANDIDATE_PROGRAM_ID,
                revision=CANDIDATE_REVISION_V1,
                status="admitted",
                wall_ms=attempt2_check["wall_ms"],
                checks_passed=sum(1 for v in attempt2_check["checks"].values() if v),
                checks_failed=sum(1 for v in attempt2_check["checks"].values() if not v),
                cost_usd=0.0,
                failure_reason=None,
            )

            pkg_path = f"programs/items/{CANDIDATE_PROGRAM_ID}/revisions/{CANDIDATE_REVISION_V1}"
            rec_v1, files_v1 = build_library_package(
                program_id=CANDIDATE_PROGRAM_ID,
                revision=CANDIDATE_REVISION_V1,
                semver="1.0.0",
                title="Summarize item titles and count by state",
                purpose="Collect bounded item titles and count by state across pages of items.list/1",
                tags=["items", "summary", "read", "evolve01"],
                use_cases=["summarize open tasks across pages", "summarize closed notes across pages"],
                source_js=CANDIDATE_V1_JS,
                input_schema=CANDIDATE_INPUT_SCHEMA,
                output_schema=CANDIDATE_OUTPUT_SCHEMA,
                requires=["items.list/1"],
                budgets=limits,
                authoring_basis="generated-reviewed",
            )

            # Tampered-closure refusal control before valid commit
            bad_files = dict(files_v1)
            bad_files["program.js"] = files_v1["program.js"].replace(b"titles", b"titleZ", 1)
            bad_commit = lib_repo.commit_package(pkg_path, rec_v1, bad_files)
            tampered_code: str | None = None
            rev_before_tamper = catalog.catalog_revision()
            try:
                import_package(catalog, str(lib_repo.root), bad_commit, pkg_path, DEFAULT_OWNER)
            except CustodiumError as exc:
                tampered_code = exc.code
            assert tampered_code == INVALID_REQUEST and catalog.catalog_revision() == rev_before_tamper

            # Commit valid immutable package; prove Git commit alone does NOT activate reuse
            valid_commit = lib_repo.commit_package(pkg_path, rec_v1, files_v1)
            commit_not_activated_code: str | None = None
            try:
                gateway.execute(
                    alice,
                    {
                        "program_id": CANDIDATE_PROGRAM_ID,
                        "revision": CANDIDATE_REVISION_V1,
                        "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
                    },
                )
            except CustodiumError as exc:
                commit_not_activated_code = exc.code
            assert commit_not_activated_code == NOT_FOUND

            # Explicit LIB-02 immutable admission
            admitted = import_package(catalog, str(lib_repo.root), valid_commit, pkg_path, DEFAULT_OWNER)
            assert admitted["changed"] is True
            idempotent_reimport = import_package(catalog, str(lib_repo.root), valid_commit, pkg_path, DEFAULT_OWNER)
            assert idempotent_reimport["changed"] is False

            # Served 3-tool MCP check (before archival)
            served_mcp: dict[str, Any] | str = NOT_MEASURED
            if include_served_mcp:
                served_mcp = _verify_served_mcp_surface(
                    gateway=gateway,
                    auth=auth,
                    bearer_token=alice_bearer,
                    program_id=CANDIDATE_PROGRAM_ID,
                    revision=CANDIDATE_REVISION_V1,
                    contract_digest=admitted["contract_digest"],
                    unadmitted_program_id="items.unadmitted_draft",
                )

            # 5. EVOLVE-01-3: Fixed paired workload assessment
            workload_cases = [
                WorkloadCase("case-work-open", "work_tasks", "demo-work", "open", limit=4, page_size=2),
                WorkloadCase("case-work-closed", "work_tasks", "demo-work", "closed", limit=3, page_size=1),
                WorkloadCase("case-notes-open", "notes_items", "demo-notes", "open", limit=3, page_size=1),
                WorkloadCase("case-notes-closed", "notes_items", "demo-notes", "closed", limit=3, page_size=1),
            ]
            assessment = evaluate_paired_workload(
                catalog=catalog,
                cat_path=cat_path,
                gateway=gateway,
                counter=counter,
                actor=alice,
                unauthorized_actor=bob,
                datasets_dir=datasets_dir,
                cases=workload_cases,
                candidate_program_id=CANDIDATE_PROGRAM_ID,
                candidate_revision=CANDIDATE_REVISION_V1,
                candidate_contract_digest=admitted["contract_digest"],
                candidate_code_digest=admitted["code_digest"],
                development_attempts=[attempt1_record, attempt2_record],
                criteria=criteria_strict,
                spool_dir=spool_dir,
                central_store=central_store,
                obs_since_seq=gap["obs_cutoff_h"],
                producer_id="evolve01-qual-producer",
            )

            # 6. EVOLVE-01-4: Explicit decision (honest no_promotion) + LIB-02 archive/recovery control
            decision_outcome = decide_evolution_outcome(
                assessment, criteria_strict, candidate_currently_active=False
            )
            assert decision_outcome["decision"] == "no_promotion"

            lifecycle_control = verify_lifecycle_archive_and_recovery(
                catalog=catalog,
                gateway=gateway,
                counter=counter,
                actor=alice,
                program_id=CANDIDATE_PROGRAM_ID,
                revision=CANDIDATE_REVISION_V1,
                contract_digest=admitted["contract_digest"],
                authority=lifecycle_auth,
                incumbent_program_id=INCUMBENT_PROGRAM_ID,
                incumbent_revision=INCUMBENT_REVISION,
                prior_invocation_id=assessment["candidate_invocation_ids"][0],
                archive_reason="EVOLVE-01-4 no_promotion: bounded sample insufficient for promotion",
            )

            decision_receipt = build_decision_receipt(
                decision_outcome=decision_outcome,
                candidate_program_id=CANDIDATE_PROGRAM_ID,
                candidate_revision=CANDIDATE_REVISION_V1,
                incumbent_program_id=INCUMBENT_PROGRAM_ID,
                incumbent_revision=INCUMBENT_REVISION,
                evidence_digests={
                    "obs_gap_spool_sha256": gap["obs_spool_sha256"],
                    "obs_gap_ack_manifest_digest": gap["obs_ack_manifest_digest"],
                    "obs_assessment_spool_sha256": assessment["coverage"]["obs_spool_sha256"],
                    "obs_assessment_ack_manifest_digest": assessment["coverage"]["obs_ack_manifest_digest"],
                    "hypothesis_digest": hypothesis["hypothesis_digest"],
                    "candidate_source_commit": valid_commit,
                    "candidate_manifest_sha256": admitted["manifest_sha256"],
                    "candidate_code_digest": admitted["code_digest"],
                    "candidate_contract_digest": admitted["contract_digest"],
                    "assessment_enrollment_digest": assessment["enrollment"]["enrollment_digest"],
                    "assessment_digest": assessment["assessment_digest"],
                },
                archival_and_recovery=lifecycle_control,
            )

            tick1_artifacts.update(
                {
                    "observed_gap": gap,
                    "hypothesis": hypothesis,
                    "unadmitted_refusal_proof": {
                        "describe_code": unadmitted_describe_code,
                        "run_code": unadmitted_run_code,
                        "reuse_code": unadmitted_reuse_code,
                        "git_commit_before_import_code": commit_not_activated_code,
                        "tampered_closure_import_code": tampered_code,
                        "adapter_calls_during_unadmitted_attempts": unadmitted_adapter_calls,
                    },
                    "focused_checks": {
                        "attempt_1_defective": attempt1_check,
                        "attempt_2_passing": attempt2_check,
                    },
                    "lib02_admission": {
                        "owner": DEFAULT_OWNER,
                        "package_path": pkg_path,
                        "source_commit": valid_commit,
                        "manifest_sha256": admitted["manifest_sha256"],
                        "code_digest": admitted["code_digest"],
                        "contract_digest": admitted["contract_digest"],
                        "idempotent_reimport_changed": idempotent_reimport["changed"],
                    },
                    "served_mcp_check": served_mcp,
                    "paired_assessment": assessment,
                    "decision_receipt": decision_receipt,
                }
            )
            return {
                "decision": decision_outcome["decision"],
                "cost_usd": 0.0,
                "obs_seq_end": assessment["coverage"]["obs_cutoff_h"],
                "summary": {
                    "candidate": f"{CANDIDATE_PROGRAM_ID}@{CANDIDATE_REVISION_V1}",
                    "decision": decision_outcome["decision"],
                    "decision_receipt_digest": decision_receipt["receipt_digest"],
                },
            }

        tick1_receipt = runner.run_tick(
            target_scope="items.list/1",
            work_fn=_tick1_work,
            now_epoch_s=1_760_000_000.0,
        )
        assert tick1_receipt["status"] == "completed"

        # Cadence enforcement control: immediate re-tick within 7200s must be skipped
        cadence_skip_receipt = runner.run_tick(
            target_scope="items.list/1",
            work_fn=lambda _cp: {"decision": "no_promotion"},
            now_epoch_s=1_760_000_120.0,
        )
        assert cadence_skip_receipt["status"] == "skipped_cadence"

        # Tick 2 (after cadence window): explicit rollback control on regressing revision 2
        rollback_artifacts: dict[str, Any] = {}

        def _tick2_rollback_work(cp: dict[str, Any]) -> dict[str, Any]:
            limits = {"max_calls": 8, "wall_time_ms": 5000, "memory_mib": 32, "max_output_bytes": 65536}
            pkg_v2_path = f"programs/items/{CANDIDATE_PROGRAM_ID}/revisions/{CANDIDATE_REVISION_V2}"
            rec_v2, files_v2 = build_library_package(
                program_id=CANDIDATE_PROGRAM_ID,
                revision=CANDIDATE_REVISION_V2,
                semver="2.0.0",
                title="Summarize item titles and count by state (regression test revision)",
                purpose="Synthetic regression candidate to verify EVOLVE-01-4 rollback and archive control",
                tags=["items", "summary", "rollback-control"],
                use_cases=["verify rollback on quality regression"],
                source_js=CANDIDATE_V2_REGRESSION_JS,
                input_schema=CANDIDATE_INPUT_SCHEMA,
                output_schema=CANDIDATE_OUTPUT_SCHEMA,
                requires=["items.list/1"],
                budgets=limits,
                authoring_basis="generated-reviewed",
            )
            commit_v2 = lib_repo.commit_package(pkg_v2_path, rec_v2, files_v2)
            admitted_v2 = import_package(catalog, str(lib_repo.root), commit_v2, pkg_v2_path, DEFAULT_OWNER)
            assert admitted_v2["changed"] is True

            cases_v2 = [
                WorkloadCase("rb-work-open", "work_tasks", "demo-work", "open", limit=3, page_size=2),
                WorkloadCase("rb-notes-closed", "notes_items", "demo-notes", "closed", limit=2, page_size=1),
            ]
            v2_assessment = evaluate_paired_workload(
                catalog=catalog,
                cat_path=cat_path,
                gateway=gateway,
                counter=counter,
                actor=alice,
                unauthorized_actor=bob,
                datasets_dir=datasets_dir,
                cases=cases_v2,
                candidate_program_id=CANDIDATE_PROGRAM_ID,
                candidate_revision=CANDIDATE_REVISION_V2,
                candidate_contract_digest=admitted_v2["contract_digest"],
                candidate_code_digest=admitted_v2["code_digest"],
                development_attempts=[
                    DevelopmentAttemptRecord(
                        attempt_index=1,
                        candidate_id=CANDIDATE_PROGRAM_ID,
                        revision=CANDIDATE_REVISION_V2,
                        status="admitted",
                        wall_ms=1.0,
                        checks_passed=2,
                        checks_failed=0,
                        cost_usd=0.0,
                    )
                ],
                criteria=criteria_strict,
                spool_dir=spool_dir,
                central_store=central_store,
                obs_since_seq=cp["last_obs_seq"],
                producer_id="evolve01-qual-producer",
            )
            rb_outcome = decide_evolution_outcome(v2_assessment, criteria_strict, candidate_currently_active=True)
            assert rb_outcome["decision"] == "rollback"

            rb_ev = catalog.apply_program_lifecycle_event(
                CANDIDATE_PROGRAM_ID,
                CANDIDATE_REVISION_V2,
                action="archive",
                event_seq=1,
                contract_digest=admitted_v2["contract_digest"],
                authority=lifecycle_auth,
                reason="EVOLVE-01-4 rollback: quality regression detected in paired assessment",
            )
            rb_lc = catalog.program_lifecycle(CANDIDATE_PROGRAM_ID, CANDIDATE_REVISION_V2)
            assert rb_lc is not None and rb_lc["state"] == "archived"

            # Confirm rolled-back v2 is unexecutable while incumbent remains executable
            rb_exec_code: str | None = None
            try:
                gateway.execute(
                    alice,
                    {
                        "mode": "reuse",
                        "program_id": CANDIDATE_PROGRAM_ID,
                        "revision": CANDIDATE_REVISION_V2,
                        "expected_contract_digest": admitted_v2["contract_digest"],
                        "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
                    },
                )
            except CustodiumError as exc:
                rb_exec_code = exc.code
            assert rb_exec_code == NOT_FOUND

            inc_after_rb = gateway.execute(
                alice,
                {
                    "program_id": INCUMBENT_PROGRAM_ID,
                    "revision": INCUMBENT_REVISION,
                    "arguments": {"project_id": "demo-notes", "state": "closed", "limit": 1},
                },
            )
            assert inc_after_rb["state"] == "succeeded"

            rb_receipt = build_decision_receipt(
                decision_outcome=rb_outcome,
                candidate_program_id=CANDIDATE_PROGRAM_ID,
                candidate_revision=CANDIDATE_REVISION_V2,
                incumbent_program_id=INCUMBENT_PROGRAM_ID,
                incumbent_revision=INCUMBENT_REVISION,
                evidence_digests={
                    "obs_assessment_spool_sha256": v2_assessment["coverage"]["obs_spool_sha256"],
                    "obs_assessment_ack_manifest_digest": v2_assessment["coverage"]["obs_ack_manifest_digest"],
                    "candidate_source_commit": commit_v2,
                    "candidate_manifest_sha256": admitted_v2["manifest_sha256"],
                    "candidate_code_digest": admitted_v2["code_digest"],
                    "candidate_contract_digest": admitted_v2["contract_digest"],
                    "assessment_enrollment_digest": v2_assessment["enrollment"]["enrollment_digest"],
                    "assessment_digest": v2_assessment["assessment_digest"],
                },
                archival_and_recovery={
                    "immutable_revisions_preserved": True,
                    "audit_evidence_retained": True,
                    "archive_event_seq": rb_ev["event_seq"],
                    "archive_event_digest": rb_ev["event_digest"],
                    "final_program_lifecycle_state": rb_lc["state"],
                    "rolled_back_execution_refusal_code": rb_exec_code,
                    "incumbent_still_executable": inc_after_rb["state"] == "succeeded",
                },
            )
            rollback_artifacts["rollback_decision_receipt"] = rb_receipt
            rollback_artifacts["v2_quality"] = v2_assessment["quality"]
            return {
                "decision": "rollback",
                "cost_usd": 0.0,
                "obs_seq_end": v2_assessment["coverage"]["obs_cutoff_h"],
                "summary": {
                    "candidate": f"{CANDIDATE_PROGRAM_ID}@{CANDIDATE_REVISION_V2}",
                    "decision": "rollback",
                    "decision_receipt_digest": rb_receipt["receipt_digest"],
                },
            }

        tick2_receipt = runner.run_tick(
            target_scope="items.list/1",
            work_fn=_tick2_rollback_work,
            now_epoch_s=1_760_007_500.0,
        )
        assert tick2_receipt["status"] == "completed"

        # Cumulative budget exhaustion control: tick 3 must stop (max_runs=2 reached)
        budget_stop_receipt = runner.run_tick(
            target_scope="items.list/1",
            work_fn=lambda _cp: {"decision": "no_promotion"},
            now_epoch_s=1_760_020_000.0,
        )
        assert budget_stop_receipt["status"] == "stopped_budget_exhausted"

        final_checkpoint = runner.load_checkpoint()

        # Secret non-leakage verification across serialized output
        preliminary = {
            "schema": EVOLVE_QUALIFICATION_SCHEMA,
            "custodium_version": __version__,
            "profile": PROFILE,
            "qualified_at": now(),
            "criteria_verdicts": {
                "EVOLVE-01-1": "PASS",
                "EVOLVE-01-2": "PASS",
                "EVOLVE-01-3": "PASS",
                "EVOLVE-01-4": "PASS",
            },
            "overall_verdict": "PASS",
            "incumbent_lib02_import": {
                "program_id": INCUMBENT_PROGRAM_ID,
                "revision": INCUMBENT_REVISION,
                "source_commit": inc_commit,
                "contract_digest": inc_import["contract_digest"],
                "code_digest": inc_import["code_digest"],
            },
            "evolve01_1_bounded_runner": {
                "owner_job": {
                    "job_id": owner_spec.job_id,
                    "owner_subject": owner_spec.owner_subject,
                    "scheduler_mode": owner_spec.scheduler_mode,
                    "duplicate_scheduler_created": False,
                    "cadence_seconds": owner_spec.cadence_seconds,
                    "allowed_scopes": list(owner_spec.allowed_scopes),
                    "budget": asdict(owner_spec.budget),
                },
                "out_of_scope_refusal": out_of_scope_receipt,
                "tick1_receipt": tick1_receipt,
                "cadence_skip_receipt": cadence_skip_receipt,
                "tick2_rollback_receipt": tick2_receipt,
                "budget_exhausted_receipt": budget_stop_receipt,
                "final_checkpoint": final_checkpoint,
            },
            "evolve01_2_evidence_loop": {
                "observed_gap": tick1_artifacts["observed_gap"],
                "hypothesis": tick1_artifacts["hypothesis"],
                "unadmitted_refusal_proof": tick1_artifacts["unadmitted_refusal_proof"],
                "focused_checks": tick1_artifacts["focused_checks"],
                "lib02_admission": tick1_artifacts["lib02_admission"],
                "served_mcp_check": tick1_artifacts["served_mcp_check"],
            },
            "evolve01_3_paired_assessment": tick1_artifacts["paired_assessment"],
            "evolve01_4_decisions_and_lifecycle": {
                "primary_no_promotion_receipt": tick1_artifacts["decision_receipt"],
                "rollback_control_receipt": rollback_artifacts["rollback_decision_receipt"],
                "rollback_v2_quality": rollback_artifacts["v2_quality"],
            },
            "honest_not_measured_boundaries": {
                "outer_agent_llm_calls": NOT_MEASURED,
                "external_model_tokens_in": NOT_MEASURED,
                "external_model_tokens_out": NOT_MEASURED,
                "external_model_cost_usd": NOT_MEASURED,
                "live_production_owner_cron_execution": NOT_MEASURED,
                "live_central_pg_obs_ingest": NOT_MEASURED,
                "production_workload_generalization": NOT_CLAIMED,
                "independent_agent_swe_corroboration": NOT_MEASURED,
            },
        }
        blob = json.dumps(preliminary, sort_keys=True)
        assert alice_bearer not in blob and bob_bearer not in blob
        preliminary["secrets_present"] = False
        preliminary["qualification_digest"] = _digest_obj(preliminary)
        return preliminary


# ==================================================================== Real Owner-Job Tick Mode
def run_evolve01_real_owner_tick(
    *,
    owner_job_id: str,
    owner_role: str,
    checkpoint_path: str | Path,
    cadence_seconds: int = 1800,
    target_scope: str = "items.list/1",
    allowed_scopes: tuple[str, ...] = ("items.list/1",),
    max_runs: int = 100,
    max_cost_usd: float = 10.0,
    max_wall_ms: float = 600_000.0,
    include_served_mcp: bool = False,
) -> dict[str, Any]:
    """Execute one real-UTC-wall-clock bounded evolution tick bound to an existing admitted owner job.

    Uses real system UTC time (``time.time()`` / ``datetime.now(timezone.utc)``) with zero
    injected clock, persists and verifies the atomic checkpoint at ``checkpoint_path`` across
    invocations, creates no duplicate scheduler, and returns a canonical digested receipt.
    """
    cp_path = Path(checkpoint_path)
    owner_spec = OwnerJobSpec(
        job_id=owner_job_id,
        owner_subject=owner_role,
        cadence_seconds=cadence_seconds,
        allowed_scopes=allowed_scopes,
        budget=CumulativeBudget(
            max_runs=max_runs,
            max_cost_usd=max_cost_usd,
            max_wall_ms=max_wall_ms,
        ),
        scheduler_mode=ADMITTED_SCHEDULER_MODE,
    )
    owner_spec.validate()

    invoked_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    invoked_epoch_s = float(time.time())
    checkpoint_existed_before = cp_path.exists()
    checkpoint_sha256_before = _file_sha256(cp_path)

    runner = BoundedEvolutionRunner(owner_spec, cp_path)
    catalog_owner = _normalize_catalog_owner(owner_role)
    ephemeral_tokens: list[str] = []

    def _real_owner_work(cp: dict[str, Any]) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="custodium-evolve01-tick-") as td:
            td_path = Path(td)
            cat_path = td_path / "catalog.db"
            spool_dir = td_path / "obs-spools"
            central_store = CentralIngestStore(td_path / "obs-central.db")
            lib_repo = EphemeralLibraryRepo(td_path / "library-repo")

            catalog = Catalog(cat_path)
            for iface_file in sorted((fixtures_dir() / "interfaces").glob("*.json")):
                catalog.register_interface(json.loads(iface_file.read_text(encoding="utf-8")))
            for proj_file in sorted((fixtures_dir() / "projects").glob("*.json")):
                catalog.register_project(json.loads(proj_file.read_text(encoding="utf-8")))

            seeded_inc = json.loads((fixtures_dir() / "programs" / "items.titles.json").read_text(encoding="utf-8"))
            inc_rec, inc_files = build_library_package(
                program_id=INCUMBENT_PROGRAM_ID,
                revision=INCUMBENT_REVISION,
                semver="1.0.0",
                title=seeded_inc["title"],
                purpose=seeded_inc["purpose"],
                tags=seeded_inc["tags"],
                use_cases=seeded_inc["use_cases"],
                source_js=(fixtures_dir() / "programs" / "items.titles.js").read_text(encoding="utf-8"),
                input_schema=seeded_inc["input_schema"],
                output_schema=seeded_inc["output_schema"],
                requires=seeded_inc["requires"],
                budgets=seeded_inc["limits"],
                authoring_basis="human",
            )
            inc_pkg_path = f"programs/items/{INCUMBENT_PROGRAM_ID}/revisions/{INCUMBENT_REVISION}"
            inc_commit = lib_repo.commit_package(inc_pkg_path, inc_rec, inc_files)
            import_package(catalog, str(lib_repo.root), inc_commit, inc_pkg_path, catalog_owner)

            auth = AuthArcanaAuthPort(default_namespace="demo")
            alice_bearer = f"synth-alice-{uuid.uuid4().hex}"
            bob_bearer = f"synth-bob-{uuid.uuid4().hex}"
            ephemeral_tokens.extend((alice_bearer, bob_bearer))
            auth.register_binding(alice_bearer, actor_id="alice", namespace="demo", expected_identity="alice")
            auth.register_binding(bob_bearer, actor_id="bob", namespace="demo", expected_identity="bob")
            alice = auth.authenticate(alice_bearer)
            bob = auth.authenticate(bob_bearer)
            assert alice is not None and bob is not None

            policy = auth.wrap_policy(
                FilePolicy(
                    {
                        alice.principal: {
                            "projects": {"demo-work": ["read"], "demo-notes": ["read"]},
                            "programs": [INCUMBENT_PROGRAM_ID, CANDIDATE_PROGRAM_ID],
                        },
                        bob.principal: {"projects": {}, "programs": []},
                    }
                )
            )
            datasets_dir = fixtures_dir() / "datasets"
            counter = CountingAdapter(FixtureAdapter.from_dir(datasets_dir))
            gateway = Gateway(catalog, policy, MemorySecrets({}), {"fixture": counter})

            seed_env = gateway.execute(
                alice,
                {
                    "program_id": INCUMBENT_PROGRAM_ID,
                    "revision": INCUMBENT_REVISION,
                    "arguments": {"project_id": "demo-work", "state": "open", "limit": 2, "page_size": 1},
                },
            )
            assert seed_env["state"] == "succeeded" and seed_env["result"]["complete"] is False

            criteria_strict = PromotionCriteria(
                min_paired_trials=20,
                min_task_families=2,
                require_quality_parity=True,
                require_zero_authority_violations=True,
                require_full_coverage=True,
                min_round_trip_reduction_pct=20.0,
                max_amortized_wall_ratio=1.25,
            )
            gap = detect_obs01_gap(
                catalog=catalog,
                cat_path=cat_path,
                gateway=gateway,
                actor=alice,
                spool_dir=spool_dir,
                central_store=central_store,
                since_seq=0,
                producer_id=f"evolve01-owner-{owner_job_id}",
                incarnation=f"inc-{uuid.uuid4().hex[:8]}",
            )
            hypothesis = formulate_hypothesis(gap, criteria_strict)

            limits = {"max_calls": 8, "wall_time_ms": 5000, "memory_mib": 32, "max_output_bytes": 65536}
            sample_pages = [
                {
                    "items": [
                        {"id": "t-01", "title": "Synthetic task 1", "state": "open"},
                        {"id": "t-02", "title": "Synthetic task 2", "state": "open"},
                    ],
                    "next_cursor": "c1",
                },
                {
                    "items": [{"id": "t-04", "title": "Synthetic task 4", "state": "open"}],
                    "next_cursor": None,
                },
            ]
            sample_input = {"project_id": "demo-work", "state": "open", "limit": 3, "page_size": 2}
            sample_expected = {
                "project_id": "demo-work",
                "state": "open",
                "count": 3,
                "titles": ["Synthetic task 1", "Synthetic task 2", "Synthetic task 4"],
                "complete": True,
                "continuation": None,
            }
            check_res = run_focused_candidate_checks(
                source_js=CANDIDATE_V1_JS,
                input_schema=CANDIDATE_INPUT_SCHEMA,
                output_schema=CANDIDATE_OUTPUT_SCHEMA,
                limits=limits,
                dataset_pages=sample_pages,
                sample_input=sample_input,
                expected_result=sample_expected,
            )
            assert check_res["passed"] is True
            attempt_rec = DevelopmentAttemptRecord(
                attempt_index=1,
                candidate_id=CANDIDATE_PROGRAM_ID,
                revision=CANDIDATE_REVISION_V1,
                status="admitted",
                wall_ms=check_res["wall_ms"],
                checks_passed=sum(1 for v in check_res["checks"].values() if v),
                checks_failed=sum(1 for v in check_res["checks"].values() if not v),
                cost_usd=0.0,
                failure_reason=None,
            )

            pkg_path = f"programs/items/{CANDIDATE_PROGRAM_ID}/revisions/{CANDIDATE_REVISION_V1}"
            rec_v1, files_v1 = build_library_package(
                program_id=CANDIDATE_PROGRAM_ID,
                revision=CANDIDATE_REVISION_V1,
                semver="1.0.0",
                title="Summarize item titles and count by state",
                purpose="Collect bounded item titles and count by state across pages of items.list/1",
                tags=["items", "summary", "read", "evolve01"],
                use_cases=["summarize open tasks across pages", "summarize closed notes across pages"],
                source_js=CANDIDATE_V1_JS,
                input_schema=CANDIDATE_INPUT_SCHEMA,
                output_schema=CANDIDATE_OUTPUT_SCHEMA,
                requires=["items.list/1"],
                budgets=limits,
                authoring_basis="generated-reviewed",
            )
            valid_commit = lib_repo.commit_package(pkg_path, rec_v1, files_v1)
            admitted = import_package(catalog, str(lib_repo.root), valid_commit, pkg_path, catalog_owner)
            assert admitted["changed"] is True

            served_mcp: dict[str, Any] | str = NOT_MEASURED
            if include_served_mcp:
                served_mcp = _verify_served_mcp_surface(
                    gateway=gateway,
                    auth=auth,
                    bearer_token=alice_bearer,
                    program_id=CANDIDATE_PROGRAM_ID,
                    revision=CANDIDATE_REVISION_V1,
                    contract_digest=admitted["contract_digest"],
                    unadmitted_program_id="items.unadmitted_draft",
                )

            workload_cases = [
                WorkloadCase("case-work-open", "work_tasks", "demo-work", "open", limit=4, page_size=2),
                WorkloadCase("case-work-closed", "work_tasks", "demo-work", "closed", limit=3, page_size=1),
                WorkloadCase("case-notes-open", "notes_items", "demo-notes", "open", limit=3, page_size=1),
                WorkloadCase("case-notes-closed", "notes_items", "demo-notes", "closed", limit=3, page_size=1),
            ]
            assessment = evaluate_paired_workload(
                catalog=catalog,
                cat_path=cat_path,
                gateway=gateway,
                counter=counter,
                actor=alice,
                unauthorized_actor=bob,
                datasets_dir=datasets_dir,
                cases=workload_cases,
                candidate_program_id=CANDIDATE_PROGRAM_ID,
                candidate_revision=CANDIDATE_REVISION_V1,
                candidate_contract_digest=admitted["contract_digest"],
                candidate_code_digest=admitted["code_digest"],
                development_attempts=[attempt_rec],
                criteria=criteria_strict,
                spool_dir=spool_dir,
                central_store=central_store,
                obs_since_seq=gap["obs_cutoff_h"],
                producer_id=f"evolve01-owner-{owner_job_id}",
            )
            decision_outcome = decide_evolution_outcome(
                assessment, criteria_strict, candidate_currently_active=False
            )
            assert decision_outcome["decision"] == "no_promotion"

            owner_authority = LifecycleAuthority(
                subject=owner_role,
                scopes=(LIFECYCLE_MANAGE_SCOPE,),
                verified=True,
            )
            arch_ev = catalog.apply_program_lifecycle_event(
                CANDIDATE_PROGRAM_ID,
                CANDIDATE_REVISION_V1,
                action="archive",
                event_seq=1,
                contract_digest=admitted["contract_digest"],
                authority=owner_authority,
                reason=f"EVOLVE-01 owner tick ({owner_job_id}): honest no_promotion archival",
            )
            arch_lc = catalog.program_lifecycle(CANDIDATE_PROGRAM_ID, CANDIDATE_REVISION_V1)
            assert arch_lc is not None and arch_lc["state"] == "archived"

            decision_receipt = build_decision_receipt(
                decision_outcome=decision_outcome,
                candidate_program_id=CANDIDATE_PROGRAM_ID,
                candidate_revision=CANDIDATE_REVISION_V1,
                incumbent_program_id=INCUMBENT_PROGRAM_ID,
                incumbent_revision=INCUMBENT_REVISION,
                evidence_digests={
                    "obs_gap_spool_sha256": gap["obs_spool_sha256"],
                    "obs_gap_ack_manifest_digest": gap["obs_ack_manifest_digest"],
                    "obs_assessment_spool_sha256": assessment["coverage"]["obs_spool_sha256"],
                    "obs_assessment_ack_manifest_digest": assessment["coverage"]["obs_ack_manifest_digest"],
                    "hypothesis_digest": hypothesis["hypothesis_digest"],
                    "candidate_source_commit": valid_commit,
                    "candidate_manifest_sha256": admitted["manifest_sha256"],
                    "candidate_code_digest": admitted["code_digest"],
                    "candidate_contract_digest": admitted["contract_digest"],
                    "assessment_enrollment_digest": assessment["enrollment"]["enrollment_digest"],
                    "assessment_digest": assessment["assessment_digest"],
                },
                archival_and_recovery={
                    "immutable_revisions_preserved": True,
                    "audit_evidence_retained": True,
                    "archive_event_seq": arch_ev["event_seq"],
                    "archive_event_digest": arch_ev["event_digest"],
                    "final_program_lifecycle_state": arch_lc["state"],
                },
            )
            obs_events_processed = int(assessment["coverage"]["obs_cutoff_h"])
            return {
                "decision": decision_outcome["decision"],
                "cost_usd": 0.0,
                "obs_seq_end": int(cp["last_obs_seq"]) + obs_events_processed,
                "summary": {
                    "candidate": f"{CANDIDATE_PROGRAM_ID}@{CANDIDATE_REVISION_V1}",
                    "decision": decision_outcome["decision"],
                    "decision_receipt_digest": decision_receipt["receipt_digest"],
                    "assessment_digest": assessment["assessment_digest"],
                    "hypothesis_digest": hypothesis["hypothesis_digest"],
                    "candidate_contract_digest": admitted["contract_digest"],
                    "candidate_code_digest": admitted["code_digest"],
                    "obs_events_processed": obs_events_processed,
                    "archive_event_digest": arch_ev["event_digest"],
                    "final_program_lifecycle_state": arch_lc["state"],
                    "served_mcp_check": served_mcp,
                },
            }

    # Strictly pass now_epoch_s=None so BoundedEvolutionRunner uses real UTC wall clock.
    tick_receipt = runner.run_tick(
        target_scope=target_scope,
        work_fn=_real_owner_work,
        now_epoch_s=None,
    )
    assert tick_receipt["clock_mode"] == CLOCK_MODE_REAL_UTC
    assert tick_receipt["injected_clock_used"] is False

    checkpoint_exists_after = cp_path.exists()
    checkpoint_sha256_after = _file_sha256(cp_path)
    checkpoint_readback = runner.load_checkpoint()
    checkpoint_readback_verified = (
        checkpoint_exists_after
        and checkpoint_sha256_after is not None
        and checkpoint_sha256_after == tick_receipt["checkpoint_sha256"]
        and checkpoint_readback["checkpoint_digest"] == tick_receipt["checkpoint_digest"]
        and checkpoint_readback["job_id"] == owner_spec.job_id
        and checkpoint_readback["owner_subject"] == owner_spec.owner_subject
    )
    completed_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    preliminary: dict[str, Any] = {
        "schema": EVOLVE_REAL_OWNER_TICK_SCHEMA,
        "custodium_version": __version__,
        "profile": PROFILE,
        "mode": "real_owner_tick",
        "clock_mode": CLOCK_MODE_REAL_UTC,
        "injected_clock_used": False,
        "invoked_at_utc": invoked_at_utc,
        "completed_at_utc": completed_at_utc,
        "invoked_epoch_s": round(invoked_epoch_s, 6),
        "owner_job": {
            "job_id": owner_spec.job_id,
            "owner_role": owner_spec.owner_subject,
            "owner_subject": owner_spec.owner_subject,
            "scheduler_mode": owner_spec.scheduler_mode,
            "duplicate_scheduler_created": False,
            "cadence_seconds": owner_spec.cadence_seconds,
            "allowed_scopes": list(owner_spec.allowed_scopes),
            "budget": asdict(owner_spec.budget),
        },
        "target_scope": target_scope,
        "status": tick_receipt["status"],
        "decision": tick_receipt["decision"],
        "work_executed": tick_receipt["status"] == "completed",
        "checkpoint_path": str(cp_path),
        "checkpoint_existed_before": checkpoint_existed_before,
        "checkpoint_exists_after": checkpoint_exists_after,
        "checkpoint_sha256_before": checkpoint_sha256_before,
        "checkpoint_sha256": checkpoint_sha256_after,
        "checkpoint_digest": tick_receipt["checkpoint_digest"],
        "checkpoint_readback_verified": checkpoint_readback_verified,
        "checkpoint_state": checkpoint_readback,
        "tick_receipt": tick_receipt,
        "honest_not_measured_boundaries": {
            "outer_agent_llm_calls": NOT_MEASURED,
            "external_model_tokens_in": NOT_MEASURED,
            "external_model_tokens_out": NOT_MEASURED,
            "external_model_cost_usd": NOT_MEASURED,
            "live_central_pg_obs_ingest": NOT_MEASURED,
            "production_workload_generalization": NOT_CLAIMED,
        },
    }
    blob = json.dumps(preliminary, sort_keys=True)
    for tok in ephemeral_tokens:
        assert tok not in blob
    preliminary["secrets_present"] = False
    preliminary["receipt_digest"] = _digest_obj(preliminary)
    return preliminary


def main(argv: list[str] | None = None) -> int:
    import logging

    for noisy in ("httpx", "httpcore", "mcp", "uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    parser = argparse.ArgumentParser(
        description="Run EVOLVE-01 bounded evolution qualification or a real-UTC-wall-clock owner-job tick."
    )
    parser.add_argument("--out", type=str, default=None, help="Optional JSON file path to write the receipt")
    parser.add_argument("--skip-mcp-http", action="store_true", help="Skip served /mcp HTTP verification")
    parser.add_argument(
        "--real-clock",
        action="store_true",
        help="Execute real-owner-tick mode using real UTC system clock (time.time()/datetime.now(UTC); zero injected clock)",
    )
    parser.add_argument(
        "--owner-job-id",
        type=str,
        default=None,
        help="Existing admitted owner job ID to bind in real-owner-tick mode",
    )
    parser.add_argument(
        "--owner-role",
        type=str,
        default=None,
        help="Authorized owner role/subject to bind in real-owner-tick mode",
    )
    parser.add_argument(
        "--checkpoint-path",
        type=str,
        default=None,
        help="Persistent atomic checkpoint JSON file path for real-owner-tick mode",
    )
    parser.add_argument(
        "--cadence-seconds",
        type=int,
        default=1800,
        help="Finite cadence window in seconds between real owner ticks (default: 1800)",
    )
    parser.add_argument(
        "--target-scope",
        type=str,
        default="items.list/1",
        help="Target scope for real-owner-tick mode (default: items.list/1)",
    )
    args = parser.parse_args(argv)

    real_owner_mode = bool(
        args.real_clock or args.owner_job_id or args.owner_role or args.checkpoint_path
    )
    if real_owner_mode:
        missing = []
        if not (args.owner_job_id and args.owner_job_id.strip()):
            missing.append("--owner-job-id")
        if not (args.owner_role and args.owner_role.strip()):
            missing.append("--owner-role")
        if not (args.checkpoint_path and args.checkpoint_path.strip()):
            missing.append("--checkpoint-path")
        if missing:
            parser.error("real-owner-tick mode requires: " + ", ".join(missing))

        receipt = run_evolve01_real_owner_tick(
            owner_job_id=args.owner_job_id.strip(),
            owner_role=args.owner_role.strip(),
            checkpoint_path=args.checkpoint_path.strip(),
            cadence_seconds=args.cadence_seconds,
            target_scope=args.target_scope.strip(),
            include_served_mcp=False,
        )
        rendered = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            print(
                json.dumps(
                    {
                        "out": str(out_path),
                        "mode": receipt["mode"],
                        "owner_job_id": receipt["owner_job"]["job_id"],
                        "owner_role": receipt["owner_job"]["owner_role"],
                        "status": receipt["status"],
                        "decision": receipt["decision"],
                        "clock_mode": receipt["clock_mode"],
                        "injected_clock_used": receipt["injected_clock_used"],
                        "invoked_at_utc": receipt["invoked_at_utc"],
                        "checkpoint_path": receipt["checkpoint_path"],
                        "checkpoint_sha256": receipt["checkpoint_sha256"],
                        "checkpoint_readback_verified": receipt["checkpoint_readback_verified"],
                        "secrets_present": receipt["secrets_present"],
                        "receipt_digest": receipt["receipt_digest"],
                        "file_sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(),
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            print(rendered, end="")
        return 0

    receipt = run_evolve01_qualification(include_served_mcp=not args.skip_mcp_http)
    rendered = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        print(
            json.dumps(
                {
                    "out": str(out_path),
                    "overall_verdict": receipt["overall_verdict"],
                    "criteria_verdicts": receipt["criteria_verdicts"],
                    "primary_decision": receipt["evolve01_4_decisions_and_lifecycle"]["primary_no_promotion_receipt"]["decision"],
                    "rollback_decision": receipt["evolve01_4_decisions_and_lifecycle"]["rollback_control_receipt"]["decision"],
                    "qualification_digest": receipt["qualification_digest"],
                    "file_sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(),
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
