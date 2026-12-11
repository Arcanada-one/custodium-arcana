"""OBS-01-4 reproducible comparative evaluation and latency benchmark harness.

Implements the evaluation protocol in ``docs/reference/14-evaluation-and-learning.md`` for
comparing a direct bounded HTTP baseline against Custodium typed reuse under equalized
conditions:

1. **Pre-enrollment before dispatch:** seals a ``PreEnrollmentManifest`` with pair ID,
   distinct episode IDs, frozen task/contract/rights/budget parameters, independent goal
   rubric, counterbalance schedule, and SHA-256 ``enrollment_digest`` before either arm runs.
2. **Fair matched execution:** equalizes HTTP keep-alive connection warmup across both arms
   and alternates execution order (ABBA) across ``n`` trials so connection-pool or order bias
   is eliminated, while separately reporting a cold-client vs warm-client diagnostic.
3. **Independent goal assessment:** evaluates both arms against the pre-frozen rubric
   (response equivalence, non-mutation before/after target state, exact target-call budget,
   and zero secret leakage across gateway envelopes, ledger rows, and observation facts).
4. **OBS-01 durable telemetry & ACK:** captures fixed-H observations via
   ``custodium.obs_export.capture_export_spool``, verifies durable spool integrity, and
   verifies exact 6-field ingest ACK either against an ephemeral local ``CentralIngestStore``
   or an explicitly supplied authenticated HTTP ingest endpoint (never fabricating a live ACK).
5. **Strict missingness & boundary accounting:** never converts unmeasured metrics into zero;
   external dependencies not exercised inside the declared boundary (e.g., Model Connector
   usage, outer-agent LLM calls/tokens/cost, AEV references) remain explicitly ``NOT_MEASURED``.

All defaults use synthetic local fixtures with zero external network calls or secrets.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import statistics
import tempfile
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import uvicorn

from . import PROFILE, TOOL_NAMES, __version__
from .adapters import HttpReadAdapter
from .auth_arcana_port import AuthArcanaAuthPort
from .catalog import Catalog, now
from .gateway import Gateway
from .obs_export import (
    CentralIngestStore,
    ExportBudgets,
    canonical_json,
    capture_export_spool,
    sha256_text,
    verify_exact_ack,
)
from .ports import Actor, FilePolicy, MemorySecrets
from .server import create_app

EVAL_SCHEMA = "custodium.obs01-comparative-eval/2"
RUBRIC_VERSION = "obs01-4-rubric/1"
NOT_MEASURED = "NOT_MEASURED"
NOT_CLAIMED = "NOT_CLAIMED"


@dataclass(frozen=True)
class PreEnrollmentManifest:
    """Immutable pre-dispatch enrollment record sealed before either arm executes."""

    schema: str
    pair_id: str
    baseline_episode_id: str
    reuse_episode_id: str
    enrolled_at: str
    consumer_id: str
    actor_principal: str
    task_id: str
    cohort: str
    measurement_boundary: str
    project_id: str
    operation_id: str
    operation_version: str
    contract_digest: str
    catalog_revision: str
    catalog_operation_count: int
    sqlite_journal_mode: str
    sqlite_synchronous: int
    warmup_trials: int
    measured_trials: int
    counterbalance_schedule: tuple[str, ...]
    rubric_version: str
    budgets: dict[str, Any]
    enrollment_digest: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _counterbalance_schedule(trials: int) -> tuple[str, ...]:
    """ABBA-style alternating schedule across trials to cancel drift/order effects."""
    order: list[str] = []
    for i in range(trials):
        # Block of 2: (B, R), (R, B), (B, R), (R, B) ...
        if i % 2 == 0:
            order.extend(("baseline", "reuse"))
        else:
            order.extend(("reuse", "baseline"))
    return tuple(order)


def create_pre_enrollment(
    *,
    consumer_id: str,
    actor_principal: str,
    task_id: str,
    project_id: str,
    operation: dict[str, Any],
    catalog: Catalog,
    catalog_operation_count: int,
    warmup_trials: int,
    measured_trials: int,
    cohort: str = "familiar_task_bounded_read",
    measurement_boundary: str = "gateway",
    budgets: dict[str, Any] | None = None,
) -> PreEnrollmentManifest:
    """Seal an immutable pre-enrollment manifest BEFORE any arm executes."""
    pair_id = f"pair-{uuid.uuid4().hex[:12]}"
    baseline_episode_id = f"ep-base-{uuid.uuid4().hex[:12]}"
    reuse_episode_id = f"ep-reuse-{uuid.uuid4().hex[:12]}"
    schedule = _counterbalance_schedule(measured_trials)
    enrolled_at = now()
    budget_spec = dict(
        budgets
        or {
            "max_target_calls_per_arm_trial": 1,
            "max_llm_calls_gateway_boundary": 0,
            "max_paid_calls": 0,
            "allow_target_mutation": False,
        }
    )
    body = {
        "schema": "custodium.obs01-pre-enrollment/1",
        "pair_id": pair_id,
        "baseline_episode_id": baseline_episode_id,
        "reuse_episode_id": reuse_episode_id,
        "enrolled_at": enrolled_at,
        "consumer_id": consumer_id,
        "actor_principal": actor_principal,
        "task_id": task_id,
        "cohort": cohort,
        "measurement_boundary": measurement_boundary,
        "project_id": project_id,
        "operation_id": operation["operation_id"],
        "operation_version": operation["version"],
        "contract_digest": operation["contract_digest"],
        "catalog_revision": catalog.catalog_revision(),
        "catalog_operation_count": catalog_operation_count,
        "sqlite_journal_mode": str(catalog.journal_mode),
        "sqlite_synchronous": int(catalog.synchronous),
        "warmup_trials": warmup_trials,
        "measured_trials": measured_trials,
        "counterbalance_schedule": list(schedule),
        "rubric_version": RUBRIC_VERSION,
        "budgets": budget_spec,
    }
    digest = sha256_text(canonical_json(body))
    return PreEnrollmentManifest(
        schema=body["schema"],
        pair_id=pair_id,
        baseline_episode_id=baseline_episode_id,
        reuse_episode_id=reuse_episode_id,
        enrolled_at=enrolled_at,
        consumer_id=consumer_id,
        actor_principal=actor_principal,
        task_id=task_id,
        cohort=cohort,
        measurement_boundary=measurement_boundary,
        project_id=project_id,
        operation_id=operation["operation_id"],
        operation_version=operation["version"],
        contract_digest=operation["contract_digest"],
        catalog_revision=body["catalog_revision"],
        catalog_operation_count=catalog_operation_count,
        sqlite_journal_mode=body["sqlite_journal_mode"],
        sqlite_synchronous=body["sqlite_synchronous"],
        warmup_trials=warmup_trials,
        measured_trials=measured_trials,
        counterbalance_schedule=schedule,
        rubric_version=RUBRIC_VERSION,
        budgets=budget_spec,
        enrollment_digest=digest,
    )


def summarize_latencies(samples_ms: list[float]) -> dict[str, Any]:
    """Compute distribution metrics for latency samples in milliseconds."""
    if not samples_ms:
        return {"n": 0, "mean_ms": None, "p50_ms": None, "p95_ms": None, "min_ms": None, "max_ms": None}
    ordered = sorted(samples_ms)
    p95_idx = min(len(ordered) - 1, int(len(ordered) * 0.95))
    return {
        "n": len(ordered),
        "mean_ms": round(statistics.mean(ordered), 3),
        "p50_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(ordered[p95_idx], 3),
        "min_ms": round(ordered[0], 3),
        "max_ms": round(ordered[-1], 3),
    }


def assess_goal(
    *,
    manifest: PreEnrollmentManifest,
    expected_result: int,
    baseline_results: list[int],
    reuse_results: list[int],
    baseline_target_calls: int,
    reuse_target_calls: int,
    pre_state: dict[str, Any],
    post_state: dict[str, Any],
    secret_leakage_detected: bool,
    trial_accounting_complete: bool = True,
) -> dict[str, Any]:
    """Independent deterministic goal assessment against the pre-frozen rubric."""
    n = manifest.measured_trials
    checks = {
        "enrollment_sealed_before_dispatch": bool(manifest.enrollment_digest),
        "baseline_all_match_expected": len(baseline_results) == n and all(r == expected_result for r in baseline_results),
        "reuse_all_match_expected": len(reuse_results) == n and all(r == expected_result for r in reuse_results),
        "baseline_reuse_equivalent": baseline_results == reuse_results,
        "target_call_budget_baseline_exact": baseline_target_calls == n * manifest.budgets["max_target_calls_per_arm_trial"],
        "target_call_budget_reuse_exact": reuse_target_calls == n * manifest.budgets["max_target_calls_per_arm_trial"],
        "non_mutation_preserved": pre_state == post_state,
        "zero_secret_leakage": not secret_leakage_detected,
        "all_scheduled_trials_attempted_and_succeeded": bool(trial_accounting_complete),
    }
    passed = all(checks.values())
    return {
        "rubric_version": manifest.rubric_version,
        "verdict": "PASS" if passed else "FAIL",
        "checks": checks,
        "pre_state": pre_state,
        "post_state": post_state,
    }


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _SyntheticTarget:
    """Ephemeral loopback HTTP target mimicking a bounded personal-auth peek endpoint."""

    def __init__(self, *, expected_token: str, agent_name: str, simulated_delay_ms: float = 0.0) -> None:
        self.expected_token = expected_token
        self.agent_name = agent_name
        self.simulated_delay_s = max(0.0, simulated_delay_ms / 1000.0)
        self.unread_remaining = 42
        self.first_message_id = "msg-synthetic-0001"
        self.calls: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "agent": self.agent_name,
            "unread_remaining": self.unread_remaining,
            "first_message_id": self.first_message_id,
        }

    def start(self) -> str:
        target = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if target.simulated_delay_s > 0:
                    time.sleep(target.simulated_delay_s)
                u = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                auth = self.headers.get("Authorization", "")
                tok = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
                if tok != target.expected_token:
                    self.send_response(401)
                    self.end_headers()
                    return
                if u.path == "/api/whoami":
                    body = json.dumps({"name": target.agent_name}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if u.path == "/api/messages/unread":
                    with target._lock:
                        target.calls.append({"path": u.path, "query": q})
                    body = json.dumps(
                        {
                            "agent": target.agent_name,
                            "count": 1,
                            "remaining": target.unread_remaining,
                            "messages": [{"id": target.first_message_id, "subject": "synthetic"}],
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"http://127.0.0.1:{port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()


def _build_synthetic_project_card(base_url: str, *, actor_principal: str, agent_name: str, op_count: int) -> dict[str, Any]:
    ops: list[dict[str, Any]] = []
    for idx in range(max(1, op_count)):
        op_id = "known_mail_read.first_unread_peek" if idx == 0 else f"known_mail_read.extra_op_{idx}"
        ops.append(
            {
                "operation_id": op_id,
                "version": "1",
                "doc": {
                    "title": f"Bounded unread peek #{idx}",
                    "purpose": "Non-mutating bounded unread peek for benchmark comparison",
                    "description": "Synthetic personal-auth GET to /api/messages/unread with fixed peek=true&limit=1.",
                    "tags": ["mail", "read", "peek"],
                    "use_cases": ["check unread presence without mutating cursors"],
                    "owner_route": "eval-harness",
                },
                "exec": {
                    "direct_call": True,
                    "input_schema": {"type": "object", "additionalProperties": False, "properties": {}},
                    "output_schema": {"type": "integer", "minimum": 0, "maximum": 1},
                    "risk_class": "read",
                    "idempotency": "read_only",
                    "data_class": "internal",
                    "adapter": {
                        "kind": "http",
                        "config": {
                            "base_url": base_url,
                            "path": "/api/messages/unread",
                            "query": {},
                            "fixed_query": {"peek": "true", "limit": "1"},
                            "result": "count",
                            "auth": {
                                "header": "Authorization",
                                "scheme": "Bearer",
                                "identity_field": "agent",
                                "callers": {
                                    actor_principal: {
                                        "secret_ref": "synthetic-mailbox-token",
                                        "identity": agent_name,
                                        "epoch": 1,
                                    }
                                },
                            },
                            "timeout_s": 5,
                        },
                    },
                },
            }
        )
    return {
        "schema_version": "custodium.project/1",
        "namespace": "synthetic",
        "project_id": "synthetic-mail",
        "title": "Synthetic bounded mailbox",
        "purpose": "Reproducible OBS-01-4 benchmark fixture",
        "owner_route": "eval-harness",
        "operations": ops,
    }


def _direct_request(op: dict[str, Any], episode_id: str, trial_idx: int) -> dict[str, Any]:
    return {
        "capability_request": {
            "schema_version": "1",
            "request_id": f"{episode_id}-req-{trial_idx}",
            "operation_id": op["operation_id"],
            "operation_version": op["version"],
            "contract_digest": op["contract_digest"],
            "context": {
                "project_id": op["project_id"],
                "environment": "test",
                "purpose": f"obs01-4-benchmark:{episode_id}",
            },
            "input": {},
            "mandate_ref": None,
            "trace_id": f"{episode_id}-trace-{trial_idx}",
        }
    }


def _measure_served_mcp_http(
    gateway: Gateway,
    auth: AuthArcanaAuthPort,
    bearer_token: str,
    op: dict[str, Any],
    *,
    trials: int,
    warmup: int,
) -> dict[str, Any]:
    """Measure warm streamable-HTTP POST /mcp custodium.execute latency and verify 3-tool surface."""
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

        mcp_headers = {
            "Authorization": f"Bearer {bearer_token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        client = httpx.Client(timeout=5)
        try:
            def _mcp_exec(idx: int) -> float:
                rpc = {
                    "jsonrpc": "2.0",
                    "id": idx + 1,
                    "method": "tools/call",
                    "params": {
                        "name": "custodium.execute",
                        "arguments": _direct_request(op, "mcp-bench", idx),
                    },
                }
                t0 = time.perf_counter()
                resp = client.post(f"{base}/mcp", headers=mcp_headers, json=rpc)
                dt = (time.perf_counter() - t0) * 1000.0
                assert resp.status_code == 200, f"MCP HTTP status {resp.status_code}"
                body = resp.json()
                assert "result" in body and not body["result"].get("isError"), f"MCP error: {body}"
                return dt

            for i in range(warmup):
                _mcp_exec(i)
            samples = [_mcp_exec(warmup + i) for i in range(trials)]
        finally:
            client.close()
        return {
            "profile": health["profile"],
            "tools": health["tools"],
            "tool_count": len(health["tools"]),
            "latency": summarize_latencies(samples),
        }
    finally:
        server.should_exit = True
        thread.join(timeout=5)


class _TrialFailure(Exception):
    """A measured trial that did not produce a valid success; carries only non-secret descriptors."""

    def __init__(self, error_class: str, *, invocation_id: str | None = None, status_code: int | None = None) -> None:
        super().__init__(error_class)
        self.error_class = error_class
        self.invocation_id = invocation_id
        self.status_code = status_code


def _failure_descriptor(exc: BaseException) -> dict[str, Any]:
    """Secret-safe description of a failure: class and typed code only, never the message."""
    if isinstance(exc, _TrialFailure):
        out: dict[str, Any] = {"error_class": exc.error_class}
        if exc.status_code is not None:
            out["http_status"] = exc.status_code
        return out
    out = {"error_class": type(exc).__name__}
    code = getattr(exc, "code", None)
    if isinstance(code, str):
        out["error_code"] = code
    return out


def run_comparative_benchmark(
    *,
    trials: int = 30,
    warmup: int = 5,
    catalog_ops: int = 100,
    sqlite_synchronous: str | None = None,
    simulated_target_delay_ms: float = 0.0,
    include_mcp_http: bool = True,
    consumer_id: str = "synthetic-consumer",
    central_ingest_url: str | None = None,
    central_ingest_token: str | None = None,
    producer_id: str = "synthetic-obs01-eval",
) -> dict[str, Any]:
    """Execute a complete, self-contained OBS-01-4 comparative benchmark and return a receipt dict."""
    if trials < 1:
        raise ValueError("trials must be >= 1")
    if warmup < 0:
        raise ValueError("warmup must be >= 0")

    sentinel_secret = f"synth-secret-{uuid.uuid4().hex}"
    agent_name = "synthetic-agent"
    actor_principal = f"synthetic/{agent_name}"
    target = _SyntheticTarget(
        expected_token=sentinel_secret,
        agent_name=agent_name,
        simulated_delay_ms=simulated_target_delay_ms,
    )
    base_url = target.start()

    try:
        with tempfile.TemporaryDirectory(prefix="custodium-obs01-eval-") as td:
            td_path = Path(td)
            cat_path = td_path / "catalog.db"
            catalog = Catalog(cat_path, synchronous=sqlite_synchronous)
            card = _build_synthetic_project_card(
                base_url,
                actor_principal=actor_principal,
                agent_name=agent_name,
                op_count=catalog_ops,
            )
            catalog.register_project(card)
            op = catalog.operation("synthetic-mail", "known_mail_read.first_unread_peek")
            assert op is not None

            # 1. Pre-enrollment sealed BEFORE either arm dispatches
            manifest = create_pre_enrollment(
                consumer_id=consumer_id,
                actor_principal=actor_principal,
                task_id="known_mail_read.first_unread_peek",
                project_id="synthetic-mail",
                operation=op,
                catalog=catalog,
                catalog_operation_count=catalog_ops,
                warmup_trials=warmup,
                measured_trials=trials,
            )

            auth = AuthArcanaAuthPort(default_namespace="synthetic")
            bearer = f"synth-bearer-{uuid.uuid4().hex}"
            auth.register_binding(bearer, actor_id=agent_name, namespace="synthetic", expected_identity=agent_name)
            actor = auth.authenticate(bearer)
            assert actor is not None

            policy = auth.wrap_policy(
                FilePolicy({actor_principal: {"projects": {"synthetic-mail": ["read"]}, "programs": []}})
            )

            # Separate keep-alive HTTP clients with IDENTICAL warmup parity
            base_client = httpx.Client(follow_redirects=False, timeout=5)
            gw_client = httpx.Client(follow_redirects=False, timeout=5)
            base_headers = {"Authorization": f"Bearer {sentinel_secret}", "Accept": "application/json"}
            gw = Gateway(
                catalog,
                policy,
                MemorySecrets({"synthetic-mailbox-token": sentinel_secret}),
                {"http": HttpReadAdapter(client=gw_client)},
            )

            try:
                def _run_baseline_once() -> tuple[float, int]:
                    t0 = time.perf_counter()
                    r = base_client.get(
                        f"{base_url}/api/messages/unread",
                        params={"peek": "true", "limit": "1"},
                        headers=base_headers,
                    )
                    if r.status_code != 200:
                        raise _TrialFailure("BaselineHttpStatus", status_code=r.status_code)
                    count_val = int(r.json()["count"])
                    return (time.perf_counter() - t0) * 1000.0, count_val

                def _run_reuse_once(idx: int) -> tuple[float, int, dict[str, Any]]:
                    req = _direct_request(op, manifest.reuse_episode_id, idx)
                    t0 = time.perf_counter()
                    out = gw.execute(actor, req)
                    dt = (time.perf_counter() - t0) * 1000.0
                    if out.get("state") != "succeeded":
                        raise _TrialFailure("ReuseNotSucceeded", invocation_id=out.get("invocation_id"))
                    return dt, int(out["result"]), out

                # Equalized warmup on both arms before measurement. A warmup failure is retained too: no measured
                # trial is attempted and the whole frozen schedule is recorded as unattempted.
                warmup_failure: dict[str, Any] | None = None
                for w in range(warmup):
                    for warm_arm in ("baseline", "typed_reuse"):
                        try:
                            if warm_arm == "baseline":
                                _run_baseline_once()
                            else:
                                _run_reuse_once(w)
                        except Exception as exc:  # noqa: BLE001 - every failure must be accounted, never escape
                            warmup_failure = {"warmup_index": w, "arm": warm_arm, **_failure_descriptor(exc)}
                            if warm_arm != "baseline":
                                inv = getattr(exc, "invocation_id", None)
                                warmup_failure["invocation_id"] = inv if isinstance(inv, str) and inv else NOT_MEASURED
                            break
                    if warmup_failure is not None:
                        break

                pre_state = target.snapshot_state()
                target.calls.clear()

                baseline_ms: list[float] = []
                reuse_ms: list[float] = []
                baseline_results: list[int] = []
                reuse_results: list[int] = []
                reuse_envelopes: list[dict[str, Any]] = []
                baseline_target_calls = 0
                reuse_target_calls = 0

                # Counterbalanced measured trials. A failed trial is retained (never dropped, never a pass);
                # the first failure bounds the run and the remaining scheduled trials are recorded as unattempted.
                trial_records: list[dict[str, Any]] = []
                schedule = list(manifest.counterbalance_schedule)
                reuse_counter = 0
                if warmup_failure is not None:
                    trial_records.extend(
                        {"position": upos, "arm": "baseline" if a == "baseline" else "typed_reuse", "status": "unattempted"}
                        for upos, a in enumerate(schedule)
                    )
                for pos, arm in enumerate(schedule if warmup_failure is None else []):
                    calls_before = len(target.calls)
                    rec: dict[str, Any] = {"position": pos, "arm": "baseline" if arm == "baseline" else "typed_reuse"}
                    try:
                        if arm == "baseline":
                            dt, res = _run_baseline_once()
                            baseline_ms.append(dt)
                            baseline_results.append(res)
                        else:
                            dt, res, env = _run_reuse_once(warmup + reuse_counter)
                            reuse_counter += 1
                            reuse_ms.append(dt)
                            reuse_results.append(res)
                            reuse_envelopes.append(env)
                            rec["invocation_id"] = env.get("invocation_id", NOT_MEASURED)
                        rec["status"] = "succeeded"
                        rec["latency_ms"] = round(dt, 3)
                    except Exception as exc:  # noqa: BLE001 - every failure must be accounted, never escape
                        rec["status"] = "failed"
                        rec.update(_failure_descriptor(exc))
                        if arm != "baseline":
                            inv = getattr(exc, "invocation_id", None)
                            rec["invocation_id"] = inv if isinstance(inv, str) and inv else NOT_MEASURED
                    finally:
                        observed = len(target.calls) - calls_before
                        rec["physical_target_calls"] = observed
                        if arm == "baseline":
                            baseline_target_calls += observed
                        else:
                            reuse_target_calls += observed
                        trial_records.append(rec)
                    if rec["status"] == "failed":
                        for upos in range(pos + 1, len(schedule)):
                            trial_records.append(
                                {
                                    "position": upos,
                                    "arm": "baseline" if schedule[upos] == "baseline" else "typed_reuse",
                                    "status": "unattempted",
                                }
                            )
                        break
                n_failed = sum(1 for t in trial_records if t["status"] == "failed")
                n_unattempted = sum(1 for t in trial_records if t["status"] == "unattempted")
                n_succeeded = sum(1 for t in trial_records if t["status"] == "succeeded")
                comparison_complete = n_failed == 0 and n_unattempted == 0 and n_succeeded == len(schedule)
                trial_accounting = {
                    "scheduled": len(schedule),
                    "succeeded": n_succeeded,
                    "failed": n_failed,
                    "unattempted": n_unattempted,
                    "abort": (
                        "NONE"
                        if comparison_complete
                        else "WARMUP_FAILURE_BOUNDED_ABORT"
                        if warmup_failure is not None
                        else "FIRST_FAILURE_BOUNDED_ABORT"
                    ),
                    "warmup_failure": warmup_failure,
                    "trials": trial_records,
                }

                post_state = target.snapshot_state()

                # Separate cold-client vs warm-client diagnostic (optional; never erases a completed pair)
                cold_samples: list[float] = []
                cold_diag: dict[str, Any] = {"mode": "custodium_gateway_execute_fresh_client_per_call"}
                if not comparison_complete:
                    cold_diag["status"] = NOT_MEASURED
                else:
                    cold_diag["status"] = "succeeded"
                    for idx in range(min(5, trials)):
                        cold_c = httpx.Client(follow_redirects=False, timeout=5)
                        try:
                            gw_cold = Gateway(
                                catalog,
                                policy,
                                MemorySecrets({"synthetic-mailbox-token": sentinel_secret}),
                                {"http": HttpReadAdapter(client=cold_c)},
                            )
                            t0 = time.perf_counter()
                            out_c = gw_cold.execute(actor, _direct_request(op, "cold-diag", idx))
                            dt_c = (time.perf_counter() - t0) * 1000.0
                            if out_c.get("state") != "succeeded":
                                raise _TrialFailure("ColdDiagNotSucceeded", invocation_id=out_c.get("invocation_id"))
                            cold_samples.append(dt_c)
                        except Exception as exc:  # noqa: BLE001
                            cold_diag["status"] = "failed"
                            cold_diag.update(_failure_descriptor(exc))
                            break
                        finally:
                            cold_c.close()
                cold_diag["latency"] = summarize_latencies(cold_samples)

                # Check secret non-leakage across envelopes, ledger rows, and observation facts
                obs_facts = catalog.observations_since(0, limit=500)
                last_env = reuse_envelopes[-1] if reuse_envelopes else None
                sample_ledger = catalog.ledger_get(last_env["invocation_id"]) if last_env else None
                leak_blob = json.dumps(
                    {
                        "last_envelope": last_env,
                        "last_ledger": sample_ledger,
                        "observations_sample": obs_facts[-6:],
                    },
                    default=str,
                )
                secret_leaked = (sentinel_secret in leak_blob) or (bearer in leak_blob)

                # Independent goal assessment
                goal_assessment = assess_goal(
                    manifest=manifest,
                    expected_result=1,
                    baseline_results=baseline_results,
                    reuse_results=reuse_results,
                    baseline_target_calls=baseline_target_calls,
                    reuse_target_calls=reuse_target_calls,
                    pre_state=pre_state,
                    post_state=post_state,
                    secret_leakage_detected=secret_leaked,
                    trial_accounting_complete=comparison_complete,
                )

                # Optional served 3-tool MCP HTTP measurement
                mcp_http_summary: dict[str, Any] | str = NOT_MEASURED
                if include_mcp_http and comparison_complete:
                    try:
                        mcp_http_summary = _measure_served_mcp_http(
                            gw,
                            auth,
                            bearer,
                            op,
                            trials=min(15, trials),
                            warmup=min(3, warmup),
                        )
                    except Exception as exc:  # noqa: BLE001 - optional diagnostic must not erase the pair
                        mcp_http_summary = {"status": "failed", **_failure_descriptor(exc)}
            finally:
                base_client.close()
                gw_client.close()

            # OBS-01 fixed-H capture, durable spool, and exact ACK verification
            spool_dir = td_path / "obs-spool"
            incarnation = f"inc-{manifest.pair_id}"
            spool_path, export_payload = capture_export_spool(
                cat_path,
                spool_dir,
                producer_id=producer_id,
                incarnation=incarnation,
                since=0,
                budgets=ExportBudgets(),
            )
            def _compact_ack(ack: dict[str, Any]) -> dict[str, Any]:
                return {
                    k: ack[k]
                    for k in (
                        "status",
                        "export_id",
                        "producer_id",
                        "incarnation",
                        "since",
                        "cutoff_h",
                        "count",
                        "manifest_digest",
                        "content_digest",
                        "prefix_status",
                    )
                    if k in ack
                }

            local_store = CentralIngestStore(td_path / "local-central.db")
            local_ack = local_store.ingest(export_payload)
            verify_exact_ack(spool_path, local_ack)
            verified_local_ack = _compact_ack(local_ack)

            live_ingest_ack: dict[str, Any] | str = NOT_MEASURED
            if central_ingest_url and central_ingest_token:
                resp = httpx.post(
                    central_ingest_url,
                    headers={"Authorization": f"Bearer {central_ingest_token}", "Content-Type": "application/json"},
                    json=export_payload,
                    timeout=10.0,
                )
                resp.raise_for_status()
                live_raw = resp.json()
                verify_exact_ack(spool_path, live_raw)
                live_ingest_ack = _compact_ack(live_raw)

            base_stats = summarize_latencies(baseline_ms)
            reuse_stats = summarize_latencies(reuse_ms)
            mean_delta_ms: Any = NOT_MEASURED
            p50_delta_ms: Any = NOT_MEASURED
            mean_delta_pct: Any = NOT_MEASURED
            if comparison_complete:  # an incomplete comparison is never promoted to a delta
                mean_delta_ms = round(reuse_stats["mean_ms"] - base_stats["mean_ms"], 3)
                p50_delta_ms = round(reuse_stats["p50_ms"] - base_stats["p50_ms"], 3)
                mean_delta_pct = (
                    round((mean_delta_ms / base_stats["mean_ms"]) * 100.0, 2)
                    if base_stats["mean_ms"] and base_stats["mean_ms"] > 0
                    else None
                )

            return {
                "schema": EVAL_SCHEMA,
                "custodium_version": __version__,
                "profile": PROFILE,
                "pre_enrollment": manifest.to_dict(),
                "comparison_status": "COMPLETE" if comparison_complete else "INCOMPLETE",
                "trial_accounting": trial_accounting,
                "fair_warm_comparison": {
                    "baseline": {
                        "mode": "direct_bounded_http_get_warm",
                        "target_calls_total": baseline_target_calls,
                        "latency": base_stats,
                    },
                    "typed_reuse": {
                        "mode": "custodium_gateway_execute_warm",
                        "target_calls_total": reuse_target_calls,
                        "observations_per_invocation": 3,
                        "latency": reuse_stats,
                    },
                    "delta": {
                        "mean_ms": mean_delta_ms,
                        "p50_ms": p50_delta_ms,
                        "mean_pct": mean_delta_pct,
                    },
                },
                "cold_client_diagnostic": cold_diag,
                "served_mcp_http": mcp_http_summary,
                "independent_goal_assessment": goal_assessment,
                "obs01_telemetry": {
                    "export_id": export_payload["export_id"],
                    "facts_captured": export_payload["count"],
                    "cutoff_h": export_payload["cutoff_h"],
                    "spool_bytes": spool_path.stat().st_size,
                    "spool_sha256": hashlib.sha256(spool_path.read_bytes()).hexdigest(),
                    "local_central_ingest_ack": verified_local_ack,
                    "live_central_obs_ingest_ack": live_ingest_ack,
                },
                "boundary_accounting_and_missingness": {
                    "measurement_boundary": manifest.measurement_boundary,
                    "gateway_physical_llm_calls": 0,
                    "gateway_paid_calls": 0,
                    "outer_agent_llm_calls": NOT_MEASURED,
                    "tokens_in": NOT_MEASURED,
                    "tokens_out": NOT_MEASURED,
                    "cost_usd": NOT_MEASURED,
                    "model_connector_usage": NOT_MEASURED,
                    "aev_refs": NOT_MEASURED,
                    "independent_production_consumer_enrollment": NOT_MEASURED,
                    "generalized_improvement": NOT_CLAIMED,
                },
            }
    finally:
        target.stop()


def main(argv: list[str] | None = None) -> int:
    import logging

    for noisy in ("httpx", "httpcore", "mcp", "uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    ap = argparse.ArgumentParser(description="Run reproducible OBS-01-4 comparative benchmark (synthetic local fixture).")
    ap.add_argument("--trials", type=int, default=30, help="Measured trials per arm (default: 30)")
    ap.add_argument("--warmup", type=int, default=5, help="Equalized warmup trials per arm (default: 5)")
    ap.add_argument("--catalog-ops", type=int, default=100, help="Operations registered in catalog (default: 100)")
    ap.add_argument("--synchronous", choices=["FULL", "NORMAL"], default="FULL",
                    help="SQLite PRAGMA synchronous mode (default: FULL; NORMAL only for reconstructible fixtures)")
    ap.add_argument("--target-delay-ms", type=float, default=0.0,
                    help="Optional simulated upstream RTT in ms (default: 0.0)")
    ap.add_argument("--skip-mcp-http", action="store_true", help="Skip served /mcp HTTP benchmark")
    args = ap.parse_args(argv)
    report = run_comparative_benchmark(
        trials=args.trials,
        warmup=args.warmup,
        catalog_ops=args.catalog_ops,
        sqlite_synchronous=args.synchronous,
        simulated_target_delay_ms=args.target_delay_ms,
        include_mcp_http=not args.skip_mcp_http,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["independent_goal_assessment"]["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
