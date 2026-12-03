"""Confined program runtime.

Programs are plain JavaScript evaluated by QuickJS inside this process. The QuickJS context
has no host callables: no network, file, process, module loader, clock or randomness. A
program can only *plan*: each step receives the validated input and the results of the
previous step's capability calls, and returns either more planned calls or a final result.
The host performs every call after resolving, authorizing and validating it.

    function step(input, state) {
      // state.round: 0-based step number; state.results: answers to the previous calls;
      // state.memo: whatever the previous step returned as memo (plain JSON)
      return { calls: [{ interface: "items.list/1", project_id: input.project_id, args: {...} }], memo: {...} };
      // or: return { result: {...} };
    }

Each step runs in a fresh child process (custodium.jsworker) with memory, stack and CPU limits,
a wall-clock deadline enforced by the parent, an empty environment, and no new files or
processes. This is not a full OS sandbox: deployments that execute unreviewed or
model-generated programs should additionally run the gateway under OS-level confinement.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable


from .errors import BUDGET_EXCEEDED, PROGRAM_FAILED, CustodiumError

# the worker inherits no credentials from the gateway environment
_WORKER_ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}

@dataclass
class Limits:
    max_calls: int
    wall_time_ms: int
    memory_mib: int
    max_output_bytes: int
    max_rounds: int = 16


@dataclass
class RunTrace:
    rounds: int = 0
    calls: int = 0
    steps: list = field(default_factory=list)


def _run_step(source: str, input_json: str, state_json: str, limits: Limits, remaining_s: float) -> Any:
    job = json.dumps({"source": source, "input": input_json, "state": state_json,
                      "memory_mib": limits.memory_mib, "time_s": max(0.05, remaining_s)})
    try:
        proc = subprocess.run([sys.executable, "-I", "-m", "custodium.jsworker"], input=job, capture_output=True,
                              text=True, timeout=remaining_s + 0.5, env=_WORKER_ENV)
    except subprocess.TimeoutExpired:
        raise CustodiumError(BUDGET_EXCEEDED, "program exceeded its wall-time budget") from None
    try:
        answer = json.loads(proc.stdout)
    except ValueError:
        raise CustodiumError(PROGRAM_FAILED, f"program worker failed (exit {proc.returncode})") from None
    if not isinstance(answer, dict) or ("error" in answer) == ("ok" in answer):
        # the worker speaks exactly {"ok": "<json>"} or {"error": ...}; anything else is a failed worker, typed
        raise CustodiumError(PROGRAM_FAILED, f"program worker returned a malformed envelope (exit {proc.returncode})")
    if "error" in answer:
        if answer["error"] == "time":
            raise CustodiumError(BUDGET_EXCEEDED, "program exceeded its wall-time budget")
        if answer["error"] == "memory":
            raise CustodiumError(BUDGET_EXCEEDED, "program exceeded its memory budget")
        raise CustodiumError(PROGRAM_FAILED, f"program raised: {answer.get('message', '')}")
    out = answer["ok"]
    if not isinstance(out, str):
        raise CustodiumError(PROGRAM_FAILED, "step() must return an object")
    if len(out.encode("utf-8")) > limits.max_output_bytes:
        raise CustodiumError(BUDGET_EXCEEDED, "program output exceeded max_output_bytes")
    try:
        return json.loads(out)
    except ValueError:
        raise CustodiumError(PROGRAM_FAILED, "program worker returned output that is not JSON") from None


def run_program(
    source: str,
    program_input: dict,
    limits: Limits,
    dispatch: Callable[[list[dict]], list[Any]],
    trace: RunTrace | None = None,
    resume_state: dict | None = None,
) -> Any:
    """Drive step() until it returns a result. ``dispatch`` executes one round of planned calls."""
    trace = trace or RunTrace()
    deadline = time.monotonic() + limits.wall_time_ms / 1000.0
    input_json = json.dumps(program_input)
    state = resume_state or {"round": 0, "results": [], "memo": None}
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CustodiumError(BUDGET_EXCEEDED, "program exceeded its wall-time budget")
        if state["round"] >= limits.max_rounds:
            raise CustodiumError(BUDGET_EXCEEDED, "program exceeded its round budget")
        out = _run_step(source, input_json, json.dumps(state), limits, remaining)
        trace.rounds += 1
        if not isinstance(out, dict) or (("result" in out) == ("calls" in out)):
            raise CustodiumError(PROGRAM_FAILED, "step() must return exactly one of {result} or {calls}")
        if "result" in out:
            return out["result"]
        calls = out["calls"]
        if not isinstance(calls, list) or not calls:
            raise CustodiumError(PROGRAM_FAILED, "calls must be a non-empty array")
        if trace.calls + len(calls) > limits.max_calls:
            raise CustodiumError(BUDGET_EXCEEDED, "program exceeded its capability-call budget")
        trace.calls += len(calls)
        results = dispatch(calls)
        state = {"round": state["round"] + 1, "results": results, "memo": out.get("memo")}
