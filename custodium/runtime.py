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

Each step runs in a fresh context with memory, stack and CPU time limits. This is a language
boundary inside one OS process, not an OS sandbox: deployments that execute untrusted or
model-generated programs should additionally run the gateway with OS-level confinement.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import quickjs

from .errors import BUDGET_EXCEEDED, PROGRAM_FAILED, CustodiumError

PRELUDE = """
"use strict";
Math.random = function () { throw new Error("randomness is not available to programs"); };
Date.now = function () { throw new Error("the clock is not available to programs"); };
Date = function () { throw new Error("the clock is not available to programs"); };
"""

MAX_STACK = 512 * 1024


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
    ctx = quickjs.Context()
    ctx.set_memory_limit(limits.memory_mib * 1024 * 1024)
    ctx.set_max_stack_size(MAX_STACK)
    ctx.set_time_limit(max(0.05, remaining_s))
    try:
        ctx.eval(PRELUDE)
        ctx.eval(source)
        out = ctx.eval(
            "JSON.stringify(step(JSON.parse(" + json.dumps(input_json) + "), JSON.parse(" + json.dumps(state_json) + ")))"
        )
    except quickjs.JSException as exc:
        text = str(exc).splitlines()[0][:300]
        if "interrupted" in text:
            raise CustodiumError(BUDGET_EXCEEDED, "program exceeded its wall-time budget") from None
        if "out of memory" in text:
            raise CustodiumError(BUDGET_EXCEEDED, "program exceeded its memory budget") from None
        raise CustodiumError(PROGRAM_FAILED, f"program raised: {text}") from None
    if not isinstance(out, str):
        raise CustodiumError(PROGRAM_FAILED, "step() must return an object")
    if len(out.encode("utf-8")) > limits.max_output_bytes:
        raise CustodiumError(BUDGET_EXCEEDED, "program output exceeded max_output_bytes")
    return json.loads(out)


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
