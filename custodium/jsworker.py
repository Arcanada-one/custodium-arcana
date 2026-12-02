"""Child process that evaluates one program step. Reads one JSON job on stdin, writes one JSON answer.

Running each step in its own process makes the QuickJS CPU limit count only this step's CPU time
(QuickJS measures process CPU time), lets the parent enforce a wall-clock deadline by killing the
child, and keeps a native fault in the interpreter from taking the gateway down.
"""

from __future__ import annotations

import json
import resource
import sys

import quickjs

PRELUDE = """
"use strict";
Math.random = function () { throw new Error("randomness is not available to programs"); };
Date.now = function () { throw new Error("the clock is not available to programs"); };
Date = function () { throw new Error("the clock is not available to programs"); };
"""
MAX_STACK = 512 * 1024


def main() -> int:
    job = json.loads(sys.stdin.read())
    # no new files and no child processes from this point on
    resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0)) if hasattr(resource, "RLIMIT_NPROC") else None
    ctx = quickjs.Context()
    ctx.set_memory_limit(job["memory_mib"] * 1024 * 1024)
    ctx.set_max_stack_size(MAX_STACK)
    ctx.set_time_limit(job["time_s"])
    try:
        ctx.eval(PRELUDE)
        ctx.eval(job["source"])
        out = ctx.eval("JSON.stringify(step(JSON.parse(" + json.dumps(job["input"]) + "), JSON.parse(" + json.dumps(job["state"]) + ")))")
        answer = {"ok": out}
    except quickjs.JSException as exc:
        text = str(exc).splitlines()[0][:300]
        if "interrupted" in text:
            answer = {"error": "time"}
        elif "out of memory" in text:
            answer = {"error": "memory"}
        else:
            answer = {"error": "raised", "message": text}
    sys.stdout.write(json.dumps(answer))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
