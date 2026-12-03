import threading

import pytest

from custodium.errors import CustodiumError
from custodium.runtime import Limits, run_program

LIM = Limits(max_calls=4, wall_time_ms=1500, memory_mib=16, max_output_bytes=4096)


def _run(src, dispatch=lambda calls: [{} for _ in calls], limits=LIM):
    return run_program(src, {"n": 1}, limits, dispatch)


def _err(src, **kw):
    box = {}

    def target():
        try:
            _run(src, **kw)
        except CustodiumError as exc:
            box["e"] = exc

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(10)
    assert not t.is_alive(), "the program was not stopped by its budget"
    assert "e" in box, "the program did not fail"
    return box["e"]


def _code(src, **kw):
    return _err(src, **kw).code


def test_no_ambient_capabilities():
    src = ("function step(){ return {result: [typeof require, typeof fetch, typeof process, typeof std, typeof os,"
           " typeof XMLHttpRequest, typeof import_meta, typeof setTimeout]}; }")
    assert _run(src) == ["undefined"] * 8


def test_clock_and_randomness_are_refused():
    assert _code("function step(){ return {result: Math.random()}; }") == "PROGRAM_FAILED"
    assert _code("function step(){ return {result: Date.now()}; }") == "PROGRAM_FAILED"
    assert _code("function step(){ return {result: String(new Date())}; }") == "PROGRAM_FAILED"


def test_cpu_memory_output_and_call_budgets():
    e = _err("function step(){ while(true){} }")
    assert (e.code, e.message) == ("BUDGET_EXCEEDED", "program exceeded its wall-time budget")
    roomy = Limits(max_calls=4, wall_time_ms=8000, memory_mib=16, max_output_bytes=4096)
    e = _err("function step(){ var a=[]; while(true) a.push(new Array(100000).fill(1)); }", limits=roomy)
    assert (e.code, e.message) == ("BUDGET_EXCEEDED", "program exceeded its memory budget")
    assert _code("function step(){ return {result: 'x'.repeat(10000)}; }") == "BUDGET_EXCEEDED"
    many = "function step(){ return {calls: [{},{},{},{},{}]}; }"
    assert _code(many) == "BUDGET_EXCEEDED"
    forever = "function step(s, st){ return {calls: [{}]}; }"
    assert _code(forever, limits=Limits(100, 1500, 16, 4096, max_rounds=3)) == "BUDGET_EXCEEDED"


def test_shape_errors():
    assert _code("function step(){ return {}; }") == "PROGRAM_FAILED"
    assert _code("function step(){ return {result: 1, calls: []}; }") == "PROGRAM_FAILED"
    assert _code("function step(){ throw new Error('boom'); }") == "PROGRAM_FAILED"


def test_state_crosses_steps_only_as_plain_json():
    src = """
    var leaked = 0;
    function step(input, st) {
      leaked++;
      if (st.round === 0) return {calls: [{q: 1}], memo: {seen: leaked}};
      return {result: {memo: st.memo, leaked: leaked, answer: st.results[0]}};
    }"""
    out = _run(src, dispatch=lambda calls: [{"ok": True}])
    # each step runs in a fresh context: module-level state does not survive
    assert out == {"memo": {"seen": 1}, "leaked": 1, "answer": {"ok": True}}


def test_busy_gateway_threads_do_not_shorten_a_program_budget():
    import hashlib

    stop = []

    def spin():
        while not stop:
            hashlib.sha256(b"x" * 1_000_000).digest()

    ts = [threading.Thread(target=spin, daemon=True) for _ in range(4)]
    for t in ts:
        t.start()
    try:
        # about 0.3 s of CPU in the program; a process-wide CPU clock would have tripped 1.5 s early
        src = "function step(){ var x=0; for (var i=0;i<30000000;i++) x+=i%7; return {result: x > 0}; }"
        assert run_program(src, {}, Limits(1, 1500, 16, 4096), lambda c: []) is True
    finally:
        stop.append(1)


@pytest.mark.parametrize("raw", ['{}', 'null', '[]', '{"ok":"{"}', '{"ok":"[1]"}', '{"error":7}', '"x"'])
def test_a_malformed_worker_envelope_is_a_typed_failure_and_dispatches_nothing(monkeypatch, raw):
    """C514: whatever the worker prints with exit 0, a malformed envelope is PROGRAM_FAILED, never a Python error."""
    import subprocess

    import custodium.runtime as rt

    monkeypatch.setattr(rt.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a[0] if a else [], 0, stdout=raw, stderr=""))

    def dispatch(calls):
        raise AssertionError("dispatch must not be called")

    with pytest.raises(CustodiumError) as e:
        run_program("function step(){ return {result: 1}; }", {}, LIM, dispatch)
    assert e.value.code == "PROGRAM_FAILED"
