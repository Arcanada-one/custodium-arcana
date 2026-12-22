"""Unit & fail-closed tests for TOK-02 isolated benchmark harness (custodium/tok02_bench.py)."""
from __future__ import annotations

import pytest

from custodium.tok02_bench import (
    BENCH_MODES,
    OnDemandSchemaLoader,
    run_synthetic_ab_bench,
)


def _synthetic_catalog(n: int = 30) -> dict[str, dict]:
    return {
        f"synth:op.{i:02d}": {
            "operation_id": f"op.{i:02d}",
            "input_schema": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": f"Synthetic identifier for op {i:02d}"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                },
                "required": ["id"],
                "additionalProperties": False,
            },
        }
        for i in range(n)
    }


def test_lazy_on_demand_reduces_schema_bytes_and_caches_hits() -> None:
    cat = _synthetic_catalog(30)
    steps = [
        ["synth:op.01", "synth:op.02"],
        ["synth:op.02", "synth:op.03"],
        ["synth:op.01"],
    ]
    report = run_synthetic_ab_bench(cat, steps, max_candidates=5)
    assert report["schema_version"] == "custodium.tok02-bench/1"
    assert report["steps_count"] == 3
    base = report["baseline_full_catalog"]
    cand = report["candidate_lazy_on_demand"]
    assert base["mode"] == "full_catalog"
    assert cand["mode"] == "lazy_on_demand"
    assert base["loaded_schema_ops"] == 30
    assert cand["loaded_schema_ops"] == 3
    assert cand["cache_misses"] == 3
    assert cand["cache_hits"] == 2
    assert base["cache_misses"] == 30
    assert base["cache_hits"] == 60
    assert report["delta"]["schema_bytes_saved"] > 0
    assert report["delta"]["schema_bytes_reduction_pct"] >= 85.0
    assert report["delta"]["prompt_tokens_saved_est"] > 0
    assert report["delta"]["prompt_tokens_reduction_pct"] >= 85.0


def test_retry_counter_and_zero_secret_telemetry_shape() -> None:
    cat = _synthetic_catalog(5)
    loader = OnDemandSchemaLoader(cat, mode="lazy_on_demand", max_candidates=2)
    out = loader.load_for_step(["synth:op.00"], simulate_retry=True)
    assert "synth:op.00" in out
    snap = loader.telemetry().to_dict()
    assert snap["retries"] == 1
    assert set(snap.keys()) == {
        "mode",
        "total_catalog_ops",
        "loaded_schema_ops",
        "schema_bytes_sent",
        "prompt_tokens_est",
        "cache_hits",
        "cache_misses",
        "retries",
        "elapsed_ms",
    }


def test_fail_closed_validation_guards() -> None:
    cat = _synthetic_catalog(6)
    assert BENCH_MODES == frozenset({"full_catalog", "lazy_on_demand"})

    with pytest.raises(ValueError, match="unsupported bench mode"):
        OnDemandSchemaLoader(cat, mode="invalid_mode")

    with pytest.raises(ValueError, match="max_candidates"):
        OnDemandSchemaLoader(cat, max_candidates=0)

    with pytest.raises(ValueError, match="max_candidates"):
        OnDemandSchemaLoader(cat, max_candidates=True)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="catalog_ops must be non-empty"):
        OnDemandSchemaLoader({})

    loader = OnDemandSchemaLoader(cat, mode="lazy_on_demand", max_candidates=2)
    with pytest.raises(ValueError, match="op_keys must be non-empty"):
        loader.load_for_step([])

    with pytest.raises(KeyError, match="unknown operation key"):
        loader.load_for_step(["synth:does.not.exist"])

    with pytest.raises(ValueError, match="exceeds max_candidates=2"):
        loader.load_for_step(["synth:op.00", "synth:op.01", "synth:op.02"])

    with pytest.raises(ValueError, match="workload_steps must be non-empty"):
        run_synthetic_ab_bench(cat, [])
