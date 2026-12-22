"""TOK-02 isolated benchmark harness: toggleable lazy on-demand schema loader & zero-secret telemetry.

Strictly isolated bench module (zero changes to PolicyPort, AuthPort, Gateway, or production config).
Designed for synthetic A/B comparison between:
  - ``full_catalog`` (baseline fallback: sends all operation schemas upfront)
  - ``lazy_on_demand`` (loads & caches only the schemas needed for each step, bounded by ``max_candidates``)

Telemetry records ONLY structural counts, byte sizes, token estimates, cache hits/misses, retries,
and elapsed milliseconds — never prompt contents, arguments, outputs, or secrets.
"""
from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

BENCH_MODES = frozenset({"full_catalog", "lazy_on_demand"})
DEFAULT_MAX_CANDIDATES = 5


@dataclass(frozen=True)
class ZeroSecretTelemetry:
    """Zero-content, zero-secret per-run telemetry snapshot."""

    mode: str
    total_catalog_ops: int
    loaded_schema_ops: int
    schema_bytes_sent: int
    prompt_tokens_est: int
    cache_hits: int
    cache_misses: int
    retries: int
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "total_catalog_ops": self.total_catalog_ops,
            "loaded_schema_ops": self.loaded_schema_ops,
            "schema_bytes_sent": self.schema_bytes_sent,
            "prompt_tokens_est": self.prompt_tokens_est,
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "retries": self.retries,
            "elapsed_ms": round(self.elapsed_ms, 3),
        }


def _schema_byte_len(schema: Mapping[str, Any]) -> int:
    return len(json.dumps(schema, sort_keys=True, separators=(",", ":")).encode("utf-8"))


class OnDemandSchemaLoader:
    """Toggleable schema loader for isolated TOK-02 A/B benchmarking."""

    def __init__(
        self,
        catalog_ops: Mapping[str, Mapping[str, Any]],
        *,
        mode: str = "lazy_on_demand",
        max_candidates: int = DEFAULT_MAX_CANDIDATES,
    ) -> None:
        if mode not in BENCH_MODES:
            raise ValueError(f"unsupported bench mode {mode!r}; expected one of {sorted(BENCH_MODES)}")
        if not isinstance(max_candidates, int) or isinstance(max_candidates, bool) or max_candidates <= 0:
            raise ValueError("max_candidates must be a positive integer")
        if not catalog_ops:
            raise ValueError("catalog_ops must be non-empty")
        self._catalog: dict[str, dict[str, Any]] = {
            k: dict(v) for k, v in sorted(catalog_ops.items())
        }
        self.mode = mode
        self.max_candidates = max_candidates
        self._cache: dict[str, dict[str, Any]] = {}
        self._schema_bytes_sent = 0
        self._cache_hits = 0
        self._cache_misses = 0
        self._retries = 0
        self._elapsed_ms = 0.0

    def load_for_step(
        self,
        op_keys: Sequence[str],
        *,
        simulate_retry: bool = False,
    ) -> dict[str, dict[str, Any]]:
        t0 = time.perf_counter()
        if not op_keys:
            raise ValueError("op_keys must be non-empty")
        unique_keys = list(dict.fromkeys(op_keys))
        for key in unique_keys:
            if key not in self._catalog:
                raise KeyError(f"unknown operation key {key!r}")

        if simulate_retry:
            self._retries += 1

        if self.mode == "full_catalog":
            for key, schema in self._catalog.items():
                if key in self._cache:
                    self._cache_hits += 1
                else:
                    self._cache_misses += 1
                    self._cache[key] = schema
                    self._schema_bytes_sent += _schema_byte_len(schema)
            result = {k: self._cache[k] for k in unique_keys}
        else:
            if len(unique_keys) > self.max_candidates:
                raise ValueError(
                    f"requested {len(unique_keys)} candidates exceeds max_candidates={self.max_candidates}"
                )
            result = {}
            for key in unique_keys:
                if key in self._cache:
                    self._cache_hits += 1
                else:
                    self._cache_misses += 1
                    schema = self._catalog[key]
                    self._cache[key] = schema
                    self._schema_bytes_sent += _schema_byte_len(schema)
                result[key] = self._cache[key]

        self._elapsed_ms += (time.perf_counter() - t0) * 1000.0
        return result

    def telemetry(self) -> ZeroSecretTelemetry:
        return ZeroSecretTelemetry(
            mode=self.mode,
            total_catalog_ops=len(self._catalog),
            loaded_schema_ops=len(self._cache),
            schema_bytes_sent=self._schema_bytes_sent,
            prompt_tokens_est=math.ceil(self._schema_bytes_sent / 4),
            cache_hits=self._cache_hits,
            cache_misses=self._cache_misses,
            retries=self._retries,
            elapsed_ms=self._elapsed_ms,
        )


def run_synthetic_ab_bench(
    catalog_ops: Mapping[str, Mapping[str, Any]],
    workload_steps: Sequence[Sequence[str]],
    *,
    max_candidates: int = DEFAULT_MAX_CANDIDATES,
) -> dict[str, Any]:
    """Run identical synthetic workload in full_catalog vs lazy_on_demand and return zero-secret diff."""
    if not workload_steps:
        raise ValueError("workload_steps must be non-empty")

    full_loader = OnDemandSchemaLoader(catalog_ops, mode="full_catalog", max_candidates=max_candidates)
    lazy_loader = OnDemandSchemaLoader(catalog_ops, mode="lazy_on_demand", max_candidates=max_candidates)

    for step in workload_steps:
        full_loader.load_for_step(step)
        lazy_loader.load_for_step(step)

    t_full = full_loader.telemetry()
    t_lazy = lazy_loader.telemetry()
    bytes_saved = t_full.schema_bytes_sent - t_lazy.schema_bytes_sent
    tokens_saved = t_full.prompt_tokens_est - t_lazy.prompt_tokens_est
    bytes_pct = round((bytes_saved / t_full.schema_bytes_sent) * 100.0, 2) if t_full.schema_bytes_sent else 0.0
    tokens_pct = round((tokens_saved / t_full.prompt_tokens_est) * 100.0, 2) if t_full.prompt_tokens_est else 0.0

    return {
        "schema_version": "custodium.tok02-bench/1",
        "steps_count": len(workload_steps),
        "baseline_full_catalog": t_full.to_dict(),
        "candidate_lazy_on_demand": t_lazy.to_dict(),
        "delta": {
            "schema_bytes_saved": bytes_saved,
            "schema_bytes_reduction_pct": bytes_pct,
            "prompt_tokens_saved_est": tokens_saved,
            "prompt_tokens_reduction_pct": tokens_pct,
        },
    }
