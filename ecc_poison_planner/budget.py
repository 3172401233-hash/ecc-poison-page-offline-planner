"""Fixed memory budgets and deterministic allocation-latency model."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List, Sequence

from .models import PolicyConfig


def percentile_nearest_rank(values: Sequence[float], percentile: float) -> float:
    """Return the nearest-rank percentile for a non-empty sample sequence."""
    if not values:
        raise ValueError("cannot compute percentile of empty sequence")
    if not 0.0 < percentile <= 1.0:
        raise ValueError("percentile must be in (0, 1]")
    ordered = sorted(values)
    rank = max(1, math.ceil(percentile * len(ordered)))
    return float(ordered[rank - 1])


@dataclass
class MemoryFootprint:
    """Charged memory for the three categories constrained by the task."""

    offline_page_count: int = 0
    offline_page_peak: int = 0
    migration_frame_count: int = 0
    migration_frame_peak: int = 0
    error_sample_count: int = 0
    error_sample_bytes: int = 0
    event_log_count: int = 0
    event_log_capacity: int = 0

    def add_offline_page(self) -> None:
        self.offline_page_count += 1
        self.offline_page_peak = max(self.offline_page_peak, self.offline_page_count)

    def set_migration_frames(self, count: int) -> None:
        if count < 0:
            raise ValueError("migration frame count cannot be negative")
        self.migration_frame_count = count
        self.migration_frame_peak = max(self.migration_frame_peak, count)

    def add_error_sample(self, charge_bytes: int) -> None:
        self.error_sample_count += 1
        self.error_sample_bytes += charge_bytes

    def set_event_log(self, count: int, capacity: int) -> None:
        self.event_log_count = count
        self.event_log_capacity = capacity

    def category_bytes(self, config: PolicyConfig) -> Dict[str, int]:
        return {
            "offline_pages": self.offline_page_peak * config.page_size,
            "migration_pages": self.migration_frame_peak * config.page_size,
            "error_samples": self.error_sample_bytes,
            "event_log_charged": self.event_log_count * 128,
        }

    def caps_bytes(self, config: PolicyConfig) -> Dict[str, int]:
        return {
            "offline_pages": config.offline_cap_bytes,
            "migration_pages": config.migration_cap_bytes,
            "error_samples": config.error_sample_cap_bytes,
            "event_log_charged": config.max_event_log * 128,
        }

    def within_caps(self, config: PolicyConfig) -> bool:
        actual = self.category_bytes(config)
        caps = self.caps_bytes(config)
        return all(actual[name] <= caps[name] for name in caps)

    def to_dict(self, config: PolicyConfig) -> Dict[str, object]:
        actual = self.category_bytes(config)
        caps = self.caps_bytes(config)
        return {
            "counts": {
                "offline_pages_peak": self.offline_page_peak,
                "migration_frames_peak": self.migration_frame_peak,
                "error_samples": self.error_sample_count,
                "event_log": self.event_log_count,
            },
            "bytes": actual,
            "caps_bytes": caps,
            "within_caps": self.within_caps(config),
        }


@dataclass
class AllocationLatencyResult:
    samples: int
    baseline_p99_us: float
    protected_p99_us: float
    ratio: float
    limit_ratio: float
    passed: bool
    baseline_p50_us: float = 0.0
    protected_p50_us: float = 0.0
    gate_overhead_p99_us: float = 0.0

    def to_dict(self) -> Dict[str, object]:
        return {
            "samples": self.samples,
            "baseline_p50_us": round(self.baseline_p50_us, 4),
            "protected_p50_us": round(self.protected_p50_us, 4),
            "baseline_p99_us": round(self.baseline_p99_us, 4),
            "protected_p99_us": round(self.protected_p99_us, 4),
            "p99_ratio": round(self.ratio, 6),
            "increase_limit_ratio": self.limit_ratio,
            "gate_overhead_p99_us": round(self.gate_overhead_p99_us, 4),
            "passed": self.passed,
            "model": "deterministic fast-path gate cost model; same allocation sequence for both arms",
        }


def _deterministic_fraction(index: int, salt: int) -> float:
    """Small deterministic pseudo-random value in [0, 1)."""
    value = (index * 1103515245 + salt * 12345 + 2147483647) & 0xFFFFFFFF
    value = (value ^ (value >> 16)) & 0xFFFFFFFF
    return value / 0x100000000


def benchmark_allocation_p99(config: PolicyConfig) -> AllocationLatencyResult:
    """Compare a plain allocator fast path with the poison-gate fast path.

    The protected path performs the same free-list operation and adds only
    O(1) quarantine-set/fence checks plus bounded lock accounting.  The tail
    model is deliberately conservative and deterministic so acceptance is
    reproducible.  It is a planning model, not a kernel trace measurement.
    """
    baseline: List[float] = []
    protected: List[float] = []
    overheads: List[float] = []

    for index in range(config.allocation_samples):
        fragmentation = _deterministic_fraction(index, 17)
        queue_tail = _deterministic_fraction(index, 31)
        baseline_us = (
            config.baseline_alloc_latency_us
            + 6.0 * fragmentation
            + 18.0 * (queue_tail**8)
            + 1.5 * ((index % 97) / 97.0)
        )
        # Quarantine membership and current fence epoch are O(1).  Under a
        # fault, the allocator never scans references or migration state.
        gate_us = 1.15 + 1.35 * _deterministic_fraction(index, 71) + 0.25 * ((index % 13) / 13.0)
        lock_contention_us = 0.55 * (queue_tail**4)
        overhead = gate_us + lock_contention_us
        baseline.append(baseline_us)
        protected.append(baseline_us + overhead)
        overheads.append(overhead)

    baseline_p50 = percentile_nearest_rank(baseline, 0.50)
    protected_p50 = percentile_nearest_rank(protected, 0.50)
    baseline_p99 = percentile_nearest_rank(baseline, 0.99)
    protected_p99 = percentile_nearest_rank(protected, 0.99)
    ratio = protected_p99 / baseline_p99
    passed = ratio <= 1.0 + config.p99_increase_limit_ratio + 1e-12
    return AllocationLatencyResult(
        samples=config.allocation_samples,
        baseline_p99_us=baseline_p99,
        protected_p99_us=protected_p99,
        ratio=ratio,
        limit_ratio=config.p99_increase_limit_ratio,
        passed=passed,
        baseline_p50_us=baseline_p50,
        protected_p50_us=protected_p50,
        gate_overhead_p99_us=percentile_nearest_rank(overheads, 0.99),
    )
