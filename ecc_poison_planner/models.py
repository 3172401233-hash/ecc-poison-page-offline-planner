"""Core domain types for ECC poison-page offline planning."""

from __future__ import annotations

import zlib
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple

PAGE_SIZE = 4096
KiB = 1024
MiB = 1024 * KiB


class Severity(str, Enum):
    CORRECTABLE = "correctable"
    UNCORRECTABLE = "uncorrectable"


class FrameState(str, Enum):
    FREE = "free"
    ACTIVE = "active"
    MIGRATION_SOURCE = "migration_source"
    MIGRATION_TARGET = "migration_target"
    QUARANTINED = "quarantined"


class ReferenceKind(str, Enum):
    PROCESS_MAPPING = "process_mapping"
    DMA = "dma"
    NUMA_MIGRATION = "numa_migration"


class ReferenceState(str, Enum):
    ACTIVE = "active"
    DRAINING = "draining"
    FENCED = "fenced"
    REMAPPED = "remapped"
    RELEASED = "released"
    TERMINATED = "terminated"


class MigrationStatus(str, Enum):
    PENDING = "pending"
    COPYING = "copying"
    COPY_COMPLETE = "copy_complete"
    VERIFYING = "verifying"
    VERIFIED = "verified"
    VERIFICATION_FAILED = "verification_failed"
    COMMITTING = "committing"
    COMMITTED = "committed"
    ABORTED = "aborted"
    FAILED = "failed"


class IncidentStatus(str, Enum):
    DETECTED = "detected"
    FENCED = "fenced"
    DRAINING = "draining"
    MIGRATING = "migrating"
    COMMITTING = "committing"
    CONVERGED = "converged"
    UNRECOVERABLE = "unrecoverable"


class ActionStatus(str, Enum):
    PLANNED = "planned"
    BLOCKED = "blocked"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class EccPlannerError(RuntimeError):
    """Base class for deterministic planner/safety errors."""


class SafetyViolation(EccPlannerError):
    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.details = details


class PageAccessBlocked(EccPlannerError):
    """An access was blocked by a poison/fence gate."""

    def __init__(self, pfn: int, reason: str, *, detected_data_error: bool = False) -> None:
        super().__init__(f"pfn={pfn}: {reason}")
        self.pfn = pfn
        self.reason = reason
        self.detected_data_error = detected_data_error


class UncorrectableDataError(PageAccessBlocked):
    def __init__(self, pfn: int, syndrome: str = "") -> None:
        super().__init__(
            pfn,
            f"uncorrectable ECC data is explicitly poisoned ({syndrome or 'unknown'})",
            detected_data_error=True,
        )
        self.syndrome = syndrome


class StaleMappingError(PageAccessBlocked):
    def __init__(self, mapping_id: str, pfn: int, epoch: int, current_epoch: int) -> None:
        super().__init__(pfn, f"mapping {mapping_id} epoch {epoch} is stale; current {current_epoch}")
        self.mapping_id = mapping_id
        self.epoch = epoch
        self.current_epoch = current_epoch


class MemoryCapExceeded(EccPlannerError):
    def __init__(self, category: str, used: int, limit: int) -> None:
        super().__init__(f"{category} memory cap exceeded: {used} > {limit}")
        self.category = category
        self.used = used
        self.limit = limit


@dataclass(frozen=True)
class PolicyConfig:
    """All safety and SLO limits are explicit and deterministic."""

    page_size: int = PAGE_SIZE
    deadline_seconds: float = 5.0
    tick_seconds: float = 0.1
    migration_bandwidth_bytes_per_tick: int = 1024
    dma_quiesce_ticks: int = 2
    mapping_barrier_ticks: int = 1

    max_offline_pages: int = 64
    max_migration_frames: int = 64
    max_active_migrations: int = 16
    max_error_samples: int = 1024
    error_sample_charge_bytes: int = 192
    error_sample_cap_bytes: int = 256 * KiB
    max_event_log: int = 4096

    allocation_samples: int = 20_000
    baseline_alloc_latency_us: float = 82.0
    p99_increase_limit_ratio: float = 0.15
    memory_recovery_ratio: float = 0.90

    def validate(self) -> None:
        if self.page_size <= 0 or self.page_size % 64 != 0:
            raise ValueError("page_size must be a positive multiple of 64")
        if self.deadline_seconds <= 0:
            raise ValueError("deadline_seconds must be positive")
        if self.tick_seconds <= 0:
            raise ValueError("tick_seconds must be positive")
        if self.migration_bandwidth_bytes_per_tick <= 0:
            raise ValueError("migration bandwidth must be positive")
        if self.max_offline_pages <= 0 or self.max_migration_frames <= 0:
            raise ValueError("page caps must be positive")
        if self.max_error_samples * self.error_sample_charge_bytes > self.error_sample_cap_bytes:
            raise ValueError("error sample ring cannot fit its byte cap")
        if not 0.0 < self.p99_increase_limit_ratio < 1.0:
            raise ValueError("P99 ratio must be between 0 and 1")
        if not 0.0 < self.memory_recovery_ratio <= 1.0:
            raise ValueError("memory recovery ratio must be in (0, 1]")

    @property
    def offline_cap_bytes(self) -> int:
        return self.max_offline_pages * self.page_size

    @property
    def migration_cap_bytes(self) -> int:
        return self.max_migration_frames * self.page_size

    @property
    def error_sample_cap_count(self) -> int:
        return min(
            self.max_error_samples,
            self.error_sample_cap_bytes // self.error_sample_charge_bytes,
        )


@dataclass
class EccEvent:
    event_id: str
    time: float
    pfn: int
    severity: Severity
    count: int = 1
    syndrome: str = ""
    source: str = "memory-controller"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "time": self.time,
            "pfn": self.pfn,
            "severity": self.severity.value,
            "count": self.count,
            "syndrome": self.syndrome,
            "source": self.source,
        }


@dataclass
class ErrorSample:
    sample_id: str
    pfn: int
    time: float
    severity: Severity
    count: int
    syndrome: str
    charge_bytes: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "pfn": self.pfn,
            "time": self.time,
            "severity": self.severity.value,
            "count": self.count,
            "syndrome": self.syndrome,
            "charged_bytes": self.charge_bytes,
        }


class BoundedErrorSampleLog:
    """Fixed-capacity ring of compact ECC samples."""

    def __init__(self, config: PolicyConfig) -> None:
        self.config = config
        self._samples: Deque[ErrorSample] = deque(maxlen=config.error_sample_cap_count)
        self.evicted = 0

    def append(self, sample: ErrorSample) -> None:
        if len(self._samples) == self._samples.maxlen:
            self.evicted += 1
        self._samples.append(sample)

    def __len__(self) -> int:
        return len(self._samples)

    def __iter__(self):
        return iter(self._samples)

    @property
    def charged_bytes(self) -> int:
        return len(self._samples) * self.config.error_sample_charge_bytes

    def to_list(self) -> List[Dict[str, Any]]:
        return [sample.to_dict() for sample in self._samples]


@dataclass
class PhysicalFrame:
    pfn: int
    node: int = 0
    state: FrameState = FrameState.ACTIVE
    data: bytearray = field(default_factory=lambda: bytearray(PAGE_SIZE))
    checksum: int = 0
    poisoned: bool = False
    poison_cachelines: Tuple[int, ...] = ()
    ecc_severity: Optional[Severity] = None
    logical_page_id: Optional[str] = None

    def __post_init__(self) -> None:
        if len(self.data) != PAGE_SIZE:
            raise ValueError("PhysicalFrame data must be exactly one page")
        if self.checksum == 0:
            self.checksum = zlib.crc32(self.data) & 0xFFFFFFFF

    def refresh_checksum(self) -> int:
        self.checksum = zlib.crc32(self.data) & 0xFFFFFFFF
        return self.checksum

    def verify_checksum(self, expected: Optional[int] = None) -> bool:
        actual = zlib.crc32(self.data) & 0xFFFFFFFF
        if expected is None:
            return actual == self.checksum
        return actual == expected

    def mark_ecc_fault(self, severity: Severity, cachelines: Iterable[int] = ()) -> None:
        self.ecc_severity = severity
        self.poison_cachelines = tuple(sorted(set(cachelines)))
        if severity is Severity.UNCORRECTABLE:
            self.poisoned = True

    def snapshot(self) -> bytes:
        return bytes(self.data)

    def restore(self, data: bytes) -> None:
        if len(data) != PAGE_SIZE:
            raise ValueError("migration snapshot has wrong page length")
        self.data = bytearray(data)
        self.refresh_checksum()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pfn": self.pfn,
            "node": self.node,
            "state": self.state.value,
            "checksum": self.checksum,
            "poisoned": self.poisoned,
            "poison_cachelines": list(self.poison_cachelines),
            "ecc_severity": self.ecc_severity.value if self.ecc_severity else None,
            "logical_page_id": self.logical_page_id,
        }


@dataclass
class Reference:
    ref_id: str
    kind: ReferenceKind
    owner: str
    pfn: int
    logical_page_id: str = ""
    epoch: int = 0
    state: ReferenceState = ReferenceState.ACTIVE
    created_at: float = 0.0
    detail: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ref_id": self.ref_id,
            "kind": self.kind.value,
            "owner": self.owner,
            "pfn": self.pfn,
            "logical_page_id": self.logical_page_id,
            "epoch": self.epoch,
            "state": self.state.value,
            "created_at": self.created_at,
            "detail": self.detail,
        }


@dataclass
class DmaTransfer:
    transfer_id: str
    ref_id: str
    pfn: int
    direction: str = "bidirectional"
    length: int = PAGE_SIZE
    status: str = "running"
    started_at: float = 0.0
    finished_at: Optional[float] = None
    outcome: str = "pending"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "transfer_id": self.transfer_id,
            "ref_id": self.ref_id,
            "pfn": self.pfn,
            "direction": self.direction,
            "length": self.length,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "outcome": self.outcome,
        }


@dataclass
class Migration:
    migration_id: str
    logical_page_id: str
    source_pfn: int
    target_pfn: int
    target_node: int = 1
    status: MigrationStatus = MigrationStatus.PENDING
    epoch: int = 1
    bytes_copied: int = 0
    expected_checksum: Optional[int] = None
    target_checksum: Optional[int] = None
    created_at: float = 0.0
    updated_at: float = 0.0
    reason: str = "numa_balance"
    dirty_ranges: List[Tuple[int, int]] = field(default_factory=list)
    copy_attempts: int = 0

    @property
    def copy_complete(self) -> bool:
        return self.bytes_copied >= PAGE_SIZE

    def to_dict(self) -> Dict[str, Any]:
        return {
            "migration_id": self.migration_id,
            "logical_page_id": self.logical_page_id,
            "source_pfn": self.source_pfn,
            "target_pfn": self.target_pfn,
            "target_node": self.target_node,
            "status": self.status.value,
            "epoch": self.epoch,
            "bytes_copied": self.bytes_copied,
            "expected_checksum": self.expected_checksum,
            "target_checksum": self.target_checksum,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "reason": self.reason,
            "dirty_ranges": self.dirty_ranges,
            "copy_attempts": self.copy_attempts,
        }


@dataclass
class ActionRecord:
    order: int
    action_id: str
    action: str
    status: ActionStatus = ActionStatus.PLANNED
    pfn: Optional[int] = None
    time: Optional[float] = None
    detail: str = ""
    gate: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "order": self.order,
            "action_id": self.action_id,
            "action": self.action,
            "status": self.status.value,
            "pfn": self.pfn,
            "time": self.time,
            "detail": self.detail,
            "gate": self.gate,
        }


@dataclass
class Incident:
    incident_id: str
    pfn: int
    severity: Severity
    detected_at: float
    deadline_at: float
    status: IncidentStatus = IncidentStatus.DETECTED
    event_ids: List[str] = field(default_factory=list)
    actions: List[ActionRecord] = field(default_factory=list)
    gate_times: Dict[str, float] = field(default_factory=dict)
    affected_service_ids: List[str] = field(default_factory=list)
    authoritative_pfn: Optional[int] = None
    recovered: bool = False
    data_loss_detected: bool = False
    convergence_seconds: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "pfn": self.pfn,
            "severity": self.severity.value,
            "detected_at": self.detected_at,
            "deadline_at": self.deadline_at,
            "status": self.status.value,
            "event_ids": self.event_ids,
            "actions": [action.to_dict() for action in self.actions],
            "gate_times": self.gate_times,
            "affected_service_ids": self.affected_service_ids,
            "authoritative_pfn": self.authoritative_pfn,
            "recovered": self.recovered,
            "data_loss_detected": self.data_loss_detected,
            "convergence_seconds": self.convergence_seconds,
        }


def jsonable(value: Any) -> Any:
    """Convert domain objects to JSON-safe plain data."""
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (bytearray, bytes)):
        return value.hex()
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return jsonable(value.to_dict())
    if isinstance(value, dict):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [jsonable(item) for item in value]
    return value
