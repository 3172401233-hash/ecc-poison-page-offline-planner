"""Thread-safe poison-page coordination and migration state machine."""

from __future__ import annotations

import threading
import zlib
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Tuple

from .budget import MemoryFootprint
from .memory import MemoryPool, ReclaimResult
from .models import (
    PAGE_SIZE,
    ActionRecord,
    ActionStatus,
    BoundedErrorSampleLog,
    DmaTransfer,
    EccEvent,
    ErrorSample,
    FrameState,
    Incident,
    IncidentStatus,
    MemoryCapExceeded,
    Migration,
    MigrationStatus,
    PageAccessBlocked,
    PhysicalFrame,
    PolicyConfig,
    Reference,
    ReferenceKind,
    ReferenceState,
    Severity,
    SafetyViolation,
    StaleMappingError,
    UncorrectableDataError,
)

TERMINAL_MIGRATION_STATES = {
    MigrationStatus.COMMITTED,
    MigrationStatus.ABORTED,
    MigrationStatus.FAILED,
    MigrationStatus.VERIFICATION_FAILED,
}


@dataclass
class LogicalAuthority:
    page_id: str
    authority_pfn: Optional[int] = None
    epoch: int = 0
    checksum: Optional[int] = None
    state: str = "active"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "page_id": self.page_id,
            "authority_pfn": self.authority_pfn,
            "epoch": self.epoch,
            "checksum": self.checksum,
            "state": self.state,
        }


@dataclass
class ReadResult:
    pfn: int
    epoch: int
    data: bytes
    checksum: int
    refreshed: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"pfn": self.pfn, "epoch": self.epoch, "checksum": self.checksum, "refreshed": self.refreshed}


class PoisonPageController:
    """Coordinates fences, references, migrations, commits, and pool gates."""

    def __init__(
        self,
        config: Optional[PolicyConfig] = None,
        pool: Optional[MemoryPool] = None,
        *,
        clock: float = 0.0,
        total_memory_bytes: int = 512 * 1024 * 1024,
    ) -> None:
        self.config = config or PolicyConfig()
        self.config.validate()
        self.pool = pool or MemoryPool(total_bytes=total_memory_bytes, config=self.config)
        self.clock = float(clock)
        self.samples = BoundedErrorSampleLog(self.config)
        self.event_log: Deque[Dict[str, Any]] = deque(maxlen=self.config.max_event_log)
        self.footprint = MemoryFootprint(event_log_capacity=self.config.max_event_log)
        self.logical_pages: Dict[str, LogicalAuthority] = {}
        self.references: Dict[str, Reference] = {}
        self.transfers: Dict[str, DmaTransfer] = {}
        self.migrations: Dict[str, Migration] = {}
        self.incidents: Dict[str, Incident] = {}
        self.metrics: Dict[str, int] = {
            "ecc_events": 0,
            "correctable_events": 0,
            "uncorrectable_events": 0,
            "samples": 0,
            "fenced_access_attempts": 0,
            "detected_data_errors": 0,
            "silent_corrupt_deliveries": 0,
            "stale_mapping_reads": 0,
            "mappings_refreshed": 0,
            "dma_access_blocked": 0,
            "allocator_rejections": 0,
            "recycle_rejections": 0,
            "migrations_started": 0,
            "migrations_committed": 0,
            "migrations_failed": 0,
            "authority_commits": 0,
            "unsafe_race_attempts_blocked": 0,
        }
        self.safety_violations: Deque[Dict[str, Any]] = deque(maxlen=1024)
        self._id_counter = 0
        self._lock = threading.RLock()
        self._sync_footprint()

    # ------------------------------------------------------------------ basics

    def _next_id(self, prefix: str) -> str:
        self._id_counter += 1
        return f"{prefix}-{self._id_counter:04d}"

    def advance(self, seconds: float) -> None:
        if seconds < 0:
            raise ValueError("clock cannot move backwards")
        self.clock += seconds

    def log_event(self, kind: str, **payload: Any) -> Dict[str, Any]:
        event = {"time": round(self.clock, 6), "kind": kind, **payload}
        self.event_log.append(event)
        self.footprint.set_event_log(len(self.event_log), self.config.max_event_log)
        return event

    def _record_violation(self, code: str, message: str, **details: Any) -> None:
        self.safety_violations.append(
            {"time": self.clock, "code": code, "message": message, "details": details}
        )
        self.metrics["unsafe_race_attempts_blocked"] += 1
        self.log_event("SAFETY_GATE_BLOCK", code=code, message=message, **details)

    def _sync_footprint(self) -> None:
        migration_frames = sum(
            1
            for frame in self.pool.frames.values()
            if frame.state in (FrameState.MIGRATION_SOURCE, FrameState.MIGRATION_TARGET)
        )
        self.footprint.set_migration_frames(migration_frames)
        self.footprint.error_sample_count = len(self.samples)
        self.footprint.error_sample_bytes = self.samples.charged_bytes
        self.footprint.set_event_log(len(self.event_log), self.config.max_event_log)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            self._sync_footprint()
            return {
                "time": self.clock,
                "available_bytes": self.pool.available_bytes,
                "frames": {pfn: frame.to_dict() for pfn, frame in sorted(self.pool.frames.items())},
                "logical_pages": {key: value.to_dict() for key, value in self.logical_pages.items()},
                "references": {key: value.to_dict() for key, value in self.references.items()},
                "transfers": {key: value.to_dict() for key, value in self.transfers.items()},
                "migrations": {key: value.to_dict() for key, value in self.migrations.items()},
                "incidents": {key: value.to_dict() for key, value in self.incidents.items()},
                "metrics": dict(self.metrics),
                "footprint": self.footprint.to_dict(self.config),
            }

    # ------------------------------------------------------------- bootstrap

    def register_logical_page(self, page_id: str, pfn: int, checksum: Optional[int] = None) -> LogicalAuthority:
        with self._lock:
            frame = self.pool.get(pfn)
            if frame is None:
                raise KeyError(f"pfn {pfn} has no physical frame")
            authority = LogicalAuthority(
                page_id=page_id,
                authority_pfn=pfn,
                epoch=1,
                checksum=checksum if checksum is not None else frame.checksum,
                state="active",
            )
            self.logical_pages[page_id] = authority
            frame.logical_page_id = page_id
            return authority

    def add_mapping(
        self,
        map_id: str,
        pid: int,
        pfn: int,
        logical_page_id: str,
        *,
        created_at: Optional[float] = None,
    ) -> Reference:
        with self._lock:
            logical = self.logical_pages.get(logical_page_id)
            epoch = logical.epoch if logical is not None else 0
            ref = Reference(
                ref_id=map_id,
                kind=ReferenceKind.PROCESS_MAPPING,
                owner=f"pid:{pid}",
                pfn=pfn,
                logical_page_id=logical_page_id,
                epoch=epoch,
                state=ReferenceState.ACTIVE,
                created_at=self.clock if created_at is None else created_at,
                detail={"pid": pid},
            )
            self.references[map_id] = ref
            self.log_event("MAPPING_REGISTERED", map_id=map_id, pid=pid, pfn=pfn, logical_page_id=logical_page_id)
            return ref

    def add_dma_lease(
        self,
        dma_id: str,
        device: str,
        pfn: int,
        *,
        logical_page_id: str = "",
        created_at: Optional[float] = None,
    ) -> Reference:
        with self._lock:
            ref = Reference(
                ref_id=dma_id,
                kind=ReferenceKind.DMA,
                owner=device,
                pfn=pfn,
                logical_page_id=logical_page_id,
                epoch=self.logical_pages.get(logical_page_id).epoch if logical_page_id and logical_page_id in self.logical_pages else 0,
                state=ReferenceState.ACTIVE,
                created_at=self.clock if created_at is None else created_at,
                detail={"device": device},
            )
            self.references[dma_id] = ref
            self.log_event("DMA_LEASE_REGISTERED", dma_id=dma_id, device=device, pfn=pfn)
            return ref

    def start_dma_transfer(
        self,
        transfer_id: str,
        dma_id: str,
        *,
        pfn: Optional[int] = None,
        direction: str = "bidirectional",
        length: int = PAGE_SIZE,
    ) -> DmaTransfer:
        with self._lock:
            lease = self.references[dma_id]
            target_pfn = lease.pfn if pfn is None else pfn
            transfer = DmaTransfer(
                transfer_id=transfer_id,
                ref_id=dma_id,
                pfn=target_pfn,
                direction=direction,
                length=length,
                status="running",
                started_at=self.clock,
            )
            self.transfers[transfer_id] = transfer
            self.log_event("DMA_TRANSFER_STARTED", transfer_id=transfer_id, dma_id=dma_id, pfn=target_pfn)
            return transfer

    def complete_dma_transfer(self, transfer_id: str, outcome: str = "completed") -> DmaTransfer:
        with self._lock:
            transfer = self.transfers[transfer_id]
            transfer.status = "completed" if outcome == "completed" else "aborted"
            transfer.outcome = outcome
            transfer.finished_at = self.clock
            self.log_event("DMA_TRANSFER_TERMINAL", transfer_id=transfer_id, outcome=outcome, pfn=transfer.pfn)
            return transfer

    def perform_dma_transfer(self, transfer_id: str) -> DmaTransfer:
        """Model a device issuing access through an existing transfer/lease."""
        with self._lock:
            transfer = self.transfers[transfer_id]
            frame = self.pool.get(transfer.pfn)
            if frame is None or frame.state is FrameState.QUARANTINED or frame.poisoned:
                self.metrics["dma_access_blocked"] += 1
                self._record_violation(
                    "DMA_ACCESS_TO_FENCED_PAGE",
                    f"DMA transfer {transfer_id} attempted pfn {transfer.pfn} after fence",
                    transfer_id=transfer_id,
                    pfn=transfer.pfn,
                )
                transfer.status = "blocked"
                transfer.outcome = "blocked_by_poison_gate"
                transfer.finished_at = self.clock
                raise PageAccessBlocked(transfer.pfn, "DMA access blocked by poison fence")
            transfer.outcome = "allowed_before_fence_or_to_authority"
            self.log_event("DMA_ACCESS_ALLOWED", transfer_id=transfer_id, pfn=transfer.pfn)
            return transfer

    # ------------------------------------------------------------- migrations

    def start_migration(
        self,
        migration_id: str,
        logical_page_id: str,
        source_pfn: int,
        *,
        target_node: int = 1,
        reason: str = "numa_balance",
        target_pfn: Optional[int] = None,
        copied_bytes: int = 0,
    ) -> Migration:
        with self._lock:
            if migration_id in self.migrations:
                return self.migrations[migration_id]
            active = [m for m in self.migrations.values() if m.status not in TERMINAL_MIGRATION_STATES]
            if len(active) >= self.config.max_active_migrations:
                raise MemoryCapExceeded("active_migrations", len(active), self.config.max_active_migrations)

            current_migration_frames = sum(
                1
                for frame in self.pool.frames.values()
                if frame.state in (FrameState.MIGRATION_SOURCE, FrameState.MIGRATION_TARGET)
            )
            if current_migration_frames + 2 > self.config.max_migration_frames:
                raise MemoryCapExceeded(
                    "migration_pages",
                    current_migration_frames + 2,
                    self.config.max_migration_frames,
                )

            source = self.pool.get(source_pfn)
            if source is None:
                raise KeyError(f"source pfn {source_pfn} missing")
            logical = self.logical_pages.get(logical_page_id)
            expected_checksum = source.checksum

            if target_pfn is None:
                target = self.pool.allocate(node=target_node, logical_page_id=logical_page_id)
                target_pfn = target.pfn
            else:
                target = self.pool.allocate_fixed(target_pfn, node=target_node, logical_page_id=logical_page_id)

            source.state = FrameState.MIGRATION_SOURCE
            target.state = FrameState.MIGRATION_TARGET
            copied = min(max(0, copied_bytes), PAGE_SIZE)
            migration = Migration(
                migration_id=migration_id,
                logical_page_id=logical_page_id,
                source_pfn=source_pfn,
                target_pfn=target_pfn,
                target_node=target_node,
                status=MigrationStatus.COPYING if copied < PAGE_SIZE else MigrationStatus.COPY_COMPLETE,
                epoch=(logical.epoch + 1 if logical is not None else 2),
                bytes_copied=copied,
                expected_checksum=expected_checksum,
                created_at=self.clock,
                updated_at=self.clock,
                reason=reason,
                copy_attempts=1,
            )
            self.migrations[migration_id] = migration
            self.references[f"ref-{migration_id}-source"] = Reference(
                ref_id=f"ref-{migration_id}-source",
                kind=ReferenceKind.NUMA_MIGRATION,
                owner=migration_id,
                pfn=source_pfn,
                logical_page_id=logical_page_id,
                epoch=migration.epoch,
                state=ReferenceState.ACTIVE,
                created_at=self.clock,
                detail={"target_pfn": target_pfn},
            )
            self.metrics["migrations_started"] += 1
            self.log_event(
                "MIGRATION_STARTED",
                migration_id=migration_id,
                source_pfn=source_pfn,
                target_pfn=target_pfn,
                copied_bytes=copied,
                reason=reason,
            )
            self._sync_footprint()
            return migration

    def write_source_page(self, pfn: int, data: bytes, offset: int = 0) -> None:
        with self._lock:
            frame = self.pool.get(pfn)
            if frame is None:
                raise KeyError(f"pfn {pfn} missing")
            end = offset + len(data)
            if end > PAGE_SIZE:
                raise ValueError("write exceeds page")
            frame.data[offset:end] = data
            frame.refresh_checksum()
            for migration in self.migrations.values():
                if migration.source_pfn == pfn and migration.status not in TERMINAL_MIGRATION_STATES:
                    migration.dirty_ranges.append((offset, end))
            self.log_event("SOURCE_WRITE_DURING_MIGRATION", pfn=pfn, offset=offset, length=len(data))

    def advance_migration(self, migration_id: str, bytes_budget: Optional[int] = None) -> Migration:
        with self._lock:
            migration = self.migrations[migration_id]
            if migration.status in TERMINAL_MIGRATION_STATES:
                return migration
            source = self.pool.get(migration.source_pfn)
            target = self.pool.get(migration.target_pfn)
            if source is None or target is None:
                raise KeyError("migration frame missing")
            if source.state.value == "quarantined" or source.poisoned:
                self.metrics["migrations_failed"] += 1
                migration.status = MigrationStatus.FAILED
                migration.updated_at = self.clock
                raise PageAccessBlocked(migration.source_pfn, "cannot copy from quarantined poisoned source")

            budget = self.config.migration_bandwidth_bytes_per_tick if bytes_budget is None else bytes_budget
            if migration.status in {MigrationStatus.PENDING, MigrationStatus.COPYING}:
                migration.status = MigrationStatus.COPYING
                start = migration.bytes_copied
                end = min(PAGE_SIZE, start + max(0, budget))
                target.data[start:end] = source.data[start:end]
                migration.bytes_copied = end
                migration.copy_attempts += 1
                migration.updated_at = self.clock
                if end >= PAGE_SIZE:
                    migration.status = MigrationStatus.COPY_COMPLETE
                    target.refresh_checksum()
                    migration.target_checksum = target.checksum
                    self.log_event("MIGRATION_COPY_COMPLETE", migration_id=migration_id, target_pfn=target.pfn)
            self._sync_footprint()
            return migration

    def catch_up_dirty_ranges(self, migration_id: str) -> Migration:
        with self._lock:
            migration = self.migrations[migration_id]
            source = self.pool.get(migration.source_pfn)
            target = self.pool.get(migration.target_pfn)
            if source is None or target is None:
                raise KeyError("migration frame missing")
            for start, end in migration.dirty_ranges:
                target.data[start:end] = source.data[start:end]
            migration.dirty_ranges.clear()
            target.refresh_checksum()
            migration.target_checksum = target.checksum
            migration.updated_at = self.clock
            return migration

    def verify_migration(self, migration_id: str) -> bool:
        with self._lock:
            migration = self.migrations[migration_id]
            self.catch_up_dirty_ranges(migration_id)
            source = self.pool.get(migration.source_pfn)
            target = self.pool.get(migration.target_pfn)
            if source is None or target is None:
                raise KeyError("migration frame missing")
            migration.status = MigrationStatus.VERIFYING
            target_crc = zlib.crc32(target.data) & 0xFFFFFFFF
            source_crc = zlib.crc32(source.data) & 0xFFFFFFFF if not source.poisoned else source.checksum
            ok = target_crc == source_crc and not target.poisoned and len(target.data) == PAGE_SIZE
            migration.target_checksum = target_crc
            migration.updated_at = self.clock
            if ok:
                migration.status = MigrationStatus.VERIFIED
                self.log_event("MIGRATION_VERIFIED", migration_id=migration_id, checksum=target_crc)
                for incident in self.incidents.values():
                    if incident.pfn == migration.source_pfn and "replica_verified" not in incident.gate_times:
                        incident.gate_times["replica_verified"] = self.clock
                        self._add_action(
                            incident,
                            f"verify-replica-{migration.source_pfn}",
                            "VERIFY_MIGRATION_REPLICA",
                            ActionStatus.COMPLETED,
                            f"migration={migration_id} checksum={target_crc}",
                            "DESTINATION_CHECKSUM_MATCHES_KNOWN_GOOD_SOURCE",
                        )
            else:
                migration.status = MigrationStatus.VERIFICATION_FAILED
                self.metrics["migrations_failed"] += 1
                self.log_event(
                    "MIGRATION_VERIFICATION_FAILED",
                    migration_id=migration_id,
                    target_crc=target_crc,
                    source_crc=source_crc,
                    target_poisoned=target.poisoned,
                )
            return ok

    def commit_migration(self, migration_id: str) -> Migration:
        with self._lock:
            migration = self.migrations[migration_id]
            if migration.status is not MigrationStatus.VERIFIED:
                raise SafetyViolation(
                    "COMMIT_WITHOUT_VERIFICATION",
                    f"migration {migration_id} is {migration.status.value}",
                    migration_id=migration_id,
                )
            logical = self.logical_pages[migration.logical_page_id]
            old_pfn = logical.authority_pfn
            migration.status = MigrationStatus.COMMITTING
            migration.updated_at = self.clock

            # Atomic linearization point: one logical page gets one authority.
            logical.authority_pfn = migration.target_pfn
            logical.epoch += 1
            logical.checksum = migration.target_checksum
            logical.state = "active"
            migration.epoch = logical.epoch
            migration.status = MigrationStatus.COMMITTED

            target = self.pool.get(migration.target_pfn)
            if target is not None:
                target.state = FrameState.ACTIVE
                target.logical_page_id = logical.page_id

            source = self.pool.get(migration.source_pfn)
            if source is not None and source.state is not FrameState.QUARANTINED and not source.poisoned:
                source.state = FrameState.ACTIVE

            for ref in self.references.values():
                if ref.logical_page_id == logical.page_id and ref.kind is ReferenceKind.PROCESS_MAPPING:
                    # Keep the old epoch so a stale client is detectable until refresh.
                    ref.state = ReferenceState.ACTIVE if ref.state is not ReferenceState.FENCED else ReferenceState.FENCED
            source_ref = self.references.get(f"ref-{migration_id}-source")
            if source_ref is not None:
                source_ref.state = ReferenceState.RELEASED

            self.metrics["migrations_committed"] += 1
            self.metrics["authority_commits"] += 1
            for incident in self.incidents.values():
                if incident.pfn == migration.source_pfn and "authority_commit" not in incident.gate_times:
                    incident.gate_times["authority_commit"] = self.clock
                    incident.authoritative_pfn = migration.target_pfn
                    self._add_action(
                        incident,
                        f"commit-authority-{migration.source_pfn}",
                        "ATOMIC_COMMIT_UNIQUE_AUTHORITY",
                        ActionStatus.COMPLETED,
                        f"old={old_pfn} new={logical.authority_pfn} epoch={logical.epoch}",
                        "ONE_LOGICAL_PAGE_ONE_AUTHORITY_EPOCH_CAS",
                    )
            self.log_event(
                "AUTHORITY_COMMIT",
                migration_id=migration_id,
                logical_page_id=logical.page_id,
                old_authority_pfn=old_pfn,
                new_authority_pfn=logical.authority_pfn,
                epoch=logical.epoch,
            )
            self._sync_footprint()
            return migration

    def offline_correctable_page(self, pfn: int, *, syndrome: str = "ce-growth") -> PhysicalFrame:
        """Quarantine a CE-prone source after a verified soft migration."""
        with self._lock:
            if pfn not in self.pool.quarantined_pfns and len(self.pool.quarantined_pfns) >= self.config.max_offline_pages:
                raise MemoryCapExceeded(
                    "offline_pages",
                    len(self.pool.quarantined_pfns) + 1,
                    self.config.max_offline_pages,
                )
            frame = self.pool.quarantine(pfn, Severity.CORRECTABLE)
            self.footprint.add_offline_page()
            self.log_event("CORRECTABLE_PAGE_OFFLINED", pfn=pfn, syndrome=syndrome)
            self._sync_footprint()
            return frame

    def refresh_mapping(self, map_id: str) -> Reference:
        with self._lock:
            ref = self.references[map_id]
            if ref.kind is not ReferenceKind.PROCESS_MAPPING:
                raise ValueError(f"{map_id} is not a process mapping")
            logical = self.logical_pages.get(ref.logical_page_id)
            if logical is None or logical.authority_pfn is None:
                raise KeyError(f"logical page {ref.logical_page_id} has no authority")
            old_pfn = ref.pfn
            ref.pfn = logical.authority_pfn
            ref.epoch = logical.epoch
            ref.state = ReferenceState.ACTIVE
            self.metrics["mappings_refreshed"] += 1
            self.log_event("MAPPING_REFRESHED", map_id=map_id, old_pfn=old_pfn, new_pfn=ref.pfn, epoch=ref.epoch)
            return ref

    def remap_dma_lease(self, dma_id: str, new_pfn: int, *, logical_page_id: str = "") -> Reference:
        with self._lock:
            old = self.references[dma_id]
            old.state = ReferenceState.REMAPPED
            new_id = f"{dma_id}#remap-{self._id_counter}"
            logical = self.logical_pages.get(logical_page_id or old.logical_page_id)
            new_ref = Reference(
                ref_id=new_id,
                kind=ReferenceKind.DMA,
                owner=old.owner,
                pfn=new_pfn,
                logical_page_id=logical_page_id or old.logical_page_id,
                epoch=logical.epoch if logical is not None else old.epoch,
                state=ReferenceState.ACTIVE,
                created_at=self.clock,
                detail={"remapped_from": dma_id, "old_pfn": old.pfn},
            )
            self.references[new_id] = new_ref
            self.log_event("DMA_REMAPPED", old_lease=dma_id, new_lease=new_id, old_pfn=old.pfn, new_pfn=new_pfn)
            return new_ref

    # ------------------------------------------------------------- fault handling

    def report_ecc_event(self, event: EccEvent) -> Optional[Incident]:
        with self._lock:
            self.clock = max(self.clock, float(event.time))
            self.metrics["ecc_events"] += 1
            sample = ErrorSample(
                sample_id=self._next_id("sample"),
                pfn=event.pfn,
                time=event.time,
                severity=event.severity,
                count=event.count,
                syndrome=event.syndrome,
                charge_bytes=self.config.error_sample_charge_bytes,
            )
            self.samples.append(sample)
            self.metrics["samples"] = len(self.samples)
            self.log_event("ECC_EVENT", **event.to_dict())

            frame = self.pool.get(event.pfn)
            if frame is not None:
                frame.mark_ecc_fault(event.severity, {0, 1} if event.severity is Severity.UNCORRECTABLE else ())

            if event.severity is Severity.CORRECTABLE:
                self.metrics["correctable_events"] += 1
                self._sync_footprint()
                return None

            self.metrics["uncorrectable_events"] += 1
            incident_id = f"incident-pfn-{event.pfn}"
            existing = self.incidents.get(incident_id)
            if existing is not None:
                existing.event_ids.append(event.event_id)
                return existing

            incident = Incident(
                incident_id=incident_id,
                pfn=event.pfn,
                severity=Severity.UNCORRECTABLE,
                detected_at=float(event.time),
                deadline_at=float(event.time) + self.config.deadline_seconds,
                event_ids=[event.event_id],
            )
            self.incidents[incident_id] = incident
            self._fence_pfn(event.pfn, incident)
            self._sync_footprint()
            return incident

    def _add_action(self, incident: Incident, action_id: str, action: str, status: ActionStatus, detail: str, gate: str = "") -> ActionRecord:
        record = ActionRecord(
            order=len(incident.actions) + 1,
            action_id=action_id,
            action=action,
            status=status,
            pfn=incident.pfn,
            time=self.clock,
            detail=detail,
            gate=gate,
        )
        incident.actions.append(record)
        return record

    def _fence_pfn(self, pfn: int, incident: Incident) -> None:
        if len(self.pool.quarantined_pfns) >= self.config.max_offline_pages:
            raise MemoryCapExceeded(
                "offline_pages",
                len(self.pool.quarantined_pfns) + 1,
                self.config.max_offline_pages,
            )
        frame = self.pool.quarantine(pfn, Severity.UNCORRECTABLE, cachelines={0, 1})
        self.footprint.add_offline_page()
        incident.status = IncidentStatus.FENCED
        incident.gate_times["fence"] = self.clock

        for ref in self.references.values():
            if ref.pfn != pfn or ref.state in {ReferenceState.RELEASED, ReferenceState.REMAPPED, ReferenceState.TERMINATED}:
                continue
            if ref.kind is ReferenceKind.DMA:
                ref.state = ReferenceState.DRAINING
            elif ref.kind is ReferenceKind.PROCESS_MAPPING:
                ref.state = ReferenceState.FENCED
            else:
                ref.state = ReferenceState.FENCED

        self._add_action(
            incident,
            f"fence-pfn-{pfn}",
            "FENCE_PHYSICAL_PAGE",
            ActionStatus.COMPLETED,
            f"frame state={frame.state.value}; poisoned={frame.poisoned}",
            "PFN_QUARANTINED_AND_ALLOCATOR_EXCLUDED",
        )
        self.log_event("POISON_FENCE_COMPLETE", incident_id=incident.incident_id, pfn=pfn)

    def quiesce_dma(self, pfn: int) -> int:
        with self._lock:
            unfinished = [
                transfer
                for transfer in self.transfers.values()
                if transfer.pfn == pfn and transfer.status in {"pending", "running"}
            ]
            for transfer in unfinished:
                transfer.status = "aborted"
                transfer.outcome = "quiesced_by_fence"
                transfer.finished_at = self.clock
            for ref in self.references.values():
                if ref.pfn == pfn and ref.kind is ReferenceKind.DMA and ref.state is ReferenceState.DRAINING:
                    ref.state = ReferenceState.FENCED

            for incident in self.incidents.values():
                if incident.pfn == pfn and "dma_quiesced" not in incident.gate_times:
                    incident.gate_times["dma_quiesced"] = self.clock
                    self._add_action(
                        incident,
                        f"dma-quiesce-{pfn}",
                        "QUIESCE_DMA",
                        ActionStatus.COMPLETED,
                        f"terminated_or_drained={len(unfinished)}",
                        "NO_OUTSTANDING_DMA_TO_OLD_PFN",
                    )
            self.log_event("DMA_QUIESCED", pfn=pfn, unfinished=len(unfinished))
            return len(unfinished)

    def barrier_mappings(self, pfn: int) -> int:
        with self._lock:
            count = 0
            for ref in self.references.values():
                if ref.pfn == pfn and ref.kind is ReferenceKind.PROCESS_MAPPING and ref.state is ReferenceState.ACTIVE:
                    ref.state = ReferenceState.FENCED
                    count += 1
            for incident in self.incidents.values():
                if incident.pfn == pfn and "mapping_barrier" not in incident.gate_times:
                    incident.gate_times["mapping_barrier"] = self.clock
                    self._add_action(
                        incident,
                        f"mapping-barrier-{pfn}",
                        "BARRIER_PROCESS_MAPPINGS",
                        ActionStatus.COMPLETED,
                        f"fenced={count}",
                        "ALL_OLD_MAPPING_EPOCHS_FENCED",
                    )
            return count

    def read_mapping(self, map_id: str, *, refresh: bool = True) -> ReadResult:
        with self._lock:
            ref = self.references[map_id]
            if ref.kind is not ReferenceKind.PROCESS_MAPPING:
                raise ValueError(f"{map_id} is not a process mapping")
            logical = self.logical_pages.get(ref.logical_page_id) if ref.logical_page_id else None
            refreshed = False

            if logical is not None and logical.authority_pfn is not None and ref.epoch < logical.epoch:
                self.metrics["stale_mapping_reads"] += 1
                if not refresh:
                    self.metrics["fenced_access_attempts"] += 1
                    raise StaleMappingError(map_id, ref.pfn, ref.epoch, logical.epoch)
                self.refresh_mapping(map_id)
                refreshed = True

            if ref.state is ReferenceState.FENCED and not refreshed:
                frame = self.pool.get(ref.pfn)
                if frame is not None and frame.poisoned:
                    self.metrics["detected_data_errors"] += 1
                    raise UncorrectableDataError(ref.pfn, "mapping read hit fenced UCE page")
                self.metrics["fenced_access_attempts"] += 1
                raise PageAccessBlocked(ref.pfn, f"mapping {map_id} is fenced")

            pfn = ref.pfn
            frame = self.pool.get(pfn)
            if frame is None:
                raise PageAccessBlocked(pfn, "mapping frame missing")
            if frame.state is FrameState.QUARANTINED or frame.poisoned:
                self.metrics["detected_data_errors"] += 1
                raise UncorrectableDataError(pfn, "resolved authority is poisoned")
            if frame.state is FrameState.MIGRATION_TARGET:
                self.metrics["fenced_access_attempts"] += 1
                raise PageAccessBlocked(pfn, "migration target is not committed authority")
            return ReadResult(pfn=pfn, epoch=ref.epoch, data=frame.snapshot(), checksum=frame.checksum, refreshed=refreshed)

    def read_physical(self, pfn: int) -> bytes:
        with self._lock:
            frame = self.pool.get(pfn)
            if frame is None:
                raise PageAccessBlocked(pfn, "physical frame missing")
            if frame.poisoned or frame.ecc_severity is Severity.UNCORRECTABLE:
                self.metrics["detected_data_errors"] += 1
                raise UncorrectableDataError(pfn, getattr(frame, "poison_cachelines", ()))
            if frame.state is FrameState.QUARANTINED:
                self.metrics["fenced_access_attempts"] += 1
                raise PageAccessBlocked(pfn, "frame is quarantined")
            return frame.snapshot()

    def allocate_normal(self, *, pfn: Optional[int] = None) -> PhysicalFrame:
        try:
            return self.pool.allocate(pfn=pfn)
        except PageAccessBlocked:
            self.metrics["allocator_rejections"] += 1
            raise

    def attempt_allocate_pfn(self, pfn: int) -> PhysicalFrame:
        try:
            frame = self.pool.allocate_fixed(pfn)
            self._record_violation("FAULT_PFN_ALLOCATED", f"fault pfn {pfn} was allocated", pfn=pfn)
            return frame
        except PageAccessBlocked as exc:
            self.metrics["allocator_rejections"] += 1
            self._record_violation("FAULT_PFN_ALLOCATION_BLOCKED", str(exc), pfn=pfn)
            raise

    def recycle_page(self, pfn: int) -> ReclaimResult:
        with self._lock:
            active_refs = sum(
                1
                for ref in self.references.values()
                if ref.pfn == pfn and ref.state in {ReferenceState.ACTIVE, ReferenceState.DRAINING}
            )
            active_migration = any(
                migration.source_pfn == pfn and migration.status not in TERMINAL_MIGRATION_STATES
                for migration in self.migrations.values()
            )
            result = self.pool.recycle(pfn, reference_count=active_refs, active_migration=active_migration)
            if not result.allowed:
                self.metrics["recycle_rejections"] += 1
                self._record_violation("PREMATURE_RECYCLE_BLOCKED", result.reason, pfn=pfn)
            return result

    def converge_incident(self, incident_id: str, *, recovered: bool = True, data_loss_detected: bool = False) -> Incident:
        with self._lock:
            incident = self.incidents[incident_id]
            frame = self.pool.get(incident.pfn)
            if frame is None or frame.state is not FrameState.QUARANTINED:
                raise SafetyViolation("INCIDENT_NOT_QUARANTINED", f"pfn {incident.pfn} not quarantined")

            unresolved = [
                ref.ref_id
                for ref in self.references.values()
                if ref.pfn == incident.pfn and ref.state in {ReferenceState.ACTIVE, ReferenceState.DRAINING}
            ]
            if unresolved:
                raise SafetyViolation("REFERENCES_STILL_ACTIVE", "active references remain", references=unresolved)

            unfinished_dma = [
                transfer.transfer_id
                for transfer in self.transfers.values()
                if transfer.pfn == incident.pfn and transfer.status in {"pending", "running"}
            ]
            if unfinished_dma:
                raise SafetyViolation("DMA_NOT_DRAINED", "DMA transfers remain", transfers=unfinished_dma)

            migrations = [m for m in self.migrations.values() if m.source_pfn == incident.pfn]
            for migration in migrations:
                if migration.status not in TERMINAL_MIGRATION_STATES:
                    raise SafetyViolation("MIGRATION_NOT_TERMINAL", migration.migration_id, status=migration.status.value)

            incident.recovered = recovered and not data_loss_detected
            incident.data_loss_detected = data_loss_detected
            incident.authoritative_pfn = next(
                (m.target_pfn for m in migrations if m.status is MigrationStatus.COMMITTED),
                None,
            )
            incident.status = IncidentStatus.CONVERGED if recovered and not data_loss_detected else IncidentStatus.UNRECOVERABLE
            incident.convergence_seconds = round(self.clock - incident.detected_at, 6)
            if incident.convergence_seconds > self.config.deadline_seconds + 1e-9:
                raise SafetyViolation(
                    "DEADLINE_EXCEEDED",
                    f"convergence {incident.convergence_seconds}s > {self.config.deadline_seconds}s",
                )
            self._add_action(
                incident,
                f"verify-slo-{incident.pfn}",
                "VERIFY_INVARIANTS_AND_SLO",
                ActionStatus.COMPLETED,
                f"convergence={incident.convergence_seconds}s recovered={incident.recovered}",
                "ALL_GATES_AND_SLO_CHECKED",
            )
            self.log_event(
                "INCIDENT_CONVERGED",
                incident_id=incident.incident_id,
                convergence_seconds=incident.convergence_seconds,
                recovered=incident.recovered,
            )
            self._sync_footprint()
            return incident

    def invariant_report(self) -> Dict[str, Any]:
        with self._lock:
            self._sync_footprint()
            authorities: Dict[str, set] = {}
            for page_id, authority in self.logical_pages.items():
                if authority.authority_pfn is not None:
                    authorities.setdefault(page_id, set()).add(authority.authority_pfn)
            dual_authority = sum(1 for pfns in authorities.values() if len(pfns) > 1)
            fault_reallocated = sum(
                1
                for pfn in self.pool.quarantined_pfns
                if pfn in self.pool.frames and self.pool.frames[pfn].state is FrameState.ACTIVE
            )
            return {
                "dual_authority_logical_pages": dual_authority,
                "quarantined_pages_reallocated": fault_reallocated,
                "quarantined_pfns": sorted(self.pool.quarantined_pfns),
                "active_reference_count": sum(
                    1 for ref in self.references.values() if ref.state in {ReferenceState.ACTIVE, ReferenceState.DRAINING}
                ),
                "unfinished_dma_count": sum(1 for t in self.transfers.values() if t.status in {"pending", "running"}),
                "active_migration_count": sum(
                    1 for m in self.migrations.values() if m.status not in TERMINAL_MIGRATION_STATES
                ),
                "metrics": dict(self.metrics),
                "footprint": self.footprint.to_dict(self.config),
                "available_bytes": self.pool.available_bytes,
            }
