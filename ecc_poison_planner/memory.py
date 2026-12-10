"""Physical frame ledger and normal-memory-pool gate."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set

from .models import (
    PAGE_SIZE,
    FrameState,
    PhysicalFrame,
    PolicyConfig,
    Severity,
    SafetyViolation,
    PageAccessBlocked,
)


@dataclass
class ReclaimResult:
    allowed: bool
    pfn: int
    reason: str

    def to_dict(self) -> Dict[str, object]:
        return {"allowed": self.allowed, "pfn": self.pfn, "reason": self.reason}


class MemoryPool:
    """A small deterministic physical-memory ledger.

    The normal allocation pool only contains frames whose state is ``FREE``.
    A quarantined poison frame is removed from the accounting forever and can
    never be returned by ``recycle`` or handed out by ``allocate``.
    """

    def __init__(self, total_bytes: int = 512 * 1024 * 1024, config: Optional[PolicyConfig] = None) -> None:
        self.config = config or PolicyConfig()
        self.page_size = self.config.page_size
        if total_bytes % self.page_size != 0:
            raise ValueError("total_bytes must be page-aligned")
        self.total_frames = total_bytes // self.page_size
        self.total_bytes = total_bytes
        self.frames: Dict[int, PhysicalFrame] = {}
        self.quarantined_pfns: Set[int] = set()
        self._next_pfn = 0
        self._recycled: List[int] = []
        self.free_frame_count = self.total_frames
        self.allocation_count = 0
        self.rejected_allocation_count = 0
        self._lock = threading.RLock()

    @property
    def available_bytes(self) -> int:
        return self.free_frame_count * self.page_size

    @property
    def available_pages(self) -> int:
        return self.free_frame_count

    def _check_pfn_range(self, pfn: int) -> None:
        if not isinstance(pfn, int) or pfn < 0 or pfn >= self.total_frames:
            raise SafetyViolation("PFN_OUT_OF_RANGE", f"pfn {pfn} outside 0..{self.total_frames - 1}", pfn=pfn)

    def allocate(
        self,
        *,
        pfn: Optional[int] = None,
        node: int = 0,
        logical_page_id: Optional[str] = None,
        reject_quarantined: bool = True,
    ) -> PhysicalFrame:
        with self._lock:
            if pfn is not None:
                return self.allocate_fixed(
                    pfn,
                    node=node,
                    logical_page_id=logical_page_id,
                    reject_quarantined=reject_quarantined,
                )

            if self._recycled:
                pfn = self._recycled.pop()
                frame = self.frames[pfn]
                if frame.state is FrameState.QUARANTINED or pfn in self.quarantined_pfns:
                    # Defensive: quarantine must never enter the recycled stack.
                    self.rejected_allocation_count += 1
                    raise PageAccessBlocked(pfn, "quarantined poison page cannot be allocated")
                frame.state = FrameState.ACTIVE
                frame.node = node
                frame.logical_page_id = logical_page_id
                frame.poisoned = False
                frame.ecc_severity = None
                frame.poison_cachelines = ()
                frame.data = bytearray(self.page_size)
                frame.refresh_checksum()
            else:
                if self._next_pfn >= self.total_frames:
                    raise MemoryError("deterministic memory pool exhausted")
                pfn = self._next_pfn
                self._next_pfn += 1
                frame = PhysicalFrame(pfn=pfn, node=node, state=FrameState.ACTIVE, logical_page_id=logical_page_id)
                self.frames[pfn] = frame

            self.free_frame_count -= 1
            self.allocation_count += 1
            return frame

    def allocate_fixed(
        self,
        pfn: int,
        *,
        node: int = 0,
        logical_page_id: Optional[str] = None,
        reject_quarantined: bool = True,
    ) -> PhysicalFrame:
        self._check_pfn_range(pfn)
        with self._lock:
            if pfn in self.quarantined_pfns or (
                pfn in self.frames and self.frames[pfn].state is FrameState.QUARANTINED
            ):
                self.rejected_allocation_count += 1
                if reject_quarantined:
                    raise PageAccessBlocked(pfn, "normal allocator cannot assign quarantined ECC page")

            existing = self.frames.get(pfn)
            if existing is not None and existing.state not in (FrameState.FREE, FrameState.QUARANTINED):
                raise SafetyViolation(
                    "PFN_ALREADY_ALLOCATED",
                    f"pfn {pfn} is {existing.state.value}",
                    pfn=pfn,
                    state=existing.state.value,
                )

            if existing is None:
                frame = PhysicalFrame(pfn=pfn, node=node, state=FrameState.ACTIVE, logical_page_id=logical_page_id)
                self.frames[pfn] = frame
                self.free_frame_count -= 1
            elif existing.state is FrameState.FREE:
                frame = existing
                frame.state = FrameState.ACTIVE
                frame.node = node
                frame.logical_page_id = logical_page_id
                frame.poisoned = False
                frame.ecc_severity = None
                frame.poison_cachelines = ()
                frame.data = bytearray(self.page_size)
                frame.refresh_checksum()
                if pfn in self._recycled:
                    self._recycled.remove(pfn)
                self.free_frame_count -= 1
            else:
                frame = existing
                frame.state = FrameState.ACTIVE
                frame.logical_page_id = logical_page_id

            self._next_pfn = max(self._next_pfn, pfn + 1)
            self.allocation_count += 1
            return frame

    def get(self, pfn: int) -> Optional[PhysicalFrame]:
        return self.frames.get(pfn)

    def quarantine(self, pfn: int, severity: Severity, cachelines: Optional[Iterable[int]] = None) -> PhysicalFrame:
        self._check_pfn_range(pfn)
        with self._lock:
            frame = self.frames.get(pfn)
            if frame is None:
                frame = PhysicalFrame(pfn=pfn, state=FrameState.QUARANTINED)
                self.frames[pfn] = frame
                self.free_frame_count -= 1
                self._next_pfn = max(self._next_pfn, pfn + 1)

            already_quarantined = frame.state is FrameState.QUARANTINED and pfn in self.quarantined_pfns
            frame.state = FrameState.QUARANTINED
            frame.mark_ecc_fault(severity, cachelines or ())
            self.quarantined_pfns.add(pfn)
            if pfn in self._recycled:
                self._recycled.remove(pfn)
            return frame

    def can_recycle(self, pfn: int, *, reference_count: int, active_migration: bool) -> ReclaimResult:
        frame = self.frames.get(pfn)
        if frame is None:
            return ReclaimResult(False, pfn, "PFN_UNKNOWN")
        if pfn in self.quarantined_pfns or frame.state is FrameState.QUARANTINED:
            return ReclaimResult(False, pfn, "QUARANTINED_ECC_PAGE_NEVER_POOL")
        if frame.poisoned or frame.ecc_severity is not None:
            return ReclaimResult(False, pfn, "FRAME_HAS_ECC_FAULT")
        if active_migration:
            return ReclaimResult(False, pfn, "MIGRATION_NOT_TERMINAL")
        if reference_count > 0:
            return ReclaimResult(False, pfn, f"{reference_count}_ACTIVE_REFERENCES")
        if frame.state in (FrameState.MIGRATION_SOURCE, FrameState.MIGRATION_TARGET):
            return ReclaimResult(False, pfn, f"FRAME_STATE_{frame.state.value.upper()}")
        return ReclaimResult(True, pfn, "SAFE_TO_RECYCLE")

    def recycle(self, pfn: int, *, reference_count: int = 0, active_migration: bool = False) -> ReclaimResult:
        result = self.can_recycle(pfn, reference_count=reference_count, active_migration=active_migration)
        if not result.allowed:
            return result
        with self._lock:
            frame = self.frames[pfn]
            frame.state = FrameState.FREE
            frame.logical_page_id = None
            frame.poisoned = False
            frame.ecc_severity = None
            frame.poison_cachelines = ()
            frame.data = bytearray(self.page_size)
            frame.refresh_checksum()
            if pfn not in self._recycled:
                self._recycled.append(pfn)
            self.free_frame_count += 1
            return ReclaimResult(True, pfn, result.reason)

    def state_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {state.value: 0 for state in FrameState}
        for frame in self.frames.values():
            counts[frame.state.value] += 1
        return counts
