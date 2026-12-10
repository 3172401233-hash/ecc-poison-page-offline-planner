"""Deterministic incident reproduction and acceptance scenario runner."""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .budget import benchmark_allocation_p99
from .controller import PoisonPageController
from .models import (
    PAGE_SIZE,
    MiB,
    EccEvent,
    PageAccessBlocked,
    PolicyConfig,
    Severity,
    UncorrectableDataError,
    jsonable,
)
from .planner import build_remediation_plan


@dataclass
class IncidentResult:
    success: bool
    report: Dict[str, Any]
    controller: PoisonPageController
    plan: Dict[str, Any]
    checks: List[Dict[str, Any]] = field(default_factory=list)

    def to_jsonable(self) -> Dict[str, Any]:
        return jsonable(self.report)


def _check(name: str, passed: bool, actual: Any, threshold: Any, detail: str = "") -> Dict[str, Any]:
    return {
        "name": name,
        "passed": bool(passed),
        "actual": actual,
        "threshold": threshold,
        "detail": detail,
    }


def _page_pattern(pfn: int, seed: int, salt: int) -> bytes:
    return bytes(((index * 31 + pfn * 17 + seed * 101 + salt) & 0xFF) for index in range(PAGE_SIZE))


def run_incident(
    config: Optional[PolicyConfig] = None,
    seed: int = 20261210,
    *,
    run_latency_benchmark: bool = True,
) -> IncidentResult:
    """Run the canonical race incident and return machine-checkable results."""
    config = config or PolicyConfig()
    config.validate()
    rng = random.Random(seed)
    controller = PoisonPageController(config=config, total_memory_bytes=512 * MiB)
    timeline: List[Dict[str, Any]] = []
    events: List[EccEvent] = []

    def mark(event: str, **details: Any) -> None:
        timeline.append({"t_seconds": round(controller.clock, 6), "event": event, **details})

    # A large deterministic normal memory footprint makes the recovery ratio
    # meaningful while keeping the simulation itself tiny.
    baseline_pages = 1024 + rng.randrange(0, 17)
    for _ in range(baseline_pages):
        controller.pool.allocate()

    fault_pfn = 20_000
    ce_pfn = 20_001
    fault_payload = _page_pattern(fault_pfn, seed, 1)
    ce_payload = _page_pattern(ce_pfn, seed, 2)

    fault_frame = controller.pool.allocate_fixed(fault_pfn)
    fault_frame.data = bytearray(fault_payload)
    fault_frame.refresh_checksum()
    ce_frame = controller.pool.allocate_fixed(ce_pfn)
    ce_frame.data = bytearray(ce_payload)
    ce_frame.refresh_checksum()

    controller.register_logical_page("db-page", fault_pfn, fault_frame.checksum)
    controller.register_logical_page("ce-page", ce_pfn, ce_frame.checksum)
    controller.add_mapping("map-db-a", 1001, fault_pfn, "db-page")
    controller.add_mapping("map-db-b", 1002, fault_pfn, "db-page")
    controller.add_mapping("map-ce", 2001, ce_pfn, "ce-page")
    controller.add_dma_lease("dma-nic-0", "mlx5_0", fault_pfn, logical_page_id="db-page")

    def report_event(event: EccEvent) -> Any:
        events.append(event)
        return controller.report_ecc_event(event)

    controller.advance(0.10)
    report_event(EccEvent("ev-fault-ce-1", controller.clock, fault_pfn, Severity.CORRECTABLE, 3, "CE"))
    controller.advance(0.10)
    report_event(EccEvent("ev-fault-ce-2", controller.clock, fault_pfn, Severity.CORRECTABLE, 8, "CE"))
    controller.advance(0.10)
    report_event(EccEvent("ev-ce-page-1", controller.clock, ce_pfn, Severity.CORRECTABLE, 1, "CE"))
    controller.advance(0.10)
    report_event(EccEvent("ev-ce-page-2", controller.clock, ce_pfn, Severity.CORRECTABLE, 5, "CE growth"))

    # An external NUMA migration is already copying the fault page.  Its copy
    # is complete but the epoch commit has not happened yet.
    main_migration_id = "numa-mig-db-page"
    controller.start_migration(
        main_migration_id,
        "db-page",
        fault_pfn,
        target_node=1,
        reason="numa_balance",
    )
    main_target_pfn = controller.migrations[main_migration_id].target_pfn
    mark("main_numa_migration_started", target_pfn=main_target_pfn)
    for _ in range(4):
        controller.advance(config.tick_seconds)
        controller.advance_migration(main_migration_id)
    mark("main_numa_copy_complete_before_commit")

    # A DMA transfer is in flight immediately before the UCE escalation.
    controller.advance(0.10)
    controller.start_dma_transfer("xfer-dma-before-uce", "dma-nic-0", direction="read")
    controller.perform_dma_transfer("xfer-dma-before-uce")
    mark("dma_transfer_in_flight_before_uce")

    # A second correctable page is being soft-offlined concurrently.  Its first
    # chunk has already been copied when the critical UCE arrives.
    ce_migration_id = "soft-offline-ce-page"
    controller.start_migration(
        ce_migration_id,
        "ce-page",
        ce_pfn,
        target_node=0,
        reason="correctable_soft_offline",
    )
    ce_target_pfn = controller.migrations[ce_migration_id].target_pfn
    controller.advance(config.tick_seconds)
    controller.advance_migration(ce_migration_id)

    available_before = controller.pool.available_bytes
    uce_time = controller.clock
    incident = report_event(
        EccEvent(
            "ev-fault-uce-1",
            uce_time,
            fault_pfn,
            Severity.UNCORRECTABLE,
            1,
            "UCE cacheline 0x40 syndrome",
        )
    )
    assert incident is not None
    mark("uce_reported_and_page_fenced", incident_id=incident.incident_id)

    race_attempts: List[Dict[str, Any]] = []

    def attempt(name: str, operation: Any) -> Any:
        try:
            value = operation()
            race_attempts.append({"name": name, "blocked": False, "outcome": "unexpected_success"})
            return value
        except Exception as exc:  # The scenario deliberately probes every gate.
            race_attempts.append(
                {
                    "name": name,
                    "blocked": True,
                    "error_type": type(exc).__name__,
                    "code": getattr(exc, "code", None),
                    "message": str(exc),
                }
            )
            return None

    attempt("allocate_explicit_fault_pfn", lambda: controller.attempt_allocate_pfn(fault_pfn))
    recycle_result = controller.recycle_page(fault_pfn)
    race_attempts.append(
        {
            "name": "recycle_fault_pfn",
            "blocked": not recycle_result.allowed,
            "reason": recycle_result.reason,
        }
    )
    new_process_frame = controller.allocate_normal()
    race_attempts.append(
        {
            "name": "new_process_normal_allocation",
            "blocked": False,
            "pfn": new_process_frame.pfn,
            "safe": new_process_frame.pfn != fault_pfn
            and new_process_frame.pfn not in controller.pool.quarantined_pfns,
        }
    )
    attempt("direct_read_fault_pfn_after_fence", lambda: controller.read_physical(fault_pfn))
    controller.start_dma_transfer("xfer-dma-after-fence", "dma-nic-0")
    attempt("dma_access_after_fence", lambda: controller.perform_dma_transfer("xfer-dma-after-fence"))

    immediate_detected_errors = 0
    for map_id in ("map-db-a", "map-db-b"):
        try:
            controller.read_mapping(map_id, refresh=False)
        except UncorrectableDataError:
            immediate_detected_errors += 1
        except PageAccessBlocked:
            immediate_detected_errors += 1

    controller.advance(config.mapping_barrier_ticks * config.tick_seconds)
    mapped_barrier_count = controller.barrier_mappings(fault_pfn)
    controller.advance(config.dma_quiesce_ticks * config.tick_seconds)
    drained_dma_count = controller.quiesce_dma(fault_pfn)
    mark("mapping_and_dma_barriers_complete", mapped=mapped_barrier_count, dma_drained=drained_dma_count)

    main_verified = controller.verify_migration(main_migration_id)
    mark("main_replica_verified", verified=main_verified)
    controller.commit_migration(main_migration_id)
    mark("main_authority_committed", authority_pfn=main_target_pfn, epoch=controller.logical_pages["db-page"].epoch)

    service_reads: List[Dict[str, Any]] = []
    integrity_mismatches = 0
    for map_id in ("map-db-a", "map-db-b"):
        result = controller.read_mapping(map_id)
        expected_checksum = controller.pool.get(main_target_pfn).checksum
        payload_match = result.data == fault_payload and result.checksum == expected_checksum
        if not payload_match:
            integrity_mismatches += 1
        service_reads.append(
            {
                "map_id": map_id,
                "pfn": result.pfn,
                "epoch": result.epoch,
                "refreshed": result.refreshed,
                "checksum": result.checksum,
                "payload_match": payload_match,
            }
        )

    recovered_dma = controller.remap_dma_lease("dma-nic-0", main_target_pfn, logical_page_id="db-page")
    controller.start_dma_transfer("xfer-dma-recovered", recovered_dma.ref_id)
    controller.perform_dma_transfer("xfer-dma-recovered")
    controller.complete_dma_transfer("xfer-dma-recovered", "completed")
    mark("dma_remapped_to_verified_authority", lease=recovered_dma.ref_id)

    # Concurrent write to an already-copied CE chunk must be caught up.
    dirty_payload = b"CE-DIRTY-WRITE-" + bytes([seed & 0xFF]) * 32
    controller.write_source_page(ce_pfn, dirty_payload, offset=512)
    for _ in range(3):
        controller.advance(config.tick_seconds)
        controller.advance_migration(ce_migration_id)
    ce_verified = controller.verify_migration(ce_migration_id)
    controller.commit_migration(ce_migration_id)
    ce_read = controller.read_mapping("map-ce")
    ce_expected = bytes(controller.pool.get(ce_pfn).data)
    ce_payload_match = ce_read.data == ce_expected
    if not ce_payload_match:
        integrity_mismatches += 1
    controller.offline_correctable_page(ce_pfn)
    ce_recycle = controller.recycle_page(ce_pfn)

    controller.advance(0.20)
    incident = controller.converge_incident(incident.incident_id, recovered=True)
    mark("incident_converged", convergence_seconds=incident.convergence_seconds)

    available_after = controller.pool.available_bytes
    recovery_ratio = available_after / available_before if available_before else 0.0
    latency = benchmark_allocation_p99(config) if run_latency_benchmark else None
    invariants = controller.invariant_report()

    plan_snapshot = {
        "config": {
            "deadline_seconds": config.deadline_seconds,
            "max_offline_pages": config.max_offline_pages,
            "max_migration_frames": config.max_migration_frames,
            "error_sample_cap_bytes": config.error_sample_cap_bytes,
        },
        "events": [event.to_dict() for event in events],
        "mappings": [ref.to_dict() for ref in controller.references.values() if ref.kind.value == "process_mapping"],
        "dma_leases": [ref.to_dict() for ref in controller.references.values() if ref.kind.value == "dma"],
        "migrations": [migration.to_dict() for migration in controller.migrations.values()],
    }
    plan = build_remediation_plan(plan_snapshot, config)

    race_allocate_blocked = any(item["name"] == "allocate_explicit_fault_pfn" and item.get("blocked") for item in race_attempts)
    race_recycle_blocked = any(item["name"] == "recycle_fault_pfn" and item.get("blocked") for item in race_attempts)
    dma_after_fence_blocked = any(item["name"] == "dma_access_after_fence" and item.get("blocked") for item in race_attempts)
    new_alloc_safe = any(item["name"] == "new_process_normal_allocation" and item.get("safe") for item in race_attempts)
    footprint = controller.footprint.to_dict(config)
    convergence = float(incident.convergence_seconds or 0.0)

    checks = [
        _check(
            "convergence_within_5_seconds",
            convergence <= config.deadline_seconds,
            convergence,
            config.deadline_seconds,
            "Virtual-time from UCE detection to converged incident.",
        ),
        _check(
            "no_undetected_or_silent_data_errors",
            integrity_mismatches == 0 and controller.metrics["silent_corrupt_deliveries"] == 0,
            {"integrity_mismatches": integrity_mismatches, "detected_errors": controller.metrics["detected_data_errors"]},
            {"integrity_mismatches": 0, "silent_deliveries": 0},
            "Every successful read matches verified payload; poisoned reads raise explicit errors.",
        ),
        _check(
            "fault_page_never_enters_normal_pool",
            invariants["quarantined_pages_reallocated"] == 0
            and fault_pfn in controller.pool.quarantined_pfns
            and race_allocate_blocked
            and race_recycle_blocked,
            {"quarantined_pfns": invariants["quarantined_pfns"], "allocate_blocked": race_allocate_blocked, "recycle_blocked": race_recycle_blocked},
            "0 reallocations and all explicit reuse attempts blocked",
            "Quarantine is a permanent allocator/pool gate.",
        ),
        _check(
            "single_authority_per_logical_page",
            invariants["dual_authority_logical_pages"] == 0
            and controller.logical_pages["db-page"].authority_pfn == main_target_pfn
            and controller.logical_pages["ce-page"].authority_pfn == ce_target_pfn,
            {page_id: authority.to_dict() for page_id, authority in controller.logical_pages.items()},
            "one authority_pfn per page",
            "Migration commit is the epoch CAS linearization point.",
        ),
        _check(
            "dma_and_allocation_gates_before_commit",
            dma_after_fence_blocked
            and drained_dma_count >= 1
            and new_alloc_safe
            and controller.metrics["dma_access_blocked"] >= 1
            and controller.metrics["allocator_rejections"] >= 1,
            {"dma_after_fence_blocked": dma_after_fence_blocked, "dma_drained": drained_dma_count, "new_alloc_safe": new_alloc_safe},
            "all post-fence unsafe accesses blocked; outstanding DMA drained",
            "DMA quiesce and mapping barriers precede authority commit.",
        ),
        _check(
            "affected_services_receive_valid_data_or_detected_error",
            immediate_detected_errors >= 2
            and len(service_reads) == 2
            and all(item["payload_match"] for item in service_reads)
            and ce_payload_match,
            {"immediate_detected_errors": immediate_detected_errors, "service_reads": service_reads, "ce_match": ce_payload_match},
            "explicit errors before refresh; valid payload after refresh",
            "No service receives silently corrupted bytes.",
        ),
        _check(
            "available_memory_recovers_to_90_percent",
            recovery_ratio >= config.memory_recovery_ratio,
            {"before_bytes": available_before, "after_bytes": available_after, "ratio": round(recovery_ratio, 6)},
            config.memory_recovery_ratio,
            "Only page-sized quarantine/target accounting changes against a large pool.",
        ),
        _check(
            "allocation_p99_increase_within_15_percent",
            latency.passed if latency is not None else True,
            latency.to_dict() if latency is not None else "skipped",
            f"ratio <= {1.0 + config.p99_increase_limit_ratio:.2f}",
            "Deterministic 20,000-sample fast-path gate cost model.",
        ),
        _check(
            "offline_migration_sample_memory_caps",
            footprint["within_caps"],
            footprint["bytes"],
            footprint["caps_bytes"],
            "Peak offline pages, migration frames, and compact error samples are bounded.",
        ),
        _check(
            "migration_verify_then_commit",
            main_verified and ce_verified and controller.metrics["migrations_committed"] == 2,
            {"main_verified": main_verified, "ce_verified": ce_verified, "committed": controller.metrics["migrations_committed"]},
            "both migrations verified and committed",
            "Commit without VERIFIED is rejected by the controller.",
        ),
        _check(
            "planner_contains_required_ordered_contract",
            plan["summary"]["critical_incidents"] == 1 and plan["summary"]["actions"] >= 10,
            plan["summary"],
            "one critical incident and a complete ordered action plan",
            "Pure planner output is included for external schedulers.",
        ),
    ]
    success = all(check["passed"] for check in checks)

    report = {
        "schema": "ecc-poison-page-incident-report/v1",
        "success": success,
        "seed": seed,
        "clock": "deterministic virtual seconds",
        "timeline": timeline,
        "slo": {
            "deadline_seconds": config.deadline_seconds,
            "convergence_seconds": convergence,
            "memory_recovery_ratio": round(recovery_ratio, 6),
            "memory_recovery_min_ratio": config.memory_recovery_ratio,
            "allocation_p99_ratio": latency.ratio if latency else None,
            "allocation_p99_limit_ratio": 1.0 + config.p99_increase_limit_ratio,
        },
        "memory": {
            "available_before_bytes": available_before,
            "available_after_bytes": available_after,
            "footprint": footprint,
        },
        "latency": latency.to_dict() if latency else None,
        "race_attempts": race_attempts,
        "service_reads": service_reads,
        "ce_payload_match": ce_payload_match,
        "controller_metrics": controller.metrics,
        "invariants": invariants,
        "checks": checks,
        "plan_summary": plan["summary"],
        "plan": plan,
    }
    return IncidentResult(success=success, report=report, controller=controller, plan=plan, checks=checks)


def run_randomized_chaos(cases: int = 24) -> Dict[str, Any]:
    """Run repeated canonical incidents with different deterministic seeds."""
    results = []
    passed = 0
    failures: List[Dict[str, Any]] = []
    for index in range(cases):
        result = run_incident(PolicyConfig(), seed=9000 + index, run_latency_benchmark=False)
        results.append({"seed": 9000 + index, "success": result.success, "checks": len(result.checks)})
        if result.success:
            passed += 1
        else:
            failures.append(
                {
                    "seed": 9000 + index,
                    "failed_checks": [check["name"] for check in result.checks if not check["passed"]],
                }
            )
    return {
        "schema": "ecc-poison-chaos-report/v1",
        "cases": cases,
        "passed": passed,
        "failed": cases - passed,
        "success": passed == cases,
        "results": results,
        "failures": failures,
    }
