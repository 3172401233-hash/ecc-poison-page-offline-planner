"""Pure planning for ECC poison-page offline and migration coordination."""

from __future__ import annotations

import json
from dataclasses import asdict, fields
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

from .models import PAGE_SIZE, PolicyConfig, Severity

PlanInput = Union[Dict[str, Any], str, Path, None]


def config_from_mapping(raw: Optional[Dict[str, Any]]) -> PolicyConfig:
    if not raw:
        return PolicyConfig()
    allowed = {item.name for item in fields(PolicyConfig)}
    kwargs = {key: value for key, value in raw.items() if key in allowed}
    config = PolicyConfig(**kwargs)
    config.validate()
    return config


def _mapping_list(snapshot: Dict[str, Any], key: str) -> List[Dict[str, Any]]:
    value = snapshot.get(key, [])
    if value is None:
        return []
    if isinstance(value, dict):
        return [value]
    return list(value)


def _severity(value: Any) -> Severity:
    if isinstance(value, Severity):
        return value
    text = str(value or "correctable").lower()
    if text in {"uncorrectable", "uce", "uncorrected", "hard"}:
        return Severity.UNCORRECTABLE
    return Severity.CORRECTABLE


def _event_pfns(events: Iterable[Dict[str, Any]], severity: Severity) -> List[Dict[str, Any]]:
    grouped: Dict[int, Dict[str, Any]] = {}
    for event in events:
        if _severity(event.get("severity")) is not severity:
            continue
        pfn = int(event["pfn"])
        current = grouped.setdefault(
            pfn,
            {"pfn": pfn, "first_time": float(event.get("time", 0.0)), "last_time": float(event.get("time", 0.0)), "count": 0, "event_ids": []},
        )
        current["last_time"] = max(current["last_time"], float(event.get("time", current["last_time"])))
        current["first_time"] = min(current["first_time"], float(event.get("time", current["first_time"])))
        current["count"] += int(event.get("count", 1))
        if event.get("event_id"):
            current["event_ids"].append(str(event["event_id"]))
    return sorted(grouped.values(), key=lambda item: (item["first_time"], item["pfn"]))


def _references_for_pfn(snapshot: Dict[str, Any], pfn: int) -> Dict[str, List[Dict[str, Any]]]:
    mappings = [item for item in _mapping_list(snapshot, "mappings") if int(item.get("pfn", -1)) == pfn]
    dma = [item for item in _mapping_list(snapshot, "dma_leases") if int(item.get("pfn", -1)) == pfn]
    migrations = [
        item
        for item in _mapping_list(snapshot, "migrations")
        if int(item.get("source_pfn", item.get("pfn", -1))) == pfn
    ]
    return {"mappings": mappings, "dma_leases": dma, "migrations": migrations}


def _action(
    order: int,
    action_id: str,
    action: str,
    *,
    pfn: Optional[int] = None,
    deadline: float = 0.0,
    depends_on: Optional[List[str]] = None,
    gate: str = "",
    detail: str = "",
    resources: Optional[List[str]] = None,
) -> Dict[str, Any]:
    return {
        "order": order,
        "action_id": action_id,
        "action": action,
        "status": "planned",
        "pfn": pfn,
        "deadline_seconds_from_detection": round(deadline, 6),
        "depends_on": depends_on or [],
        "safety_gate": gate,
        "detail": detail,
        "required_resources": resources or [],
    }


def _critical_actions(
    incident: Dict[str, Any],
    refs: Dict[str, List[Dict[str, Any]]],
    config: PolicyConfig,
    start_order: int,
) -> tuple[List[Dict[str, Any]], int]:
    pfn = int(incident["pfn"])
    mapping_ids = [str(item.get("id", f"mapping-{index}")) for index, item in enumerate(refs["mappings"])]
    dma_ids = [str(item.get("id", f"dma-{index}")) for index, item in enumerate(refs["dma_leases"])]
    migration_ids = [str(item.get("id", f"migration-{index}")) for index, item in enumerate(refs["migrations"])]
    all_ref_ids = mapping_ids + dma_ids + migration_ids

    actions: List[Dict[str, Any]] = []
    order = start_order
    base = f"pfn-{pfn}"

    actions.append(
        _action(
            order,
            f"{base}-detect",
            "DETECT_UNCORRECTABLE_ECC",
            pfn=pfn,
            deadline=0.0,
            gate="ECC_EVENT_AUTHORITATIVE",
            detail="Record the UCE event and open one idempotent poison incident.",
            resources=incident.get("event_ids", []),
        )
    )
    order += 1
    actions.append(
        _action(
            order,
            f"{base}-fence",
            "FENCE_PHYSICAL_PAGE",
            pfn=pfn,
            deadline=0.0,
            depends_on=[f"{base}-detect"],
            gate="PFN_ADDED_TO_QUARANTINE_AND_ALLOCATOR_EXCLUDED",
            detail="Mark the physical frame poisoned, increment fence epoch, and block direct reads/writes.",
            resources=[f"offline-page-capacity:{config.max_offline_pages}"],
        )
    )
    order += 1
    actions.append(
        _action(
            order,
            f"{base}-sample",
            "STORE_BOUNDED_ERROR_SAMPLE",
            pfn=pfn,
            deadline=0.05,
            depends_on=[f"{base}-detect"],
            gate="ERROR_SAMPLE_RING_FIXED_CAP",
            detail="Keep a compact syndrome sample in the fixed-capacity ring; never retain page payload.",
            resources=[f"error-sample-bytes:{config.error_sample_cap_bytes}"],
        )
    )
    order += 1
    actions.append(
        _action(
            order,
            f"{base}-allocator-barrier",
            "BARRIER_NORMAL_ALLOCATOR",
            pfn=pfn,
            deadline=0.0,
            depends_on=[f"{base}-fence"],
            gate="NORMAL_POOL_FREE_LIST_NEVER_CONTAINS_PFN",
            detail="Remove PFN from every free/recycled path and reject explicit allocation attempts.",
        )
    )
    order += 1
    actions.append(
        _action(
            order,
            f"{base}-dma-quiesce",
            "QUIESCE_AND_REVOKE_DMA",
            pfn=pfn,
            deadline=config.dma_quiesce_ticks * config.tick_seconds + 0.1,
            depends_on=[f"{base}-fence"],
            gate="NO_NEW_DMA_ACCESS_AND_ALL_OUTSTANDING_TRANSFERS_TERMINAL",
            detail="Revoke DMA leases, wait for in-flight transfers, and fence old DMA mappings.",
            resources=dma_ids,
        )
    )
    order += 1
    actions.append(
        _action(
            order,
            f"{base}-mapping-barrier",
            "BARRIER_PROCESS_MAPPINGS",
            pfn=pfn,
            deadline=config.mapping_barrier_ticks * config.tick_seconds + 0.1,
            depends_on=[f"{base}-fence"],
            gate="ALL_MAPPING_EPOCHS_FENCED_OR_REFRESHED",
            detail="Unmap/fence process mappings; stale access receives an explicit detected error or refresh token.",
            resources=mapping_ids,
        )
    )
    order += 1

    if migration_ids:
        actions.append(
            _action(
                order,
                f"{base}-join-migration",
                "JOIN_ACTIVE_NUMA_MIGRATION",
                pfn=pfn,
                deadline=min(config.deadline_seconds - 1.0, 1.0),
                depends_on=[f"{base}-dma-quiesce", f"{base}-mapping-barrier"],
                gate="EXISTING_MIGRATION_STATE_JOINED_NOT_DUPLICATED",
                detail="Attach to the unique migration generation instead of starting a second copy.",
                resources=migration_ids,
            )
        )
        order += 1
        actions.append(
            _action(
                order,
                f"{base}-verify-replica",
                "VERIFY_MIGRATION_REPLICA",
                pfn=pfn,
                deadline=min(config.deadline_seconds - 0.75, 2.0),
                depends_on=[f"{base}-join-migration"],
                gate="DESTINATION_CHECKSUM_MATCHES_KNOWN_GOOD_SOURCE",
                detail="Verify the completed copy before commit; failed verification is never promoted.",
                resources=[f"migration-frame-capacity:{config.max_migration_frames}"],
            )
        )
        order += 1
        actions.append(
            _action(
                order,
                f"{base}-commit-authority",
                "ATOMIC_COMMIT_UNIQUE_AUTHORITY",
                pfn=pfn,
                deadline=min(config.deadline_seconds - 0.5, 3.0),
                depends_on=[f"{base}-verify-replica"],
                gate="ONE_LOGICAL_PAGE_ONE_AUTHORITY_EPOCH_CAS",
                detail="Atomically advance logical-page epoch and switch all resolution to verified target.",
            )
        )
        order += 1
        actions.append(
            _action(
                order,
                f"{base}-refresh-clients",
                "REFRESH_MAPPINGS_AND_REMAP_DMA",
                pfn=pfn,
                deadline=min(config.deadline_seconds - 0.25, 4.0),
                depends_on=[f"{base}-commit-authority"],
                gate="STALE_TOKENS_CANNOT_READ_RETIRED_PFN",
                detail="Clients refresh mapping epoch; DMA uses a new remapped lease after quiesce.",
                resources=mapping_ids + dma_ids,
            )
        )
        order += 1
    else:
        actions.append(
            _action(
                order,
                f"{base}-recovery-decision",
                "DECIDE_RECOVERY_OR_EXPLICIT_DATA_LOSS",
                pfn=pfn,
                deadline=0.5,
                depends_on=[f"{base}-mapping-barrier", f"{base}-dma-quiesce"],
                gate="NO_VERIFIED_REPLICA_MEANS_NO_SILENT_DELIVERY",
                detail="Use a verified backup/page-cache/migration replica if available; otherwise notify services with a detectable UCE error.",
            )
        )
        order += 1

    actions.append(
        _action(
            order,
            f"{base}-quarantine",
            "PERMANENTLY_OFFLINE_FAULT_PAGE",
            pfn=pfn,
            deadline=min(config.deadline_seconds - 0.2, 4.5),
            depends_on=[f"{base}-allocator-barrier", f"{base}-dma-quiesce", f"{base}-mapping-barrier"],
            gate="FAULT_DATA_PAGE_NEVER_RETURNS_TO_NORMAL_POOL",
            detail="Keep PFN in quarantine/offline ledger and count it against the fixed offline-page cap.",
            resources=[f"offline-page-capacity:{config.max_offline_pages}"],
        )
    )
    order += 1
    actions.append(
        _action(
            order,
            f"{base}-reclaim-transient",
            "RECLAIM_ONLY_SAFE_TRANSIENT_FRAMES",
            pfn=pfn,
            deadline=config.deadline_seconds - 0.1,
            depends_on=[f"{base}-quarantine"],
            gate="REFERENCES_DRAINED_AND_MIGRATION_TERMINAL_BEFORE_RECYCLE",
            detail="Recycle healthy temporary frames; poisoned source remains quarantined.",
            resources=[f"migration-frame-capacity:{config.max_migration_frames}"],
        )
    )
    order += 1
    actions.append(
        _action(
            order,
            f"{base}-verify-slo",
            "VERIFY_INVARIANTS_AND_SLO",
            pfn=pfn,
            deadline=config.deadline_seconds,
            depends_on=[action["action_id"] for action in actions[-2:]],
            gate="ZERO_UNDETECTED_DATA_ERRORS_AND_METRICS_WITHIN_LIMITS",
            detail="Check convergence <=5s, memory recovery >=90%, P99 overhead <=15%, and all memory caps.",
        )
    )
    return actions, order


def _correctable_actions(pfn: int, refs: Dict[str, List[Dict[str, Any]]], config: PolicyConfig, order: int) -> List[Dict[str, Any]]:
    mapping_ids = [str(item.get("id", f"mapping-{index}")) for index, item in enumerate(refs["mappings"])]
    actions = [
        _action(
            order,
            f"ce-{pfn}-assess",
            "ASSESS_CORRECTABLE_GROWTH",
            pfn=pfn,
            deadline=0.0,
            gate="COUNT_HISTORY_MONOTONIC",
            detail="Correctable errors are a migration trigger; do not wait for UCE escalation.",
        ),
        _action(
            order + 1,
            f"ce-{pfn}-migrate",
            "SOFT_OFFLINE_MIGRATE_CORRECTABLE_PAGE",
            pfn=pfn,
            deadline=min(config.deadline_seconds, 4.0),
            depends_on=[f"ce-{pfn}-assess"],
            gate="COPY_VERIFY_COMMIT_BEFORE_SOURCE_OFFLINE",
            detail="Migrate to a verified frame with bounded bandwidth and chunk catch-up.",
            resources=mapping_ids,
        ),
        _action(
            order + 2,
            f"ce-{pfn}-offline",
            "OFFLINE_CORRECTABLE_PRONE_PAGE",
            pfn=pfn,
            deadline=min(config.deadline_seconds, 4.5),
            depends_on=[f"ce-{pfn}-migrate"],
            gate="SOURCE_NOT_REALLOCATED_WHILE_REFERENCES_EXIST",
            detail="Quarantine the old CE-prone frame after all mappings switch.",
        ),
    ]
    return actions


def build_remediation_plan(snapshot: Dict[str, Any], config: Optional[PolicyConfig] = None) -> Dict[str, Any]:
    """Build the deterministic offline/migration plan for a JSON snapshot."""
    if not isinstance(snapshot, dict):
        raise TypeError("snapshot must be a dictionary")
    config = config or config_from_mapping(snapshot.get("config") if isinstance(snapshot.get("config"), dict) else None)
    events = _mapping_list(snapshot, "events")
    critical = _event_pfns(events, Severity.UNCORRECTABLE)
    correctable = _event_pfns(events, Severity.CORRECTABLE)

    actions: List[Dict[str, Any]] = []
    order = 1
    incidents: List[Dict[str, Any]] = []

    for incident in critical:
        refs = _references_for_pfn(snapshot, int(incident["pfn"]))
        incident_actions, order = _critical_actions(incident, refs, config, order)
        actions.extend(incident_actions)
        incidents.append(
            {
                "incident_id": f"incident-pfn-{incident['pfn']}",
                "pfn": incident["pfn"],
                "severity": Severity.UNCORRECTABLE.value,
                "detected_at": incident["last_time"],
                "deadline_seconds": config.deadline_seconds,
                "references": {
                    "process_mappings": [item.get("id") for item in refs["mappings"]],
                    "dma_leases": [item.get("id") for item in refs["dma_leases"]],
                    "migrations": [item.get("id") for item in refs["migrations"]],
                },
                "required_phase_order": [
                    "fence",
                    "quiesce_dma_and_barrier_mappings",
                    "join_migration_and_verify_replica",
                    "atomic_commit_unique_authority",
                    "refresh_clients_and_remap_dma",
                    "quarantine_fault_page",
                    "reclaim_safe_frames",
                    "verify_slo",
                ],
            }
        )

    critical_pfns = {item["pfn"] for item in critical}
    watch_pages: List[Dict[str, Any]] = []
    for item in correctable:
        pfn = int(item["pfn"])
        if pfn in critical_pfns:
            continue
        refs = _references_for_pfn(snapshot, pfn)
        ce_actions = _correctable_actions(pfn, refs, config, order)
        actions.extend(ce_actions)
        order += len(ce_actions)
        watch_pages.append({"pfn": pfn, "count": item["count"], "action_ids": [action["action_id"] for action in ce_actions]})

    total_mappings = len(_mapping_list(snapshot, "mappings"))
    total_dma = len(_mapping_list(snapshot, "dma_leases"))
    total_migrations = len(_mapping_list(snapshot, "migrations"))

    plan = {
        "schema": "ecc-poison-page-offline-plan/v1",
        "config": asdict(config),
        "summary": {
            "critical_incidents": len(critical),
            "correctable_watch_pages": len(watch_pages),
            "actions": len(actions),
            "process_mappings": total_mappings,
            "dma_leases": total_dma,
            "migrations": total_migrations,
        },
        "critical_incidents": incidents,
        "correctable_watch_pages": watch_pages,
        "actions": actions,
        "barriers": {
            "allocator": "quarantine set is checked before any PFN is handed out",
            "dma": "revoke lease, terminate outstanding transfers, then allow authority switch",
            "mappings": "epoch fence; stale readers refresh or receive explicit detected error",
            "migration": "one generation per logical page; checksum verification before CAS commit",
            "pool_reclaim": "no recycle while references, migration, poison flag, or quarantine remain",
        },
        "memory_caps": {
            "offline_pages": {"limit": config.max_offline_pages, "bytes": config.offline_cap_bytes},
            "migration_pages": {"limit_frames": config.max_migration_frames, "bytes": config.migration_cap_bytes},
            "error_samples": {
                "limit_records": config.error_sample_cap_count,
                "bytes": config.error_sample_cap_bytes,
                "charged_per_record": config.error_sample_charge_bytes,
            },
            "event_log": {"limit_entries": config.max_event_log, "charged_bytes_estimate": config.max_event_log * 128},
        },
        "acceptance_contract": {
            "convergence_seconds_max": config.deadline_seconds,
            "available_memory_recovery_ratio_min": config.memory_recovery_ratio,
            "allocation_p99_increase_ratio_max": 1.0 + config.p99_increase_limit_ratio,
            "undetected_data_errors_max": 0,
            "fault_page_reallocations_max": 0,
            "dual_authority_pages_max": 0,
            "unsafe_dma_accesses_after_fence_max": 0,
        },
        "warnings": [],
    }

    if len(critical) > config.max_offline_pages:
        plan["warnings"].append("critical page count exceeds offline cap; batch or provision more hardware quarantine capacity")
    if total_migrations > config.max_active_migrations:
        plan["warnings"].append("active migrations exceed configured migration generation cap")
    return plan


def load_plan_input(source: PlanInput) -> Dict[str, Any]:
    if source is None:
        return {}
    if isinstance(source, dict):
        return source
    text: str
    if isinstance(source, (str, Path)):
        path = Path(source)
        if str(source) == "-":
            import sys

            text = sys.stdin.read()
        elif path.exists():
            text = path.read_text(encoding="utf-8")
        else:
            raise FileNotFoundError(f"plan input not found: {source}")
    else:
        raise TypeError(f"unsupported plan input: {type(source)!r}")
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError("plan input JSON must be an object")
    return payload


def plan_incident(source: PlanInput = None, config: Optional[PolicyConfig] = None) -> Dict[str, Any]:
    """Load JSON/dict input and return the remediation plan."""
    snapshot = load_plan_input(source)
    return build_remediation_plan(snapshot, config)


def plan_to_json(plan: Dict[str, Any], *, indent: int = 2) -> str:
    return json.dumps(plan, ensure_ascii=False, indent=indent, sort_keys=False)
