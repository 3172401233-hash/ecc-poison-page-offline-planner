"""ECC poison-page offline planner and deterministic safety reference model.

The package is a offline planner/simulator for memory-controller ECC failures.
It does not touch /dev/mem, kernel memory-failure interfaces, DMA hardware,
or production processes.  It models the ordering and invariant gates that a
kernel/control-plane implementation would need to provide.
"""

from .acceptance import AcceptanceReport, run_acceptance
from .controller import PoisonPageController
from .models import (
    EccEvent,
    PolicyConfig,
    ReferenceKind,
    Severity,
)
from .planner import build_remediation_plan, plan_incident
from .simulator import IncidentResult, run_incident, run_randomized_chaos

__version__ = "1.0.0"

__all__ = [
    "AcceptanceReport",
    "EccEvent",
    "IncidentResult",
    "PolicyConfig",
    "PoisonPageController",
    "ReferenceKind",
    "Severity",
    "build_remediation_plan",
    "plan_incident",
    "run_acceptance",
    "run_incident",
    "run_randomized_chaos",
]
