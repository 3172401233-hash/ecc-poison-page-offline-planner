"""Standalone quantitative acceptance runner."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from .models import PolicyConfig, jsonable
from .simulator import run_incident, run_randomized_chaos

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPORT = REPO_ROOT / "artifacts" / "acceptance-report.json"


@dataclass
class AcceptanceReport:
    ok: bool
    passed: int
    total: int
    data: Dict[str, Any]
    path: Optional[Path] = None

    def to_dict(self) -> Dict[str, Any]:
        return jsonable(self.data)


def run_acceptance(
    output: Optional[str | Path] = None,
    *,
    chaos_cases: int = 24,
    include_chaos: bool = True,
    config: Optional[PolicyConfig] = None,
) -> AcceptanceReport:
    main_result = run_incident(config=config, run_latency_benchmark=True)
    chaos = run_randomized_chaos(max(0, chaos_cases)) if include_chaos and chaos_cases > 0 else {
        "cases": 0,
        "passed": 0,
        "failed": 0,
        "success": True,
        "results": [],
        "failures": [],
    }

    acceptance_checks = list(main_result.checks)
    acceptance_checks.append(
        {
            "name": "randomized_chaos_seeds",
            "passed": bool(chaos["success"]),
            "actual": {"cases": chaos["cases"], "passed": chaos["passed"], "failed": chaos["failed"]},
            "threshold": "all seeds pass",
            "detail": "Repeated deterministic incident runs with varied seeds.",
        }
    )

    passed = sum(1 for check in acceptance_checks if check["passed"])
    total = len(acceptance_checks)
    ok = main_result.success and bool(chaos["success"]) and passed == total

    report: Dict[str, Any] = {
        "schema": "ecc-poison-page-acceptance/v1",
        "ok": ok,
        "passed": passed,
        "total": total,
        "failed": total - passed,
        "contracts": {
            "convergence_seconds_max": PolicyConfig().deadline_seconds,
            "memory_recovery_ratio_min": PolicyConfig().memory_recovery_ratio,
            "allocation_p99_increase_max_ratio": 1.0 + PolicyConfig().p99_increase_limit_ratio,
            "undetected_data_errors_max": 0,
            "fault_page_reallocations_max": 0,
            "dual_authority_pages_max": 0,
        },
        "checks": acceptance_checks,
        "incident": main_result.report,
        "chaos": chaos,
        "entry_points": {
            "tests": "python3 -m unittest discover -s tests -v",
            "checks": "bash run_checks.sh",
            "plan_cli": "python3 -m ecc_poison_planner plan examples/incident.json",
            "demo_cli": "python3 -m ecc_poison_planner demo",
        },
    }

    target = Path(output) if output else DEFAULT_REPORT
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return AcceptanceReport(ok=ok, passed=passed, total=total, data=report, path=target)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run ECC poison-page offline planner acceptance checks")
    parser.add_argument("--output", default=str(DEFAULT_REPORT), help="JSON report path")
    parser.add_argument("--chaos-cases", type=int, default=24, help="Number of randomized chaos runs")
    parser.add_argument("--no-chaos", action="store_true", help="Skip randomized chaos suite")
    parser.add_argument("--quiet", action="store_true", help="Only print the summary line")
    args = parser.parse_args(argv)

    result = run_acceptance(args.output, chaos_cases=args.chaos_cases, include_chaos=not args.no_chaos)
    if not args.quiet:
        print(f"Acceptance report: {result.path}")
        for check in result.data["checks"]:
            mark = "PASS" if check["passed"] else "FAIL"
            actual = check.get("actual")
            if isinstance(actual, dict):
                actual_text = ", ".join(f"{key}={value}" for key, value in actual.items())
            else:
                actual_text = str(actual)
            print(f"[{mark}] {check['name']}: {actual_text} (threshold: {check['threshold']})")
        chaos = result.data["chaos"]
        print(f"Chaos: {chaos['passed']}/{chaos['cases']} seeds passed")
    print(f"ACCEPTANCE {'PASS' if result.ok else 'FAIL'} {result.passed}/{result.total} checks")
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
