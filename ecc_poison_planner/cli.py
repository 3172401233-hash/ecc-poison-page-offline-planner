"""Command-line interface for the ECC poison-page offline planner."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from .acceptance import main as acceptance_main
from .models import jsonable
from .planner import plan_incident, plan_to_json
from .simulator import run_incident

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EXAMPLE = REPO_ROOT / "examples" / "incident.json"


def _print_json(value: Any) -> None:
    print(json.dumps(jsonable(value), ensure_ascii=False, indent=2, sort_keys=False))


def _cmd_plan(args: argparse.Namespace) -> int:
    source = args.input or (str(DEFAULT_EXAMPLE) if DEFAULT_EXAMPLE.exists() else None)
    plan = plan_incident(source)
    text = plan_to_json(plan)
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text + "\n", encoding="utf-8")
        print(f"Wrote plan: {output}")
    else:
        print(text)
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    result = run_incident(seed=args.seed, run_latency_benchmark=not args.skip_latency)
    summary = {
        "success": result.success,
        "seed": args.seed,
        "slo": result.report["slo"],
        "checks": result.checks,
        "race_attempts": result.report["race_attempts"],
        "service_reads": result.report["service_reads"],
        "memory": result.report["memory"],
        "latency": result.report["latency"],
        "controller_metrics": result.report["controller_metrics"],
    }
    _print_json(summary)
    return 0 if result.success else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ecc-poison-planner",
        description="Offline ECC poison-page offline/migration planner and deterministic safety simulator.",
    )
    subparsers = parser.add_subparsers(dest="command")

    plan_parser = subparsers.add_parser("plan", help="Build an ordered remediation plan from JSON input")
    plan_parser.add_argument("input", nargs="?", help="JSON file path; omit for the built-in example; use - for stdin")
    plan_parser.add_argument("--output", help="Write JSON plan to this file instead of stdout")
    plan_parser.set_defaults(func=_cmd_plan)

    demo_parser = subparsers.add_parser("demo", help="Run the canonical race incident and print the summary")
    demo_parser.add_argument("--seed", type=int, default=20261210)
    demo_parser.add_argument("--skip-latency", action="store_true")
    demo_parser.set_defaults(func=_cmd_demo)

    validate_parser = subparsers.add_parser("validate", help="Run full acceptance validator and write JSON report")
    validate_parser.add_argument("--output", default=None)
    validate_parser.add_argument("--chaos-cases", type=int, default=24)
    validate_parser.add_argument("--no-chaos", action="store_true")
    validate_parser.add_argument("--quiet", action="store_true")
    validate_parser.set_defaults(func=lambda args: acceptance_main(_validate_argv(args)))

    return parser


def _validate_argv(args: argparse.Namespace) -> List[str]:
    argv: List[str] = []
    if args.output:
        argv.extend(["--output", args.output])
    argv.extend(["--chaos-cases", str(args.chaos_cases)])
    if args.no_chaos:
        argv.append("--no-chaos")
    if args.quiet:
        argv.append("--quiet")
    return argv


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv:
        return _cmd_demo(argparse.Namespace(seed=20261210, skip_latency=False))
    parser = build_parser()
    args = parser.parse_args(raw_argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
