import json
import os
import subprocess
import sys
import tempfile
import unittest
import contextlib
import io
from pathlib import Path

from ecc_poison_planner.acceptance import main as acceptance_main, run_acceptance
from ecc_poison_planner.cli import main as cli_main
from ecc_poison_planner.simulator import run_incident, run_randomized_chaos

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_PLAN = REPO_ROOT / "examples" / "incident.json"


class CanonicalIncidentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result = run_incident()
        cls.report = cls.result.report

    def test_all_acceptance_checks_pass(self) -> None:
        failed = [check["name"] for check in self.result.checks if not check["passed"]]
        self.assertEqual(failed, [])
        self.assertTrue(self.result.success)

    def test_quantitative_slos_meet_limits(self) -> None:
        slo = self.report["slo"]
        self.assertLessEqual(slo["convergence_seconds"], 5.0)
        self.assertGreaterEqual(slo["memory_recovery_ratio"], 0.90)
        self.assertLessEqual(slo["allocation_p99_ratio"], 1.15)
        self.assertEqual(self.report["controller_metrics"]["silent_corrupt_deliveries"], 0)

    def test_fault_page_and_authority_invariants(self) -> None:
        invariants = self.report["invariants"]
        self.assertEqual(invariants["dual_authority_logical_pages"], 0)
        self.assertEqual(invariants["quarantined_pages_reallocated"], 0)
        self.assertIn(20000, invariants["quarantined_pfns"])
        self.assertEqual(invariants["unfinished_dma_count"], 0)
        self.assertEqual(invariants["active_migration_count"], 0)

    def test_race_attempts_are_explicitly_blocked(self) -> None:
        by_name = {item["name"]: item for item in self.report["race_attempts"]}
        self.assertTrue(by_name["allocate_explicit_fault_pfn"]["blocked"])
        self.assertTrue(by_name["recycle_fault_pfn"]["blocked"])
        self.assertTrue(by_name["dma_access_after_fence"]["blocked"])
        self.assertTrue(by_name["new_process_normal_allocation"]["safe"])

    def test_service_data_is_valid_or_explicitly_detected(self) -> None:
        reads = self.report["service_reads"]
        self.assertEqual(len(reads), 2)
        self.assertTrue(all(read["payload_match"] for read in reads))
        self.assertTrue(self.report["ce_payload_match"])
        self.assertGreaterEqual(self.report["controller_metrics"]["detected_data_errors"], 2)

    def test_report_is_json_serializable(self) -> None:
        encoded = json.dumps(self.report, ensure_ascii=False)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["schema"], "ecc-poison-page-incident-report/v1")


class ChaosAndAcceptanceRunnerTests(unittest.TestCase):
    def test_randomized_chaos_seeds_pass(self) -> None:
        chaos = run_randomized_chaos(cases=5)
        self.assertTrue(chaos["success"])
        self.assertEqual(chaos["passed"], 5)
        self.assertEqual(chaos["failures"], [])

    def test_run_acceptance_writes_strict_report(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "nested" / "acceptance.json"
            report = run_acceptance(output, chaos_cases=2)
            self.assertTrue(report.ok)
            self.assertEqual(report.passed, report.total)
            self.assertTrue(output.exists())
            data = json.loads(output.read_text(encoding="utf-8"))
            self.assertTrue(data["ok"])
            self.assertEqual(data["passed"], data["total"])
            self.assertEqual(data["chaos"]["cases"], 2)

            rc = acceptance_main(["--output", str(output), "--chaos-cases", "1", "--quiet"])
            self.assertEqual(rc, 0)

    def test_cli_plan_command(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            rc = cli_main(["plan", str(EXAMPLE_PLAN)])
        self.assertEqual(rc, 0)

    def test_module_demo_entrypoint(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        completed = subprocess.run(
            [sys.executable, "-m", "ecc_poison_planner", "demo", "--skip-latency"],
            cwd=REPO_ROOT,
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertTrue(payload["success"])
        self.assertLessEqual(payload["slo"]["convergence_seconds"], 5.0)


if __name__ == "__main__":
    unittest.main()
