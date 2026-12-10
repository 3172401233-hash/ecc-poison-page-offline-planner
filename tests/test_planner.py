import json
import unittest
from pathlib import Path

from ecc_poison_planner.models import PolicyConfig
from ecc_poison_planner.planner import build_remediation_plan, plan_incident

EXAMPLE_PATH = Path(__file__).resolve().parents[1] / "examples" / "incident.json"


class PlannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.snapshot = json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))
        self.plan = build_remediation_plan(self.snapshot)

    def test_example_has_one_critical_and_complete_actions(self) -> None:
        self.assertEqual(self.plan["schema"], "ecc-poison-page-offline-plan/v1")
        self.assertEqual(self.plan["summary"]["critical_incidents"], 1)
        self.assertEqual(self.plan["summary"]["correctable_watch_pages"], 1)
        self.assertGreaterEqual(self.plan["summary"]["actions"], 16)
        self.assertEqual(self.plan["critical_incidents"][0]["pfn"], 20000)
        self.assertIn("numa-mig-db-page-77", self.plan["critical_incidents"][0]["references"]["migrations"])

    def test_critical_phase_order_is_safety_order(self) -> None:
        actions = {action["action_id"]: action for action in self.plan["actions"]}
        order_names = [
            "pfn-20000-detect",
            "pfn-20000-fence",
            "pfn-20000-allocator-barrier",
            "pfn-20000-dma-quiesce",
            "pfn-20000-mapping-barrier",
            "pfn-20000-join-migration",
            "pfn-20000-verify-replica",
            "pfn-20000-commit-authority",
            "pfn-20000-refresh-clients",
            "pfn-20000-quarantine",
            "pfn-20000-reclaim-transient",
            "pfn-20000-verify-slo",
        ]
        positions = [self.plan["actions"].index(actions[name]) for name in order_names]
        self.assertEqual(positions, sorted(positions))

        commit = actions["pfn-20000-commit-authority"]
        verify = actions["pfn-20000-verify-replica"]
        refresh = actions["pfn-20000-refresh-clients"]
        self.assertIn("pfn-20000-verify-replica", commit["depends_on"])
        self.assertIn("pfn-20000-commit-authority", refresh["depends_on"])
        self.assertLessEqual(commit["deadline_seconds_from_detection"], 5.0)
        self.assertLessEqual(actions["pfn-20000-verify-slo"]["deadline_seconds_from_detection"], 5.0)

    def test_plan_contains_explicit_slo_and_memory_contracts(self) -> None:
        contract = self.plan["acceptance_contract"]
        self.assertEqual(contract["convergence_seconds_max"], 5.0)
        self.assertEqual(contract["available_memory_recovery_ratio_min"], 0.9)
        self.assertAlmostEqual(contract["allocation_p99_increase_ratio_max"], 1.15)
        self.assertEqual(contract["undetected_data_errors_max"], 0)
        self.assertEqual(self.plan["memory_caps"]["offline_pages"]["bytes"], 262144)
        self.assertEqual(self.plan["memory_caps"]["migration_pages"]["bytes"], 262144)
        self.assertEqual(self.plan["memory_caps"]["error_samples"]["bytes"], 262144)

    def test_plan_incident_accepts_example_path(self) -> None:
        plan = plan_incident(EXAMPLE_PATH)
        self.assertEqual(plan["summary"], self.plan["summary"])

    def test_correctable_only_plan_schedules_soft_offline(self) -> None:
        snapshot = {
            "events": [
                {"event_id": "ce-1", "time": 0.0, "pfn": 300, "severity": "correctable", "count": 2},
                {"event_id": "ce-2", "time": 0.2, "pfn": 300, "severity": "correctable", "count": 7},
            ],
            "mappings": [{"id": "map-1", "pfn": 300, "logical_page_id": "page-1"}],
        }
        plan = build_remediation_plan(snapshot)
        self.assertEqual(plan["summary"]["critical_incidents"], 0)
        self.assertEqual(len(plan["correctable_watch_pages"]), 1)
        actions = [action["action"] for action in plan["actions"]]
        self.assertIn("SOFT_OFFLINE_MIGRATE_CORRECTABLE_PAGE", actions)
        self.assertIn("OFFLINE_CORRECTABLE_PRONE_PAGE", actions)

    def test_invalid_config_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            PolicyConfig(deadline_seconds=0).validate()
        with self.assertRaises(ValueError):
            PolicyConfig(max_error_samples=1000, error_sample_cap_bytes=1).validate()


if __name__ == "__main__":
    unittest.main()
