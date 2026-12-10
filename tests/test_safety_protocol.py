import threading
import unittest

from ecc_poison_planner.controller import PoisonPageController
from ecc_poison_planner.models import (
    EccEvent,
    MiB,
    PAGE_SIZE,
    IncidentStatus,
    MemoryCapExceeded,
    PageAccessBlocked,
    PolicyConfig,
    SafetyViolation,
    Severity,
    StaleMappingError,
    UncorrectableDataError,
)


class MigrationProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.controller = PoisonPageController(
            PolicyConfig(migration_bandwidth_bytes_per_tick=1024),
            total_memory_bytes=64 * MiB,
        )
        self.pfn = 100
        self.payload = bytes(range(256)) * 16
        frame = self.controller.pool.allocate_fixed(self.pfn)
        frame.data = bytearray(self.payload)
        frame.refresh_checksum()
        self.controller.register_logical_page("page-1", self.pfn, frame.checksum)
        self.controller.add_mapping("map-1", 7, self.pfn, "page-1")
        self.migration_id = "mig-1"
        self.controller.start_migration(self.migration_id, "page-1", self.pfn, target_node=1)
        self.target_pfn = self.controller.migrations[self.migration_id].target_pfn

    def test_commit_requires_verified_copy(self) -> None:
        with self.assertRaises(SafetyViolation):
            self.controller.commit_migration(self.migration_id)

    def test_chunked_copy_dirty_catchup_commit_and_mapping_refresh(self) -> None:
        self.controller.advance_migration(self.migration_id)
        self.controller.write_source_page(self.pfn, b"DIRTY!" * 8, offset=16)
        for _ in range(3):
            self.controller.advance_migration(self.migration_id)

        self.assertTrue(self.controller.verify_migration(self.migration_id))
        self.controller.commit_migration(self.migration_id)

        with self.assertRaises(StaleMappingError):
            self.controller.read_mapping("map-1", refresh=False)

        result = self.controller.read_mapping("map-1")
        self.assertTrue(result.refreshed)
        self.assertEqual(result.pfn, self.target_pfn)
        self.assertEqual(result.data, bytes(self.controller.pool.get(self.pfn).data))
        self.assertEqual(result.checksum, self.controller.pool.get(self.target_pfn).checksum)
        self.assertEqual(self.controller.logical_pages["page-1"].authority_pfn, self.target_pfn)
        self.assertEqual(self.controller.metrics["migrations_committed"], 1)

    def test_failed_verification_cannot_commit(self) -> None:
        for _ in range(4):
            self.controller.advance_migration(self.migration_id)
        target = self.controller.pool.get(self.target_pfn)
        target.data[0] ^= 0xFF
        target.refresh_checksum()
        self.assertFalse(self.controller.verify_migration(self.migration_id))
        with self.assertRaises(SafetyViolation):
            self.controller.commit_migration(self.migration_id)
        self.assertEqual(self.controller.metrics["migrations_failed"], 1)


class PoisonGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.controller = PoisonPageController(PolicyConfig(), total_memory_bytes=64 * MiB)
        self.pfn = 200
        frame = self.controller.pool.allocate_fixed(self.pfn)
        frame.data = bytearray(b"fault-page-payload" * (PAGE_SIZE // 18 + 1))[:PAGE_SIZE]
        frame.refresh_checksum()
        self.controller.register_logical_page("db-page", self.pfn, frame.checksum)
        self.controller.add_mapping("map-a", 1001, self.pfn, "db-page")
        self.controller.add_mapping("map-b", 1002, self.pfn, "db-page")
        self.controller.add_dma_lease("dma-nic", "mlx5", self.pfn, logical_page_id="db-page")
        self.event = EccEvent("uce-1", 0.0, self.pfn, Severity.UNCORRECTABLE, 1, "UCE")
        self.incident = self.controller.report_ecc_event(self.event)

    def test_poison_page_is_quarantined_and_all_reuse_paths_blocked(self) -> None:
        self.assertIsNotNone(self.incident)
        self.assertEqual(self.controller.pool.get(self.pfn).state.value, "quarantined")
        self.assertIn(self.pfn, self.controller.pool.quarantined_pfns)

        with self.assertRaises(UncorrectableDataError):
            self.controller.read_physical(self.pfn)
        with self.assertRaises(PageAccessBlocked):
            self.controller.attempt_allocate_pfn(self.pfn)
        reclaim = self.controller.recycle_page(self.pfn)
        self.assertFalse(reclaim.allowed)
        self.assertEqual(reclaim.reason, "QUARANTINED_ECC_PAGE_NEVER_POOL")
        with self.assertRaises(UncorrectableDataError):
            self.controller.read_mapping("map-a", refresh=False)

    def test_dma_after_fence_blocked_and_outstanding_transfer_drained(self) -> None:
        self.controller.start_dma_transfer("dma-race", "dma-nic")
        with self.assertRaises(PageAccessBlocked):
            self.controller.perform_dma_transfer("dma-race")

        self.controller.start_dma_transfer("dma-old", "dma-nic")
        drained = self.controller.quiesce_dma(self.pfn)
        self.assertEqual(drained, 1)
        self.assertEqual(self.controller.transfers["dma-old"].status, "aborted")
        self.assertEqual(self.controller.metrics["dma_access_blocked"], 1)

        incident = self.controller.converge_incident(self.incident.incident_id)
        self.assertEqual(incident.status.value, "converged")
        self.assertLessEqual(incident.convergence_seconds, 5.0)

    def test_uce_report_is_idempotent(self) -> None:
        second = self.controller.report_ecc_event(
            EccEvent("uce-2", 1.0, self.pfn, Severity.UNCORRECTABLE, 1, "UCE")
        )
        self.assertIs(second, self.incident)
        self.assertEqual(len(self.controller.incidents), 1)
        self.assertEqual(len(self.controller.samples), 2)

    def test_unrecoverable_without_verified_replica_is_explicit(self) -> None:
        self.controller.quiesce_dma(self.pfn)
        self.controller.barrier_mappings(self.pfn)
        incident = self.controller.converge_incident(
            self.incident.incident_id,
            recovered=False,
            data_loss_detected=True,
        )
        self.assertIs(incident.status, IncidentStatus.UNRECOVERABLE)
        self.assertTrue(incident.data_loss_detected)
        with self.assertRaises(UncorrectableDataError):
            self.controller.read_mapping("map-a", refresh=False)

    def test_concurrent_race_attempts_cannot_reach_fault_pfn(self) -> None:
        errors = []
        normal_pfns = []
        barrier = threading.Barrier(16)

        def worker(index: int) -> None:
            barrier.wait()
            try:
                try:
                    self.controller.attempt_allocate_pfn(self.pfn)
                except PageAccessBlocked:
                    pass
                try:
                    self.controller.read_physical(self.pfn)
                except UncorrectableDataError:
                    pass
                reclaim = self.controller.recycle_page(self.pfn)
                if reclaim.allowed:
                    errors.append(AssertionError("fault page recycle was allowed"))
                frame = self.controller.allocate_normal()
                normal_pfns.append(frame.pfn)
            except BaseException as exc:  # pragma: no cover - failure path
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(index,)) for index in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())

        self.assertEqual(errors, [])
        self.assertEqual(len(normal_pfns), 16)
        self.assertTrue(all(pfn != self.pfn for pfn in normal_pfns))
        invariants = self.controller.invariant_report()
        self.assertEqual(invariants["quarantined_pages_reallocated"], 0)
        self.assertEqual(invariants["dual_authority_logical_pages"], 0)


class MemoryCapTests(unittest.TestCase):
    def test_error_sample_ring_has_fixed_byte_bound(self) -> None:
        config = PolicyConfig(max_error_samples=2, error_sample_charge_bytes=192, error_sample_cap_bytes=384)
        controller = PoisonPageController(config=config, total_memory_bytes=4 * MiB)
        for index, pfn in enumerate((10, 11, 12)):
            controller.pool.allocate_fixed(pfn)
            controller.report_ecc_event(
                EccEvent(f"ce-{index}", float(index), pfn, Severity.CORRECTABLE, 1)
            )
        self.assertEqual(len(controller.samples), 2)
        self.assertEqual(controller.samples.charged_bytes, 384)
        self.assertLessEqual(controller.footprint.error_sample_bytes, config.error_sample_cap_bytes)

    def test_offline_page_cap_is_enforced(self) -> None:
        config = PolicyConfig(max_offline_pages=1)
        controller = PoisonPageController(config=config, total_memory_bytes=4 * MiB)
        controller.pool.allocate_fixed(100)
        controller.pool.allocate_fixed(101)
        controller.report_ecc_event(EccEvent("uce-1", 0.0, 100, Severity.UNCORRECTABLE))
        with self.assertRaises(MemoryCapExceeded):
            controller.report_ecc_event(EccEvent("uce-2", 1.0, 101, Severity.UNCORRECTABLE))

    def test_migration_frame_cap_is_enforced(self) -> None:
        config = PolicyConfig(max_active_migrations=4, max_migration_frames=2)
        controller = PoisonPageController(config=config, total_memory_bytes=8 * MiB)
        for pfn, page_id in ((10, "page-1"), (11, "page-2")):
            frame = controller.pool.allocate_fixed(pfn)
            frame.refresh_checksum()
            controller.register_logical_page(page_id, pfn, frame.checksum)
        controller.start_migration("mig-1", "page-1", 10)
        with self.assertRaises(MemoryCapExceeded):
            controller.start_migration("mig-2", "page-2", 11)


if __name__ == "__main__":
    unittest.main()
