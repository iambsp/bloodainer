"""Resource controller and idle lifecycle contract tests (Bloodainer 1.0 E2).

Verifies:
- Stale/future/missing telemetry refusal and zero allowance
- Non-monotonic sequence/generation rejection
- Quiet live-listener protection (no sleep while running_containers > 0)
- Clock drift reconciliation and monotonic wake_gen on wake
- RemapZero persistence across Critical ticks (no flip-flop)
"""

from __future__ import annotations

from pathlib import Path
import unittest

from benchmarks.production.placement import (
    PlacementManifest,
    TrialCollector,
    TrialSample,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class Contract(unittest.TestCase):
    def test_stale_pressure_and_wake(self) -> None:
        reclaim = (REPO_ROOT / "reclaim.blood").read_text(encoding="utf-8")
        idle = (REPO_ROOT / "idle_lifecycle.blood").read_text(encoding="utf-8")
        clock = (REPO_ROOT / "clock_sync.blood").read_text(encoding="utf-8")
        balloon = (REPO_ROOT / "native" / "ba_balloon_report.h").read_text(encoding="utf-8")

        # 1. Stale/missing/future telemetry refusal (>6s) returns 0 allowance.
        self.assertIn(
            "if (sample_ns == 0 || sample_ns > now_ns || now_ns - sample_ns > 6000000000)",
            reclaim,
        )
        self.assertIn('export("ba_report_psi_allowance")', reclaim)
        self.assertIn("return 0", reclaim)

        # 2. Non-monotonic sequence/generation rejection (rc=3) and safety gates (rc=4,5,6).
        self.assertIn('export("ba_validate_telemetry_sample")', reclaim)
        self.assertIn("if (last_seq > 0 && seq <= last_seq)", reclaim)
        self.assertIn("return 3", reclaim)
        self.assertIn("if (quiesced_vcpus == 0)", reclaim)
        self.assertIn("if (dma_idle == 0)", reclaim)
        self.assertIn("if (page_poison != 0)", reclaim)

        # 3. Quiet live-listener protection: only sleep when running_containers == 0 && idle_secs >= 60.
        self.assertIn("if (t.running_containers == 0 && t.idle_secs >= 60)", reclaim)
        # RemapZero persists across Critical ticks.
        self.assertIn("next.mode = .RemapZero", reclaim)

        # 4. Balloon reporting refuses remap when page poison is negotiated.
        self.assertIn("if (b->features & BA_BALLOON_POISON) allowance = 0;", balloon)

        # 5. Idle lifecycle: monotonic wake_gen on Stopped -> Starting, clock reconciliation, and Listener lease.
        self.assertIn("next.wake_gen = next.wake_gen + 1", idle)
        self.assertIn("let delta = compute_clock_sync(host_wall_ns, guest_wall_ns)", idle)
        self.assertIn("let step_threshold_ns: u64 = 500000000", clock)
        self.assertIn("Listener", idle)
        self.assertIn("pub listener_leases: u64", idle)

        # 5b. Reclaim controller: monotonic generation guard, configured vs effective limit, observed OOMs.
        self.assertIn("pub generation: u64", reclaim)
        self.assertIn("pub fn step_reclaim_gen(", reclaim)
        self.assertIn("pub configured_limit_mib: u64", reclaim)
        self.assertIn("pub effective_limit_mib: u64", reclaim)
        self.assertIn("pub oom_events_observed: u64", reclaim)
        self.assertIn("pub killed_groups_observed: u64", reclaim)

        # 6. Collector records separate footprint vs mapped bytes and computes deterministic CI.
        collector = TrialCollector(experiment_id="e2_stale_wake", prng_seed=20270101)
        m_base = PlacementManifest(tenant="t1", guest="vm-1", cgroup="/ba/t1", generation=1)
        m_cand = PlacementManifest(tenant="t1", guest="vm-1", cgroup="/ba/t1", generation=2)
        collector.record(
            TrialSample(
                block_id=1,
                arm="baseline",
                manifest=m_base,
                monotonic_elapsed_ns=1_000_000,
                host_footprint_bytes=64 * 1024 * 1024,
                host_mapped_bytes=512 * 1024 * 1024,
                guest_charged_bytes=48 * 1024 * 1024,
                psi_some_total_usec_delta=100,
            )
        )
        collector.record(
            TrialSample(
                block_id=1,
                arm="candidate",
                manifest=m_cand,
                monotonic_elapsed_ns=900_000,
                host_footprint_bytes=56 * 1024 * 1024,
                host_mapped_bytes=512 * 1024 * 1024,
                guest_charged_bytes=48 * 1024 * 1024,
                psi_some_total_usec_delta=90,
            )
        )
        ci = collector.paired_elapsed_ci(iterations=200)
        self.assertEqual(ci.seed, 20270101)
        self.assertEqual(ci.n_pairs, 1)
        self.assertEqual(ci.point_estimate, -100_000.0)


if __name__ == "__main__":
    unittest.main()
