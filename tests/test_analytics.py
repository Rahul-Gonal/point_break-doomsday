from __future__ import annotations

import json
import unittest

from analytics import (
    SCENARIO_REGISTRY,
    AdaptiveTrustDetector,
    AnalyticsTracker,
    SyntheticTrafficGenerator,
    register_all_scenarios,
)
from config import SimConfig
from models import Node, NodeStatus, Packet, PacketStatus, Priority
from network.engine import MeshEngine


class TestAnalytics(unittest.TestCase):
    def test_traffic_generator_determinism_and_dos_burst(self) -> None:
        g1 = SyntheticTrafficGenerator(seed=99, rate_per_tick=4, sos_split_ratio=0.5)
        g2 = SyntheticTrafficGenerator(seed=99, rate_per_tick=4, sos_split_ratio=0.5)
        b1 = [g1.next_batch(t) for t in range(5)]
        b2 = [g2.next_batch(t) for t in range(5)]
        self.assertEqual(b1, b2)

        g1.reset(seed=99)
        self.assertEqual(g1.next_batch(0), b1[0])

        burst = g1.burst_dos(count=10)
        self.assertEqual(len(burst), 10)
        self.assertTrue(all(item["priority"] == Priority.TELEMETRY.value for item in burst))

    def test_adaptive_detector_separates_drops_from_tamper(self) -> None:
        cfg = SimConfig()
        det = AdaptiveTrustDetector(cfg)
        nodes = {
            "HONEST_LOSSY": Node(id="HONEST_LOSSY", label="H", role="relay", x=0, y=0),
            "ROGUE": Node(id="ROGUE", label="R", role="relay", x=1, y=1),
        }

        for tick in range(1, 7):
            det.record_outcome("HONEST_LOSSY", "drop")
            det.record_outcome("HONEST_LOSSY", "ok")
            det.update_tick(nodes, tick)

        self.assertGreaterEqual(nodes["HONEST_LOSSY"].trust_score, cfg.trust_quarantine_threshold)
        diag_h = det.get_node_diagnostics("HONEST_LOSSY")
        for key in ("drop_ewma", "tamper_ewma", "replay_ewma", "confidence", "suspected_cause", "samples"):
            self.assertIn(key, diag_h)
        self.assertEqual(diag_h["suspected_cause"], "link_loss")

        det.record_outcome("ROGUE", "tamper")
        det.record_outcome("ROGUE", "tamper")
        det.update_tick(nodes, 7)
        self.assertLess(nodes["ROGUE"].trust_score, cfg.trust_quarantine_threshold)
        self.assertEqual(det.get_node_diagnostics("ROGUE")["suspected_cause"], "crypto_tamper")

    def test_analytics_tracker_percentiles_jitter_and_advantage(self) -> None:
        tracker = AnalyticsTracker()
        pkts: dict[str, Packet] = {}
        latencies = [1, 2, 3, 4, 5]
        for idx, lat in enumerate(latencies):
            pkts[f"p{idx}"] = Packet(
                packet_id=f"p{idx}",
                msg_id=f"m{idx}",
                src="R_A",
                dst="R_CORE",
                priority=Priority.CRITICAL_SOS.value if idx < 2 else Priority.STATUS.value,
                payload_hex="aa",
                created_tick=0,
                delivered_tick=lat,
                expires_tick=20,
                ttl=10,
                nonce=f"n{idx}",
                signature="sig",
                route_history=["R_A", "N3", "R_CORE"],
                status=PacketStatus.DELIVERED.value,
                is_tampered=False,
                group_id=None,
                shard_index=None,
                threshold=None,
                total_shards=None,
            )

        res = tracker.compute(
            packets=pkts,
            recovery_durations=[2, 4],
            group_exposure={"grp-1": {"compromised_confidentiality": False}},
            baseline_comparison={
                "mobius_pdr": 1.0,
                "naive_pdr": 0.4,
                "mobius_sos_pdr": 1.0,
                "naive_sos_pdr": 0.5,
                "naive_intercepts_exposed": 3,
                "mobius_exposures": 0,
            },
        )
        self.assertTrue(json.dumps(res))
        self.assertEqual(res["p50_latency"], 3.0)
        self.assertEqual(res["p95_latency"], 4.8)
        self.assertAlmostEqual(res["jitter"], 1.4142, places=3)
        self.assertEqual(res["mttr_ticks"], 3.0)
        self.assertEqual(res["overall_pdr"], 1.0)
        self.assertEqual(res["sos_pdr"], 1.0)
        self.assertEqual(res["confidentiality_exposure_ratio"], 0.0)
        self.assertEqual(res["advantage"]["pdr_delta"], 0.6)
        self.assertEqual(res["advantage"]["sos_delta"], 0.5)
        self.assertEqual(res["advantage"]["exposures_prevented"], 3)

    def test_all_scenarios_register_apply_and_reset(self) -> None:
        engine = MeshEngine()
        register_all_scenarios(engine)
        expected = {
            "baseline",
            "link_partition",
            "rogue_relay",
            "spy_and_cut",
            "jamming_squeeze",
            "dos_flood",
            "cascade_collapse",
            "key_compromise",
            "crisis_twist",
        }
        self.assertTrue(expected.issubset(set(SCENARIO_REGISTRY.keys())))
        for name in expected:
            snap = engine.apply_scenario(name)
            self.assertTrue(json.dumps(snap))
            if name == "key_compromise":
                self.assertEqual(engine.topology.nodes["N3"].status, NodeStatus.COMPROMISED.value)
            engine.reset()


if __name__ == "__main__":
    unittest.main()
