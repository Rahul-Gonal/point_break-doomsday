from __future__ import annotations

import json
import threading
import unittest

from models import NodeStatus, PacketStatus, Priority
from network.engine import MeshEngine


class TestMobiusNetwork(unittest.TestCase):
    def test_01_five_vertex_disjoint_two_hop_paths(self) -> None:
        engine = MeshEngine()
        relays = {"N1", "N2", "N3", "N4", "N5"}
        found_relays: set[str] = set()
        for r in relays:
            l1 = engine.topology.get_link("R_A", r)
            l2 = engine.topology.get_link(r, "R_CORE")
            self.assertIsNotNone(l1)
            self.assertIsNotNone(l2)
            assert l1 is not None and l2 is not None
            self.assertTrue(l1.is_up and l2.is_up)
            found_relays.add(r)
        self.assertEqual(len(found_relays), 5)

        # Router with group_id + shard_reuse_penalty picks 5 distinct 2-hop paths
        used: set[str] = set()
        for idx in range(5):
            path = engine.router.compute_path(
                engine.topology,
                engine.config,
                "R_A",
                "R_CORE",
                group_id="grp-test",
                penalized_relays=engine.router.get_group_relays("grp-test"),
            )
            self.assertIsNotNone(path)
            assert path is not None
            self.assertEqual(len(path), 3)
            self.assertEqual(path[0], "R_A")
            self.assertEqual(path[2], "R_CORE")
            used.add(path[1])
            engine.router.record_shard_route("grp-test", idx, "R_A", "R_CORE", path)
        self.assertEqual(used, relays)

    def test_02_normal_multihop_delivery_no_false_replay(self) -> None:
        engine = MeshEngine()
        pkts = engine.send_message("R_A", "R_CORE", Priority.STATUS.value, "hello-wakanda")
        self.assertEqual(len(pkts), 1)
        pid = pkts[0]["packet_id"]

        engine.step(5)
        pkt = engine.packets[pid]
        self.assertEqual(pkt.status, PacketStatus.DELIVERED.value)
        self.assertEqual(pkt.route_history, ["R_A", "N3", "R_CORE"])
        self.assertEqual(engine.get_metrics()["replays_blocked"], 0)

    def test_03_dtn_store_forward_eviction_ttl_and_priority_flush(self) -> None:
        engine = MeshEngine()
        engine.update_config(max_queue_depth=4, drop_policy="priority_oldest")
        engine.apply_scenario("link_partition")
        engine.toggle_link("R_A-N3", bandwidth_per_tick=1)

        p_tel1 = engine.send_message("R_A", "R_CORE", Priority.TELEMETRY.value, "t1", ttl=20)[0]["packet_id"]
        p_tel2 = engine.send_message("R_A", "R_CORE", Priority.TELEMETRY.value, "t2", ttl=20)[0]["packet_id"]
        p_tel3 = engine.send_message("R_A", "R_CORE", Priority.TELEMETRY.value, "t3", ttl=2)[0]["packet_id"]
        p_stat = engine.send_message("R_A", "R_CORE", Priority.STATUS.value, "s1", ttl=20)[0]["packet_id"]
        p_sos = engine.send_message("R_A", "R_CORE", Priority.CRITICAL_SOS.value, "sos1", ttl=20)[0]["packet_id"]

        # Queue cap=4: SOS evicts oldest TELEMETRY (p_tel1)
        self.assertEqual(engine.packets[p_tel1].status, PacketStatus.DROPPED.value)
        self.assertEqual(engine.packets[p_tel1].drop_reason, "queue_evicted")

        # Advance 2 ticks while partitioned: p_tel3 (ttl=2) expires; others stay queued
        engine.step(2)
        self.assertEqual(engine.packets[p_tel3].status, PacketStatus.EXPIRED.value)
        self.assertEqual(engine.packets[p_sos].status, PacketStatus.QUEUED.value)
        self.assertEqual(engine.packets[p_stat].status, PacketStatus.QUEUED.value)
        self.assertEqual(engine.packets[p_tel2].status, PacketStatus.QUEUED.value)

        # Restore 1 link with bw=1: CRITICAL_SOS flushes ahead of STATUS and TELEMETRY
        engine.toggle_link("R_A-N3", is_up=True)
        engine.step(8)
        self.assertEqual(engine.packets[p_sos].status, PacketStatus.DELIVERED.value)
        self.assertEqual(engine.packets[p_stat].status, PacketStatus.DELIVERED.value)
        self.assertEqual(engine.packets[p_tel2].status, PacketStatus.DELIVERED.value)
        self.assertLess(
            engine.packets[p_sos].delivered_tick,  # type: ignore[arg-type]
            engine.packets[p_stat].delivered_tick,  # type: ignore[arg-type]
        )
        self.assertLess(
            engine.packets[p_stat].delivered_tick,  # type: ignore[arg-type]
            engine.packets[p_tel2].delivered_tick,  # type: ignore[arg-type]
        )

    def test_04_rogue_relay_tamper_blames_n3_quarantines_and_reroutes(self) -> None:
        engine = MeshEngine()
        engine.apply_scenario("rogue_relay")

        # Two packets through N3 trigger 2 tamper detections -> trust drops below 0.35 -> quarantine
        p1 = engine.send_message("R_A", "R_CORE", Priority.STATUS.value, "msg-1")[0]["packet_id"]
        engine.step(4)
        self.assertEqual(engine.packets[p1].status, PacketStatus.TAMPERED.value)
        self.assertGreater(engine.topology.nodes["R_A"].trust_score, 0.99)
        self.assertLess(engine.topology.nodes["N3"].trust_score, 1.0)

        p2 = engine.send_message("R_A", "R_CORE", Priority.STATUS.value, "msg-2")[0]["packet_id"]
        engine.step(4)
        self.assertEqual(engine.packets[p2].status, PacketStatus.TAMPERED.value)
        self.assertEqual(engine.topology.nodes["N3"].status, NodeStatus.QUARANTINED.value)

        # Subsequent packet avoids quarantined N3 and delivers via N2 or N4
        p3 = engine.send_message("R_A", "R_CORE", Priority.STATUS.value, "msg-3")[0]["packet_id"]
        engine.step(6)
        self.assertEqual(engine.packets[p3].status, PacketStatus.DELIVERED.value)
        self.assertIn(engine.packets[p3].route_history[1], {"N2", "N4"})

    def test_05_replay_injection_blocked(self) -> None:
        engine = MeshEngine()
        orig = engine.send_message("R_A", "R_CORE", Priority.STATUS.value, "auth-cmd")[0]
        engine.step(5)
        self.assertEqual(engine.packets[orig["packet_id"]].status, PacketStatus.DELIVERED.value)

        replayed = engine.inject_replay_packet(orig["packet_id"])
        engine.step(5)
        self.assertEqual(
            engine.packets[replayed["packet_id"]].status,
            PacketStatus.REPLAY_BLOCKED.value,
        )
        self.assertEqual(engine.get_metrics()["replays_blocked"], 1)
        self.assertTrue(any(e.type == "REPLAY_BLOCKED" for e in engine.events))

    def test_06_split_mode_separation_eavesdrop_resistance_and_tamper_tolerance(self) -> None:
        # Part A: clean 3/5 split routes across 5 distinct relays
        engine = MeshEngine()
        shards = engine.send_message(
            "R_A", "R_CORE", Priority.CRITICAL_SOS.value, "SOS-ALPHA", split_mode=True, k=3, n=5
        )
        self.assertEqual(len(shards), 5)
        engine.step(6)
        snap = engine.snapshot()
        self.assertEqual(snap["separation_warnings"], [])
        used_relays = {engine.packets[s["packet_id"]].route_history[1] for s in shards}
        self.assertEqual(used_relays, {"N1", "N2", "N3", "N4", "N5"})
        self.assertEqual(len(snap["reconstructed_messages"]), 1)
        self.assertEqual(snap["reconstructed_messages"][0]["text"], "SOS-ALPHA")

        # Part B: spy_and_cut + 1 tampered shard still reconstructs with confidentiality intact
        engine.reset()
        engine.apply_scenario("spy_and_cut")
        engine.arm_one_shot_tamper("N3")
        shards2 = engine.send_message(
            "R_A", "R_CORE", Priority.CRITICAL_SOS.value, "TOP-SECRET-SOS", split_mode=True, k=3, n=5
        )
        gid = shards2[0]["group_id"]
        engine.step(8)

        audit = engine.get_audit(gid)
        self.assertFalse(audit["group_exposure"][gid]["compromised_confidentiality"])
        tampered_count = sum(
            1 for p in audit["packets"] if p["status"] == PacketStatus.TAMPERED.value
        )
        self.assertEqual(tampered_count, 1)
        self.assertEqual(len(audit["reconstructed_messages"]), 1)
        self.assertEqual(audit["reconstructed_messages"][0]["text"], "TOP-SECRET-SOS")

    def test_07_degraded_separation_warning_when_single_lane_remains(self) -> None:
        engine = MeshEngine()
        for lid in ("R_A-N1", "R_A-N2", "R_A-N4", "R_A-N5", "N2-N3", "N3-N4"):
            engine.toggle_link(lid, is_up=False)

        shards = engine.send_message(
            "R_A", "R_CORE", Priority.CRITICAL_SOS.value, "ONLY-ONE-LANE", split_mode=True, k=3, n=5
        )
        gid = shards[0]["group_id"]
        snap = engine.snapshot()
        self.assertTrue(any(w["group_id"] == gid for w in snap["separation_warnings"]))
        self.assertTrue(any(e.type == "DEGRADED_SEPARATION" for e in engine.events))

    def test_08_json_serialization_scenarios_reset_and_thread_safety(self) -> None:
        engine = MeshEngine()
        for preset in (
            "baseline",
            "link_partition",
            "rogue_relay",
            "spy_and_cut",
            "jamming_squeeze",
            "dos_flood",
            "crisis_twist",
        ):
            snap = engine.apply_scenario(preset)
            self.assertTrue(json.dumps(snap))
            engine.reset()

        engine.send_message("R_A", "R_CORE", Priority.STATUS.value, "concurrent-test")
        errors: list[Exception] = []

        def stepper() -> None:
            try:
                for _ in range(10):
                    delta = engine.step(1)
                    json.dumps(delta)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        def reader() -> None:
            try:
                for _ in range(10):
                    json.dumps(engine.snapshot())
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        t1 = threading.Thread(target=stepper)
        t2 = threading.Thread(target=reader)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(errors, [])

    def test_09_thirty_node_topology_and_loss_aware_routing(self) -> None:
        engine = MeshEngine()
        self.assertGreaterEqual(len(engine.topology.nodes), 30)

        # Raise loss on fast center link R_A-N3 so router avoids it in favor of clean N2/N4
        engine.toggle_link("R_A-N3", loss_prob=0.8)
        path = engine.router.compute_path(engine.topology, engine.config, "R_A", "R_CORE")
        self.assertIsNotNone(path)
        assert path is not None
        self.assertNotEqual(path, ["R_A", "N3", "R_CORE"])
        self.assertIn(path[1], {"N2", "N4"})


if __name__ == "__main__":
    unittest.main()
