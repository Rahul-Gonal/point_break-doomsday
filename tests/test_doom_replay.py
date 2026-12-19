from __future__ import annotations

import json
import os
import tempfile
import unittest

from app import create_app
from app.doom_replay import DoomReplayRunner
from app.exts import db

EXPECTED_NODE_IDS = {"U1", "U2", "U3", "U4", "U5"}


class TestDoomReplay(unittest.TestCase):
    def _assert_five_universe_invariant(self, result: dict) -> None:
        self.assertEqual(result["universe_count"], 5)
        self.assertEqual(result["summary"]["universe_count"], 5)
        steps = result["steps"]
        self.assertGreaterEqual(len(steps), 12)
        for step in steps:
            self.assertEqual(len(step["nodes"]), 5)
            self.assertEqual({n["id"] for n in step["nodes"]}, EXPECTED_NODE_IDS)
            self.assertEqual(len(step["links"]), 7)
        self.assertTrue(json.dumps(result))

    def test_01_act1_backbone_blackout_full_trace(self) -> None:
        runner = DoomReplayRunner()
        res = runner.run(
            act="backbone_blackout",
            payload="EVAC-EARTH-616-NOW",
            split_mode=True,
            inject_tamper=True,
            k=3,
            n=5,
        )
        self._assert_five_universe_invariant(res)
        self.assertEqual(res["offline_relays"], ["U2", "U4"])
        self.assertEqual(res["codec_mode"], "real")
        self.assertTrue(res["degraded_separation"])
        self.assertEqual(res["summary"]["adapted"]["max_shards_per_relay"], 5)

        stages = [s["stage"] for s in res["steps"]]
        for req in (
            "BASELINE",
            "BLACKOUT",
            "ADAPT",
            "PACK",
            "SHARD",
            "ROUTE",
            "TRANSFER_HOP1",
            "RELAY_VERIFY",
            "INTERFERENCE",
            "TRANSFER_HOP2",
            "DEST_VERIFY",
            "RECONSTRUCT",
            "SUMMARY",
        ):
            self.assertIn(req, stages, f"Missing Act 1 stage: {req}")

        # Shard #4 triggers real HMAC discard
        self.assertEqual(res["summary"]["adapted"]["tampers_caught"], 1)
        dest_step = next(s for s in res["steps"] if s["stage"] == "DEST_VERIFY")
        self.assertTrue(
            any(
                c["label"] == "#4" and c["hmac"] == "MISMATCH" and c["action"] == "DISCARDED"
                for c in dest_step["lifecycle"]["receiving"]["checks"]
            )
        )

        # Exact custom payload reconstructed via GF(256) Lagrange interpolation
        self.assertEqual(res["recovered_plaintext"], "EVAC-EARTH-616-NOW")
        self.assertTrue(res["integrity_match"])
        self.assertGreater(res["summary"]["adapted"]["sos_pdr"], res["summary"]["original"]["sos_pdr"])

    def test_02_act2_reality_isolation_dtn_grace_and_restore(self) -> None:
        runner = DoomReplayRunner()
        res = runner.run(
            act="reality_isolation",
            payload="HOLD-PAST-TTL4-SOS",
            split_mode=False,
            restore_tick=7,
        )
        self._assert_five_universe_invariant(res)
        self.assertEqual(res["offline_relays"], ["U2", "U3"])
        self.assertIn("U1", res["isolated_realities"])
        self.assertEqual(res["codec_mode"], "real")

        stages = [s["stage"] for s in res["steps"]]
        for req in ("BASELINE", "BLACKOUT", "ADAPT", "PACK", "ROUTE", "DTN_HOLD", "RELAY_RESTORE", "TRANSFER_HOP1", "RELAY_VERIFY", "TRANSFER_HOP2", "DEST_VERIFY", "RECONSTRUCT", "SUMMARY"):
            self.assertIn(req, stages, f"Missing Act 2 stage: {req}")

        # Verify DTN_HOLD survives past raw initial ttl=4
        hold_steps = [s for s in res["steps"] if s["stage"] == "DTN_HOLD"]
        self.assertTrue(any(s["tick"] >= 4 for s in hold_steps))

        # Verify U2 comes back ONLINE at RELAY_RESTORE
        restore_step = next(s for s in res["steps"] if s["stage"] == "RELAY_RESTORE")
        u2_state = next(n for n in restore_step["nodes"] if n["id"] == "U2")
        self.assertEqual(u2_state["status"], "ONLINE")
        self.assertEqual(restore_step["restored_node"], "U2")
        self.assertEqual(restore_step["reachability"]["isolated_realities"], [])

        # Zero false REPLAY_BLOCKED and exact delivery
        self.assertEqual(res["replay_blocked_false"], 0)
        self.assertEqual(res["recovered_plaintext"], "HOLD-PAST-TTL4-SOS")
        self.assertTrue(res["integrity_match"])
        self.assertGreater(res["summary"]["adapted"]["sos_pdr"], res["summary"]["original"]["sos_pdr"])

    def test_03_flask_endpoints_and_main_engine_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "doom_test.sqlite")

            class TempConfig:
                SECRET_KEY = "doom-test-secret"
                SQLALCHEMY_DATABASE_URI = f"sqlite:///{db_path}"
                SQLALCHEMY_TRACK_MODIFICATIONS = False
                TESTING = True

            app = create_app(TempConfig)
            client = app.test_client()
            try:
                # Snapshot main '/' engine state before calling /doom
                before = client.get("/api/state").get_json()

                page = client.get("/doom")
                self.assertEqual(page.status_code, 200)
                self.assertIn(b"DOOM PROTOCOL", page.data)

                resp = client.post(
                    "/api/doom/replay",
                    json={"act": "backbone_blackout", "payload": "TVA-TEST-5", "inject_tamper": True},
                )
                self.assertEqual(resp.status_code, 200)
                data = resp.get_json()
                self.assertEqual(data["recovered_plaintext"], "TVA-TEST-5")
                self.assertEqual(data["universe_count"], 5)
                self.assertTrue(data["integrity_match"])
                self.assertTrue(json.dumps(data))

                # Also verify GET /api/doom/replay default Act 1
                g_resp = client.get("/api/doom/replay")
                self.assertEqual(g_resp.status_code, 200)
                self.assertEqual(g_resp.get_json()["universe_count"], 5)

                # Main '/' engine state must be completely unchanged
                after = client.get("/api/state").get_json()
                self.assertEqual(before["tick"], after["tick"])
                self.assertEqual(before["run_id"], after["run_id"])
                self.assertEqual(len(before["nodes"]), len(after["nodes"]))
                self.assertEqual(before["metrics"]["packets_total"], after["metrics"]["packets_total"])
                self.assertEqual(before["recent_events"], after["recent_events"])

                # Index page contains link to /doom
                idx_page = client.get("/")
                self.assertEqual(idx_page.status_code, 200)
                self.assertIn(b'href="/doom"', idx_page.data)
            finally:
                with app.app_context():
                    db.session.remove()
                    db.engine.dispose()


if __name__ == "__main__":
    unittest.main()
