from __future__ import annotations

import os
import tempfile
import unittest

from app import create_app
from app.exts import db
from app.models import EventLogRow, MetricsHistory, NodeMetric, PacketLog, SimRun


class TestIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._db_path = os.path.join(self._tmpdir.name, "test_mobius.sqlite")

        class TempConfig:
            SECRET_KEY = "test-secret"
            SQLALCHEMY_DATABASE_URI = f"sqlite:///{self._db_path}"
            SQLALCHEMY_TRACK_MODIFICATIONS = False
            TESTING = True

        self.app = create_app(TempConfig)
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        self._tmpdir.cleanup()

    def test_full_api_lifecycle_and_sqlite_persistence(self) -> None:
        # Index page + state
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)

        st = self.client.get("/api/state").get_json()
        self.assertEqual(st["metrics"]["codec_mode"], "real")
        self.assertIn("node_diagnostics", st)
        self.assertIn("p50_latency", st["metrics"])
        self.assertIn("p95_latency", st["metrics"])
        self.assertIn("jitter", st["metrics"])

        # Send normal + 3/5 split message
        r_norm = self.client.post(
            "/api/message/send",
            json={"src": "R_A", "dst": "R_CORE", "priority": "STATUS", "payload": "PING"},
        )
        self.assertEqual(r_norm.status_code, 200)

        r_split = self.client.post(
            "/api/message/send",
            json={
                "src": "R_A",
                "dst": "R_CORE",
                "priority": "CRITICAL_SOS",
                "payload": "VIBRANIUM-SOS",
                "split_mode": True,
                "k": 3,
                "n": 5,
            },
        )
        self.assertEqual(r_split.status_code, 200)
        gid = r_split.get_json()["packets"][0]["group_id"]

        # Step simulation & check reconstruction
        step_res = self.client.post("/api/sim/step", json={"ticks": 6}).get_json()
        self.assertEqual(step_res["metrics"]["codec_mode"], "real")
        self.assertEqual(len(step_res["reconstructed_messages"]), 1)
        self.assertEqual(step_res["reconstructed_messages"][0]["text"], "VIBRANIUM-SOS")
        self.assertEqual(step_res["reconstructed_messages"][0]["codec_mode"], "real")

        # Audit endpoint reports codec_mode=real
        audit = self.client.get(f"/api/audit?group_id={gid}").get_json()
        self.assertEqual(audit["codec_mode"], "real")
        self.assertTrue(all(p["codec_mode"] == "real" for p in audit["packets"]))

        # Fault endpoints
        self.assertEqual(
            self.client.post("/api/fault/link", json={"link_id": "R_A-N1", "eavesdropped": True}).status_code,
            200,
        )
        self.assertEqual(
            self.client.post("/api/fault/node", json={"node_id": "N5", "status": "OFFLINE"}).status_code,
            200,
        )
        self.assertEqual(
            self.client.post("/api/fault/tamper-once", json={"node_id": "N2"}).status_code,
            200,
        )
        self.assertEqual(self.client.post("/api/fault/replay", json={}).status_code, 200)
        self.assertEqual(
            self.client.post("/api/config/chaos", json={"chaos_enabled": True, "relay_fail_prob": 0.0}).status_code,
            200,
        )
        self.assertEqual(
            self.client.post("/api/traffic/toggle", json={"enabled": True, "rate_per_tick": 1}).status_code,
            200,
        )
        self.client.post("/api/sim/step", json={"ticks": 2})

        # Events, metrics history, mincut
        self.assertGreater(len(self.client.get("/api/events?limit=50").get_json()["events"]), 0)
        self.assertGreater(len(self.client.get("/api/metrics/history").get_json()["history"]), 0)
        mc = self.client.get("/api/topology/mincut?src=R_A&dst=R_CORE").get_json()
        self.assertIn("min_cut_paths", mc)

        # Verify SQLite persistence across all 5 tables
        with self.app.app_context():
            self.assertGreater(SimRun.query.count(), 0)
            self.assertGreater(PacketLog.query.count(), 0)
            self.assertGreater(NodeMetric.query.count(), 0)
            self.assertGreater(EventLogRow.query.count(), 0)
            self.assertGreater(MetricsHistory.query.count(), 0)
            self.assertTrue(
                PacketLog.query.filter_by(codec_mode="real").count() >= 5
            )

        # SSE route headers + initial event chunk (no infinite loop)
        sse_resp = self.client.get("/api/stream", buffered=False)
        try:
            self.assertEqual(sse_resp.status_code, 200)
            self.assertIn("text/event-stream", sse_resp.content_type)
            self.assertEqual(sse_resp.headers.get("Cache-Control"), "no-cache")
            self.assertEqual(sse_resp.headers.get("Connection"), "keep-alive")
            self.assertEqual(sse_resp.headers.get("X-Accel-Buffering"), "no")
            first_chunk = next(sse_resp.response).decode("utf-8")
            self.assertIn("event:", first_chunk)
        finally:
            sse_resp.close()

        # Reset works cleanly
        rst = self.client.post("/api/sim/reset", json={"scenario": "baseline"}).get_json()
        self.assertEqual(rst["tick"], 0)
        self.assertEqual(rst["metrics"]["codec_mode"], "real")

    def test_rogue_relay_and_spy_and_cut_scenarios(self) -> None:
        # rogue_relay -> tamper + quarantine
        self.assertEqual(
            self.client.post("/api/scenario/apply", json={"name": "rogue_relay"}).status_code,
            200,
        )
        for i in range(2):
            self.client.post(
                "/api/message/send",
                json={"src": "R_A", "dst": "R_CORE", "priority": "STATUS", "payload": f"probe-{i}"},
            )
            self.client.post("/api/sim/step", json={"ticks": 4})

        st = self.client.get("/api/state").get_json()
        n3 = next(n for n in st["nodes"] if n["id"] == "N3")
        self.assertEqual(n3["status"], "QUARANTINED")
        self.assertGreaterEqual(st["metrics"]["tampers_blocked"], 2)

        # spy_and_cut -> 3/5 SOS reconstructs while eavesdropped <k stays uncompromised
        self.client.post("/api/sim/reset", json={"scenario": "baseline"})
        self.assertEqual(
            self.client.post("/api/scenario/apply", json={"name": "spy_and_cut"}).status_code,
            200,
        )
        r_send = self.client.post(
            "/api/message/send",
            json={
                "src": "R_A",
                "dst": "R_CORE",
                "priority": "CRITICAL_SOS",
                "payload": "SECRET-SHURI",
                "split_mode": True,
                "k": 3,
                "n": 5,
            },
        ).get_json()
        gid = r_send["packets"][0]["group_id"]
        self.client.post("/api/sim/step", json={"ticks": 8})

        audit = self.client.get(f"/api/audit?group_id={gid}").get_json()
        self.assertEqual(audit["codec_mode"], "real")
        self.assertFalse(audit["group_exposure"][gid]["compromised_confidentiality"])
        self.assertEqual(audit["reconstructed_messages"][0]["text"], "SECRET-SHURI")

        # crisis_twist + new scenarios apply cleanly
        for scen in ("cascade_collapse", "key_compromise", "crisis_twist"):
            self.client.post("/api/sim/reset", json={"scenario": "baseline"})
            resp = self.client.post("/api/scenario/apply", json={"name": scen})
            self.assertEqual(resp.status_code, 200)


if __name__ == "__main__":
    unittest.main()
