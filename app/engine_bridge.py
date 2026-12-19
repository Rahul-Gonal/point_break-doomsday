from __future__ import annotations

import csv
import heapq
import inspect
import io
import json
import random
import threading
from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from analytics import (
    AdaptiveTrustDetector,
    AnalyticsTracker,
    SyntheticTrafficGenerator,
    register_all_scenarios,
)
from config import SimConfig, clamp_node_count
from models import NodeStatus, PacketStatus, Priority
from network.engine import MeshEngine
from security import HmacSecurityAdapter, ShamirGF256Codec

from .exts import db
from .models import EventLogRow, MetricsHistory, NodeMetric, PacketLog, SimRun

EVENT_CATEGORY_MAP: dict[str, str] = {
    "PACKET_SENT": "ROUTE",
    "PACKET_QUEUED": "ROUTE",
    "PACKET_FORWARDED": "ROUTE",
    "PACKET_DELIVERED": "ROUTE",
    "PACKET_DROPPED": "ROUTE",
    "PACKET_EXPIRED": "ROUTE",
    "TAMPER_DETECTED": "CRYPTO",
    "REPLAY_BLOCKED": "CRYPTO",
    "EAVESDROP_CAPTURED": "CRYPTO",
    "MESSAGE_RECONSTRUCTED": "SHARD",
    "DEGRADED_SEPARATION": "SHARD",
    "NODE_QUARANTINED": "PRUNE",
    "NODE_STATUS_CHANGED": "PRUNE",
    "LINK_CHANGED": "PRUNE",
    "CHAOS_FAILURE": "CHAOS",
    "CHAOS_RECOVERY": "CHAOS",
    "SCENARIO_APPLIED": "CHAOS",
    "CONFIG_UPDATED": "CHAOS",
}

_BLOCKED_NODE_STATES = frozenset({NodeStatus.OFFLINE.value, NodeStatus.QUARANTINED.value})


@dataclass
class ChaosState:
    chaos_enabled: bool = False
    relay_fail_prob: float = 0.0
    relay_recover_prob: float = 0.15
    link_flap_prob: float = 0.0
    spontaneous_tamper_prob: float = 0.0
    chaos_protect_endpoints: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _compute_static_shortest_paths(
    nodes: list[Any],
    links: list[Any],
) -> dict[tuple[str, str], tuple[list[str], int]]:
    """Precompute static latency-only Dijkstra paths on the active topology."""
    node_ids = [n.id for n in nodes]
    adj: dict[str, list[tuple[str, int]]] = {nid: [] for nid in node_ids}
    for lk in links:
        lat = max(1, int(lk.latency_ticks))
        adj[lk.u].append((lk.v, lat))
        adj[lk.v].append((lk.u, lat))

    result: dict[tuple[str, str], tuple[list[str], int]] = {}
    for src in node_ids:
        dist: dict[str, int] = {src: 0}
        prev: dict[str, str | None] = {src: None}
        heap: list[tuple[int, str]] = [(0, src)]
        while heap:
            d, u = heapq.heappop(heap)
            if d > dist.get(u, 10**9):
                continue
            for v, w in sorted(adj[u]):
                nd = d + w
                if nd < dist.get(v, 10**9):
                    dist[v] = nd
                    prev[v] = u
                    heapq.heappush(heap, (nd, v))
        for dst in node_ids:
            if dst not in dist:
                continue
            path: list[str] = []
            cur: str | None = dst
            while cur is not None:
                path.append(cur)
                cur = prev[cur]
            path.reverse()
            result[(src, dst)] = (path, dist[dst])
    return result


class MobiusBridge:
    """Thread-safe bridge linking Flask + SQLite WAL to network.engine.MeshEngine."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        cfg = SimConfig()
        self._crypto = HmacSecurityAdapter(seed=cfg.seed)
        self._shard_codec = ShamirGF256Codec(seed=cfg.seed)
        self._detector = AdaptiveTrustDetector(cfg)
        self.engine = MeshEngine(
            config=cfg,
            crypto=self._crypto,
            shard_codec=self._shard_codec,
            detector=self._detector,
        )
        self._traffic = SyntheticTrafficGenerator(seed=cfg.seed)
        self._traffic_enabled: bool = False
        self._analytics = AnalyticsTracker()
        self.run_id: int = 1
        self.version: int = 1
        self._last_persisted_evt_idx: int = 0
        self._chaos = ChaosState()
        self._chaos_rng = random.Random(self.engine.config.seed + 777)
        self._static_paths = _compute_static_shortest_paths(
            list(self.engine.topology.nodes.values()),
            list(self.engine.topology.links.values()),
        )
        self._naive_records: list[dict[str, Any]] = []
        self._mobius_messages: dict[str, dict[str, Any]] = {}
        self.csv_dynamic_links: bool = True
        self._csv_rng = random.Random(cfg.seed + 31337)
        self._csv_pinned_links: dict[str, int] = {}
        self._csv_state: dict[str, Any] = self._empty_csv_state()
        self._register_extra_scenarios()

    @staticmethod
    def _empty_csv_state() -> dict[str, Any]:
        return {
            "active": False,
            "mode": None,
            "filename": None,
            "executed_rows": 0,
            "total_rows": 0,
            "max_tick": 0,
            "current_phase": "IDLE",
            "dynamic_links": True,
            "rows_by_tick": {},
        }

    def _has_native_chaos(self) -> bool:
        return hasattr(self.engine.config, "chaos_enabled")

    def _has_native_mincut(self) -> bool:
        return hasattr(self.engine.router, "max_disjoint_paths")

    def _has_native_baseline(self) -> bool:
        try:
            return "baseline_comparison" in self.engine.get_metrics()
        except Exception:
            return False

    def _has_native_events_cursor(self) -> bool:
        return hasattr(self.engine, "get_events_since")

    def _send_accepts_via_node(self) -> bool:
        try:
            return "via_node" in inspect.signature(self.engine.send_message).parameters
        except Exception:
            return False

    def _register_extra_scenarios(self) -> None:
        register_all_scenarios(self.engine)

        def chaos_storm(eng: MeshEngine) -> None:
            self.update_chaos(
                chaos_enabled=True,
                relay_fail_prob=0.14,
                relay_recover_prob=0.18,
                link_flap_prob=0.06,
                spontaneous_tamper_prob=0.08,
                chaos_protect_endpoints=True,
            )
            eng.toggle_link("R_A-N1", eavesdropped=True)
            eng.toggle_link("R_A-N2", eavesdropped=True)

        self.engine.register_scenario("chaos_storm", chaos_storm)

    def _notify(self) -> None:
        self.version += 1
        self._cond.notify_all()

    def wait_for_version(self, known_version: int, timeout: float = 0.8) -> int:
        with self._cond:
            if self.version == known_version:
                self._cond.wait(timeout=timeout)
            return self.version

    # ------------------------------------------------------------------
    # SQLite Run Lifecycle & Batched Writes
    # ------------------------------------------------------------------
    def init_run_record(self) -> int:
        with self._lock:
            SimRun.query.filter_by(is_active=True).update({"is_active": False})
            snap = self._build_snapshot_locked()
            run = SimRun(
                scenario=snap["scenario"],
                seed=int(snap["config"].get("seed", 42)),
                tick=int(snap["tick"]),
                config_json=json.dumps(snap["config"]),
                metrics_json=json.dumps(snap["metrics"]),
                is_active=True,
            )
            db.session.add(run)
            db.session.commit()
            self.run_id = run.id
            self._last_persisted_evt_idx = len(self.engine.events)
            return self.run_id

    def _upsert_packets_locked(self, packet_dicts: list[dict[str, Any]]) -> None:
        if not packet_dicts:
            return
        ids = [p["packet_id"] for p in packet_dicts]
        existing_rows = {
            row.packet_id: row
            for row in PacketLog.query.filter(
                PacketLog.run_id == self.run_id,
                PacketLog.packet_id.in_(ids),
            ).all()
        }
        for p in packet_dicts:
            row = existing_rows.get(p["packet_id"])
            if row is None:
                row = PacketLog(run_id=self.run_id, packet_id=p["packet_id"])
                db.session.add(row)
                existing_rows[p["packet_id"]] = row
            row.msg_id = p["msg_id"]
            row.src = p["src"]
            row.dst = p["dst"]
            row.priority = p["priority"]
            row.payload_hex = p["payload_hex"]
            row.created_tick = int(p["created_tick"])
            row.delivered_tick = int(p["delivered_tick"]) if p["delivered_tick"] is not None else None
            row.expires_tick = int(p["expires_tick"])
            row.ttl = int(p["ttl"])
            row.nonce = p["nonce"]
            row.signature = p["signature"]
            row.route_history_json = json.dumps(p["route_history"])
            row.status = p["status"]
            row.is_tampered = bool(p["is_tampered"])
            row.group_id = p["group_id"]
            row.shard_index = int(p["shard_index"]) if p["shard_index"] is not None else None
            row.threshold = int(p["threshold"]) if p["threshold"] is not None else None
            row.total_shards = int(p["total_shards"]) if p["total_shards"] is not None else None
            row.codec_mode = p.get("codec_mode", "none")
            row.retries = int(p.get("retries", 0))
            row.drop_reason = p.get("drop_reason")

    def _persist_new_events_locked(self) -> None:
        total = len(self.engine.events)
        if total < self._last_persisted_evt_idx:
            self._last_persisted_evt_idx = 0
        if total == self._last_persisted_evt_idx:
            return
        new_evts = self.engine.events[self._last_persisted_evt_idx :]
        existing = {
            r.event_uid
            for r in EventLogRow.query.filter(
                EventLogRow.run_id == self.run_id,
                EventLogRow.event_uid.in_([e.id for e in new_evts]),
            ).all()
        }
        for e in new_evts:
            if e.id in existing:
                continue
            db.session.add(
                EventLogRow(
                    run_id=self.run_id,
                    event_uid=e.id,
                    tick=int(e.tick),
                    type=e.type,
                    target_id=e.target_id,
                    detail_json=json.dumps(e.detail),
                )
            )
        self._last_persisted_evt_idx = total

    def _persist_tick_locked(
        self,
        packet_updates: list[dict[str, Any]],
        node_metrics: list[dict[str, Any]],
        metrics: dict[str, Any],
        commit: bool = True,
    ) -> None:
        self._upsert_packets_locked(packet_updates)
        self._persist_new_events_locked()

        tick = self.engine.tick
        for nm in node_metrics:
            db.session.add(
                NodeMetric(
                    run_id=self.run_id,
                    tick=tick,
                    node_id=nm["id"],
                    label=nm["label"],
                    role=nm["role"],
                    x=float(nm["x"]),
                    y=float(nm["y"]),
                    status=nm["status"],
                    trust_score=float(nm["trust_score"]),
                    anomaly_score=float(nm["anomaly_score"]),
                    queue_depths_json=json.dumps(nm["queue_depths"]),
                    drop_rate=float(nm["drop_rate"]),
                    tamper_rate=float(nm["tamper_rate"]),
                )
            )

        base = metrics.get("baseline_comparison", {})
        db.session.add(
            MetricsHistory(
                run_id=self.run_id,
                tick=tick,
                overall_pdr=float(metrics.get("overall_pdr", 0.0)),
                sos_pdr=float(metrics.get("sos_pdr", 0.0)),
                avg_latency=float(metrics.get("avg_latency", 0.0)),
                mttr_ticks=float(metrics.get("mttr_ticks", 0.0)),
                naive_pdr=float(base.get("naive_pdr", 0.0)),
                naive_sos_pdr=float(base.get("naive_sos_pdr", 0.0)),
                tampers_blocked=int(metrics.get("tampers_blocked", 0)),
                replays_blocked=int(metrics.get("replays_blocked", 0)),
                quarantined_count=int(metrics.get("quarantined_count", 0)),
                messages_reconstructed=int(metrics.get("messages_reconstructed", 0)),
                packets_queued=int(metrics.get("packets_queued", 0)),
                metrics_json=json.dumps(metrics),
            )
        )

        run = db.session.get(SimRun, self.run_id)
        if run is not None:
            run.tick = tick
            run.scenario = self.engine.scenario
            run.config_json = json.dumps(self._effective_config_locked())
            run.metrics_json = json.dumps(metrics)
            run.updated_at = datetime.now(timezone.utc)

        if commit:
            db.session.commit()

    def _commit_events_and_packets_locked(self, packets: list[dict[str, Any]] | None = None) -> None:
        if packets:
            self._upsert_packets_locked(packets)
        self._persist_new_events_locked()
        run = db.session.get(SimRun, self.run_id)
        if run is not None:
            run.tick = self.engine.tick
            run.scenario = self.engine.scenario
            run.config_json = json.dumps(self._effective_config_locked())
            run.metrics_json = json.dumps(self._augmented_metrics_locked())
            run.updated_at = datetime.now(timezone.utc)
        db.session.commit()

    # ------------------------------------------------------------------
    # Min-Cut (Vertex-Disjoint Max-Flow via Node-Splitting Edmonds-Karp)
    # ------------------------------------------------------------------
    def max_disjoint_paths(self, src: str, dst: str) -> int:
        with self._lock:
            return self._max_disjoint_paths_locked(src, dst)

    def _max_disjoint_paths_locked(self, src: str, dst: str) -> int:
        if self._has_native_mincut():
            try:
                return int(self.engine.router.max_disjoint_paths(src, dst))  # type: ignore[call-arg]
            except TypeError:
                try:
                    return int(self.engine.router.max_disjoint_paths(self.engine.topology, src, dst))
                except Exception:
                    pass

        topo = self.engine.topology
        if src not in topo.nodes or dst not in topo.nodes:
            return 0
        if src == dst:
            return 0
        if topo.nodes[src].status in _BLOCKED_NODE_STATES or topo.nodes[dst].status in _BLOCKED_NODE_STATES:
            return 0

        cap: dict[str, dict[str, int]] = {}

        def add_edge(a: str, b: str, c: int) -> None:
            cap.setdefault(a, {})[b] = cap.get(a, {}).get(b, 0) + c
            cap.setdefault(b, {}).setdefault(a, 0)

        inf = 1000
        for nid, node in topo.nodes.items():
            if nid not in (src, dst) and node.status in _BLOCKED_NODE_STATES:
                continue
            internal_cap = inf if nid in (src, dst) else 1
            add_edge(f"in:{nid}", f"out:{nid}", internal_cap)

        for link in topo.links.values():
            if not link.is_up:
                continue
            u, v = link.u, link.v
            if (u not in (src, dst) and topo.nodes[u].status in _BLOCKED_NODE_STATES) or (
                v not in (src, dst) and topo.nodes[v].status in _BLOCKED_NODE_STATES
            ):
                continue
            add_edge(f"out:{u}", f"in:{v}", 1)
            add_edge(f"out:{v}", f"in:{u}", 1)

        source = f"out:{src}"
        sink = f"in:{dst}"
        max_flow = 0

        while True:
            parent: dict[str, str | None] = {source: None}
            queue: deque[str] = deque([source])
            while queue and sink not in parent:
                cur = queue.popleft()
                for nxt, residual in cap.get(cur, {}).items():
                    if residual > 0 and nxt not in parent:
                        parent[nxt] = cur
                        queue.append(nxt)
            if sink not in parent:
                break

            bottleneck = inf
            node = sink
            while node != source:
                prev = parent[node]
                assert prev is not None
                bottleneck = min(bottleneck, cap[prev][node])
                node = prev

            node = sink
            while node != source:
                prev = parent[node]
                assert prev is not None
                cap[prev][node] -= bottleneck
                cap[node][prev] += bottleneck
                node = prev

            max_flow += bottleneck

        return max_flow

    def _topology_health_locked(self, src: str = "R_A", dst: str = "R_CORE") -> dict[str, Any]:
        nodes = list(self.engine.topology.nodes.values())
        links = list(self.engine.topology.links.values())
        if src not in self.engine.topology.nodes:
            src = "R_A"
        if dst not in self.engine.topology.nodes:
            dst = "R_CORE"
        min_cut = self._max_disjoint_paths_locked(src, dst)
        k_req = int(self.engine.config.default_k)
        relays = [n for n in nodes if n.role == "relay"]
        return {
            "src": src,
            "dst": dst,
            "min_cut_paths": min_cut,
            "threshold_k": k_req,
            "feasible_split": min_cut >= k_req,
            "online_relays": sum(1 for n in relays if n.status == NodeStatus.ONLINE.value),
            "offline_relays": sum(1 for n in relays if n.status == NodeStatus.OFFLINE.value),
            "compromised_relays": sum(1 for n in relays if n.status == NodeStatus.COMPROMISED.value),
            "quarantined_relays": sum(1 for n in relays if n.status == NodeStatus.QUARANTINED.value),
            "active_links": sum(1 for lk in links if lk.is_up),
            "total_links": len(links),
            "eavesdropped_links": sum(1 for lk in links if lk.eavesdropped),
        }

    # ------------------------------------------------------------------
    # Shadow Naive-Dijkstra Baseline Tracker
    # ------------------------------------------------------------------
    def _record_naive_message_locked(
        self,
        msg_id: str,
        src: str,
        dst: str,
        priority: str,
        packet_ids: list[str],
        group_id: str | None,
    ) -> None:
        self._mobius_messages[msg_id] = {
            "msg_id": msg_id,
            "priority": priority,
            "group_id": group_id,
            "packet_ids": list(packet_ids),
            "created_tick": self.engine.tick,
        }
        static_entry = self._static_paths.get((src, dst))
        if static_entry is None:
            self._naive_records.append(
                {
                    "msg_id": msg_id,
                    "priority": priority,
                    "path": [],
                    "arrival_tick": self.engine.tick + 1,
                    "status": "FAILED",
                    "exposed": False,
                }
            )
            return

        path, lat = static_entry
        rec: dict[str, Any] = {
            "msg_id": msg_id,
            "priority": priority,
            "path": path,
            "arrival_tick": self.engine.tick + max(1, lat),
            "status": "PENDING",
            "exposed": False,
        }
        self._evaluate_naive_record_locked(rec, allow_deliver=False)
        self._naive_records.append(rec)

    def _evaluate_naive_record_locked(self, rec: dict[str, Any], allow_deliver: bool) -> None:
        if rec["status"] != "PENDING":
            return
        path: list[str] = rec["path"]
        topo = self.engine.topology

        for nid in path:
            node = topo.nodes.get(nid)
            if node is None or node.status in _BLOCKED_NODE_STATES:
                rec["status"] = "FAILED"
                return
            if node.status == NodeStatus.COMPROMISED.value and (node.tamper_rate > 0 or node.drop_rate > 0):
                rec["status"] = "FAILED"
                return
            if nid in self.engine._armed_tamper_nodes:
                rec["status"] = "FAILED"
                return

        for i in range(len(path) - 1):
            lk = topo.get_link(path[i], path[i + 1])
            if lk is None or not lk.is_up:
                rec["status"] = "FAILED"
                return
            if lk.eavesdropped:
                rec["exposed"] = True
            eff_loss = min(1.0, lk.loss_prob * self.engine.config.global_loss_multiplier)
            if allow_deliver and eff_loss > 0.0 and self._chaos_rng.random() < eff_loss:
                rec["status"] = "FAILED"
                return

        if allow_deliver and self.engine.tick >= rec["arrival_tick"]:
            rec["status"] = "DELIVERED"

    def _update_naive_records_locked(self) -> None:
        for rec in self._naive_records:
            if rec["status"] == "PENDING":
                self._evaluate_naive_record_locked(rec, allow_deliver=True)

    def _compute_baseline_comparison_locked(self) -> dict[str, Any]:
        reconstructed_gids = {r["group_id"] for r in self.engine._reconstructed_messages}
        total_msgs = len(self._mobius_messages)
        sos_total = 0
        mobius_deliv = 0
        mobius_sos_deliv = 0
        mobius_exposures = sum(
            1 for exp in self.engine._group_exposure.values() if exp.get("compromised_confidentiality")
        )
        exposed_single_msgs: set[str] = set()
        for cap in self.engine._eavesdrop_captures:
            if cap.get("group_id") is None and cap.get("msg_id"):
                exposed_single_msgs.add(str(cap["msg_id"]))
        mobius_exposures += len(exposed_single_msgs)

        for meta in self._mobius_messages.values():
            is_sos = meta["priority"] == Priority.CRITICAL_SOS.value
            if is_sos:
                sos_total += 1
            if meta["group_id"] is not None:
                ok = meta["group_id"] in reconstructed_gids
            else:
                ok = any(
                    self.engine.packets.get(pid) is not None
                    and self.engine.packets[pid].status == PacketStatus.DELIVERED.value
                    for pid in meta["packet_ids"]
                )
            if ok:
                mobius_deliv += 1
                if is_sos:
                    mobius_sos_deliv += 1

        naive_deliv = sum(1 for r in self._naive_records if r["status"] == "DELIVERED")
        naive_sos_deliv = sum(
            1
            for r in self._naive_records
            if r["status"] == "DELIVERED" and r["priority"] == Priority.CRITICAL_SOS.value
        )
        naive_exposed = sum(1 for r in self._naive_records if r["exposed"])

        mobius_pdr = round(mobius_deliv / total_msgs, 4) if total_msgs else 0.0
        mobius_sos_pdr = round(mobius_sos_deliv / sos_total, 4) if sos_total else 0.0
        naive_pdr = round(naive_deliv / total_msgs, 4) if total_msgs else 0.0
        naive_sos_pdr = round(naive_sos_deliv / sos_total, 4) if sos_total else 0.0

        return {
            "total_messages": total_msgs,
            "mobius_delivered": mobius_deliv,
            "naive_delivered": naive_deliv,
            "mobius_pdr": mobius_pdr,
            "mobius_sos_pdr": mobius_sos_pdr,
            "naive_pdr": naive_pdr,
            "naive_sos_pdr": naive_sos_pdr,
            "pdr_delta": round(mobius_pdr - naive_pdr, 4),
            "sos_delta": round(mobius_sos_pdr - naive_sos_pdr, 4),
            "naive_intercepts_exposed": naive_exposed,
            "mobius_exposures": mobius_exposures,
        }

    # ------------------------------------------------------------------
    # Wrapper Chaos Engine (auto-yields if teammate adds native chaos)
    # ------------------------------------------------------------------
    def _effective_config_locked(self) -> dict[str, Any]:
        cfg = self.engine.config.to_dict()
        if not self._has_native_chaos():
            cfg.update(self._chaos.to_dict())
        return cfg

    def _run_wrapper_chaos_locked(self) -> None:
        if self._has_native_chaos() or not self._chaos.chaos_enabled:
            return
        topo = self.engine.topology

        for nid in sorted(topo.nodes):
            node = topo.nodes[nid]
            if self._chaos.chaos_protect_endpoints and node.role == "endpoint":
                continue
            if node.status == NodeStatus.ONLINE.value and self._chaos.relay_fail_prob > 0.0:
                if self._chaos_rng.random() < self._chaos.relay_fail_prob:
                    node.status = NodeStatus.OFFLINE.value
                    self.engine._emit(
                        "CHAOS_FAILURE",
                        node.id,
                        {"kind": "relay_offline", "role": node.role},
                    )
            elif node.status == NodeStatus.OFFLINE.value and self._chaos.relay_recover_prob > 0.0:
                if self._chaos_rng.random() < self._chaos.relay_recover_prob:
                    node.status = NodeStatus.ONLINE.value
                    self.engine._emit(
                        "CHAOS_RECOVERY",
                        node.id,
                        {"kind": "relay_online", "role": node.role},
                    )

        if self._chaos.link_flap_prob > 0.0:
            for lid in sorted(topo.links):
                link = topo.links[lid]
                if self._chaos_rng.random() < self._chaos.link_flap_prob:
                    prev_up = link.is_up
                    link.is_up = not prev_up
                    if prev_up and not link.is_up:
                        self.engine._link_down_since[link.id] = self.engine.tick
                    elif not prev_up and link.is_up and link.id in self.engine._link_down_since:
                        self.engine._recovery_durations.append(
                            self.engine.tick - self.engine._link_down_since.pop(link.id)
                        )
                    self.engine._emit(
                        "LINK_CHANGED",
                        link.id,
                        {"chaos": True, **link.to_dict()},
                    )

        if self._chaos.spontaneous_tamper_prob > 0.0:
            for pkt_id, from_node, _to_node, _lid, _arr in self.engine._in_flight:
                pkt = self.engine.packets.get(pkt_id)
                if pkt is None or pkt.is_tampered:
                    continue
                if from_node == pkt.src:
                    continue
                if self._chaos_rng.random() < self._chaos.spontaneous_tamper_prob:
                    pkt.payload_hex = self.engine._tamper_payload_hex(pkt.payload_hex)
                    pkt.is_tampered = True
                    self.engine._emit(
                        "CHAOS_FAILURE",
                        from_node,
                        {"kind": "bit_flip", "packet_id": pkt.packet_id},
                    )

    # ------------------------------------------------------------------
    # Public Engine Operations
    # ------------------------------------------------------------------
    def _node_diagnostics_locked(self) -> dict[str, dict[str, Any]]:
        return self._detector.get_all_diagnostics(list(self.engine.topology.nodes.keys()))

    def _augmented_metrics_locked(self) -> dict[str, Any]:
        metrics = self.engine.get_metrics()
        if not self._has_native_baseline():
            metrics["baseline_comparison"] = self._compute_baseline_comparison_locked()
        analytics = self._analytics.compute(
            packets=self.engine.packets,
            recovery_durations=self.engine._recovery_durations,
            group_exposure=self.engine._serialize_group_exposure(),
            baseline_comparison=metrics.get("baseline_comparison"),
        )
        metrics["p50_latency"] = analytics["p50_latency"]
        metrics["p95_latency"] = analytics["p95_latency"]
        metrics["jitter"] = analytics["jitter"]
        metrics["confidentiality_exposure_ratio"] = analytics["confidentiality_exposure_ratio"]
        metrics["tamper_block_rate"] = analytics["tamper_block_rate"]
        metrics["advantage"] = analytics["advantage"]
        return metrics

    def _csv_status_locked(self) -> dict[str, Any]:
        return {
            "active": bool(self._csv_state["active"]),
            "mode": self._csv_state["mode"],
            "filename": self._csv_state["filename"],
            "executed_rows": int(self._csv_state["executed_rows"]),
            "total_rows": int(self._csv_state["total_rows"]),
            "current_tick": int(self.engine.tick),
            "max_tick": int(self._csv_state["max_tick"]),
            "current_phase": str(self._csv_state["current_phase"]),
            "dynamic_links": bool(self._csv_state["dynamic_links"] and self.csv_dynamic_links),
        }

    def _build_snapshot_locked(self, src: str = "R_A", dst: str = "R_CORE") -> dict[str, Any]:
        snap = self.engine.snapshot()
        snap["run_id"] = self.run_id
        snap["config"] = self._effective_config_locked()
        snap["metrics"] = self._augmented_metrics_locked()
        snap["node_diagnostics"] = self._node_diagnostics_locked()
        snap["traffic_enabled"] = self._traffic_enabled
        snap["topology_health"] = self._topology_health_locked(src, dst)
        snap["last_event_id"] = self.engine.events[-1].id if self.engine.events else None
        snap["csv_status"] = self._csv_status_locked()
        return snap

    def snapshot(self, src: str = "R_A", dst: str = "R_CORE") -> dict[str, Any]:
        with self._lock:
            return self._build_snapshot_locked(src, dst)

    def step(self, ticks: int = 1) -> dict[str, Any]:
        with self._lock:
            n_ticks = max(1, min(int(ticks), 20))
            start_evt_idx = len(self.engine.events)
            packet_updates_map: dict[str, dict[str, Any]] = {}
            node_metrics: list[dict[str, Any]] = []

            for _ in range(n_ticks):
                if self._csv_state["active"]:
                    for pkt_d in self._execute_csv_tick_locked(self.engine.tick):
                        packet_updates_map[pkt_d["packet_id"]] = pkt_d
                    self._run_csv_dynamic_links_locked()
                if self._traffic_enabled:
                    for item in self._traffic.next_batch(self.engine.tick):
                        created = self.engine.send_message(
                            src=item["src"],
                            dst=item["dst"],
                            priority=item["priority"],
                            payload=item["payload"],
                            split_mode=bool(item.get("split_mode", False)),
                            k=item.get("k"),
                            n=item.get("n"),
                        )
                        if created:
                            self._record_naive_message_locked(
                                msg_id=created[0]["msg_id"],
                                src=item["src"],
                                dst=item["dst"],
                                priority=item["priority"],
                                packet_ids=[p["packet_id"] for p in created],
                                group_id=created[0].get("group_id"),
                            )
                            for p in created:
                                packet_updates_map[p["packet_id"]] = p
                self._run_wrapper_chaos_locked()
                delta = self.engine.step(1)
                self._update_naive_records_locked()
                for p in delta["packet_updates"]:
                    packet_updates_map[p["packet_id"]] = p
                node_metrics = delta["node_metrics"]
                if (
                    self._csv_state["active"]
                    and self.engine.tick > int(self._csv_state["max_tick"]) + 8
                ):
                    self._csv_state["active"] = False
                    self._csv_state["current_phase"] = "COMPLETE"

            all_events = [e.to_dict() for e in self.engine.events[start_evt_idx:]]
            metrics = self._augmented_metrics_locked()
            packet_updates = list(packet_updates_map.values())
            self._persist_tick_locked(packet_updates, node_metrics, metrics)
            self._notify()

            return {
                "run_id": self.run_id,
                "tick": self.engine.tick,
                "events": all_events,
                "packet_updates": packet_updates,
                "node_metrics": node_metrics,
                "metrics": metrics,
                "node_diagnostics": self._node_diagnostics_locked(),
                "traffic_enabled": self._traffic_enabled,
                "nodes": [n.to_dict() for n in self.engine.topology.nodes.values()],
                "links": [lk.to_dict() for lk in self.engine.topology.links.values()],
                "eavesdrop_captures": list(self.engine._eavesdrop_captures),
                "group_exposure": self.engine._serialize_group_exposure(),
                "separation_warnings": [dict(w) for w in self.engine._separation_warnings],
                "reconstructed_messages": [dict(r) for r in self.engine._reconstructed_messages],
                "topology_health": self._topology_health_locked(),
                "last_event_id": self.engine.events[-1].id if self.engine.events else None,
                "csv_status": self._csv_status_locked(),
            }

    def _reset_engine_core_locked(
        self,
        scenario: str = "baseline",
        seed: int | None = None,
        node_count: int | None = None,
        layout_seed: int | None = None,
    ) -> None:
        eff_seed = int(seed) if seed is not None else int(self.engine.config.seed)
        eff_count = clamp_node_count(node_count if node_count is not None else self.engine.config.node_count)
        eff_layout_seed = int(layout_seed) if layout_seed is not None else int(self.engine.config.layout_seed)
        self._crypto.reset(seed=eff_seed)
        self._shard_codec = ShamirGF256Codec(seed=eff_seed)
        self.engine.shard_codec = self._shard_codec
        self.engine.reset(
            scenario="baseline",
            seed=eff_seed,
            node_count=eff_count,
            layout_seed=eff_layout_seed,
        )
        self._static_paths = _compute_static_shortest_paths(
            list(self.engine.topology.nodes.values()),
            list(self.engine.topology.links.values()),
        )
        self._detector._config = self.engine.config
        self._detector.reset()
        self._traffic.reset(seed=eff_seed)
        self._traffic_enabled = False
        self._analytics.reset()
        self._chaos = ChaosState()
        self._chaos_rng = random.Random(eff_seed + 777)
        self._csv_rng = random.Random(eff_seed + 31337)
        self._csv_pinned_links.clear()
        self._naive_records.clear()
        self._mobius_messages.clear()
        if scenario != "baseline":
            self.engine.apply_scenario(scenario)
        self.init_run_record()

    def reset(
        self,
        scenario: str = "baseline",
        seed: int | None = None,
        node_count: int | None = None,
        layout_seed: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._csv_state = self._empty_csv_state()
            self._reset_engine_core_locked(
                scenario=scenario,
                seed=seed,
                node_count=node_count,
                layout_seed=layout_seed,
            )
            self._notify()
            return self._build_snapshot_locked()

    def set_node_count(
        self,
        node_count: int | None = None,
        layout_seed: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            eff_count = clamp_node_count(node_count if node_count is not None else self.engine.config.node_count)
            eff_layout_seed = int(layout_seed) if layout_seed is not None else int(self.engine.config.layout_seed)
            self._csv_state = self._empty_csv_state()
            self._reset_engine_core_locked(
                scenario="baseline",
                node_count=eff_count,
                layout_seed=eff_layout_seed,
            )
            self._notify()
            return self._build_snapshot_locked()

    def _send_message_locked(
        self,
        src: str,
        dst: str,
        priority: str = Priority.STATUS.value,
        payload: str = "MOBIUS-PING",
        split_mode: bool = False,
        k: int | None = None,
        n: int | None = None,
        ttl: int | None = None,
        via_node: str | None = None,
        burst: int = 1,
    ) -> tuple[list[dict[str, Any]], str | None]:
        burst_count = max(1, min(int(burst), 20))
        via = via_node if via_node and via_node not in ("", "none", src, dst) else None
        note: str | None = None
        all_created: list[dict[str, Any]] = []

        for idx in range(burst_count):
            msg_payload = f"{payload} #{idx + 1}" if burst_count > 1 else payload
            if self._send_accepts_via_node():
                created = self.engine.send_message(
                    src=src,
                    dst=dst,
                    priority=priority,
                    payload=msg_payload,
                    split_mode=split_mode,
                    k=k,
                    n=n,
                    ttl=ttl,
                    via_node=via,  # type: ignore[call-arg]
                )
            else:
                created = self.engine.send_message(
                    src=src,
                    dst=dst,
                    priority=priority,
                    payload=msg_payload,
                    split_mode=split_mode,
                    k=k,
                    n=n,
                    ttl=ttl,
                )
                if via is not None:
                    if via not in self.engine.topology.nodes:
                        raise KeyError(f"Unknown via_node: {via}")
                    p1 = self.engine.router.compute_path(
                        self.engine.topology, self.engine.config, src, via
                    )
                    p2 = self.engine.router.compute_path(
                        self.engine.topology, self.engine.config, via, dst
                    )
                    if p1 is not None and p2 is not None:
                        stitched = p1[:-1] + p2
                        if len(stitched) == len(set(stitched)):
                            for pkt_d in created:
                                self.engine._planned_paths[pkt_d["packet_id"]] = list(stitched)
                            note = f"Waypoint forced via {via}: {' -> '.join(stitched)}"
                            if split_mode and created and created[0].get("group_id"):
                                gid = created[0]["group_id"]
                                for pkt_d in created:
                                    self.engine.router.record_shard_route(
                                        gid,
                                        int(pkt_d["shard_index"] or 0),
                                        src,
                                        dst,
                                        stitched,
                                    )
                                self.engine._record_separation_if_needed(
                                    gid, int(k or self.engine.config.default_k)
                                )
                        else:
                            note = f"Waypoint {via} would create a cycle; routed directly."
                    else:
                        note = f"No reachable path via {via}; routed directly."

            all_created.extend(created)
            if created:
                self._record_naive_message_locked(
                    msg_id=created[0]["msg_id"],
                    src=src,
                    dst=dst,
                    priority=priority,
                    packet_ids=[p["packet_id"] for p in created],
                    group_id=created[0].get("group_id"),
                )

        return all_created, note

    def send_message(
        self,
        src: str,
        dst: str,
        priority: str = Priority.STATUS.value,
        payload: str = "MOBIUS-PING",
        split_mode: bool = False,
        k: int | None = None,
        n: int | None = None,
        ttl: int | None = None,
        via_node: str | None = None,
        burst: int = 1,
    ) -> dict[str, Any]:
        with self._lock:
            all_created, note = self._send_message_locked(
                src=src,
                dst=dst,
                priority=priority,
                payload=payload,
                split_mode=split_mode,
                k=k,
                n=n,
                ttl=ttl,
                via_node=via_node,
                burst=burst,
            )
            self._commit_events_and_packets_locked(all_created)
            self._notify()

            return {
                "run_id": self.run_id,
                "packets": all_created,
                "note": note,
                "topology_health": self._topology_health_locked(src, dst),
                "metrics": self._augmented_metrics_locked(),
                "separation_warnings": [dict(w) for w in self.engine._separation_warnings],
            }

    def toggle_link(
        self,
        link_id: str,
        is_up: bool | None = None,
        eavesdropped: bool | None = None,
        loss_prob: float | None = None,
        bandwidth_per_tick: int | None = None,
        latency_ticks: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            link = self.engine.toggle_link(
                link_id=link_id,
                is_up=is_up,
                eavesdropped=eavesdropped,
                loss_prob=loss_prob,
                bandwidth_per_tick=bandwidth_per_tick,
                latency_ticks=latency_ticks,
            )
            self._commit_events_and_packets_locked()
            self._notify()
            return {"link": link, "topology_health": self._topology_health_locked()}

    def set_node_status(
        self,
        node_id: str,
        status: str,
        tamper_rate: float | None = None,
        drop_rate: float | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            node = self.engine.set_node_status(
                node_id=node_id,
                status=status,
                tamper_rate=tamper_rate,
                drop_rate=drop_rate,
            )
            self._commit_events_and_packets_locked()
            self._notify()
            return {"node": node, "topology_health": self._topology_health_locked()}

    def arm_one_shot_tamper(self, node_id: str) -> dict[str, Any]:
        with self._lock:
            self.engine.arm_one_shot_tamper(node_id)
            self.engine._emit("NODE_STATUS_CHANGED", node_id, {"armed_one_shot_tamper": True})
            self._commit_events_and_packets_locked()
            self._notify()
            return {"node_id": node_id, "armed": True}

    def inject_replay(self, packet_id: str | None = None, via_node: str | None = None) -> dict[str, Any]:
        with self._lock:
            pkt = self.engine.inject_replay_packet(packet_id=packet_id, via_node=via_node)
            self._commit_events_and_packets_locked([pkt])
            self._notify()
            return {"packet": pkt}

    def update_chaos(self, **kwargs: Any) -> dict[str, Any]:
        with self._lock:
            valid = {
                "chaos_enabled",
                "relay_fail_prob",
                "relay_recover_prob",
                "link_flap_prob",
                "spontaneous_tamper_prob",
                "chaos_protect_endpoints",
            }
            updates: dict[str, Any] = {}
            for key, val in kwargs.items():
                if key not in valid:
                    raise ValueError(f"Unknown chaos parameter: {key}")
                if key in ("chaos_enabled", "chaos_protect_endpoints"):
                    updates[key] = bool(val)
                else:
                    num = float(val)
                    if not (0.0 <= num <= 1.0):
                        raise ValueError(f"{key} must be between 0.0 and 1.0")
                    updates[key] = num

            if self._has_native_chaos():
                self.engine.update_config(**updates)
            else:
                for k, v in updates.items():
                    setattr(self._chaos, k, v)
                self.engine._emit("CONFIG_UPDATED", "chaos", updates)

            self._commit_events_and_packets_locked()
            self._notify()
            return {"config": self._effective_config_locked()}

    def update_config(self, **kwargs: Any) -> dict[str, Any]:
        with self._lock:
            chaos_keys = {
                "chaos_enabled",
                "relay_fail_prob",
                "relay_recover_prob",
                "link_flap_prob",
                "spontaneous_tamper_prob",
                "chaos_protect_endpoints",
            }
            native_kwargs = {k: v for k, v in kwargs.items() if k not in chaos_keys}
            chaos_kwargs = {k: v for k, v in kwargs.items() if k in chaos_keys}
            if native_kwargs:
                self.engine.update_config(**native_kwargs)
            if chaos_kwargs:
                self.update_chaos(**chaos_kwargs)
            self._commit_events_and_packets_locked()
            self._notify()
            return {"config": self._effective_config_locked()}

    def toggle_traffic(
        self,
        enabled: bool | None = None,
        rate_per_tick: int | None = None,
        sos_split_ratio: float | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if enabled is None:
                self._traffic_enabled = not self._traffic_enabled
            else:
                self._traffic_enabled = bool(enabled)
            if rate_per_tick is not None:
                self._traffic.rate_per_tick = max(0, min(int(rate_per_tick), 10))
            if sos_split_ratio is not None:
                self._traffic.sos_split_ratio = max(0.0, min(1.0, float(sos_split_ratio)))
            self.engine._emit(
                "CONFIG_UPDATED",
                "traffic",
                {
                    "traffic_enabled": self._traffic_enabled,
                    "rate_per_tick": self._traffic.rate_per_tick,
                    "sos_split_ratio": self._traffic.sos_split_ratio,
                },
            )
            self._commit_events_and_packets_locked()
            self._notify()
            return {
                "traffic_enabled": self._traffic_enabled,
                "rate_per_tick": self._traffic.rate_per_tick,
                "sos_split_ratio": self._traffic.sos_split_ratio,
            }

    def apply_scenario(self, name: str) -> dict[str, Any]:
        with self._lock:
            if name == "baseline":
                return self.reset(scenario="baseline")
            snap = self.engine.apply_scenario(name)
            snap["run_id"] = self.run_id
            snap["config"] = self._effective_config_locked()
            snap["metrics"] = self._augmented_metrics_locked()
            snap["node_diagnostics"] = self._node_diagnostics_locked()
            snap["traffic_enabled"] = self._traffic_enabled
            snap["topology_health"] = self._topology_health_locked()
            snap["last_event_id"] = self.engine.events[-1].id if self.engine.events else None
            self._commit_events_and_packets_locked(snap.get("recent_packets"))
            self._notify()
            return snap

    def get_events_since(
        self,
        after_id: str | None = None,
        limit: int = 200,
        category: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            cap = max(1, min(int(limit), 500))
            if self._has_native_events_cursor():
                raw = list(self.engine.get_events_since(after_id=after_id, limit=cap))  # type: ignore[attr-defined]
            else:
                all_evts = self.engine.events
                start_idx = 0
                if after_id:
                    found = False
                    for idx, evt in enumerate(all_evts):
                        if evt.id == after_id:
                            start_idx = idx + 1
                            found = True
                            break
                    if not found:
                        start_idx = max(0, len(all_evts) - cap)
                else:
                    start_idx = max(0, len(all_evts) - cap)
                raw = [e.to_dict() for e in all_evts[start_idx : start_idx + cap]]

            cat_upper = category.upper() if category and category.upper() != "ALL" else None
            out: list[dict[str, Any]] = []
            for evt in raw:
                cat = EVENT_CATEGORY_MAP.get(evt["type"], "ROUTE")
                if cat_upper and cat != cat_upper:
                    continue
                enriched = dict(evt)
                enriched["category"] = cat
                out.append(enriched)
            return out

    def get_audit(self, group_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            audit = self.engine.get_audit(group_id=group_id)
            audit["codec_mode"] = getattr(self.engine.shard_codec, "codec_mode", "real")
            return audit

    def get_state_version(self) -> tuple[int, int]:
        with self._lock:
            return self.run_id, self.version

    # ------------------------------------------------------------------
    # Dynamic Per-Tick Link Mutation & CSV Simulation Engine
    # ------------------------------------------------------------------
    @staticmethod
    def _csv_bool(val: Any, default: bool | None = None) -> bool | None:
        if val is None:
            return default
        s = str(val).strip().lower()
        if s == "":
            return default
        if s in ("true", "1", "yes", "y", "on"):
            return True
        if s in ("false", "0", "no", "n", "off"):
            return False
        return default

    @staticmethod
    def _csv_int(val: Any, default: int | None = None) -> int | None:
        if val is None or str(val).strip() == "":
            return default
        return int(float(str(val).strip()))

    @staticmethod
    def _csv_float(val: Any, default: float | None = None) -> float | None:
        if val is None or str(val).strip() == "":
            return default
        return float(str(val).strip())

    @staticmethod
    def _csv_json(val: Any) -> dict[str, Any]:
        if val is None or str(val).strip() == "":
            return {}
        parsed = json.loads(str(val).strip())
        return parsed if isinstance(parsed, dict) else {}

    def _run_csv_dynamic_links_locked(self) -> None:
        if not (self.csv_dynamic_links and self._csv_state.get("dynamic_links")):
            return
        link_ids = sorted(self.engine.topology.links.keys())
        if not link_ids:
            return
        frac = self._csv_rng.uniform(0.15, 0.25)
        count = max(1, round(len(link_ids) * frac))
        chosen = self._csv_rng.sample(link_ids, min(count, len(link_ids)))
        tick = self.engine.tick

        for lid in chosen:
            link = self.engine.topology.links[lid]
            old_up = link.is_up
            old_loss = link.loss_prob
            old_lat = link.latency_ticks
            old_bw = link.bandwidth_per_tick

            if link.loss_prob > 0.25 and self._csv_rng.random() < 0.22:
                link.loss_prob = 0.0
            else:
                delta = self._csv_rng.uniform(-0.08, 0.10)
                link.loss_prob = round(min(0.45, max(0.0, link.loss_prob + delta)), 2)

            link.latency_ticks = max(1, min(4, link.latency_ticks + self._csv_rng.choice([-1, 0, 1])))
            link.bandwidth_per_tick = max(1, min(4, link.bandwidth_per_tick + self._csv_rng.choice([-1, 0, 1])))

            pinned_tick = self._csv_pinned_links.get(lid, -999)
            if tick - pinned_tick > 3 and self._csv_rng.random() < 0.03:
                link.is_up = not old_up
                if old_up and not link.is_up:
                    self.engine._link_down_since[lid] = tick
                elif not old_up and link.is_up and lid in self.engine._link_down_since:
                    self.engine._recovery_durations.append(
                        tick - self.engine._link_down_since.pop(lid)
                    )

            if (
                link.is_up != old_up
                or abs(link.loss_prob - old_loss) >= 0.05
                or link.latency_ticks != old_lat
                or link.bandwidth_per_tick != old_bw
            ):
                self.engine._emit(
                    "LINK_CHANGED",
                    lid,
                    {"csv_dynamic": True, **link.to_dict()},
                )

    def _apply_chaos_dict_locked(self, params: dict[str, Any]) -> None:
        valid = {
            "chaos_enabled",
            "relay_fail_prob",
            "relay_recover_prob",
            "link_flap_prob",
            "spontaneous_tamper_prob",
            "chaos_protect_endpoints",
        }
        updates: dict[str, Any] = {}
        for k, v in params.items():
            if k not in valid:
                continue
            if k in ("chaos_enabled", "chaos_protect_endpoints"):
                updates[k] = bool(v)
            else:
                updates[k] = max(0.0, min(1.0, float(v)))
        if not updates:
            return
        if self._has_native_chaos():
            self.engine.update_config(**updates)
        else:
            for k, v in updates.items():
                setattr(self._chaos, k, v)
            self.engine._emit("CONFIG_UPDATED", "chaos", updates)

    def _execute_csv_row_locked(self, row: dict[str, str]) -> list[dict[str, Any]]:
        action = str(row.get("action", "")).strip().upper()
        phase = str(row.get("phase", "")).strip()
        if phase:
            self._csv_state["current_phase"] = phase
        params = self._csv_json(row.get("params_json"))
        created_pkts: list[dict[str, Any]] = []

        if action == "RESET":
            scen = str(params.get("scenario") or row.get("target_id") or "baseline").strip() or "baseline"
            seed = self._csv_int(params.get("seed"))
            self._reset_engine_core_locked(scenario=scen, seed=seed)
        elif action == "SEND":
            src = str(row.get("src") or "R_A").strip() or "R_A"
            dst = str(row.get("dst") or "R_CORE").strip() or "R_CORE"
            via = str(row.get("via_node") or "").strip() or None
            priority = str(row.get("priority") or Priority.STATUS.value).strip() or Priority.STATUS.value
            payload = str(row.get("payload") or "MOBIUS-SIGNAL")
            split_mode = bool(self._csv_bool(row.get("split_mode"), False))
            k = self._csv_int(row.get("k"))
            n = self._csv_int(row.get("n"))
            ttl = self._csv_int(row.get("ttl"))
            burst = self._csv_int(row.get("burst"), 1) or 1
            created_pkts, _ = self._send_message_locked(
                src=src,
                dst=dst,
                priority=priority,
                payload=payload,
                split_mode=split_mode,
                k=k,
                n=n,
                ttl=ttl,
                via_node=via,
                burst=burst,
            )
        elif action == "LINK_FAULT":
            lid = str(row.get("target_id") or "").strip()
            if lid and lid in self.engine.topology.links:
                is_up = self._csv_bool(row.get("is_up"))
                eavesdropped = self._csv_bool(row.get("eavesdropped"))
                loss_prob = self._csv_float(row.get("loss_prob"))
                bw = self._csv_int(row.get("bandwidth"))
                lat = self._csv_int(params.get("latency_ticks"))
                self.engine.toggle_link(
                    link_id=lid,
                    is_up=is_up,
                    eavesdropped=eavesdropped,
                    loss_prob=loss_prob,
                    bandwidth_per_tick=bw,
                    latency_ticks=lat,
                )
                if is_up is not None:
                    self._csv_pinned_links[lid] = self.engine.tick
        elif action == "NODE_FAULT":
            nid = str(row.get("target_id") or "").strip()
            if nid and nid in self.engine.topology.nodes:
                status = str(row.get("status") or NodeStatus.OFFLINE.value).strip()
                tamper_rate = self._csv_float(row.get("tamper_rate"))
                drop_rate = self._csv_float(row.get("drop_rate"))
                self.engine.set_node_status(
                    node_id=nid,
                    status=status,
                    tamper_rate=tamper_rate,
                    drop_rate=drop_rate,
                )
        elif action == "TAMPER_ONCE":
            nid = str(row.get("target_id") or row.get("via_node") or "").strip()
            if nid and nid in self.engine.topology.nodes:
                self.engine.arm_one_shot_tamper(nid)
                self.engine._emit("NODE_STATUS_CHANGED", nid, {"armed_one_shot_tamper": True})
        elif action == "REPLAY":
            pkt_id = str(row.get("target_id") or "").strip() or None
            via = str(row.get("via_node") or "").strip() or None
            if pkt_id is not None and pkt_id not in self.engine.packets:
                pkt_id = None
            if self.engine.packets:
                pkt = self.engine.inject_replay_packet(packet_id=pkt_id, via_node=via)
                created_pkts.append(pkt)
        elif action == "CHAOS":
            chaos_params = dict(params)
            if "chaos_enabled" not in chaos_params and row.get("is_up") not in (None, ""):
                chaos_params["chaos_enabled"] = bool(self._csv_bool(row.get("is_up"), True))
            if "link_flap_prob" not in chaos_params and row.get("loss_prob") not in (None, ""):
                chaos_params["link_flap_prob"] = self._csv_float(row.get("loss_prob"), 0.0)
            self._apply_chaos_dict_locked(chaos_params)
        elif action == "CONFIG":
            cfg_updates = dict(params)
            if row.get("ttl") not in (None, "") and "default_ttl" not in cfg_updates:
                cfg_updates["default_ttl"] = self._csv_int(row.get("ttl"))
            if row.get("bandwidth") not in (None, "") and "bandwidth_scaling" not in cfg_updates:
                cfg_updates["bandwidth_scaling"] = self._csv_float(row.get("bandwidth"))
            if cfg_updates:
                valid_cfg = {f.name for f in self.engine.config.__dataclass_fields__.values()}
                native = {k: v for k, v in cfg_updates.items() if k in valid_cfg}
                if native:
                    self.engine.update_config(**native)
        elif action == "SCENARIO":
            scen_name = str(params.get("name") or row.get("target_id") or "").strip()
            if scen_name:
                if scen_name == "baseline":
                    self._reset_engine_core_locked(scenario="baseline")
                else:
                    self.engine.apply_scenario(scen_name)
        else:
            raise ValueError(f"Unsupported CSV action: {action}")

        self._csv_state["executed_rows"] += 1
        return created_pkts

    def _execute_csv_tick_locked(self, tick: int) -> list[dict[str, Any]]:
        rows = self._csv_state["rows_by_tick"].pop(tick, [])
        created: list[dict[str, Any]] = []
        for row in rows:
            created.extend(self._execute_csv_row_locked(row))
        return created

    def import_csv(
        self,
        csv_text: str,
        mode: str = "replay",
        dynamic_links: bool = True,
        filename: str = "simulation.csv",
    ) -> dict[str, Any]:
        with self._lock:
            mode_clean = str(mode or "replay").strip().lower()
            if mode_clean not in ("replay", "batch"):
                raise ValueError(f"Invalid CSV mode: {mode}")

            reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff")))
            if not reader.fieldnames or "tick" not in reader.fieldnames or "action" not in reader.fieldnames:
                raise ValueError("CSV must contain header columns including 'tick' and 'action'")

            rows_by_tick: dict[int, list[dict[str, str]]] = {}
            total_rows = 0
            max_tick = 0
            for raw in reader:
                if not any(str(v or "").strip() for v in raw.values()):
                    continue
                t = int(float(str(raw["tick"]).strip()))
                rows_by_tick.setdefault(t, []).append(raw)
                total_rows += 1
                if t > max_tick:
                    max_tick = t

            if total_rows == 0:
                raise ValueError("CSV contains no executable rows")

            self.csv_dynamic_links = bool(dynamic_links)
            self._reset_engine_core_locked(scenario="baseline")
            self._csv_state = {
                "active": True,
                "mode": mode_clean,
                "filename": str(filename or "simulation.csv"),
                "executed_rows": 0,
                "total_rows": total_rows,
                "max_tick": max_tick,
                "current_phase": "INIT",
                "dynamic_links": bool(dynamic_links),
                "rows_by_tick": rows_by_tick,
            }

            tick0_pkts = self._execute_csv_tick_locked(0)

            if mode_clean == "batch":
                target_end = max_tick + 5
                pending_pkts = list(tick0_pkts)
                while self.engine.tick <= target_end:
                    step_pkts = pending_pkts + self._execute_csv_tick_locked(self.engine.tick)
                    pending_pkts = []
                    self._run_csv_dynamic_links_locked()
                    self._run_wrapper_chaos_locked()
                    delta = self.engine.step(1)
                    self._update_naive_records_locked()

                    pkt_map: dict[str, dict[str, Any]] = {
                        p["packet_id"]: p for p in step_pkts
                    }
                    for p in delta["packet_updates"]:
                        pkt_map[p["packet_id"]] = p

                    should_commit = (
                        self.engine.tick % 25 == 0 or self.engine.tick > target_end
                    )
                    self._persist_tick_locked(
                        list(pkt_map.values()),
                        delta["node_metrics"],
                        self._augmented_metrics_locked(),
                        commit=should_commit,
                    )

                self._csv_state["active"] = False
                self._csv_state["current_phase"] = "COMPLETE"
                self._notify()
            else:
                self._commit_events_and_packets_locked(tick0_pkts)
                self._notify()

            snap = self._build_snapshot_locked()
            return {
                "ok": True,
                "mode": mode_clean,
                "total_rows": total_rows,
                "max_tick": max_tick,
                "current_phase": self._csv_state["current_phase"],
                "snapshot": snap,
                "csv_status": self._csv_status_locked(),
            }

    def get_csv_status(self) -> dict[str, Any]:
        with self._lock:
            return self._csv_status_locked()

    def stop_csv(self) -> dict[str, Any]:
        with self._lock:
            self.csv_dynamic_links = False
            self._csv_state["active"] = False
            self._csv_state["dynamic_links"] = False
            self._csv_state["rows_by_tick"] = {}
            self._csv_state["current_phase"] = "STOPPED"
            self._notify()
            return self._csv_status_locked()
