from __future__ import annotations

import random
import threading
from collections import deque
from dataclasses import fields
from typing import Any, Callable

from config import SimConfig, build_topology, clamp_node_count
from models import (
    EventLog,
    Link,
    Node,
    NodeStatus,
    Packet,
    PacketStatus,
    Priority,
)
from network.adapters import (
    DefaultHmacCrypto,
    KpiAggregator,
    RollingTrustDetector,
    StubShardCodec,
)
from network.dtn_node import DTNQueue, ReassemblyBuffer
from network.interfaces import CryptoAdapter, DetectorAdapter, ShardCodec
from network.router import Router
from network.topology import Topology


def try_load_external_sharder() -> ShardCodec | None:
    """Attempt to load Teammate 2's real sharder if present; return None otherwise."""
    try:
        import security.sharding as ext  # type: ignore[import-not-found]
    except Exception:
        return None
    for attr in ("create_shard_codec", "ShamirShardCodec", "ShardCodecImpl"):
        candidate = getattr(ext, attr, None)
        if candidate is None:
            continue
        try:
            instance = candidate() if callable(candidate) else candidate
            if isinstance(instance, ShardCodec):
                return instance
        except Exception:
            continue
    return None


class MeshEngine:
    """Thread-safe discrete-tick simulation engine for the Mobius zero-trust DTN mesh."""

    def __init__(
        self,
        config: SimConfig | None = None,
        crypto: CryptoAdapter | None = None,
        shard_codec: ShardCodec | None = None,
        detector: DetectorAdapter | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.config = config or SimConfig()
        self.crypto: CryptoAdapter = crypto or DefaultHmacCrypto(seed=self.config.seed)
        self.shard_codec: ShardCodec = shard_codec or try_load_external_sharder() or StubShardCodec()
        self.detector: DetectorAdapter = detector or RollingTrustDetector(self.config)
        self._custom_scenarios: dict[str, Callable[[MeshEngine], None]] = {}
        self._init_state("baseline", self.config.seed)

    def _init_state(self, scenario: str, seed: int) -> None:
        self.tick: int = 0
        self.scenario: str = scenario
        self._rng = random.Random(seed)
        self._seq: dict[str, int] = {"pkt": 0, "msg": 0, "grp": 0, "evt": 0}

        self.topology = Topology()
        self.router = Router()
        self.queues: dict[str, DTNQueue] = {}
        self._reassembly: dict[str, ReassemblyBuffer] = {}

        topo_nodes, topo_links = build_topology(
            node_count=self.config.node_count,
            layout_seed=self.config.layout_seed,
        )

        for nd in topo_nodes:
            node = Node(
                id=nd["id"],
                label=nd["label"],
                role=nd["role"],
                x=nd["x"],
                y=nd["y"],
            )
            self.topology.add_node(node)
            self.queues[node.id] = DTNQueue()
            self._reassembly[node.id] = ReassemblyBuffer()

        for lk in topo_links:
            link = Link(
                id=lk["id"],
                u=lk["u"],
                v=lk["v"],
                is_up=lk.get("is_up", True),
                latency_ticks=lk.get("latency_ticks", 1),
                bandwidth_per_tick=lk.get("bandwidth_per_tick", 2),
                loss_prob=lk.get("loss_prob", 0.0),
                eavesdropped=lk.get("eavesdropped", False),
            )
            self.topology.add_link(link)

        self.packets: dict[str, Packet] = {}
        self.events: list[EventLog] = []
        self._in_flight: list[tuple[str, str, str, str, int]] = []
        self._planned_paths: dict[str, list[str]] = {}
        self._hop_seen_nonces: dict[str, set[tuple[str, str]]] = {}
        self._armed_tamper_nodes: set[str] = set()
        self._eavesdrop_captures: deque[dict[str, Any]] = deque(maxlen=200)
        self._group_exposure: dict[str, dict[str, Any]] = {}
        self._separation_warnings: list[dict[str, Any]] = []
        self._warned_separation: dict[tuple[str, str], int] = {}
        self._reconstructed_messages: list[dict[str, Any]] = []
        self._link_down_since: dict[str, int] = {}
        self._recovery_durations: list[int] = []

        self.crypto.reset()
        self.detector.reset()

    def _next_id(self, prefix: str) -> str:
        self._seq[prefix] += 1
        return f"{prefix}-{self._seq[prefix]:06d}"

    def _next_nonce(self) -> str:
        return f"{self._rng.getrandbits(64):016x}"

    def _emit(self, event_type: str, target_id: str, detail: dict[str, Any]) -> EventLog:
        evt = EventLog(
            id=self._next_id("evt"),
            tick=self.tick,
            type=event_type,
            target_id=target_id,
            detail=detail,
        )
        self.events.append(evt)
        return evt

    @staticmethod
    def _tamper_payload_hex(payload_hex: str) -> str:
        if not payload_hex:
            return "ff"
        raw = bytearray.fromhex(payload_hex)
        raw[-1] ^= 0xFF
        return raw.hex()

    def _sync_queue_depths(self) -> None:
        for node_id, node in self.topology.nodes.items():
            q = self.queues.get(node_id)
            if q is not None:
                node.queue_depths = q.queue_depths()

    def _enqueue_at_node(
        self,
        node_id: str,
        packet: Packet,
        changed_packet_ids: set[str] | None = None,
    ) -> None:
        accepted, evicted = self.queues[node_id].enqueue(
            packet, self.config.max_queue_depth, self.config.drop_policy
        )
        if evicted is not None:
            evicted.status = PacketStatus.DROPPED.value
            evicted.drop_reason = "queue_evicted"
            self._emit(
                "PACKET_DROPPED",
                node_id,
                {"packet_id": evicted.packet_id, "reason": "queue_evicted"},
            )
            if changed_packet_ids is not None:
                changed_packet_ids.add(evicted.packet_id)
        if accepted:
            packet.status = PacketStatus.QUEUED.value
            self._emit(
                "PACKET_QUEUED",
                node_id,
                {"packet_id": packet.packet_id, "priority": packet.priority},
            )
        else:
            packet.status = PacketStatus.DROPPED.value
            packet.drop_reason = "queue_full"
            self._emit(
                "PACKET_DROPPED",
                node_id,
                {"packet_id": packet.packet_id, "reason": "queue_full"},
            )
        if changed_packet_ids is not None:
            changed_packet_ids.add(packet.packet_id)

    def _record_separation_if_needed(self, group_id: str, threshold: int) -> None:
        warning = self.router.audit_separation(group_id, threshold)
        if warning is None:
            return
        key = (warning["group_id"], warning["relay_id"])
        prev_count = self._warned_separation.get(key, 0)
        if warning["shard_count"] > prev_count:
            self._warned_separation[key] = warning["shard_count"]
            self._separation_warnings = [
                w
                for w in self._separation_warnings
                if (w["group_id"], w["relay_id"]) != key
            ]
            self._separation_warnings.append(warning)
            self._emit("DEGRADED_SEPARATION", warning["relay_id"], dict(warning))

    def send_message(
        self,
        src: str,
        dst: str,
        priority: str = Priority.STATUS.value,
        payload: str | bytes = "ping",
        split_mode: bool = False,
        k: int | None = None,
        n: int | None = None,
        ttl: int | None = None,
    ) -> list[dict[str, Any]]:
        with self._lock:
            if src not in self.topology.nodes:
                raise KeyError(f"Unknown src node: {src}")
            if dst not in self.topology.nodes:
                raise KeyError(f"Unknown dst node: {dst}")
            valid_priorities = {p.value for p in Priority}
            if priority not in valid_priorities:
                raise ValueError(f"Invalid priority: {priority}")

            eff_ttl = int(ttl) if ttl is not None else self.config.default_ttl
            if eff_ttl < 1:
                raise ValueError(f"ttl must be >= 1, got {eff_ttl}")
            expires_tick = self.tick + eff_ttl
            msg_id = self._next_id("msg")
            data = payload if isinstance(payload, bytes) else str(payload).encode("utf-8")

            created: list[Packet] = []

            if split_mode and self.config.allow_split_mode:
                eff_k = int(k) if k is not None else self.config.default_k
                eff_n = int(n) if n is not None else self.config.default_n
                group_id = self._next_id("grp")
                shards = self.shard_codec.split(data, eff_k, eff_n)
                codec_mode = getattr(self.shard_codec, "codec_mode", "stub")

                for idx, shard_bytes in enumerate(shards):
                    payload_hex = shard_bytes.hex()
                    nonce = self._next_nonce()
                    sig = self.crypto.sign(
                        src, msg_id, payload_hex, nonce, group_id, idx, eff_k, eff_n
                    )
                    pkt = Packet(
                        packet_id=self._next_id("pkt"),
                        msg_id=msg_id,
                        src=src,
                        dst=dst,
                        priority=priority,
                        payload_hex=payload_hex,
                        created_tick=self.tick,
                        delivered_tick=None,
                        expires_tick=expires_tick,
                        ttl=eff_ttl,
                        nonce=nonce,
                        signature=sig,
                        route_history=[src],
                        status=PacketStatus.QUEUED.value,
                        is_tampered=False,
                        group_id=group_id,
                        shard_index=idx,
                        threshold=eff_k,
                        total_shards=eff_n,
                        codec_mode=codec_mode,
                    )
                    path = self.router.compute_path(
                        self.topology,
                        self.config,
                        src,
                        dst,
                        group_id=group_id,
                        penalized_relays=self.router.get_group_relays(group_id),
                    )
                    if path is not None:
                        self._planned_paths[pkt.packet_id] = path
                        self.router.record_shard_route(group_id, idx, src, dst, path)
                    created.append(pkt)

                self._record_separation_if_needed(group_id, eff_k)
            else:
                payload_hex = data.hex()
                nonce = self._next_nonce()
                sig = self.crypto.sign(
                    src, msg_id, payload_hex, nonce, None, None, None, None
                )
                pkt = Packet(
                    packet_id=self._next_id("pkt"),
                    msg_id=msg_id,
                    src=src,
                    dst=dst,
                    priority=priority,
                    payload_hex=payload_hex,
                    created_tick=self.tick,
                    delivered_tick=None,
                    expires_tick=expires_tick,
                    ttl=eff_ttl,
                    nonce=nonce,
                    signature=sig,
                    route_history=[src],
                    status=PacketStatus.QUEUED.value,
                    is_tampered=False,
                    group_id=None,
                    shard_index=None,
                    threshold=None,
                    total_shards=None,
                    codec_mode="none",
                )
                created.append(pkt)

            for pkt in created:
                self.packets[pkt.packet_id] = pkt
                self._emit(
                    "PACKET_SENT",
                    src,
                    {
                        "packet_id": pkt.packet_id,
                        "msg_id": pkt.msg_id,
                        "dst": dst,
                        "priority": priority,
                        "group_id": pkt.group_id,
                        "shard_index": pkt.shard_index,
                    },
                )
                self._enqueue_at_node(src, pkt)

            self._sync_queue_depths()
            return [p.to_dict() for p in created]

    def _select_next_hop(self, u: str, pkt: Packet) -> str | None:
        planned = self._planned_paths.get(pkt.packet_id)
        if planned is not None and u in planned:
            idx = planned.index(u)
            if idx + 1 < len(planned):
                nxt = planned[idx + 1]
                link = self.topology.get_link(u, nxt)
                nxt_node = self.topology.nodes.get(nxt)
                if (
                    link is not None
                    and link.is_up
                    and nxt_node is not None
                    and (nxt == pkt.dst or nxt_node.status not in (NodeStatus.OFFLINE.value, NodeStatus.QUARANTINED.value))
                ):
                    return nxt

        penalized = self.router.get_group_relays(pkt.group_id) if pkt.group_id else None
        fresh = self.router.compute_path(
            self.topology,
            self.config,
            u,
            pkt.dst,
            group_id=pkt.group_id,
            penalized_relays=penalized,
        )
        if fresh is not None and len(fresh) >= 2:
            self._planned_paths[pkt.packet_id] = fresh
            return fresh[1]
        return None

    def _step_one_tick(self, changed_packet_ids: set[str]) -> None:
        self.tick += 1

        # 1. Arrive in-flight envelopes
        arrived: list[tuple[str, str, str, str, int]] = []
        still_flying: list[tuple[str, str, str, str, int]] = []
        for env in self._in_flight:
            if env[4] <= self.tick:
                arrived.append(env)
            else:
                still_flying.append(env)
        self._in_flight = still_flying

        for packet_id, from_node, to_node, link_id, _ in arrived:
            pkt = self.packets[packet_id]
            link = self.topology.links.get(link_id)
            dst_node = self.topology.nodes[to_node]
            src_hop_node = self.topology.nodes[from_node]

            if (
                link is None
                or not link.is_up
                or dst_node.status in (NodeStatus.OFFLINE.value, NodeStatus.QUARANTINED.value)
            ):
                if (
                    pkt.priority == Priority.CRITICAL_SOS.value
                    and self.config.custody_retry_sos
                    and pkt.retries < self.config.max_sos_retries
                    and src_hop_node.status in (NodeStatus.ONLINE.value, NodeStatus.COMPROMISED.value)
                ):
                    pkt.retries += 1
                    self._enqueue_at_node(from_node, pkt, changed_packet_ids)
                else:
                    pkt.status = PacketStatus.DROPPED.value
                    pkt.drop_reason = "link_down_in_flight"
                    self._emit(
                        "PACKET_DROPPED",
                        to_node,
                        {"packet_id": packet_id, "reason": "link_down_in_flight"},
                    )
                    changed_packet_ids.add(packet_id)
                continue

            if not pkt.route_history or pkt.route_history[-1] != to_node:
                pkt.route_history.append(to_node)
            pkt.ttl = max(0, pkt.expires_tick - self.tick)

            # Honest verification at receiving node
            if to_node != from_node:
                if not self.crypto.verify(pkt):
                    pkt.status = PacketStatus.TAMPERED.value
                    pkt.drop_reason = "tamper_detected"
                    self._emit(
                        "TAMPER_DETECTED",
                        from_node,
                        {
                            "packet_id": packet_id,
                            "detected_at": to_node,
                            "suspected_node": from_node,
                        },
                    )
                    if from_node != pkt.src:
                        self.detector.record_outcome(from_node, "tamper")
                    changed_packet_ids.add(packet_id)
                    continue

                hop_seen = self._hop_seen_nonces.setdefault(to_node, set())
                nonce_key = (pkt.src, pkt.nonce)
                is_replay = nonce_key in hop_seen
                if not is_replay and to_node == pkt.dst:
                    if not self.crypto.check_and_record_nonce(pkt.src, pkt.nonce):
                        is_replay = True
                if is_replay:
                    pkt.status = PacketStatus.REPLAY_BLOCKED.value
                    pkt.drop_reason = "replay_detected"
                    self._emit(
                        "REPLAY_BLOCKED",
                        from_node,
                        {
                            "packet_id": packet_id,
                            "detected_at": to_node,
                            "suspected_node": from_node,
                        },
                    )
                    if from_node != pkt.src:
                        self.detector.record_outcome(from_node, "replay")
                    changed_packet_ids.add(packet_id)
                    continue
                hop_seen.add(nonce_key)

            if to_node == pkt.dst:
                pkt.status = PacketStatus.DELIVERED.value
                pkt.delivered_tick = self.tick
                self._emit(
                    "PACKET_DELIVERED",
                    to_node,
                    {
                        "packet_id": packet_id,
                        "msg_id": pkt.msg_id,
                        "latency": self.tick - pkt.created_tick,
                    },
                )
                if from_node != pkt.src:
                    self.detector.record_outcome(from_node, "ok")

                if pkt.group_id is not None:
                    buf = self._reassembly[pkt.dst]
                    ready = buf.add_shard(pkt, self.tick)
                    if ready is not None:
                        try:
                            data = self.shard_codec.reconstruct(ready["shards"], ready["threshold"])
                        except ValueError as exc:
                            pkt.status = PacketStatus.TAMPERED.value
                            pkt.drop_reason = "shard_integrity_failed"
                            self._emit(
                                "TAMPER_DETECTED",
                                from_node,
                                {
                                    "packet_id": packet_id,
                                    "group_id": pkt.group_id,
                                    "reason": str(exc),
                                },
                            )
                            changed_packet_ids.add(packet_id)
                            continue
                        buf.mark_reconstructed(pkt.group_id)
                        text = data.decode("utf-8", errors="replace")
                        rec = {
                            "group_id": pkt.group_id,
                            "msg_id": pkt.msg_id,
                            "src": pkt.src,
                            "dst": pkt.dst,
                            "tick": self.tick,
                            "text": text,
                            "payload_hex": data.hex(),
                            "shards_used": sorted(ready["shards"].keys())[: ready["threshold"]],
                            "threshold": ready["threshold"],
                            "total_shards": ready["total_shards"],
                            "codec_mode": ready["codec_mode"],
                        }
                        self._reconstructed_messages.append(rec)
                        self._emit(
                            "MESSAGE_RECONSTRUCTED",
                            pkt.dst,
                            {
                                "group_id": pkt.group_id,
                                "msg_id": pkt.msg_id,
                                "threshold": ready["threshold"],
                                "codec_mode": ready["codec_mode"],
                            },
                        )
                changed_packet_ids.add(packet_id)
            else:
                if from_node != pkt.src:
                    self.detector.record_outcome(from_node, "ok")

                if to_node in self._armed_tamper_nodes:
                    self._armed_tamper_nodes.remove(to_node)
                    pkt.payload_hex = self._tamper_payload_hex(pkt.payload_hex)
                    pkt.is_tampered = True
                elif dst_node.status == NodeStatus.COMPROMISED.value:
                    if dst_node.drop_rate > 0.0 and self._rng.random() < dst_node.drop_rate:
                        pkt.status = PacketStatus.DROPPED.value
                        pkt.drop_reason = "rogue_drop"
                        self._emit(
                            "PACKET_DROPPED",
                            to_node,
                            {"packet_id": packet_id, "reason": "rogue_drop"},
                        )
                        self.detector.record_outcome(to_node, "drop")
                        changed_packet_ids.add(packet_id)
                        continue
                    if dst_node.tamper_rate > 0.0 and self._rng.random() < dst_node.tamper_rate:
                        pkt.payload_hex = self._tamper_payload_hex(pkt.payload_hex)
                        pkt.is_tampered = True

                self._enqueue_at_node(to_node, pkt, changed_packet_ids)

        # 2. TTL expiry across queues & incomplete reassembly buffers
        for node_id, q in self.queues.items():
            for pkt in q.expire_packets(self.tick):
                pkt.status = PacketStatus.EXPIRED.value
                pkt.ttl = 0
                pkt.drop_reason = "ttl_expired"
                self._emit(
                    "PACKET_EXPIRED",
                    node_id,
                    {"packet_id": pkt.packet_id, "msg_id": pkt.msg_id},
                )
                changed_packet_ids.add(pkt.packet_id)

        for buf in self._reassembly.values():
            buf.expire(self.tick)

        # 3. Dequeue & transmit
        link_used: dict[str, int] = {}
        link_status_used: dict[str, int] = {}

        for u in sorted(self.topology.nodes):
            u_node = self.topology.nodes[u]
            if u_node.status in (NodeStatus.OFFLINE.value, NodeStatus.QUARANTINED.value):
                continue

            q = self.queues[u]
            candidates = q.ordered_packets()
            for pkt in candidates:
                pkt.ttl = max(0, pkt.expires_tick - self.tick)
                if self.config.emergency_compact_mode and pkt.priority == Priority.TELEMETRY.value:
                    continue

                v = self._select_next_hop(u, pkt)
                if v is None:
                    continue

                link = self.topology.get_link(u, v)
                v_node = self.topology.nodes.get(v)
                if (
                    link is None
                    or not link.is_up
                    or v_node is None
                    or v_node.status in (NodeStatus.OFFLINE.value, NodeStatus.QUARANTINED.value)
                ):
                    continue

                if (
                    self.config.emergency_compact_mode
                    and pkt.priority == Priority.STATUS.value
                    and link_status_used.get(link.id, 0) >= 1
                ):
                    continue

                if self.config.bandwidth_scaling <= 0.0:
                    eff_bw = 0
                else:
                    eff_bw = max(1, int(round(link.bandwidth_per_tick * self.config.bandwidth_scaling)))

                if link_used.get(link.id, 0) >= eff_bw:
                    continue

                q.remove(pkt.packet_id)
                link_used[link.id] = link_used.get(link.id, 0) + 1
                if pkt.priority == Priority.STATUS.value:
                    link_status_used[link.id] = link_status_used.get(link.id, 0) + 1

                if pkt.group_id is not None and v != pkt.dst:
                    self.router.record_shard_hop(
                        pkt.group_id, pkt.shard_index or 0, v, pkt.src, pkt.dst
                    )
                    self._record_separation_if_needed(
                        pkt.group_id, pkt.threshold or self.config.default_k
                    )

                eff_loss = min(1.0, link.loss_prob * self.config.global_loss_multiplier)
                if eff_loss > 0.0 and self._rng.random() < eff_loss:
                    if (
                        pkt.priority == Priority.CRITICAL_SOS.value
                        and self.config.custody_retry_sos
                        and pkt.retries < self.config.max_sos_retries
                    ):
                        pkt.retries += 1
                        self._enqueue_at_node(u, pkt, changed_packet_ids)
                    else:
                        pkt.status = PacketStatus.DROPPED.value
                        pkt.drop_reason = "link_loss"
                        self._emit(
                            "PACKET_DROPPED",
                            u,
                            {
                                "packet_id": pkt.packet_id,
                                "link_id": link.id,
                                "reason": "link_loss",
                            },
                        )
                        changed_packet_ids.add(pkt.packet_id)
                    continue

                if link.eavesdropped:
                    capture = {
                        "tick": self.tick,
                        "link_id": link.id,
                        "packet_id": pkt.packet_id,
                        "msg_id": pkt.msg_id,
                        "group_id": pkt.group_id,
                        "shard_index": pkt.shard_index,
                        "threshold": pkt.threshold,
                        "total_shards": pkt.total_shards,
                        "payload_hex_preview": pkt.payload_hex[:32],
                    }
                    self._eavesdrop_captures.append(capture)
                    if pkt.group_id is not None:
                        exp = self._group_exposure.setdefault(
                            pkt.group_id,
                            {
                                "group_id": pkt.group_id,
                                "threshold": pkt.threshold or self.config.default_k,
                                "total_shards": pkt.total_shards or self.config.default_n,
                                "captured_shards": set(),
                                "links": set(),
                                "compromised_confidentiality": False,
                            },
                        )
                        if pkt.shard_index is not None:
                            exp["captured_shards"].add(pkt.shard_index)
                        exp["links"].add(link.id)
                        exp["compromised_confidentiality"] = (
                            len(exp["captured_shards"]) >= exp["threshold"]
                        )
                    self._emit(
                        "EAVESDROP_CAPTURED",
                        link.id,
                        {
                            "packet_id": pkt.packet_id,
                            "group_id": pkt.group_id,
                            "shard_index": pkt.shard_index,
                        },
                    )

                pkt.status = PacketStatus.IN_TRANSIT.value
                arrive_tick = self.tick + max(1, link.latency_ticks)
                self._in_flight.append((pkt.packet_id, u, v, link.id, arrive_tick))
                self._emit(
                    "PACKET_FORWARDED",
                    u,
                    {"packet_id": pkt.packet_id, "next_hop": v, "link_id": link.id},
                )
                changed_packet_ids.add(pkt.packet_id)

        # 4. Trust / anomaly update & auto-quarantine
        self.detector.update_tick(self.topology.nodes, self.tick)
        self._sync_queue_depths()

        for node in self.topology.nodes.values():
            if (
                self.config.auto_quarantine
                and node.status in (NodeStatus.ONLINE.value, NodeStatus.COMPROMISED.value)
                and node.trust_score < self.config.trust_quarantine_threshold
            ):
                node.status = NodeStatus.QUARANTINED.value
                self._emit(
                    "NODE_QUARANTINED",
                    node.id,
                    {
                        "trust_score": round(node.trust_score, 4),
                        "anomaly_score": round(node.anomaly_score, 4),
                    },
                )

    def step(self, ticks: int = 1) -> dict[str, Any]:
        with self._lock:
            start_evt_idx = len(self.events)
            changed_packet_ids: set[str] = set()
            for _ in range(max(0, int(ticks))):
                self._step_one_tick(changed_packet_ids)
            return {
                "tick": self.tick,
                "events": [e.to_dict() for e in self.events[start_evt_idx:]],
                "packet_updates": [
                    self.packets[pid].to_dict() for pid in sorted(changed_packet_ids)
                ],
                "node_metrics": [n.to_dict() for n in self.topology.nodes.values()],
                "metrics": self.get_metrics(),
            }

    def reset(
        self,
        scenario: str = "baseline",
        seed: int | None = None,
        node_count: int | None = None,
        layout_seed: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            eff_seed = int(seed) if seed is not None else self.config.seed
            eff_count = clamp_node_count(node_count if node_count is not None else self.config.node_count)
            eff_layout_seed = int(layout_seed) if layout_seed is not None else self.config.layout_seed
            self.config = SimConfig(
                seed=eff_seed,
                node_count=eff_count,
                layout_seed=eff_layout_seed,
            )
            if isinstance(self.detector, RollingTrustDetector):
                self.detector._config = self.config
            if isinstance(self.crypto, DefaultHmacCrypto):
                self.crypto._seed = eff_seed
                self.crypto._keys.clear()
            self._init_state("baseline", eff_seed)
            if scenario != "baseline":
                self.apply_scenario(scenario)
            return self.snapshot()

    def update_config(self, **kwargs: Any) -> dict[str, Any]:
        with self._lock:
            valid = {f.name for f in fields(SimConfig)}
            for k, v in kwargs.items():
                if k not in valid:
                    raise ValueError(f"Unknown SimConfig field: {k}")
                setattr(self.config, k, v)
            self._emit("CONFIG_UPDATED", "config", dict(kwargs))
            return self.config.to_dict()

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
            prev_up = self.topology.get_link_by_id(link_id).is_up
            link = self.topology.toggle_link(
                link_id,
                is_up=is_up,
                eavesdropped=eavesdropped,
                loss_prob=loss_prob,
                bandwidth_per_tick=bandwidth_per_tick,
                latency_ticks=latency_ticks,
            )
            if prev_up and not link.is_up:
                self._link_down_since[link.id] = self.tick
            elif not prev_up and link.is_up and link.id in self._link_down_since:
                self._recovery_durations.append(self.tick - self._link_down_since.pop(link.id))
            d = link.to_dict()
            self._emit("LINK_CHANGED", link.id, d)
            return d

    def set_node_status(
        self,
        node_id: str,
        status: str,
        tamper_rate: float | None = None,
        drop_rate: float | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if node_id not in self.topology.nodes:
                raise KeyError(f"Unknown node id: {node_id}")
            prev_status = self.topology.nodes[node_id].status
            node = self.topology.set_node_status(
                node_id, status, tamper_rate=tamper_rate, drop_rate=drop_rate
            )
            if (
                prev_status == NodeStatus.QUARANTINED.value
                and status == NodeStatus.ONLINE.value
                and node.trust_score < self.config.trust_quarantine_threshold
            ):
                node.trust_score = 1.0
                node.anomaly_score = 0.0
                if tamper_rate is None:
                    node.tamper_rate = 0.0
                if drop_rate is None:
                    node.drop_rate = 0.0
            d = node.to_dict()
            self._emit(
                "NODE_STATUS_CHANGED",
                node.id,
                {"status": d["status"], "tamper_rate": d["tamper_rate"], "drop_rate": d["drop_rate"]},
            )
            return d

    def add_node(
        self,
        node_id: str,
        label: str,
        role: str = "relay",
        x: float = 50.0,
        y: float = 50.0,
        status: str = NodeStatus.ONLINE.value,
    ) -> dict[str, Any]:
        with self._lock:
            node = Node(id=node_id, label=label, role=role, x=x, y=y, status=status)
            self.topology.add_node(node)
            self.queues[node.id] = DTNQueue()
            self._reassembly[node.id] = ReassemblyBuffer()
            d = node.to_dict()
            self._emit("NODE_STATUS_CHANGED", node.id, {"added": True, "status": d["status"]})
            return d

    def add_link(
        self,
        u: str,
        v: str,
        link_id: str | None = None,
        latency_ticks: int = 1,
        bandwidth_per_tick: int = 2,
        loss_prob: float = 0.0,
        is_up: bool = True,
        eavesdropped: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            lid = link_id or f"{u}-{v}"
            link = Link(
                id=lid,
                u=u,
                v=v,
                is_up=is_up,
                latency_ticks=latency_ticks,
                bandwidth_per_tick=bandwidth_per_tick,
                loss_prob=loss_prob,
                eavesdropped=eavesdropped,
            )
            self.topology.add_link(link)
            d = link.to_dict()
            self._emit("LINK_CHANGED", link.id, d)
            return d

    def remove_link(self, link_id: str) -> dict[str, Any]:
        with self._lock:
            link = self.topology.remove_link(link_id)
            self._link_down_since.pop(link_id, None)
            d = link.to_dict()
            self._emit("LINK_CHANGED", link_id, {"removed": True, **d})
            return d

    def inject_replay_packet(
        self, packet_id: str | None = None, via_node: str | None = None
    ) -> dict[str, Any]:
        with self._lock:
            if packet_id is None:
                if not self.packets:
                    raise ValueError("No packets available to replay")
                orig = list(self.packets.values())[-1]
            else:
                if packet_id not in self.packets:
                    raise KeyError(f"Unknown packet_id: {packet_id}")
                orig = self.packets[packet_id]

            inject_node = via_node or orig.src
            if inject_node not in self.topology.nodes:
                raise KeyError(f"Unknown via_node: {inject_node}")

            replay_pkt = Packet(
                packet_id=self._next_id("pkt"),
                msg_id=orig.msg_id,
                src=orig.src,
                dst=orig.dst,
                priority=orig.priority,
                payload_hex=orig.payload_hex,
                created_tick=self.tick,
                delivered_tick=None,
                expires_tick=self.tick + self.config.default_ttl,
                ttl=self.config.default_ttl,
                nonce=orig.nonce,
                signature=orig.signature,
                route_history=[inject_node],
                status=PacketStatus.QUEUED.value,
                is_tampered=False,
                group_id=orig.group_id,
                shard_index=orig.shard_index,
                threshold=orig.threshold,
                total_shards=orig.total_shards,
                codec_mode=orig.codec_mode,
            )
            self.packets[replay_pkt.packet_id] = replay_pkt
            self._emit(
                "PACKET_SENT",
                inject_node,
                {
                    "packet_id": replay_pkt.packet_id,
                    "replayed_from": orig.packet_id,
                    "src": orig.src,
                    "dst": orig.dst,
                },
            )
            self._enqueue_at_node(inject_node, replay_pkt)
            self._sync_queue_depths()
            return replay_pkt.to_dict()

    def arm_one_shot_tamper(self, node_id: str) -> None:
        with self._lock:
            if node_id not in self.topology.nodes:
                raise KeyError(f"Unknown node id: {node_id}")
            self._armed_tamper_nodes.add(node_id)

    def register_scenario(self, name: str, fn: Callable[[MeshEngine], None]) -> None:
        with self._lock:
            self._custom_scenarios[name] = fn

    def apply_scenario(self, name: str) -> dict[str, Any]:
        with self._lock:
            if name in self._custom_scenarios:
                self._custom_scenarios[name](self)
            elif name == "baseline":
                self.reset(scenario="baseline")
                self._emit("SCENARIO_APPLIED", "engine", {"scenario": name})
                return self.snapshot()
            elif name == "link_partition":
                for lid in ("R_A-N3", "R_A-N2", "R_A-N4", "R_A-N1", "R_A-N5"):
                    self.toggle_link(lid, is_up=False)
            elif name == "rogue_relay":
                self.set_node_status("N3", NodeStatus.COMPROMISED.value, tamper_rate=1.0, drop_rate=0.0)
            elif name == "spy_and_cut":
                for lid in ("R_A-N1", "R_A-N2"):
                    self.toggle_link(lid, eavesdropped=True)
                for lid in ("R_A-N4", "R_A-N5"):
                    self.toggle_link(lid, is_up=False)
            elif name == "jamming_squeeze":
                self.update_config(
                    bandwidth_scaling=0.5,
                    global_loss_multiplier=1.0,
                    emergency_compact_mode=True,
                )
                for lid in ("R_A-N1", "N1-R_CORE", "R_A-N5", "N5-R_CORE"):
                    self.toggle_link(lid, loss_prob=0.35)
            elif name == "dos_flood":
                self.update_config(drop_policy="sos_only")
                for idx in range(15):
                    self.send_message(
                        "R_A",
                        "R_CORE",
                        priority=Priority.TELEMETRY.value,
                        payload=f"flood-{idx}",
                    )
            elif name == "crisis_twist":
                self.apply_scenario("jamming_squeeze")
                self.set_node_status("N3", NodeStatus.COMPROMISED.value, tamper_rate=1.0, drop_rate=0.0)
            else:
                raise ValueError(f"Unknown scenario: {name}")

            self.scenario = name
            self._emit("SCENARIO_APPLIED", "engine", {"scenario": name})
            return self.snapshot()

    def get_metrics(self) -> dict[str, Any]:
        with self._lock:
            return KpiAggregator.compute(
                packets=self.packets,
                nodes=self.topology.nodes,
                recovery_durations=self._recovery_durations,
                messages_reconstructed=len(self._reconstructed_messages),
                codec_mode=getattr(self.shard_codec, "codec_mode", "stub"),
            )

    def _serialize_group_exposure(self, group_id: str | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for gid, exp in self._group_exposure.items():
            if group_id is not None and gid != group_id:
                continue
            out[gid] = {
                "group_id": gid,
                "threshold": exp["threshold"],
                "total_shards": exp["total_shards"],
                "captured_shards": sorted(exp["captured_shards"]),
                "links": sorted(exp["links"]),
                "compromised_confidentiality": bool(exp["compromised_confidentiality"]),
            }
        return out

    def get_audit(self, group_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            pkts = [
                p.to_dict()
                for p in self.packets.values()
                if group_id is None or p.group_id == group_id
            ]
            captures = [
                c
                for c in self._eavesdrop_captures
                if group_id is None or c.get("group_id") == group_id
            ]
            warnings = [
                dict(w)
                for w in self._separation_warnings
                if group_id is None or w.get("group_id") == group_id
            ]
            reconstructed = [
                dict(r)
                for r in self._reconstructed_messages
                if group_id is None or r.get("group_id") == group_id
            ]
            return {
                "group_id": group_id,
                "packets": pkts,
                "eavesdrop_captures": captures,
                "group_exposure": self._serialize_group_exposure(group_id),
                "separation_warnings": warnings,
                "reconstructed_messages": reconstructed,
            }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._sync_queue_depths()
            recent_events = [e.to_dict() for e in self.events[-200:]]
            recent_packets = [p.to_dict() for p in list(self.packets.values())[-200:]]
            return {
                "tick": self.tick,
                "scenario": self.scenario,
                "config": self.config.to_dict(),
                "nodes": [n.to_dict() for n in self.topology.nodes.values()],
                "links": [lk.to_dict() for lk in self.topology.links.values()],
                "metrics": self.get_metrics(),
                "recent_events": recent_events,
                "recent_packets": recent_packets,
                "eavesdrop_captures": list(self._eavesdrop_captures),
                "group_exposure": self._serialize_group_exposure(),
                "separation_warnings": [dict(w) for w in self._separation_warnings],
                "reconstructed_messages": [dict(r) for r in self._reconstructed_messages],
            }
