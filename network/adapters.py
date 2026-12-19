from __future__ import annotations

import hashlib
import hmac
from collections import deque
from typing import Any

from config import SimConfig
from models import Node, Packet, PacketStatus


class DefaultHmacCrypto:
    """Stdlib HMAC-SHA256 authentication + per-sender seen-nonce replay guard."""

    def __init__(self, seed: int = 42) -> None:
        self._seed = seed
        self._keys: dict[str, bytes] = {}
        self._seen_nonces: dict[str, set[str]] = {}

    def _node_key(self, node_id: str) -> bytes:
        key = self._keys.get(node_id)
        if key is None:
            key = hashlib.sha256(f"mobius-key:{self._seed}:{node_id}".encode("utf-8")).digest()
            self._keys[node_id] = key
        return key

    @staticmethod
    def _canonical_fields(
        src: str,
        msg_id: str,
        payload_hex: str,
        nonce: str,
        group_id: str | None,
        shard_index: int | None,
        threshold: int | None,
        total_shards: int | None,
    ) -> bytes:
        parts = [
            src,
            msg_id,
            payload_hex,
            nonce,
            group_id or "",
            "" if shard_index is None else str(shard_index),
            "" if threshold is None else str(threshold),
            "" if total_shards is None else str(total_shards),
        ]
        return "|".join(parts).encode("utf-8")

    def sign(
        self,
        src: str,
        msg_id: str,
        payload_hex: str,
        nonce: str,
        group_id: str | None,
        shard_index: int | None,
        threshold: int | None,
        total_shards: int | None,
    ) -> str:
        msg = self._canonical_fields(
            src, msg_id, payload_hex, nonce, group_id, shard_index, threshold, total_shards
        )
        return hmac.new(self._node_key(src), msg, hashlib.sha256).hexdigest()

    def verify(self, packet: Packet) -> bool:
        expected = self.sign(
            packet.src,
            packet.msg_id,
            packet.payload_hex,
            packet.nonce,
            packet.group_id,
            packet.shard_index,
            packet.threshold,
            packet.total_shards,
        )
        return hmac.compare_digest(expected, packet.signature)

    def check_and_record_nonce(self, src: str, nonce: str) -> bool:
        seen = self._seen_nonces.setdefault(src, set())
        if nonce in seen:
            return False
        seen.add(nonce)
        return True

    def reset(self) -> None:
        self._seen_nonces.clear()


class StubShardCodec:
    """
    DEV FALLBACK ONLY — NOT cryptographically secure Shamir GF(256).
    Wraps each shard with a deterministic index-derived XOR mask so <k inspection
    appears scrambled while requiring >=k shards to unmask in reconstruct().
    """

    codec_mode: str = "stub"

    @staticmethod
    def _mask_for_index(idx: int, length: int) -> bytes:
        if length == 0:
            return b""
        out = bytearray()
        counter = 0
        while len(out) < length:
            digest = hashlib.sha256(f"stub-shard-pad:{idx}:{counter}".encode("utf-8")).digest()
            out.extend(digest)
            counter += 1
        return bytes(out[:length])

    def split(self, data: bytes, k: int, n: int) -> list[bytes]:
        if not (1 <= k <= n <= 255):
            raise ValueError(f"Invalid k-of-n parameters: k={k}, n={n}")
        shards: list[bytes] = []
        for idx in range(n):
            mask = self._mask_for_index(idx, len(data))
            masked = bytes(b ^ m for b, m in zip(data, mask))
            shards.append(bytes([idx, k, n]) + masked)
        return shards

    def reconstruct(self, shards: dict[int, bytes], k: int) -> bytes:
        if len(shards) < k:
            raise ValueError(f"Need at least {k} shards to reconstruct, got {len(shards)}")
        decoded: bytes | None = None
        used = 0
        for idx, raw in sorted(shards.items()):
            if len(raw) < 3:
                raise ValueError(f"Malformed stub shard at index {idx}")
            s_idx, s_k, s_n = raw[0], raw[1], raw[2]
            if s_idx != idx or s_k != k or not (1 <= s_k <= s_n):
                raise ValueError(f"Shard header mismatch at index {idx}")
            masked = raw[3:]
            mask = self._mask_for_index(idx, len(masked))
            candidate = bytes(b ^ m for b, m in zip(masked, mask))
            if decoded is None:
                decoded = candidate
            elif candidate != decoded:
                raise ValueError("Inconsistent shard payloads during stub reconstruction")
            used += 1
            if used >= k:
                break
        if decoded is None:
            raise ValueError("No valid shards provided")
        return decoded


class RollingTrustDetector:
    """Rolling-window (20 outcomes) trust and anomaly detector."""

    _OUTCOME_WEIGHTS: dict[str, float] = {
        "ok": 0.0,
        "drop": 0.5,
        "replay": 0.8,
        "tamper": 1.0,
    }

    def __init__(self, config: SimConfig, window_size: int = 20) -> None:
        self._config = config
        self._window_size = window_size
        self._windows: dict[str, deque[str]] = {}
        self._pending: dict[str, list[str]] = {}

    def record_outcome(self, node_id: str, outcome: str) -> None:
        if outcome not in self._OUTCOME_WEIGHTS:
            raise ValueError(f"Unknown outcome: {outcome}")
        win = self._windows.setdefault(node_id, deque(maxlen=self._window_size))
        win.append(outcome)
        self._pending.setdefault(node_id, []).append(outcome)

    def update_tick(self, nodes: dict[str, Node], tick: int) -> None:
        del tick
        for node_id, node in nodes.items():
            outcomes = self._pending.pop(node_id, [])
            for outcome in outcomes:
                if outcome == "tamper":
                    node.trust_score -= self._config.trust_decay_tamper
                elif outcome == "replay":
                    node.trust_score -= self._config.trust_decay_replay
                elif outcome == "drop":
                    node.trust_score -= self._config.trust_decay_drop
                elif outcome == "ok":
                    node.trust_score += self._config.trust_recovery_rate
            node.trust_score = max(0.0, min(1.0, node.trust_score))
            win = self._windows.get(node_id)
            if win:
                anomaly = sum(self._OUTCOME_WEIGHTS[o] for o in win) / len(win)
                node.anomaly_score = max(0.0, min(1.0, anomaly))
            else:
                node.anomaly_score = 0.0

    def reset(self) -> None:
        self._windows.clear()
        self._pending.clear()


class KpiAggregator:
    """Computes JSON-ready KPI metrics from simulation state."""

    @staticmethod
    def compute(
        packets: dict[str, Packet],
        nodes: dict[str, Node],
        recovery_durations: list[int],
        messages_reconstructed: int,
        codec_mode: str,
    ) -> dict[str, Any]:
        all_pkts = list(packets.values())
        total = len(all_pkts)
        delivered = [p for p in all_pkts if p.status == PacketStatus.DELIVERED.value]
        queued = sum(1 for p in all_pkts if p.status == PacketStatus.QUEUED.value)
        dropped = sum(1 for p in all_pkts if p.status == PacketStatus.DROPPED.value)
        expired = sum(1 for p in all_pkts if p.status == PacketStatus.EXPIRED.value)
        tampers = sum(1 for p in all_pkts if p.status == PacketStatus.TAMPERED.value)
        replays = sum(1 for p in all_pkts if p.status == PacketStatus.REPLAY_BLOCKED.value)

        sos_pkts = [p for p in all_pkts if p.priority == "CRITICAL_SOS"]
        sos_delivered = sum(1 for p in sos_pkts if p.status == PacketStatus.DELIVERED.value)

        latencies = [
            (p.delivered_tick - p.created_tick)
            for p in delivered
            if p.delivered_tick is not None
        ]
        avg_latency = (sum(latencies) / len(latencies)) if latencies else 0.0
        mttr_ticks = (sum(recovery_durations) / len(recovery_durations)) if recovery_durations else 0.0
        quarantined_count = sum(1 for n in nodes.values() if n.status == "QUARANTINED")

        return {
            "overall_pdr": round(len(delivered) / total, 4) if total else 0.0,
            "sos_pdr": round(sos_delivered / len(sos_pkts), 4) if sos_pkts else 0.0,
            "avg_latency": round(avg_latency, 4),
            "mttr_ticks": round(mttr_ticks, 4),
            "packets_total": total,
            "packets_delivered": len(delivered),
            "packets_queued": queued,
            "packets_dropped": dropped,
            "packets_expired": expired,
            "tampers_blocked": tampers,
            "replays_blocked": replays,
            "quarantined_count": quarantined_count,
            "messages_reconstructed": messages_reconstructed,
            "codec_mode": codec_mode,
        }
