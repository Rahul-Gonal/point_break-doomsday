from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Priority(str, Enum):
    CRITICAL_SOS = "CRITICAL_SOS"
    STATUS = "STATUS"
    TELEMETRY = "TELEMETRY"


PRIORITY_ORDER: dict[str, int] = {
    Priority.CRITICAL_SOS.value: 0,
    Priority.STATUS.value: 1,
    Priority.TELEMETRY.value: 2,
}


class PacketStatus(str, Enum):
    QUEUED = "QUEUED"
    IN_TRANSIT = "IN_TRANSIT"
    DELIVERED = "DELIVERED"
    DROPPED = "DROPPED"
    EXPIRED = "EXPIRED"
    TAMPERED = "TAMPERED"
    REPLAY_BLOCKED = "REPLAY_BLOCKED"
    QUARANTINED = "QUARANTINED"


class NodeStatus(str, Enum):
    ONLINE = "ONLINE"
    OFFLINE = "OFFLINE"
    COMPROMISED = "COMPROMISED"
    QUARANTINED = "QUARANTINED"


CANONICAL_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "PACKET_SENT",
        "PACKET_QUEUED",
        "PACKET_FORWARDED",
        "PACKET_DELIVERED",
        "PACKET_DROPPED",
        "PACKET_EXPIRED",
        "TAMPER_DETECTED",
        "REPLAY_BLOCKED",
        "NODE_QUARANTINED",
        "NODE_STATUS_CHANGED",
        "LINK_CHANGED",
        "EAVESDROP_CAPTURED",
        "MESSAGE_RECONSTRUCTED",
        "DEGRADED_SEPARATION",
        "SCENARIO_APPLIED",
        "CONFIG_UPDATED",
    }
)


def _enum_str(val: str | Enum) -> str:
    return val.value if isinstance(val, Enum) else str(val)


@dataclass
class Node:
    id: str
    label: str
    role: str
    x: float
    y: float
    status: str = NodeStatus.ONLINE.value
    trust_score: float = 1.0
    anomaly_score: float = 0.0
    queue_depths: dict[str, int] = field(
        default_factory=lambda: {
            Priority.CRITICAL_SOS.value: 0,
            Priority.STATUS.value: 0,
            Priority.TELEMETRY.value: 0,
        }
    )
    drop_rate: float = 0.0
    tamper_rate: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": str(self.id),
            "label": str(self.label),
            "role": str(self.role),
            "x": float(self.x),
            "y": float(self.y),
            "status": _enum_str(self.status),
            "trust_score": round(float(self.trust_score), 4),
            "anomaly_score": round(float(self.anomaly_score), 4),
            "queue_depths": {str(k): int(v) for k, v in self.queue_depths.items()},
            "drop_rate": float(self.drop_rate),
            "tamper_rate": float(self.tamper_rate),
        }


@dataclass
class Link:
    id: str
    u: str
    v: str
    is_up: bool = True
    latency_ticks: int = 1
    bandwidth_per_tick: int = 2
    loss_prob: float = 0.0
    eavesdropped: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": str(self.id),
            "u": str(self.u),
            "v": str(self.v),
            "is_up": bool(self.is_up),
            "latency_ticks": int(self.latency_ticks),
            "bandwidth_per_tick": int(self.bandwidth_per_tick),
            "loss_prob": float(self.loss_prob),
            "eavesdropped": bool(self.eavesdropped),
        }


@dataclass
class Packet:
    packet_id: str
    msg_id: str
    src: str
    dst: str
    priority: str
    payload_hex: str
    created_tick: int
    delivered_tick: int | None
    expires_tick: int
    ttl: int
    nonce: str
    signature: str
    route_history: list[str]
    status: str
    is_tampered: bool
    group_id: str | None
    shard_index: int | None
    threshold: int | None
    total_shards: int | None
    codec_mode: str = "none"
    retries: int = 0
    drop_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "packet_id": str(self.packet_id),
            "msg_id": str(self.msg_id),
            "src": str(self.src),
            "dst": str(self.dst),
            "priority": _enum_str(self.priority),
            "payload_hex": str(self.payload_hex),
            "created_tick": int(self.created_tick),
            "delivered_tick": int(self.delivered_tick) if self.delivered_tick is not None else None,
            "expires_tick": int(self.expires_tick),
            "ttl": int(self.ttl),
            "nonce": str(self.nonce),
            "signature": str(self.signature),
            "route_history": [str(n) for n in self.route_history],
            "status": _enum_str(self.status),
            "is_tampered": bool(self.is_tampered),
            "group_id": str(self.group_id) if self.group_id is not None else None,
            "shard_index": int(self.shard_index) if self.shard_index is not None else None,
            "threshold": int(self.threshold) if self.threshold is not None else None,
            "total_shards": int(self.total_shards) if self.total_shards is not None else None,
            "codec_mode": str(self.codec_mode),
            "retries": int(self.retries),
            "drop_reason": str(self.drop_reason) if self.drop_reason is not None else None,
        }


@dataclass
class EventLog:
    id: str
    tick: int
    type: str
    target_id: str
    detail: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": str(self.id),
            "tick": int(self.tick),
            "type": str(self.type),
            "target_id": str(self.target_id),
            "detail": dict(self.detail),
        }
