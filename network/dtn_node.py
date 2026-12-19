from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from models import PRIORITY_ORDER, Packet, Priority


@dataclass
class _QueueEntry:
    priority_rank: int
    seq: int
    packet: Packet


class DTNQueue:
    """Bounded priority outbound queue for a store-and-forward DTN node."""

    def __init__(self) -> None:
        self._items: list[_QueueEntry] = []
        self._seq: int = 0

    def __len__(self) -> int:
        return len(self._items)

    def ordered_packets(self) -> list[Packet]:
        return [
            e.packet
            for e in sorted(self._items, key=lambda x: (x.priority_rank, x.seq))
        ]

    def remove(self, packet_id: str) -> Packet | None:
        for idx, entry in enumerate(self._items):
            if entry.packet.packet_id == packet_id:
                return self._items.pop(idx).packet
        return None

    def enqueue(
        self,
        packet: Packet,
        max_queue_depth: int,
        drop_policy: str,
    ) -> tuple[bool, Packet | None]:
        if max_queue_depth <= 0:
            return False, None

        inc_rank = PRIORITY_ORDER.get(packet.priority, 2)

        if drop_policy == "sos_only":
            half_cap = max(1, max_queue_depth // 2)
            if len(self._items) >= half_cap and packet.priority != Priority.CRITICAL_SOS.value:
                return False, None

        if len(self._items) < max_queue_depth:
            self._seq += 1
            self._items.append(_QueueEntry(inc_rank, self._seq, packet))
            return True, None

        if drop_policy == "drop_newest":
            return False, None

        # Find oldest lowest-priority packet (highest rank, lowest seq)
        victim_idx = max(
            range(len(self._items)),
            key=lambda i: (self._items[i].priority_rank, -self._items[i].seq),
        )
        victim = self._items[victim_idx]

        allow_evict = (
            inc_rank < victim.priority_rank
            if drop_policy == "sos_only"
            else inc_rank <= victim.priority_rank
        )
        if not allow_evict:
            return False, None

        evicted = self._items.pop(victim_idx).packet
        self._seq += 1
        self._items.append(_QueueEntry(inc_rank, self._seq, packet))
        return True, evicted

    def expire_packets(self, current_tick: int) -> list[Packet]:
        expired: list[Packet] = []
        kept: list[_QueueEntry] = []
        for entry in self._items:
            if entry.packet.expires_tick <= current_tick:
                expired.append(entry.packet)
            else:
                kept.append(entry)
        self._items = kept
        return expired

    def queue_depths(self) -> dict[str, int]:
        counts = {
            Priority.CRITICAL_SOS.value: 0,
            Priority.STATUS.value: 0,
            Priority.TELEMETRY.value: 0,
        }
        for entry in self._items:
            if entry.packet.priority in counts:
                counts[entry.packet.priority] += 1
            else:
                counts[entry.packet.priority] = counts.get(entry.packet.priority, 0) + 1
        return counts


class ReassemblyBuffer:
    """Per-destination shard reassembly buffer keyed by group_id."""

    def __init__(self) -> None:
        self._shards: dict[str, dict[int, bytes]] = {}
        self._meta: dict[str, dict[str, Any]] = {}
        self.reconstructed_groups: set[str] = set()
        self.expired_groups: set[str] = set()

    def add_shard(self, packet: Packet, current_tick: int) -> dict[str, Any] | None:
        group_id = packet.group_id
        if group_id is None or packet.shard_index is None or packet.threshold is None:
            return None
        if group_id in self.reconstructed_groups or group_id in self.expired_groups:
            return None
        if packet.expires_tick <= current_tick:
            return None

        group_shards = self._shards.setdefault(group_id, {})
        if group_id not in self._meta:
            self._meta[group_id] = {
                "group_id": group_id,
                "msg_id": packet.msg_id,
                "src": packet.src,
                "dst": packet.dst,
                "threshold": packet.threshold,
                "total_shards": packet.total_shards or packet.threshold,
                "expires_tick": packet.expires_tick,
                "codec_mode": packet.codec_mode,
            }
        else:
            if packet.expires_tick > self._meta[group_id]["expires_tick"]:
                self._meta[group_id]["expires_tick"] = packet.expires_tick

        if packet.shard_index not in group_shards:
            group_shards[packet.shard_index] = bytes.fromhex(packet.payload_hex)

        meta = self._meta[group_id]
        if len(group_shards) >= meta["threshold"]:
            return {
                **meta,
                "shards": dict(group_shards),
            }
        return None

    def mark_reconstructed(self, group_id: str) -> None:
        self.reconstructed_groups.add(group_id)
        self._shards.pop(group_id, None)
        self._meta.pop(group_id, None)

    def expire(self, current_tick: int) -> list[str]:
        expired: list[str] = []
        for group_id in list(self._meta.keys()):
            if self._meta[group_id]["expires_tick"] <= current_tick:
                self.expired_groups.add(group_id)
                self._shards.pop(group_id, None)
                self._meta.pop(group_id, None)
                expired.append(group_id)
        return expired
