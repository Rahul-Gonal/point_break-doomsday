from __future__ import annotations

import heapq
from typing import Any

from config import SimConfig
from models import NodeStatus
from network.topology import Topology

_BLOCKED_STATUSES = frozenset({NodeStatus.OFFLINE.value, NodeStatus.QUARANTINED.value})


class Router:
    """Trust-weighted Dijkstra router with shard relay-reuse penalty & separation audit."""

    def __init__(self) -> None:
        self._group_relays: dict[str, set[str]] = {}
        self._group_shard_relays: dict[str, dict[str, set[int]]] = {}

    def get_group_relays(self, group_id: str | None) -> set[str]:
        if group_id is None:
            return set()
        return set(self._group_relays.get(group_id, set()))

    def compute_path(
        self,
        topology: Topology,
        config: SimConfig,
        src: str,
        dst: str,
        group_id: str | None = None,
        penalized_relays: set[str] | None = None,
    ) -> list[str] | None:
        if src not in topology.nodes or dst not in topology.nodes:
            return None
        if topology.nodes[src].status in _BLOCKED_STATUSES:
            return None
        if topology.nodes[dst].status in _BLOCKED_STATUSES:
            return None
        if src == dst:
            return [src]

        penalties = penalized_relays if penalized_relays is not None else self.get_group_relays(group_id)
        dist: dict[str, float] = {src: 0.0}
        prev: dict[str, str | None] = {src: None}
        heap: list[tuple[float, str]] = [(0.0, src)]

        while heap:
            cur_cost, u = heapq.heappop(heap)
            if cur_cost > dist.get(u, float("inf")):
                continue
            if u == dst:
                path: list[str] = []
                node: str | None = dst
                while node is not None:
                    path.append(node)
                    node = prev[node]
                path.reverse()
                return path

            for next_node, link in topology.neighbors(u, include_down=False):
                v = next_node.id
                if v != dst and next_node.status in _BLOCKED_STATUSES:
                    continue
                eff_loss = min(0.95, max(0.0, link.loss_prob * config.global_loss_multiplier))
                reliability = max(1.0 - eff_loss, 0.05)
                bw_factor = (
                    1.0
                    if link.bandwidth_per_tick >= 2
                    else (1.35 if link.bandwidth_per_tick == 1 else 10.0)
                )
                edge_cost = (
                    link.latency_ticks / (max(next_node.trust_score, 0.1) * reliability)
                ) * bw_factor
                if group_id is not None and v != dst and v in penalties:
                    edge_cost += config.shard_reuse_penalty
                new_cost = cur_cost + edge_cost
                if new_cost < dist.get(v, float("inf")):
                    dist[v] = new_cost
                    prev[v] = u
                    heapq.heappush(heap, (new_cost, v))

        return None

    def record_shard_route(
        self,
        group_id: str,
        shard_index: int,
        src: str,
        dst: str,
        path: list[str],
    ) -> None:
        relays = self._group_relays.setdefault(group_id, set())
        shard_map = self._group_shard_relays.setdefault(group_id, {})
        for node_id in path:
            if node_id != src and node_id != dst:
                relays.add(node_id)
                shard_map.setdefault(node_id, set()).add(shard_index)

    def record_shard_hop(
        self,
        group_id: str,
        shard_index: int,
        relay_id: str,
        src: str,
        dst: str,
    ) -> None:
        if relay_id == src or relay_id == dst:
            return
        self._group_relays.setdefault(group_id, set()).add(relay_id)
        self._group_shard_relays.setdefault(group_id, {}).setdefault(relay_id, set()).add(shard_index)

    def audit_separation(self, group_id: str, threshold: int) -> dict[str, Any] | None:
        shard_map = self._group_shard_relays.get(group_id, {})
        worst_relay: str | None = None
        worst_count = 0
        for relay_id in sorted(shard_map):
            count = len(shard_map[relay_id])
            if count >= threshold and count > worst_count:
                worst_relay = relay_id
                worst_count = count
        if worst_relay is None:
            return None
        return {
            "group_id": group_id,
            "relay_id": worst_relay,
            "shard_count": worst_count,
            "threshold": threshold,
        }

    def reset(self) -> None:
        self._group_relays.clear()
        self._group_shard_relays.clear()
