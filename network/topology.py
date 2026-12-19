from __future__ import annotations

from models import Link, Node, NodeStatus


class Topology:
    """Undirected weighted graph storing nodes and bidirectional links."""

    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self.links: dict[str, Link] = {}
        self._edge_index: dict[tuple[str, str], str] = {}

    @staticmethod
    def _pair(u: str, v: str) -> tuple[str, str]:
        return (u, v) if u <= v else (v, u)

    def add_node(self, node: Node) -> Node:
        if node.id in self.nodes:
            raise ValueError(f"Duplicate node id: {node.id}")
        self.nodes[node.id] = node
        return node

    def add_link(self, link: Link) -> Link:
        if link.u not in self.nodes:
            raise KeyError(f"Unknown node u: {link.u}")
        if link.v not in self.nodes:
            raise KeyError(f"Unknown node v: {link.v}")
        if link.u == link.v:
            raise ValueError(f"Self-loop not allowed: {link.u}")
        if link.id in self.links:
            raise ValueError(f"Duplicate link id: {link.id}")
        pair = self._pair(link.u, link.v)
        if pair in self._edge_index:
            raise ValueError(f"Link already exists between {link.u} and {link.v}")
        self.links[link.id] = link
        self._edge_index[pair] = link.id
        return link

    def remove_link(self, link_id: str) -> Link:
        if link_id not in self.links:
            raise KeyError(f"Unknown link id: {link_id}")
        link = self.links.pop(link_id)
        self._edge_index.pop(self._pair(link.u, link.v), None)
        return link

    def get_link(self, u: str, v: str) -> Link | None:
        link_id = self._edge_index.get(self._pair(u, v))
        return self.links.get(link_id) if link_id else None

    def get_link_by_id(self, link_id: str) -> Link:
        if link_id not in self.links:
            raise KeyError(f"Unknown link id: {link_id}")
        return self.links[link_id]

    def neighbors(self, u: str, include_down: bool = False) -> list[tuple[Node, Link]]:
        if u not in self.nodes:
            raise KeyError(f"Unknown node id: {u}")
        result: list[tuple[Node, Link]] = []
        for link in self.links.values():
            if not include_down and not link.is_up:
                continue
            if link.u == u:
                result.append((self.nodes[link.v], link))
            elif link.v == u:
                result.append((self.nodes[link.u], link))
        result.sort(key=lambda pair: pair[0].id)
        return result

    def toggle_link(
        self,
        link_id: str,
        is_up: bool | None = None,
        eavesdropped: bool | None = None,
        loss_prob: float | None = None,
        bandwidth_per_tick: int | None = None,
        latency_ticks: int | None = None,
    ) -> Link:
        link = self.get_link_by_id(link_id)
        if is_up is not None:
            link.is_up = bool(is_up)
        if eavesdropped is not None:
            link.eavesdropped = bool(eavesdropped)
        if loss_prob is not None:
            if not (0.0 <= float(loss_prob) <= 1.0):
                raise ValueError(f"loss_prob must be in [0, 1], got {loss_prob}")
            link.loss_prob = float(loss_prob)
        if bandwidth_per_tick is not None:
            if int(bandwidth_per_tick) < 0:
                raise ValueError(f"bandwidth_per_tick must be >= 0, got {bandwidth_per_tick}")
            link.bandwidth_per_tick = int(bandwidth_per_tick)
        if latency_ticks is not None:
            if int(latency_ticks) < 1:
                raise ValueError(f"latency_ticks must be >= 1, got {latency_ticks}")
            link.latency_ticks = int(latency_ticks)
        return link

    def set_node_status(
        self,
        node_id: str,
        status: str,
        tamper_rate: float | None = None,
        drop_rate: float | None = None,
    ) -> Node:
        if node_id not in self.nodes:
            raise KeyError(f"Unknown node id: {node_id}")
        valid_statuses = {s.value for s in NodeStatus}
        if status not in valid_statuses:
            raise ValueError(f"Invalid node status: {status}")
        node = self.nodes[node_id]
        node.status = status
        if tamper_rate is not None:
            if not (0.0 <= float(tamper_rate) <= 1.0):
                raise ValueError(f"tamper_rate must be in [0, 1], got {tamper_rate}")
            node.tamper_rate = float(tamper_rate)
        if drop_rate is not None:
            if not (0.0 <= float(drop_rate) <= 1.0):
                raise ValueError(f"drop_rate must be in [0, 1], got {drop_rate}")
            node.drop_rate = float(drop_rate)
        return node
