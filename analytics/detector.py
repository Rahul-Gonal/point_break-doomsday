from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from config import SimConfig
from models import Node


@dataclass
class _NodeStats:
    drop_ewma: float = 0.0
    tamper_ewma: float = 0.0
    replay_ewma: float = 0.0
    alpha_good: float = 2.0
    beta_bad: float = 1.0
    samples: int = 0
    tamper_hits: int = 0
    replay_hits: int = 0
    drop_hits: int = 0
    ok_hits: int = 0


class AdaptiveTrustDetector:
    """EWMA + Beta-reputation trust detector separating benign loss from crypto attacks."""

    _VALID_OUTCOMES = frozenset({"ok", "drop", "replay", "tamper"})

    def __init__(
        self,
        config: SimConfig,
        ewma_alpha: float = 0.35,
        drop_soft_cap: float = 0.50,
    ) -> None:
        self._config = config
        self._ewma_alpha = max(0.05, min(0.95, float(ewma_alpha)))
        self._drop_soft_cap = max(0.0, min(1.0, float(drop_soft_cap)))
        self._stats: dict[str, _NodeStats] = {}
        self._pending: dict[str, list[str]] = {}

    def record_outcome(self, node_id: str, outcome: str) -> None:
        if outcome not in self._VALID_OUTCOMES:
            raise ValueError(f"Unknown outcome: {outcome}")
        self._stats.setdefault(node_id, _NodeStats())
        self._pending.setdefault(node_id, []).append(outcome)

    def _apply_outcome(self, node: Node, st: _NodeStats, outcome: str) -> None:
        a = self._ewma_alpha
        st.samples += 1

        is_drop = 1.0 if outcome == "drop" else 0.0
        is_tamper = 1.0 if outcome == "tamper" else 0.0
        is_replay = 1.0 if outcome == "replay" else 0.0

        st.drop_ewma = (1.0 - a) * st.drop_ewma + a * is_drop
        st.tamper_ewma = (1.0 - a) * st.tamper_ewma + a * is_tamper
        st.replay_ewma = (1.0 - a) * st.replay_ewma + a * is_replay

        if outcome == "ok":
            st.ok_hits += 1
            st.alpha_good += 1.0
            node.trust_score += self._config.trust_recovery_rate
        elif outcome == "drop":
            st.drop_hits += 1
            st.beta_bad += 0.25
            # Gentle decay for natural/occasional loss without false quarantine.
            gentle_step = min(self._config.trust_decay_drop * 0.45, 0.06)
            floor = max(self._drop_soft_cap, self._config.trust_quarantine_threshold + 0.10)
            if st.tamper_hits == 0 and st.replay_hits == 0:
                node.trust_score = max(floor, node.trust_score - gentle_step)
            else:
                node.trust_score -= gentle_step
        elif outcome == "replay":
            st.replay_hits += 1
            st.beta_bad += 2.5
            node.trust_score -= self._config.trust_decay_replay
        elif outcome == "tamper":
            st.tamper_hits += 1
            st.beta_bad += 4.0
            node.trust_score -= self._config.trust_decay_tamper

    def update_tick(self, nodes: dict[str, Node], tick: int) -> None:
        del tick
        for node_id, node in nodes.items():
            outcomes = self._pending.pop(node_id, [])
            st = self._stats.get(node_id)
            if outcomes:
                st = st or self._stats.setdefault(node_id, _NodeStats())
                for outcome in outcomes:
                    self._apply_outcome(node, st, outcome)

            node.trust_score = max(0.0, min(1.0, node.trust_score))
            if st is None:
                node.anomaly_score = 0.0
                continue

            crypto_signal = min(1.0, st.tamper_ewma * 1.6 + st.replay_ewma * 1.3)
            loss_signal = min(0.45, st.drop_ewma * 0.6)
            node.anomaly_score = max(0.0, min(1.0, crypto_signal + loss_signal))

    def get_node_diagnostics(self, node_id: str) -> dict[str, Any]:
        st = self._stats.get(node_id)
        if st is None or st.samples == 0:
            return {
                "drop_ewma": 0.0,
                "tamper_ewma": 0.0,
                "replay_ewma": 0.0,
                "confidence": 0.0,
                "suspected_cause": "healthy",
                "samples": 0,
            }

        confidence = min(1.0, st.samples / 10.0)
        if st.tamper_ewma >= 0.20 or st.tamper_hits >= 1:
            cause = "crypto_tamper"
        elif st.replay_ewma >= 0.20 or st.replay_hits >= 1:
            cause = "replay_attack"
        elif st.drop_ewma >= 0.25:
            cause = "link_loss"
        else:
            cause = "healthy"

        return {
            "drop_ewma": round(st.drop_ewma, 4),
            "tamper_ewma": round(st.tamper_ewma, 4),
            "replay_ewma": round(st.replay_ewma, 4),
            "confidence": round(confidence, 4),
            "suspected_cause": cause,
            "samples": int(st.samples),
        }

    def get_all_diagnostics(self, node_ids: list[str] | tuple[str, ...]) -> dict[str, dict[str, Any]]:
        return {nid: self.get_node_diagnostics(nid) for nid in node_ids}

    def reset(self) -> None:
        self._stats.clear()
        self._pending.clear()
