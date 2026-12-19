from __future__ import annotations

import random
from typing import Any

from models import Priority

DEFAULT_ENDPOINTS: tuple[str, ...] = ("R_A", "R_B", "R_C", "R_CORE")


class SyntheticTrafficGenerator:
    """Seeded synthetic DTN traffic generator supporting mixed priorities and SOS sharding."""

    def __init__(
        self,
        seed: int = 42,
        endpoints: tuple[str, ...] | list[str] = DEFAULT_ENDPOINTS,
        rate_per_tick: int = 2,
        priority_mix: dict[str, float] | None = None,
        sos_split_ratio: float = 0.35,
        default_k: int = 3,
        default_n: int = 5,
    ) -> None:
        self._seed = int(seed)
        self._rng = random.Random(self._seed)
        self.endpoints = list(endpoints)
        self.rate_per_tick = max(0, int(rate_per_tick))
        self.priority_mix = dict(
            priority_mix
            or {
                Priority.TELEMETRY.value: 0.55,
                Priority.STATUS.value: 0.30,
                Priority.CRITICAL_SOS.value: 0.15,
            }
        )
        self.sos_split_ratio = max(0.0, min(1.0, float(sos_split_ratio)))
        self.default_k = max(1, int(default_k))
        self.default_n = max(self.default_k, int(default_n))
        self._seq = 0

    def reset(self, seed: int | None = None) -> None:
        if seed is not None:
            self._seed = int(seed)
        self._rng = random.Random(self._seed)
        self._seq = 0

    def _pick_priority(self) -> str:
        items = list(self.priority_mix.items())
        total = sum(max(0.0, w) for _, w in items)
        if total <= 0.0:
            return Priority.STATUS.value
        roll = self._rng.random() * total
        acc = 0.0
        for pri, weight in items:
            acc += max(0.0, weight)
            if roll <= acc:
                return pri
        return items[-1][0]

    def _pick_pair(self) -> tuple[str, str]:
        if len(self.endpoints) < 2:
            ep = self.endpoints[0] if self.endpoints else "R_A"
            return ep, ep
        if self._rng.random() < 0.65 and "R_A" in self.endpoints and "R_CORE" in self.endpoints:
            return "R_A", "R_CORE"
        src = self._rng.choice(self.endpoints)
        dst = self._rng.choice([e for e in self.endpoints if e != src])
        return src, dst

    def next_batch(self, tick: int, count: int | None = None) -> list[dict[str, Any]]:
        n_msgs = self.rate_per_tick if count is None else max(0, int(count))
        batch: list[dict[str, Any]] = []
        for _ in range(n_msgs):
            self._seq += 1
            src, dst = self._pick_pair()
            pri = self._pick_priority()
            split_mode = (
                pri == Priority.CRITICAL_SOS.value
                and self._rng.random() < self.sos_split_ratio
            )
            payload = (
                f"SOS-T{tick}-{self._seq:04d}"
                if pri == Priority.CRITICAL_SOS.value
                else f"{pri[:3]}-T{tick}-{self._seq:04d}"
            )
            item: dict[str, Any] = {
                "src": src,
                "dst": dst,
                "priority": pri,
                "payload": payload,
                "split_mode": split_mode,
            }
            if split_mode:
                item["k"] = self.default_k
                item["n"] = self.default_n
            batch.append(item)
        return batch

    def burst_dos(
        self,
        count: int = 12,
        src: str = "R_A",
        dst: str = "R_CORE",
    ) -> list[dict[str, Any]]:
        n_msgs = max(1, int(count))
        out: list[dict[str, Any]] = []
        for _ in range(n_msgs):
            self._seq += 1
            out.append(
                {
                    "src": src,
                    "dst": dst,
                    "priority": Priority.TELEMETRY.value,
                    "payload": f"DOS-FLOOD-{self._seq:04d}",
                    "split_mode": False,
                }
            )
        return out
