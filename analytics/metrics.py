from __future__ import annotations

import math
from typing import Any

from models import Packet, PacketStatus, Priority


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = rank - lo
    return float(sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo]))


class AnalyticsTracker:
    """Computes exact latency percentiles, jitter, PDR, exposure, and baseline delta."""

    def __init__(self) -> None:
        self._latency_samples: list[float] = []
        self._seen_delivered: set[str] = set()

    def reset(self) -> None:
        self._latency_samples.clear()
        self._seen_delivered.clear()

    def _ingest_packets(self, packets: dict[str, Packet]) -> None:
        for pid, pkt in packets.items():
            if (
                pid not in self._seen_delivered
                and pkt.status == PacketStatus.DELIVERED.value
                and pkt.delivered_tick is not None
            ):
                self._seen_delivered.add(pid)
                self._latency_samples.append(float(max(0, pkt.delivered_tick - pkt.created_tick)))

    def compute(
        self,
        packets: dict[str, Packet],
        recovery_durations: list[int],
        group_exposure: dict[str, dict[str, Any]],
        baseline_comparison: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._ingest_packets(packets)

        all_pkts = list(packets.values())
        total = len(all_pkts)
        delivered = sum(1 for p in all_pkts if p.status == PacketStatus.DELIVERED.value)
        sos_pkts = [p for p in all_pkts if p.priority == Priority.CRITICAL_SOS.value]
        sos_delivered = sum(1 for p in sos_pkts if p.status == PacketStatus.DELIVERED.value)
        tampers_blocked = sum(1 for p in all_pkts if p.status == PacketStatus.TAMPERED.value)
        tamper_attempts = sum(
            1 for p in all_pkts if p.is_tampered or p.status == PacketStatus.TAMPERED.value
        )

        sorted_lat = sorted(self._latency_samples)
        p50 = _percentile(sorted_lat, 50.0)
        p95 = _percentile(sorted_lat, 95.0)
        if len(sorted_lat) >= 2:
            mean_lat = sum(sorted_lat) / len(sorted_lat)
            var = sum((x - mean_lat) ** 2 for x in sorted_lat) / len(sorted_lat)
            jitter = math.sqrt(var)
        else:
            jitter = 0.0

        mttr = (sum(recovery_durations) / len(recovery_durations)) if recovery_durations else 0.0

        total_groups = len(group_exposure)
        compromised_groups = sum(
            1 for g in group_exposure.values() if g.get("compromised_confidentiality")
        )
        exposure_ratio = (compromised_groups / total_groups) if total_groups else 0.0
        tamper_block_rate = (tampers_blocked / tamper_attempts) if tamper_attempts else 1.0

        base = baseline_comparison or {}
        mobius_pdr = float(base.get("mobius_pdr", round(delivered / total, 4) if total else 0.0))
        naive_pdr = float(base.get("naive_pdr", 0.0))
        mobius_sos_pdr = float(
            base.get("mobius_sos_pdr", round(sos_delivered / len(sos_pkts), 4) if sos_pkts else 0.0)
        )
        naive_sos_pdr = float(base.get("naive_sos_pdr", 0.0))
        exposures_prevented = max(
            0,
            int(base.get("naive_intercepts_exposed", 0)) - int(base.get("mobius_exposures", 0)),
        )

        return {
            "p50_latency": round(float(p50), 4),
            "p95_latency": round(float(p95), 4),
            "jitter": round(float(jitter), 4),
            "overall_pdr": round(delivered / total, 4) if total else 0.0,
            "sos_pdr": round(sos_delivered / len(sos_pkts), 4) if sos_pkts else 0.0,
            "mttr_ticks": round(float(mttr), 4),
            "confidentiality_exposure_ratio": round(float(exposure_ratio), 4),
            "tamper_block_rate": round(float(tamper_block_rate), 4),
            "advantage": {
                "pdr_delta": round(mobius_pdr - naive_pdr, 4),
                "sos_delta": round(mobius_sos_pdr - naive_sos_pdr, 4),
                "exposures_prevented": int(exposures_prevented),
            },
        }
