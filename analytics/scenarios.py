from __future__ import annotations

from typing import Any, Callable

from models import NodeStatus, Priority


def baseline(engine: Any) -> None:
    engine.reset(scenario="baseline")


def link_partition(engine: Any) -> None:
    for lid in ("R_A-N3", "R_A-N2", "R_A-N4", "R_A-N1", "R_A-N5"):
        engine.toggle_link(lid, is_up=False)


def rogue_relay(engine: Any) -> None:
    engine.set_node_status("N3", NodeStatus.COMPROMISED.value, tamper_rate=1.0, drop_rate=0.0)


def spy_and_cut(engine: Any) -> None:
    for lid in ("R_A-N1", "R_A-N2"):
        engine.toggle_link(lid, eavesdropped=True)
    for lid in ("R_A-N4", "R_A-N5"):
        engine.toggle_link(lid, is_up=False)


def jamming_squeeze(engine: Any) -> None:
    engine.update_config(
        bandwidth_scaling=0.5,
        global_loss_multiplier=1.0,
        emergency_compact_mode=True,
    )
    for lid in ("R_A-N1", "N1-R_CORE", "R_A-N5", "N5-R_CORE"):
        engine.toggle_link(lid, loss_prob=0.35)


def dos_flood(engine: Any) -> None:
    engine.update_config(drop_policy="sos_only")
    for idx in range(15):
        engine.send_message(
            "R_A",
            "R_CORE",
            priority=Priority.TELEMETRY.value,
            payload=f"flood-{idx}",
        )


def cascade_collapse(engine: Any) -> None:
    """Multi-hop relay drop plus outer link loss forcing DTN buffering and rerouting."""
    engine.set_node_status("N2", NodeStatus.OFFLINE.value)
    engine.set_node_status("N4", NodeStatus.OFFLINE.value)
    for lid in ("R_A-N1", "N1-R_CORE", "R_A-N5", "N5-R_CORE"):
        engine.toggle_link(lid, loss_prob=0.45)
    engine.toggle_link("R_A-N3", loss_prob=0.15)


def key_compromise(engine: Any) -> None:
    """Revokes and rotates a compromised relay key and forces traffic onto healthy lanes."""
    crypto = getattr(engine, "crypto", None)
    if crypto is not None:
        if hasattr(crypto, "revoke_node"):
            crypto.revoke_node("N3")
        if hasattr(crypto, "rotate_key"):
            crypto.rotate_key("N3")
            crypto.revoke_node("N3")
    engine.set_node_status("N3", NodeStatus.COMPROMISED.value, tamper_rate=1.0, drop_rate=0.0)
    engine._emit(
        "NODE_STATUS_CHANGED",
        "N3",
        {"key_compromised": True, "action": "revoked_and_rotated"},
    )


# === ROUND 3 TWIST HOOK: edit here ===
def crisis_twist(engine: Any) -> None:
    """Combined jamming + compromised core relay; edit this single function for Round 3."""
    jamming_squeeze(engine)
    rogue_relay(engine)
    engine.toggle_link("R_A-N2", eavesdropped=True)


SCENARIO_REGISTRY: dict[str, Callable[[Any], None]] = {
    "baseline": baseline,
    "link_partition": link_partition,
    "rogue_relay": rogue_relay,
    "spy_and_cut": spy_and_cut,
    "jamming_squeeze": jamming_squeeze,
    "dos_flood": dos_flood,
    "cascade_collapse": cascade_collapse,
    "key_compromise": key_compromise,
    "crisis_twist": crisis_twist,
}


def register_all_scenarios(engine_or_bridge: Any) -> None:
    engine = getattr(engine_or_bridge, "engine", engine_or_bridge)
    for name, fn in SCENARIO_REGISTRY.items():
        if name == "baseline":
            continue
        engine.register_scenario(name, fn)
