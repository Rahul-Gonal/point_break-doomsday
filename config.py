from __future__ import annotations

import csv
import math
import os
import random
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

try:
    import dotenv

    dotenv.load_dotenv()
except ImportError:
    dotenv = None

cwd = os.getcwd()

MIN_NODE_COUNT = 9
MAX_NODE_COUNT = 40
DEFAULT_NODE_COUNT = 30
CORE_NODE_IDS: tuple[str, ...] = ("R_A", "R_B", "R_C", "R_CORE", "N1", "N2", "N3", "N4", "N5")

_MARVEL_NAMES_CSV = Path(__file__).resolve().parent / "app" / "static" / "assets" / "marvel_multiverse_names.csv"
_FALLBACK_UNIVERSE_NAMES: tuple[str, ...] = (
    "Earth-616",
    "Earth-199999",
    "Earth-1610",
    "Earth-6160",
    "Earth-838",
    "Earth-828",
    "Earth-10005",
    "Earth-96283",
    "Earth-120703",
    "Earth-688",
    "Earth-65",
    "Earth-928",
    "Earth-2149",
    "Earth-89521",
    "Earth-295",
    "Earth-807128",
    "Earth-811",
    "Earth-982",
    "Earth-90214",
    "Earth-9997",
    "Earth-10011",
    "Earth-58163",
    "Earth-1218",
    "Earth-1127",
    "Earth-92131",
    "Earth-8096",
    "Earth-26496",
    "Earth-12041",
    "Earth-1048",
    "Earth-TRN130",
    "Earth-TRN194",
    "Sakaar",
    "Xandar",
    "Titan",
    "Vormir",
    "Knowhere",
    "Asgard",
    "Kamar-Taj",
    "TVA",
    "Wakanda Golden City",
)


@lru_cache(maxsize=1)
def load_marvel_multiverse_names() -> tuple[str, ...]:
    """Load Marvel multiverse names from CSV once, with a safe built-in fallback."""
    names: list[str] = []
    seen: set[str] = set()
    try:
        with _MARVEL_NAMES_CSV.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                nm = str(row.get("name", "")).strip()
                if nm and nm not in seen:
                    seen.add(nm)
                    names.append(nm)
    except OSError:
        names = []
    if len(names) < MAX_NODE_COUNT:
        for nm in _FALLBACK_UNIVERSE_NAMES:
            if nm not in seen:
                seen.add(nm)
                names.append(nm)
    return tuple(names)


def clamp_node_count(value: int | str | None) -> int:
    """Clamp dynamic mesh size to the CSV-safe range [9, 40]."""
    if value is None or value == "":
        return DEFAULT_NODE_COUNT
    return max(MIN_NODE_COUNT, min(MAX_NODE_COUNT, int(value)))


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "mobius-hackathon-local-secret")
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{cwd}/db.sqlite"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAIL_SERVER = "smtp.gmail.com"
    MAIL_PORT = 587
    MAIL_USE_TLS = True
    MAIL_USE_SSL = False
    MAIL_USERNAME = os.getenv("MAIL_USERNAME")
    MAIL_PASSWORD = os.getenv("MAIL_PASSWORD")


class DevelopmentConfig(Config):
    DEBUG = True
    FLASK_ENV = "development"
    ENV = "development"


class ProductionConfig(Config):
    DEBUG = False
    FLASK_ENV = "production"
    ENV = "production"


class TestConfig(Config):
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    DEBUG = False
    FLASK_ENV = "testing"
    ENV = "testing"


@dataclass
class SimConfig:
    seed: int = 42
    node_count: int = DEFAULT_NODE_COUNT
    layout_seed: int = 42
    default_ttl: int = 25
    max_queue_depth: int = 40
    drop_policy: str = "priority_oldest"  # "priority_oldest" | "drop_newest" | "sos_only"
    bandwidth_scaling: float = 1.0
    global_loss_multiplier: float = 1.0
    auto_quarantine: bool = True
    trust_quarantine_threshold: float = 0.35
    trust_decay_tamper: float = 0.35
    trust_decay_replay: float = 0.25
    trust_decay_drop: float = 0.12
    trust_recovery_rate: float = 0.02
    shard_reuse_penalty: float = 8.0
    default_k: int = 3
    default_n: int = 5
    allow_split_mode: bool = True
    emergency_compact_mode: bool = False
    custody_retry_sos: bool = True
    max_sos_retries: int = 2

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


DEFAULT_NODES: list[dict[str, Any]] = [
    # Original 4 endpoints
    {"id": "R_A", "label": "Reality-A", "role": "endpoint", "x": 8, "y": 50},
    {"id": "R_B", "label": "Sanctuary-B", "role": "endpoint", "x": 24, "y": 14},
    {"id": "R_C", "label": "Outpost-C", "role": "endpoint", "x": 76, "y": 86},
    {"id": "R_CORE", "label": "Wakanda-Core", "role": "endpoint", "x": 92, "y": 50},
    # Expanded 3 endpoints (left/right edges)
    {"id": "R_D", "label": "Sanctum-D", "role": "endpoint", "x": 10, "y": 18},
    {"id": "R_E", "label": "Bastion-E", "role": "endpoint", "x": 10, "y": 82},
    {"id": "R_F", "label": "Horizon-F", "role": "endpoint", "x": 90, "y": 18},
    # Original center relay column (x=48)
    {"id": "N1", "label": "N1", "role": "relay", "x": 48, "y": 12},
    {"id": "N2", "label": "N2", "role": "relay", "x": 48, "y": 31},
    {"id": "N3", "label": "N3", "role": "relay", "x": 48, "y": 50},
    {"id": "N4", "label": "N4", "role": "relay", "x": 48, "y": 69},
    {"id": "N5", "label": "N5", "role": "relay", "x": 48, "y": 88},
    # Left relay column (x=32)
    {"id": "N6", "label": "N6", "role": "relay", "x": 32, "y": 10},
    {"id": "N7", "label": "N7", "role": "relay", "x": 32, "y": 20},
    {"id": "N8", "label": "N8", "role": "relay", "x": 32, "y": 30},
    {"id": "N9", "label": "N9", "role": "relay", "x": 32, "y": 40},
    {"id": "N10", "label": "N10", "role": "relay", "x": 32, "y": 50},
    {"id": "N11", "label": "N11", "role": "relay", "x": 32, "y": 60},
    {"id": "N12", "label": "N12", "role": "relay", "x": 32, "y": 70},
    {"id": "N13", "label": "N13", "role": "relay", "x": 32, "y": 80},
    {"id": "N14", "label": "N14", "role": "relay", "x": 32, "y": 90},
    # Right relay column (x=64)
    {"id": "N15", "label": "N15", "role": "relay", "x": 64, "y": 10},
    {"id": "N16", "label": "N16", "role": "relay", "x": 64, "y": 20},
    {"id": "N17", "label": "N17", "role": "relay", "x": 64, "y": 30},
    {"id": "N18", "label": "N18", "role": "relay", "x": 64, "y": 40},
    {"id": "N19", "label": "N19", "role": "relay", "x": 64, "y": 50},
    {"id": "N20", "label": "N20", "role": "relay", "x": 64, "y": 60},
    {"id": "N21", "label": "N21", "role": "relay", "x": 64, "y": 70},
    {"id": "N22", "label": "N22", "role": "relay", "x": 64, "y": 80},
    {"id": "N23", "label": "N23", "role": "relay", "x": 64, "y": 90},
]


DEFAULT_LINKS: list[dict[str, Any]] = [
    # Fast center lane
    {"id": "R_A-N3", "u": "R_A", "v": "N3", "latency_ticks": 1, "bandwidth_per_tick": 3, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N3-R_CORE", "u": "N3", "v": "R_CORE", "latency_ticks": 1, "bandwidth_per_tick": 3, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    # Mid lanes
    {"id": "R_A-N2", "u": "R_A", "v": "N2", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N2-R_CORE", "u": "N2", "v": "R_CORE", "latency_ticks": 1, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_A-N4", "u": "R_A", "v": "N4", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N4-R_CORE", "u": "N4", "v": "R_CORE", "latency_ticks": 1, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    # Outer lanes
    {"id": "R_A-N1", "u": "R_A", "v": "N1", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N1-R_CORE", "u": "N1", "v": "R_CORE", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_A-N5", "u": "R_A", "v": "N5", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N5-R_CORE", "u": "N5", "v": "R_CORE", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    # Cross-links
    {"id": "N1-N2", "u": "N1", "v": "N2", "latency_ticks": 1, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N2-N3", "u": "N2", "v": "N3", "latency_ticks": 1, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N3-N4", "u": "N3", "v": "N4", "latency_ticks": 1, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N4-N5", "u": "N4", "v": "N5", "latency_ticks": 1, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    # Outpost links (original)
    {"id": "R_B-N1", "u": "R_B", "v": "N1", "latency_ticks": 1, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_B-N2", "u": "R_B", "v": "N2", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_C-N4", "u": "R_C", "v": "N4", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_C-N5", "u": "R_C", "v": "N5", "latency_ticks": 1, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_C-R_CORE", "u": "R_C", "v": "R_CORE", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    # Expanded endpoint links (latency_ticks >= 2, none incident to R_A)
    {"id": "R_D-N6", "u": "R_D", "v": "N6", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_D-N7", "u": "R_D", "v": "N7", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_D-R_B", "u": "R_D", "v": "R_B", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_E-N12", "u": "R_E", "v": "N12", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_E-N13", "u": "R_E", "v": "N13", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_E-N14", "u": "R_E", "v": "N14", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_F-N15", "u": "R_F", "v": "N15", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_F-N16", "u": "R_F", "v": "N16", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_F-R_CORE", "u": "R_F", "v": "R_CORE", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_B-N6", "u": "R_B", "v": "N6", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_B-N7", "u": "R_B", "v": "N7", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_C-N22", "u": "R_C", "v": "N22", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "R_C-N23", "u": "R_C", "v": "N23", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    # Left relay column ladder (N6..N14)
    {"id": "N6-N7", "u": "N6", "v": "N7", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N7-N8", "u": "N7", "v": "N8", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N8-N9", "u": "N8", "v": "N9", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N9-N10", "u": "N9", "v": "N10", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N10-N11", "u": "N10", "v": "N11", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N11-N12", "u": "N11", "v": "N12", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N12-N13", "u": "N12", "v": "N13", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N13-N14", "u": "N13", "v": "N14", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    # Right relay column ladder (N15..N23)
    {"id": "N15-N16", "u": "N15", "v": "N16", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N16-N17", "u": "N16", "v": "N17", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N17-N18", "u": "N17", "v": "N18", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N18-N19", "u": "N18", "v": "N19", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N19-N20", "u": "N19", "v": "N20", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N20-N21", "u": "N20", "v": "N21", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N21-N22", "u": "N21", "v": "N22", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N22-N23", "u": "N22", "v": "N23", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    # Left column -> Center column
    {"id": "N6-N1", "u": "N6", "v": "N1", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N7-N1", "u": "N7", "v": "N1", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N8-N2", "u": "N8", "v": "N2", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N9-N2", "u": "N9", "v": "N2", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N10-N3", "u": "N10", "v": "N3", "latency_ticks": 2, "bandwidth_per_tick": 3, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N11-N4", "u": "N11", "v": "N4", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N12-N4", "u": "N12", "v": "N4", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N13-N5", "u": "N13", "v": "N5", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N14-N5", "u": "N14", "v": "N5", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    # Center column -> Right column
    {"id": "N1-N15", "u": "N1", "v": "N15", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N1-N16", "u": "N1", "v": "N16", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N2-N17", "u": "N2", "v": "N17", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N2-N18", "u": "N2", "v": "N18", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N3-N19", "u": "N3", "v": "N19", "latency_ticks": 2, "bandwidth_per_tick": 3, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N4-N20", "u": "N4", "v": "N20", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N4-N21", "u": "N4", "v": "N21", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N5-N22", "u": "N5", "v": "N22", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N5-N23", "u": "N5", "v": "N23", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    # Right column -> R_CORE & cross-bypasses
    {"id": "N17-R_CORE", "u": "N17", "v": "R_CORE", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N19-R_CORE", "u": "N19", "v": "R_CORE", "latency_ticks": 2, "bandwidth_per_tick": 3, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N21-R_CORE", "u": "N21", "v": "R_CORE", "latency_ticks": 2, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N8-N17", "u": "N8", "v": "N17", "latency_ticks": 3, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N10-N19", "u": "N10", "v": "N19", "latency_ticks": 3, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
    {"id": "N12-N21", "u": "N12", "v": "N21", "latency_ticks": 3, "bandwidth_per_tick": 2, "loss_prob": 0.0, "is_up": True, "eavesdropped": False},
]


def _assign_multiverse_labels(nodes: list[dict[str, Any]], label_seed: int = 42) -> None:
    """Assign unique Marvel multiverse names deterministically without changing node IDs."""
    all_names = list(load_marvel_multiverse_names())
    pinned: dict[str, str] = {
        "R_A": "Earth-616",
        "R_CORE": "Earth-199999",
    }
    used: set[str] = set()
    for nd in nodes:
        if nd["id"] in pinned:
            name = pinned[nd["id"]]
            nd["label"] = name
            used.add(name)

    pool = [nm for nm in all_names if nm not in used]
    # Deterministically shuffle the iconic head slice so famous Earths appear prominently
    head_size = min(len(pool), max(MAX_NODE_COUNT + 4, 44))
    head = pool[:head_size]
    tail = pool[head_size:]
    rng = random.Random(label_seed)
    rng.shuffle(head)
    ordered_pool = head + tail

    # Canonical order keeps a node's universe name stable across slider changes & layout shuffles
    canonical_ids = [nd["id"] for nd in DEFAULT_NODES] + [f"N{i}" for i in range(24, 34)]
    label_map: dict[str, str] = {}
    idx = 0
    for cid in canonical_ids:
        if cid in pinned:
            label_map[cid] = pinned[cid]
            continue
        if idx < len(ordered_pool):
            label_map[cid] = ordered_pool[idx]
            idx += 1
        else:
            label_map[cid] = cid

    for nd in nodes:
        if nd["id"] not in pinned:
            nd["label"] = label_map.get(nd["id"], nd["id"])


def generate_organic_layout(nodes: list[dict[str, Any]], layout_seed: int = 42) -> None:
    """Place nodes organically with left/right anchors and force-directed minimum-distance repulsion."""
    rng = random.Random(layout_seed)
    anchors: dict[str, tuple[float, float]] = {
        "R_A": (7.0, 50.0),
        "R_CORE": (93.0, 50.0),
    }

    flank_slots: dict[str, tuple[float, float]] = {
        "R_B": (16.0, 20.0),
        "R_D": (13.0, 36.0),
        "R_E": (15.0, 76.0),
        "R_C": (84.0, 78.0),
        "R_F": (85.0, 24.0),
    }

    relays = [nd for nd in nodes if nd["id"] not in anchors and nd["role"] != "endpoint"]
    rng.shuffle(relays)

    # Spread relays across depth bands inside x in [24..76], y in [14..86]
    num_bands = 3 if len(relays) <= 18 else (4 if len(relays) <= 28 else 5)
    band_edges = [24.0 + i * (52.0 / num_bands) for i in range(num_bands + 1)]
    band_buckets: list[list[dict[str, Any]]] = [[] for _ in range(num_bands)]
    for i, nd in enumerate(relays):
        band_buckets[i % num_bands].append(nd)

    for b_idx, bucket in enumerate(band_buckets):
        bx0 = band_edges[b_idx] + 1.5
        bx1 = band_edges[b_idx + 1] - 1.5
        count = max(1, len(bucket))
        for r_idx, nd in enumerate(bucket):
            base_y = 14.0 + ((r_idx + 0.5) / count) * 72.0
            jitter_y = rng.uniform(-4.5, 4.5)
            nd["x"] = rng.uniform(bx0, max(bx0, bx1))
            nd["y"] = max(14.0, min(86.0, base_y + jitter_y))

    for nd in nodes:
        nid = nd["id"]
        if nid in anchors:
            nd["x"], nd["y"] = anchors[nid]
        elif nd["role"] == "endpoint":
            fx, fy = flank_slots.get(nid, (20.0 if rng.random() < 0.5 else 80.0, rng.uniform(16.0, 84.0)))
            nd["x"] = max(10.0, min(90.0, fx + rng.uniform(-3.0, 3.0)))
            nd["y"] = max(14.0, min(86.0, fy + rng.uniform(-4.0, 4.0)))

    # Run 36 iterations of minimum-distance repulsion (target >= 11.0 units)
    min_sep = 11.0 if len(nodes) <= 32 else 10.6
    iterations = 36
    for _ in range(iterations):
        disp: dict[str, list[float]] = {nd["id"]: [0.0, 0.0] for nd in nodes}
        for i in range(len(nodes)):
            a = nodes[i]
            ax, ay = float(a["x"]), float(a["y"])
            for j in range(i + 1, len(nodes)):
                b = nodes[j]
                bx, by = float(b["x"]), float(b["y"])
                dx = bx - ax
                dy = by - ay
                dist = math.hypot(dx, dy)
                if dist < 1e-4:
                    angle = rng.uniform(0.0, math.tau)
                    dx, dy, dist = math.cos(angle) * 0.1, math.sin(angle) * 0.1, 0.1
                if dist < min_sep:
                    push = (min_sep - dist) * 0.52
                    ux = dx / dist
                    uy = dy / dist
                    disp[a["id"]][0] -= ux * push
                    disp[a["id"]][1] -= uy * push
                    disp[b["id"]][0] += ux * push
                    disp[b["id"]][1] += uy * push

        for nd in nodes:
            nid = nd["id"]
            if nid in anchors:
                nd["x"], nd["y"] = anchors[nid]
                continue
            nx = float(nd["x"]) + disp[nid][0]
            ny = float(nd["y"]) + disp[nid][1]
            # Keep endpoints on outer flanks while preserving breathing room
            if nd["role"] == "endpoint":
                if flank_slots.get(nid, (50.0, 50.0))[0] < 50.0:
                    nx = max(10.0, min(22.0, nx))
                else:
                    nx = max(78.0, min(90.0, nx))
                ny = max(14.0, min(86.0, ny))
            else:
                nx = max(23.0, min(77.0, nx))
                ny = max(13.0, min(87.0, ny))
            nd["x"] = nx
            nd["y"] = ny

    for nd in nodes:
        nid = nd["id"]
        if nid in anchors:
            nd["x"], nd["y"] = anchors[nid]
        else:
            nd["x"] = round(max(8.0, min(92.0, float(nd["x"]))), 2)
            nd["y"] = round(max(12.0, min(88.0, float(nd["y"]))), 2)


def build_topology(
    node_count: int = DEFAULT_NODE_COUNT,
    layout_seed: int = 42,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Build CSV-safe topology for node_count in [9, 40] with Marvel names and organic layout."""
    count = clamp_node_count(node_count)
    by_id = {nd["id"]: dict(nd) for nd in DEFAULT_NODES}

    # Always include the 9 core nodes first
    nodes: list[dict[str, Any]] = [dict(by_id[nid]) for nid in CORE_NODE_IDS]

    # For 10..30, slice from the remaining existing 30-node pool (R_D..R_F, N6..N23)
    core_set = set(CORE_NODE_IDS)
    remaining_pool = [dict(nd) for nd in DEFAULT_NODES if nd["id"] not in core_set]
    if count > len(nodes):
        take = min(count - len(nodes), len(remaining_pool))
        nodes.extend(remaining_pool[:take])

    active_ids = {nd["id"] for nd in nodes}
    links: list[dict[str, Any]] = [
        dict(lk)
        for lk in DEFAULT_LINKS
        if lk["u"] in active_ids and lk["v"] in active_ids
    ]

    # For 31..40, generate additional relay nodes N24..N33 connected to 2-3 relays in N1..N23
    extra_needed = count - len(nodes)
    if extra_needed > 0:
        relay_candidates = [f"N{i}" for i in range(1, 24) if f"N{i}" in active_ids]
        ext_rng = random.Random(1337)
        existing_pairs = {(lk["u"], lk["v"]) for lk in links} | {(lk["v"], lk["u"]) for lk in links}
        for i in range(extra_needed):
            new_id = f"N{24 + i}"
            nodes.append({"id": new_id, "label": new_id, "role": "relay", "x": 50.0, "y": 50.0})
            degree = 2 if (i % 2 == 0) else 3
            degree = min(degree, len(relay_candidates))
            peers = ext_rng.sample(relay_candidates, degree)
            for peer in peers:
                if (new_id, peer) in existing_pairs:
                    continue
                existing_pairs.add((new_id, peer))
                existing_pairs.add((peer, new_id))
                links.append(
                    {
                        "id": f"{new_id}-{peer}",
                        "u": new_id,
                        "v": peer,
                        "latency_ticks": 2,
                        "bandwidth_per_tick": 2,
                        "loss_prob": 0.0,
                        "is_up": True,
                        "eavesdropped": False,
                    }
                )

    _assign_multiverse_labels(nodes, label_seed=42)
    generate_organic_layout(nodes, layout_seed=layout_seed)
    return nodes, links
