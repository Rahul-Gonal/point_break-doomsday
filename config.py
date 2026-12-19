from __future__ import annotations

import os
from dataclasses import asdict, dataclass
from typing import Any

try:
    import dotenv

    dotenv.load_dotenv()
except ImportError:
    dotenv = None

cwd = os.getcwd()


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
