from __future__ import annotations

from datetime import datetime, timezone

from .exts import db


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SimRun(db.Model):
    __tablename__ = "runs"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    scenario = db.Column(db.String(64), nullable=False, default="baseline")
    seed = db.Column(db.Integer, nullable=False, default=42)
    tick = db.Column(db.Integer, nullable=False, default=0)
    config_json = db.Column(db.Text, nullable=False, default="{}")
    metrics_json = db.Column(db.Text, nullable=False, default="{}")
    is_active = db.Column(db.Boolean, nullable=False, default=True, index=True)
    started_at = db.Column(db.DateTime, nullable=False, default=_utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=_utcnow, onupdate=_utcnow)


class PacketLog(db.Model):
    __tablename__ = "packets"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    run_id = db.Column(db.Integer, db.ForeignKey("runs.id", ondelete="CASCADE"), nullable=False, index=True)
    packet_id = db.Column(db.String(32), nullable=False, index=True)
    msg_id = db.Column(db.String(32), nullable=False, index=True)
    src = db.Column(db.String(32), nullable=False)
    dst = db.Column(db.String(32), nullable=False)
    priority = db.Column(db.String(24), nullable=False)
    payload_hex = db.Column(db.Text, nullable=False, default="")
    created_tick = db.Column(db.Integer, nullable=False, default=0)
    delivered_tick = db.Column(db.Integer, nullable=True)
    expires_tick = db.Column(db.Integer, nullable=False, default=0)
    ttl = db.Column(db.Integer, nullable=False, default=0)
    nonce = db.Column(db.String(32), nullable=False, default="")
    signature = db.Column(db.String(128), nullable=False, default="")
    route_history_json = db.Column(db.Text, nullable=False, default="[]")
    status = db.Column(db.String(24), nullable=False, index=True)
    is_tampered = db.Column(db.Boolean, nullable=False, default=False)
    group_id = db.Column(db.String(32), nullable=True, index=True)
    shard_index = db.Column(db.Integer, nullable=True)
    threshold = db.Column(db.Integer, nullable=True)
    total_shards = db.Column(db.Integer, nullable=True)
    codec_mode = db.Column(db.String(16), nullable=False, default="none")
    retries = db.Column(db.Integer, nullable=False, default=0)
    drop_reason = db.Column(db.String(64), nullable=True)

    __table_args__ = (
        db.UniqueConstraint("run_id", "packet_id", name="uq_packets_run_packet"),
    )


class NodeMetric(db.Model):
    __tablename__ = "node_metrics"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    run_id = db.Column(db.Integer, db.ForeignKey("runs.id", ondelete="CASCADE"), nullable=False, index=True)
    tick = db.Column(db.Integer, nullable=False, index=True)
    node_id = db.Column(db.String(32), nullable=False, index=True)
    label = db.Column(db.String(64), nullable=False)
    role = db.Column(db.String(24), nullable=False)
    x = db.Column(db.Float, nullable=False, default=0.0)
    y = db.Column(db.Float, nullable=False, default=0.0)
    status = db.Column(db.String(24), nullable=False)
    trust_score = db.Column(db.Float, nullable=False, default=1.0)
    anomaly_score = db.Column(db.Float, nullable=False, default=0.0)
    queue_depths_json = db.Column(db.Text, nullable=False, default="{}")
    drop_rate = db.Column(db.Float, nullable=False, default=0.0)
    tamper_rate = db.Column(db.Float, nullable=False, default=0.0)


class EventLogRow(db.Model):
    __tablename__ = "events"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    run_id = db.Column(db.Integer, db.ForeignKey("runs.id", ondelete="CASCADE"), nullable=False, index=True)
    event_uid = db.Column(db.String(32), nullable=False, index=True)
    tick = db.Column(db.Integer, nullable=False, index=True)
    type = db.Column(db.String(40), nullable=False, index=True)
    target_id = db.Column(db.String(64), nullable=False)
    detail_json = db.Column(db.Text, nullable=False, default="{}")

    __table_args__ = (
        db.UniqueConstraint("run_id", "event_uid", name="uq_events_run_uid"),
    )


class MetricsHistory(db.Model):
    __tablename__ = "metrics_history"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    run_id = db.Column(db.Integer, db.ForeignKey("runs.id", ondelete="CASCADE"), nullable=False, index=True)
    tick = db.Column(db.Integer, nullable=False, index=True)
    overall_pdr = db.Column(db.Float, nullable=False, default=0.0)
    sos_pdr = db.Column(db.Float, nullable=False, default=0.0)
    avg_latency = db.Column(db.Float, nullable=False, default=0.0)
    mttr_ticks = db.Column(db.Float, nullable=False, default=0.0)
    naive_pdr = db.Column(db.Float, nullable=False, default=0.0)
    naive_sos_pdr = db.Column(db.Float, nullable=False, default=0.0)
    tampers_blocked = db.Column(db.Integer, nullable=False, default=0)
    replays_blocked = db.Column(db.Integer, nullable=False, default=0)
    quarantined_count = db.Column(db.Integer, nullable=False, default=0)
    messages_reconstructed = db.Column(db.Integer, nullable=False, default=0)
    packets_queued = db.Column(db.Integer, nullable=False, default=0)
    metrics_json = db.Column(db.Text, nullable=False, default="{}")
