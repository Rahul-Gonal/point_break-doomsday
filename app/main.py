from __future__ import annotations

import json
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, render_template, request, stream_with_context
from sqlalchemy.exc import SQLAlchemyError

from .doom_replay import DEFAULT_PAYLOAD as DOOM_DEFAULT_PAYLOAD, DoomReplayRunner
from .engine_bridge import MobiusBridge
from .exts import db
from .models import MetricsHistory

index = Blueprint("index", __name__)


def _bridge() -> MobiusBridge:
    return current_app.extensions["mobius_bridge"]


def _json_body() -> dict[str, Any]:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


@index.route("/", methods=["GET"])
def index_page():
    return render_template("index.html")


@index.route("/api/state", methods=["GET"])
def api_state():
    src = request.args.get("src", "R_A")
    dst = request.args.get("dst", "R_CORE")
    return jsonify(_bridge().snapshot(src=src, dst=dst))

@index.route("/api/sim/step", methods=["POST"])
def api_sim_step():
  body = _json_body()
  try:
    ticks = int(body.get("ticks", 1))
    return jsonify(_bridge().step(ticks=ticks))
  except (ValueError, TypeError, KeyError) as exc:
    return jsonify({"error": str(exc)}), 400
  except SQLAlchemyError as exc:
    db.session.rollback()
    current_app.logger.exception("api_sim_step DB error: %s", exc)
    return jsonify({"error": f"Database error: {exc}"}), 500
  except Exception as exc:
    db.session.rollback()
    current_app.logger.exception("api_sim_step failed: %s", exc)
    return jsonify({"error": str(exc)}), 500

@index.route("/api/sim/reset", methods=["POST"])
def api_sim_reset():
    body = _json_body()
    try:
        scenario = str(body.get("scenario", "baseline"))
        seed_raw = body.get("seed")
        seed = int(seed_raw) if seed_raw not in (None, "") else None
        count_raw = body.get("node_count")
        node_count = int(count_raw) if count_raw not in (None, "") else None
        layout_raw = body.get("layout_seed")
        layout_seed = int(layout_raw) if layout_raw not in (None, "") else None
        return jsonify(
            _bridge().reset(
                scenario=scenario,
                seed=seed,
                node_count=node_count,
                layout_seed=layout_seed,
            )
        )
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": str(exc)}), 400


@index.route("/api/topology/node-count", methods=["POST"])
def api_topology_node_count():
    body = _json_body()
    try:
        count_raw = body.get("node_count")
        node_count = int(count_raw) if count_raw not in (None, "") else None
        layout_raw = body.get("layout_seed")
        layout_seed = int(layout_raw) if layout_raw not in (None, "") else None
        return jsonify(_bridge().set_node_count(node_count=node_count, layout_seed=layout_seed))
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": str(exc)}), 400


@index.route("/api/sim/import-csv", methods=["POST"])
def api_sim_import_csv():
    try:
        if "file" in request.files:
            up = request.files["file"]
            csv_text = up.read().decode("utf-8-sig")
            filename = up.filename or "simulation.csv"
            mode = str(request.form.get("mode", "replay"))
            dyn_raw = str(request.form.get("dynamic_links", "true")).strip().lower()
            dynamic_links = dyn_raw not in ("false", "0", "no", "off")
        else:
            body = _json_body()
            csv_text = str(body.get("csv_text", ""))
            if not csv_text.strip():
                raise ValueError("Missing CSV file or csv_text payload")
            filename = str(body.get("filename", "simulation.csv"))
            mode = str(body.get("mode", "replay"))
            dyn_val = body.get("dynamic_links", True)
            if isinstance(dyn_val, str):
                dynamic_links = dyn_val.strip().lower() not in ("false", "0", "no", "off")
            else:
                dynamic_links = bool(dyn_val)

        return jsonify(
            _bridge().import_csv(
                csv_text=csv_text,
                mode=mode,
                dynamic_links=dynamic_links,
                filename=filename,
            )
        )
    except (ValueError, TypeError, KeyError, UnicodeDecodeError) as exc:
        return jsonify({"error": str(exc)}), 400


@index.route("/api/sim/csv-status", methods=["GET"])
def api_sim_csv_status():
    return jsonify(_bridge().get_csv_status())


@index.route("/api/sim/csv-stop", methods=["POST"])
def api_sim_csv_stop():
    return jsonify(_bridge().stop_csv())


@index.route("/api/message/send", methods=["POST"])
def api_message_send():
    body = _json_body()
    try:
        res = _bridge().send_message(
            src=str(body.get("src", "R_A")),
            dst=str(body.get("dst", "R_CORE")),
            priority=str(body.get("priority", "STATUS")),
            payload=str(body.get("payload", "MOBIUS-SIGNAL")),
            split_mode=bool(body.get("split_mode", False)),
            k=int(body["k"]) if body.get("k") not in (None, "") else None,
            n=int(body["n"]) if body.get("n") not in (None, "") else None,
            ttl=int(body["ttl"]) if body.get("ttl") not in (None, "") else None,
            via_node=str(body["via_node"]) if body.get("via_node") else None,
            burst=int(body.get("burst", 1)),
        )
        return jsonify(res)
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": str(exc)}), 400


@index.route("/api/fault/link", methods=["POST"])
def api_fault_link():
    body = _json_body()
    try:
        link_id = str(body["link_id"])
        res = _bridge().toggle_link(
            link_id=link_id,
            is_up=body.get("is_up"),
            eavesdropped=body.get("eavesdropped"),
            loss_prob=float(body["loss_prob"]) if body.get("loss_prob") not in (None, "") else None,
            bandwidth_per_tick=int(body["bandwidth_per_tick"]) if body.get("bandwidth_per_tick") not in (None, "") else None,
            latency_ticks=int(body["latency_ticks"]) if body.get("latency_ticks") not in (None, "") else None,
        )
        return jsonify(res)
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": str(exc)}), 400


@index.route("/api/fault/node", methods=["POST"])
def api_fault_node():
    body = _json_body()
    try:
        res = _bridge().set_node_status(
            node_id=str(body["node_id"]),
            status=str(body["status"]),
            tamper_rate=float(body["tamper_rate"]) if body.get("tamper_rate") not in (None, "") else None,
            drop_rate=float(body["drop_rate"]) if body.get("drop_rate") not in (None, "") else None,
        )
        return jsonify(res)
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": str(exc)}), 400


@index.route("/api/fault/tamper-once", methods=["POST"])
def api_fault_tamper_once():
    body = _json_body()
    try:
        return jsonify(_bridge().arm_one_shot_tamper(str(body["node_id"])))
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": str(exc)}), 400


@index.route("/api/fault/replay", methods=["POST"])
def api_fault_replay():
    body = _json_body()
    try:
        pkt_id = str(body["packet_id"]) if body.get("packet_id") else None
        via_node = str(body["via_node"]) if body.get("via_node") else None
        return jsonify(_bridge().inject_replay(packet_id=pkt_id, via_node=via_node))
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": str(exc)}), 400


@index.route("/api/config/chaos", methods=["POST"])
def api_config_chaos():
    body = _json_body()
    try:
        return jsonify(_bridge().update_chaos(**body))
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": str(exc)}), 400


@index.route("/api/config/update", methods=["POST"])
def api_config_update():
    body = _json_body()
    try:
        return jsonify(_bridge().update_config(**body))
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": str(exc)}), 400


@index.route("/api/scenario/apply", methods=["POST"])
def api_scenario_apply():
    body = _json_body()
    try:
        name = str(body["name"])
        return jsonify(_bridge().apply_scenario(name))
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": str(exc)}), 400


@index.route("/api/traffic/toggle", methods=["POST"])
def api_traffic_toggle():
    body = _json_body()
    try:
        enabled = bool(body["enabled"]) if "enabled" in body and body["enabled"] is not None else None
        rate = int(body["rate_per_tick"]) if body.get("rate_per_tick") not in (None, "") else None
        ratio = float(body["sos_split_ratio"]) if body.get("sos_split_ratio") not in (None, "") else None
        return jsonify(
            _bridge().toggle_traffic(
                enabled=enabled,
                rate_per_tick=rate,
                sos_split_ratio=ratio,
            )
        )
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": str(exc)}), 400


@index.route("/api/events", methods=["GET"])
def api_events():
    after_id = request.args.get("after_id") or None
    limit = int(request.args.get("limit", 200))
    category = request.args.get("category") or None
    events = _bridge().get_events_since(after_id=after_id, limit=limit, category=category)
    return jsonify(
        {
            "run_id": _bridge().run_id,
            "events": events,
            "last_event_id": events[-1]["id"] if events else after_id,
        }
    )


@index.route("/api/stream", methods=["GET"])
def api_stream():
    bridge = _bridge()
    initial_after = request.headers.get("Last-Event-ID") or request.args.get("after_id") or None

    def generate():
        last_evt_id = initial_after
        known_run_id, known_version = bridge.get_state_version()
        idle_cycles = 0

        try:
            # Send initial backlog cursor batch
            init_events = bridge.get_events_since(after_id=last_evt_id, limit=120)
            if init_events:
                last_evt_id = init_events[-1]["id"]
                payload = json.dumps({"run_id": known_run_id, "events": init_events})
                yield f"id: {last_evt_id}\nevent: events\ndata: {payload}\n\n"

            while True:
                new_version = bridge.wait_for_version(known_version, timeout=0.6)
                cur_run_id, cur_version = bridge.get_state_version()

                if cur_run_id != known_run_id:
                    known_run_id = cur_run_id
                    known_version = cur_version
                    last_evt_id = None
                    reset_payload = json.dumps({"run_id": cur_run_id})
                    yield f"event: reset\ndata: {reset_payload}\n\n"
                    idle_cycles = 0
                    continue

                if new_version != known_version:
                    known_version = cur_version
                    events = bridge.get_events_since(after_id=last_evt_id, limit=200)
                    if events:
                        last_evt_id = events[-1]["id"]
                        payload = json.dumps({"run_id": cur_run_id, "events": events})
                        yield f"id: {last_evt_id}\nevent: events\ndata: {payload}\n\n"
                    else:
                        yield f"event: sync\ndata: {json.dumps({'run_id': cur_run_id, 'version': cur_version})}\n\n"
                    idle_cycles = 0
                else:
                    idle_cycles += 1
                    if idle_cycles >= 15:
                        yield ": keepalive\n\n"
                        idle_cycles = 0
        except (GeneratorExit, BrokenPipeError, ConnectionResetError):
            return
        finally:
            db.session.remove()

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@index.route("/api/metrics/history", methods=["GET"])
def api_metrics_history():
    bridge = _bridge()
    try:
        run_id = int(request.args.get("run_id", bridge.run_id))
        limit = max(1, min(int(request.args.get("limit", 120)), 500))
    except (ValueError, TypeError):
        run_id = bridge.run_id
        limit = 120

    try:
        with bridge._lock:
            rows = (
                MetricsHistory.query.filter_by(run_id=run_id)
                .order_by(MetricsHistory.id.desc())
                .limit(limit)
                .all()
            )
    except SQLAlchemyError as exc:
        db.session.rollback()
        current_app.logger.exception("metrics_history query failed: %s", exc)
        return jsonify({"run_id": run_id, "history": [], "warning": str(exc)}), 200

    rows.reverse()
    return jsonify(
        {
            "run_id": run_id,
            "history": [
                {
                    "tick": r.tick,
                    "overall_pdr": r.overall_pdr,
                    "sos_pdr": r.sos_pdr,
                    "avg_latency": r.avg_latency,
                    "mttr_ticks": r.mttr_ticks,
                    "naive_pdr": r.naive_pdr,
                    "naive_sos_pdr": r.naive_sos_pdr,
                    "tampers_blocked": r.tampers_blocked,
                    "replays_blocked": r.replays_blocked,
                    "quarantined_count": r.quarantined_count,
                    "messages_reconstructed": r.messages_reconstructed,
                    "packets_queued": r.packets_queued,
                }
                for r in rows
            ],
        }
    )

@index.route("/api/audit", methods=["GET"])
def api_audit():
    group_id = request.args.get("group_id") or None
    return jsonify(_bridge().get_audit(group_id=group_id))


@index.route("/api/topology/mincut", methods=["GET"])
def api_mincut():
    src = request.args.get("src", "R_A")
    dst = request.args.get("dst", "R_CORE")
    bridge = _bridge()
    snap = bridge.snapshot(src=src, dst=dst)
    return jsonify(snap["topology_health"])


@index.route("/doom", methods=["GET"])
def doom_page():
    return render_template("doom.html")


@index.route("/api/doom/replay", methods=["GET", "POST"])
def api_doom_replay():
    runner = DoomReplayRunner()
    try:
        if request.method == "GET":
            return jsonify(runner.run(act="backbone_blackout", payload=DOOM_DEFAULT_PAYLOAD))

        body = _json_body()
        act = str(body.get("act", "backbone_blackout"))
        payload = str(body.get("payload", DOOM_DEFAULT_PAYLOAD))
        if len(payload) > 160:
            return jsonify({"error": "payload must be <= 160 characters"}), 400

        split_raw = body.get("split_mode")
        split_mode = None if split_raw is None else bool(split_raw)
        inject_tamper = bool(body.get("inject_tamper", True))
        seed = int(body.get("seed", 42))
        k = int(body.get("k", 3))
        n = int(body.get("n", 5))
        if not (1 <= k <= n <= 5):
            return jsonify({"error": "require 1 <= k <= n <= 5"}), 400
        restore_raw = body.get("restore_tick", 7)
        restore_tick = max(3, min(15, int(restore_raw)))

        return jsonify(
            runner.run(
                act=act,
                payload=payload,
                split_mode=split_mode,
                inject_tamper=inject_tamper,
                seed=seed,
                k=k,
                n=n,
                restore_tick=restore_tick,
            )
        )
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": str(exc)}), 400
