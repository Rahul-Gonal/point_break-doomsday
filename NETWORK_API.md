# Mobius Networking Core API (`MeshEngine`)

Thread-safe discrete-tick DTN mesh engine (`network/engine.py`). All methods return pure JSON-serializable primitives.

## Flask Route -> Engine Method Mapping
- `GET /api/state` -> `engine.snapshot()`
  Keys: `tick, scenario, config, nodes, links, metrics, recent_events, recent_packets, eavesdrop_captures, group_exposure, separation_warnings, reconstructed_messages`
- `POST /api/sim/step` -> `engine.step(ticks: int = 1)`
  Keys: `tick, events, packet_updates, node_metrics, metrics`
- `POST /api/sim/reset` -> `engine.reset(scenario: str = "baseline", seed: int | None = None)` -> `snapshot()`
- `POST /api/message/send` -> `engine.send_message(src, dst, priority="STATUS", payload="ping", split_mode=False, k=None, n=None, ttl=None)` -> `list[PacketDict]`
- `POST /api/fault/link` -> `engine.toggle_link(link_id, is_up=None, eavesdropped=None, loss_prob=None, bandwidth_per_tick=None, latency_ticks=None)` -> `LinkDict`
- `POST /api/fault/node` -> `engine.set_node_status(node_id, status, tamper_rate=None, drop_rate=None)` -> `NodeDict`
- `POST /api/scenario/apply` -> `engine.apply_scenario(name: str)` -> `snapshot()`
  Presets: `baseline, link_partition, rogue_relay, spy_and_cut, jamming_squeeze, dos_flood, crisis_twist`
- `GET /api/audit` -> `engine.get_audit(group_id: str | None = None)`
  Keys: `group_id, packets, eavesdrop_captures, group_exposure, separation_warnings, reconstructed_messages`
- Helpers: `engine.update_config(**kwargs)`, `engine.inject_replay_packet(packet_id=None, via_node=None)`, `engine.arm_one_shot_tamper(node_id)`, `engine.register_scenario(name, fn)`, `engine.get_metrics()`

## SQLite Table-to-Dict Key Alignment
- `runs`: `tick` (`snap["tick"]`), `scenario` (`snap["scenario"]`), `seed` (`snap["config"]["seed"]`), `config_json` (`snap["config"]`), `metrics_json` (`snap["metrics"]`, keys: `overall_pdr, sos_pdr, avg_latency, mttr_ticks, packets_total, packets_delivered, packets_queued, packets_dropped, packets_expired, tampers_blocked, replays_blocked, quarantined_count, messages_reconstructed, codec_mode`)
- `packets`: `packet_id, msg_id, src, dst, priority, payload_hex, created_tick, delivered_tick, expires_tick, ttl, nonce, signature, route_history, status, is_tampered, group_id, shard_index, threshold, total_shards, codec_mode, retries, drop_reason`
- `node_metrics`: `id, label, role, x, y, status, trust_score, anomaly_score, queue_depths, drop_rate, tamper_rate`
- `events`: `id, tick, type, target_id, detail`
  Event types: `PACKET_SENT, PACKET_QUEUED, PACKET_FORWARDED, PACKET_DELIVERED, PACKET_DROPPED, PACKET_EXPIRED, TAMPER_DETECTED, REPLAY_BLOCKED, NODE_QUARANTINED, NODE_STATUS_CHANGED, LINK_CHANGED, EAVESDROP_CAPTURED, MESSAGE_RECONSTRUCTED, DEGRADED_SEPARATION, SCENARIO_APPLIED, CONFIG_UPDATED`

## Pluggable Security & Analytics Injection (Teammates 2 & 3)
1. Implement `CryptoAdapter` (`sign, verify, check_and_record_nonce, reset`), `ShardCodec` (`codec_mode, split, reconstruct`), or `DetectorAdapter` (`record_outcome, update_tick, reset`) from `network/interfaces.py`.
2. Pass instances directly: `engine = MeshEngine(crypto=my_crypto, shard_codec=my_codec, detector=my_detector)` (or expose `create_shard_codec` in `security/sharding.py` for auto-loading).
3. If omitted (`None`), `MeshEngine` automatically uses stdlib fallbacks in `network/adapters.py` (`DefaultHmacCrypto`, `StubShardCodec`, `RollingTrustDetector`).
