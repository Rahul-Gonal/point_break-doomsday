# MÖBIUS (Wakanda Protocol) — Demo Runbook

## Launch Locally
```bash
python3 run.py
```
Open `http://127.0.0.1:5000` (runs single-process threaded Flask + SQLite WAL, `use_reloader=False`, `CODEC: REAL`).

## 5-Step Judge Walkthrough
1. **Baseline Delivery**: Keep scenario on `Baseline`, click **Send 1** (`R_A → R_CORE`), press **+5**. Confirm `CODEC: REAL`, `MIN-CUT: 5`, and delivery along fastest relay `N3`.
2. **Partition / DTN Buffering & Flush**: Switch scenario to `Link Partition`. Send one `TELEMETRY`, one `STATUS`, and one `CRITICAL_SOS` message. Step **+2** to show store-and-forward queuing in the live topology, then toggle `R_A-N3` back up (bandwidth `1`) and step **+5** to verify `CRITICAL_SOS` flushes ahead of lower priorities.
3. **Rogue Relay Tamper + Quarantine**: Reset → select `Rogue Relay (N3)`. Send 2 `STATUS` packets and step **+4** after each. Watch `TAMPER_DETECTED` fire on `N3`, trust drop below `0.35`, `N3` turn `QUARANTINED`, and the 3rd packet automatically reroute around `N3`.
4. **Real GF(256) 3-of-5 Split Under `Spy & Cut`**: Reset → select `Spy & Cut`. Check **SPLIT** (`3 / 5`), pick `CRITICAL_SOS`, enter `SECRET-SHURI`, click **Send 1**, step **+8**. Open **Vault & Hex**: eavesdropped links capture `< 3` unintelligible GF(256) shares (`compromised_confidentiality: false`) while Wakanda-Core reconstructs `SECRET-SHURI`.
5. **Chaos / Doom Protocol Twist vs. Naive Dijkstra**: Select `Doom Protocol Twist` (or `Chaos Storm`), fire **Burst ×5**, step **+10**. Open **Chaos & Bench** to compare **Möbius PDR / SOS PDR** against **Naive Static Dijkstra**, including `pdr_delta`, `sos_delta`, and `exposures_prevented`.

## Registered-Domain Mapping
- **Web Dev**: Flask + SQLite WAL dashboard, threaded SSE live telemetry stream (`/api/stream`), Canvas 2D time-branching graph, and responsive tactical inspector.
- **Cybersecurity**: Stdlib HMAC-SHA256 packet auth with key rotation/revocation and bounded nonce replay protection (`security/crypto.py`) plus real byte-wise GF(256) Shamir `k-of-n` secret sharing with embedded SHA-256 integrity verification (`security/sharding.py`).
- **Data Analytics / Big Data**: EWMA/Beta adaptive trust detector separating benign link drops from crypto attacks (`analytics/detector.py`), exact `p50`/`p95` latency & jitter analytics (`analytics/metrics.py`), seeded traffic generator (`analytics/traffic.py`), and Shadow Naive-Dijkstra benchmarking.

## Round 3 Twist Hook
Edit **`analytics/scenarios.py` → `crisis_twist(engine)`** (marked `# === ROUND 3 TWIST HOOK: edit here ===`).
