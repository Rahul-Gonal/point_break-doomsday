# Möbius

A zero-trust, delay-tolerant mesh network simulator built for **Operation: Doomsday** (Wakanda Protocol — *The Broken Signal*, RV College of Engineering).

Möbius models interdimensional relay networks under hostile conditions: severed links, full partitions, eavesdropping, packet tampering, replay attacks, and sudden relay blackouts. Instead of relying on a static shortest-path graph, it combines store-and-forward DTN queues, real HMAC-SHA256 hop verification, byte-wise `GF(256)` Shamir Secret Sharing, and live EWMA trust scoring—all benchmarked in real time against a naive static Dijkstra baseline.

---

## Screenshots

> Drop your captured screenshots into `docs/screenshots/` using the filenames below.

| Main Command Dashboard (`/`) | Doom Protocol Replay (`/doom`) |
| :---: | :---: |
| ![Main Dashboard](docs/screenshots/dashboard_main.png) | ![Doom Protocol Replay](docs/screenshots/doom_replay.png) |
| *30-node organic mesh, live Bézier packet orbs, Min-Cut & Naive Dijkstra delta, SSE log stream* | *Isolated 5-universe relay blackout replay comparing unadapted static routing vs. adapted Möbius* |

| Vault & Eavesdropper Inspector | Chaos Engine & Sparklines |
| :---: | :---: |
| ![Vault and Hex Inspector](docs/screenshots/vault_hex.png) | ![Chaos and Benchmark](docs/screenshots/chaos_bench.png) |
| *Reconstructed `k`-of-`n` Shamir payloads and unreadable `< k` wiretapped hex captures* | *Live stochastic relay drops/flaps with rolling PDR and security sparklines* |

---

## What Problems It Solves

Standard routing protocols assume links stay up, relays are honest, and a single encrypted tunnel is enough. In degraded or adversarial networks, those assumptions break down fast:

1. **Silent packet loss during partitions** — When all outbound links drop, stateless routers discard traffic immediately. Möbius buffers packets in bounded priority queues (`CRITICAL_SOS > STATUS > TELEMETRY`), sheds low-priority telemetry under congestion (`sos_only` / `emergency_compact_mode`), and burst-flushes urgent traffic when a link recovers.
2. **Compromised relays & silent tampering** — A hijacked relay can flip bytes or replay old commands. Every hop verifies real HMAC-SHA256 signatures and per-sender nonces, attributes blame to the forwarding relay rather than the sender, decays trust via EWMA/Beta reputation, and auto-quarantines nodes once trust drops below `0.35`.
3. **Eavesdropping + simultaneous link failure** — Splitting `CRITICAL_SOS` payloads with real `GF(256)` Shamir Secret Sharing (default `3-of-5`) means an attacker tapping `< k` links sees only random noise while the destination still reconstructs the message if `n - k` paths collapse. When outages force too many shards onto one relay, Möbius flags `DEGRADED_SEPARATION` instead of hiding the bottleneck.
4. **False quarantines on lossy links** — `AdaptiveTrustDetector` separates benign link drops (soft-capped trust decay) from cryptographic tampering and replays, so noisy links don't get permanently blacklisted.
5. **Proof over hand-waving** — A shadow static Dijkstra counter runs on the exact same traffic and failure states in the background, reporting live `PDR`, `SOS survival`, and `intercepts exposed` deltas.

---

## Real-Life Impact

While framed around the Wakanda Protocol, the underlying architecture maps directly to real-world high-stakes networks:

* **Disaster & Post-Earthquake Comms:** Store-and-forward DTN queues with priority shedding keep emergency SOS coordinates alive across intermittent cellular/LoRa/satellite backhauls until a relay comes back online.
* **Tactical & Contested Mesh Networks:** Multi-path `k`-of-`n` secret sharing + hop-by-hop HMAC verification prevents a single compromised relay from reading or silently altering mission-critical orders.
* **Deep-Space & Remote IoT Telemetry:** Loss-aware, bandwidth-aware routing and TTL grace periods mirror Bundle Protocol / DTN principles used in maritime, arctic, and orbital links where continuous end-to-end connectivity cannot be guaranteed.
* **Network Resilience Testing:** The 22-column CSV timeline runner (`Replay` and `Fast Batch` modes) and dynamic link mutator let engineers replay deterministic failure scenarios and audit exact `p50`/`p95` latency, jitter, and MTTR from SQLite.

---

## Tech Stack

| Layer | Technology | Notes |
| :--- | :--- | :--- |
| **Backend & API** | Python 3, Flask 3.1, Flask-SQLAlchemy | Single-process threaded server (`use_reloader=False`), REST + native Server-Sent Events (`/api/stream`) |
| **Database** | SQLite (WAL mode) | `PRAGMA journal_mode=WAL`, `busy_timeout=15000`, batched per-tick writes across 5 tables (`runs`, `packets`, `node_metrics`, `events`, `metrics_history`) |
| **Networking Core** | Pure Python stdlib (`network/`) | Headless discrete-tick DTN engine, loss/trust/bandwidth-aware Dijkstra, vertex-disjoint Max-Flow Min-Cut (Edmonds-Karp) |
| **Cryptography** | Pure Python stdlib (`security/`) | HMAC-SHA256 signing + key rotation/revocation + bounded replay cache; byte-wise `GF(256)` Shamir Secret Sharing (`0x11B` poly) with embedded SHA-256 integrity tags |
| **Analytics** | Pure Python stdlib (`analytics/`) | EWMA + Beta-reputation trust detector, exact `p50`/`p95` latency & jitter tracker, seeded traffic generator, 10 crisis scenarios |
| **Frontend** | Jinja2, HTML5 Canvas 2D, Vanilla JS, Single-File CSS | Zero Node/Vite build step, zero external CDNs; runs completely offline with `EventSource` SSE + cursor-polling fallback |

---

## Project Structure

```text
.
├── run.py                  # Threaded Flask entry point (127.0.0.1:5000)
├── config.py               # Flask config, SimConfig, 9–40 node organic topology builder & Marvel universe labels
├── models.py               # Shared dataclasses (Node, Link, Packet, EventLog) & enums
├── network/                # Headless DTN simulation engine (zero Flask/SQLite imports)
│   ├── engine.py           # Discrete-tick loop, custody retries, eavesdrop & reassembly hooks
│   ├── router.py           # Trust/loss/bandwidth-aware Dijkstra + shard reuse penalty & separation audit
│   ├── dtn_node.py         # Priority DTNQueue + ReassemblyBuffer
│   ├── topology.py         # Undirected graph primitives
│   ├── adapters.py         # Stdlib fallback adapters & KPI aggregator
│   └── interfaces.py       # CryptoAdapter, ShardCodec, DetectorAdapter protocols
├── security/
│   ├── crypto.py           # HmacSecurityAdapter (sign, verify, key rotation/revocation, bounded nonce cache)
│   └── sharding.py         # ShamirGF256Codec (real GF(256) split/reconstruct + integrity check)
├── analytics/
│   ├── detector.py         # AdaptiveTrustDetector (EWMA + Beta reputation)
│   ├── metrics.py          # p50/p95 latency, jitter, exposure ratio, baseline advantage
│   ├── scenarios.py        # Built-in crisis presets + Round 3 crisis_twist hook
│   └── traffic.py          # Seeded synthetic traffic & DoS burst generator
├── app/
│   ├── __init__.py         # App factory, SQLite WAL setup, MobiusBridge init
│   ├── engine_bridge.py    # Thread-safe Flask/SQLite bridge, Min-Cut, Naive Dijkstra, Chaos, CSV runner
│   ├── doom_replay.py      # Isolated 5-universe Doom Protocol replay engine (Act 1 & Act 2)
│   ├── main.py             # REST API, SSE stream (/api/stream), / and /doom views
│   ├── models.py           # SQLAlchemy tables (SimRun, PacketLog, NodeMetric, EventLogRow, MetricsHistory)
│   ├── templates/          # index.html, doom.html
│   └── static/             # styles/main.css, styles/doom.css, js/main.js, js/doom.js, assets/
└── tests/                  # Unit & integration test suites
```

---

## Quick Start

### 1. Install Dependencies
```bash
python3 -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Run the Server
```bash
python3 run.py
```
* **Main Command Dashboard:** `http://127.0.0.1:5000/`
* **Doom Protocol 5-Universe Replay:** `http://127.0.0.1:5000/doom`

*(No `.env` file or external API keys are required—everything runs offline locally.)*

### 3. Run the Test Suite
```bash
python3 -m unittest discover -s tests -v
```
Covers networking (`test_network.py`), `GF(256)` Shamir & HMAC crypto (`test_security.py`), EWMA analytics (`test_analytics.py`), full Flask + SQLite + SSE lifecycle (`test_integration.py`), and isolated 5-universe Doom replays (`test_doom_replay.py`).

---

## Key Features & Endpoints

* **Interactive Mesh (`/`):** Scale from `9` to `40` nodes (`POST /api/topology/node-count`), shuffle organic layouts, click any node to set `SRC` / `VIA` / `DST` or inject faults (`Kill`, `Compromise`, `1-Shot Flip`, `Replay`), and inspect real-time Min-Cut disjoint path counts (`GET /api/topology/mincut`).
* **CSV Full-Scale Simulation (`POST /api/sim/import-csv`):** Upload a 22-column timeline CSV (`SEND`, `LINK_FAULT`, `NODE_FAULT`, `TAMPER_ONCE`, `REPLAY`, `CHAOS`, `CONFIG`, `SCENARIO`, `RESET`) in either **Replay 5m** mode (tick-by-tick visual playback with optional dynamic per-tick link mutation) or **Fast Batch** mode (chunked SQLite commits).
* **Doom Protocol Replay (`/doom`, `POST /api/doom/replay`):** Runs isolated 5-universe (`U1`–`U5`) step-by-step traces without mutating the main dashboard:
  * **Act 1 (`backbone_blackout`):** `U2` & `U4` go offline; 3-of-5 Shamir SOS reroutes via `U3`, catches a 1-byte un-resigned transit tamper on Shard #4 via HMAC, flags `DEGRADED_SEPARATION`, and reconstructs the exact payload.
  * **Act 2 (`reality_isolation`):** `U2` & `U3` go offline isolating `U1` (`0` paths); Möbius sheds telemetry, holds `CRITICAL_SOS` past raw `TTL=4` via isolation grace, and burst-flushes when `U2` recovers with zero false replay blocks.
* **Live Telemetry Stream (`GET /api/stream`):** Native Flask SSE (`text/event-stream`) with `Last-Event-ID` cursoring and automatic fallback to `GET /api/events?after_id=...`.