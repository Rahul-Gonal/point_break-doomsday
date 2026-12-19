/* ==========================================================================
   MÖBIUS — Time-Branching DTN Command UI (Vanilla JS, Zero CDN)
   ========================================================================== */
(() => {
  "use strict";

  const STATE = {
    runId: 1,
    tick: 0,
    scenario: "baseline",
    config: {},
    nodes: [],
    links: [],
    metrics: {},
    topologyHealth: {},
    recentPackets: [],
    eavesdropCaptures: [],
    groupExposure: {},
    separationWarnings: [],
    reconstructedMessages: [],
    csvStatus: { active: false, executed_rows: 0, total_rows: 0, current_phase: "IDLE" },
    history: [],
    selectedType: null, // "node" | "link" | null
    selectedId: null,
    hoveredNodeId: null,
    clickMode: "inspect",
    playing: false,
    playTimer: null,
    stepping: false,
    lastEventId: null,
    seenEventIds: new Set(),
    logBuffer: [],
    logFilter: "ALL",
    autoScroll: true,
    sse: null,
    pollTimer: null,
    orbs: [],
    nodePixels: new Map(),
    linkCurves: new Map(),
    pulsePhase: 0,
    bootTime: performance.now(),
    toastTimer: null,
  };

  const REDUCED_MOTION =
    typeof window !== "undefined" &&
    window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const MAX_LOG_ROWS = 400;
  const EVENT_CAT = {
    PACKET_SENT: "ROUTE",
    PACKET_QUEUED: "ROUTE",
    PACKET_FORWARDED: "ROUTE",
    PACKET_DELIVERED: "ROUTE",
    PACKET_DROPPED: "ROUTE",
    PACKET_EXPIRED: "ROUTE",
    TAMPER_DETECTED: "CRYPTO",
    REPLAY_BLOCKED: "CRYPTO",
    EAVESDROP_CAPTURED: "CRYPTO",
    MESSAGE_RECONSTRUCTED: "SHARD",
    DEGRADED_SEPARATION: "SHARD",
    NODE_QUARANTINED: "PRUNE",
    NODE_STATUS_CHANGED: "PRUNE",
    LINK_CHANGED: "PRUNE",
    CHAOS_FAILURE: "CHAOS",
    CHAOS_RECOVERY: "CHAOS",
    SCENARIO_APPLIED: "CHAOS",
    CONFIG_UPDATED: "CHAOS",
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(val) {
    return String(val ?? "")
      .replace(/&/g, "\x26amp;")
      .replace(/</g, "\x26lt;")
      .replace(/>/g, "\x26gt;")
      .replace(/"/g, "\x26quot;")
      .replace(/'/g, "\x26#39;");
  }
  function pct(val) {
    const n = Number(val || 0);
    return `${(n * 100).toFixed(1)}%`;
  }

  function showToast(message, isError = false) {
    const el = $("toastBanner");
    if (!el) return;
    el.textContent = message;
    el.classList.toggle("is-error", isError);
    el.classList.remove("hidden");
    clearTimeout(STATE.toastTimer);
    STATE.toastTimer = setTimeout(() => el.classList.add("hidden"), 3400);
  }

  async function api(path, options = {}) {
    const resp = await fetch(path, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    let data = {};
    try {
      data = await resp.json();
    } catch (_err) {
      data = {};
    }
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  /* ------------------------------------------------------------------------
     State Sync & Hydration
     ------------------------------------------------------------------------ */
  function selectedPair() {
    return {
      src: $("selSrc").value || "R_A",
      dst: $("selDst").value || "R_CORE",
    };
  }

  async function loadFullState() {
    const { src, dst } = selectedPair();
    const snap = await api(`/api/state?src=${encodeURIComponent(src)}&dst=${encodeURIComponent(dst)}`);
    applySnapshot(snap);
    await loadHistory();
  }

  async function loadHistory() {
    try {
      const res = await api(`/api/metrics/history?run_id=${STATE.runId}&limit=120`);
      STATE.history = res.history || [];
      drawSparklines();
    } catch (_err) {
      // Ignore transient history fetch errors
    }
  }

  function applySnapshot(snap) {
    const resetRun = snap.run_id !== undefined && snap.run_id !== STATE.runId;
    if (resetRun) {
      STATE.runId = snap.run_id;
      STATE.orbs = [];
      STATE.seenEventIds.clear();
      STATE.logBuffer = [];
      STATE.lastEventId = null;
      $("logBody").innerHTML = "";
    }
    STATE.tick = snap.tick || 0;
    STATE.scenario = snap.scenario || "baseline";
    STATE.config = snap.config || {};
    STATE.nodes = snap.nodes || [];
    STATE.links = snap.links || [];
    STATE.metrics = snap.metrics || {};
    STATE.topologyHealth = snap.topology_health || {};
    STATE.recentPackets = snap.recent_packets || [];
    STATE.eavesdropCaptures = snap.eavesdrop_captures || [];
    STATE.groupExposure = snap.group_exposure || {};
    STATE.separationWarnings = snap.separation_warnings || [];
    STATE.reconstructedMessages = snap.reconstructed_messages || [];
    STATE.csvStatus = snap.csv_status || { active: false, executed_rows: 0, total_rows: 0, current_phase: "IDLE" };

    if (snap.recent_events && snap.recent_events.length) {
      appendEvents(snap.recent_events, false);
    }

    populateNodeSelectors();
    syncChaosControls();
    renderUI();
    recomputeGeometry();
  }

  function applyStepDelta(delta) {
    STATE.tick = delta.tick;
    if (delta.nodes) STATE.nodes = delta.nodes;
    if (delta.links) STATE.links = delta.links;
    if (delta.metrics) STATE.metrics = delta.metrics;
    if (delta.eavesdrop_captures) STATE.eavesdropCaptures = delta.eavesdrop_captures;
    if (delta.group_exposure) STATE.groupExposure = delta.group_exposure;
    if (delta.separation_warnings) STATE.separationWarnings = delta.separation_warnings;
    if (delta.reconstructed_messages) STATE.reconstructedMessages = delta.reconstructed_messages;
    if (delta.csv_status) {
      const wasActive = Boolean(STATE.csvStatus && STATE.csvStatus.active);
      STATE.csvStatus = delta.csv_status;
      if (wasActive && !delta.csv_status.active && STATE.playing) {
        setPlaying(false);
        showToast(`CSV replay finished (${delta.csv_status.executed_rows}/${delta.csv_status.total_rows} rows)`);
      }
    }

    if (delta.packet_updates && delta.packet_updates.length) {
      const byId = new Map(STATE.recentPackets.map((p) => [p.packet_id, p]));
      for (const pkt of delta.packet_updates) {
        byId.set(pkt.packet_id, pkt);
      }
      STATE.recentPackets = Array.from(byId.values()).slice(-200);
    }

    const events = delta.events || [];
    spawnOrbsFromEvents(events);
    appendEvents(events, true);

    const base = (STATE.metrics && STATE.metrics.baseline_comparison) || {};
    STATE.history.push({
      tick: STATE.tick,
      overall_pdr: STATE.metrics.overall_pdr || 0,
      sos_pdr: STATE.metrics.sos_pdr || 0,
      naive_pdr: base.naive_pdr || 0,
      packets_queued: STATE.metrics.packets_queued || 0,
      tampers_blocked: STATE.metrics.tampers_blocked || 0,
      quarantined_count: STATE.metrics.quarantined_count || 0,
    });
    if (STATE.history.length > 120) STATE.history.shift();

    renderUI();
    recomputeGeometry();
    drawSparklines();
  }

  async function refreshMinCut() {
    const { src, dst } = selectedPair();
    try {
      const health = await api(`/api/topology/mincut?src=${encodeURIComponent(src)}&dst=${encodeURIComponent(dst)}`);
      STATE.topologyHealth = health;
      renderKpis();
    } catch (_err) {
      // Ignore
    }
  }

  function populateNodeSelectors() {
    const selSrc = $("selSrc");
    const selDst = $("selDst");
    const selVia = $("selVia");
    const prevSrc = selSrc.value || "R_A";
    const prevDst = selDst.value || "R_CORE";
    const prevVia = selVia.value || "";

    const opts = STATE.nodes
      .map((n) => `<option value="${escapeHtml(n.id)}">${escapeHtml(n.id)}</option>`)
      .join("");
    selSrc.innerHTML = opts;
    selDst.innerHTML = opts;
    selVia.innerHTML = `<option value="">Auto</option>${opts}`;

    selSrc.value = STATE.nodes.some((n) => n.id === prevSrc) ? prevSrc : (STATE.nodes[0]?.id || "");
    selDst.value = STATE.nodes.some((n) => n.id === prevDst) ? prevDst : (STATE.nodes[3]?.id || STATE.nodes[0]?.id || "");
    selVia.value = STATE.nodes.some((n) => n.id === prevVia) ? prevVia : "";
  }

  function syncChaosControls() {
    const c = STATE.config || {};
    const enabled = Boolean(c.chaos_enabled);
    $("chkChaosEnabled").checked = enabled;
    $("chaosStateLabel").textContent = enabled ? "ON" : "OFF";
    $("chkProtectEndpoints").checked = c.chaos_protect_endpoints !== false;

    const failPct = Math.round((c.relay_fail_prob || 0) * 100);
    const recPct = Math.round((c.relay_recover_prob ?? 0.15) * 100);
    const flapPct = Math.round((c.link_flap_prob || 0) * 100);
    const flipPct = Math.round((c.spontaneous_tamper_prob || 0) * 100);

    $("rngRelayFail").value = failPct;
    $("valRelayFail").textContent = `${failPct}%`;
    $("rngRelayRecover").value = recPct;
    $("valRelayRecover").textContent = `${recPct}%`;
    $("rngLinkFlap").value = flapPct;
    $("valLinkFlap").textContent = `${flapPct}%`;
    $("rngBitFlip").value = flipPct;
    $("valBitFlip").textContent = `${flipPct}%`;
  }

  /* ------------------------------------------------------------------------
     Rendering: Top Bar, KPIs, Inspector, Vault, Benchmark
     ------------------------------------------------------------------------ */
  function renderUI() {
    renderHeader();
    renderKpis();
    renderWarnings();
    renderNodeMatrix();
    renderSelectionBox();
    renderLinkList();
    renderVaultTab();
    renderBenchmarkBars();
  }

  function renderHeader() {
    $("tickBadge").textContent = `T+${String(STATE.tick).padStart(3, "0")}`;
    $("runBadge").textContent = `RUN #${STATE.runId}`;

    const mode = String(STATE.metrics.codec_mode || "stub").toUpperCase();
    const codecEl = $("codecBadge");
    codecEl.textContent = `CODEC: ${mode}`;
    codecEl.classList.toggle("is-real", mode === "REAL");

    const scenSel = $("scenarioSelect");
    if (Array.from(scenSel.options).some((o) => o.value === STATE.scenario)) {
      scenSel.value = STATE.scenario;
    }

    const isCrisis = STATE.scenario !== "baseline";
    const toggle = $("btnCrisisToggle");
    toggle.classList.toggle("is-crisis", isCrisis);
    toggle.dataset.mode = isCrisis ? "crisis" : "baseline";
    $("crisisToggleLabel").textContent = isCrisis
      ? `DOOM: ${STATE.scenario.toUpperCase()}`
      : "DOOM PROTOCOL: OFF";

    renderCsvStatus();
  }

  function renderCsvStatus() {
    const st = STATE.csvStatus || {};
    const stopBtn = $("btnStopCsv");
    const badge = $("csvPhaseBadge");
    if (!stopBtn || !badge) return;

    const active = Boolean(st.active);
    const hasRows = Number(st.total_rows || 0) > 0;
    stopBtn.classList.toggle("hidden", !active);
    badge.classList.toggle("hidden", !active && !hasRows);
    if (active || hasRows) {
      const phase = String(st.current_phase || "IDLE").toUpperCase();
      badge.textContent = `CSV: ${phase} ${st.executed_rows || 0}/${st.total_rows || 0}`;
      badge.classList.toggle("is-done", !active);
    }

    const rngNodes = $("rngNodeCount");
    const valNodes = $("valNodeCount");
    if (rngNodes && valNodes) {
      const cfgCount = Number(STATE.config.node_count || STATE.nodes.length || 30);
      if (document.activeElement !== rngNodes) {
        rngNodes.value = String(cfgCount);
        valNodes.textContent = String(cfgCount);
      }
      rngNodes.disabled = active;
      const lbl = rngNodes.closest(".node-count-control");
      if (lbl) lbl.classList.toggle("is-disabled", active);
    }
  }

  function renderKpis() {
    const m = STATE.metrics || {};
    const b = m.baseline_comparison || {};
    const h = STATE.topologyHealth || {};

    $("kpiMobiusPdr").textContent = pct(b.total_messages ? b.mobius_pdr : m.overall_pdr);
    const pdrDelta = Number(b.pdr_delta || 0);
    const dEl = $("kpiPdrDelta");
    dEl.textContent = `Δ ${pdrDelta >= 0 ? "+" : ""}${(pdrDelta * 100).toFixed(0)}%`;
    dEl.classList.toggle("is-neg", pdrDelta < 0);
    $("kpiPktCounts").textContent = `${m.packets_delivered || 0} / ${m.packets_total || 0} pkt`;

    $("kpiSosPdr").textContent = pct(b.total_messages ? b.mobius_sos_pdr : m.sos_pdr);
    const sosDelta = Number(b.sos_delta || 0);
    const sdEl = $("kpiSosDelta");
    sdEl.textContent = `Δ ${sosDelta >= 0 ? "+" : ""}${(sosDelta * 100).toFixed(0)}%`;
    sdEl.classList.toggle("is-neg", sosDelta < 0);
    $("kpiReconstructed").textContent = `${m.messages_reconstructed || 0} vaults rebuilt`;

    $("kpiNaivePdr").textContent = pct(b.naive_pdr);
    $("kpiNaiveExposed").textContent = `${b.naive_intercepts_exposed || 0} EXPOSED`;
    $("kpiNaiveSos").textContent = `SOS: ${pct(b.naive_sos_pdr)}`;

    const minCut = h.min_cut_paths ?? 0;
    const kReq = h.threshold_k ?? (STATE.config.default_k || 3);
    $("kpiMinCut").textContent = String(minCut);
    const mcStatus = $("kpiMinCutStatus");
    const feasible = minCut >= kReq;
    mcStatus.textContent = feasible ? "SAFE" : "DEGRADED";
    mcStatus.className = `kpi-badge mono ${feasible ? "badge-gold" : "badge-crimson"}`;
    $("kpiMinCutPair").textContent = `${h.src || "R_A"} → ${h.dst || "R_CORE"} (k=${kReq})`;

    $("kpiTampers").textContent = String(m.tampers_blocked || 0);
    $("kpiReplays").textContent = `${m.replays_blocked || 0} REPLAY`;
    $("kpiQuarantined").textContent = `${m.quarantined_count || 0} pruned relays`;

    $("kpiLatency").textContent = `${Number(m.avg_latency || 0).toFixed(1)}t`;
    $("kpiQueued").textContent = `${m.packets_queued || 0} DTN Q`;
    $("kpiMttr").textContent = `MTTR: ${Number(m.mttr_ticks || 0).toFixed(1)}t`;
  }

  function renderWarnings() {
    const banner = $("separationBanner");
    if (!STATE.separationWarnings.length) {
      banner.classList.add("hidden");
      return;
    }
    const latest = STATE.separationWarnings[STATE.separationWarnings.length - 1];
    banner.textContent = `DEGRADED SEPARATION: Relay ${latest.relay_id} saw ${latest.shard_count}/${latest.threshold} shards (${latest.group_id})`;
    banner.classList.remove("hidden");
  }

  function renderNodeMatrix() {
    const wrap = $("nodeMatrix");
    wrap.innerHTML = STATE.nodes
      .map((n) => {
        const sel = STATE.selectedType === "node" && STATE.selectedId === n.id ? "is-selected" : "";
        const qSum = Object.values(n.queue_depths || {}).reduce((a, b) => a + Number(b || 0), 0);
        return `
          <button class="node-tile st-${escapeHtml(n.status)} ${sel}" data-node-id="${escapeHtml(n.id)}" title="${escapeHtml(n.id)} — ${escapeHtml(n.label)}" type="button">
            <div><strong>${escapeHtml(n.id)}</strong> · ${Math.round((n.trust_score || 0) * 100)}%</div>
            <div class="node-tile-sub">${escapeHtml(n.label)}</div>
            <div style="color:var(--text-tertiary)">${escapeHtml(n.status)}${qSum ? ` · Q:${qSum}` : ""}</div>
          </button>`;
      })
      .join("");
    wrap.querySelectorAll("[data-node-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        STATE.selectedType = "node";
        STATE.selectedId = btn.dataset.nodeId;
        renderNodeMatrix();
        renderSelectionBox();
      });
    });
  }

  function renderSelectionBox() {
    const box = $("selectionDetailBox");
    if (!STATE.selectedType || !STATE.selectedId) {
      box.innerHTML = `<div class="section-heading">SELECTION INSPECTOR</div><div class="empty-hint">Click any node or curved branch on the canvas to inspect or inject faults.</div>`;
      return;
    }

    if (STATE.selectedType === "node") {
      const node = STATE.nodes.find((n) => n.id === STATE.selectedId);
      if (!node) return;
      const trustPct = Math.round((node.trust_score || 0) * 100);
      const anomPct = Math.round((node.anomaly_score || 0) * 100);
      const trustColor = node.trust_score < 0.35 ? "var(--glow-red)" : node.trust_score < 0.7 ? "var(--glow-amber)" : "var(--glow-gold)";
      const q = node.queue_depths || {};
      box.innerHTML = `
        <div class="section-heading">NODE INSPECTOR</div>
        <div class="detail-card">
          <div class="detail-title">
            <span>${escapeHtml(node.id)} — ${escapeHtml(node.label)}</span>
            <span class="kpi-badge mono ${node.status === "QUARANTINED" ? "badge-crimson" : node.status === "COMPROMISED" ? "badge-amber" : "badge-gold"}">${escapeHtml(node.status)}</span>
          </div>
          <div class="mono" style="font-size:10px;color:var(--text-secondary)">TRUST ${trustPct}% · ANOMALY ${anomPct}% · ROLE: ${escapeHtml(node.role)}</div>
          <div class="meter"><span style="width:${trustPct}%;background:${trustColor}"></span></div>
          <div class="mono" style="font-size:10px;color:var(--text-tertiary)">DTN QUEUE — SOS: ${q.CRITICAL_SOS || 0} | STATUS: ${q.STATUS || 0} | TEL: ${q.TELEMETRY || 0}</div>
          <div class="action-grid">
            <button class="btn btn-mini" data-act="set-src" type="button">Set SRC</button>
            <button class="btn btn-mini" data-act="set-via" type="button">Set VIA</button>
            <button class="btn btn-mini" data-act="set-dst" type="button">Set DST</button>
            <button class="btn btn-mini" data-act="node-online" type="button">Pin Safe</button>
            <button class="btn btn-mini btn-danger" data-act="node-offline" type="button">Kill</button>
            <button class="btn btn-mini" data-act="node-rogue" type="button">Compromise</button>
            <button class="btn btn-mini" data-act="node-tamper-once" type="button">1-Shot Flip</button>
          </div>
        </div>`;

      box.querySelector('[data-act="set-src"]').onclick = () => { $("selSrc").value = node.id; refreshMinCut(); showToast(`SRC set to ${node.id}`); };
      box.querySelector('[data-act="set-via"]').onclick = () => { $("selVia").value = node.id; showToast(`VIA waypoint set to ${node.id}`); };
      box.querySelector('[data-act="set-dst"]').onclick = () => { $("selDst").value = node.id; refreshMinCut(); showToast(`DST set to ${node.id}`); };
      box.querySelector('[data-act="node-online"]').onclick = () => mutateNode(node.id, "ONLINE", 0, 0);
      box.querySelector('[data-act="node-offline"]').onclick = () => mutateNode(node.id, "OFFLINE");
      box.querySelector('[data-act="node-rogue"]').onclick = () => mutateNode(node.id, "COMPROMISED", 1.0, 0.0);
      box.querySelector('[data-act="node-tamper-once"]').onclick = () => armTamperOnce(node.id);
      return;
    }

    if (STATE.selectedType === "link") {
      const link = STATE.links.find((l) => l.id === STATE.selectedId);
      if (!link) return;
      const caps = STATE.eavesdropCaptures.filter((c) => c.link_id === link.id).slice(-5);
      box.innerHTML = `
        <div class="section-heading">LINK INSPECTOR</div>
        <div class="detail-card">
          <div class="detail-title">
            <span class="mono">${escapeHtml(link.id)}</span>
            <span class="kpi-badge mono ${link.is_up ? "badge-gold" : "badge-crimson"}">${link.is_up ? "UP" : "DOWN"}</span>
          </div>
          <div class="mono" style="font-size:10px;color:var(--text-secondary)">
            LAT ${link.latency_ticks}t · BW ${link.bandwidth_per_tick}/t · LOSS ${Math.round(link.loss_prob * 100)}% · TAP ${link.eavesdropped ? "ON" : "OFF"}
          </div>
          <div class="action-grid">
            <button class="btn btn-mini ${link.is_up ? "btn-danger" : "btn-primary"}" data-act="link-toggle" type="button">${link.is_up ? "Sever Link" : "Restore Link"}</button>
            <button class="btn btn-mini" data-act="link-tap" type="button">${link.eavesdropped ? "Untap Link" : "Eavesdrop"}</button>
            <button class="btn btn-mini" data-act="link-loss" type="button">Loss +25%</button>
            <button class="btn btn-mini" data-act="link-clean" type="button">Loss 0%</button>
          </div>
          ${caps.length ? `<div class="hex-dump">${caps.map((c) => `[T+${c.tick}] ${escapeHtml(c.packet_id)} s=${c.shard_index ?? "-"}: ${escapeHtml(c.payload_hex_preview)}`).join("<br>")}</div>` : ""}
        </div>`;

      box.querySelector('[data-act="link-toggle"]').onclick = () => mutateLink(link.id, { is_up: !link.is_up });
      box.querySelector('[data-act="link-tap"]').onclick = () => mutateLink(link.id, { eavesdropped: !link.eavesdropped });
      box.querySelector('[data-act="link-loss"]').onclick = () => mutateLink(link.id, { loss_prob: Math.min(1, Number((link.loss_prob + 0.25).toFixed(2))) });
      box.querySelector('[data-act="link-clean"]').onclick = () => mutateLink(link.id, { loss_prob: 0 });
    }
  }

  function renderLinkList() {
    const wrap = $("linkList");
    wrap.innerHTML = STATE.links
      .map((lk) => {
        const cls = `${lk.is_up ? "" : "is-down"} ${lk.eavesdropped ? "is-tapped" : ""}`;
        return `
          <div class="link-row ${cls}">
            <button class="btn btn-mini btn-ghost" style="text-align:left;padding:1px 4px" data-sel-link="${escapeHtml(lk.id)}" type="button">${escapeHtml(lk.id)}</button>
            <button class="btn btn-mini ${lk.is_up ? "" : "btn-danger"}" data-cut-link="${escapeHtml(lk.id)}" type="button">${lk.is_up ? "UP" : "CUT"}</button>
            <button class="btn btn-mini" style="${lk.eavesdropped ? "border-color:var(--glow-violet);color:var(--glow-violet)" : ""}" data-tap-link="${escapeHtml(lk.id)}" type="button">${lk.eavesdropped ? "TAP" : "eye"}</button>
          </div>`;
      })
      .join("");
    wrap.querySelectorAll("[data-sel-link]").forEach((b) => {
      b.onclick = () => { STATE.selectedType = "link"; STATE.selectedId = b.dataset.selLink; renderSelectionBox(); };
    });
    wrap.querySelectorAll("[data-cut-link]").forEach((b) => {
      b.onclick = () => {
        const lk = STATE.links.find((l) => l.id === b.dataset.cutLink);
        if (lk) mutateLink(lk.id, { is_up: !lk.is_up });
      };
    });
    wrap.querySelectorAll("[data-tap-link]").forEach((b) => {
      b.onclick = () => {
        const lk = STATE.links.find((l) => l.id === b.dataset.tapLink);
        if (lk) mutateLink(lk.id, { eavesdropped: !lk.eavesdropped });
      };
    });
  }

  function renderVaultTab() {
    const vWrap = $("vaultList");
    if (!STATE.reconstructedMessages.length) {
      vWrap.innerHTML = `<div class="empty-hint">No ShuriSplit messages reconstructed yet. Enable SPLIT and send CRITICAL_SOS.</div>`;
    } else {
      vWrap.innerHTML = STATE.reconstructedMessages
        .slice()
        .reverse()
        .map(
          (r) => `
          <div class="info-card is-cyan">
            <div class="mono" style="font-size:10px;color:var(--glow-cyan)">${escapeHtml(r.group_id)} · ${escapeHtml(r.src)} → ${escapeHtml(r.dst)} (T+${r.tick})</div>
            <div style="font-weight:700;margin:3px 0">${escapeHtml(r.text)}</div>
            <div class="mono" style="font-size:10px;color:var(--text-secondary)">Shards [${escapeHtml((r.shards_used || []).join(","))}] · ${r.threshold}/${r.total_shards} · codec: ${escapeHtml(r.codec_mode)}</div>
          </div>`
        )
        .join("");
    }

    const eWrap = $("eavesdropList");
    const exps = Object.values(STATE.groupExposure || {});
    if (!exps.length && !STATE.eavesdropCaptures.length) {
      eWrap.innerHTML = `<div class="empty-hint">No intercepted frames yet. Tap any branch to inspect eavesdropper exposure.</div>`;
    } else {
      const expHtml = exps
        .map((ex) => {
          const safe = !ex.compromised_confidentiality;
          return `
            <div class="info-card ${safe ? "is-violet" : "is-danger"}">
              <div class="mono" style="font-size:10px;color:${safe ? "var(--glow-violet)" : "#FCA5A5"}">
                ${escapeHtml(ex.group_id)} · ${ex.captured_shards.length}/${ex.threshold} captured — ${safe ? "UNREADABLE NOISE" : "CONFIDENTIALITY BREACHED"}
              </div>
              <div class="mono" style="font-size:10px;color:var(--text-tertiary)">Links: ${escapeHtml((ex.links || []).join(", "))}</div>
            </div>`;
        })
        .join("");
      const capHtml = STATE.eavesdropCaptures
        .slice(-10)
        .reverse()
        .map(
          (c) => `
          <div class="info-card is-violet">
            <div class="mono" style="font-size:10px">[T+${c.tick}] ${escapeHtml(c.link_id)} · ${escapeHtml(c.packet_id)} (s=${c.shard_index ?? "-"})</div>
            <div class="hex-dump">${escapeHtml(c.payload_hex_preview)}</div>
          </div>`
        )
        .join("");
      eWrap.innerHTML = expHtml + capHtml;
    }

    const pWrap = $("packetList");
    if (!STATE.recentPackets.length) {
      pWrap.innerHTML = `<div class="empty-hint">No packets dispatched.</div>`;
    } else {
      pWrap.innerHTML = STATE.recentPackets
        .slice(-20)
        .reverse()
        .map((p) => {
          const bad = ["TAMPERED", "REPLAY_BLOCKED", "DROPPED", "EXPIRED"].includes(p.status);
          return `
            <div class="info-card ${bad ? "is-danger" : p.group_id ? "is-cyan" : ""}" style="font-size:10px">
              <div><strong>${escapeHtml(p.packet_id)}</strong> [${escapeHtml(p.priority)}] · ${escapeHtml(p.status)}</div>
              <div style="color:var(--text-secondary)">${escapeHtml((p.route_history || []).join(" → "))}</div>
              <div style="color:var(--text-tertiary)">sig: ${escapeHtml((p.signature || "").slice(0, 14))}… · nonce: ${escapeHtml((p.nonce || "").slice(0, 8))} · ttl:${p.ttl}${p.drop_reason ? ` · ${escapeHtml(p.drop_reason)}` : ""}</div>
            </div>`;
        })
        .join("");
    }
  }

  function renderBenchmarkBars() {
    const b = (STATE.metrics && STATE.metrics.baseline_comparison) || {};
    const items = [
      { label: "Möbius Message PDR", val: b.mobius_pdr || 0, color: "var(--glow-gold)" },
      { label: "Naive Static Dijkstra PDR", val: b.naive_pdr || 0, color: "var(--glow-red)" },
      { label: "Möbius SOS Survival", val: b.mobius_sos_pdr || 0, color: "var(--glow-cyan)" },
      { label: "Naive SOS Survival", val: b.naive_sos_pdr || 0, color: "var(--brand-signal)" },
    ];
    $("benchmarkBars").innerHTML = items
      .map(
        (it) => `
        <div>
          <div class="bench-row-label"><span>${escapeHtml(it.label)}</span><span>${pct(it.val)}</span></div>
          <div class="meter"><span style="width:${Math.round(it.val * 100)}%;background:${it.color}"></span></div>
        </div>`
      )
      .join("") +
      `<div style="color:var(--text-secondary);margin-top:4px">Messages tracked: ${b.total_messages || 0} · Exposed (Naive vs Möbius): <strong style="color:#FCA5A5">${b.naive_intercepts_exposed || 0}</strong> vs <strong style="color:var(--glow-cyan)">${b.mobius_exposures || 0}</strong></div>`;
  }

  /* ------------------------------------------------------------------------
     API Mutation Actions
     ------------------------------------------------------------------------ */
  async function stepTicks(count = 1) {
    if (STATE.stepping) return;
    STATE.stepping = true;
    try {
      const delta = await api("/api/sim/step", { method: "POST", body: JSON.stringify({ ticks: count }) });
      applyStepDelta(delta);
    } catch (err) {
      showToast(err.message, true);
      setPlaying(false);
    } finally {
      STATE.stepping = false;
    }
  }

  function setPlaying(shouldPlay) {
    STATE.playing = shouldPlay;
    $("btnPlayPause").textContent = shouldPlay ? "⏸ Pause" : "▶ Play";
    clearInterval(STATE.playTimer);
    if (shouldPlay) {
      const ms = Number($("speedSelect").value || 850);
      STATE.playTimer = setInterval(() => stepTicks(1), ms);
    }
  }

  async function fireMessage(burst = 1) {
    const body = {
      src: $("selSrc").value,
      dst: $("selDst").value,
      via_node: $("selVia").value || null,
      priority: $("selPriority").value,
      payload: $("inpPayload").value || "WAKANDA-BEACON",
      split_mode: $("chkSplit").checked,
      k: Number($("inpK").value || 3),
      n: Number($("inpN").value || 5),
      burst,
    };
    try {
      const res = await api("/api/message/send", { method: "POST", body: JSON.stringify(body) });
      showToast(res.note || `Sent ${res.packets.length} frame(s) from ${body.src} → ${body.dst}`);
      if (!STATE.playing) {
        await loadFullState();
      } else {
        STATE.topologyHealth = res.topology_health || STATE.topologyHealth;
        STATE.metrics = res.metrics || STATE.metrics;
        renderKpis();
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function mutateNode(nodeId, status, tamperRate = null, dropRate = null) {
    try {
      const payload = { node_id: nodeId, status };
      if (tamperRate !== null) payload.tamper_rate = tamperRate;
      if (dropRate !== null) payload.drop_rate = dropRate;
      await api("/api/fault/node", { method: "POST", body: JSON.stringify(payload) });
      showToast(`${nodeId} → ${status}`);
      await loadFullState();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function armTamperOnce(nodeId) {
    try {
      await api("/api/fault/tamper-once", { method: "POST", body: JSON.stringify({ node_id: nodeId }) });
      showToast(`1-shot bit-flip armed on ${nodeId}`);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function mutateLink(linkId, changes) {
    try {
      await api("/api/fault/link", { method: "POST", body: JSON.stringify({ link_id: linkId, ...changes }) });
      await loadFullState();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function applyScenario(name) {
    try {
      const snap = await api("/api/scenario/apply", { method: "POST", body: JSON.stringify({ name }) });
      applySnapshot(snap);
      await loadHistory();
      showToast(`Scenario applied: ${name}`);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function pushChaosConfig() {
    const payload = {
      chaos_enabled: $("chkChaosEnabled").checked,
      relay_fail_prob: Number($("rngRelayFail").value) / 100,
      relay_recover_prob: Number($("rngRelayRecover").value) / 100,
      link_flap_prob: Number($("rngLinkFlap").value) / 100,
      spontaneous_tamper_prob: Number($("rngBitFlip").value) / 100,
      chaos_protect_endpoints: $("chkProtectEndpoints").checked,
    };
    $("chaosStateLabel").textContent = payload.chaos_enabled ? "ON" : "OFF";
    $("valRelayFail").textContent = `${$("rngRelayFail").value}%`;
    $("valRelayRecover").textContent = `${$("rngRelayRecover").value}%`;
    $("valLinkFlap").textContent = `${$("rngLinkFlap").value}%`;
    $("valBitFlip").textContent = `${$("rngBitFlip").value}%`;
    try {
      const res = await api("/api/config/chaos", { method: "POST", body: JSON.stringify(payload) });
      STATE.config = res.config || STATE.config;
    } catch (err) {
      showToast(err.message, true);
    }
  }

  /* ------------------------------------------------------------------------
     SSE Direct Log Stream (+ Automatic Cursor Polling Fallback)
     ------------------------------------------------------------------------ */
  function appendEvents(events, renderImmediately = true) {
    const body = $("logBody");
    let added = 0;
    for (const evt of events) {
      if (!evt || STATE.seenEventIds.has(evt.id)) continue;
      STATE.seenEventIds.add(evt.id);
      STATE.lastEventId = evt.id;
      const cat = evt.category || EVENT_CAT[evt.type] || "ROUTE";
      STATE.logBuffer.push({ ...evt, category: cat });
      added += 1;
    }
    if (STATE.logBuffer.length > MAX_LOG_ROWS) {
      STATE.logBuffer.splice(0, STATE.logBuffer.length - MAX_LOG_ROWS);
    }
    if (added > 0 && renderImmediately) {
      renderLogRows();
    } else if (added > 0 && body.childElementCount === 0) {
      renderLogRows();
    }
  }

  function renderLogRows() {
    const body = $("logBody");
    const filter = STATE.logFilter;
    const rows = filter === "ALL" ? STATE.logBuffer : STATE.logBuffer.filter((e) => e.category === filter);
    body.innerHTML = rows
      .map((e) => {
        const detail = typeof e.detail === "string" ? e.detail : JSON.stringify(e.detail || {});
        return `<div class="log-line">
          <span class="log-tick">T+${String(e.tick).padStart(3, "0")}</span>
          <span class="log-id">${escapeHtml(e.id)}</span>
          <span class="cat-${escapeHtml(e.category)}">[${escapeHtml(e.category)}]</span>
          <span class="cat-${escapeHtml(e.category)}">${escapeHtml(e.type)}</span>
          <span class="log-detail">${escapeHtml(e.target_id)} · ${escapeHtml(detail)}</span>
        </div>`;
      })
      .join("");
    if (STATE.autoScroll) {
      body.scrollTop = body.scrollHeight;
    }
  }

  function setStreamStatus(mode) {
    const dot = $("streamDot");
    const txt = $("streamStatus");
    dot.classList.remove("is-live", "is-poll");
    if (mode === "live") {
      dot.classList.add("is-live");
      txt.textContent = "SSE LIVE";
    } else if (mode === "poll") {
      dot.classList.add("is-poll");
      txt.textContent = "CURSOR POLL";
    } else {
      txt.textContent = "RECONNECTING";
    }
  }

  function startLogStream() {
    if (typeof EventSource === "undefined") {
      startCursorFallback();
      return;
    }
    const url = STATE.lastEventId
      ? `/api/stream?after_id=${encodeURIComponent(STATE.lastEventId)}`
      : "/api/stream";
    const es = new EventSource(url);
    STATE.sse = es;

    es.onopen = () => {
      setStreamStatus("live");
      clearInterval(STATE.pollTimer);
      STATE.pollTimer = null;
    };

    es.addEventListener("events", (e) => {
      try {
        const data = JSON.parse(e.data);
        if (data.run_id === STATE.runId && data.events) {
          appendEvents(data.events, true);
        }
      } catch (_err) {
        // Ignore malformed frame
      }
    });

    es.addEventListener("reset", async () => {
      STATE.orbs = [];
      STATE.seenEventIds.clear();
      STATE.logBuffer = [];
      STATE.lastEventId = null;
      await loadFullState();
    });

    es.onerror = () => {
      setStreamStatus("poll");
      startCursorFallback();
    };
  }

  function startCursorFallback() {
    if (STATE.pollTimer) return;
    STATE.pollTimer = setInterval(async () => {
      try {
        const q = STATE.lastEventId ? `?after_id=${encodeURIComponent(STATE.lastEventId)}` : "";
        const res = await api(`/api/events${q}`);
        if (res.run_id === STATE.runId && res.events) {
          appendEvents(res.events, true);
        }
      } catch (_err) {
        // Ignore transient offline error
      }
    }, 1500);
  }

  /* ------------------------------------------------------------------------
     Time-Branching Canvas 2D Engine (Cubic Bézier Curves + Glowing Orbs)
     ------------------------------------------------------------------------ */
  const canvas = $("meshCanvas");
  const ctx = canvas.getContext("2d");

  function resizeCanvas() {
    const wrap = $("canvasWrap");
    const rect = wrap.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.max(1, Math.round(rect.width * dpr));
    canvas.height = Math.max(1, Math.round(rect.height * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    recomputeGeometry();
  }

  function recomputeGeometry() {
    const w = canvas.clientWidth || 800;
    const h = canvas.clientHeight || 400;
    const padX = Math.max(66, w * 0.075);
    const padY = Math.max(54, h * 0.12);

    STATE.nodePixels.clear();
    for (const n of STATE.nodes) {
      const x = padX + (n.x / 100) * (w - padX * 2);
      const y = padY + (n.y / 100) * (h - padY * 2);
      STATE.nodePixels.set(n.id, { x, y });
    }

    STATE.linkCurves.clear();
    for (const lk of STATE.links) {
      const p0 = STATE.nodePixels.get(lk.u);
      const p3 = STATE.nodePixels.get(lk.v);
      if (!p0 || !p3) continue;
      let cp1;
      let cp2;
      if (Math.abs(p3.x - p0.x) < 28) {
        const bend = 46;
        cp1 = { x: p0.x + bend, y: p0.y + (p3.y - p0.y) * 0.25 };
        cp2 = { x: p3.x + bend, y: p3.y - (p3.y - p0.y) * 0.25 };
      } else {
        const dx = p3.x - p0.x;
        cp1 = { x: p0.x + dx * 0.48, y: p0.y };
        cp2 = { x: p3.x - dx * 0.48, y: p3.y };
      }
      STATE.linkCurves.set(lk.id, { p0, cp1, cp2, p3, u: lk.u, v: lk.v });
    }
  }

  function cubicPoint(curve, t) {
    const u = 1 - t;
    const tt = t * t;
    const uu = u * u;
    const uuu = uu * u;
    const ttt = tt * t;
    return {
      x: uuu * curve.p0.x + 3 * uu * t * curve.cp1.x + 3 * u * tt * curve.cp2.x + ttt * curve.p3.x,
      y: uuu * curve.p0.y + 3 * uu * t * curve.cp1.y + 3 * u * tt * curve.cp2.y + ttt * curve.p3.y,
    };
  }

  function spawnOrbsFromEvents(events) {
    const pktMap = new Map(STATE.recentPackets.map((p) => [p.packet_id, p]));
    const speedMs = Number($("speedSelect").value || 850);
    const dur = Math.max(420, Math.min(950, speedMs * 0.92));
    for (const evt of events) {
      if (evt.type === "PACKET_FORWARDED" && evt.detail) {
        const lk = STATE.links.find(
          (l) =>
            l.id === evt.detail.link_id ||
            (l.u === evt.target_id && l.v === evt.detail.next_hop) ||
            (l.v === evt.target_id && l.u === evt.detail.next_hop)
        );
        if (!lk) continue;
        const pkt = pktMap.get(evt.detail.packet_id);
        let color = "#FDE68A";
        if (pkt) {
          if (pkt.is_tampered) color = "#EF4444";
          else if (pkt.group_id || pkt.priority === "CRITICAL_SOS") color = "#22D3EE";
          else if (pkt.priority === "TELEMETRY") color = "#9A9393";
        }
        STATE.orbs.push({
          linkId: lk.id,
          reverse: lk.u !== evt.target_id,
          color,
          start: performance.now(),
          duration: dur,
          radius: pkt && (pkt.group_id || pkt.priority === "CRITICAL_SOS") ? 5 : 4,
        });
      }
    }
    if (STATE.orbs.length > 90) STATE.orbs.splice(0, STATE.orbs.length - 90);
  }

  function drawMeshFrame(now) {
    const w = canvas.clientWidth || 800;
    const h = canvas.clientHeight || 400;
    STATE.pulsePhase = now * 0.003;
    const bootRaw = REDUCED_MOTION ? 1 : Math.min(1, Math.max(0, (now - STATE.bootTime) / 450));
    const bootAlpha = 1 - Math.pow(1 - bootRaw, 3);

    ctx.clearRect(0, 0, w, h);

    // Subtle spatial grid dots
    ctx.fillStyle = "rgba(154, 147, 147, 0.09)";
    for (let x = 24; x < w; x += 40) {
      for (let y = 24; y < h; y += 40) {
        ctx.fillRect(x, y, 1, 1);
      }
    }

    // Horizontal Redline Threshold Bands (Trust < 0.35)
    const topBandY = 26;
    const botBandY = h - 26;
    ctx.save();
    ctx.strokeStyle = "rgba(200, 29, 37, 0.45)";
    ctx.lineWidth = 1;
    ctx.setLineDash([6, 6]);
    ctx.beginPath();
    ctx.moveTo(0, topBandY);
    ctx.lineTo(w, topBandY);
    ctx.moveTo(0, botBandY);
    ctx.lineTo(w, botBandY);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = "rgba(200, 29, 37, 0.65)";
    ctx.font = '600 9px "JetBrains Mono", monospace';
    ctx.fillText("REDLINE THRESHOLD // TRUST < 0.35 AUTO-PRUNE", 14, topBandY - 7);
    ctx.fillText("SACRED TIMELINE INTEGRITY FLOOR // HMAC-SHA256 + NONCE", 14, botBandY + 14);
    ctx.restore();

    // Draw Time-Branching Cubic Bézier Curves
    const nodeById = new Map(STATE.nodes.map((n) => [n.id, n]));
    const linkById = new Map(STATE.links.map((l) => [l.id, l]));
    ctx.save();
    ctx.globalAlpha = bootAlpha;
    for (const lk of STATE.links) {
      const c = STATE.linkCurves.get(lk.id);
      if (!c) continue;
      const nu = nodeById.get(lk.u);
      const nv = nodeById.get(lk.v);
      const isSelected = STATE.selectedType === "link" && STATE.selectedId === lk.id;
      const isPrimary = lk.id === "R_A-N3" || lk.id === "N3-R_CORE";
      const involvesPruned =
        (nu && (nu.status === "QUARANTINED" || nu.status === "OFFLINE")) ||
        (nv && (nv.status === "QUARANTINED" || nv.status === "OFFLINE"));
      const minTrust = Math.min(nu ? nu.trust_score : 1, nv ? nv.trust_score : 1);

      ctx.save();
      ctx.beginPath();
      ctx.moveTo(c.p0.x, c.p0.y);
      ctx.bezierCurveTo(c.cp1.x, c.cp1.y, c.cp2.x, c.cp2.y, c.p3.x, c.p3.y);

      if (!lk.is_up || involvesPruned) {
        ctx.strokeStyle = isSelected ? "#FCA5A5" : "rgba(200, 29, 37, 0.55)";
        ctx.lineWidth = isSelected ? 2.6 : 1.4;
        ctx.setLineDash([5, 6]);
      } else if (lk.eavesdropped) {
        const alpha = 0.6 + 0.35 * Math.sin(STATE.pulsePhase * 2);
        ctx.strokeStyle = `rgba(168, 85, 247, ${alpha})`;
        ctx.lineWidth = isSelected ? 3.2 : 2.1;
        ctx.shadowColor = "#A855F7";
        ctx.shadowBlur = 10;
        ctx.setLineDash([7, 5]);
      } else if (isPrimary && (lk.loss_prob || 0) <= 0.05) {
        ctx.strokeStyle = isSelected ? "#FFFFFF" : `rgba(253, 230, 138, ${0.35 + 0.6 * minTrust})`;
        ctx.lineWidth = isSelected ? 4 : 2.9;
        ctx.shadowColor = "#FDE68A";
        ctx.shadowBlur = 12;
      } else if ((lk.loss_prob || 0) > 0.05) {
        const lp = Math.min(0.95, Number(lk.loss_prob || 0));
        const alpha = Math.max(0.28, (isSelected ? 0.92 : 0.78) - lp * 0.65);
        const rCol = lp >= 0.25 ? 239 : 249;
        const gCol = lp >= 0.25 ? 68 : Math.round(158 - lp * 220);
        const bCol = lp >= 0.25 ? 68 : 22;
        ctx.strokeStyle = isSelected ? "#FCA5A5" : `rgba(${rCol}, ${gCol}, ${bCol}, ${alpha.toFixed(2)})`;
        ctx.lineWidth = isSelected ? 2.8 : (isPrimary ? 2.3 : 1.55);
        ctx.shadowColor = `rgb(${rCol}, ${gCol}, ${bCol})`;
        ctx.shadowBlur = lp >= 0.25 ? 6 : 3;
      } else {
        ctx.strokeStyle = isSelected ? "#FDE68A" : `rgba(245, 158, 11, ${0.18 + 0.42 * minTrust})`;
        ctx.lineWidth = isSelected ? 2.6 : 1.45;
        ctx.shadowColor = "#F59E0B";
        ctx.shadowBlur = minTrust > 0.7 ? 5 : 1;
      }
      ctx.stroke();
      ctx.restore();

      // Eavesdrop Eye Marker at Midpoint
      if (lk.eavesdropped && lk.is_up) {
        const mid = cubicPoint(c, 0.5);
        ctx.save();
        ctx.fillStyle = "#16091F";
        ctx.strokeStyle = "#A855F7";
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.arc(mid.x, mid.y, 9, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = "#E9D5FF";
        ctx.font = '700 8px "JetBrains Mono", monospace';
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText("TAP", mid.x, mid.y);
        ctx.restore();
      }
    }

    // Draw Animated Glowing Packet Orbs Along Exact Bézier Curves (skip severed links)
    const alive = [];
    for (const orb of STATE.orbs) {
      const tRaw = (now - orb.start) / orb.duration;
      if (tRaw >= 1) continue;
      const orbLink = linkById.get(orb.linkId);
      if (!orbLink || !orbLink.is_up) continue;
      alive.push(orb);
      const curve = STATE.linkCurves.get(orb.linkId);
      if (!curve) continue;

      const tHead = orb.reverse ? 1 - tRaw : tRaw;
      const trailSteps = 5;
      for (let i = trailSteps; i >= 0; i--) {
        const dt = i * 0.032;
        const ts = orb.reverse ? Math.min(1, tHead + dt) : Math.max(0, tHead - dt);
        const pt = cubicPoint(curve, ts);
        const alpha = (1 - i / (trailSteps + 1)) * 0.9 * bootAlpha;
        ctx.save();
        ctx.globalAlpha = alpha;
        ctx.fillStyle = orb.color;
        if (i === 0) {
          ctx.shadowColor = orb.color;
          ctx.shadowBlur = 14;
        }
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, i === 0 ? orb.radius : orb.radius * (1 - i * 0.14), 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }
    }
    STATE.orbs = alive;

    // Draw Nodes, Trust Pills, Queue Halos & PRUNED Labels
    const { src, dst } = selectedPair();
    const via = $("selVia").value || "";
    const dense = STATE.nodes.length >= 20;
    for (const n of STATE.nodes) {
      const p = STATE.nodePixels.get(n.id);
      if (!p) continue;
      const isSelected = STATE.selectedType === "node" && STATE.selectedId === n.id;
      const isHovered = STATE.hoveredNodeId === n.id;
      const qTotal = Object.values(n.queue_depths || {}).reduce((a, b) => a + Number(b || 0), 0);
      const baseRadius = n.role === "endpoint" ? (dense ? 12 : 15) : (dense ? 8.5 : 11);

      let ringColor = "#FDE68A";
      if (n.status === "OFFLINE") ringColor = "#635B5B";
      else if (n.status === "COMPROMISED") ringColor = "#F59E0B";
      else if (n.status === "QUARANTINED") ringColor = "#EF4444";
      else if (n.id === src || n.id === dst) ringColor = "#22D3EE";

      // Store-and-forward pulsing amber queue halo
      if (qTotal > 0) {
        const pulseR = baseRadius + 7 + Math.sin(STATE.pulsePhase * 2.5) * 3;
        ctx.save();
        ctx.strokeStyle = "rgba(245, 158, 11, 0.75)";
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(p.x, p.y, pulseR, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }

      // Main Node Disc
      ctx.save();
      ctx.fillStyle = "#0A0808";
      ctx.strokeStyle = isSelected || isHovered ? "#FFFFFF" : ringColor;
      ctx.lineWidth = isSelected ? 3 : 2;
      if (n.status === "ONLINE" || n.status === "QUARANTINED") {
        ctx.shadowColor = ringColor;
        ctx.shadowBlur = isSelected ? 18 : 10;
      }
      ctx.beginPath();
      ctx.arc(p.x, p.y, baseRadius, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.restore();

      // Node ID & Role Tag
      ctx.save();
      ctx.fillStyle = "#EDEBEB";
      ctx.font = dense && n.role === "relay" ? '700 8.5px "JetBrains Mono", monospace' : '700 10px "JetBrains Mono", monospace';
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(n.id, p.x, p.y);
      ctx.restore();

      // Endpoint / SRC / DST / VIA Micro Badges + Universe Subtitles
      let marker = "";
      if (n.id === src) marker = "SRC";
      else if (n.id === dst) marker = "DST";
      else if (n.id === via) marker = "VIA";
      if (marker) {
        ctx.save();
        ctx.fillStyle = "#22D3EE";
        ctx.font = '700 9px "JetBrains Mono", monospace';
        ctx.textAlign = "center";
        ctx.fillText(marker, p.x, p.y - baseRadius - 8);
        ctx.restore();
      }
      if (n.role === "endpoint" && !isHovered && !isSelected) {
        ctx.save();
        ctx.fillStyle = marker ? "#9A9393" : "#9A9393";
        ctx.font = '500 8.5px "JetBrains Mono", monospace';
        ctx.textAlign = "center";
        ctx.fillText(n.label, p.x, marker ? p.y + baseRadius + 11 : p.y - baseRadius - 8);
        ctx.restore();
      }

      // Floating Trust Pill / Pruned Tag for Relays (decluttered on >=20-node mesh)
      const showTrustPill = dense
        ? (isHovered || isSelected || n.status === "COMPROMISED" || n.status === "QUARANTINED" || n.trust_score < 0.9)
        : (n.role === "relay" || n.status === "QUARANTINED" || n.trust_score < 0.99);
      if (showTrustPill) {
        const tagText = n.status === "QUARANTINED"
          ? "--PRUNED--"
          : `T:${Math.round((n.trust_score || 0) * 100)}%`;
        const tagColor = n.status === "QUARANTINED" || n.trust_score < 0.35
          ? "#EF4444"
          : n.trust_score < 0.7
            ? "#F59E0B"
            : "#FDE68A";
        ctx.save();
        ctx.fillStyle = "rgba(10, 8, 8, 0.9)";
        ctx.strokeStyle = tagColor;
        ctx.lineWidth = 1;
        const bx = p.x + baseRadius + 8;
        const by = p.y - 8;
        ctx.fillRect(bx, by, 58, 16);
        ctx.strokeRect(bx, by, 58, 16);
        ctx.fillStyle = tagColor;
        ctx.font = '700 9px "JetBrains Mono", monospace';
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(tagText, bx + 29, by + 8);
        ctx.restore();
      }

      // Integer Queue Stack Badge
      if (qTotal > 0) {
        const qx = p.x - baseRadius - 8;
        const qy = p.y - baseRadius + 2;
        ctx.save();
        ctx.fillStyle = "#F59E0B";
        ctx.beginPath();
        ctx.arc(qx, qy, 8, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = "#050404";
        ctx.font = '700 9px "JetBrains Mono", monospace';
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(String(qTotal), qx, qy);
        ctx.restore();
      }
    }

    // Floating Universe Label Pill on Hover / Selection (drawn on top, clamped to canvas)
    for (const n of STATE.nodes) {
      const isSelected = STATE.selectedType === "node" && STATE.selectedId === n.id;
      const isHovered = STATE.hoveredNodeId === n.id;
      if (!isHovered && !isSelected) continue;
      const p = STATE.nodePixels.get(n.id);
      if (!p) continue;
      const baseRadius = n.role === "endpoint" ? (dense ? 12 : 15) : (dense ? 8.5 : 11);
      const pillText = `${n.id} — ${n.label}`;
      ctx.save();
      ctx.font = '700 9.5px "JetBrains Mono", monospace';
      const tw = ctx.measureText(pillText).width;
      const pw = tw + 14;
      const ph = 18;
      let px = p.x - pw / 2;
      let py = p.y - baseRadius - 26;
      if (px < 6) px = 6;
      if (px + pw > w - 6) px = w - pw - 6;
      if (py < 30) py = p.y + baseRadius + 10;
      ctx.fillStyle = "rgba(10, 8, 8, 0.94)";
      ctx.strokeStyle = isSelected ? "#FDE68A" : "#22D3EE";
      ctx.lineWidth = 1;
      ctx.fillRect(px, py, pw, ph);
      ctx.strokeRect(px, py, pw, ph);
      ctx.fillStyle = isSelected ? "#FDE68A" : "#EDEBEB";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(pillText, px + pw / 2, py + ph / 2);
      ctx.restore();
    }

    ctx.restore();
    requestAnimationFrame(drawMeshFrame);
  }

  function hitTest(x, y) {
    const dense = STATE.nodes.length >= 20;
    for (const n of STATE.nodes) {
      const p = STATE.nodePixels.get(n.id);
      if (!p) continue;
      const baseR = n.role === "endpoint" ? (dense ? 12 : 15) : (dense ? 8.5 : 11);
      const r = baseR + 7;
      if (Math.hypot(x - p.x, y - p.y) <= r) return { type: "node", id: n.id };
    }
    let bestLink = null;
    let bestDist = 11;
    for (const [id, c] of STATE.linkCurves.entries()) {
      for (let i = 0; i <= 16; i++) {
        const pt = cubicPoint(c, i / 16);
        const d = Math.hypot(x - pt.x, y - pt.y);
        if (d < bestDist) {
          bestDist = d;
          bestLink = id;
        }
      }
    }
    return bestLink ? { type: "link", id: bestLink } : null;
  }

  /* ------------------------------------------------------------------------
     Rolling Sparklines (Canvas 2D)
     ------------------------------------------------------------------------ */
  function drawSparklines() {
    drawSpark("sparkPdrCanvas", [
      { key: "overall_pdr", color: "#FDE68A", max: 1 },
      { key: "sos_pdr", color: "#22D3EE", max: 1 },
      { key: "naive_pdr", color: "#EF4444", max: 1 },
    ]);
    drawSpark("sparkSecCanvas", [
      { key: "packets_queued", color: "#F59E0B", max: null },
      { key: "tampers_blocked", color: "#A855F7", max: null },
      { key: "quarantined_count", color: "#EF4444", max: 5 },
    ]);
  }

  function drawSpark(canvasId, series) {
    const el = $(canvasId);
    if (!el) return;
    const dpr = window.devicePixelRatio || 1;
    const w = el.clientWidth || 300;
    const h = el.clientHeight || 76;
    el.width = Math.round(w * dpr);
    el.height = Math.round(h * dpr);
    const sctx = el.getContext("2d");
    sctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    sctx.clearRect(0, 0, w, h);

    sctx.strokeStyle = "rgba(38, 25, 26, 0.7)";
    sctx.lineWidth = 1;
    sctx.beginPath();
    sctx.moveTo(0, h * 0.5);
    sctx.lineTo(w, h * 0.5);
    sctx.stroke();

    if (STATE.history.length < 2) return;
    let dynMax = 1;
    for (const s of series) {
      if (s.max !== null) dynMax = Math.max(dynMax, s.max);
      else for (const row of STATE.history) dynMax = Math.max(dynMax, Number(row[s.key] || 0));
    }

    for (const s of series) {
      sctx.strokeStyle = s.color;
      sctx.lineWidth = 1.6;
      sctx.beginPath();
      STATE.history.forEach((row, idx) => {
        const px = (idx / (STATE.history.length - 1)) * (w - 8) + 4;
        const val = Number(row[s.key] || 0);
        const py = h - 6 - Math.min(1, val / dynMax) * (h - 12);
        if (idx === 0) sctx.moveTo(px, py);
        else sctx.lineTo(px, py);
      });
      sctx.stroke();
    }
  }

  /* ------------------------------------------------------------------------
     Wire Event Handlers
     ------------------------------------------------------------------------ */
  function bindEvents() {
    $("btnPlayPause").onclick = () => setPlaying(!STATE.playing);
    $("btnStep1").onclick = () => stepTicks(1);
    $("btnStep5").onclick = () => stepTicks(5);
    $("speedSelect").onchange = () => { if (STATE.playing) setPlaying(true); };
    $("scenarioSelect").onchange = (e) => applyScenario(e.target.value);
    $("btnReset").onclick = async () => {
      setPlaying(false);
      try {
        const snap = await api("/api/sim/reset", { method: "POST", body: JSON.stringify({ scenario: "baseline" }) });
        applySnapshot(snap);
        await loadHistory();
        showToast("Simulation reset to baseline");
      } catch (err) {
        showToast(err.message, true);
      }
    };

    $("btnImportCsv").onclick = () => $("csvFileInput").click();
    $("csvFileInput").onchange = async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      const mode = $("csvModeSelect").value || "replay";
      const dynLinks = $("chkCsvDynLinks").checked ? "true" : "false";
      const fd = new FormData();
      fd.append("file", file);
      fd.append("mode", mode);
      fd.append("dynamic_links", dynLinks);
      try {
        const resp = await fetch("/api/sim/import-csv", { method: "POST", body: fd });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
        if (mode === "replay") {
          applySnapshot(data.snapshot);
          await loadHistory();
          setPlaying(true);
          showToast(`CSV replay started: ${data.total_rows} rows (max T+${data.max_tick})`);
        } else {
          setPlaying(false);
          applySnapshot(data.snapshot);
          await loadHistory();
          const m = (data.snapshot && data.snapshot.metrics) || {};
          showToast(`Batch complete (${data.total_rows} rows) · PDR ${pct(m.overall_pdr)} · SOS ${pct(m.sos_pdr)}`);
        }
      } catch (err) {
        showToast(err.message, true);
      } finally {
        $("csvFileInput").value = "";
      }
    };

    $("btnStopCsv").onclick = async () => {
      setPlaying(false);
      try {
        const st = await api("/api/sim/csv-stop", { method: "POST", body: JSON.stringify({}) });
        STATE.csvStatus = st;
        renderCsvStatus();
        showToast("CSV simulation stopped");
      } catch (err) {
        showToast(err.message, true);
      }
    };

    const rngNodeCount = $("rngNodeCount");
    const valNodeCount = $("valNodeCount");
    if (rngNodeCount && valNodeCount) {
      rngNodeCount.oninput = () => {
        valNodeCount.textContent = rngNodeCount.value;
      };
      rngNodeCount.onchange = async () => {
        if (STATE.csvStatus && STATE.csvStatus.active) {
          showToast("Node count is locked while CSV replay is active", true);
          renderCsvStatus();
          return;
        }
        const targetCount = Number(rngNodeCount.value || 30);
        setPlaying(false);
        try {
          const snap = await api("/api/topology/node-count", {
            method: "POST",
            body: JSON.stringify({ node_count: targetCount }),
          });
          STATE.selectedType = null;
          STATE.selectedId = null;
          STATE.bootTime = performance.now();
          applySnapshot(snap);
          await loadHistory();
          showToast(`Topology rebuilt: ${snap.nodes.length} nodes (${snap.links.length} links)`);
        } catch (err) {
          showToast(err.message, true);
        }
      };
    }

    const btnShuffle = $("btnShuffleLayout");
    if (btnShuffle) {
      btnShuffle.onclick = async () => {
        if (STATE.csvStatus && STATE.csvStatus.active) {
          showToast("Cannot shuffle layout while CSV replay is active", true);
          return;
        }
        const targetCount = Number((rngNodeCount && rngNodeCount.value) || STATE.config.node_count || STATE.nodes.length || 30);
        const layoutSeed = Math.floor(Math.random() * 1000000) + 1;
        setPlaying(false);
        try {
          const snap = await api("/api/topology/node-count", {
            method: "POST",
            body: JSON.stringify({ node_count: targetCount, layout_seed: layoutSeed }),
          });
          STATE.bootTime = performance.now();
          applySnapshot(snap);
          await loadHistory();
          showToast(`Layout shuffled (seed #${layoutSeed})`);
        } catch (err) {
          showToast(err.message, true);
        }
      };
    }

    $("btnCrisisToggle").onclick = () => {
      const target = STATE.scenario === "baseline" ? "crisis_twist" : "baseline";
      applyScenario(target);
    };

    $("selSrc").onchange = refreshMinCut;
    $("selDst").onchange = refreshMinCut;

    $("btnFireOne").onclick = () => fireMessage(1);
    $("btnFireBurst").onclick = () => fireMessage(5);
    $("btnReplayLast").onclick = async () => {
      try {
        const res = await api("/api/fault/replay", { method: "POST", body: JSON.stringify({}) });
        showToast(`Replay injected: ${res.packet.packet_id}`);
        if (!STATE.playing) await loadFullState();
      } catch (err) {
        showToast(err.message, true);
      }
    };

    // Click modes
    document.querySelectorAll("[data-click-mode]").forEach((btn) => {
      btn.onclick = () => {
        STATE.clickMode = btn.dataset.clickMode;
        document.querySelectorAll("[data-click-mode]").forEach((b) => b.classList.toggle("active", b === btn));
      };
    });

    // Tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.onclick = () => {
        const name = btn.dataset.tab;
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
        document.querySelectorAll(".tab-pane").forEach((p) => p.classList.toggle("active", p.id === `tab-${name}`));
        if (name === "chaos") drawSparklines();
      };
    });

    // Chaos Controls
    ["chkChaosEnabled", "chkProtectEndpoints"].forEach((id) => {
      $(id).onchange = pushChaosConfig;
    });
    ["rngRelayFail", "rngRelayRecover", "rngLinkFlap", "rngBitFlip"].forEach((id) => {
      $(id).oninput = () => {
        $("valRelayFail").textContent = `${$("rngRelayFail").value}%`;
        $("valRelayRecover").textContent = `${$("rngRelayRecover").value}%`;
        $("valLinkFlap").textContent = `${$("rngLinkFlap").value}%`;
        $("valBitFlip").textContent = `${$("rngBitFlip").value}%`;
      };
      $(id).onchange = pushChaosConfig;
    });

    // Log filters & dock controls
    document.querySelectorAll(".filter-pill").forEach((pill) => {
      pill.onclick = () => {
        STATE.logFilter = pill.dataset.cat;
        document.querySelectorAll(".filter-pill").forEach((p) => p.classList.toggle("active", p === pill));
        renderLogRows();
      };
    });

    $("btnAutoScroll").onclick = () => {
      STATE.autoScroll = !STATE.autoScroll;
      $("btnAutoScroll").textContent = `Scroll: ${STATE.autoScroll ? "ON" : "OFF"}`;
    };
    $("btnClearLog").onclick = () => {
      STATE.logBuffer = [];
      $("logBody").innerHTML = "";
    };
    $("btnToggleLog").onclick = () => {
      const dock = $("logDock");
      dock.classList.toggle("is-collapsed");
      $("btnToggleLog").textContent = dock.classList.contains("is-collapsed") ? "Expand" : "Collapse";
      setTimeout(resizeCanvas, 50);
    };

    // Canvas mouse interactions
    canvas.addEventListener("mousemove", (e) => {
      const rect = canvas.getBoundingClientRect();
      const hit = hitTest(e.clientX - rect.left, e.clientY - rect.top);
      STATE.hoveredNodeId = hit && hit.type === "node" ? hit.id : null;
      canvas.style.cursor = hit ? "pointer" : "crosshair";
    });

    canvas.addEventListener("click", (e) => {
      const rect = canvas.getBoundingClientRect();
      const hit = hitTest(e.clientX - rect.left, e.clientY - rect.top);
      if (!hit) return;

      if (hit.type === "node") {
        const node = STATE.nodes.find((n) => n.id === hit.id);
        if (!node) return;
        if (STATE.clickMode === "src") { $("selSrc").value = node.id; refreshMinCut(); showToast(`SRC → ${node.id}`); }
        else if (STATE.clickMode === "dst") { $("selDst").value = node.id; refreshMinCut(); showToast(`DST → ${node.id}`); }
        else if (STATE.clickMode === "via") { $("selVia").value = node.id; showToast(`VIA → ${node.id}`); }
        else if (STATE.clickMode === "kill") { mutateNode(node.id, node.status === "OFFLINE" ? "ONLINE" : "OFFLINE"); }
        else if (STATE.clickMode === "compromise") { mutateNode(node.id, "COMPROMISED", 1.0, 0.0); }
        else if (STATE.clickMode === "tamper") { armTamperOnce(node.id); }
      } else if (hit.type === "link" && STATE.clickMode === "kill") {
        const lk = STATE.links.find((l) => l.id === hit.id);
        if (lk) mutateLink(lk.id, { is_up: !lk.is_up });
      }

      STATE.selectedType = hit.type;
      STATE.selectedId = hit.id;
      renderNodeMatrix();
      renderSelectionBox();
    });

    const ro = new ResizeObserver(resizeCanvas);
    ro.observe($("canvasWrap"));
    window.addEventListener("resize", () => {
      resizeCanvas();
      drawSparklines();
    });
  }

  /* ------------------------------------------------------------------------
     Boot
     ------------------------------------------------------------------------ */
  async function boot() {
    bindEvents();
    resizeCanvas();
    await loadFullState();
    startLogStream();
    requestAnimationFrame(drawMeshFrame);
  }

  boot();
})();
