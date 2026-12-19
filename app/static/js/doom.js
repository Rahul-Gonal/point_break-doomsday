/* ==========================================================================
   MÖBIUS // DOOM PROTOCOL — 5-Universe Relay Blackout Replay UI (Zero CDN)
   ========================================================================== */
(() => {
  "use strict";

  const STATE = {
    act: "backbone_blackout",
    replay: null,
    stepIdx: 0,
    playing: false,
    timer: null,
    pulsePhase: 0,
    orbProgress: 0,
    lastFrameTime: performance.now(),
  };

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function currentStep() {
    if (!STATE.replay || !STATE.replay.steps || !STATE.replay.steps.length) return null;
    const idx = Math.max(0, Math.min(STATE.stepIdx, STATE.replay.steps.length - 1));
    return STATE.replay.steps[idx];
  }

  function stageOwner(stage) {
    if (["PACK", "SHARD"].includes(stage)) return "lifePack";
    if (["ROUTE", "TRANSFER_HOP1", "DTN_HOLD", "RELAY_RESTORE", "TRANSFER_HOP2"].includes(stage)) return "lifeTransfer";
    if (["RELAY_VERIFY", "INTERFERENCE"].includes(stage)) return "lifeRelay";
    if (["DEST_VERIFY", "RECONSTRUCT", "SUMMARY"].includes(stage)) return "lifeReceive";
    return null;
  }

  function stageChipClass(step) {
    if (["BLACKOUT", "INTERFERENCE"].includes(step.stage)) return "is-err";
    if (["DTN_HOLD", "ADAPT"].includes(step.stage)) return "is-warn";
    if (["RELAY_RESTORE", "RECONSTRUCT", "SUMMARY"].includes(step.stage)) return "is-ok";
    return "";
  }

  /* ------------------------------------------------------------------------
     API Fetch & Playback Controls
     ------------------------------------------------------------------------ */
  async function loadReplay() {
    stopPlay();
    const payload = ($("inpDoomPayload").value || "SOS:EVAC-EARTH-616:GRID-4B").trim();
    const injectTamper = $("chkDoomTamper").checked;
    const btn = $("btnDoomRun");
    btn.disabled = true;
    btn.textContent = "Running…";

    try {
      const resp = await fetch("/api/doom/replay", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          act: STATE.act,
          payload,
          split_mode: STATE.act === "backbone_blackout",
          inject_tamper: STATE.act === "backbone_blackout" ? injectTamper : false,
          seed: 42,
          k: 3,
          n: 5,
          restore_tick: 7,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
      STATE.replay = data;
      STATE.stepIdx = 0;
      STATE.orbProgress = 0;
      renderAll();
    } catch (err) {
      $("stepNarration").textContent = `Replay error: ${err.message}`;
    } finally {
      btn.disabled = false;
      btn.textContent = "Run Replay";
    }
  }

  function setStep(idx) {
    if (!STATE.replay || !STATE.replay.steps.length) return;
    const maxIdx = STATE.replay.steps.length - 1;
    STATE.stepIdx = Math.max(0, Math.min(Number(idx), maxIdx));
    STATE.orbProgress = 0;
    renderAll();
  }

  function stopPlay() {
    STATE.playing = false;
    clearInterval(STATE.timer);
    STATE.timer = null;
    const btn = $("btnDoomPlay");
    if (btn) btn.textContent = "▶ Play";
  }

  function togglePlay() {
    if (!STATE.replay || !STATE.replay.steps.length) return;
    if (STATE.playing) {
      stopPlay();
      return;
    }
    if (STATE.stepIdx >= STATE.replay.steps.length - 1) {
      STATE.stepIdx = 0;
      STATE.orbProgress = 0;
      renderAll();
    }
    STATE.playing = true;
    $("btnDoomPlay").textContent = "⏸ Pause";
    const ms = Number($("selDoomSpeed").value || 1250);
    STATE.timer = setInterval(() => {
      if (!STATE.replay) return stopPlay();
      if (STATE.stepIdx >= STATE.replay.steps.length - 1) {
        stopPlay();
        return;
      }
      setStep(STATE.stepIdx + 1);
    }, ms);
  }

  /* ------------------------------------------------------------------------
     DOM Rendering
     ------------------------------------------------------------------------ */
  function renderAll() {
    const r = STATE.replay;
    const step = currentStep();
    if (!r || !step) return;

    const total = r.steps.length;
    $("doomCodecBadge").textContent = `CODEC: ${String(r.codec_mode || "real").toUpperCase()}`;

    // Act pills + tamper checkbox toggle
    document.querySelectorAll(".act-pill").forEach((el) => {
      el.classList.toggle("active", el.dataset.act === STATE.act);
    });
    const isAct1 = STATE.act === "backbone_blackout";
    $("tamperToggleWrap").classList.toggle("is-disabled", !isAct1);
    $("chkDoomTamper").disabled = !isAct1;

    // Scrubber
    const rng = $("rngDoomStep");
    rng.max = String(Math.max(0, total - 1));
    rng.value = String(STATE.stepIdx);
    $("lblDoomScrub").textContent = `Step ${STATE.stepIdx + 1} / ${total} — ${step.stage}: ${step.title}`;

    // Timeline rail
    const rail = $("stepRail");
    rail.innerHTML = r.steps
      .map((s, idx) => {
        const cls = [
          "rail-chip",
          idx < STATE.stepIdx ? "is-done" : "",
          idx === STATE.stepIdx ? "is-active" : "",
          stageChipClass(s),
        ]
          .filter(Boolean)
          .join(" ");
        return `<button class="${cls}" data-step-idx="${idx}" type="button" title="${esc(s.title)}">${esc(s.step_code)} ${esc(s.stage)}</button>`;
      })
      .join("");
    rail.querySelectorAll("[data-step-idx]").forEach((btn) => {
      btn.onclick = () => {
        stopPlay();
        setStep(Number(btn.dataset.stepIdx));
      };
    });
    const activeChip = rail.querySelector(".rail-chip.is-active");
    if (activeChip && activeChip.scrollIntoView) {
      activeChip.scrollIntoView({ block: "nearest", inline: "center", behavior: "smooth" });
    }

    // Canvas header chips
    $("mainTickChip").textContent = `T+${String(step.tick).padStart(3, "0")}`;
    const paths = step.reachability ? step.reachability.max_disjoint_paths : 0;
    const pathsEl = $("mainPathsChip");
    pathsEl.textContent = `PATHS: ${paths}`;
    pathsEl.className = `status-chip mono ${paths === 0 ? "chip-err" : paths === 1 ? "chip-warn" : "chip-cyan"}`;

    const sepOn = Boolean(step.lifecycle && step.lifecycle.packing && step.lifecycle.packing.degraded_separation && step.step_index >= 4);
    $("mainSepChip").classList.toggle("hidden", !sepOn);

    const origSt = step.original_state || {};
    $("origStatusChip").textContent = origSt.status || "STATIC U1→U2→U5";
    $("origStatusChip").className = `status-chip mono ${origSt.status === "HEALTHY" ? "chip-gold" : "chip-err"}`;
    $("origNote").textContent = origSt.note || "";

    // Active step inspector
    $("stepStageTitle").textContent = `${step.step_code} · ${step.title}`;
    $("stepStageCode").textContent = `STAGE: ${step.stage}`;
    $("stepStageCode").className = `status-chip mono ${
      step.stage === "INTERFERENCE" || step.stage === "BLACKOUT"
        ? "chip-err"
        : step.stage === "DTN_HOLD"
          ? "chip-warn"
          : step.stage === "RECONSTRUCT" || step.stage === "SUMMARY" || step.stage === "RELAY_RESTORE"
            ? "chip-ok"
            : "chip-info"
    }`;
    $("stepNarration").textContent = step.narration;

    $("stepDetailRows").innerHTML = (step.detail_rows || [])
      .map(
        (row) => `
        <div class="drow st-${esc(row.status || "info")}">
          <span class="drow-lbl" title="${esc(row.label)}">${esc(row.label)}</span>
          <span class="drow-val">${esc(row.value)}</span>
        </div>`
      )
      .join("");

    renderLifecycle(step);
    renderFooter(r.summary || {});
  }

  function renderLifecycle(step) {
    const lc = step.lifecycle || {};
    const owner = stageOwner(step.stage);
    ["lifePack", "lifeTransfer", "lifeRelay", "lifeReceive"].forEach((id) => {
      $(id).classList.toggle("is-active", id === owner);
    });

    // 1. PACK
    const pk = lc.packing || {};
    $("lifePackMeta").textContent = String(pk.codec_mode || "real").toUpperCase();
    const shardsHtml = (pk.shards || []).length
      ? pk.shards
          .map(
            (s) =>
              `<div class="mini-kv is-cyan"><div class="k">Shard ${esc(s.label)} · ${esc(s.packet_id)}</div><div class="v">${esc(s.payload_hex_preview)}</div></div>`
          )
          .join("")
      : `<div class="mini-kv"><div class="k">Mode</div><div class="v">${pk.split_mode ? `Shamir ${pk.k}/${pk.n}` : "Single signed frame"}</div></div>`;
    $("lifePackBody").innerHTML = `
      <div class="mini-kv"><div class="k">Plaintext (${pk.byte_len || 0}B UTF-8)</div><div class="v">${esc(pk.plaintext || "")}</div></div>
      ${pk.nonce ? `<div class="mini-kv"><div class="k">Nonce</div><div class="v">0x${esc(String(pk.nonce).toUpperCase())}</div></div>` : ""}
      ${pk.signature ? `<div class="mini-kv is-cyan"><div class="k">HMAC-SHA256</div><div class="v">${esc(String(pk.signature).slice(0, 22))}…</div></div>` : ""}
      ${pk.telemetry_shed ? `<div class="mini-kv is-warn"><div class="k">Compact Mode Shed</div><div class="v">${pk.telemetry_shed} TELEMETRY withheld</div></div>` : ""}
      ${shardsHtml}
    `;

    // 2. TRANSFER
    const tr = lc.transfer || {};
    $("lifeTransferMeta").textContent = `COST ${tr.path_cost ?? "—"}`;
    const wavesHtml = (tr.waves || [])
      .map(
        (w) =>
          `<div class="mini-kv"><div class="k">T+${w.tick} · ${esc(w.hop)}</div><div class="v">[${esc((w.items || []).join(", "))}] · Q left: ${w.queued_left}</div></div>`
      )
      .join("");
    $("lifeTransferBody").innerHTML = `
      <div class="mini-kv ${step.reachability && step.reachability.reachable ? "is-cyan" : "is-err"}">
        <div class="k">Active Path</div>
        <div class="v">${step.reachability && step.reachability.reachable ? esc((tr.active_path || []).join(" → ")) : "0 PATHS (ISOLATED)"}</div>
      </div>
      <div class="mini-kv ${tr.queued_at_u1 ? "is-warn" : ""}"><div class="k">U1 DTN Queue</div><div class="v">${tr.queued_at_u1 || 0} waiting · Hold: ${tr.dtn_hold_ticks || 0}t</div></div>
      ${wavesHtml}
    `;

    // 3. RELAY
    const rl = lc.relay || {};
    $("lifeRelayMeta").textContent = rl.relay_id || "—";
    const checksHtml = (rl.checks || []).length
      ? rl.checks
          .map(
            (c) =>
              `<div class="mini-kv is-ok"><div class="k">${esc(c.label)} · T+${c.tick}</div><div class="v">HMAC ✓ · Nonce ${esc(c.nonce)} → ${esc(c.action)}</div></div>`
          )
          .join("")
      : `<div class="mini-kv"><div class="k">Status</div><div class="v">Waiting for hop verification…</div></div>`;
    const tamperHtml = rl.tamper_event
      ? `<div class="mini-kv is-err"><div class="k">INTERFERENCE (${esc(rl.tamper_event.hop)})</div><div class="v">Shard ${esc(rl.tamper_event.label)} byte[${rl.tamper_event.byte_index}]: ${esc(rl.tamper_event.original_byte_hex)} → ${esc(rl.tamper_event.tampered_byte_hex)} (un-resigned)</div></div>`
      : "";
    $("lifeRelayBody").innerHTML = tamperHtml + checksHtml;

    // 4. RECEIVE
    const rc = lc.receiving || {};
    $("lifeReceiveMeta").textContent = `${rc.vault_count || 0}/${rc.threshold || 1}`;
    const destChecksHtml = (rc.checks || [])
      .map((c) => {
        if (c.action === "DISCARDED") {
          return `<div class="mini-kv is-err"><div class="k struck">Shard ${esc(c.label)} (${esc(c.packet_id)})</div><div class="v">HMAC_MISMATCH — DISCARDED</div></div>`;
        }
        return `<div class="mini-kv is-ok"><div class="k">${esc(c.label)} · T+${c.tick}</div><div class="v">HMAC ✓ · Nonce FRESH → ACCEPTED</div></div>`;
      })
      .join("");
    const recHtml = rc.recovered_plaintext
      ? `<div class="mini-kv ${rc.integrity_match ? "is-ok" : "is-err"}"><div class="k">RECOVERED @ U5</div><div class="v">${esc(rc.recovered_plaintext)} ${rc.integrity_match ? "✓ MATCH" : "✗ MISMATCH"}</div></div>`
      : `<div class="mini-kv"><div class="k">Vault</div><div class="v">Collecting ${rc.threshold || 1} verified frame(s)…</div></div>`;
    $("lifeReceiveBody").innerHTML = recHtml + destChecksHtml;
  }

  function renderFooter(summary) {
    const o = summary.original || {};
    const a = summary.adapted || {};
    const cards = [
      {
        label: "SOS PDR",
        main: `${((a.sos_pdr || 0) * 100).toFixed(0)}%`,
        orig: `Orig: ${((o.sos_pdr || 0) * 100).toFixed(0)}%`,
        delta: `+${(((a.sos_pdr || 0) - (o.sos_pdr || 0)) * 100).toFixed(0)}%`,
        warn: false,
      },
      {
        label: "DELIVERED",
        main: String(a.delivered ?? 0),
        orig: `Orig: ${o.delivered ?? 0}`,
        delta: `+${(a.delivered || 0) - (o.delivered || 0)}`,
        warn: false,
      },
      {
        label: "HELD SAFELY",
        main: String(a.held_safely ?? 0),
        orig: `Orig: ${o.held_safely ?? 0}`,
        delta: a.held_safely ? "DTN SAVED" : "—",
        warn: false,
      },
      {
        label: "SOS LOST",
        main: String(a.lost ?? 0),
        orig: `Orig: ${o.lost ?? 0}`,
        delta: a.lost < (o.lost || 0) ? `-${(o.lost || 0) - (a.lost || 0)}` : "0",
        warn: false,
      },
      {
        label: "TAMPERS CAUGHT",
        main: String(a.tampers_caught ?? 0),
        orig: `Orig: ${o.tampers_caught ?? 0}`,
        delta: a.tampers_caught ? "HMAC BLOCK" : "CLEAN",
        warn: false,
      },
      {
        label: "MAX SHARDS/RELAY",
        main: String(a.max_shards_per_relay ?? 0),
        orig: summary.degraded_separation ? "U3 single" : "N/A",
        delta: summary.degraded_separation ? "DEGRADED_SEP" : "OK",
        warn: Boolean(summary.degraded_separation),
      },
      {
        label: "MTTR / TICKS",
        main: a.mttr_ticks != null ? `T+${a.mttr_ticks}` : "—",
        orig: `Steps: ${summary.total_steps || 0}`,
        delta: "5 UNIVERSES",
        warn: false,
      },
    ];
    $("doomFooter").innerHTML = cards
      .map(
        (c) => `
        <div class="fkpi">
          <div class="fkpi-label">${esc(c.label)}</div>
          <div class="fkpi-vals">
            <span class="fkpi-main">${esc(c.main)}</span>
            <span class="fkpi-delta ${c.warn ? "is-warn" : ""}">${esc(c.delta)}</span>
          </div>
          <div class="fkpi-orig">${esc(c.orig)}</div>
        </div>`
      )
      .join("");
  }

  /* ------------------------------------------------------------------------
     Canvas 2D Rendering (Dual 5-Universe Graphs)
     ------------------------------------------------------------------------ */
  function resizeCanvasPair() {
    [
      ["origCanvas", "origCanvasWrap"],
      ["mainCanvas", "mainCanvasWrap"],
    ].forEach(([cid, wid]) => {
      const cv = $(cid);
      const wrap = $(wid);
      const rect = wrap.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      cv.width = Math.max(1, Math.round(rect.width * dpr));
      cv.height = Math.max(1, Math.round(rect.height * dpr));
      const c = cv.getContext("2d");
      c.setTransform(dpr, 0, 0, dpr, 0, 0);
    });
  }

  function curveFor(p0, p3) {
    const dx = p3.x - p0.x;
    const dy = p3.y - p0.y;
    const dist = Math.hypot(dx, dy) || 1;
    const bend = Math.abs(dy) < 10 ? 0 : Math.sign(dy) * Math.min(28, dist * 0.14);
    return {
      p0,
      cp1: { x: p0.x + dx * 0.35, y: p0.y + dy * 0.2 - bend },
      cp2: { x: p3.x - dx * 0.35, y: p3.y - dy * 0.2 + bend },
      p3,
    };
  }

  function cubicPt(c, t) {
    const u = 1 - t;
    return {
      x: u * u * u * c.p0.x + 3 * u * u * t * c.cp1.x + 3 * u * t * t * c.cp2.x + t * t * t * c.p3.x,
      y: u * u * u * c.p0.y + 3 * u * u * t * c.cp1.y + 3 * u * t * t * c.cp2.y + t * t * t * c.p3.y,
    };
  }

  function drawGraph(canvasId, step, isOriginal) {
    const cv = $(canvasId);
    const ctx = cv.getContext("2d");
    const w = cv.clientWidth || 400;
    const h = cv.clientHeight || 220;
    ctx.clearRect(0, 0, w, h);

    if (!step) return;
    const padX = isOriginal ? 34 : 74;
    const padY = isOriginal ? 34 : 46;
    const pos = new Map();
    const byId = new Map();
    for (const n of step.nodes || []) {
      byId.set(n.id, n);
      pos.set(n.id, {
        x: padX + (n.x / 100) * (w - padX * 2),
        y: padY + (n.y / 100) * (h - padY * 2),
      });
    }

    const hlLinks = new Set(isOriginal ? ["U1-U2", "U2-U5"] : (step.highlight_links || []));
    const hlNodes = new Set(isOriginal ? ["U1", "U2", "U5"] : (step.highlight_nodes || []));
    const pulse = 0.55 + 0.45 * Math.sin(STATE.pulsePhase * 2.6);

    // Draw subtle grid dots
    ctx.fillStyle = "rgba(166, 157, 157, 0.08)";
    for (let x = 20; x < w; x += 32) {
      for (let y = 20; y < h; y += 32) ctx.fillRect(x, y, 1, 1);
    }

    // Draw Links (7)
    const curves = new Map();
    for (const lk of step.links || []) {
      const p0 = pos.get(lk.u);
      const p3 = pos.get(lk.v);
      if (!p0 || !p3) continue;
      const c = curveFor(p0, p3);
      curves.set(lk.id, { ...c, u: lk.u, v: lk.v });
      const nu = byId.get(lk.u);
      const nv = byId.get(lk.v);
      const dead = (nu && nu.status === "OFFLINE") || (nv && nv.status === "OFFLINE") || !lk.is_up;
      const isFlash = !isOriginal && step.tamper_flash_link === lk.id;
      const isActive = hlLinks.has(lk.id);

      ctx.save();
      ctx.beginPath();
      ctx.moveTo(c.p0.x, c.p0.y);
      ctx.bezierCurveTo(c.cp1.x, c.cp1.y, c.cp2.x, c.cp2.y, c.p3.x, c.p3.y);

      if (isFlash) {
        ctx.strokeStyle = `rgba(239, 68, 68, ${0.55 + 0.45 * pulse})`;
        ctx.lineWidth = 4;
        ctx.shadowColor = "#EF4444";
        ctx.shadowBlur = 16;
      } else if (dead) {
        ctx.strokeStyle = isOriginal && isActive ? "rgba(239, 68, 68, 0.78)" : "rgba(200, 29, 37, 0.38)";
        ctx.lineWidth = isOriginal && isActive ? 2.2 : 1.3;
        ctx.setLineDash([5, 6]);
      } else if (isActive && !isOriginal) {
        ctx.strokeStyle = step.reconstructed_ok ? "#22C55E" : "#22D3EE";
        ctx.lineWidth = 3.2;
        ctx.shadowColor = step.reconstructed_ok ? "#22C55E" : "#22D3EE";
        ctx.shadowBlur = 12;
      } else {
        ctx.strokeStyle = "rgba(253, 230, 138, 0.28)";
        ctx.lineWidth = 1.6;
      }
      ctx.stroke();
      ctx.restore();

      // Link latency/bw label on main canvas
      if (!isOriginal && !dead) {
        const mid = cubicPt(c, 0.5);
        ctx.save();
        ctx.fillStyle = "rgba(10,8,8,0.85)";
        ctx.fillRect(mid.x - 24, mid.y - 8, 48, 15);
        ctx.fillStyle = isActive ? "#22D3EE" : "#A69D9D";
        ctx.font = '600 8.5px "JetBrains Mono", monospace';
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(`${lk.latency_ticks}t · ${lk.bandwidth_per_tick}b`, mid.x, mid.y);
        ctx.restore();
      }
    }

    // Animated orbs on main canvas (or red X slam on original)
    if (!isOriginal) {
      const orbs = step.orbs || [];
      orbs.forEach((orb, idx) => {
        const c = curves.get(orb.link_id);
        if (!c) return;
        const offset = (STATE.orbProgress + idx * 0.24) % 1;
        const t = orb.reverse ? 1 - offset : offset;
        const pt = cubicPt(c, t);
        ctx.save();
        ctx.fillStyle = orb.color || "#22D3EE";
        ctx.shadowColor = orb.color || "#22D3EE";
        ctx.shadowBlur = 14;
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 7, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = "#050404";
        ctx.font = '800 7.5px "JetBrains Mono", monospace';
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(String(orb.label || "").slice(0, 3), pt.x, pt.y);
        ctx.restore();
      });
    } else if (step.original_state && (step.original_state.status === "DROPPED" || step.original_state.status === "DEAD_PATH" || step.original_state.status === "ISOLATED")) {
      const c = curves.get("U1-U2");
      if (c) {
        const pt = cubicPt(c, 0.52);
        ctx.save();
        ctx.fillStyle = "#EF4444";
        ctx.font = '800 13px "JetBrains Mono", monospace';
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText("✕ DROP", pt.x, pt.y - 6);
        ctx.restore();
      }
    }

    // Draw Nodes (STRICTLY 5)
    for (const n of step.nodes || []) {
      const p = pos.get(n.id);
      if (!p) continue;
      const isOff = n.status === "OFFLINE";
      const isRestored = !isOriginal && step.restored_node === n.id;
      const isU5Done = !isOriginal && step.reconstructed_ok && n.id === "U5";
      const qTotal = Object.values(n.queue_depths || {}).reduce((a, b) => a + Number(b || 0), 0);
      const r = isOriginal ? 15 : (n.role === "endpoint" ? 21 : 18);

      let stroke = "#FDE68A";
      if (isOff) stroke = "#EF4444";
      else if (isRestored || isU5Done) stroke = "#22C55E";
      else if (!isOriginal && hlNodes.has(n.id)) stroke = "#22D3EE";

      // DTN Queue pulsing amber halo on U1
      if (!isOriginal && !isOff && qTotal > 0) {
        ctx.save();
        ctx.strokeStyle = `rgba(245, 158, 11, ${0.45 + 0.5 * pulse})`;
        ctx.lineWidth = 2.5;
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 7 + 3 * pulse, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }

      // Node circle
      ctx.save();
      ctx.fillStyle = isOff ? "#1C0809" : "#0A0808";
      ctx.strokeStyle = stroke;
      ctx.lineWidth = isOff ? 2 : 2.5;
      if (isOff) ctx.setLineDash([4, 3]);
      else {
        ctx.shadowColor = stroke;
        ctx.shadowBlur = isRestored || isU5Done ? 18 : 10;
      }
      ctx.beginPath();
      ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.restore();

      // Node ID
      ctx.save();
      ctx.fillStyle = isOff ? "#FCA5A5" : "#EDEBEB";
      ctx.font = isOriginal ? '700 9.5px "JetBrains Mono", monospace' : '800 12px "JetBrains Mono", monospace';
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(n.id, p.x, p.y);
      ctx.restore();

      // Labels & OFFLINE badge
      ctx.save();
      ctx.textAlign = "center";
      if (!isOriginal) {
        ctx.fillStyle = isOff ? "#FCA5A5" : "#EDEBEB";
        ctx.font = '600 10px "Inter", sans-serif';
        ctx.fillText(n.label, p.x, p.y + r + 13);
      }
      if (isOff) {
        ctx.fillStyle = "#EF4444";
        ctx.font = '800 9px "JetBrains Mono", monospace';
        ctx.fillText("✕ OFFLINE", p.x, p.y - r - 9);
      } else if (isRestored) {
        ctx.fillStyle = "#22C55E";
        ctx.font = '800 9px "JetBrains Mono", monospace';
        ctx.fillText("✓ RESTORED", p.x, p.y - r - 9);
      } else if (isU5Done) {
        ctx.fillStyle = "#22C55E";
        ctx.font = '800 9px "JetBrains Mono", monospace';
        ctx.fillText("✓ MATCH", p.x, p.y - r - 9);
      }
      ctx.restore();

      // DTN queue count pill
      if (!isOriginal && qTotal > 0) {
        ctx.save();
        ctx.fillStyle = "#F59E0B";
        ctx.beginPath();
        ctx.arc(p.x - r - 2, p.y - r + 2, 9, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = "#050404";
        ctx.font = '800 9px "JetBrains Mono", monospace';
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(String(qTotal), p.x - r - 2, p.y - r + 2);
        ctx.restore();
      }
    }
  }

  function animate(now) {
    const dt = Math.min(0.1, (now - STATE.lastFrameTime) / 1000);
    STATE.lastFrameTime = now;
    STATE.pulsePhase += dt;
    STATE.orbProgress = (STATE.orbProgress + dt * 0.62) % 1;
    const step = currentStep();
    drawGraph("origCanvas", step, true);
    drawGraph("mainCanvas", step, false);
    requestAnimationFrame(animate);
  }

  /* ------------------------------------------------------------------------
     Events & Boot
     ------------------------------------------------------------------------ */
  function bind() {
    document.querySelectorAll(".act-pill").forEach((btn) => {
      btn.onclick = () => {
        STATE.act = btn.dataset.act;
        loadReplay();
      };
    });
    $("btnDoomRun").onclick = loadReplay;
    $("btnDoomPlay").onclick = togglePlay;
    $("btnDoomPrev").onclick = () => { stopPlay(); setStep(STATE.stepIdx - 1); };
    $("btnDoomNext").onclick = () => { stopPlay(); setStep(STATE.stepIdx + 1); };
    $("selDoomSpeed").onchange = () => {
      if (STATE.playing) {
        stopPlay();
        togglePlay();
      }
    };
    $("rngDoomStep").oninput = (e) => { stopPlay(); setStep(Number(e.target.value)); };
    window.addEventListener("resize", resizeCanvasPair);
  }

  bind();
  resizeCanvasPair();
  loadReplay();
  requestAnimationFrame(animate);
})();
