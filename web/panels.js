/* OsintHunter v2.0 - Calm Anti-Cockpit Navigation & Panels */
(function () {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function getToken() {
    const m = document.querySelector('meta[name="osint-token"]');
    return m ? (m.getAttribute("content") || "") : "";
  }

  function csrfHeaders(extra = {}) {
    return { "x-osint-token": getToken(), ...extra };
  }

  async function api(url, opts = {}) {
    const isForm = opts.body instanceof FormData;
    const baseH = !isForm && opts.body && typeof opts.body === "string" ? { "Content-Type": "application/json" } : {};
    const headers = csrfHeaders({ ...baseH, ...(opts.headers || {}) });
    const res = await fetch(url, { ...opts, headers });
    if (!res.ok) {
      let msg = await res.text().catch(() => String(res.status));
      try { msg = JSON.parse(msg).detail || msg; } catch {}
      throw new Error(msg);
    }
    const ct = res.headers.get("content-type") || "";
    return ct.includes("application/json") ? res.json() : res.text();
  }

  function currentCaseId() {
    const sel = $("#caseSelect");
    return sel ? Number(sel.value) || null : null;
  }

  function noCaseHtml(title) {
    return `<div class="calm-wrap"><div class="card" style="text-align:center;padding:32px">
      <h3 style="margin:0 0 6px;color:var(--accent-hi)">${esc(title)}</h3>
      <p class="muted">You don't have an open case yet. Create or select one above to get started.</p>
      <div style="margin-top:8px"><button type="button" class="primary" onclick="document.getElementById('newCaseBtn')?.click()">+ Create new case</button></div>
    </div></div>`;
  }

  let currentRailGroup = "graph";
  let currentView = "graph";
  let globalSubTab = "cases";
  let aiHistory = [];

  // Map of views to their main button in the 6 rail spaces
  const VIEW_TO_RAIL = {
    graph: "graph",
    list: "list",
    compare: "list",
    notes: "list",
    map: "map",
    timeline: "map",
    global: "global",
    lab: "lab",
    watch: "lab",
    ai: "ai",
  };

  function renderSubNav(view) {
    const sub = $("#subNavBar");
    if (!sub) return;
    if (view === "list" || view === "compare" || view === "notes") {
      sub.classList.remove("hidden");
      sub.innerHTML = `<div class="sub-pills">
        <button class="sub-pill ${view === "list" ? "active" : ""}" data-subview="list">📋 Entity table</button>
        <button class="sub-pill ${view === "compare" ? "active" : ""}" data-subview="compare">⚖ Compare 2 nodes</button>
        <button class="sub-pill ${view === "notes" ? "active" : ""}" data-subview="notes">📝 Case notes</button>
      </div>`;
    } else if (view === "map" || view === "timeline") {
      sub.classList.remove("hidden");
      sub.innerHTML = `<div class="sub-pills">
        <button class="sub-pill ${view === "map" ? "active" : ""}" data-subview="map">🗺 Geographic map</button>
        <button class="sub-pill ${view === "timeline" ? "active" : ""}" data-subview="timeline">⏱ Timeline & Hours</button>
      </div>`;
    } else {
      sub.classList.add("hidden");
      sub.innerHTML = "";
    }
    $$("[data-subview]", sub).forEach((b) => b.addEventListener("click", () => switchView(b.dataset.subview)));
  }

  function switchView(view) {
    if (view === "watch") {
      // Cleanly unified inside Lab -> Watch & OPSEC
      currentView = "lab";
      currentRailGroup = "lab";
      $$("#navRail .rail-btn[data-view]").forEach((b) => b.classList.toggle("active", b.dataset.view === "lab"));
      renderSubNav("lab");
      hideAllViewsExcept("#labView");
      $("#graphBar")?.classList.add("hidden");
      window.OSINT?.renderLab?.("opsec");
      return;
    }

    currentView = view;
    currentRailGroup = VIEW_TO_RAIL[view] || view;
    $$("#navRail .rail-btn[data-view]").forEach((b) => b.classList.toggle("active", b.dataset.view === currentRailGroup));

    const map = {
      graph: "#graphView",
      list: "#listView",
      map: "#mapView",
      timeline: "#timelineView",
      compare: "#compareView",
      global: "#globalView",
      ai: "#aiView",
      lab: "#labView",
      notes: "#notesView",
    };
    hideAllViewsExcept(map[view] || "#graphView");
    $("#graphBar")?.classList.toggle("hidden", view !== "graph");
    renderSubNav(view);

    if (view === "timeline") loadHeatmap();
    if (view === "compare") renderCompare();
    if (view === "global") renderGlobal();
    if (view === "ai") renderAi();
    if (view === "lab") window.OSINT?.renderLab?.();
    window.OSINT?.resizeCanvas?.(view);
  }

  function hideAllViewsExcept(selector) {
    ["#graphView", "#listView", "#mapView", "#timelineView", "#compareView", "#globalView", "#aiView", "#watchView", "#labView", "#notesView"].forEach((sel) => {
      $(sel)?.classList.toggle("hidden", sel !== selector);
    });
  }

  function toggleLeft() {
    $(".layout")?.classList.toggle("collapsed-left");
    window.OSINT?.resizeCanvas?.(currentView);
  }
  function toggleRight() {
    $(".layout")?.classList.toggle("collapsed-right");
    window.OSINT?.resizeCanvas?.(currentView);
  }

  function initMenus() {
    document.addEventListener("click", (e) => {
      const trig = e.target.closest(".menu-trigger");
      if (trig) {
        const drop = trig.closest(".menu-drop");
        const wasOpen = drop.classList.contains("open");
        $$(".menu-drop.open").forEach((d) => d.classList.remove("open"));
        if (!wasOpen) drop.classList.add("open");
        return;
      }
      if (!e.target.closest(".menu-list") || e.target.closest(".menu-item")) {
        $$(".menu-drop.open").forEach((d) => d.classList.remove("open"));
      }
    });
  }

  // Single quiet system-status pill
  async function refreshLeds() {
    try {
      const st = await api("/api/system/status");
      const w = await api("/api/watchlists");
      const watchOn = (w.watchlists || []).some((x) => x.enabled);
      const pill = $("#sysStatusPill");
      const txt = $("#sysLedText");
      if (!pill || !txt) return;
      const parts = [];
      if (st.ollama) parts.push("AI ready");
      if (st.tor) parts.push("Tor");
      if (watchOn) parts.push("Watch");
      pill.classList.toggle("on", parts.length > 0 || !!st.curl_cffi);
      txt.textContent = parts.length ? parts.join(" · ") : "Local";
      pill.title = `curl_cffi: ${st.curl_cffi ? "on" : "off"} · OCR: ${st.rapidocr ? "on" : "off"} · Ollama: ${st.ollama ? "on" : "off"} · Tor: ${st.tor ? "on" : "off"} · Watch: ${watchOn ? "on" : "off"}`;
    } catch (_) {}
  }

  // Heatmap in Timeline
  async function loadHeatmap() {
    const cid = currentCaseId();
    const box = $("#heatmapBox");
    if (!cid || !box) {
      if (box) box.innerHTML = "";
      return;
    }
    try {
      const hm = await api(`/api/cases/${cid}/intel/heatmap`);
      if (!hm.total_events) {
        box.innerHTML = "";
        return;
      }
      const days = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
      const off = typeof hm.estimated_utc_offset === "number" ? `UTC${hm.estimated_utc_offset >= 0 ? "+" : ""}${hm.estimated_utc_offset}` : "—";
      let html = `<div class="card"><div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px">
        <b>Hourly activity pattern (7×24 UTC)</b>
        <span class="muted small">${hm.total_events} events · Est. sleep window: <code>${esc(hm.sleep_window_utc)}</code> · Likely zone: <b>${esc(off)}</b></span>
      </div><div class="heatmap-grid">`;
      (hm.matrix || []).forEach((row, dIdx) => {
        html += `<div class="muted">${days[dIdx]}</div>`;
        row.forEach((cnt, hIdx) => {
          const alpha = cnt > 0 ? Math.min(0.95, 0.22 + cnt * 0.18) : 0.05;
          html += `<div class="hm-cell" style="background:rgba(122,162,247,${alpha})" title="${days[dIdx]} ${String(hIdx).padStart(2, "0")}:00 UTC — ${cnt} events"></div>`;
        });
      });
      html += "</div></div>";
      box.innerHTML = html;
    } catch (_) {
      box.innerHTML = "";
    }
  }

  // Side-by-side comparator (FIXED: real route /api/cases/{cid} + clean table + XSS-safe)
  async function renderCompare() {
    const cid = currentCaseId();
    const box = $("#compareView");
    if (!box) return;
    if (!cid) {
      box.innerHTML = noCaseHtml("Side-by-side comparator");
      return;
    }
    try {
      const g = await api(`/api/cases/${cid}`);
      const ents = g.entities || [];
      if (ents.length < 2) {
        box.innerHTML = `<div class="calm-wrap"><div class="card"><p class="muted">You need at least 2 entities in the case to compare them side by side.</p></div></div>`;
        return;
      }
      const opts = ents.map((e) => `<option value="${esc(e.id)}">[${esc(e.type)}] ${esc(e.label)}</option>`).join("");
      box.innerHTML = `<div class="calm-wrap">
        <div class="card">
          <div class="card-title">Compare two accounts or entities side by side</div>
          <div class="row">
            <select id="cmpA">${opts}</select>
            <select id="cmpB">${opts}</select>
            <button id="cmpRunBtn" class="primary" style="flex:0 0 auto">Compare</button>
          </div>
          <div id="cmpResult"></div>
        </div>
      </div>`;
      if (ents.length >= 2) $("#cmpB").selectedIndex = 1;
      $("#cmpRunBtn")?.addEventListener("click", async () => {
        const a = $("#cmpA").value;
        const b = $("#cmpB").value;
        if (a === b) return toast?.("Choose two different entities", true);
        const res = await api(`/api/cases/${cid}/compare`, { method: "POST", body: JSON.stringify({ a, b }) });
        const fmtCard = (ent) => {
          const at = ent?.attrs || {};
          const av = at._avatar ? `<img src="${esc(at._avatar)}" style="width:48px;height:48px;border-radius:8px;object-fit:cover;border:1px solid var(--border)">` : "";
          const rows = Object.entries(at)
            .filter(([k]) => !k.startsWith("_"))
            .slice(0, 14)
            .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : v)}</td></tr>`)
            .join("");
          return `<div class="card">
            <div style="display:flex;gap:10px;align-items:center">${av}<div><b>${esc(ent?.label || "")}</b><div class="muted small">${esc(ent?.value || "")}</div></div></div>
            <table class="attrs">${rows || '<tr><td colspan="2" class="muted">No public attributes</td></tr>'}</table>
          </div>`;
        };
        $("#cmpResult").innerHTML = `
          <div class="ok-banner" style="margin-top:10px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px">
            <span>Bio similarity: <b>${res.bio_similarity ?? 0}%</b></span>
            <span>Photo similarity: <b>${res.photo_similarity ?? "—"}%</b></span>
            <span>Geographic distance: <b>${res.distance_km != null ? res.distance_km + " km" : "—"}</b></span>
            <span>Common connections: <b>${(res.common_neighbors || []).length}</b></span>
          </div>
          <div class="compare-grid">${fmtCard(res.a)}${fmtCard(res.b)}</div>`;
      });
    } catch (e) {
      box.innerHTML = `<div class="calm-wrap"><div class="alert-banner">${esc(e.message)}</div></div>`;
    }
  }

  // Global search + Image + Datasets (one tool at a time with clean sub-pills)
  function renderGlobal() {
    const box = $("#globalView");
    if (!box) return;
    box.innerHTML = `<div class="calm-wrap">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
        <div class="sub-pills" id="globalPills">
          <button class="sub-pill ${globalSubTab === "cases" ? "active" : ""}" data-gtab="cases">🔎 Across all your cases</button>
          <button class="sub-pill ${globalSubTab === "img" ? "active" : ""}" data-gtab="img">🖼 Reverse image search</button>
          <button class="sub-pill ${globalSubTab === "duck" ? "active" : ""}" data-gtab="duck">🗄 Local datasets (DuckDB)</button>
        </div>
      </div>
      <div id="globalPane"></div>
    </div>`;

    $$("#globalPills .sub-pill").forEach((b) =>
      b.addEventListener("click", () => {
        globalSubTab = b.dataset.gtab;
        renderGlobal();
      })
    );

    const pane = $("#globalPane");
    if (globalSubTab === "cases") {
      pane.innerHTML = `
        <div class="card">
          <div class="card-title">Search across all your saved investigations</div>
          <div class="row">
            <input id="globalQ" placeholder="Enter email, username, RUT, phone, name or domain…">
            <button id="globalSearchBtn" class="primary" style="flex:0 0 auto">Search</button>
          </div>
          <div id="globalResults" style="margin-top:8px"></div>
        </div>`;
      const runQ = async () => {
        const q = $("#globalQ").value.trim();
        if (!q) return;
        const res = await api(`/api/search/global?q=${encodeURIComponent(q)}`);
        const out = $("#globalResults");
        out.innerHTML = (res.results || []).length
          ? res.results.map((r) => `
            <div class="cand">
              <div><span class="chip">${esc(r.case_name)}</span> <b>[${esc(r.type)}]</b> ${esc(r.label)}</div>
              <button class="ghost small" data-opencase="${r.case_id}">Open case ↗</button>
            </div>`).join("")
          : '<p class="muted small">No matches in your cases.</p>';
        $$("[data-opencase]", out).forEach((b) =>
          b.addEventListener("click", async () => {
            await window.OSINT?.openCase?.(Number(b.dataset.opencase));
            switchView("graph");
          })
        );
      };
      $("#globalSearchBtn")?.addEventListener("click", runQ);
      $("#globalQ")?.addEventListener("keydown", (e) => { if (e.key === "Enter") runQ(); });
    } else if (globalSubTab === "img") {
      pane.innerHTML = `
        <div class="card">
          <div class="card-title">Reverse Image Search (Local cases + 8 web engines)</div>
          <p class="muted small">Upload or paste (<b>Ctrl+V</b>) any photo. First it privately checks your local cases; if you click <b>Search on the internet</b>, it creates a temporary link (self-destructing) and loads your photo directly into Google Lens, Yandex, Bing, TinEye, SauceNAO, IQDB, KarmaDecay and Baidu.</p>
          <div class="row" style="align-items:center">
            <input type="file" id="globalImgInput" accept="image/*">
            <button id="globalImgWebBtn" class="primary small hidden" style="flex:0 0 auto">🌐 Search on the internet</button>
            <button id="globalImgCopyBtn" class="ghost small hidden" style="flex:0 0 auto">📋 Copy image</button>
          </div>
          <div id="globalImgPreview" style="margin-top:6px"></div>
          <div id="globalImgEngines" style="margin-top:8px;display:flex;flex-wrap:wrap;gap:6px"></div>
          <div id="globalImgWebResults" style="margin-top:8px"></div>
          <div id="globalImgResults" style="margin-top:8px"></div>
        </div>`;
      let lastLocalImgFile = null;
      async function handleGlobalImageFile(f) {
        if (!f) return;
        lastLocalImgFile = f;
        $("#globalImgCopyBtn")?.classList.remove("hidden");
        $("#globalImgWebBtn")?.classList.remove("hidden");
        const urlObj = URL.createObjectURL(f);
        $("#globalImgPreview").innerHTML = `<img src="${urlObj}" style="max-height:120px;border-radius:8px;border:1px solid var(--border)">`;
        $("#globalImgEngines").innerHTML = "";
        $("#globalImgWebResults").innerHTML = "";
        const fd = new FormData();
        fd.append("file", f, f.name || "image.png");
        const r = await api("/api/search/image", { method: "POST", body: fd });
        $("#globalImgResults").innerHTML = (r.matches || []).length
          ? `<div class="small muted">Matches in your local cases:</div>` + r.matches.map((m) => `
              <div class="cand"><div><b>${m.similarity}%</b> (${esc(m.match_type)}) · <span class="chip">${esc(m.case_name)}</span> ${esc(m.type)}: <b>${esc(m.label)}</b></div></div>`).join("")
          : '<p class="muted small">No matches in your local cases. Click <b>🌐 Search on the internet</b> above to open it in the 8 engines.</p>';
      }
      window._handleGlobalImageFile = handleGlobalImageFile;
      $("#globalImgInput")?.addEventListener("change", (e) => handleGlobalImageFile(e.target.files?.[0]));
      $("#globalImgWebBtn")?.addEventListener("click", async () => {
        if (!lastLocalImgFile) return;
        const btn = $("#globalImgWebBtn");
        const engBox = $("#globalImgEngines");
        const webOut = $("#globalImgWebResults");
        btn.disabled = true;
        btn.textContent = "⏳ Uploading…";
        engBox.innerHTML = `<div class="small muted" style="width:100%">⏳ Generating direct links to the 8 engines…</div>`;
        webOut.innerHTML = "";
        try {
          const fd = new FormData();
          fd.append("file", lastLocalImgFile, lastLocalImgFile.name || "image.png");
          const data = await api("/api/search/image/web", { method: "POST", body: fd });
          if (data.engine_links?.length) {
            engBox.innerHTML = `<div class="small muted" style="width:100%">Click to see results with your photo already loaded:</div>`
              + data.engine_links.map((e) => `<a class="ghost small" style="padding:5px 10px;border:1px solid var(--border);border-radius:6px" href="${esc(e.url)}" target="_blank" rel="noopener">${esc(e.name)} ↗</a>`).join("");
          } else {
            engBox.innerHTML = '<p class="muted small">Could not generate temporary URL. Use «Copy image» and Ctrl+V.</p>';
          }
          if (data.direct_results?.length) {
            webOut.innerHTML = `<div class="small muted" style="margin-bottom:4px">Direct matches (IQDB / SauceNAO):</div>`
              + data.direct_results.map((x) => `<div class="cand"><div><b>${x.similarity}%</b> · <b>${esc(x.engine)}</b> — <a href="${esc(x.url)}" target="_blank" rel="noopener">${esc(x.title)}</a></div></div>`).join("");
          }
        } catch (err) {
          engBox.innerHTML = `<div class="alert-banner">${esc(err.message)}</div>`;
        } finally {
          btn.disabled = false;
          btn.textContent = "🌐 Search on the internet";
        }
      });
      $("#globalImgCopyBtn")?.addEventListener("click", () => lastLocalImgFile && copyImageBlobToClipboard(lastLocalImgFile));
    } else {
      pane.innerHTML = `
        <div class="card">
          <div class="card-title">Ultra-fast Local Dataset Search (DuckDB)</div>
          <p class="muted small">Place <code>.csv</code>, <code>.parquet</code>, <code>.json</code> or <code>.jsonl</code> files in your <code>data/datasets/</code> folder to query gigabytes in milliseconds.</p>
          <div class="row">
            <input id="duckQ" placeholder="Term to search in your local datasets…">
            <button id="duckBtn" class="primary" style="flex:0 0 auto">Query DuckDB</button>
          </div>
          <div id="duckOut" style="margin-top:8px"></div>
        </div>`;
      const runDuck = async () => {
        const q = $("#duckQ").value.trim();
        if (!q) return;
        const res = await api("/api/datasets/query", { method: "POST", body: JSON.stringify({ q }) });
        $("#duckOut").innerHTML = (res.results || []).length
          ? res.results.map((r) => `<div class="card small"><b>${esc(r.file)}</b><pre class="diff-pre" style="margin:4px 0 0">${esc(JSON.stringify(r.row, null, 2))}</pre></div>`).join("")
          : '<p class="muted small">No matches (or no files in data/datasets/ yet).</p>';
      };
      $("#duckBtn")?.addEventListener("click", runDuck);
      $("#duckQ")?.addEventListener("keydown", (e) => { if (e.key === "Enter") runDuck(); });
    }
  }

  // Local AI assistant (XSS-safe + Run-suggestion button)
  function renderAi() {
    const cid = currentCaseId();
    const box = $("#aiView");
    if (!box) return;
    if (!cid) {
      box.innerHTML = noCaseHtml("Local AI Copilot & Chat");
      return;
    }
    box.innerHTML = `<div class="calm-wrap">
      <div class="card">
        <div class="card-title">
          <span>Research Copilot & Case Chat</span>
          <div class="row" style="flex:0 0 auto">
            <button id="aiSuggestBtn" class="ghost small">✨ Suggest next steps</button>
            <button id="aiNerBtn" class="ghost small">🔍 Extract hidden emails/entities</button>
          </div>
        </div>
        <div id="aiSuggestOut"></div>
        <div id="aiChatOut" style="display:flex;flex-direction:column;gap:8px;max-height:48vh;overflow:auto;margin:6px 0">
          ${aiHistory.map((m) => `<div class="card small" style="border-left:3px solid ${m.role === "user" ? "var(--border2)" : "var(--accent)"}"><b>${m.role === "user" ? "You" : "AI analyst"}:</b><div>${esc(m.content)}</div></div>`).join("") || '<p class="muted small">Ask anything about the entities, connections, contradictions or pending leads in this case.</p>'}
        </div>
        <div class="row">
          <input id="aiChatIn" placeholder="E.g.: Which accounts are most likely the same person, and why?">
          <button id="aiChatSend" class="primary" style="flex:0 0 auto">Ask</button>
        </div>
      </div>
    </div>`;

    $("#aiSuggestBtn")?.addEventListener("click", async () => {
      const out = $("#aiSuggestOut");
      out.innerHTML = '<p class="muted small">⏳ Analyzing the graph to propose pivots…</p>';
      try {
        const res = await api(`/api/cases/${cid}/ai/suggest`, { method: "POST" });
        out.innerHTML = (res.suggestions || []).map((s) => `
          <div class="cand">
            <div><b>${esc(s.title)}</b> — <span class="muted small">${esc(s.reason)}</span></div>
            ${s.entity_id ? `<button class="primary small" data-runent="${esc(s.entity_id)}" data-runmod="${esc(s.module || "")}">▶ Run</button>` : ""}
          </div>`).join("") || '<p class="muted small">No pending suggestions.</p>';
        $$("[data-runent]", out).forEach((b) =>
          b.addEventListener("click", async () => {
            const mods = b.dataset.runmod ? [b.dataset.runmod] : null;
            await window.OSINT?.startScan?.(b.dataset.runent, mods, 0);
            switchView("graph");
          })
        );
      } catch (e) {
        out.innerHTML = `<div class="alert-banner">${esc(e.message)}</div>`;
      }
    });

    $("#aiNerBtn")?.addEventListener("click", async () => {
      const res = await api(`/api/cases/${cid}/ai/ner`, { method: "POST", body: JSON.stringify({ apply: true }) });
      const n = (res.obfuscated_emails || []).length;
      $("#aiSuggestOut").innerHTML = `<div class="ok-banner">NER scan complete: <b>${n}</b> obfuscated emails de-obfuscated and added to the graph.</div>`;
      if (n > 0) window.OSINT?.openCase?.(cid);
    });

    const sendChat = async () => {
      const inp = $("#aiChatIn");
      const msg = inp?.value.trim();
      if (!msg) return;
      inp.value = "";
      aiHistory.push({ role: "user", content: msg });
      renderAi();
      try {
        const res = await api(`/api/cases/${cid}/ai/chat`, {
          method: "POST",
          body: JSON.stringify({ message: msg, history: aiHistory.slice(-6) }),
        });
        aiHistory.push({ role: "assistant", content: res.reply || res.error || "No response (is Ollama running?)" });
      } catch (e) {
        aiHistory.push({ role: "assistant", content: "Error: " + e.message });
      }
      renderAi();
    };
    $("#aiChatSend")?.addEventListener("click", sendChat);
    $("#aiChatIn")?.addEventListener("keydown", (e) => { if (e.key === "Enter") sendChat(); });
  }

  function initSettingsTabs() {
    $$("#settingsTabs .dlg-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tab = btn.dataset.stab;
        $$("#settingsTabs .dlg-tab").forEach((b) => b.classList.toggle("active", b.dataset.stab === tab));
        $$("#settingsDlg .stab-pane").forEach((p) => p.classList.toggle("hidden", p.dataset.stab !== tab));
      });
    });
  }

  // Wire up graph-intelligence buttons, email headers, merge, transcription and exports
  function initActionsAndDropzone() {
    const dz = $("#universalDropzone");
    const inp = $("#imageInput");
    if (dz && inp) {
      dz.addEventListener("click", () => inp.click());
      dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
      dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
      dz.addEventListener("drop", async (e) => {
        e.preventDefault();
        dz.classList.remove("dragover");
        const f = e.dataTransfer?.files?.[0];
        const cid = currentCaseId();
        if (!f) return;
        if (!cid) return toast?.("Create or open a case first", true);
        const fd = new FormData();
        fd.append("file", f);
        await api(`/api/cases/${cid}/upload`, { method: "POST", body: fd });
        toast?.(`File «${f.name}» processed and added to the case`);
        window.OSINT?.openCase?.(cid);
      });
    }

    $("#presetSelect")?.addEventListener("change", (e) => {
      const txt = e.target.options[e.target.selectedIndex]?.text.replace(/^Scope:\s*/i, "") || "Standard";
      const badge = $("#presetBadge");
      if (badge) badge.textContent = txt;
    });

    $$(".export-fmt").forEach((btn) => {
      btn.addEventListener("click", () => {
        const cid = currentCaseId();
        if (cid) window.open(`/api/cases/${cid}/export/${btn.dataset.fmt}`, "_blank");
      });
    });

    // Remaining Graph menu actions to wire up
    $("#communitiesBtn")?.addEventListener("click", async () => {
      const cid = currentCaseId();
      if (!cid) return;
      const d = await api(`/api/cases/${cid}/intel/graph`);
      toast?.(`${(d.communities || []).length} communities detected in ${d.nodes} nodes`);
    });
    $("#centralityBtn")?.addEventListener("click", async () => {
      const cid = currentCaseId();
      if (!cid) return;
      const d = await api(`/api/cases/${cid}/intel/graph`);
      const top = (d.bridges || []).slice(0, 3).map((b) => b.label).join(", ");
      toast?.(top ? `Key bridge nodes: ${top}` : "Small graph with no notable bridges");
    });
    $("#shortestPathBtn")?.addEventListener("click", async () => {
      const cid = currentCaseId();
      if (!cid) return;
      const g = await api(`/api/cases/${cid}`);
      const ents = g.entities || [];
      if (ents.length < 2) return toast?.("At least 2 nodes are needed", true);
      const src = prompt("ID or exact value of the source node (e.g.: " + ents[0].id + "):", ents[0].id);
      const dst = prompt("ID of the destination node (e.g.: " + ents[ents.length - 1].id + "):", ents[ents.length - 1].id);
      if (!src || !dst) return;
      const res = await api(`/api/cases/${cid}/intel/path?src=${encodeURIComponent(src)}&dst=${encodeURIComponent(dst)}`);
      toast?.(res.found ? "Path: " + res.path.map((p) => p.label).join(" → ") : "No connection between those two nodes", !res.found);
    });
    $("#canariesBtn")?.addEventListener("click", async () => {
      toast?.("Checking source health…");
      const res = await api("/api/health/canaries", { method: "POST" });
      toast?.(`Health checked · broken sites discarded: ${(res.broken || []).length}`);
    });
    $("#mergeCaseBtn")?.addEventListener("click", async () => {
      const cid = currentCaseId();
      if (!cid) return;
      const src = Number(prompt("Enter the numeric ID of the case to merge into the current one:"));
      if (!src || src === cid) return;
      await api(`/api/cases/${cid}/merge`, { method: "POST", body: JSON.stringify({ source_case_id: src }) });
      toast?.("Cases merged");
      window.OSINT?.openCase?.(cid);
    });
    $("#emailHeadersBtn")?.addEventListener("click", async () => {
      const cid = currentCaseId();
      if (!cid) return toast?.("Open or create a case first", true);
      const raw = prompt("Paste the full email headers here (Received, From, SPF/DKIM…):");
      if (!raw || !raw.trim()) return;
      const r = await api(`/api/cases/${cid}/email-headers`, { method: "POST", body: JSON.stringify({ raw }) });
      toast?.(`Headers analyzed (${(r.received_ips || []).length} IPs extracted)`);
      window.OSINT?.openCase?.(cid);
    });
    $("#transcribeBtn")?.addEventListener("click", () => $("#transcribeInput")?.click());
    $("#transcribeInput")?.addEventListener("change", async (e) => {
      const f = e.target.files?.[0];
      const cid = currentCaseId();
      if (!f || !cid) return;
      toast?.("Transcribing audio/video with local Whisper…");
      const fd = new FormData();
      fd.append("file", f);
      const r = await api(`/api/cases/${cid}/transcribe`, { method: "POST", body: fd });
      toast?.(r.ok ? "Transcript added to the case" : (r.error || "Could not transcribe"), !r.ok);
      if (r.ok) window.OSINT?.openCase?.(cid);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    $$("#navRail .rail-btn[data-view]").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
    $("#toggleLeftBtn")?.addEventListener("click", toggleLeft);
    $("#toggleRightBtn")?.addEventListener("click", toggleRight);
    $("#sysStatusPill")?.addEventListener("click", () => $("#settingsBtn")?.click());

    document.addEventListener("keydown", (e) => {
      if (e.target.matches("input,textarea,select,[contenteditable]")) return;
      if (e.key === "[") toggleLeft();
      if (e.key === "]") toggleRight();
    });

    document.addEventListener("paste", async (e) => {
      const items = e.clipboardData?.items;
      if (!items) return;
      let imgFile = null;
      for (const it of items) {
        if (it.type && it.type.startsWith("image/")) {
          imgFile = it.getAsFile();
          break;
        }
      }
      if (!imgFile) return;
      e.preventDefault();
      const inGlobal = !$("#globalView")?.classList.contains("hidden");
      if (inGlobal) {
        if (globalSubTab !== "img") {
          globalSubTab = "img";
          renderGlobal();
        }
        if (typeof window._handleGlobalImageFile === "function") {
          await window._handleGlobalImageFile(imgFile);
        }
        toast?.("Image pasted: click «Search on the internet» to open it in the 8 engines");
        return;
      }
      const cid = currentCaseId();
      if (!cid) return toast?.("Create or open a case first to paste an image", true);
      const fd = new FormData();
      fd.append("file", imgFile, imgFile.name || `clipboard_${Date.now()}.png`);
      try {
        await api(`/api/cases/${cid}/upload`, { method: "POST", body: fd });
        toast?.("Image pasted (EXIF + OCR + multi-hash)");
        window.OSINT?.openCase?.(cid);
      } catch (err) {
        toast?.("Error processing image: " + err.message, true);
      }
    });

    initMenus();
    initSettingsTabs();
    initActionsAndDropzone();
    refreshLeds();

    document.addEventListener("click", async (e) => {
      const copyBtn = e.target.closest("#copyImgBtn");
      if (copyBtn && copyBtn.dataset.imgurl) {
        try {
          const resp = await fetch(copyBtn.dataset.imgurl);
          await copyImageBlobToClipboard(await resp.blob());
        } catch (err) {
          toast?.("Could not copy the image: " + err.message, true);
        }
        return;
      }
      const addBtn = e.target.closest("#revHitsAddBtn");
      if (addBtn) {
        const cid = currentCaseId();
        const eid = addBtn.dataset.eid;
        const urls = ($("#revHitsInput")?.value || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
        if (!cid || !eid || !urls.length) return;
        const res = await api(`/api/cases/${cid}/image-hits`, { method: "POST", body: JSON.stringify({ entity_id: eid, urls }) });
        toast?.(`${res.added || 0} URLs added to the graph`);
        window.OSINT?.openCase?.(cid);
      }
    });
  });

  async function copyImageBlobToClipboard(blob) {
    try {
      const img = await createImageBitmap(blob);
      const canvas = document.createElement("canvas");
      canvas.width = img.width;
      canvas.height = img.height;
      canvas.getContext("2d").drawImage(img, 0, 0);
      const pngBlob = await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
      await navigator.clipboard.write([new ClipboardItem({ "image/png": pngBlob })]);
      toast?.("Image copied: paste it with Ctrl+V");
    } catch (_) {
      toast?.("Could not copy to clipboard (click inside the window and try again)", true);
    }
  }

  window.OSINT = Object.assign(window.OSINT || {}, {
    switchView,
    toggleLeft,
    toggleRight,
    refreshLeds,
  });
})();
