/* OsintHunter v2.0 - Forensic Lab & GEOINT */
(function () {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function getToken() {
    const m = document.querySelector('meta[name="osint-token"]');
    return m ? (m.getAttribute("content") || "") : "";
  }

  async function labApi(url, opts = {}) {
    const isForm = opts.body instanceof FormData;
    const headers = { "x-osint-token": getToken(), ...(isForm ? {} : { "Content-Type": "application/json" }), ...(opts.headers || {}) };
    const r = await fetch(url, { ...opts, headers });
    if (!r.ok) {
      let msg = await r.text().catch(() => String(r.status));
      try { msg = JSON.parse(msg).detail || msg; } catch {}
      throw new Error(msg);
    }
    const ct = r.headers.get("content-type") || "";
    return ct.includes("application/json") ? r.json() : r;
  }

  function caseId() {
    const sel = $("#caseSelect");
    return sel ? Number(sel.value) || null : null;
  }

  function noCaseCard(title) {
    return `<div class="card" style="text-align:center;padding:28px">
      <h3 style="margin:0 0 6px;color:var(--accent-hi)">${esc(title)}</h3>
      <p class="muted">Create or select a case above to use this tool on your data.</p>
      <div style="margin-top:8px"><button type="button" class="primary" onclick="document.getElementById('newCaseBtn')?.click()">+ Create new case</button></div>
    </div>`;
  }

  let activeTab = "dossier";
  let subMode = { geoint: "osm", doc: "inspect", intel: "ach", opsec: "watch" };
  let achState = null;

  function renderLab(forceTab) {
    if (forceTab) activeTab = forceTab;
    const box = $("#labView");
    if (!box) return;
    box.innerHTML = `<div class="calm-wrap">
      <div class="lab-tabs" id="labTabs" style="margin-bottom:4px">
        <button class="lab-tab ${activeTab === "dossier" ? "active" : ""}" data-ltab="dossier">📋 Dossier</button>
        <button class="lab-tab ${activeTab === "ids" ? "active" : ""}" data-ltab="ids">🔑 Decode IDs</button>
        <button class="lab-tab ${activeTab === "img" ? "active" : ""}" data-ltab="img">🖼 Image</button>
        <button class="lab-tab ${activeTab === "doc" ? "active" : ""}" data-ltab="doc">📄 Documents & Style</button>
        <button class="lab-tab ${activeTab === "geoint" ? "active" : ""}" data-ltab="geoint">🌍 GEOINT</button>
        <button class="lab-tab ${activeTab === "intel" ? "active" : ""}" data-ltab="intel">🧠 Hypotheses & Flows</button>
        <button class="lab-tab ${activeTab === "opsec" ? "active" : ""}" data-ltab="opsec">🔐 Watch & OPSEC</button>
      </div>
      <div id="labBody"></div>
    </div>`;

    $$("#labTabs .lab-tab").forEach((b) =>
      b.addEventListener("click", () => {
        activeTab = b.dataset.ltab;
        renderLab();
      })
    );
    const body = $("#labBody");
    if (activeTab === "dossier") renderDossier(body);
    else if (activeTab === "ids") renderIdDecoder(body);
    else if (activeTab === "img") renderImgForensics(body);
    else if (activeTab === "doc") renderDocStylo(body);
    else if (activeTab === "geoint") renderGeoint(body);
    else if (activeTab === "intel") renderIntel(body);
    else if (activeTab === "opsec") renderOpsec(body);
  }

  // ==================== 1. EXECUTIVE DOSSIER (EVIDENCE CHAIN) ====================
  async function renderDossier(root) {
    const cid = caseId();
    if (!cid) return (root.innerHTML = noCaseCard("Executive Dossier & Evidence Chains"));
    root.innerHTML = '<div class="card"><p class="muted small">⏳ Building evidence chains from the graph…</p></div>';
    try {
      const d = await labApi(`/api/cases/${cid}/dossier`);
      const confHtml = d.confirmed_accounts.length
        ? d.confirmed_accounts.map((a) => `
          <div class="chain-row">
            <div style="display:flex;justify-content:space-between;align-items:center">
              <b>${esc(a.label)}</b>
              <span class="conf High">${a.confidence}%</span>
            </div>
            <div class="chain-path">${esc(a.chain)}</div>
            ${a.signals.length ? `<div class="muted small" style="margin-top:3px">${esc(a.signals.join(" · "))}</div>` : ""}
          </div>`).join("")
        : '<p class="muted small">No high-confidence (≥70 %) or manually confirmed accounts yet.</p>';

      const probHtml = d.probable_accounts.length
        ? `<details style="margin-top:8px"><summary>Probable accounts to review (${d.probable_accounts.length})</summary>
            ${d.probable_accounts.map((a) => `<div class="chain-row"><b>${esc(a.label)}</b> <span class="conf Media">${a.confidence}%</span><div class="chain-path">${esc(a.chain)}</div></div>`).join("")}
          </details>`
        : "";

      const leadsHtml = d.open_leads.length
        ? `<div class="section"><h4>Open leads ready to pivot (${d.open_leads.length})</h4>
            ${d.open_leads.map((l) => `<div class="cand"><span><b>[${esc(l.type)}]</b> ${esc(l.label)}</span>
              <button class="ghost small" data-scanlead="${esc(l.id)}">▶ Investigate</button></div>`).join("")}
          </div>`
        : "";

      root.innerHTML = `
        <div class="card">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
            <div>
              <div class="card-title">Evidence-Chain Dossier — ${esc(d.case_name)}</div>
              <div class="muted small">Shows exactly how each finding connects to your initial target.</div>
            </div>
            <div class="row" style="flex:0 0 auto">
              <button id="copyDossierBtn" class="ghost small">📋 Copy Markdown</button>
              <button id="dlDossierBtn" class="primary small">⬇ Download .md</button>
            </div>
          </div>
          <div class="section"><h4>Confirmed / High-Confidence Identities (${d.confirmed_accounts.length})</h4>${confHtml}${probHtml}</div>
          ${d.locations.length ? `<div class="section"><h4>Linked Locations (${d.locations.length})</h4>${d.locations.map((l) => `<div class="chain-row">📍 <b>${esc(l.label)}</b><div class="chain-path">${esc(l.chain)}</div></div>`).join("")}</div>` : ""}
          ${d.breaches.length ? `<div class="section"><h4>Breaches (${d.breaches.length})</h4>${d.breaches.map((b) => `<div class="chain-row" style="border-left-color:var(--err)">⚠️ <b>${esc(b.label)}</b><div class="chain-path">${esc(b.chain)}</div></div>`).join("")}</div>` : ""}
          ${leadsHtml}
        </div>`;

      $("#copyDossierBtn")?.addEventListener("click", () => {
        navigator.clipboard?.writeText(d.markdown);
        toast?.("Dossier copied to clipboard");
      });
      $("#dlDossierBtn")?.addEventListener("click", () => downloadBlob(d.markdown, `dossier_${cid}.md`, "text/markdown"));
      $$("[data-scanlead]", root).forEach((b) =>
        b.addEventListener("click", async () => {
          await window.OSINT?.startScan?.(b.dataset.scanlead, null, 0);
          window.OSINT?.switchView?.("graph");
        })
      );
    } catch (e) {
      root.innerHTML = `<div class="alert-banner">${esc(e.message)}</div>`;
    }
  }

  // ==================== 2. FORENSIC ID & TIMESTAMP DECODER ====================
  function renderIdDecoder(root) {
    root.innerHTML = `
      <div class="card">
        <div class="card-title">Forensic Decoder for IDs, Links and Hidden Timestamps</div>
        <p class="muted small">Paste a numeric ID or link from <b>Discord, X/Twitter, Instagram, Mastodon</b>, a <b>UUIDv1</b> (extracts date + MAC address), a <b>MongoDB ObjectId</b>, a <b>ULID</b>, a <b>JWT token</b> or <b>Base64</b> to extract the exact date down to the millisecond.</p>
        <div class="row">
          <input id="idDecInput" placeholder="E.g.: 175928847299117063 · tweet/Discord URL · UUIDv1 · eyJhbGci...">
          <button id="idDecBtn" class="primary" style="flex:0 0 auto">Decode</button>
        </div>
        <div class="clue-chips">
          <span class="clue-chip" data-idexample="https://x.com/jack/status/20">Tweet URL example</span>
          <span class="clue-chip" data-idexample="175928847299117063">Discord ID example</span>
          <span class="clue-chip" data-idexample="507f1f77bcf86cd799439011">Mongo ObjectId example</span>
          <span class="clue-chip" data-idexample="6ba7b810-9dad-11d1-80b4-00c04fd430c8">UUIDv1 (MAC) example</span>
        </div>
        <div id="idDecOut" style="margin-top:8px"></div>
      </div>`;

    const run = async () => {
      const val = $("#idDecInput").value.trim();
      if (!val) return;
      const d = await labApi("/api/lab/decode-id", { method: "POST", body: JSON.stringify({ value: val }) });
      const out = $("#idDecOut");
      if (!d.findings?.length) {
        out.innerHTML = '<p class="muted small">No known timestamp or structure detected in that value.</p>';
        return;
      }
      out.innerHTML = d.findings.map((f) => `
        <div class="chain-row">
          <b>${esc(f.kind)}</b> ${f.token ? `<code class="small">${esc(f.token)}</code>` : ""}
          ${f.timestamp_utc ? `<div style="margin-top:4px">🕒 Exact date: <b style="color:var(--accent-hi)">${esc(f.timestamp_utc)}</b></div>` : ""}
          ${f.mac_address ? `<div>🖧 Extracted MAC address: <code>${esc(f.mac_address)}</code> <span class="muted small">(${esc(f.mac_note)})</span></div>` : ""}
          ${f.worker_id != null ? `<div class="muted small">Worker: ${f.worker_id} · Sequence: ${f.sequence}</div>` : ""}
          ${f.decoded_text ? `<pre class="diff-pre" style="margin-top:4px">${esc(f.decoded_text)}</pre>` : ""}
          ${f.payload ? `<pre class="diff-pre" style="margin-top:4px">${esc(JSON.stringify({ dates: f.decoded_dates, payload: f.payload }, null, 2))}</pre>` : ""}
        </div>`).join("");
    };
    $("#idDecBtn")?.addEventListener("click", run);
    $("#idDecInput")?.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
    $$("[data-idexample]", root).forEach((ch) =>
      ch.addEventListener("click", () => {
        $("#idDecInput").value = ch.dataset.idexample;
        run();
      })
    );
  }

  // ==================== 3. IMAGE FORENSICS ====================
  function renderImgForensics(root) {
    root.innerHTML = `
      <div class="card">
        <div class="card-title">Image Forensics (ELA · Noise · Clone · Luminance · Stego/EOF)</div>
        <p class="muted small">Check whether a screenshot, invoice or photo was edited, has cloned regions, or hides data after the end of the file.</p>
        <div class="row" style="align-items:center">
          <input type="file" id="fImgFile" accept="image/*">
          <label class="small muted" style="flex:0 0 auto">ELA quality <input id="fImgElaQ" type="number" value="90" min="50" max="98" style="width:64px"></label>
          <button id="fImgRunBtn" class="primary" style="flex:0 0 auto">Analyze</button>
        </div>
        <div id="fImgOut" style="margin-top:8px"></div>
      </div>`;

    $("#fImgRunBtn")?.addEventListener("click", async () => {
      const f = $("#fImgFile")?.files?.[0];
      if (!f) return toast?.("Select an image first", true);
      const out = $("#fImgOut");
      out.innerHTML = '<p class="muted small">⏳ Analyzing ELA compression, sensor noise, clones and binary structure…</p>';
      try {
        const fd = new FormData();
        fd.append("file", f);
        const q = Number($("#fImgElaQ")?.value || 90);
        const d = await labApi(`/api/lab/image-forensics?ela_quality=${q}`, { method: "POST", body: fd });
        const alertsHtml = (d.alerts || []).length
          ? `<div class="alert-banner"><b>Alerts (${d.alerts.length}):</b><ul style="margin:4px 0 0;padding-left:18px">${d.alerts.map((a) => `<li>${esc(a)}</li>`).join("")}</ul></div>`
          : `<div class="ok-banner">No strong anomalies detected in ELA, cloning or binary structure.</div>`;
        out.innerHTML = `
          ${alertsHtml}
          <div class="forensic-maps">
            <div class="fmap-card"><b>Original (${esc(d.binary.dimensions)})</b><img src="${d.original_preview}"></div>
            <div class="fmap-card"><b>ELA (risk: ${esc(d.ela.risk)})</b><img src="${d.ela.image}"><div class="muted small">Mean: ${d.ela.mean_error} · Hotspots: ${d.ela.hotspots.length}</div></div>
            <div class="fmap-card"><b>Noise (ratio: ${d.noise.anomaly_ratio})</b><img src="${d.noise.image}"></div>
            <div class="fmap-card"><b>Cloned (${d.clone.clusters})</b><img src="${d.clone.image}"><div class="muted small">${esc(d.clone.verdict)}</div></div>
            <div class="fmap-card"><b>Light gradient</b><img src="${d.luminance_gradient}"></div>
          </div>
          <div class="card" style="margin-top:10px">
            <div class="card-title">🧬 Provenance and Credentials (C2PA / AI)</div>
            <table class="attrs">
              <tr><td>C2PA / Content Credentials</td><td>${d.provenance?.c2pa_present ? `<b class="ok">Present</b>` : "Not present"}</td></tr>
              ${d.provenance?.claim_generator ? `<tr><td>Generator (claim)</td><td><code>${esc(d.provenance.claim_generator)}</code></td></tr>` : ""}
              <tr><td>AI-generator signatures</td><td>${esc((d.provenance?.ai_markers || []).join(", ") || "None")}</td></tr>
            </table>
          </div>
          <details style="margin-top:10px"><summary>View binary details, signatures and steganography</summary>
            <table class="attrs" style="margin-top:6px">
              <tr><td>SHA-256</td><td><code>${esc(d.binary.sha256)}</code></td></tr>
              <tr><td>Software / AI signatures</td><td>${esc((d.binary.software_markers || []).join(", ") || "None")}</td></tr>
              <tr><td>Hidden bytes after EOF</td><td>${d.binary.trailing_bytes} bytes ${d.binary.embedded_files.length ? "· <b>" + esc(d.binary.embedded_files.join(", ")) + "</b>" : ""}</td></tr>
              ${d.binary.trailing_strings ? `<tr><td>Text after EOF</td><td><code>${esc(d.binary.trailing_strings)}</code></td></tr>` : ""}
              <tr><td>LSB entropy</td><td>${d.binary.lsb_entropy}</td></tr>
            </table>
          </details>`;
      } catch (e) {
        out.innerHTML = `<div class="alert-banner">${esc(e.message)}</div>`;
      }
    });
  }

  // ==================== 4. DOCUMENTS & STYLOMETRICS (one active view) ====================
  function renderDocStylo(root) {
    const mode = subMode.doc;
    root.innerHTML = `
      <div class="sub-pills" id="docSubPills">
        <button class="sub-pill ${mode === "inspect" ? "active" : ""}" data-sm="inspect">🔍 PDF / Office inspector</button>
        <button class="sub-pill ${mode === "diff" ? "active" : ""}" data-sm="diff">⚖ Compare 2 versions (Diff)</button>
        <button class="sub-pill ${mode === "stylo" ? "active" : ""}" data-sm="stylo">✍ Authorship / Stylometry</button>
      </div>
      <div id="docPane" style="margin-top:10px"></div>`;

    $$("#docSubPills .sub-pill").forEach((b) =>
      b.addEventListener("click", () => { subMode.doc = b.dataset.sm; renderDocStylo(root); })
    );
    const pane = $("#docPane");

    if (mode === "inspect") {
      pane.innerHTML = `<div class="card">
        <div class="card-title">Forensic Inspector for PDF, Word and Excel</div>
        <p class="muted small">Detects <b>fake redactions in PDFs</b> (text hidden under black rectangles), later revisions, deleted text in Word and leaked local paths (<code>C:\\Users\\…</code>).</p>
        <div class="row">
          <input type="file" id="fDocFile" accept=".pdf,.docx,.xlsx,.pptx,.odt,.txt">
          <button id="fDocRunBtn" class="primary" style="flex:0 0 auto">Inspect</button>
        </div>
        <div id="fDocOut" style="margin-top:8px"></div>
      </div>`;
      $("#fDocRunBtn")?.addEventListener("click", async () => {
        const f = $("#fDocFile")?.files?.[0];
        if (!f) return toast?.("Select a file", true);
        const fd = new FormData();
        fd.append("file", f);
        const d = await labApi("/api/lab/doc-forensics", { method: "POST", body: fd });
        const al = (d.alerts || []).length
          ? `<div class="alert-banner"><ul>${d.alerts.map((a) => `<li>${esc(a)}</li>`).join("")}</ul></div>`
          : `<div class="ok-banner">No manipulation alerts detected.</div>`;
        const red = (d.fake_redactions || []).map((r) => `<div class="chain-row"><b>Page ${r.page}</b> — text extracted under dark boxes:<pre class="diff-pre">${esc(r.extractable_text_sample)}</pre></div>`).join("");
        const del = (d.deleted_tracked_text || []).length
          ? `<div class="section"><h4>Recovered deleted text</h4><ul class="signals">${d.deleted_tracked_text.map((t) => `<li>${esc(t)}</li>`).join("")}</ul></div>`
          : "";
        $("#fDocOut").innerHTML = `${al}${red}${del}
          <table class="attrs" style="margin-top:8px">
            ${d.revisions ? `<tr><td>PDF revisions</td><td><b>${d.revisions}</b></td></tr>` : ""}
            ${Object.entries(d.metadata || {}).map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join("")}
            ${(d.leaked_paths || []).length ? `<tr><td>Leaked paths</td><td><code>${d.leaked_paths.map(esc).join("<br>")}</code></td></tr>` : ""}
          </table>`;
      });
    } else if (mode === "diff") {
      pane.innerHTML = `<div class="card">
        <div class="card-title">Compare 2 versions of a contract, invoice or PDF</div>
        <div class="row">
          <input type="file" id="diffFileA" accept=".pdf,.docx,.xlsx,.txt,.csv">
          <input type="file" id="diffFileB" accept=".pdf,.docx,.xlsx,.txt,.csv">
          <button id="diffRunBtn" class="primary" style="flex:0 0 auto">Compare</button>
        </div>
        <div id="diffOut" style="margin-top:8px"></div>
      </div>`;
      $("#diffRunBtn")?.addEventListener("click", async () => {
        const fa = $("#diffFileA")?.files?.[0], fb = $("#diffFileB")?.files?.[0];
        if (!fa || !fb) return toast?.("Choose both documents", true);
        const fd = new FormData();
        fd.append("file_a", fa);
        fd.append("file_b", fb);
        const d = await labApi("/api/lab/doc-diff", { method: "POST", body: fd });
        $("#diffOut").innerHTML = `
          <div class="small">Similarity: <b>${d.similarity_pct}%</b> · <span style="color:var(--ok)">+${d.added_lines}</span> / <span style="color:var(--err)">-${d.removed_lines}</span> lines</div>
          ${(d.changed_numbers.only_in_a.length || d.changed_numbers.only_in_b.length)
            ? `<div class="alert-banner"><b>Altered amounts / figures:</b><br>In A: <code>${esc(d.changed_numbers.only_in_a.join(", ") || "—")}</code><br>In B: <code>${esc(d.changed_numbers.only_in_b.join(", ") || "—")}</code></div>`
            : ""}
          <pre class="diff-pre" style="margin-top:6px">${esc(d.unified_diff || "No text changes.")}</pre>`;
      });
    } else {
      pane.innerHTML = `<div class="card">
        <div class="card-title">Authorship Attribution (Burrows' Delta + N-grams)</div>
        <textarea id="styloUnknown" rows="3" placeholder="Paste the anonymous text here…"></textarea>
        <div class="lab-grid2">
          <div><input id="styloName1" value="Candidate A" style="width:100%;margin-bottom:4px"><textarea id="styloTxt1" rows="3" placeholder="Known text from A…" style="width:100%"></textarea></div>
          <div><input id="styloName2" value="Candidate B" style="width:100%;margin-bottom:4px"><textarea id="styloTxt2" rows="3" placeholder="Known text from B…" style="width:100%"></textarea></div>
        </div>
        <button id="styloRunBtn" class="primary" style="align-self:flex-start">Compare writing style</button>
        <div id="styloOut" style="margin-top:8px"></div>
      </div>`;
      $("#styloRunBtn")?.addEventListener("click", async () => {
        const candidates = [
          { name: $("#styloName1").value, text: $("#styloTxt1").value },
          { name: $("#styloName2").value, text: $("#styloTxt2").value },
        ].filter((c) => c.text.trim().length > 10);
        const d = await labApi("/api/lab/stylometry", { method: "POST", body: JSON.stringify({ unknown_text: $("#styloUnknown").value, candidates }) });
        if (d.error) return ($("#styloOut").innerHTML = `<div class="alert-banner">${esc(d.error)}</div>`);
        $("#styloOut").innerHTML = d.ranking.map((r, i) => `
          <div class="chain-row">
            <div style="display:flex;justify-content:space-between"><b>#${i + 1} ${esc(r.name)}</b><span class="conf ${r.composite_score >= 65 ? "High" : "Medium"}">${r.composite_score}%</span></div>
            <div class="muted small">Burrows' Delta: ${r.burrows_delta} · 3-grams: ${r.ngram_similarity_pct}% · Accent marks: ${r.profile.accent_rate_pct}%</div>
          </div>`).join("");
      });
    }
  }

  // ==================== 5. GEOINT (one active view) ====================
  function renderGeoint(root) {
    const mode = subMode.geoint;
    const today = new Date().toISOString().slice(0, 10);
    root.innerHTML = `
      <div class="sub-pills" id="geoSubPills">
        <button class="sub-pill ${mode === "osm" ? "active" : ""}" data-sm="osm">📍 Visual Clues (OpenStreetMap)</button>
        <button class="sub-pill ${mode === "sun" ? "active" : ""}" data-sm="sun">☀ Time from Shadows & Weather</button>
        <button class="sub-pill ${mode === "fov" ? "active" : ""}" data-sm="fov">📐 Camera Cone on Map</button>
      </div>
      <div id="geoPane" style="margin-top:10px"></div>`;

    $$("#geoSubPills .sub-pill").forEach((b) =>
      b.addEventListener("click", () => { subMode.geoint = b.dataset.sm; renderGeoint(root); })
    );
    const pane = $("#geoPane");

    if (mode === "osm") {
      pane.innerHTML = `<div class="card">
        <div class="card-title">Triangulation by Visual Clues in a Photo</div>
        <p class="muted small">What things are visible nearby in the photo? Cross-reference objects in OpenStreetMap to find the exact corners.</p>
        <div class="row">
          <input id="geoPlace" placeholder="City or district (e.g.: Santiago, Chile)" value="Santiago, Chile">
          <input id="geoClues" placeholder="Clues (e.g.: pharmacy, metro, park)" value="pharmacy, metro, park">
        </div>
        <div class="clue-chips">
          ${["pharmacy", "metro", "park", "church", "school", "hospital", "bank", "supermarket", "sports field", "bridge", "gas station", "fire station", "police station", "cafe"].map((c) => `<span class="clue-chip" data-addclue="${c}">+ ${c}</span>`).join("")}
        </div>
        <div class="row" style="align-items:end">
          <label class="small muted">Search radius (km)<input id="geoRadKm" type="number" value="6"></label>
          <label class="small muted">Max distance between clues (m)<input id="geoDistM" type="number" value="180"></label>
          <button id="geoOsmBtn" class="primary" style="flex:0 0 auto">Find places</button>
        </div>
        <div id="geoOsmOut" style="margin-top:8px"></div>
      </div>`;
      $$(".clue-chip", pane).forEach((ch) =>
        ch.addEventListener("click", () => {
          const inp = $("#geoClues");
          const cur = inp.value.split(",").map((s) => s.trim()).filter(Boolean);
          if (!cur.includes(ch.dataset.addclue)) cur.push(ch.dataset.addclue);
          inp.value = cur.join(", ");
        })
      );
      $("#geoOsmBtn")?.addEventListener("click", async () => {
        const out = $("#geoOsmOut");
        out.innerHTML = '<p class="muted small">⏳ Finding intersections in OpenStreetMap…</p>';
        const clues = $("#geoClues").value.split(",").map((s) => s.trim()).filter(Boolean);
        const res = await labApi("/api/lab/geoint/osm", {
          method: "POST",
          body: JSON.stringify({ clues, place: $("#geoPlace").value.trim(), search_radius_km: Number($("#geoRadKm").value || 6), max_dist_m: Number($("#geoDistM").value || 180) }),
        });
        if (res.error) return (out.innerHTML = `<div class="alert-banner">${esc(res.error)}</div>`);
        out.innerHTML = `<div class="small muted" style="margin-bottom:6px"><b>${res.total}</b> candidates found:</div>`
          + (res.candidates || []).slice(0, 15).map((c) => `
            <div class="cand">
              <div><b>${esc(c.name)}</b> <span class="muted small">${esc(c.address)} (${c.lat}, ${c.lon})</span></div>
              <div class="row" style="flex:0 0 auto">
                <a class="small" href="${esc(c.street_view)}" target="_blank" rel="noopener">Street View</a>
                <button class="ghost small" data-plotlat="${c.lat}" data-plotlon="${c.lon}" data-plotname="${esc(c.name)}">📍 To Map</button>
              </div>
            </div>`).join("");
        $$("[data-plotlat]", out).forEach((b) =>
          b.addEventListener("click", async () => {
            const cid = caseId();
            if (!cid) return toast?.("Create or open a case first", true);
            await labApi(`/api/cases/${cid}/geoint/plot`, {
              method: "POST",
              body: JSON.stringify({ name: b.dataset.plotname, lat: Number(b.dataset.plotlat), lon: Number(b.dataset.plotlon) }),
            });
            toast?.("Point added to the case Map");
            window.OSINT?.openCase?.(cid);
          })
        );
      });
    } else if (mode === "sun") {
      pane.innerHTML = `<div class="card">
        <div class="card-title">Solar Chronolocation (SunCalc) and Historical Weather</div>
        <div class="row">
          <label class="small muted">Latitude<input id="geoLat" type="number" step="0.0001" value="-33.4489"></label>
          <label class="small muted">Longitude<input id="geoLon" type="number" step="0.0001" value="-70.6693"></label>
          <label class="small muted">Date<input id="geoDate" type="date" value="${today}"></label>
          <label class="small muted">UTC<input id="geoTz" type="number" step="0.5" value="-3"></label>
        </div>
        <div class="row">
          <label class="small muted">Shadow direction (° optional)<input id="geoShAz" type="number" placeholder="0=N, 90=E, 180=S"></label>
          <label class="small muted">Shadow/height ratio (optional)<input id="geoShRat" type="number" step="0.05" placeholder="e.g.: 1.2"></label>
        </div>
        <div class="row" style="flex:0 0 auto">
          <button id="geoSolarBtn" class="primary">Compute solar time</button>
          <button id="geoWeatherBtn" class="ghost">Query weather for that day</button>
        </div>
        <div id="geoSolarOut" style="margin-top:8px"></div>
      </div>`;
      $("#geoSolarBtn")?.addEventListener("click", async () => {
        const shAz = $("#geoShAz").value.trim() ? Number($("#geoShAz").value) : null;
        const shRat = $("#geoShRat").value.trim() ? Number($("#geoShRat").value) : null;
        const res = await labApi("/api/lab/geoint/solar", {
          method: "POST",
          body: JSON.stringify({ lat: Number($("#geoLat").value), lon: Number($("#geoLon").value), date: $("#geoDate").value, tz_offset: Number($("#geoTz").value), shadow_azimuth: shAz, shadow_ratio: shRat }),
        });
        const best = (res.best_time_matches || []).length
          ? `<div class="ok-banner"><b>Times matching that shadow:</b><br>${res.best_time_matches.map((m) => `<b>${m.local_time}</b> (shadow ${m.shadow_azimuth}°, ratio ${m.shadow_ratio}x)`).join(" · ")}</div>`
          : "";
        $("#geoSolarOut").innerHTML = best + `<table class="attrs" style="margin-top:6px"><tr><th>Time</th><th>Sun Az / Elev</th><th>Shadow</th><th>Ratio</th></tr>
          ${res.hourly.map((h) => `<tr><td>${h.local_time}</td><td>${h.sun_azimuth}° / ${h.sun_elevation}°</td><td>${h.shadow_azimuth}°</td><td>${h.shadow_ratio ?? "—"}x</td></tr>`).join("")}</table>`;
      });
      $("#geoWeatherBtn")?.addEventListener("click", async () => {
        const w = await labApi("/api/lab/geoint/weather", {
          method: "POST",
          body: JSON.stringify({ lat: Number($("#geoLat").value), lon: Number($("#geoLon").value), date: $("#geoDate").value }),
        });
        $("#geoSolarOut").innerHTML = w.error
          ? `<div class="alert-banner">${esc(w.error)}</div>`
          : `<div class="ok-banner"><b>${esc(w.date)}:</b> ${esc(w.condition)} · 🌡 ${w.temp_min_c}°C / ${w.temp_max_c}°C · 🌧 ${w.precipitation_mm} mm · 💨 ${w.wind_max_kmh} km/h</div>`;
      });
    } else {
      pane.innerHTML = `<div class="card">
        <div class="card-title">Camera Field of View (FOV) on the Map</div>
        <div class="row" style="align-items:end">
          <label class="small muted">Latitude<input id="fovLat" type="number" step="0.0001" value="-33.4489"></label>
          <label class="small muted">Longitude<input id="fovLon" type="number" step="0.0001" value="-70.6693"></label>
          <label class="small muted">Bearing (°)<input id="fovBearing" type="number" value="45"></label>
          <label class="small muted">Opening (°)<input id="fovAngle" type="number" value="60"></label>
          <label class="small muted">Range (m)<input id="fovDist" type="number" value="400"></label>
          <button id="fovDrawBtn" class="primary" style="flex:0 0 auto">Draw on Map</button>
        </div>
      </div>`;
      $("#fovDrawBtn")?.addEventListener("click", () => {
        window.OSINT?.drawFovCone?.(Number($("#fovLat").value), Number($("#fovLon").value), Number($("#fovBearing").value), Number($("#fovAngle").value), Number($("#fovDist").value));
      });
    }
  }

  // ==================== 6. ACH HYPOTHESES / FININT FLOWS / FUZZY (one active view) ====================
  function renderIntel(root) {
    const mode = subMode.intel;
    root.innerHTML = `
      <div class="sub-pills" id="intelSubPills">
        <button class="sub-pill ${mode === "ach" ? "active" : ""}" data-sm="ach">🎯 Hypothesis Matrix (ACH)</button>
        <button class="sub-pill ${mode === "fin" ? "active" : ""}" data-sm="fin">💸 Flows and Transfers (CSV)</button>
        <button class="sub-pill ${mode === "fuz" ? "active" : ""}" data-sm="fuz">🔗 Duplicates & Co-presence</button>
      </div>
      <div id="intelPane" style="margin-top:10px"></div>`;

    $$("#intelSubPills .sub-pill").forEach((b) =>
      b.addEventListener("click", () => { subMode.intel = b.dataset.sm; renderIntel(root); })
    );
    const pane = $("#intelPane");

    if (mode === "ach") {
      const cid = caseId();
      if (!cid) return (pane.innerHTML = noCaseCard("Competing Hypothesis Matrix (ACH)"));
      pane.innerHTML = `<div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
          <div class="card-title">ACH Matrix (the hypothesis with the fewest contradictions wins)</div>
          <div class="row" style="flex:0 0 auto">
            <button id="achSeedBtn" class="ghost small">↻ Seed from case</button>
            <button id="achAddHBtn" class="ghost small">+ Hypothesis</button>
            <button id="achAddEBtn" class="ghost small">+ Evidence</button>
            <button id="achSaveBtn" class="primary small">Save</button>
          </div>
        </div>
        <div id="achBox"><p class="muted small">Loading…</p></div>
      </div>`;
      loadAch();
      $("#achSeedBtn")?.addEventListener("click", async () => {
        const res = await labApi(`/api/cases/${cid}/ach/seed`, { method: "POST" });
        achState = res.matrix;
        drawAch(res);
      });
      $("#achAddHBtn")?.addEventListener("click", () => {
        const t = prompt("New hypothesis:");
        if (t && achState) { achState.hypotheses.push({ id: `H${achState.hypotheses.length + 1}`, title: t }); saveAch(); }
      });
      $("#achAddEBtn")?.addEventListener("click", () => {
        const t = prompt("New evidence:");
        if (t && achState) { achState.evidences.push({ id: `E${achState.evidences.length + 1}`, text: t, credibility: 2 }); saveAch(); }
      });
      $("#achSaveBtn")?.addEventListener("click", saveAch);
    } else if (mode === "fin") {
      pane.innerHTML = `<div class="card">
        <div class="card-title">Financial Flow / CSV Records Analyzer</div>
        <p class="muted small">Detects triangulations (<code>A → B → C → A</code>) structured payments below threshold (smurfing) and bridge accounts.</p>
        <div class="row" style="align-items:center">
          <input type="file" id="finFile" accept=".csv,.txt">
          <label class="small muted" style="flex:0 0 140px">Threshold<input id="finThresh" type="number" value="10000"></label>
          <label class="small muted check-inline"><input type="checkbox" id="finImportChk"> Import to graph</label>
          <button id="finRunBtn" class="primary" style="flex:0 0 auto">Analyze CSV</button>
        </div>
        <div id="finOut" style="margin-top:8px"></div>
      </div>`;
      $("#finRunBtn")?.addEventListener("click", async () => {
        const f = $("#finFile")?.files?.[0];
        if (!f) return toast?.("Choose a CSV file", true);
        const fd = new FormData();
        fd.append("file", f);
        const cid = caseId();
        const imp = $("#finImportChk")?.checked ? "true" : "false";
        const d = await labApi(`/api/lab/finint?smurf_threshold=${Number($("#finThresh").value || 10000)}&import_to_case=${imp}${cid ? `&case_id=${cid}` : ""}`, { method: "POST", body: fd });
        if (d.error) return ($("#finOut").innerHTML = `<div class="alert-banner">${esc(d.error)}</div>`);
        $("#finOut").innerHTML = `
          <div class="ok-banner"><b>${d.summary.transactions}</b> transactions · <b>${d.summary.nodes}</b> actors · Volume: <b>${d.summary.total_volume}</b></div>
          ${d.cycles.length ? `<div class="alert-banner"><b>Cycles (${d.cycles.length}):</b><ul>${d.cycles.map((c) => `<li><code>${esc(c.nodes.join(" → "))}</code> (min: ${c.min_flow})</li>`).join("")}</ul></div>` : ""}
          ${d.smurfing.length ? `<div class="alert-banner"><b>Smurfing (${d.smurfing.length}):</b><ul>${d.smurfing.map((s) => `<li>${esc(s.from)} → <b>${esc(s.to)}</b>: ${s.count}x = ${s.total}</li>`).join("")}</ul></div>` : ""}
          ${d.mules.length ? `<div class="section"><h4>Bridge accounts (${d.mules.length})</h4><ul class="signals">${d.mules.map((m) => `<li><b>${esc(m.node)}</b> (${m.pass_through_pct}% pass-through)</li>`).join("")}</ul></div>` : ""}`;
        if (d.summary.imported_edges > 0 && cid) window.OSINT?.openCase?.(cid);
      });
    } else {
      const cid = caseId();
      if (!cid) return (pane.innerHTML = noCaseCard("Fuzzy Duplicates & Co-presence"));
      pane.innerHTML = `<div class="card">
        <div class="card-title">Duplicate Detection (Fuzzy) and Spatio-Temporal Coincidences</div>
        <div class="row" style="flex:0 0 auto">
          <button id="fuzzyRunBtn" class="primary">Find possible duplicates</button>
          <button id="copresRunBtn" class="ghost">Cross dates and places</button>
        </div>
        <div id="fuzOut" style="margin-top:8px"></div>
      </div>`;
      $("#fuzzyRunBtn")?.addEventListener("click", async () => {
        const d = await labApi(`/api/cases/${cid}/intel/fuzzy`);
        const out = $("#fuzOut");
        out.innerHTML = d.pairs.length
          ? d.pairs.slice(0, 15).map((p) => `<div class="cand">
              <div><b>${esc(p.a.label)}</b> ↔ <b>${esc(p.b.label)}</b> <span class="muted small">(${p.score}% · ${esc(p.reasons.join(", "))})</span></div>
              <button class="ghost small" data-linka="${esc(p.a.id)}" data-linkb="${esc(p.b.id)}">Link</button>
            </div>`).join("")
          : '<p class="muted small">No pending duplicates detected.</p>';
        $$("[data-linka]", out).forEach((b) =>
          b.addEventListener("click", async () => {
            await labApi(`/api/cases/${cid}/edges`, { method: "POST", body: JSON.stringify({ src: b.dataset.linka, dst: b.dataset.linkb, label: "same entity" }) });
            b.disabled = true;
            toast?.("Linked in the graph");
            window.OSINT?.openCase?.(cid);
          })
        );
      });
      $("#copresRunBtn")?.addEventListener("click", async () => {
        const d = await labApi(`/api/cases/${cid}/intel/copresence`);
        const sp = (d.spatial_coincidences || []).map((s) => `<li>📍 <b>${esc(s.a.label)}</b> & <b>${esc(s.b.label)}</b> are <b>${s.distance_km} km</b> apart</li>`).join("");
        const tp = (d.temporal_coincidences || []).slice(0, 12).map((t) => `<li>🕒 <b>${esc(t.a.label)}</b> & <b>${esc(t.b.label)}</b> (Δ ${t.delta_hours} h)</li>`).join("");
        $("#fuzOut").innerHTML = (sp || tp) ? `<ul class="signals">${sp}${tp}</ul>` : '<p class="muted small">No close coincidences recorded.</p>';
      });
    }
  }

  async function loadAch() {
    const cid = caseId();
    if (!cid) return;
    const res = await labApi(`/api/cases/${cid}/ach`);
    achState = res.matrix;
    drawAch(res);
  }
  async function saveAch() {
    const cid = caseId();
    if (!cid || !achState) return;
    const res = await labApi(`/api/cases/${cid}/ach`, { method: "PUT", body: JSON.stringify(achState) });
    achState = res.matrix;
    drawAch(res);
    toast?.("ACH matrix updated");
  }
  function drawAch(res) {
    const box = $("#achBox");
    if (!box) return;
    const m = res.matrix, ev = res.eval;
    const diagMap = Object.fromEntries((ev.diagnosticity || []).map((d) => [d.id, d]));
    box.innerHTML = `
      <div style="display:flex;flex-wrap:wrap;gap:6px;margin:6px 0">${(ev.ranking || []).map((h, i) => `<span class="chip">${i === 0 ? "🏆 " : ""}<b>${esc(h.id)}</b>: Inconsistency ${h.inconsistency_score}</span>`).join("")}</div>
      <div style="overflow:auto"><table class="ach-table">
        <thead><tr><th>Evidence</th><th>Weight</th><th>Diag.</th>${m.hypotheses.map((h) => `<th title="${esc(h.title)}">${esc(h.id)}</th>`).join("")}</tr></thead>
        <tbody>${m.evidences.map((e) => {
          const dg = diagMap[e.id] || { diagnosticity: 0, is_diagnostic: false };
          return `<tr>
            <td><b>${esc(e.id)}</b> ${esc(e.text)}</td>
            <td><select data-achcred="${esc(e.id)}">${[1, 2, 3].map((c) => `<option value="${c}" ${Number(e.credibility || 2) === c ? "selected" : ""}>${c}</option>`).join("")}</select></td>
            <td>${dg.is_diagnostic ? `<span class="sev-pill sev-high">Key</span>` : `<span class="muted">${dg.diagnosticity}</span>`}</td>
            ${m.hypotheses.map((h) => {
              const val = (m.ratings?.[e.id] || {})[h.id] || "0";
              return `<td><select data-ach-e="${esc(e.id)}" data-ach-h="${esc(h.id)}">${["++", "+", "0", "-", "--"].map((o) => `<option value="${o}" ${val === o ? "selected" : ""}>${o}</option>`).join("")}</select></td>`;
            }).join("")}
          </tr>`;
        }).join("")}</tbody>
      </table></div>`;
    $$("[data-ach-e]", box).forEach((s) => s.addEventListener("change", () => {
      achState.ratings = achState.ratings || {};
      achState.ratings[s.dataset.achE] = achState.ratings[s.dataset.achE] || {};
      achState.ratings[s.dataset.achE][s.dataset.achH] = s.value;
    }));
    $$("[data-achcred]", box).forEach((s) => s.addEventListener("change", () => {
      const item = achState.evidences.find((x) => x.id === s.dataset.achcred);
      if (item) item.credibility = Number(s.value);
    }));
  }

  // ==================== 7. WATCH, EVIDENCE AND OPSEC (one active view + full buttons) ====================
  function renderOpsec(root) {
    const mode = subMode.opsec;
    root.innerHTML = `
      <div class="sub-pills" id="opsecSubPills">
        <button class="sub-pill ${mode === "watch" ? "active" : ""}" data-sm="watch">🛡 Watch & SHA-256 Vault</button>
        <button class="sub-pill ${mode === "vault" ? "active" : ""}" data-sm="vault">🔒 Encrypt Case (.osintenc) & Redact</button>
        <button class="sub-pill ${mode === "rules" ? "active" : ""}" data-sm="rules">📡 Alert Rules (YARA)</button>
      </div>
      <div id="opsecPane" style="margin-top:10px"></div>`;

    $$("#opsecSubPills .sub-pill").forEach((b) =>
      b.addEventListener("click", () => { subMode.opsec = b.dataset.sm; renderOpsec(root); })
    );
    const pane = $("#opsecPane");

    if (mode === "watch") {
      const cid = caseId();
      if (!cid) return (pane.innerHTML = noCaseCard("Scheduled Watch & Evidence Vault"));
      pane.innerHTML = `<div class="card"><p class="muted small">Loading evidence…</p></div>`;
      labApi(`/api/cases/${cid}/evidence`).then((ev) => {
        const list = ev.evidence || [];
        pane.innerHTML = `<div class="card">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
            <div>
              <div class="card-title">Monitoring (Watchlist) and Case Evidence</div>
              <div class="muted small">Periodically re-scan this case or timestamp your evidence with OpenTimestamps.</div>
            </div>
            <div class="row" style="flex:0 0 auto">
              <button id="wlEnableBtn" class="ghost small">⏰ Watch every 24h</button>
              <button id="wlRunBtn" class="primary small">↻ Check changes now</button>
            </div>
          </div>
          <div class="section"><h4>Files in SHA-256 Vault (${list.length})</h4>
            ${list.map((e) => `<div class="cand">
              <div><b>${esc(e.filename)}</b> · <code>${esc(e.sha256.slice(0, 16))}…</code> · <span class="muted small">${esc(e.ots_status || "not timestamped")}</span></div>
              <div class="row" style="flex:0 0 auto">
                <button class="ghost small" data-evstamp="${e.id}">⏱ Timestamp with OTS</button>
                <button class="ghost small" data-evver="${e.id}">✔ Verify</button>
                <a class="ghost small" style="padding:3px 8px;border:1px solid var(--border);border-radius:6px" href="/api/cases/${cid}/evidence/file/${e.id}" target="_blank">⬇</a>
              </div>
            </div>`).join("") || '<p class="muted small">No evidence captured in this case yet.</p>'}
          </div>
        </div>`;
        $("#wlEnableBtn")?.addEventListener("click", async () => {
          await labApi(`/api/cases/${cid}/watchlist`, { method: "PUT", body: JSON.stringify({ enabled: true, interval_hours: 24 }) });
          toast?.("Watch enabled every 24 h for this case");
          window.OSINT?.refreshLeds?.();
        });
        $("#wlRunBtn")?.addEventListener("click", async () => {
          toast?.("Checking changes…");
          await labApi(`/api/cases/${cid}/watchlist/run`, { method: "POST" });
          renderOpsec(root);
        });
        $$("[data-evstamp]", pane).forEach((b) =>
          b.addEventListener("click", async () => {
            const r = await labApi(`/api/cases/${cid}/evidence/stamp/${b.dataset.evstamp}`, { method: "POST" });
            toast?.(`Timestamped: ${r.ots_status || "OK"}`);
            renderOpsec(root);
          })
        );
        $$("[data-evver]", pane).forEach((b) =>
          b.addEventListener("click", async () => {
            const r = await labApi(`/api/cases/${cid}/evidence/verify/${b.dataset.evver}`);
            toast?.(r.valid ? "✔ SHA-256 integrity intact" : "⚠ File does not match its original hash", !r.valid);
          })
        );
      });
    } else if (mode === "vault") {
      pane.innerHTML = `<div class="card">
        <div class="card-title">AES-256-GCM Encryption (.osintenc) and Anonymized Report</div>
        <div class="row">
          <input id="vaultPassEnc" type="password" placeholder="Master password to encrypt the current case">
          <button id="vaultEncBtn" class="primary" style="flex:0 0 auto">🔒 Download .osintenc</button>
        </div>
        <div class="row" style="margin-top:4px">
          <input id="vaultFileDec" type="file" accept=".osintenc,.json">
          <input id="vaultPassDec" type="password" placeholder="Password to open vault">
          <button id="vaultDecBtn" class="ghost" style="flex:0 0 auto">🔓 Open vault</button>
        </div>
        <div class="menu-sep"></div>
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span class="muted small">Generate redacted copy replacing names/emails/RUTs with <code>[SUBJECT-1]</code>:</span>
          <button id="redactRunBtn" class="ghost small">🕵 Generate anonymized report</button>
        </div>
        <div id="vaultOut" style="margin-top:8px"></div>
      </div>`;
      $("#vaultEncBtn")?.addEventListener("click", async () => {
        const cid = caseId();
        if (!cid) return toast?.("Open a case first", true);
        try {
          const resp = await fetch(`/api/cases/${cid}/opsec/vault-encrypt`, {
            method: "POST",
            headers: { "x-osint-token": getToken(), "Content-Type": "application/json" },
            body: JSON.stringify({ password: $("#vaultPassEnc").value }),
          });
          if (!resp.ok) throw new Error(await resp.text());
          const blob = await resp.blob();
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = `osint_case_${cid}.osintenc`;
          a.click();
          toast?.("Encrypted vault downloaded");
        } catch (e) {
          $("#vaultOut").innerHTML = `<div class="alert-banner">${esc(e.message)}</div>`;
        }
      });
      $("#vaultDecBtn")?.addEventListener("click", async () => {
        const f = $("#vaultFileDec")?.files?.[0], p = $("#vaultPassDec").value;
        if (!f || !p) return toast?.("Select a file and enter the password", true);
        try {
          const fd = new FormData();
          fd.append("file", f);
          fd.append("password", p);
          const c = await labApi("/api/opsec/vault-decrypt", { method: "POST", body: fd });
          toast?.(`Case «${c.name}» decrypted`);
          if (typeof loadCases === "function") await loadCases(c.id);
        } catch (e) {
          $("#vaultOut").innerHTML = `<div class="alert-banner">${esc(e.message)}</div>`;
        }
      });
      $("#redactRunBtn")?.addEventListener("click", async () => {
        const cid = caseId();
        if (!cid) return toast?.("Open a case first", true);
        const d = await labApi(`/api/cases/${cid}/opsec/redact`);
        $("#vaultOut").innerHTML = `
          <div class="ok-banner"><b>${d.redacted_count}</b> sensitive items anonymized.
            <button id="dlRedMd" class="ghost small" style="margin-left:8px">⬇ Report .md</button>
            <button id="dlRedKey" class="ghost small">🔑 Private table</button>
          </div>
          <pre class="diff-pre" style="margin-top:6px">${esc(d.redacted_markdown.slice(0, 2500))}</pre>`;
        $("#dlRedMd")?.addEventListener("click", () => downloadBlob(d.redacted_markdown, "anonymized_report.md", "text/markdown"));
        $("#dlRedKey")?.addEventListener("click", () => downloadBlob(JSON.stringify(d.key_map, null, 2), "private_keys.json", "application/json"));
      });
    } else {
      pane.innerHTML = `<div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <div class="card-title">Custom Detection Rules</div>
          <button id="rulesScanBtn" class="primary small">Scan current case</button>
        </div>
        <div class="row">
          <input id="ruleName" placeholder="Name (e.g.: VIP domains)">
          <input id="rulePattern" placeholder="Regex or comma-separated keywords">
          <select id="ruleKind" style="flex:0 0 105px"><option value="regex">Regex</option><option value="keyword">Keyword</option><option value="list">List</option></select>
          <select id="ruleSev" style="flex:0 0 95px"><option value="high">High</option><option value="medium" selected>Medium</option><option value="low">Low</option></select>
          <button id="ruleAddBtn" class="ghost" style="flex:0 0 auto">+ Add</button>
        </div>
        <div id="rulesList" style="margin-top:6px"></div>
        <div id="rulesScanOut" style="margin-top:6px"></div>
      </div>`;
      loadRules();
      $("#ruleAddBtn")?.addEventListener("click", async () => {
        const name = $("#ruleName").value.trim(), pattern = $("#rulePattern").value.trim();
        if (!name || !pattern) return;
        await labApi("/api/opsec/rules", { method: "POST", body: JSON.stringify({ name, pattern, kind: $("#ruleKind").value, severity: $("#ruleSev").value }) });
        $("#ruleName").value = ""; $("#rulePattern").value = "";
        loadRules();
      });
      $("#rulesScanBtn")?.addEventListener("click", async () => {
        const cid = caseId();
        if (!cid) return toast?.("Open a case first", true);
        const d = await labApi(`/api/cases/${cid}/opsec/scan-rules`, { method: "POST" });
        $("#rulesScanOut").innerHTML = d.hits.length
          ? d.hits.map((h) => `<div class="cand"><div><span class="sev-pill sev-${esc(h.severity)}">${esc(h.severity)}</span> <b>${esc(h.rule_name)}</b> in <i>${esc(h.where)}</i>: <code>${esc(h.match)}</code></div></div>`).join("")
          : `<div class="ok-banner">0 alerts after evaluating ${d.rules_checked} rules.</div>`;
      });
    }
  }

  async function loadRules() {
    const box = $("#rulesList");
    if (!box) return;
    const d = await labApi("/api/opsec/rules");
    box.innerHTML = (d.rules || []).map((r) => `
      <div class="cand">
        <div><span class="sev-pill sev-${esc(r.severity)}">${esc(r.severity)}</span> <b>${esc(r.name)}</b> <code>${esc(r.pattern)}</code></div>
        <button class="ghost small danger" data-delrule="${r.id}">✕</button>
      </div>`).join("") || '<p class="muted small">No custom rules created yet.</p>';
    $$("[data-delrule]", box).forEach((b) => b.addEventListener("click", async () => {
      await labApi(`/api/opsec/rules/${b.dataset.delrule}`, { method: "DELETE" });
      loadRules();
    }));
  }

  function downloadBlob(text, filename, mime) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: mime }));
    a.download = filename;
    a.click();
  }

  window.OSINT = Object.assign(window.OSINT || {}, { renderLab });
})();
