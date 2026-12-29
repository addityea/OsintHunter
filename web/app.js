"use strict";

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const safeUrl = (u) => (typeof u === "string" && /^https?:\/\//i.test(u) ? u : null);
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.append(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  }
}
const link = (url, text) => {
  const u = safeUrl(url);
  return u ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(text ?? u)}</a>` : esc(text ?? url);
};

function getSessionToken() {
  const meta = document.querySelector('meta[name="osint-token"]')?.content;
  if (meta) return meta;
  const m = document.cookie.match(/(?:^|;\s*)osint_token=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : "";
}

async function api(path, opts = {}) {
  const isForm = opts.body instanceof FormData;
  const token = getSessionToken();
  const headers = {
    ...(opts.body && !isForm ? { "Content-Type": "application/json" } : {}),
    ...(token ? { "X-Osint-Token": token } : {}),
    ...(opts.headers || {}),
  };
  const res = await fetch(path, {
    ...opts,
    headers,
    body: opts.body && !isForm ? JSON.stringify(opts.body) : opts.body,
  });
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).detail || msg; } catch { /* no body */ }
    throw new Error(msg);
  }
  return res.json();
}

const S = {
  meta: null,
  types: {},
  modules: {},
  cases: [],
  caseId: null,
  entities: new Map(),
  edges: [],
  runs: [],
  running: new Map(), // "eid|module" -> true
  selected: null,
  hidden: new Set(),
  jobs: new Map(), // jobId -> caseId
  tab: "graph",
  hideLow: false,
  listSel: new Set(),
  layout: { groups: [], collapsed: [] },
  fold: new Map(), // folded node -> number of hidden nodes
  hiddenBy: new Map(), // hidden node -> node or bubble representing it
  progress: { done: 0, total: 0, startedAt: 0 },
  loadingCase: false,
  pendingDelete: null,
};
let cy = null;

// ---------------------------------------------------------------- UI utilities
const TOAST_ICONS = { ok: "✔", err: "✖", info: "●" };
function toast(msg, opts = false) {
  const isObj = opts && typeof opts === "object";
  const type = isObj ? (opts.type || "ok") : (opts ? "err" : "ok");
  const duration = isObj && opts.duration ? opts.duration : 3800;
  const stack = $("#toastStack");
  if (!stack) {
    const t = $("#toast");
    t.textContent = msg;
    t.className = "toast show" + (type === "err" ? " err" : "");
    return;
  }
  const el = document.createElement("div");
  el.className = `toast-item ${type}`;
  const icon = document.createElement("span");
  icon.className = "toast-icon";
  icon.textContent = TOAST_ICONS[type] || "●";
  const text = document.createElement("span");
  text.textContent = msg;
  el.append(icon, text);

  let closed = false;
  const remove = () => {
    if (closed) return;
    closed = true;
    el.remove();
  };

  if (isObj && opts.actionText && typeof opts.onAction === "function") {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "toast-undo";
    btn.textContent = opts.actionText;
    btn.addEventListener("click", () => {
      remove();
      opts.onAction();
    });
    el.append(btn);
    const bar = document.createElement("div");
    bar.className = "toast-timer";
    bar.style.width = "100%";
    bar.style.transitionDuration = `${duration}ms`;
    el.append(bar);
    requestAnimationFrame(() => requestAnimationFrame(() => { bar.style.width = "0%"; }));
  }

  stack.append(el);
  while (stack.children.length > 5) stack.firstElementChild.remove();
  const timer = setTimeout(remove, duration);
  return { remove: () => { clearTimeout(timer); remove(); } };
}
const debounce = (fn, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
const typeInfo = (t) => S.types[t] || { label: t, color: "#565f89", shape: "ellipse" };
const badge = (t) => `<span class="badge" style="background:${typeInfo(t).color}">${esc(typeInfo(t).label)}</span>`;
const short = (s, n = 30) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

function skeletonHtml(blocks = 3) {
  return `<div class="skeleton">
    <div class="sk-box sk-title"></div>
    <div class="sk-box sk-sub"></div>
    ${Array.from({ length: blocks }, () => `<div class="sk-box sk-block"></div>`).join("")}
  </div>`;
}

// ---------------------------------------------------------------- graph
function initGraph() {
  cy = cytoscape({
    container: $("#cy"),
    wheelSensitivity: 0.25,
    minZoom: 0.08,
    maxZoom: 3,
    boxSelectionEnabled: true,
    style: [
      { selector: "node", style: {
        "background-color": "data(color)", shape: "data(shape)", label: "data(short)", color: "#a9b1d6",
        "font-size": 10, "text-valign": "bottom", "text-margin-y": 4, width: "data(size)", height: "data(size)",
        "text-outline-color": "#1a1b26", "text-outline-width": 2, "border-width": 0, "min-zoomed-font-size": 6 } },
      { selector: 'node[conf = "High"]', style: { "border-width": 3, "border-color": "#9ece6a" } },
      { selector: 'node[conf = "Medium"]', style: { "border-width": 2, "border-color": "#e0af68" } },
      { selector: 'node[conf = "Low"]', style: { "border-width": 1.5, "border-color": "#565f89", opacity: 0.72 } },
      { selector: 'node[verdict = "confirmed"]', style: { "border-width": 4, "border-color": "#9ece6a", opacity: 1,
        color: "#c7e8b2", "underlay-color": "#9ece6a", "underlay-opacity": 0.22, "underlay-padding": 6 } },
      { selector: 'node[verdict = "discarded"]', style: { "border-width": 2, "border-color": "#565f89", "border-style": "dashed",
        opacity: 0.3, color: "#565f89" } },
      { selector: "node.folded", style: { "border-width": 5, "border-style": "double", "border-color": "#e0af68" } },
      { selector: "node[?root]", style: { "border-width": 4, "border-color": "#7aa2f7", "font-weight": "bold", "font-size": 12,
        color: "#b8cfe8", "underlay-color": "#7aa2f7", "underlay-opacity": 0.18, "underlay-padding": 10, "underlay-shape": "ellipse" } },
      { selector: "node.scanning", style: { "border-width": 3, "border-color": "#e0af68", "border-style": "dashed" } },
      { selector: "node[?isGroup]", style: { shape: "round-rectangle", "background-color": "data(color)", "background-opacity": 0.07,
        "border-width": 1.5, "border-style": "dashed", "border-color": "data(color)", "border-opacity": 0.8, label: "data(short)",
        color: "data(color)", "font-size": 14, "font-weight": "bold", "text-valign": "top", "text-halign": "center", "text-margin-y": -6,
        padding: 24, "compound-sizing-wrt-labels": "include", "underlay-opacity": 0 } },
      { selector: "node[?isGroup].grp-collapsed", style: { "background-opacity": 0.4, "border-style": "double", "border-width": 5,
        "text-valign": "bottom", "text-margin-y": 6, "font-size": 12 } },
      { selector: "node:selected", style: { "border-width": 4, "border-color": "#89b4fa", "border-style": "solid",
        "underlay-color": "#7aa2f7", "underlay-opacity": 0.3, "underlay-padding": 8 } },
      { selector: "node[?isGroup]:selected", style: { "underlay-opacity": 0, "border-width": 3, "border-color": "data(color)", "background-opacity": 0.14 } },
      { selector: "edge", style: {
        width: 1.2, "line-color": "#2f3452", "target-arrow-color": "#2f3452", "target-arrow-shape": "triangle",
        "arrow-scale": 0.7, "curve-style": "bezier", label: "data(label)", "font-size": 8, color: "#787c99",
        "text-rotation": "autorotate", "text-opacity": 0, "text-outline-color": "#1a1b26", "text-outline-width": 2 } },
      { selector: "edge.hl", style: { "line-color": "#7aa2f7", "target-arrow-color": "#7aa2f7", "text-opacity": 1, width: 2 } },
      { selector: ".faded", style: { opacity: 0.12 } },
      { selector: "edge.meta", style: { "line-style": "dashed", "line-color": "#414868", "target-arrow-color": "#414868", width: 1.6 } },
      { selector: ".type-hidden, .low-hidden, .fold-hidden", style: { display: "none" } },
    ],
  });
  cy.on("tap", "node", (e) => {
    const oe = e.originalEvent;
    if (oe && (oe.ctrlKey || oe.metaKey || oe.shiftKey)) return;
    select(e.target.id());
  });
  cy.on("tap", (e) => { if (e.target === cy && !(e.originalEvent?.shiftKey || e.originalEvent?.ctrlKey)) select(null); });
  cy.on("select unselect", "node", () => updateSelBarSoon());
  let lastDbl = null;
  cy.on("dbltap", "node", (e) => {
    if (e.originalEvent && e.originalEvent === lastDbl) return;
    lastDbl = e.originalEvent;
    if (e.target.data("isGroup")) toggleGroup(e.target.id().slice(4));
    else openPivot(e.target.id());
  });
  cy.on("mouseover", "node", (e) => {
    if (e.target.data("isGroup")) return;
    const n = e.target.closedNeighborhood();
    cy.elements().not(n).addClass("faded");
    n.edges().addClass("hl");
  });
  cy.on("mouseout", "node", () => cy.elements().removeClass("faded hl"));
  new ResizeObserver(() => cy.resize()).observe($("#cy"));
}

function nodeData(ent) {
  const t = typeInfo(ent.type);
  const size = ent.root ? 46 : ent.type === "account" ? 24 : ent.type === "breach" ? 26 : 32;
  const conf = ent.attrs?.["Confidence level"] || "";
  const verdict = ent.attrs?._verdict || "";
  const folded = S.fold.get(ent.id);
  const label = (verdict === "confirmed" ? "✔ " : "") + short(ent.label, 28) + (folded ? `  ⊕${folded}` : "");
  return { id: ent.id, color: t.color, shape: t.shape, short: label, size, root: ent.root, etype: ent.type, conf, verdict };
}

const applyLowFilter = (n) => n.toggleClass("low-hidden",
  S.hideLow && (n.data("conf") === "Low" || n.data("verdict") === "discarded"));

function upsertNode(ent, parentHint) {
  S.entities.set(ent.id, ent);
  const existing = cy.getElementById(ent.id);
  if (existing.length) {
    existing.data(nodeData(ent));
    applyLowFilter(existing);
    return false;
  }
  let pos = { x: 0, y: 0 };
  const parent = parentHint && cy.getElementById(parentHint);
  if (parent && parent.length) {
    const p = parent.position();
    pos = { x: p.x + (Math.random() - 0.5) * 160, y: p.y + (Math.random() - 0.5) * 160 };
  } else if (cy.nodes().length) {
    const bb = cy.nodes().boundingBox();
    pos = { x: bb.x1 + Math.random() * bb.w, y: bb.y1 + Math.random() * bb.h };
  }
  const n = cy.add({ group: "nodes", data: nodeData(ent), position: pos });
  if (S.hidden.has(ent.type)) n.addClass("type-hidden");
  applyLowFilter(n);
  if (S.layout.groups.length || S.layout.collapsed.length) applyGroupingSoon();
  return true;
}

$("#hideLowChk").addEventListener("change", (ev) => {
  S.hideLow = ev.target.checked;
  cy.nodes().forEach(applyLowFilter);
  if (S.tab === "map") renderMap();
  if (S.tab === "timeline") renderTimeline();
});

function addEdge(e) {
  const id = `${e.src}→${e.dst}|${e.label}`;
  if (!S.edges.some((x) => `${x.src}→${x.dst}|${x.label}` === id)) S.edges.push(e);
  if (cy.getElementById(id).length) return;
  if (!cy.getElementById(e.src).length || !cy.getElementById(e.dst).length) return;
  cy.add({ group: "edges", data: { id, source: e.src, target: e.dst, label: e.label } });
}

let firstLayout = true;
const hasFcose = typeof cytoscapeFcose !== "undefined";
if (hasFcose) cytoscape.use(cytoscapeFcose);

function runLayout(fit, randomize = false) {
  const shown = cy.nodes().not(".fold-hidden, .type-hidden, .low-hidden");
  if (!shown.length) return;
  const many = shown.length > 300;
  const common = { animate: !many, animationDuration: 600, fit: fit ?? (firstLayout || shown.length < 40), padding: 40 };
  const layout = shown.union(shown.edgesWith(shown)).layout(hasFcose ? {
    ...common,
    name: "fcose",
    quality: many ? "draft" : "default",
    randomize,
    nodeSeparation: 90,
    nodeRepulsion: () => 9000,
    idealEdgeLength: (e) => (e.target().data("etype") === "account" ? 70 : 110),
    edgeElasticity: () => 0.45,
    gravity: 0.25,
    gravityRangeCompound: 1.5,
    numIter: 2500,
    packComponents: true,
  } : { ...common, name: "cose", randomize, nodeRepulsion: () => 12000, idealEdgeLength: () => 80 });
  cy.one("layoutstop", () => { if (cy.zoom() > 1.6) { cy.zoom(1.6); cy.center(); } });
  layout.run();
  firstLayout = false;
}
const scheduleLayout = debounce(() => runLayout(), 700);

function renderEmptyState() {
  const box = $("#emptyState");
  if (!box) return;
  const hasEntities = S.entities.size > 0 || S.loadingCase;
  box.classList.toggle("hidden", hasEntities);
  if (hasEntities) return;

  if (!S.cases.length) {
    box.innerHTML = `
      <div class="empty-box">
        <img class="empty-logo" src="favicon.svg" alt="">
        <h2>Welcome to OsintHunter</h2>
        <p>100% local desktop OSINT investigation. Correlate aliases, emails, phones, names, RUT, license plates, domains, IPs and crypto wallets in an interactive graph with explainable confidence.</p>
        <div class="small muted">Try an example or type your target on the left:</div>
        <div class="example-chips">
          <button type="button" class="example-chip" data-example="torvalds">👤 torvalds</button>
          <button type="button" class="example-chip" data-example="nic.cl">🌐 nic.cl</button>
          <button type="button" class="example-chip" data-example="1.1.1.1">🖧 1.1.1.1</button>
        </div>
        <div class="empty-actions">
          <button type="button" class="primary small" data-empty-act="focus-search">Start investigation</button>
          <button type="button" class="ghost small" data-empty-act="import-case">Import JSON case</button>
        </div>
        <div class="welcome-notice">
          <b>Responsible use:</b> OsintHunter queries only public open sources from your own computer. Use it for legitimate purposes (self-audit, authorized security, journalism or academic research).
        </div>
      </div>`;
  } else {
    box.innerHTML = `
      <div class="empty-box">
        <img class="empty-logo" src="favicon.svg" alt="">
        <h2>Start the hunt</h2>
        <p>Type a username, email, phone, full name, RUT, license plate, domain, IP, URL, hash or crypto wallet. The type is detected automatically.</p>
        <p class="muted small">Click a node to see its data, double-click to investigate it, and press <kbd class="kbd">Ctrl+K</kbd> to open the command palette.</p>
        <div class="example-chips">
          <button type="button" class="example-chip" data-example="torvalds">👤 torvalds</button>
          <button type="button" class="example-chip" data-example="nic.cl">🌐 nic.cl</button>
          <button type="button" class="example-chip" data-example="1.1.1.1">🖧 1.1.1.1</button>
        </div>
        <div class="empty-actions">
          <button type="button" class="primary small" data-empty-act="focus-search">New search (/)</button>
          <button type="button" class="ghost small" data-empty-act="upload-image">Analyze image (EXIF / GPS)</button>
        </div>
      </div>`;
  }
}

function renderLegend() {
  const counts = {};
  for (const e of S.entities.values()) counts[e.type] = (counts[e.type] || 0) + 1;
  $("#legend").innerHTML = Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .map(([t, n]) => `<span class="chip ${S.hidden.has(t) ? "off" : ""}" data-type="${esc(t)}"><span class="dot" style="background:${typeInfo(t).color}"></span><span>${esc(typeInfo(t).label)}</span> ${n}</span>`)
    .join("");
  const gs = $("#graphStats");
  if (gs) gs.textContent = S.entities.size ? `${S.entities.size} nodes · ${S.edges.length} connections` : "";
  renderEmptyState();
}
const renderLegendSoon = debounce(renderLegend, 200);

$("#legend").addEventListener("click", (ev) => {
  const chip = ev.target.closest(".chip");
  if (!chip) return;
  const t = chip.dataset.type;
  S.hidden.has(t) ? S.hidden.delete(t) : S.hidden.add(t);
  cy.nodes().filter((n) => n.data("etype") === t).toggleClass("type-hidden", S.hidden.has(t));
  renderLegend();
});

document.addEventListener("click", (ev) => {
  const ex = ev.target.closest("[data-example]")?.dataset.example;
  if (ex) {
    const inp = $("#searchInput");
    inp.value = ex;
    inp.focus();
    detectSoon();
    return;
  }
  const act = ev.target.closest("[data-empty-act]")?.dataset.emptyAct;
  if (!act) return;
  if (act === "focus-search") {
    $("#searchInput").focus();
  } else if (act === "upload-image") {
    $("#imageInput").click();
  } else if (act === "import-case") {
    $("#importFile").click();
  }
});

// ---------------------------------------------------------------- cases
async function loadCases(selectId) {
  S.cases = await api("/api/cases");
  const sel = $("#caseSelect");
  sel.innerHTML = S.cases.length
    ? S.cases.map((c) => `<option value="${c.id}">${esc(c.name)} (${c.entities})</option>`).join("")
    : `<option value="">— No cases —</option>`;
  if (selectId) sel.value = String(selectId);
  else if (S.caseId) sel.value = String(S.caseId);
}

async function openCase(id) {
  await flushPendingDelete();
  S.caseId = id ? Number(id) : null;
  localStorage.setItem("osint-case", S.caseId ?? "");
  cy.elements().remove();
  S.entities.clear(); S.edges = []; S.runs = []; S.running.clear(); S.selected = null; S.listSel.clear();
  S.layout = { groups: [], collapsed: [] };
  firstLayout = true;
  mapFitted = false;
  if (!S.caseId) {
    S.loadingCase = false;
    renderDetails();
    renderAll();
    return;
  }
  S.loadingCase = true;
  renderEmptyState();
  $("#details").innerHTML = skeletonHtml(3);
  $("#sourcesList").innerHTML = skeletonHtml(2);
  if (S.tab === "list") $("#entityTable").innerHTML = `<tbody><tr><td colspan="5">${skeletonHtml(2)}</td></tr></tbody>`;
  try {
    const data = await api(`/api/cases/${S.caseId}`);
    $("#caseSelect").value = String(S.caseId);
    $("#notesArea").value = data.case.notes || "";
    S.layout = { groups: [], collapsed: [], ...(data.case.layout || {}) };
    S.fold = new Map();
    S.hiddenBy = new Map();
    data.entities.forEach((e) => upsertNode(e));
    data.edges.forEach(addEdge);
    S.runs = data.runs;
  } finally {
    S.loadingCase = false;
  }
  renderDetails();
  applyGrouping();
  renderAll();
  runLayout(true, true);
}

function renderAll() {
  renderLegend();
  renderSources();
  refreshView();
}

/** Accounts only known to exist whose page has not been read yet (same rule as AccountPage.applies). */
const NO_PAGE_PLATFORMS = new Set(["Facebook", "LinkedIn", "Instagram", "TikTok", "X/Twitter", "Pinterest"]);
function unreadAccounts() {
  const done = new Set(S.runs.filter((r) => r.module === "account_page" && r.status !== "error").map((r) => r.entity_id));
  return [...S.entities.values()].filter((e) => e.type === "account" && !done.has(e.id)
    && !NO_PAGE_PLATFORMS.has(e.attrs?.Plataforma)
    && !["Name", "Display name", "Real name", "_avatar"].some((k) => e.attrs?.[k]));
}
function updateReadBtn() {
  const n = S.caseId ? unreadAccounts().length : 0;
  const busy = [...S.running.keys()].some((k) => k.endsWith("|account_page"));
  $("#readBtn").classList.toggle("hidden", !n && !busy);
  $("#readBtn").disabled = busy;
  $("#readBtn").textContent = busy ? "Reading profiles…" : `Read profiles (${n})`;
}

function refreshView() {
  updateReadBtn();
  if (S.tab === "list") renderList();
  if (S.tab === "map") renderMap();
  if (S.tab === "timeline") renderTimeline();
}
const refreshViewSoon = debounce(refreshView, 400);

async function ensureCase(defaultName) {
  if (S.caseId) return S.caseId;
  const c = await api("/api/cases", { method: "POST", body: { name: defaultName } });
  await loadCases(c.id);
  await openCase(c.id);
  return c.id;
}

$("#caseSelect").addEventListener("change", (e) => openCase(e.target.value));
$("#newCaseBtn").addEventListener("click", async () => {
  const name = prompt("Name of the new case:", "Investigation " + new Date().toLocaleDateString());
  if (name === null) return;
  const c = await api("/api/cases", { method: "POST", body: { name } });
  await loadCases(c.id);
  await openCase(c.id);
  $("#searchInput").focus();
});
$("#renameCaseBtn").addEventListener("click", async () => {
  if (!S.caseId) return;
  const cur = S.cases.find((c) => c.id === S.caseId);
  const name = prompt("New name:", cur?.name || "");
  if (!name) return;
  await api(`/api/cases/${S.caseId}`, { method: "PATCH", body: { name } });
  await loadCases();
});
$("#deleteCaseBtn").addEventListener("click", async () => {
  if (!S.caseId) return;
  await flushPendingDelete();
  const cur = S.cases.find((c) => c.id === S.caseId);
  if (!confirm(`Delete the case “${cur?.name}” and all its data?`)) return;
  await api(`/api/cases/${S.caseId}`, { method: "DELETE" });
  await loadCases();
  await openCase(S.cases[0]?.id ?? null);
});

// ---------------------------------------------------------------- search
function fillTypeSelect(detected) {
  const opts = Object.entries(S.types).filter(([, v]) => v.input);
  const autoLabel = detected ? `Auto: ${typeInfo(detected).label}` : "Type: automatic";
  const cur = $("#typeSelect").value;
  $("#typeSelect").innerHTML = `<option value="">${esc(autoLabel)}</option>` +
    opts.map(([k, v]) => `<option value="${k}">${esc(v.label)}</option>`).join("");
  $("#typeSelect").value = cur;
}
const detectSoon = debounce(async () => {
  const v = $("#searchInput").value.trim();
  if (!v) return fillTypeSelect(null);
  try { fillTypeSelect((await api("/api/detect", { method: "POST", body: { value: v } })).type); } catch { /* ignore */ }
}, 250);
$("#searchInput").addEventListener("input", detectSoon);

$("#searchForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const value = $("#searchInput").value.trim();
  if (!value) return;
  const submitBtn = $("#searchForm button[type=submit]");
  if (submitBtn) submitBtn.disabled = true;
  try {
    await ensureCase(value);
    const ent = await api(`/api/cases/${S.caseId}/entities`, { method: "POST", body: { value, type: $("#typeSelect").value || null } });
    upsertNode(ent);
    renderLegend();
    select(ent.id);
    scheduleLayout();
    await startScan(ent.id, null, Number($("#depthSelect").value));
    $("#searchInput").value = "";
    fillTypeSelect(null);
    loadCases();
  } catch (e) {
    toast(e.message, true);
  } finally {
    if (submitBtn) submitBtn.disabled = false;
  }
});

$("#imageInput").addEventListener("change", async (ev) => {
  const file = ev.target.files[0];
  ev.target.value = "";
  if (!file) return;
  try {
    await ensureCase("File " + file.name);
    const fd = new FormData();
    fd.append("file", file);
    const res = await api(`/api/cases/${S.caseId}/upload`, { method: "POST", body: fd });
    await openCase(S.caseId);
    const eid = res?.result?.entity_id || res?.entity_id;
    if (eid) select(eid);
    toast(`File “${file.name}” analyzed and added to the case`, { type: "ok" });
  } catch (e) { toast(e.message, true); }
});

// ---------------------------------------------------------------- live scans
async function startScan(eid, modules, depth) {
  const preset = modules ? null : ($("#presetSelect")?.value || "standard");
  const { job_id } = await api(`/api/cases/${S.caseId}/scan`, { method: "POST", body: { entity_id: eid, modules, depth, preset } });
  followJob(job_id);
}

function followJob(job_id) {
  if (S.jobs.size === 0) {
    S.progress = { done: 0, total: 0, startedAt: Date.now() };
  }
  S.jobs.set(job_id, S.caseId);
  const cancelBtn = $("#cancelJobBtn");
  if (cancelBtn) cancelBtn.disabled = false;
  updateJobStatus();
  const es = new EventSource(`/api/jobs/${job_id}/events`);
  const end = () => {
    es.close();
    S.jobs.delete(job_id);
    if (!S.jobs.size) {
      S.running.clear();
      if (cy) cy.nodes(".scanning").removeClass("scanning");
      renderSourcesSoon();
      refreshViewSoon();
    }
    updateJobStatus();
  };
  es.onmessage = (m) => {
    const ev = JSON.parse(m.data);
    if (S.jobs.get(job_id) === S.caseId) handleEvent(ev);
    if (ev.type === "done") {
      end();
      toast(ev.analysis ? "Case analysis finished"
        : `Investigation finished (${ev.scanned} ${ev.scanned === 1 ? "entity analyzed" : "entities analyzed"})`);
      loadCases();
    } else if (ev.type === "cancelled") {
      end();
      toast("Investigation cancelled", { type: "info" });
      loadCases();
    } else if (ev.type === "error") {
      end();
      toast("Error: " + ev.message, true);
    }
  };
  es.onerror = end;
}

async function cancelActiveJobs() {
  const ids = [...S.jobs.keys()];
  if (!ids.length) return;
  const cancelBtn = $("#cancelJobBtn");
  if (cancelBtn) cancelBtn.disabled = true;
  await Promise.all(ids.map((jid) => api(`/api/jobs/${jid}/cancel`, { method: "POST" }).catch(() => {})));
}
$("#cancelJobBtn")?.addEventListener("click", cancelActiveJobs);

$("#readBtn").addEventListener("click", async () => {
  if (!S.caseId) return;
  try {
    const { job_id } = await api(`/api/cases/${S.caseId}/read-accounts`, { method: "POST" });
    toast("Reading the public page of every account without data…", { type: "info" });
    followJob(job_id);
  } catch (e) { toast(e.message, true); }
});

$("#aiBtn").addEventListener("click", async () => {
  if (!S.caseId || !S.entities.size) return toast("Investigate something first", { type: "info" });
  if (!S.meta.ai_ready) { toast("Set up an AI provider in Settings (local Ollama, Groq or Gemini are free)", { type: "info" }); return openSettings(); }
  try {
    const { job_id } = await api(`/api/cases/${S.caseId}/analyze`, { method: "POST", body: { ai: true } });
    toast("The AI is comparing the accounts…", { type: "info" });
    followJob(job_id);
  } catch (e) { toast(e.message, true); }
});

function updateJobStatus() {
  const active = S.jobs.size > 0;
  $("#jobStatus").innerHTML = active ? `<span class="st-running">● working</span>` : "";
  const box = $("#scanProgress");
  if (!box) return;
  box.classList.toggle("hidden", !active);
  if (!active) return;
  const done = S.progress.done;
  const total = Math.max(S.progress.total, done + S.running.size, 1);
  const pct = Math.min(99, Math.round((done / total) * 100));
  $("#scanProgText").textContent = `${done}/${total} (${pct}%)`;
  $("#scanProgFill").style.width = `${pct}%`;
  const elapsed = (Date.now() - (S.progress.startedAt || Date.now())) / 1000;
  if (done >= 1 && total > done && elapsed > 0.8) {
    const rem = Math.max(1, Math.round((elapsed / done) * (total - done)));
    $("#scanProgEta").textContent = rem >= 90 ? `· ~${Math.ceil(rem / 60)} min` : `· ~${rem} s`;
  } else {
    $("#scanProgEta").textContent = "";
  }
}

function handleEvent(ev) {
  switch (ev.type) {
    case "entity": {
      const created = upsertNode(ev.entity, S.lastParent);
      if (created) { scheduleLayout(); renderLegendSoon(); }
      if (S.selected === ev.entity.id) renderDetails();
      refreshViewSoon();
      break;
    }
    case "edge":
      addEdge(ev.edge);
      if (S.selected === ev.edge.src || S.selected === ev.edge.dst) renderDetailsSoon();
      break;
    case "scan_plan":
      S.progress.total += Number(ev.total) || 0;
      updateJobStatus();
      break;
    case "scan_entity":
      S.lastParent = ev.entity_id;
      S.progress.total += (ev.modules || []).length;
      cy.getElementById(ev.entity_id).addClass("scanning");
      updateJobStatus();
      break;
    case "run_start":
      S.running.set(`${ev.entity_id}|${ev.module}`, true);
      if (S.progress.done + S.running.size > S.progress.total) {
        S.progress.total = S.progress.done + S.running.size;
      }
      updateJobStatus();
      renderSourcesSoon();
      break;
    case "run": {
      const r = ev.run;
      S.running.delete(`${r.entity_id}|${r.module}`);
      S.runs.push(r);
      S.progress.done += 1;
      if (S.progress.done > S.progress.total) S.progress.total = S.progress.done;
      if (![...S.running.keys()].some((k) => k.startsWith(r.entity_id + "|"))) cy.getElementById(r.entity_id).removeClass("scanning");
      updateJobStatus();
      renderSourcesSoon();
      if (S.selected === r.entity_id) renderDetailsSoon();
      if (r.module === "account_page") refreshViewSoon();
      break;
    }
  }
}

// ---------------------------------------------------------------- sources panel
const STATUS = {
  ok: ["✔", "st-ok"], empty: ["○", "st-empty"], skipped: ["!", "st-skipped"],
  cancelled: ["⊘", "st-skipped"], error: ["✖", "st-error"], running: ["●", "st-running"],
};
function renderSources() {
  const groups = new Map();
  const add = (eid, item) => { if (!groups.has(eid)) groups.set(eid, new Map()); groups.get(eid).set(item.module, item); };
  for (const r of S.runs) add(r.entity_id, r);
  for (const k of S.running.keys()) { const [eid, module] = splitKey(k); add(eid, { module, status: "running", message: "Querying…" }); }
  if (!groups.size) { $("#sourcesList").innerHTML = `<div class="muted small">No lookups yet.</div>`; return; }
  const order = [...groups.keys()].reverse();
  $("#sourcesList").innerHTML = order.map((eid) => {
    const ent = S.entities.get(eid);
    const items = [...groups.get(eid).values()].sort((a, b) => (a.status === "running" ? -1 : 0) - (b.status === "running" ? -1 : 0));
    const title = ent ? badge(ent.type) + " " + esc(ent.label) : eid === "case" ? "Case analysis" : esc(eid);
    return `<div><div class="src-group-title" data-eid="${esc(eid)}">${title}</div>` +
      items.map((r) => {
        const [icon, cls] = STATUS[r.status] || ["?", ""];
        const title = S.modules[r.module]?.title || r.module;
        return `<div class="src"><span class="${cls}">${icon}</span><span>${esc(title)}</span><span class="msg">${esc(r.message || "")}</span></div>`;
      }).join("") + `</div>`;
  }).join("");
}
function splitKey(k) { const i = k.lastIndexOf("|"); return [k.slice(0, i), k.slice(i + 1)]; }
const renderSourcesSoon = debounce(renderSources, 150);
$("#sourcesList").addEventListener("click", (ev) => {
  const t = ev.target.closest(".src-group-title");
  if (t && S.entities.has(t.dataset.eid)) select(t.dataset.eid, true);
});

// ---------------------------------------------------------------- details panel
function select(id, center = false) {
  if (id && !isGroupId(id)) reveal(id);
  S.selected = id;
  cy.nodes().unselect();
  if (id) {
    const n = cy.getElementById(id);
    n.select();
    if (center && n.length) cy.animate({ center: { eles: n }, zoom: Math.max(cy.zoom(), 1) }, { duration: 300 });
  }
  renderDetails();
}

function fmtValue(v) {
  if (Array.isArray(v)) {
    if (!v.length) return "";
    const items = v.map((x) => `<li>${fmtValue(x)}</li>`).join("");
    return v.length > 12 ? `<details><summary>${v.length} items</summary><ul>${items}</ul></details>` : `<ul>${items}</ul>`;
  }
  if (v && typeof v === "object") return `<ul>${Object.entries(v).map(([k, x]) => `<li><b>${esc(k)}:</b> ${fmtValue(x)}</li>`).join("")}</ul>`;
  if (typeof v === "string" && safeUrl(v)) return link(v);
  return esc(v);
}

const ANALYSIS_KEYS = new Set(["Confidence", "Confidence level", "Signals", "AI: verdict", "AI: reason", "AI: summary", "AI: model"]);
const REVERSE_SEARCH = [
  ["Google Lens", "https://lens.google.com/uploadbyurl?url="],
  ["Yandex Images (best for faces)", "https://yandex.com/images/search?rpt=imageview&url="],
  ["Bing Visual Search", "https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:"],
  ["TinEye (exact matches)", "https://tineye.com/search?url="],
  ["SauceNAO (avatars / art / networks)", "https://saucenao.com/search.php?url="],
  ["IQDB (illustrations / avatars)", "https://iqdb.org/?url="],
  ["KarmaDecay (Reddit)", "https://karmadecay.com/search?q="],
  ["Baidu ShiTu", "https://graph.baidu.com/details?isfromtusoupc=1&tn=pc&carousel=0&image="],
];
const REVERSE_SEARCH_LOCAL = [
  ["Google Lens (upload / Ctrl+V)", "https://lens.google.com/"],
  ["Yandex Images (upload / Ctrl+V)", "https://yandex.com/images/"],
  ["Bing Visual Search (upload / Ctrl+V)", "https://www.bing.com/visualsearch"],
  ["TinEye (upload)", "https://tineye.com/"],
  ["SauceNAO (upload)", "https://saucenao.com/"],
  ["IQDB (upload)", "https://iqdb.org/"],
  ["PimEyes (faces — manual)", "https://pimeyes.com/en"],
  ["Baidu ShiTu (upload)", "https://image.baidu.com/"],
];

function renderDorks(dorks) {
  const groups = new Map();
  for (const [label, url, group] of dorks) {
    const g = group || "Searches";
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(link(url, label));
  }
  return [...groups].map(([g, links], i) =>
    `<details class="dork-group"${i === 0 ? " open" : ""}><summary>${esc(g)} <span class="muted">(${links.length})</span></summary><div class="linklist">${links.join("")}</div></details>`).join("");
}

const LINK_RELS = ["uses the alias", "alias of", "their account", "is account of", "is the same person", "relative of",
  "partner of", "friend of", "works at", "studied at", "lives in", "related to"];

function defaultRel(from, to) {
  if (!to) return "related to";
  const pair = `${from.type}>${to.type}`;
  return { "person>username": "uses the alias", "username>person": "alias of", "person>account": "their account",
    "account>person": "is account of", "account>username": "is account of", "person>person": "related to",
    "person>organization": "works at", "person>location": "lives in", "username>username": "is the same person" }[pair] || "related to";
}

function linkBox(ent) {
  const others = [...S.entities.values()].filter((e) => e.id !== ent.id)
    .sort((a, b) => (b.root - a.root) || a.type.localeCompare(b.type) || a.label.localeCompare(b.label));
  if (!others.length) return "";
  const opts = others.map((e) => `<option value="${esc(e.id)}">${e.root ? "★ " : ""}${esc(typeInfo(e.type).label)} · ${esc(short(e.label, 50))}</option>`).join("");
  return `<details class="dork-group link-box"><summary>Link to another entity</summary>
    <div class="muted small" style="margin-bottom:6px">Manually join two nodes you know are related (for example, the name with its alias).</div>
    <label class="small">With<select id="linkTarget">${opts}</select></label>
    <label class="small">Relationship<input id="linkRel" list="linkRels" value="${esc(defaultRel(ent, others[0]))}"></label>
    <datalist id="linkRels">${LINK_RELS.map((r) => `<option value="${esc(r)}">`).join("")}</datalist>
    <button class="primary small" data-act="link" style="margin-top:6px">Link</button></details>`;
}

function verdictBox(verdict, isAccount) {
  const btn = (v, text, cls) => `<button class="small ${verdict === v ? `on ${cls}` : "ghost"}" data-verdict="${v}">${text}</button>`;
  const note = verdict === "confirmed"
    ? (isAccount ? "Confirmed: account with 100 confidence, used as reference to judge the others." : "Confirmed by you.")
    : verdict === "discarded" ? "Discarded: it's dimmed and doesn't count in the analysis."
    : "Does it belong to the person you're investigating? Your decision overrides the automatic score.";
  return `<div class="section verdict ${esc(verdict || "")}">
    <div class="verdict-btns">${btn("confirmed", "✔ It's the person", "yes")}${btn("discarded", "✕ It isn't", "no")}${btn("", "Unreviewed", "")}</div>
    <div class="muted small">${note}</div></div>`;
}

function renderWebHits(hits, engine) {
  const exact = hits.filter((h) => h.kind === "exact");
  const partial = hits.filter((h) => h.kind !== "exact");
  const item = (h, i) => {
    const inGraph = h.platform && S.entities.has(`account:${h.url.replace(/\/+$/, "").toLowerCase()}`);
    return `<div class="web-hit">
      <div>${h.platform ? `<span class="tag">${esc(h.platform)}</span> ` : ""}${link(h.url, h.title || h.url)}</div>
      ${h.snippet ? `<div class="muted small">${esc(h.snippet)}</div>` : ""}
      <div class="web-hit-foot">
        ${h.kind !== "exact" ? `<span class="muted small">Matches: “${esc(h.variant)}”</span>` : "<span></span>"}
        ${h.platform ? (inGraph ? `<span class="muted small">In the graph</span>`
          : `<button class="ghost small" data-webadd="${i}">Add to case</button>`) : ""}
      </div></div>`;
  };
  const group = (title, list, note, open) => list.length ? `<details class="dork-group"${open ? " open" : ""}>
      <summary>${esc(title)} <span class="muted">(${list.length})</span></summary>
      ${note ? `<div class="muted small" style="margin:4px 0">${esc(note)}</div>` : ""}
      ${list.map((h) => item(h, hits.indexOf(h))).join("")}</details>` : "";
  return `<div class="section"><h4>Web results (${hits.length})</h4>
    ${group("With the full name", exact, "", true)}
    ${group("Partial matches", partial, "Only part of the name appears (for example, without the middle name). It may be the person or a namesake: check it before adding it.", !exact.length)}
    ${engine ? `<div class="muted small" style="margin-top:4px">Searched with ${esc(engine)}</div>` : ""}</div>`;
}

function renderDetails() {
  const box = $("#details");
  if (isGroupId(S.selected) && groupById(S.selected.slice(4))) return renderGroupDetails(box, groupById(S.selected.slice(4)));
  const ent = S.selected && S.entities.get(S.selected);
  if (!ent) { box.innerHTML = `<div class="placeholder muted">Select a node to see its data.</div>`; return; }
  const a = ent.attrs || {};
  const avatar = safeUrl(a._avatar);
  const canScan = typeInfo(ent.type).input;
  const rows = Object.entries(a).filter(([k, v]) => !k.startsWith("_") && !ANALYSIS_KEYS.has(k) && v !== null && v !== "")
    .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${fmtValue(v)}</td></tr>`).join("");
  const level = a["Confidence level"];
  const confScore = Math.max(0, Math.min(100, Number(a.Confidence) || 0));
  const confBox = (a.Confidence != null || a["AI: summary"]) ? `<details class="det-sec" open>
      <summary class="det-sec-title"><span>Confidence signals</span></summary>
      ${a.Confidence != null ? `<div class="conf-row"><span>Confidence <b>${esc(a.Confidence)}</b>/100</span><span class="conf ${esc(level)}">${esc(level)}</span></div>
      <div class="conf-meter"><div class="conf-meter-fill ${esc(level)}" style="width:${Math.max(4, confScore)}%"></div></div>
      ${(a["Signals"] || []).length ? `<ul class="signals">${a["Signals"].map((s) => `<li>${esc(s)}</li>`).join("")}</ul>` : ""}
      ${a["AI: verdict"] ? `<div class="ai-box" style="margin-top:6px"><b>AI:</b> ${esc(a["AI: verdict"])}${a["AI: reason"] ? ` — ${esc(a["AI: reason"])}` : ""}</div>` : ""}` : ""}
      ${a["AI: summary"] ? `<div class="ai-box" style="margin-top:6px"><div class="small muted">AI summary</div>${esc(a["AI: summary"])}
        ${a["AI: model"] ? `<div class="muted small" style="margin-top:4px">Model: ${esc(a["AI: model"])}</div>` : ""}</div>` : ""}
    </details>` : "";
  const aiSummary = "";
  const isLocalImg = avatar && avatar.startsWith("/api/");
  const reverse = avatar ? (
    (isLocalImg
      ? `<div class="muted small" style="margin-bottom:4px">Local image: press <b>Copy image</b> and paste it with <b>Ctrl+V</b> into any engine:</div>
         <button type="button" class="ghost small" id="copyImgBtn" data-imgurl="${esc(avatar)}" style="margin-bottom:6px">📋 Copy image to clipboard</button>
         <div class="linklist">${REVERSE_SEARCH_LOCAL.map(([name, u]) => link(u, name)).join("")}</div>`
      : `<div class="linklist">${REVERSE_SEARCH.map(([name, base]) => link(base + encodeURIComponent(avatar), name)).join("")}</div>`)
    + `<div style="margin-top:8px">
         <textarea id="revHitsInput" rows="2" placeholder="Paste URLs found on Lens/Yandex/TinEye (one per line)…" style="width:100%;font-size:12px"></textarea>
         <button type="button" class="ghost small" id="revHitsAddBtn" data-eid="${esc(ent.id)}" style="margin-top:4px">+ Add findings to the graph</button>
       </div>`
  ) : "";
  const links = [...(a._links || [])];
  if (ent.type === "url" || ent.type === "account") links.unshift(["Open", ent.value]);
  if (a._lat != null && a._lon != null) links.push(["View on Google Maps", `https://www.google.com/maps?q=${a._lat},${a._lon}`]);
  const uniqLinks = links.filter((l, i) => safeUrl(l[1]) && links.findIndex((x) => x[1] === l[1]) === i);
  const plainLinks = uniqLinks.filter((l) => !(l[2] || []).length);
  const fillLinks = uniqLinks.filter((l) => (l[2] || []).length);
  const fillBox = fillLinks.length ? `<div class="section"><h4>Lookups with captcha</h4>
      <div class="muted small">Opening the site copies the value: paste it with Ctrl+V, solve the captcha and search.</div>
      ${fillLinks.map((l) => `<div class="fill-link">
        <a href="${esc(safeUrl(l[1]))}" target="_blank" rel="noopener noreferrer" data-fillcopy="${esc(l[2][0][1])}">${esc(l[0])}</a>
        <div class="fill-vals">${l[2].map(([k, v]) => `<button class="fill-val" data-copyval="${esc(v)}" title="Copy">${esc(k)}: <b>${esc(v)}</b></button>`).join("")}</div>
      </div>`).join("")}</div>` : "";

  const conns = [];
  for (const e of S.edges) {
    if (e.src === ent.id && S.entities.has(e.dst)) conns.push(["→", e.label, S.entities.get(e.dst), e]);
    else if (e.dst === ent.id && S.entities.has(e.src)) conns.push(["←", e.label, S.entities.get(e.src), e]);
  }
  const runs = S.runs.filter((r) => r.entity_id === ent.id);
  const latest = new Map(runs.map((r) => [r.module, r]));
  const isFolded = S.layout.collapsed.includes(ent.id);
  const nFound = isFolded ? S.fold.get(ent.id) || 0 : foundBy(ent.id, true).length;
  const myGroup = S.layout.groups.find((g) => g.members?.includes(ent.id));
  const deepMods = Object.values(S.modules).filter((m) => m.deep && m.inputs.includes(ent.type));
  const manual = ent.type === "username" ? manualChecks(ent) : [];
  const nUsers = [...S.entities.values()].filter((e) => e.type === "username").length;
  const deepBox = deepMods.length ? `<div class="section deep-box"><h4>Didn't find much? Deep search</h4>
      ${deepMods.map((m) => {
        const r = latest.get(m.name);
        const busy = S.running.has(`${ent.id}|${m.name}`);
        const retry = m.name === "retry_blocked";
        const label = retry && manual.length && !r ? `${m.title} (${manual.length})` : m.title;
        return `<div class="deep-item"><button class="small" data-deep="${esc(m.name)}" ${busy ? "disabled" : ""}>${busy ? "Searching…" : esc(label)}</button>
          <span class="muted small">${esc(r ? r.message || "" : m.description)}</span>
          ${retry && nUsers > 1 ? `<button class="ghost small" data-deepall="${esc(m.name)}" title="Runs it on every username in the case at once">On the case's ${nUsers} usernames</button>` : ""}</div>`;
      }).join("")}</div>` : "";
  const manualBox = manual.length ? `<div class="section"><details class="dork-group">
      <summary>Check by hand (${manual.length})</summary>
      <div class="muted small" style="margin:4px 0">These sites block programs, but not your browser. Open them and mark whether the profile exists.</div>
      <div class="variant-btns"><button class="ghost small" data-mcheck="*" data-exists="0">Dismiss the whole list</button></div>
      ${manual.map(([site, url]) => `<div class="manual-check">${link(url, site)}
        <span class="variant-btns"><button class="ghost small" data-mcheck="${esc(site)}" data-exists="1">Exists</button><button class="ghost small" data-mcheck="${esc(site)}" data-exists="0">Doesn't exist</button><button class="ghost small" data-ignore-site="${esc(site)}" title="Never look up or show this site in future scans">Mute</button></span></div>`).join("")}
    </details></div>` : "";
  const fam = ent.type === "username" ? aliasFamilies().find((f) => f.ids.includes(ent.id)) : null;
  const famBox = fam ? `<div class="section"><h4>Alias family “${esc(fam.root)}” (${fam.ids.length})</h4>
      <div class="muted small">They look like the same nickname written in different ways. “Username variants” tries the missing combinations.</div>
      ${fam.ids.filter((id) => id !== ent.id).map((id) => `<div class="conn" data-goto="${esc(id)}"><span class="dot" style="background:${typeInfo("username").color}"></span>${esc(S.entities.get(id).label)}</div>`).join("")}
      <div class="variant-btns"><button class="ghost small" data-act="aliasgroup">Group the family into a bubble</button></div></div>` : "";
  const variants = Object.entries(a._variantes || {});
  const variantItem = ([v, hits]) => {
    const inGraph = S.entities.has(`username:${v}`);
    const match = hits.map((h) => h.match).find(Boolean);
    const who = hits.map((h) => h.name).find(Boolean);
    return `<div class="variant">
      <div class="variant-h"><b>${esc(v)}</b>${who ? ` <span class="muted">· ${esc(who)}</span>` : ""}
        ${match ? `<div class="small" style="color:var(--accent)">The name matches “${esc(match)}”, which is already in the case</div>` : ""}</div>
      <div class="linklist">${hits.map((h) => link(h.url, (h.match ? "★ " : "") + h.platform + (h.followers != null ? ` (${h.followers} followers)` : "") + (h.private ? " · private" : ""))).join("")}</div>
      <div class="variant-btns">${inGraph ? `<span class="muted small">Already in the graph</span>`
        : `<button class="ghost small" data-varadd="${esc(v)}">Add to case</button><button class="primary small" data-varscan="${esc(v)}">Investigate</button>`}</div>
    </div>`;
  };
  const likelyVars = variants.filter(([, hits]) => hits.some((h) => h.match));
  const otherVars = variants.filter(([, hits]) => !hits.some((h) => h.match));
  const variantBox = a._variantes_probadas ? `<div class="section"><h4>Variants that exist (${variants.length} of ${esc(a._variantes_probadas)} tried)</h4>
      ${!variants.length ? `<div class="muted small">None exist on the networks tried.</div>`
        : likelyVars.length ? `${likelyVars.map(variantItem).join("")}
          ${otherVars.length ? `<details class="dork-group"><summary>Others, with names that don't appear in the case <span class="muted">(${otherVars.length})</span></summary>
            ${otherVars.map(variantItem).join("")}</details>` : ""}`
        : otherVars.map(variantItem).join("")}
      ${(a._variantes_bloqueadas || []).length ? `<div class="muted small">Couldn't check (the network rate-limited the lookups): ${esc(a._variantes_bloqueadas.join(", "))}. Try again later.</div>` : ""}
      <div class="muted small">A variant may belong to someone else: compare the name and photo before accepting it.</div></div>` : "";
  const foldBtn = isFolded
    ? `<button class="small" data-act="fold" title="Shows again what came from this node">Unfold results (${nFound})</button>`
    : nFound >= 2 ? `<button class="ghost small" data-act="fold" title="Hides what came from this node and leaves it as a single node marked with ⊕">Fold results (${nFound})</button>` : "";

  box.innerHTML = `
    <div class="det-head">
      ${avatar ? `<img src="${esc(avatar)}" referrerpolicy="no-referrer" alt="" onerror="this.remove()">` : ""}
      <div style="min-width:0">
        ${badge(ent.type)}
        <div class="det-title">${esc(ent.label)}</div>
        ${ent.label !== ent.value ? `<div class="det-value">${esc(ent.value)}</div>` : ""}
      </div>
    </div>
    <div class="det-actions">
      ${canScan ? `<button class="primary small" data-act="scan">Investigate…</button>` : ""}
      <button class="ghost small" data-act="copy">Copy</button>
      <button class="ghost small" data-act="focus">Center</button>
      <button class="ghost small danger" data-act="delete">Delete</button>
      ${conns.some((c) => c[0] === "→") ? `<button class="ghost small" data-act="selfound" title="Selects everything that came from this node and isn't connected to anything else, to delete it at once">Select its results</button>` : ""}
      ${foldBtn}
      ${myGroup ? `<button class="ghost small" data-act="leavegroup">Remove from “${esc(short(myGroup.name, 24))}”</button>` : ""}
    </div>
    ${ent.root ? "" : verdictBox(a._verdict, ent.type === "account")}
    ${famBox}
    ${variantBox}
    ${deepBox}
    ${manualBox}
    ${aiSummary}
    ${confBox}
    ${rows ? `<details class="det-sec" open><summary class="det-sec-title"><span>Identity and data</span></summary><table class="attrs">${rows}</table></details>` : ""}
    ${(plainLinks.length || fillBox || reverse) ? `<details class="det-sec" open><summary class="det-sec-title"><span>Links</span></summary>
      ${plainLinks.length ? `<div class="linklist">${plainLinks.map((l) => link(l[1], l[0])).join("")}</div>` : ""}
      ${fillBox}
      ${reverse ? `<div class="section"><h4>Search this photo on other sites</h4><div class="linklist">${reverse}</div></div>` : ""}
    </details>` : ""}
    ${(a._web || []).length ? renderWebHits(a._web, a._web_engine) : ""}
    ${(a._candidatos || []).length ? `<div class="section"><h4>Likely usernames</h4>${a._candidatos.map((c) =>
      `<div class="cand"><span>${esc(c)}</span><button class="ghost small" data-cand="${esc(c)}">Investigate</button></div>`).join("")}</div>` : ""}
    ${(a._dorks || []).length ? `<div class="section"><h4>Search dorks (${a._dorks.length})</h4>${renderDorks(a._dorks)}</div>` : ""}
    ${conns.length ? `<details class="det-sec" open><summary class="det-sec-title"><span>Connections (${conns.length})</span></summary>${conns.slice(0, 150).map(([dir, rel, o, e]) =>
      `<div class="conn" data-goto="${esc(o.id)}">${dir} <span class="dot" style="background:${typeInfo(o.type).color}"></span>${esc(short(o.label, 44))} <span class="rel">${esc(rel)}</span>${e.source === "manual"
        ? `<button class="ghost small unlink" title="Remove this link" data-unlink="${S.edges.indexOf(e)}">✕</button>` : ""}</div>`).join("")}</details>` : ""}
    ${linkBox(ent)}
    ${(latest.size || (a._fuentes || []).length) ? `<details class="det-sec" open><summary class="det-sec-title"><span>Sources</span></summary>
      ${latest.size ? [...latest.values()].map((r) => {
        const [icon, cls] = STATUS[r.status] || ["?", ""];
        return `<div class="src"><span class="${cls}">${icon}</span><span>${esc(S.modules[r.module]?.title || r.module)}</span><span class="msg">${esc(r.message || "")}</span></div>`;
      }).join("") : ""}
      ${(a._fuentes || []).length ? `<div class="muted small" style="margin-top:6px">Data provided by: ${esc(a._fuentes.join(", "))}</div>` : ""}
    </details>` : ""}
  `;
}
const renderDetailsSoon = debounce(renderDetails, 200);

$("#details").addEventListener("change", (ev) => {
  if (ev.target.id !== "linkTarget") return;
  const ent = S.selected && S.entities.get(S.selected);
  if (ent) $("#linkRel").value = defaultRel(ent, S.entities.get(ev.target.value));
});

$("#details").addEventListener("click", async (ev) => {
  if (isGroupId(S.selected)) {
    const goto = ev.target.closest("[data-goto]")?.dataset.goto;
    if (goto) return select(goto, true);
    const gact = ev.target.closest("[data-gact]")?.dataset.gact;
    if (gact) groupAction(S.selected.slice(4), gact);
    return;
  }
  const ent = S.selected && S.entities.get(S.selected);
  if (!ent) return;
  const fillCopy = ev.target.closest("[data-fillcopy]")?.dataset.fillcopy;
  if (fillCopy) {
    return toast(await copyText(fillCopy) ? `Copied “${fillCopy}”: paste it into the form with Ctrl+V` : "Could not copy");
  }
  const copyVal = ev.target.closest("[data-copyval]")?.dataset.copyval;
  if (copyVal != null) return toast(await copyText(copyVal) ? `Copied “${copyVal}”` : "Could not copy");
  const act = ev.target.closest("[data-act]")?.dataset.act;
  const goto = ev.target.closest("[data-goto]")?.dataset.goto;
  const cand = ev.target.closest("[data-cand]")?.dataset.cand;
  const unlink = ev.target.closest("[data-unlink]")?.dataset.unlink;
  if (unlink != null) {
    const e = S.edges[+unlink];
    if (!e) return;
    await api(`/api/cases/${S.caseId}/edges/delete`, { method: "POST", body: { src: e.src, dst: e.dst, label: e.label } });
    S.edges.splice(+unlink, 1);
    cy.getElementById(`${e.src}→${e.dst}|${e.label}`).remove();
    renderDetails();
    return toast("Link removed");
  }
  if (goto) return select(goto, true);
  if (act === "link") {
    const dst = $("#linkTarget").value;
    const label = $("#linkRel").value.trim() || "related to";
    const e = await api(`/api/cases/${S.caseId}/edges`, { method: "POST", body: { src: ent.id, dst, label } });
    addEdge(e);
    scheduleLayout();
    renderDetails();
    return toast(`Linked: ${short(ent.label, 30)} ${label} ${short(S.entities.get(dst)?.label || "", 30)}`);
  }
  const verdictBtn = ev.target.closest("[data-verdict]");
  if (verdictBtn) {
    const v = verdictBtn.dataset.verdict || null;
    if ((ent.attrs._verdict || null) === v) return;
    const res = await api(`/api/cases/${S.caseId}/verdict/${encodeURIComponent(ent.id)}`, { method: "PUT", body: { verdict: v } });
    for (const e2 of res.entities) upsertNode(e2);
    renderDetails();
    refreshViewSoon();
    const others = res.entities.filter((e2) => e2.id !== ent.id).length;
    return toast(v ? `Marked as ${v === "confirmed" ? "theirs" : "someone else's"}` + (others ? ` · ${others} accounts recalculated` : "") : "Mark removed");
  }
  const webadd = ev.target.closest("[data-webadd]")?.dataset.webadd;
  if (webadd != null) {
    const h = (ent.attrs._web || [])[+webadd];
    if (!h) return;
    const exact = h.kind === "exacta";
    const rel = exact ? "possible profile (full name)" : "possible profile (partial name)";
    const e2 = await api(`/api/cases/${S.caseId}/entities`, { method: "POST", body: {
      value: h.url, type: "account", parent: ent.id, rel,
      attrs: { Platform: h.platform, Username: h.user, "Title": h.title, "Description": h.snippet || null,
        "Verification": exact ? "Web search: profile with the full name" : `Web search: partial match (“${h.variant}”)`,
        _links: [["Open profile", h.url]], _fuentes: ["Added by hand from the web search"] },
    } });
    upsertNode(e2, ent.id);
    addEdge({ src: ent.id, dst: e2.id, label: rel, source: "manual" });
    renderLegend();
    scheduleLayout();
    renderDetails();
    return toast("Profile added to the case");
  }
  const deep = ev.target.closest("[data-deep]")?.dataset.deep;
  if (deep) {
    try { await startScan(ent.id, [deep], 0); } catch (e) { toast(e.message, true); }
    return renderDetails();
  }
  const deepAll = ev.target.closest("[data-deepall]")?.dataset.deepall;
  if (deepAll) {
    const users = [...S.entities.values()].filter((e) => e.type === "username" && !S.running.has(`${e.id}|${deepAll}`));
    if (!users.length || !confirm(`Retry what was blocked on the ${users.length} usernames? It may take a few minutes.`)) return;
    for (const u of users) { try { await startScan(u.id, [deepAll], 0); } catch (e) { toast(e.message, true); } }
    toast(`Retrying on ${users.length} usernames`);
    return renderDetails();
  }
  const ign = ev.target.closest("[data-ignore-site]");
  if (ign) {
    const site = ign.dataset.ignoreSite;
    await api("/api/sites/ignore", { method: "POST", body: { site } });
    const res = await api(`/api/cases/${S.caseId}/manual-check/${encodeURIComponent(ent.id)}`,
      { method: "POST", body: { site, exists: false } });
    for (const e2 of res.entities) upsertNode(e2, ent.id);
    renderDetails();
    return toast(`${site} permanently muted`);
  }
  const mcheck = ev.target.closest("[data-mcheck]");
  if (mcheck) {
    const exists = mcheck.dataset.exists === "1";
    if (mcheck.dataset.mcheck === "*" && !confirm(`Remove the ${manualChecks(ent).length} sites from the list?`)) return;
    const res = await api(`/api/cases/${S.caseId}/manual-check/${encodeURIComponent(ent.id)}`,
      { method: "POST", body: { site: mcheck.dataset.mcheck, exists } });
    for (const e2 of res.entities) upsertNode(e2, ent.id);
    if (res.edge) { addEdge(res.edge); renderLegend(); scheduleLayout(); }
    renderDetails();
    if (mcheck.dataset.mcheck === "*") return toast("List cleared");
    return toast(exists ? `${mcheck.dataset.mcheck} account added to the case` : `${mcheck.dataset.mcheck} ruled out`);
  }
  const variant = ev.target.closest("[data-varadd], [data-varscan]");
  if (variant) {
    const v = variant.dataset.varadd ?? variant.dataset.varscan;
    const hits = (ent.attrs._variantes || {})[v] || [];
    const rel = "possible variant";
    const e2 = await api(`/api/cases/${S.caseId}/entities`, { method: "POST", body: {
      value: v, type: "username", parent: ent.id, rel,
      attrs: { "Variant of": ent.value, "Exists on": hits.map((h) => h.platform).join(", ") || null,
        _fuentes: ["Username variants"] },
    } });
    upsertNode(e2, ent.id);
    addEdge({ src: ent.id, dst: e2.id, label: rel, source: "manual" });
    renderLegend();
    scheduleLayout();
    renderDetails();
    if (variant.dataset.varscan == null) return toast(`“${v}” added to the case`);
    return startScan(e2.id, null, 0);
  }
  if (cand) {
    const e2 = await api(`/api/cases/${S.caseId}/entities`, { method: "POST", body: { value: cand, type: "username" } });
    upsertNode(e2, ent.id);
    renderLegend();
    scheduleLayout();
    return startScan(e2.id, null, 0);
  }
  if (act === "scan") openPivot(ent.id);
  if (act === "copy") toast(await copyText(ent.value) ? "Copied" : "Could not copy");
  if (act === "focus") select(ent.id, true);
  if (act === "delete") return deleteMany([ent.id]);
  if (act === "fold") return toggleFold(ent.id);
  if (act === "aliasgroup") {
    const fam = aliasFamilies().find((f) => f.ids.includes(ent.id));
    if (!fam) return;
    const g = aliasGroup(fam);
    return layoutChanged(`Bubble “${g.name}” created`);
  }
  if (act === "leavegroup") {
    for (const g of S.layout.groups) if (g.members) g.members = g.members.filter((x) => x !== ent.id);
    return layoutChanged("Removed from the bubble");
  }
  if (act === "selfound") {
    const ids = foundBy(ent.id);
    if (!ids.length) return toast("No results depend only on this node");
    cy.nodes().unselect();
    ids.forEach((id) => cy.getElementById(id).select());
    return toast(`${ids.length} nodes selected: press “Delete” in the bar or the Del key`);
  }
});

// ---------------------------------------------------------------- batch deletion
function degreeMap() {
  const d = {};
  for (const e of S.edges) { d[e.src] = (d[e.src] || 0) + 1; d[e.dst] = (d[e.dst] || 0) + 1; }
  return d;
}

/** Nodes that came out of this one (following its arrows) and are not connected to anything else in the case. */
function foundBy(startId, includeConfirmed = false) {
  const out = new Map(), nb = new Map();
  for (const e of S.edges) {
    if (!out.has(e.src)) out.set(e.src, []);
    out.get(e.src).push(e.dst);
    for (const [a, b] of [[e.src, e.dst], [e.dst, e.src]]) {
      if (!nb.has(a)) nb.set(a, new Set());
      nb.get(a).add(b);
    }
  }
  const keep = (id) => { const e = S.entities.get(id); return !e || e.root || (!includeConfirmed && e.attrs?._verdict === "confirmed"); };
  const set = new Set();
  const queue = [startId];
  while (queue.length) {
    for (const d of out.get(queue.shift()) || []) {
      if (d === startId || set.has(d) || keep(d)) continue;
      set.add(d);
      queue.push(d);
    }
  }
  let changed = true;
  while (changed) {
    changed = false;
    for (const id of [...set]) {
      if ([...(nb.get(id) || [])].some((o) => o !== startId && !set.has(o))) { set.delete(id); changed = true; }
    }
  }
  return [...set];
}

async function flushPendingDelete() {
  const pd = S.pendingDelete;
  if (!pd) return;
  S.pendingDelete = null;
  clearTimeout(pd.timer);
  pd.toastHandle?.remove();
  try {
    await api(`/api/cases/${pd.caseId}/entities/delete`, { method: "POST", body: { ids: pd.ids } });
    loadCases();
  } catch (e) {
    toast(e.message, true);
  }
}

window.addEventListener("beforeunload", () => {
  if (S.pendingDelete) {
    const pd = S.pendingDelete;
    S.pendingDelete = null;
    clearTimeout(pd.timer);
    const token = getSessionToken();
    fetch(`/api/cases/${pd.caseId}/entities/delete`, {
      method: "POST",
      keepalive: true,
      headers: { "Content-Type": "application/json", ...(token ? { "X-Osint-Token": token } : {}) },
      body: JSON.stringify({ ids: pd.ids }),
    }).catch(() => {});
  }
});

async function deleteMany(ids) {
  ids = [...new Set(ids)].filter((id) => S.entities.has(id));
  if (!ids.length) return toast("Nothing to delete", { type: "info" });
  const ents = ids.map((id) => S.entities.get(id));
  const roots = ents.filter((e) => e.root).length;
  const confirmed = ents.filter((e) => e.attrs?._verdict === "confirmed").length;
  if (roots || confirmed) {
    const warn = [roots && `${roots} target(s) you searched`, confirmed && `${confirmed} confirmed by you`].filter(Boolean);
    const msg = ids.length === 1 ? `Delete “${ents[0].label}” from the case?`
      : `Delete ${ids.length} nodes from the case?` + (warn.length ? `\n\nIt includes ${warn.join(" and ")}.` : "");
    if (!confirm(msg)) return;
  }

  await flushPendingDelete();

  const caseId = S.caseId;
  const gone = new Set(ids);
  const snapEntities = ents.map((e) => ({ ...e, pos: cy.getElementById(e.id).position() }));
  const snapEdges = S.edges.filter((e) => gone.has(e.src) || gone.has(e.dst));
  const snapRuns = S.runs.filter((r) => gone.has(r.entity_id));
  const snapLayout = JSON.parse(JSON.stringify(S.layout));

  cy.batch(() => ids.forEach((id) => cy.getElementById(id).remove()));
  ids.forEach((id) => { S.entities.delete(id); S.listSel.delete(id); });
  S.edges = S.edges.filter((e) => !gone.has(e.src) && !gone.has(e.dst));
  S.runs = S.runs.filter((r) => !gone.has(r.entity_id));
  S.layout.collapsed = S.layout.collapsed.filter((id) => !gone.has(id));
  applyGrouping();
  saveLayout();
  if (S.selected && gone.has(S.selected)) select(null);
  else renderDetails();
  renderAll();
  updateSelBar();

  const undo = () => {
    if (!S.pendingDelete || S.pendingDelete.caseId !== caseId) return;
    clearTimeout(S.pendingDelete.timer);
    S.pendingDelete = null;
    if (S.caseId !== caseId) return;
    S.layout = snapLayout;
    for (const e of snapEntities) {
      const { pos, ...entData } = e;
      upsertNode(entData);
      if (pos) cy.getElementById(entData.id).position(pos);
    }
    for (const ed of snapEdges) addEdge(ed);
    S.runs.push(...snapRuns);
    applyGrouping();
    saveLayout();
    renderAll();
    toast("Deletion undone", { type: "ok" });
  };

  const pd = {
    caseId,
    ids,
    timer: setTimeout(() => { flushPendingDelete(); }, 5000),
    toastHandle: null,
  };
  S.pendingDelete = pd;
  pd.toastHandle = toast(`${ids.length} nodes deleted`, {
    type: "info",
    duration: 5000,
    actionText: "Undo",
    onAction: undo,
  });
}

function updateSelBar() {
  const n = cy ? cy.nodes(":selected").length : 0;
  $("#selBar").classList.toggle("hidden", n < 2);
  $("#selHint").classList.toggle("hidden", n >= 2);
  $("#selCount").textContent = `${n} selected`;
}
let selBarTimer;
function updateSelBarSoon() { clearTimeout(selBarTimer); selBarTimer = setTimeout(updateSelBar, 50); }

$("#selDelete").addEventListener("click", () => deleteMany(cy.nodes(":selected").map((n) => n.id())));
$("#selClear").addEventListener("click", () => { cy.nodes().unselect(); updateSelBar(); });
document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Delete" || ev.target.closest("input, textarea, select, dialog") || S.tab !== "graph" || !cy) return;
  const ids = cy.nodes(":selected").map((n) => n.id());
  if (ids.length) deleteMany(ids);
});

// ---------------------------------------------------------------- bubbles and folded nodes
const GROUP_COLORS = ["#7aa2f7", "#9ece6a", "#bb9af7", "#7dcfff", "#f7768e", "#e0af68", "#2ac3de", "#73daca"];
const grpNode = (gid) => `grp:${gid}`;
const isGroupId = (id) => typeof id === "string" && id.startsWith("grp:");
const groupById = (gid) => S.layout.groups.find((g) => g.id === gid);
const saveLayout = debounce(() => {
  if (S.caseId) api(`/api/cases/${S.caseId}`, { method: "PATCH", body: { layout: S.layout } }).catch(() => {});
}, 500);

/** Accounts that came out only from this username. */
function accountsOf(uid) {
  const inc = new Map();
  for (const e of S.edges) { if (!inc.has(e.dst)) inc.set(e.dst, new Set()); inc.get(e.dst).add(e.src); }
  return [...new Set(S.edges.filter((e) => e.src === uid && S.entities.get(e.dst)?.type === "account"
    && [...inc.get(e.dst)].every((s) => s === uid)).map((e) => e.dst))];
}

/** For each node, the search (root) it came out of; null if it came out of several. */
function treeOwners() {
  const out = new Map();
  for (const e of S.edges) { if (!out.has(e.src)) out.set(e.src, []); out.get(e.src).push(e.dst); }
  const owner = new Map();
  for (const r of [...S.entities.values()].filter((e) => e.root)) {
    const seen = new Set([r.id]);
    const queue = [r.id];
    while (queue.length) {
      for (const d of out.get(queue.shift()) || []) {
        const ent = S.entities.get(d);
        if (seen.has(d) || !ent || ent.root) continue;
        seen.add(d);
        queue.push(d);
        owner.set(d, owner.has(d) && owner.get(d) !== r.id ? null : r.id);
      }
    }
  }
  return owner;
}

/** Members of each bubble: the hand-made ones override the automatic ones. */
function groupMembers() {
  const of = new Map();
  const members = new Map(S.layout.groups.map((g) => [g.id, []]));
  const put = (eid, gid) => { if (!of.has(eid) && S.entities.has(eid)) { of.set(eid, gid); members.get(gid).push(eid); } };
  for (const g of S.layout.groups) (g.members || []).forEach((id) => put(id, g.id));
  for (const g of S.layout.groups) if (g.kind === "accounts") accountsOf(g.anchor).forEach((id) => put(id, g.id));
  const trees = S.layout.groups.filter((g) => g.kind === "tree");
  if (trees.length) {
    const owner = treeOwners();
    for (const g of trees) {
      put(g.anchor, g.id);
      for (const [id, r] of owner) if (r === g.anchor) put(id, g.id);
    }
  }
  return { of, members };
}

function centroid(ids) {
  const ps = ids.map((id) => cy.getElementById(id)).filter((n) => n.length).map((n) => n.position());
  if (!ps.length) return { x: 0, y: 0 };
  return { x: ps.reduce((s, p) => s + p.x, 0) / ps.length, y: ps.reduce((s, p) => s + p.y, 0) / ps.length };
}

function applyGrouping() {
  if (!cy) return;
  for (const g of S.layout.groups) if (g.members) g.members = g.members.filter((id) => S.entities.has(id));
  S.layout.groups = S.layout.groups.filter((g) => (g.members ? g.members.length : S.entities.has(g.anchor)));
  const { of, members } = groupMembers();
  const hiddenBy = new Map();
  const rep = (id) => {
    const seen = new Set();
    while (hiddenBy.has(id) && !seen.has(id)) { seen.add(id); id = hiddenBy.get(id); }
    return id;
  };
  S.fold = new Map();
  for (const id of S.layout.collapsed) {
    if (!S.entities.has(id)) continue;
    const ids = foundBy(id, true);
    S.fold.set(id, ids.length);
    for (const d of ids) if (!hiddenBy.has(d) && rep(id) !== d) hiddenBy.set(d, id);
  }
  const live = S.layout.groups.filter((g) => members.get(g.id).length);
  for (const g of live) {
    const gn = grpNode(g.id);
    const mem = members.get(g.id);
    if (mem.every((m) => hiddenBy.has(m))) hiddenBy.set(gn, mem[0]);
    else if (g.collapsed) mem.forEach((m) => { if (!hiddenBy.has(m)) hiddenBy.set(m, gn); });
  }
  S.hiddenBy = hiddenBy;

  cy.batch(() => {
    cy.edges(".meta").remove();
    const wanted = new Set(live.map((g) => grpNode(g.id)));
    cy.nodes("[?isGroup]").forEach((n) => {
      if (wanted.has(n.id())) return;
      n.children().move({ parent: null });
      n.remove();
    });
    for (const g of live) {
      const gn = grpNode(g.id);
      const mem = members.get(g.id);
      const data = { id: gn, isGroup: true, color: g.color, shape: "round-rectangle", size: 64,
        short: g.collapsed ? `${short(g.name, 30)} · ${mem.length}` : short(g.name, 40) };
      const n = cy.getElementById(gn);
      if (n.length) n.data(data);
      else cy.add({ group: "nodes", data, position: centroid(mem) });
      cy.getElementById(gn).toggleClass("grp-collapsed", !!g.collapsed);
    }
    cy.nodes().not("[?isGroup]").forEach((n) => {
      const g = groupById(of.get(n.id()));
      const parent = g && !g.collapsed ? grpNode(g.id) : null;
      const cur = n.parent().length ? n.parent().id() : null;
      if (cur !== parent) n.move({ parent });
    });
    cy.nodes().forEach((n) => {
      n.toggleClass("fold-hidden", hiddenBy.has(n.id()));
      if (n.data("isGroup")) return;
      n.toggleClass("folded", (S.fold.get(n.id()) || 0) > 0);
      const ent = S.entities.get(n.id());
      if (ent) n.data("short", nodeData(ent).short);
    });
    const meta = new Map();
    for (const e of S.edges) {
      if (!hiddenBy.has(e.src) && !hiddenBy.has(e.dst)) continue;
      const a = rep(e.src), b = rep(e.dst);
      if (a === b || hiddenBy.has(a) || hiddenBy.has(b) || !cy.getElementById(a).length || !cy.getElementById(b).length) continue;
      const k = `meta:${a}→${b}`;
      meta.set(k, { a, b, n: (meta.get(k)?.n || 0) + 1 });
    }
    for (const [id, m] of meta) {
      cy.add({ group: "edges", classes: "meta", data: { id, source: m.a, target: m.b, label: m.n > 1 ? `${m.n} links` : "link" } });
    }
  });
  if (isGroupId(S.selected) && !groupById(S.selected.slice(4))) select(null);
}
const applyGroupingSoon = debounce(applyGrouping, 300);

/** If the node is hidden inside something folded, unfolds it. */
function reveal(id) {
  let changed = false;
  for (let guard = 0; S.hiddenBy.has(id) && guard < 20; guard++) {
    const r = S.hiddenBy.get(id);
    if (isGroupId(r)) { const g = groupById(r.slice(4)); if (g) g.collapsed = false; }
    else S.layout.collapsed = S.layout.collapsed.filter((x) => x !== r);
    changed = true;
    applyGrouping();
  }
  if (changed) { saveLayout(); scheduleLayout(); }
}

function layoutChanged(msg) {
  applyGrouping();
  saveLayout();
  runLayout(false);
  renderDetails();
  if (msg) toast(msg);
}

function toggleFold(id) {
  const i = S.layout.collapsed.indexOf(id);
  if (i >= 0) S.layout.collapsed.splice(i, 1);
  else S.layout.collapsed.push(id);
  layoutChanged(i >= 0 ? "Results unfolded" : "Results folded: the node is marked with ⊕");
}

function toggleGroup(gid) {
  const g = groupById(gid);
  if (!g) return;
  g.collapsed = !g.collapsed;
  layoutChanged(g.collapsed ? `Bubble “${g.name}” folded` : `Bubble “${g.name}” unfolded`);
}

function newGroup(props) {
  const used = new Set(S.layout.groups.map((g) => g.color));
  const color = GROUP_COLORS.find((c) => !used.has(c)) || GROUP_COLORS[S.layout.groups.length % GROUP_COLORS.length];
  const g = { id: Math.random().toString(36).slice(2, 9), color, collapsed: false, ...props };
  S.layout.groups.push(g);
  return g;
}

const GROUP_KIND = {
  tree: "Everything that came from this search; it updates itself with new results.",
  accounts: "Accounts found only for this username; it updates itself.",
  alias: "Aliases that look like the same nickname written in different ways, with their accounts.",
};

// ---------------------------------------------------------------- alias families (same logic as app/modules/username.py)
const ALIAS_PRE = ["private", "priv", "official", "oficial", "real", "its", "iam", "the", "soy", "not"];
const ALIAS_SUF = ["private", "priv", "official", "oficial", "real", "backup", "bkp", "alt", "spam", "fake", "xx"];
const ALIAS_LEET = { 0: "o", 1: "i", 3: "e", 4: "a", 5: "s", 7: "t", "@": "a", $: "s" };

function aliasStrip(c) {
  const out = [];
  for (const sep of [".", "_", "-", ""]) {
    for (const p of ALIAS_PRE) {
      const rest = c.slice((p + sep).length);
      if (c.startsWith(p + sep) && rest.length >= 3 && (sep || p.length >= 4)) out.push(rest);
    }
    for (const s of ALIAS_SUF) {
      const rest = c.slice(0, c.length - (sep + s).length);
      if (c.endsWith(sep + s) && rest.length >= 3 && (sep || s.length >= 4)) out.push(rest);
    }
  }
  return out.map((x) => x.replace(/^[._-]+|[._-]+$/g, "")).filter((x) => x.length >= 3);
}

function aliasKey(u) {
  let s = u.toLowerCase().trim().replace(/^@/, "");
  for (let k = 0; k < 2; k++) {
    const st = aliasStrip(s);
    if (st.length) s = st.reduce((a, b) => (b.length < a.length ? b : a));
  }
  s = s.replace(/[^a-z0-9@$]/g, "").replace(/\d{2,}$/, "");
  s = [...s].map((c) => ALIAS_LEET[c] || c).join("");
  return s.replace(/(.)\1+/g, "$1").replace(/\d/g, "");
}

function aliasCommon(a, b) {
  let best = "";
  for (let i = 0; i < a.length; i++) {
    for (let j = i + best.length + 1; j <= a.length; j++) {
      if (!b.includes(a.slice(i, j))) break;
      best = a.slice(i, j);
    }
  }
  return best;
}

/** Families (of 2 or more) among the case usernames: [{root, ids}]. */
function aliasFamilies() {
  const users = [...S.entities.values()].filter((e) => e.type === "username" && aliasKey(e.value));
  const keys = users.map((e) => aliasKey(e.value));
  const parent = users.map((_, i) => i);
  const find = (i) => { while (parent[i] !== i) i = parent[i] = parent[parent[i]]; return i; };
  for (let i = 0; i < users.length; i++) {
    for (let j = i + 1; j < users.length; j++) {
      const n = aliasCommon(keys[i], keys[j]).length;
      if (n >= 4 && n >= 0.6 * Math.min(keys[i].length, keys[j].length)) parent[find(i)] = find(j);
    }
  }
  const groups = new Map();
  users.forEach((_, i) => { const r = find(i); if (!groups.has(r)) groups.set(r, []); groups.get(r).push(i); });
  return [...groups.values()].filter((g) => g.length >= 2).map((g) => {
    let root = keys[g[0]];
    for (const i of g.slice(1)) root = aliasCommon(root, keys[i]);
    if (root.length < 3) root = g.map((i) => keys[i]).reduce((a, b) => (b.length < a.length ? b : a));
    return { root, ids: g.map((i) => users[i].id) };
  });
}

function aliasGroup(fam) {
  const ids = [...new Set(fam.ids.flatMap((id) => [id, ...accountsOf(id)]))];
  const set = new Set(ids);
  for (const g of S.layout.groups) if (g.members) g.members = g.members.filter((x) => !set.has(x));
  return newGroup({ name: `Alias “${fam.root}”`, kind: "alias", members: ids });
}

const BLOCKED_PROFILE_URLS = { Instagram: "https://www.instagram.com/{}/", TikTok: "https://www.tiktok.com/@{}" };

/** Sites that could not be checked on their own: [[site, url]]. */
function manualChecks(ent) {
  const a = ent.attrs || {};
  const prof = (a._bloq_perfiles || []).filter((p) => BLOCKED_PROFILE_URLS[p])
    .map((p) => [p, BLOCKED_PROFILE_URLS[p].replace("{}", ent.value)]);
  const rank = (s) => { const i = MANUAL_FIRST.indexOf(s.toLowerCase()); return i < 0 ? 999 : i; };
  return [...prof, ...Object.entries(a._bloq_sitios || {}).sort((x, y) => rank(x[0]) - rank(y[0]) || x[0].localeCompare(y[0]))];
}
/** Networks where an ordinary person is likely to be: they come first in “Check by hand”. */
const MANUAL_FIRST = ["pinterest", "tumblr", "vsco", "wattpad", "spotify", "soundcloud", "linktree", "deviantart", "letterboxd",
  "archive of our own", "fandom", "9gag", "smule", "mydramalist", "artstation", "behance", "kofi", "redbubble", "xbox gamertag",
  "psnprofiles.com", "fortnitetracker", "osu!", "exophase", "curseforge", "musescore", "discogs", "rate your music", "rumble",
  "academia.edu", "untappd", "codepen", "gamefaqs"];

function renderGroupDetails(box, g) {
  const mem = groupMembers().members.get(g.id) || [];
  const ents = mem.map((id) => S.entities.get(id)).filter(Boolean)
    .sort((a, b) => (b.root - a.root) || a.type.localeCompare(b.type) || a.label.localeCompare(b.label));
  const counts = {};
  ents.forEach((e) => (counts[e.type] = (counts[e.type] || 0) + 1));
  box.innerHTML = `
    <div class="det-head"><div style="min-width:0">
      <span class="badge" style="background:${esc(g.color)}">Bubble</span>
      <div class="det-title">${esc(g.name)}</div>
      <div class="det-value">${ents.length} nodes${g.collapsed ? " · folded" : ""}</div></div></div>
    <div class="det-actions">
      <button class="primary small" data-gact="toggle">${g.collapsed ? "Unfold" : "Fold"}</button>
      <button class="ghost small" data-gact="rename">Rename</button>
      <button class="ghost small" data-gact="select">Select its nodes</button>
      <button class="ghost small danger" data-gact="ungroup">Remove bubble</button>
    </div>
    <div class="section muted small">${esc(GROUP_KIND[g.kind] || "Created by hand: add nodes by selecting them and pressing “Group into bubble”.")}
      Double-click the bubble to fold or unfold it.</div>
    <div class="section"><h4>Contents</h4><div>${Object.entries(counts).sort((a, b) => b[1] - a[1])
      .map(([t, n]) => `${badge(t)} ${n}`).join(" &nbsp;")}</div></div>
    <div class="section"><h4>Nodes (${ents.length})</h4>${ents.slice(0, 200).map((o) =>
      `<div class="conn" data-goto="${esc(o.id)}"><span class="dot" style="background:${typeInfo(o.type).color}"></span>${o.root ? "★ " : ""}${esc(short(o.label, 50))}</div>`).join("")}</div>`;
}

function groupAction(gid, act) {
  const g = groupById(gid);
  if (!g) return;
  if (act === "toggle") return toggleGroup(gid);
  if (act === "rename") {
    const name = prompt("Bubble name:", g.name);
    if (!name?.trim()) return;
    g.name = name.trim();
    return layoutChanged();
  }
  if (act === "select") {
    if (g.collapsed) { g.collapsed = false; layoutChanged(); }
    const mem = groupMembers().members.get(gid) || [];
    cy.nodes().unselect();
    mem.forEach((id) => cy.getElementById(id).select());
    return toast(`${mem.length} nodes selected`);
  }
  if (act === "ungroup") {
    S.layout.groups = S.layout.groups.filter((x) => x.id !== gid);
    S.selected = null;
    return layoutChanged(`Bubble “${g.name}” removed (the nodes stay in the case)`);
  }
}

$("#selGroup").addEventListener("click", () => {
  const ids = cy.nodes(":selected").map((n) => n.id()).filter((id) => S.entities.has(id));
  if (!ids.length) return;
  const ents = ids.map((id) => S.entities.get(id));
  const hint = ents.find((e) => e.root) || ents.find((e) => e.type === "person") || ents.find((e) => e.type === "username");
  const name = prompt(`Bubble name (${ids.length} nodes):`, hint ? hint.label : `Group ${S.layout.groups.length + 1}`);
  if (!name?.trim()) return;
  const set = new Set(ids);
  for (const g of S.layout.groups) if (g.members) g.members = g.members.filter((x) => !set.has(x));
  const g = newGroup({ name: name.trim(), members: ids });
  cy.nodes().unselect();
  updateSelBar();
  layoutChanged(`Bubble “${g.name}” created: double-click it to fold it`);
});

$("#groupSel").addEventListener("change", (ev) => {
  const how = ev.target.value;
  ev.target.value = "";
  if (!how || !S.entities.size) return;
  const ents = [...S.entities.values()];
  let msg = "";
  if (how === "roots") {
    S.layout.groups = S.layout.groups.filter((g) => g.kind !== "tree");
    const owner = treeOwners();
    const roots = ents.filter((e) => e.root && [...owner.values()].includes(e.id));
    roots.forEach((r) => newGroup({ name: short(r.label, 40), kind: "tree", anchor: r.id }));
    const shared = [...owner.values()].filter((v) => v === null).length;
    msg = roots.length ? `${roots.length} bubble(s), one per search` + (shared ? ` · ${shared} shared nodes stay outside, between them` : "")
      : "No results to group yet";
  } else if (how === "platform") {
    S.layout.groups = S.layout.groups.filter((g) => g.kind !== "accounts");
    const users = ents.filter((e) => e.type === "username" && accountsOf(e.id).length >= 3);
    users.forEach((u) => newGroup({ name: `Accounts of ${short(u.label, 30)}`, kind: "accounts", anchor: u.id }));
    msg = users.length ? `${users.length} account bubble(s)` : "No username has 3 or more accounts of its own";
  } else if (how === "alias") {
    S.layout.groups = S.layout.groups.filter((g) => g.kind !== "alias");
    const fams = aliasFamilies();
    fams.forEach(aliasGroup);
    msg = fams.length ? `${fams.length} alias family(ies): ${fams.map((f) => `“${f.root}”`).join(", ")}`
      : "There are no similar aliases in the case";
  } else if (how === "collapseBig") {
    const big = (list) => list.filter((e) => !S.layout.collapsed.includes(e.id) && foundBy(e.id, true).length >= 8);
    let pick = big(ents.filter((e) => !e.root));
    if (!pick.length) pick = big(ents.filter((e) => e.root));
    S.layout.collapsed.push(...pick.map((e) => e.id));
    msg = pick.length ? `${pick.length} node(s) folded (marked with ⊕): select them and press “Unfold results”`
      : "No nodes with 8 or more results of their own";
  } else if (how === "collapseGroups") {
    S.layout.groups.forEach((g) => (g.collapsed = true));
    msg = S.layout.groups.length ? "Bubbles folded" : "No bubbles: create one first";
  } else if (how === "expand") {
    S.layout.collapsed = [];
    S.layout.groups.forEach((g) => (g.collapsed = false));
    msg = "Everything unfolded";
  } else if (how === "ungroup") {
    S.layout.groups = [];
    msg = "Bubbles removed";
  }
  layoutChanged(msg);
});

$("#cleanSel").addEventListener("change", (ev) => {
  const how = ev.target.value;
  ev.target.value = "";
  if (!how) return;
  const deg = degreeMap();
  const all = [...S.entities.values()].filter((e) => !e.root);
  const notConfirmed = (e) => e.attrs?._verdict !== "confirmed";
  const pick = {
    low: (e) => e.attrs?.["Confidence level"] === "Low" && notConfirmed(e),
    discarded: (e) => e.attrs?._verdict === "discarded",
    orphans: (e) => !deg[e.id] && notConfirmed(e),
    unreviewed: (e) => e.type === "account" && !e.attrs?._verdict,
  }[how];
  deleteMany(all.filter(pick).map((e) => e.id));
});

// ---------------------------------------------------------------- pivot dialog
let pivotTarget = null;
function openPivot(eid) {
  const ent = S.entities.get(eid);
  if (!ent || !typeInfo(ent.type).input) return toast("This node type can't be investigated directly");
  pivotTarget = eid;
  const mods = Object.values(S.modules).filter((m) => m.inputs.includes(ent.type));
  $("#pivotTitle").textContent = `Investigate ${typeInfo(ent.type).label.toLowerCase()}: ${short(ent.label, 50)}`;
  const row = (m) => {
    const missing = m.keys.filter(() => !m.ready);
    return `<label><input type="checkbox" value="${esc(m.name)}" ${!m.ready ? "disabled" : m.deep ? "" : "checked"}>
      <span><b>${esc(m.title)}</b>${missing.length ? ` <span class="st-skipped small">(key missing in Settings)</span>` : ""}</span>
      <small>${esc(m.description)}</small></label>`;
  };
  const deep = mods.filter((m) => m.deep);
  $("#pivotModules").innerHTML = mods.filter((m) => !m.deep).map(row).join("") + (deep.length
    ? `<div class="pivot-deep muted small">Deep (check them only if the normal search found little: they can add many results)</div>${deep.map(row).join("")}` : "");
  $("#pivotDlg").showModal();
}
$("#pivotRunBtn").addEventListener("click", async (ev) => {
  ev.preventDefault();
  const modules = [...$("#pivotModules").querySelectorAll("input:checked")].map((i) => i.value);
  $("#pivotDlg").close();
  if (!modules.length || !pivotTarget) return;
  try { await startScan(pivotTarget, modules, Number($("#pivotDepth").value)); } catch (e) { toast(e.message, true); }
});

// ---------------------------------------------------------------- tabs, list and notes
document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => {
  S.tab = b.dataset.tab;
  document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x === b));
  for (const v of ["graph", "list", "map", "timeline", "notes"]) $(`#${v}View`).classList.toggle("hidden", S.tab !== v);
  if (S.tab === "graph") cy.resize();
  refreshView();
}));

// ---------------------------------------------------------------- map
let map = null, mapLayer = null, mapFitted = false;
const visibleEnt = (e) => !(S.hideLow && (e.attrs?.["Confidence level"] === "Low" || e.attrs?._verdict === "discarded"));

function neighbours(id) {
  const out = [];
  for (const e of S.edges) {
    const o = e.src === id ? e.dst : e.dst === id ? e.src : null;
    if (o && S.entities.has(o) && !out.some((x) => x[0].id === o)) out.push([S.entities.get(o), e.label]);
  }
  return out;
}

function renderMap() {
  if (typeof L === "undefined") return;
  if (!map) {
    map = L.map("map", { worldCopyJump: true, zoomControl: true }).setView([20, 0], 2);
    L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
      maxZoom: 19, className: "dark-tiles",
      attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>',
    }).addTo(map);
    mapLayer = L.featureGroup().addTo(map);
    map.on("popupopen", (e) => e.popup.getElement().addEventListener("click", (ev) => {
      const id = ev.target.closest("[data-goto]")?.dataset.goto;
      if (id) select(id);
    }));
  }
  map.invalidateSize();
  mapLayer.clearLayers();
  let n = 0;
  for (const ent of S.entities.values()) {
    const lat = Number(ent.attrs?._lat), lon = Number(ent.attrs?._lon);
    if (!Number.isFinite(lat) || !Number.isFinite(lon) || ent.attrs._lat == null || !visibleEnt(ent)) continue;
    const near = neighbours(ent.id).filter(([o]) => visibleEnt(o));
    const color = typeInfo(ent.type).color;
    const pop = `<div class="map-pop"><b data-goto="${esc(ent.id)}">${esc(ent.label)}</b>
      <div class="muted small">${esc(typeInfo(ent.type).label)} · ${lat.toFixed(4)}, ${lon.toFixed(4)}</div>
      ${near.length ? `<ul>${near.slice(0, 40).map(([o, rel]) => `<li data-goto="${esc(o.id)}">${esc(short(o.label, 40))} <span class="muted small">${esc(rel)}</span></li>`).join("")}</ul>` : ""}</div>`;
    L.circleMarker([lat, lon], { radius: 7 + Math.min(near.length, 8), color: "#7aa2f7", fillColor: color, fillOpacity: 0.7, weight: 2 })
      .bindPopup(pop).bindTooltip(ent.label).on("click", () => select(ent.id)).addTo(mapLayer);
    n++;
  }
  $("#mapEmpty").classList.toggle("hidden", n > 0);
  if (n && !mapFitted) { map.fitBounds(mapLayer.getBounds().pad(0.3), { maxZoom: 6 }); mapFitted = true; }
}

// ---------------------------------------------------------------- timeline
const DATE_KEY = /^(Registered|Created|Expires|Date.*|First .*|Last .*|Member since|Wayback: .*)$/i;

function parseDate(v) {
  if (typeof v === "number") { const d = new Date(v > 1e11 ? v : v * 1000); return { d, txt: d.toISOString().slice(0, 10) }; }
  if (typeof v !== "string") return null;
  const s = v.trim();
  let m;
  if ((m = s.match(/^(\d{4})$/))) return { d: new Date(Date.UTC(+m[1], 0, 1)), txt: m[1] };
  if ((m = s.match(/^(\d{4})[-:](\d{2})(?:[-:](\d{2}))?/))) return { d: new Date(Date.UTC(+m[1], +m[2] - 1, +(m[3] || 1))), txt: m[3] ? `${m[1]}-${m[2]}-${m[3]}` : `${m[1]}-${m[2]}` };
  if ((m = s.match(/^(\d{4})(\d{2})(\d{2})\d{0,6}$/))) return { d: new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])), txt: `${m[1]}-${m[2]}-${m[3]}` };
  if ((m = s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})/))) return { d: new Date(Date.UTC(+m[3], +m[2] - 1, +m[1])), txt: `${m[3]}-${m[2].padStart(2, "0")}-${m[1].padStart(2, "0")}` };
  const t = Date.parse(s);
  if (Number.isNaN(t)) return null;
  const d = new Date(t);
  return { d, txt: d.toISOString().slice(0, 10) };
}

function timelineEvents() {
  const evs = [];
  const now = Date.now();
  for (const ent of S.entities.values()) {
    if (!visibleEnt(ent)) continue;
    for (const [k, v] of Object.entries(ent.attrs || {})) {
      if (!DATE_KEY.test(k)) continue;
      const p = parseDate(v);
      if (!p || Number.isNaN(p.d.getTime())) continue;
      const y = p.d.getUTCFullYear();
      if (y < 1985 || p.d.getTime() > now + 20 * 365 * 864e5) continue;
      evs.push({ ...p, key: k, ent });
    }
  }
  return evs.sort((a, b) => a.d - b.d);
}

function renderTimeline() {
  const evs = timelineEvents();
  if (!evs.length) {
    $("#timeline").innerHTML = `
      <div class="empty">
        <div class="empty-box">
          <h3>Empty timeline</h3>
          <p class="muted">There are no dates in this case yet (account creation, domains, breaches, activity…).</p>
          <p class="muted small">Investigate a username, email or domain to automatically extract registration dates, commits, certificates, Wayback captures and breaches.</p>
          <div class="empty-actions">
            <button type="button" class="ghost small" data-empty-act="focus-search">Go to new search</button>
          </div>
        </div>
      </div>`;
    return;
  }
  let year = null;
  const now = Date.now();
  $("#timeline").innerHTML = evs.map((e) => {
    const y = e.d.getUTCFullYear();
    const head = y !== year ? `<div class="tl-year">${y}</div>` : "";
    year = y;
    const future = e.d.getTime() > now ? ` <span class="muted">(future)</span>` : "";
    return `${head}<div class="tl-item" data-goto="${esc(e.ent.id)}">
      <div class="tl-date">${esc(e.txt)}</div><span class="dot" style="background:${typeInfo(e.ent.type).color}"></span>
      <div class="tl-what">${esc(e.key)}${future}: <b>${esc(e.ent.label)}</b> <span class="muted">${esc(typeInfo(e.ent.type).label)}</span></div></div>`;
  }).join("");
}
$("#timeline").addEventListener("click", (ev) => {
  const id = ev.target.closest("[data-goto]")?.dataset.goto;
  if (id) select(id);
});

function renderList() {
  const q = $("#listFilter").value.trim().toLowerCase();
  const degree = {};
  for (const e of S.edges) { degree[e.src] = (degree[e.src] || 0) + 1; degree[e.dst] = (degree[e.dst] || 0) + 1; }
  const rows = [...S.entities.values()]
    .filter((e) => !q || e.label.toLowerCase().includes(q) || e.value.toLowerCase().includes(q) || typeInfo(e.type).label.toLowerCase().includes(q))
    .sort((a, b) => a.type.localeCompare(b.type) || a.label.localeCompare(b.label));
  S.listRows = rows.map((e) => e.id);
  const allOn = rows.length && rows.every((e) => S.listSel.has(e.id));
  $("#entityTable").innerHTML = `<thead><tr><th><input type="checkbox" data-selall title="Select all visible rows"${allOn ? " checked" : ""}></th><th>Type</th><th>Entity</th><th>Connections</th><th>Sources</th></tr></thead><tbody>` +
    rows.map((e) => `<tr data-id="${esc(e.id)}"${e.attrs._verdict === "discarded" ? ' style="opacity:.45"' : ""}><td><input type="checkbox" data-sel="${esc(e.id)}"${S.listSel.has(e.id) ? " checked" : ""}></td><td>${badge(e.type)}</td><td>${e.attrs._verdict === "confirmed" ? '<span class="conf High">✔ Confirmed</span> ' : e.attrs._verdict === "discarded" ? '<span class="conf">Discarded</span> ' : ""}${esc(e.label)}${e.label !== e.value ? `<div class="muted small">${esc(short(e.value, 80))}</div>` : ""}</td>
      <td>${degree[e.id] || 0}</td><td class="muted small">${esc((e.attrs._fuentes || []).join(", "))}</td></tr>`).join("") + "</tbody>";
  updateListDelete();
}
const renderListSoon = debounce(renderList, 300);
$("#listFilter").addEventListener("input", renderListSoon);
function updateListDelete() {
  for (const id of [...S.listSel]) if (!S.entities.has(id)) S.listSel.delete(id);
  const n = S.listSel.size;
  $("#listDelete").disabled = !n;
  $("#listDelete").textContent = n ? `Delete checked (${n})` : "Delete checked";
}
$("#listDelete").addEventListener("click", () => deleteMany([...S.listSel]));
$("#entityTable").addEventListener("change", (ev) => {
  if (ev.target.matches("[data-selall]")) {
    for (const id of S.listRows || []) ev.target.checked ? S.listSel.add(id) : S.listSel.delete(id);
    document.querySelectorAll("#entityTable [data-sel]").forEach((c) => { c.checked = ev.target.checked; });
  } else if (ev.target.matches("[data-sel]")) {
    ev.target.checked ? S.listSel.add(ev.target.dataset.sel) : S.listSel.delete(ev.target.dataset.sel);
  }
  updateListDelete();
});
$("#entityTable").addEventListener("click", (ev) => {
  if (ev.target.matches("input[type=checkbox]")) return;
  const tr = ev.target.closest("tr[data-id]");
  if (tr) select(tr.dataset.id);
});

const saveNotes = debounce(() => {
  if (S.caseId) api(`/api/cases/${S.caseId}`, { method: "PATCH", body: { notes: $("#notesArea").value } }).catch(() => {});
}, 600);
$("#notesArea").addEventListener("input", saveNotes);

// ---------------------------------------------------------------- graph tools
$("#fitBtn").addEventListener("click", () => cy.fit(undefined, 40));
$("#layoutBtn").addEventListener("click", () => runLayout(true, true));
$("#pngBtn").addEventListener("click", () => {
  if (!cy.nodes().length) return;
  const a = document.createElement("a");
  a.href = cy.png({ full: true, scale: 2, bg: "#1a1b26" });
  a.download = "osint-graph.png";
  a.click();
});
$("#exportBtn").addEventListener("click", () => { if (S.caseId) window.location = `/api/cases/${S.caseId}/export`; });

// ---------------------------------------------------------------- report
const REPORT_SECTIONS = [
  ["person", "People"], ["email", "Emails"], ["phone", "Phones"], ["rut", "RUT"], ["plate", "License plates"],
  ["username", "Usernames"], ["organization", "Organizations and companies"], ["location", "Locations"],
  ["domain", "Domains"], ["ip", "IP addresses"], ["url", "Websites and documents"], ["crypto", "Cryptocurrencies"],
  ["hash", "Hashes"], ["breach", "Breaches"], ["image", "Images"], ["asn", "Networks (ASN)"],
];

function reportValue(v) {
  if (Array.isArray(v)) return v.map((x) => (Array.isArray(x) ? x.join(" · ") : typeof x === "object" ? JSON.stringify(x) : String(x))).join("; ");
  return typeof v === "object" && v !== null ? JSON.stringify(v) : String(v);
}

function reportAttrs(ent, max = 12) {
  const rows = Object.entries(ent.attrs || {})
    .filter(([k, v]) => !k.startsWith("_") && !ANALYSIS_KEYS.has(k) && v !== null && v !== "" && !(Array.isArray(v) && !v.length))
    .slice(0, max);
  return rows.length ? `<table class="kv">${rows.map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(short(reportValue(v), 400))}</td></tr>`).join("")}</table>` : "";
}

function reportOrigin(ent) {
  const e = S.edges.find((x) => x.dst === ent.id && S.entities.has(x.src));
  return e ? `${e.label} ← ${S.entities.get(e.src).label}` : ent.root ? "investigated" : "";
}

function buildReport() {
  const ents = [...S.entities.values()].filter((e) => e.attrs?._verdict !== "discarded" && visibleEnt(e));
  const discarded = [...S.entities.values()].filter((e) => e.attrs?._verdict === "discarded");
  const kase = S.cases.find((c) => c.id === S.caseId);
  const roots = ents.filter((e) => e.root);
  const accounts = ents.filter((e) => e.type === "account")
    .sort((a, b) => (b.attrs?._verdict === "confirmed") - (a.attrs?._verdict === "confirmed") || (b.attrs?.Confidence ?? -1) - (a.attrs?.Confidence ?? -1));
  const confirmed = accounts.filter((a) => a.attrs?._verdict === "confirmed");
  const byType = (t) => ents.filter((e) => e.type === t);
  const counts = REPORT_SECTIONS.map(([t, label]) => [label, byType(t).length]).filter(([, n]) => n);
  const ai = roots.map((r) => r.attrs?.["AI: summary"]).filter(Boolean);
  const sources = [...new Set(ents.flatMap((e) => e.attrs?._fuentes || []))].sort();
  const notes = $("#notesArea").value.trim();
  const img = cy.nodes().length ? cy.png({ full: true, scale: 1.6, bg: "#1a1b26", maxWidth: 2200, maxHeight: 2200 }) : "";
  const now = new Date();

  const highConf = accounts.filter((a) => a.attrs?.["Confidence level"] === "High" && a.attrs?._verdict !== "confirmed").length;
  const keyFacts = [
    confirmed.length && `${confirmed.length} account(s) confirmed by the analyst`,
    highConf && `${highConf} account(s)${confirmed.length ? " more" : ""} with high confidence`,
    byType("email").length && `${byType("email").length} email(s)`,
    byType("phone").length && `${byType("phone").length} phone(s)`,
    byType("rut").length && `${byType("rut").length} RUT`,
    byType("location").length && `${byType("location").length} location(s)`,
    byType("organization").length && `${byType("organization").length} related organization(s) or company(ies)`,
    byType("breach").length && `appears in ${byType("breach").length} data breach(es)`,
  ].filter(Boolean);

  const accRows = accounts.map((a) => {
    const at = a.attrs || {};
    const verdict = at._verdict === "confirmed" ? `<span class="ok">✔ Confirmed</span>` : at["Confidence level"] ? `${esc(at["Confidence level"])} (${esc(at.Confidence ?? "?")})` : "—";
    const url = safeUrl(a.value);
    return `<tr><td>${esc(at.Platform || "")}</td><td>${esc(at.Username || "")}</td>
      <td>${url ? `<a href="${esc(url)}">${esc(short(url, 60))}</a>` : esc(short(a.label, 60))}</td><td>${verdict}</td>
      <td class="small">${esc((at["Signals"] || []).slice(0, 2).join(" · "))}</td></tr>`;
  }).join("");

  const sections = REPORT_SECTIONS.filter(([t]) => t !== "account").map(([t, label]) => {
    const list = byType(t).filter((e) => !e.root || t === "person");
    if (!list.length) return "";
    return `<section><h2>${esc(label)} <span class="muted">(${list.length})</span></h2>
      ${list.slice(0, 80).map((e) => `<div class="item"><div class="item-h"><b>${esc(e.label)}</b>
        <span class="muted small">${esc(reportOrigin(e))}</span></div>${reportAttrs(e, t === "person" ? 30 : 10)}</div>`).join("")}
      ${list.length > 80 ? `<p class="muted">… and ${list.length - 80} more.</p>` : ""}</section>`;
  }).join("");

  const tl = timelineEvents().filter((e) => e.ent.attrs?._verdict !== "discarded");
  const tlRows = tl.slice(0, 200).map((e) => `<tr><td>${esc(e.txt)}</td><td>${esc(e.key)}</td><td>${esc(e.ent.label)}</td><td class="muted">${esc(typeInfo(e.ent.type).label)}</td></tr>`).join("");

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Report · ${esc(kase?.name || "Case")}</title>
<style>
  :root { --acc: #355e9e; }
  * { box-sizing: border-box; }
  body { font: 13px/1.45 "Segoe UI", system-ui, sans-serif; color: #1a1b26; margin: 0; background: #fff; }
  .page { max-width: 980px; margin: 0 auto; padding: 32px 40px; }
  header { border-bottom: 3px solid var(--acc); padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
  header h1 { margin: 0; font-size: 24px; } header .brand { color: var(--acc); font-weight: 800; letter-spacing: 2px; font-size: 12px; }
  h2 { font-size: 16px; color: var(--acc); border-bottom: 1px solid #dfe3ee; padding-bottom: 4px; margin: 26px 0 10px; break-after: avoid; }
  .muted { color: #565f89; } .small { font-size: 11px; } .ok { color: #2e7d4f; font-weight: 600; }
  .facts { display: flex; flex-wrap: wrap; gap: 6px; margin: 8px 0; padding: 0; list-style: none; }
  .facts li { background: #eef2fb; border: 1px solid #c8d6f0; border-radius: 12px; padding: 3px 10px; }
  table { border-collapse: collapse; width: 100%; } td, th { text-align: left; vertical-align: top; padding: 4px 6px; border-bottom: 1px solid #f0e8e0; }
  th { font-size: 11px; text-transform: uppercase; color: #565f89; } a { color: #3057a2; word-break: break-all; }
  table.kv td:first-child { width: 32%; color: #565f89; } table.kv { margin: 4px 0 0; font-size: 12px; }
  .item { padding: 8px 10px; border: 1px solid #dfe3ee; border-radius: 6px; margin-bottom: 8px; break-inside: avoid; }
  .item-h { display: flex; justify-content: space-between; gap: 10px; }
  .graph { width: 100%; border-radius: 6px; margin-top: 6px; }
  .ai { background: #f2f5fc; border-left: 3px solid var(--acc); padding: 8px 12px; white-space: pre-wrap; }
  .notes { white-space: pre-wrap; background: #fafafa; border: 1px solid #eee; padding: 10px; border-radius: 6px; }
  .toolbar { position: sticky; top: 0; background: #1a1b26; padding: 8px 40px; display: flex; gap: 8px; justify-content: flex-end; }
  .toolbar button { background: var(--acc); color: #fff; border: 0; padding: 7px 14px; border-radius: 6px; font-weight: 600; cursor: pointer; }
  .toolbar span { color: #a9b1d6; margin-right: auto; align-self: center; font-size: 12px; }
  @media print { .toolbar { display: none; } .page { padding: 0; } h2 { margin-top: 18px; } @page { margin: 16mm; } }
</style></head><body>
<div class="toolbar"><span>Review the report and save it as PDF from the print dialog.</span><button onclick="window.print()">Save as PDF / Print</button></div>
<div class="page">
<header><div><div class="brand">OSINT HUNTER · REPORT</div><h1>${esc(kase?.name || "Case")}</h1>
  <div class="muted">Investigated: ${roots.map((r) => `<b>${esc(r.label)}</b> (${esc(typeInfo(r.type).label)})`).join(", ") || "—"}</div></div>
  <div class="muted small" style="text-align:right">${esc(now.toLocaleDateString("en", { dateStyle: "long" }))}<br>${esc(now.toLocaleTimeString("en", { timeStyle: "short" }))}<br>${ents.length} entities</div></header>

<h2>Summary</h2>
${keyFacts.length ? `<ul class="facts">${keyFacts.map((f) => `<li>${esc(f)}</li>`).join("")}</ul>` : `<p class="muted">No findings yet.</p>`}
<p class="muted small">${counts.map(([l, n]) => `${esc(l)}: ${n}`).join(" · ")}</p>
${ai.length ? `<h2>AI summary</h2>${ai.map((x) => `<div class="ai">${esc(x)}</div>`).join("")}` : ""}
${notes ? `<h2>Analyst notes</h2><div class="notes">${esc(notes)}</div>` : ""}

${accounts.length ? `<h2>Accounts <span class="muted">(${accounts.length})</span></h2>
<table><thead><tr><th>Platform</th><th>Username</th><th>Link</th><th>Is it the person?</th><th>Signals</th></tr></thead><tbody>${accRows}</tbody></table>` : ""}

${sections}

${tlRows ? `<h2>Timeline</h2><table><thead><tr><th>Date</th><th>What</th><th>Entity</th><th>Type</th></tr></thead><tbody>${tlRows}</tbody></table>` : ""}

${img ? `<h2 style="break-before: page">Case graph</h2><img class="graph" src="${img}" alt="Graph">` : ""}

${discarded.length ? `<h2>Discarded by the analyst <span class="muted">(${discarded.length})</span></h2><p class="small muted">${discarded.map((d) => esc(d.label)).join(" · ")}</p>` : ""}
<h2>Sources checked</h2><p class="small muted">${sources.map(esc).join(" · ") || "—"}</p>
<p class="small muted">Report generated with OsintHunter from open sources. Each account's confidence is an automatic estimate; those marked “Confirmed” were verified by the analyst.</p>
</div></body></html>`;
}

$("#reportBtn").addEventListener("click", () => {
  if (!S.caseId || !S.entities.size) return toast("Investigate something first");
  const html = buildReport();
  const w = window.open("", "_blank");
  if (w) {
    w.document.open();
    w.document.write(html);
    w.document.close();
    return;
  }
  const name = (S.cases.find((c) => c.id === S.caseId)?.name || "case").replace(/[^\p{L}\p{N}]+/gu, "_").slice(0, 40);
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([html], { type: "text/html" }));
  a.download = `report_${name}.html`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  toast("Report downloaded: open it and press “Save as PDF / Print”");
});
$("#importBtn").addEventListener("click", () => $("#importFile").click());
$("#importFile").addEventListener("change", async (ev) => {
  const file = ev.target.files[0];
  ev.target.value = "";
  if (!file) return;
  const fd = new FormData();
  fd.append("file", file);
  try {
    const c = await api("/api/import", { method: "POST", body: fd });
    await loadCases(c.id);
    await openCase(c.id);
    toast("Case imported");
  } catch (e) { toast(e.message, true); }
});

// ---------------------------------------------------------------- settings
const BOOL_SETTINGS = [
  "sherlock_db", "include_nsfw", "use_wmn", "use_maigret", "use_tor", "use_curl_cffi",
  "enable_ocr", "enable_whisper", "enable_clip_photos", "enable_face_match",
  "enable_playwright", "playwright_profile", "alert_windows_toast",
];
const STR_SETTINGS = [
  "default_region", "ai_base_url", "ai_model", "http_proxy", "tor_proxy",
  "whisper_model", "alert_discord_webhook", "alert_telegram_token", "alert_telegram_chat_id",
];
const NUM_SETTINGS = ["username_timeout", "max_pivot_entities", "http_cache_ttl", "domain_rate_limit"];

async function openSettings() {
  const s = await api("/api/settings");
  const f = $("#settingsForm");
  for (const k of STR_SETTINGS) if (f[k]) f[k].value = s[k] ?? "";
  for (const k of NUM_SETTINGS) if (f[k]) f[k].value = s[k] ?? "";
  for (const k of BOOL_SETTINGS) if (f[k]) f[k].checked = !!s[k];
  syncAiPreset();
  $("#keysList").innerHTML = Object.entries(s.api_keys).map(([k, v]) => `
    <div class="key-row">
      <div class="lbl">${esc(v.label)} <small>${link(v.url, "Get key")}</small></div>
      <input type="password" data-key="${esc(k)}" placeholder="${v.set ? "Configured " + esc(v.masked) : "Not configured"}" autocomplete="off">
      ${v.set ? `<button type="button" class="ghost small danger" data-clear="${esc(k)}">Delete</button>` : "<span></span>"}
    </div>`).join("");
  $("#settingsDlg").showModal();
}
$("#settingsBtn").addEventListener("click", openSettings);

$("#shutdownBtn").addEventListener("click", async () => {
  if (!confirm("Shut down the app and stop the local model? Work already saved stays in your cases.")) return;
  try {
    await api("/api/system/shutdown", { method: "POST", body: {} });
  } catch (e) { /* the server dies mid-response; that is expected */ }
  const ov = document.createElement("div");
  ov.className = "dead-overlay";
  ov.innerHTML = '<div><div class="dead-icon">⏻</div><p>Server stopped. You can close this tab.</p></div>';
  document.body.appendChild(ov);
});
function syncAiPreset() {
  const f = $("#settingsForm");
  const cur = `${f.ai_base_url.value.trim()}|${f.ai_model.value.trim()}`;
  $("#aiPreset").value = [...$("#aiPreset").options].some((o) => o.value === cur) ? cur : "";
}
$("#aiPreset").addEventListener("change", (ev) => {
  if (!ev.target.value) return;
  const [base, model] = ev.target.value.split("|");
  const f = $("#settingsForm");
  f.ai_base_url.value = base;
  f.ai_model.value = model;
});
$("#settingsForm").ai_base_url.addEventListener("input", syncAiPreset);
$("#settingsForm").ai_model.addEventListener("input", syncAiPreset);
$("#keysList").addEventListener("click", (ev) => {
  const k = ev.target.closest("[data-clear]")?.dataset.clear;
  if (!k) return;
  const input = $(`#keysList input[data-key="${k}"]`);
  input.dataset.clearIt = "1";
  input.placeholder = "Will be deleted on save";
  ev.target.remove();
});
$("#saveSettingsBtn").addEventListener("click", async (ev) => {
  ev.preventDefault();
  const btn = $("#saveSettingsBtn");
  btn.disabled = true;
  const f = $("#settingsForm");
  const api_keys = {};
  f.querySelectorAll("input[data-key]").forEach((i) => {
    if (i.value.trim()) api_keys[i.dataset.key] = i.value.trim();
    else if (i.dataset.clearIt) api_keys[i.dataset.key] = "";
  });
  try {
    const payload = { api_keys };
    for (const k of STR_SETTINGS) if (f[k]) payload[k] = k === "default_region" ? f[k].value.trim().toUpperCase() : f[k].value.trim();
    for (const k of NUM_SETTINGS) if (f[k] && f[k].value !== "") payload[k] = Number(f[k].value);
    for (const k of BOOL_SETTINGS) if (f[k]) payload[k] = !!f[k].checked;
    await api("/api/settings", { method: "PUT", body: payload });
    await loadMeta();
    window.OSINT?.refreshLeds?.();
    $("#settingsDlg").close();
    toast("Settings saved", { type: "ok" });
  } catch (e) {
    toast(e.message, true);
  } finally {
    btn.disabled = false;
  }
});

// ---------------------------------------------------------------- command palette (Ctrl+K) and shortcuts (?)
let cmdItems = [];
let cmdIndex = 0;

function switchTab(tabName) {
  S.tab = tabName;
  if (window.OSINT?.switchView) {
    window.OSINT.switchView(tabName);
    return;
  }
  const btn = document.querySelector(`.tab[data-tab="${tabName}"]`);
  if (btn) btn.click();
}

function buildCommandItems(query) {
  const q = query.trim().toLowerCase();
  const items = [];

  if (query.trim().length >= 2) {
    const val = query.trim();
    items.push({
      label: `Investigate “${short(val, 42)}”`,
      cat: "Search",
      icon: "🔎",
      run: () => {
        $("#searchInput").value = val;
        $("#searchForm").requestSubmit();
      },
    });
  }

  // Nodes of the current case
  const matchingNodes = [...S.entities.values()]
    .filter((e) => !q || e.label.toLowerCase().includes(q) || e.value.toLowerCase().includes(q) || typeInfo(e.type).label.toLowerCase().includes(q))
    .slice(0, q ? 12 : 5);
  for (const e of matchingNodes) {
    items.push({
      label: `Go to node: ${e.label}`,
      cat: typeInfo(e.type).label,
      badgeType: e.type,
      run: () => {
        if (S.tab !== "graph") switchTab("graph");
        select(e.id, true);
      },
    });
  }

  // Static commands
  const staticCmds = [
    { label: "View: Graph", cat: "View", kbd: "1", run: () => switchTab("graph") },
    { label: "View: Data / Entities", cat: "View", kbd: "2", run: () => switchTab("list") },
    { label: "View: Map & Timeline", cat: "View", kbd: "3", run: () => switchTab("map") },
    { label: "View: Global Search & Images", cat: "View", kbd: "4", run: () => switchTab("global") },
    { label: "View: Forensics Lab & GEOINT", cat: "View", kbd: "5", run: () => switchTab("lab") },
    { label: "View: Copilot & AI Chat", cat: "View", kbd: "6", run: () => switchTab("ai") },
    { label: "Lab: Image Forensics (ELA / Clone)", cat: "Lab", run: () => { switchTab("lab"); window.OSINT?.renderLab?.("img"); } },
    { label: "Lab: Proof-Chain Dossier", cat: "Lab", run: () => { switchTab("lab"); window.OSINT?.renderLab?.("dossier"); } },
    { label: "Lab: Decode IDs / Timestamps / UUIDv1", cat: "Lab", run: () => { switchTab("lab"); window.OSINT?.renderLab?.("ids"); } },
    { label: "Lab: GEOINT (OSM / SunCalc / Weather)", cat: "Lab", run: () => { switchTab("lab"); window.OSINT?.renderLab?.("geoint"); } },
    { label: "Lab: Documents (PDF / Diff / Stylometry)", cat: "Lab", run: () => { switchTab("lab"); window.OSINT?.renderLab?.("doc"); } },
    { label: "Lab: ACH Matrix & FININT Flows", cat: "Lab", run: () => { switchTab("lab"); window.OSINT?.renderLab?.("intel"); } },
    { label: "Lab: Watch, Encrypted Vault & OPSEC Rules", cat: "Lab", run: () => { switchTab("lab"); window.OSINT?.renderLab?.("opsec"); } },
    { label: "Compare two accounts side by side", cat: "Analysis", run: () => switchTab("compare") },
    { label: "Case notes", cat: "Case", run: () => switchTab("notes") },
    { label: "New case", cat: "Case", run: () => $("#newCaseBtn").click() },
    { label: "Import JSON case", cat: "Case", run: () => $("#importBtn").click() },
    { label: "Export case (JSON)", cat: "Export", run: () => $("#exportBtn").click() },
    { label: "Generate report (HTML / PDF)", cat: "Export", run: () => $("#reportBtn").click() },
    { label: "Download graph screenshot (PNG)", cat: "Export", run: () => $("#pngBtn").click() },
    { label: "Verify accounts with AI", cat: "Analysis", run: () => $("#aiBtn").click() },
    { label: "Fit graph", cat: "Graph", kbd: "F", run: () => $("#fitBtn").click() },
    { label: "Re-layout graph", cat: "Graph", run: () => $("#layoutBtn").click() },
    { label: "Settings & API keys", cat: "Settings", run: () => openSettings() },
    { label: "Keyboard shortcuts", cat: "Help", kbd: "?", run: () => $("#shortcutsDlg").showModal() },
  ];
  if (S.jobs.size) {
    staticCmds.unshift({ label: "Cancel active scan", cat: "Scan", run: () => cancelActiveJobs() });
  }
  for (const c of staticCmds) {
    const trLabel = c.label.toLowerCase();
    const trCat = c.cat.toLowerCase();
    if (!q || c.label.toLowerCase().includes(q) || trLabel.includes(q) || c.cat.toLowerCase().includes(q) || trCat.includes(q)) {
      items.push(c);
    }
  }
  return items;
}

function renderCommandList() {
  const listEl = $("#cmdList");
  if (!listEl) return;
  cmdItems = buildCommandItems($("#cmdInput").value);
  if (cmdIndex >= cmdItems.length) cmdIndex = Math.max(0, cmdItems.length - 1);
  if (!cmdItems.length) {
    listEl.innerHTML = `<div class="muted small" style="padding:10px">No matching commands.</div>`;
    return;
  }
  listEl.innerHTML = cmdItems.map((it, i) => `
    <div class="cmd-item ${i === cmdIndex ? "active" : ""}" data-cmd-idx="${i}">
      <div class="cmd-item-left">
        ${it.badgeType ? badge(it.badgeType) : `<span>${it.icon || "▸"}</span>`}
        <span>${esc(it.label)}</span>
      </div>
      <div style="display:flex;align-items:center;gap:6px">
        <span class="cmd-item-cat">${esc(it.cat)}</span>
        ${it.kbd ? `<kbd class="kbd">${esc(it.kbd)}</kbd>` : ""}
      </div>
    </div>`).join("");
  const activeEl = listEl.querySelector(".cmd-item.active");
  if (activeEl) activeEl.scrollIntoView({ block: "nearest" });
}

function openCommandPalette() {
  const dlg = $("#cmdDlg");
  if (!dlg) return;
  if (dlg.open) { dlg.close(); return; }
  $("#cmdInput").value = "";
  cmdIndex = 0;
  renderCommandList();
  dlg.showModal();
  $("#cmdInput").focus();
}

$("#cmdBtn")?.addEventListener("click", openCommandPalette);
$("#helpBtn")?.addEventListener("click", () => $("#shortcutsDlg")?.showModal());
$("#cmdInput")?.addEventListener("input", () => { cmdIndex = 0; renderCommandList(); });
$("#cmdInput")?.addEventListener("keydown", (ev) => {
  if (ev.key === "ArrowDown") {
    ev.preventDefault();
    if (cmdItems.length) { cmdIndex = (cmdIndex + 1) % cmdItems.length; renderCommandList(); }
  } else if (ev.key === "ArrowUp") {
    ev.preventDefault();
    if (cmdItems.length) { cmdIndex = (cmdIndex - 1 + cmdItems.length) % cmdItems.length; renderCommandList(); }
  } else if (ev.key === "Enter") {
    ev.preventDefault();
    const picked = cmdItems[cmdIndex];
    if (picked) {
      $("#cmdDlg").close();
      picked.run();
    }
  }
});
$("#cmdList")?.addEventListener("click", (ev) => {
  const row = ev.target.closest("[data-cmd-idx]");
  if (!row) return;
  const picked = cmdItems[Number(row.dataset.cmdIdx)];
  if (picked) {
    $("#cmdDlg").close();
    picked.run();
  }
});
$("#cmdDlg")?.addEventListener("click", (ev) => {
  if (ev.target === $("#cmdDlg")) $("#cmdDlg").close();
});
$("#shortcutsDlg")?.addEventListener("click", (ev) => {
  if (ev.target === $("#shortcutsDlg")) $("#shortcutsDlg").close();
});

document.addEventListener("keydown", (ev) => {
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
    ev.preventDefault();
    openCommandPalette();
    return;
  }
  const inField = ev.target.closest("input, textarea, select, [contenteditable]");
  const inDialog = ev.target.closest("dialog") || document.querySelector("dialog[open]");
  if (inField || inDialog || ev.ctrlKey || ev.metaKey || ev.altKey) return;
  if (ev.key === "?") {
    ev.preventDefault();
    $("#shortcutsDlg")?.showModal();
  } else if (ev.key === "/") {
    ev.preventDefault();
    $("#searchInput")?.focus();
  } else if (ev.key.toLowerCase() === "f" && S.tab === "graph" && cy) {
    ev.preventDefault();
    cy.fit(undefined, 40);
  } else if (["1", "2", "3", "4", "5", "6"].includes(ev.key)) {
    const tabs = ["graph", "list", "map", "global", "lab", "ai"];
    switchTab(tabs[Number(ev.key) - 1]);
  } else if (ev.key === "Escape" && S.tab === "graph" && cy) {
    select(null);
    updateSelBar();
  }
});

let fovLayer = null;
function drawFovCone(lat, lon, bearingDeg, fovDeg, distM) {
  if (window.OSINT?.switchView) window.OSINT.switchView("map");
  renderMap();
  if (!map || typeof L === "undefined") return;
  $("#mapEmpty")?.classList.add("hidden");
  if (!fovLayer) fovLayer = L.featureGroup().addTo(map);
  fovLayer.clearLayers();
  const pts = [[lat, lon]];
  const R = 6371000;
  const lat1 = (lat * Math.PI) / 180;
  const lon1 = (lon * Math.PI) / 180;
  const half = fovDeg / 2;
  const steps = 20;
  for (let i = 0; i <= steps; i++) {
    const brng = ((bearingDeg - half + (fovDeg * i) / steps) * Math.PI) / 180;
    const dr = distM / R;
    const lat2 = Math.asin(Math.sin(lat1) * Math.cos(dr) + Math.cos(lat1) * Math.sin(dr) * Math.cos(brng));
    const lon2 = lon1 + Math.atan2(Math.sin(brng) * Math.sin(dr) * Math.cos(lat1), Math.cos(dr) - Math.sin(lat1) * Math.sin(lat2));
    pts.push([(lat2 * 180) / Math.PI, (lon2 * 180) / Math.PI]);
  }
  pts.push([lat, lon]);
  const poly = L.polygon(pts, { color: "#7aa2f7", weight: 2.5, fillColor: "#7aa2f7", fillOpacity: 0.28 }).addTo(fovLayer);
  L.circleMarker([lat, lon], { radius: 7, color: "#fff", weight: 2, fillColor: "#7aa2f7", fillOpacity: 1 })
    .bindPopup(`<b>Camera FOV</b><br>Bearing ${bearingDeg}° · Aperture ${fovDeg}° · ${distM} m`)
    .addTo(fovLayer)
    .openPopup();
  setTimeout(() => {
    $("#mapEmpty")?.classList.add("hidden");
    map.invalidateSize();
    map.fitBounds(poly.getBounds().pad(0.35), { maxZoom: 15 });
  }, 160);
}
function resizeCanvas(view) {
  S.tab = view;
  setTimeout(() => {
    if (view === "graph" && cy) {
      cy.resize();
    } else if (view === "map") {
      renderMap();
      if (map) map.invalidateSize();
    } else if (view === "timeline") {
      renderTimeline();
    } else if (view === "list") {
      renderList();
    }
  }, 40);
}
window.OSINT = Object.assign(window.OSINT || {}, { drawFovCone, resizeCanvas, openCase, startScan });

// ---------------------------------------------------------------- startup
async function loadMeta() {
  S.meta = await api("/api/meta");
  S.types = S.meta.entity_types;
  S.modules = Object.fromEntries(S.meta.modules.map((m) => [m.name, m]));
}

(async function init() {
  initGraph();
  await loadMeta();
  fillTypeSelect(null);
  await loadCases();
  const last = Number(localStorage.getItem("osint-case"));
  const target = S.cases.find((c) => c.id === last) ? last : S.cases[0]?.id;
  await openCase(target ?? null);
  $("#searchInput").focus();
})().catch((e) => toast("Could not start: " + e.message, true));
