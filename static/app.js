/* TraceSure web UI — plain JavaScript, no build step. */
const $ = (s, el = document) => el.querySelector(s);
const esc = (s) => String(s ?? "—").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const api = async (url, opt = {}) => {
  const r = await fetch(url, opt);
  if (r.status === 401 && !url.startsWith("/api/login")) { ME = null; renderLogin(); throw new Error("Please sign in"); }
  if (!r.ok) {
    let msg = await r.text();
    try { msg = JSON.parse(msg).detail || msg; } catch (e) {}
    throw new Error(r.status === 403 ? `Not allowed: ${msg}` : msg);
  }
  return r.headers.get("content-type")?.includes("json") ? r.json() : r;
};
const post = (url, body) => api(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });

let ME = null;
let LANG = "en";
try { LANG = localStorage.getItem("ts_lang") || "en"; } catch (e) {}
const I18N = {
  en: {
    tagline: "AI proposes · rules verify · a human decides", verifyReport: "Verify a report", overview: "📋 Overview", findings: "Findings", ledger: "Evidence ledger",
    lineage: "Lineage", timeline: "Custody timeline", documents: "Documents", audit: "Audit log", ai: "AI analysis", chronos: "⏱ Chronos · test a statement", files: "Evidence files", docs: "Documents", critical: "Critical",
    major: "Major", minor: "Minor", completeness: "Completeness", time: "Processing time", report: "Verification report", seal: "Create Court-Ready Seal",
    explain: "Explanation", fix: "What to do", sources: "Sources compared", accept: "Accept", fixed: "Mark fixed", dismiss: "Dismiss",
    reopen: "Reopen", aiExplain: "Explain with local AI", confirm: "Confirm link", reject: "Reject link", draft: "§63 draft",
    disclaimer: "TraceSure checks that records are consistent. It does not declare evidence authentic, tampered or admissible.",
  },
  hi: {
    tagline: "AI सुझाव देता है · नियम जाँचते हैं · निर्णय मनुष्य लेता है", verifyReport: "रिपोर्ट सत्यापित करें", overview: "📋 सारांश", findings: "निष्कर्ष",
    ledger: "साक्ष्य सूची", ai: "AI विश्लेषण", chronos: "⏱ क्रोनोस · बयान जाँचें", lineage: "वंशावली", timeline: "हिरासत समयरेखा", documents: "दस्तावेज़", audit: "ऑडिट लॉग", files: "साक्ष्य फ़ाइलें", docs: "दस्तावेज़",
    critical: "गंभीर", major: "मुख्य", minor: "मामूली", completeness: "पूर्णता", time: "प्रसंस्करण समय", report: "सत्यापन रिपोर्ट", seal: "कोर्ट-रेडी सील बनाएँ",
    explain: "व्याख्या", fix: "क्या करें", sources: "तुलना किए गए स्रोत", accept: "स्वीकार", fixed: "सुधारा गया", dismiss: "अस्वीकार",
    reopen: "फिर खोलें", aiExplain: "स्थानीय AI से समझाएँ", confirm: "लिंक की पुष्टि", reject: "लिंक अस्वीकार", draft: "§63 मसौदा",
    disclaimer: "TraceSure केवल रिकॉर्ड की संगति जाँचता है। यह साक्ष्य को प्रामाणिक, छेड़छाड़युक्त या स्वीकार्य घोषित नहीं करता।",
  },
};
const t = (k) => I18N[LANG][k] || I18N.en[k] || k;
const SEV_HI = { Critical: "गंभीर", Major: "मुख्य", Minor: "मामूली" };
const sevLabel = (s) => (LANG === "hi" ? SEV_HI[s] : s);
const fx = (d, k) => (LANG === "hi" && d[k + "_hi"]) || d[k];

function toggleLang() {
  LANG = LANG === "en" ? "hi" : "en";
  try { localStorage.setItem("ts_lang", LANG); } catch (e) {}
  applyI18n();
  route();
}
function applyI18n() {
  document.querySelectorAll("[data-i18n]").forEach((el) => (el.textContent = t(el.dataset.i18n)));
  $("#langBtn").textContent = LANG === "en" ? "हिं" : "EN";
  document.documentElement.lang = LANG;
}
function toast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => (el.hidden = true), 3500);
}

/* ------------------------------------------------------------------ state */
let S = { cid: null, data: null, tab: "findings", sel: null, ai: {} };

async function refreshCases(select) {
  const cases = await api("/api/cases");
  const sel = $("#caseSelect");
  sel.innerHTML = `<option value="">— cases —</option>` + cases.map((c) => `<option value="${c.id}">${esc(c.name)} · ${c.created.slice(0, 16).replace("T", " ")}</option>`).join("");
  if (select) sel.value = select;
  sel.onchange = () => sel.value && (location.hash = `#case/${sel.value}`);
  return cases;
}

let NAV_DEPTH = 0;
function goBack() {
  if (NAV_DEPTH > 0) { NAV_DEPTH -= 2; history.back(); } else location.hash = "#home";
}
async function route() {
  const h = location.hash || "#home";
  const atHome = h.startsWith("#home");
  for (const id of ["#backBtn", "#homeBtn"]) { const b = $(id); if (b) b.hidden = atHome; }
  if (!ME) {
    try { ME = await api("/api/me"); } catch (e) { return; }
    showUser();
    refreshCases().catch(() => {});
  }
  if (h.startsWith("#security")) return renderSecurity();
  if (h.startsWith("#case/")) {
    const [path, qs] = h.split("?");
    const cid = path.split("/")[1];
    const q = new URLSearchParams(qs || "");
    if (S.cid !== cid || !S.data) {
      S = { cid, data: null, tab: "overview", sel: null, ai: {}, aiOut: null };
      $("#app").innerHTML = `<div class="panel">Loading…</div>`;
      S.data = await api(`/api/cases/${cid}`);
    }
    // deep links: #case/<id>?tab=lineage&rule=H2&lang=hi
    if (q.get("tab")) S.tab = q.get("tab");
    if (q.get("rule")) S.sel = (S.data.findings.find((f) => f.rule === q.get("rule")) || {}).id || S.sel;
    if (q.get("lang") && q.get("lang") !== LANG) { LANG = q.get("lang"); applyI18n(); }
    $("#caseSelect").value = cid;
    renderCase();
  } else if (h.startsWith("#verify")) renderVerify();
  else renderHome();
}
window.addEventListener("hashchange", () => { NAV_DEPTH++; route(); });

/* ------------------------------------------------------------------- home */
async function renderHome() {
  document.getElementById("chatDock")?.remove();
  const st = await api("/api/status").catch(() => ({ ai: {} }));
  const ai = st.ai || {};
  $("#app").innerHTML = `
  <section class="hero">
    <h1>TraceSure</h1>
    <p>Checks a digital evidence package before it goes to court: every file, hash, inventory entry and BSA §63 certificate must describe the same evidence. Conflicts are shown side by side with their source, explained in English or Hindi, with a concrete fix.</p>
    <div class="row">
      <button class="gold" id="demoBtn">▶ Run the demo case (8 planted errors)</button>
      <button class="gold" id="demo2Btn">⏱ Run the Chronos demo (4 devices, wrong clocks)</button>
      <button class="gold" id="demo3Btn">🧩 Run the deleted-data demo (fragmented disk image)</button>
      <button class="gold" id="demo4Btn">✂ Run the edited-footage demo (6 s cut from the DVR)</button>
    </div>
  </section>
  <div class="grid3">
    <div class="panel"><h3>FORENSIC-X</h3>
      <p class="muted">Digital Evidence Acquisition &amp; Recovery: forensic disk imaging, SHA-256 verification, partition and filesystem analysis, deleted-file recovery.</p>
      <button onclick="window.open('http://127.0.0.1:8100/', '_blank')">Open FORENSIC-X</button>
      <p class="note">Separate module. Start it with forensic-x\\run.ps1.</p>
    </div>
    <div class="panel"><h3>Upload an evidence package</h3>
      <div class="drop">
        <p class="muted">Pick a whole folder, or individual files, or both: evidence (video/audio), documents (certificates as PDF or scans, hash reports, inventories), call records (CDR) and bank statements (CSV/XLSX).</p>
        <input type="text" id="caseName" placeholder="Case name" value="Uploaded case" style="width:100%;margin-bottom:8px">
        <div><b>Folder:</b> <input type="file" id="folder" webkitdirectory multiple></div>
        <div style="margin-top:6px"><b>Files:</b> <input type="file" id="pickFiles" multiple
          accept=".xlsx,.xls,.csv,.pdf,.docx,.txt,.png,.jpg,.jpeg,.tif,.tiff,.mp4,.dav,.mkv,.avi,.mov,.3gp,.h264,.ts,.wav,.mp3,.m4a,.amr,.img,.dd,.raw,.e01,.001,.bin"></div><br>
        <button id="upBtn">Analyse package</button>
      </div>
    </div>
    <div class="panel"><h3>Local AI status</h3>
      <p>OCR: <b>${esc(ai.ocr)}</b></p>
      <p>Ollama: ${ai.ollama ? `<span class="chip ok">running</span> ${esc((ai.models || []).join(", "))}` : `<span class="chip bad">not running</span>`}</p>
      <p>Explanation model: <b>${esc(ai.llm || "templates only")}</b></p>
      <p>Vision model for certificates: <b>${esc(ai.vlm || "not configured (OCR used)")}</b></p>
      <p class="note">Everything runs on this computer. No evidence leaves the machine.</p>
    </div>
    <div class="panel"><h3>How it decides</h3>
      <p><span class="chip ok">Tier 1 · Verified</span> exact hash match, same algorithm</p>
      <p><span class="chip">Tier 2 · Documented</span> named in a record or conversion log</p>
      <p><span class="chip sug">Tier 3 · Suggested</span> AI content match, needs a human</p>
      <p class="note">${t("disclaimer")}</p>
    </div>
  </div>`;
  $("#demoBtn").onclick = async (e) => {
    e.target.disabled = true;
    e.target.innerHTML = `<span class="spinner"></span> Analysing demo package…`;
    try {
      const r = await post("/api/cases/demo");
      await refreshCases(r.id);
      location.hash = `#case/${r.id}`;
    } catch (err) { toast(err.message); e.target.disabled = false; }
  };
  $("#demo2Btn").onclick = async (e) => {
    e.target.disabled = true;
    e.target.innerHTML = `<span class="spinner"></span> Reconciling clocks…`;
    try {
      const r = await post("/api/cases/demo-chronos");
      await refreshCases(r.id);
      location.hash = `#case/${r.id}?tab=chronos`;
    } catch (err) { toast(err.message); e.target.disabled = false; }
  };
  const d4 = $("#demo4Btn");
  if (d4) d4.onclick = async (e) => {
    e.target.disabled = true;
    e.target.innerHTML = `<span class="spinner"></span> Checking the anchors…`;
    try {
      const r = await post("/api/cases/demo-chronos-edited");
      await refreshCases(r.id);
      location.hash = `#case/${r.id}?tab=chronos`;
    } catch (err) { toast(err.message); e.target.disabled = false; }
  };
  const d3 = $("#demo3Btn");
  if (d3) d3.onclick = async (e) => {
    e.target.disabled = true;
    e.target.innerHTML = `<span class="spinner"></span> Loading disk image…`;
    try {
      const r = await post("/api/cases/demo-carve");
      await refreshCases(r.id);
      location.hash = `#case/${r.id}?tab=ai`;
    } catch (err) { toast(err.message); e.target.disabled = false; }
  };
  $("#upBtn").onclick = async (e) => {
    const files = [...$("#folder").files, ...$("#pickFiles").files];
    if (!files.length) return toast("Choose a folder or some files first");
    const fd = new FormData(), used = new Set();
    fd.append("name", $("#caseName").value || "Uploaded case");
    for (const f of files) {
      let n = f.webkitRelativePath || f.name, k = 1;
      while (used.has(n)) n = n.replace(/(\.[^.]*)?$/, (ext) => `_${k++}${ext}`);  // same name picked twice
      used.add(n);
      fd.append("files", f, n);
    }
    e.target.disabled = true;
    e.target.innerHTML = `<span class="spinner"></span> Analysing…`;
    try {
      const r = await api("/api/cases/upload", { method: "POST", body: fd });
      await refreshCases(r.id);
      location.hash = `#case/${r.id}`;
    } catch (err) { toast(err.message); e.target.disabled = false; e.target.textContent = "Analyse package"; }
  };
}

/* ------------------------------------------------------------------- case */
function renderCase() {
  const D = S.data, c = D.case, info = c.info || {};
  info.counts = info.counts || { Critical: 0, Major: 0, Minor: 0 }; info.timing = info.timing || { total: 0 };
  for (const k of ["files", "documents", "reports", "seals", "findings", "links", "records", "signed_certs"]) D[k] = D[k] || [];
  D.audit = D.audit || { valid: true, count: 0 };
  const open = D.findings.filter((f) => f.status === "open").length;
  $("#app").innerHTML = `
  <div class="casehead">
    <div><h2>${esc(c.name)}</h2><div class="sub">Case ${c.id} · ruleset ${esc(info.ruleset)} · audit chain ${D.audit.valid ? `<span class="chip ok">intact · ${D.audit.count} events</span>` : `<span class="chip bad">BROKEN</span>`} · ${open} open</div></div>
    <div class="actions" style="margin:0"><button class="light" id="rvBtn">🛡 Re-check integrity</button><button class="light" id="repBtn">${t("report")}</button><button class="gold" id="sealBtn">🔏 ${t("seal")}</button></div>
  </div>
  <div class="stats">
    ${c.status === "failed" ? `<div class="panel" style="grid-column:1/-1"><span class="chip bad">Processing failed</span> ${esc(info.error || "")}</div>` : ""}
    <div class="stat"><div class="v">${info.files ?? 0}</div><div class="l">${t("files")}</div></div>
    <div class="stat"><div class="v">${info.documents ?? 0}</div><div class="l">${t("docs")}</div></div>
    <div class="stat crit"><div class="v">${info.counts.Critical}</div><div class="l">${t("critical")}</div></div>
    <div class="stat major"><div class="v">${info.counts.Major}</div><div class="l">${t("major")}</div></div>
    <div class="stat minor"><div class="v">${info.counts.Minor}</div><div class="l">${t("minor")}</div></div>
    <div class="stat" title="Average completeness of the evidence files' records (hash, inventory, certificate, lineage)">${(info.files || 0) === 0
      ? `<div class="v">—</div><div class="l">${t("completeness")} <span class="sub">(no evidence files)</span></div>`
      : `<div class="v">${info.completeness ?? 0}%</div><div class="l">${t("completeness")}</div>`}</div>
    <div class="stat"><div class="v">${info.timing.total}s</div><div class="l">${t("time")}</div></div>
  </div>
  <div class="tabs">${["overview", "findings", "ai", "chronos", "ledger", "lineage", "timeline", "documents", "audit"].map((k) => `<button data-tab="${k}" class="${S.tab === k ? "on" : ""}">${t(k)}</button>`).join("")}</div>
  <div id="tabbody"></div>
  <p class="note">${t("disclaimer")}</p>`;
  document.querySelectorAll(".tabs button").forEach((b) => (b.onclick = () => { S.tab = b.dataset.tab; renderCase(); }));
  chatDock(c.id);
  $("#repBtn").onclick = genReport;
  $("#rvBtn").onclick = reverify;
  $("#sealBtn").onclick = genSeal;
  if (D.seals?.length) {
    const s = D.seals[0];
    $(".casehead").insertAdjacentHTML("afterend", `<div class="panel" style="background:#fbf6ec;border-color:#e8d5ab">
      🔏 <b>${s.id}</b> · <span class="chip ${s.status === "CLEAN" ? "ok" : "sug"}">${esc(s.status)}</span> · sealed ${esc(s.created)}
      · manifest <span class="mono">${s.manifest_sha256.slice(0, 16)}…</span>
      <div class="actions"><button class="small" onclick="location.href='/api/seals/${s.id}.zip'">Download seal bundle (.zip)</button>
      <button class="small light" onclick="window.open('/seal_verify.html?seal=${s.id}','_blank')">Open verifier</button></div></div>`);
  }
  runTab();
}

// Every tab runs inside a guard: a problem in one tab shows a message and never freezes the page.
function runTab() {
  const TABS = { overview: tabOverview, chronos: tabChronos, findings: tabFindings, ai: tabAI, ledger: tabLedger, lineage: tabLineage, timeline: tabTimeline, documents: tabDocs, audit: tabAudit };
  const fn = TABS[S.tab] || tabOverview, which = S.tab;
  Promise.resolve().then(() => fn()).catch((e) => {
    console.error(e);
    if (S.tab !== which) return;
    $("#tabbody").innerHTML = `<div class="panel"><span class="chip bad">This tab could not be shown</span> ${esc(e.message || e)}
      <div class="actions"><button class="small light" onclick="runTab()">Try again</button></div></div>`;
  });
}

async function reload() {
  S.data = await api(`/api/cases/${S.cid}`);
  renderCase();
}

async function genReport(e) {
  e.target.disabled = true;
  e.target.innerHTML = `<span class="spinner"></span>`;
  try {
    const r = await post(`/api/cases/${S.cid}/report`);
    window.open(`/api/reports/${r.id}.pdf`, "_blank");
    toast(`Report ${r.id} issued · SHA-256 ${r.sha256.slice(0, 16)}…`);
    await reload();
  } catch (err) { toast(err.message); e.target.disabled = false; }
}

async function reverify(e) {
  e.target.disabled = true;
  e.target.innerHTML = `<span class="spinner"></span> Re-hashing…`;
  try {
    const r = await post(`/api/cases/${S.cid}/reverify`);
    const rows = r.files.map((f) => `<tr><td>${esc(f.name)}</td><td class="mono">${esc(f.intake_sha256.slice(0, 20))}…</td>
      <td class="mono">${f.now_sha256 ? esc(f.now_sha256.slice(0, 20)) + "…" : "—"}</td>
      <td><span class="chip ${f.result === "unchanged" ? "ok" : "bad"}">${f.result}</span> ${esc(f.detail || "")}</td></tr>`).join("");
    $(".casehead").insertAdjacentHTML("afterend", `<div class="panel" id="rvPanel">
      <b>Integrity re-check</b> · ${r.checked} protected copies decrypted and re-hashed ·
      ${r.changed ? `<span class="chip bad">${r.changed} CHANGED</span>` : `<span class="chip ok">all unchanged since intake</span>`}
      · audit chain ${r.audit.valid ? `<span class="chip ok">intact</span>` : `<span class="chip bad">BROKEN at event ${r.audit.broken_at}</span>`}
      <table class="t"><tr><th>File</th><th>SHA-256 at intake</th><th>SHA-256 now</th><th>Result</th></tr>${rows}</table></div>`);
    document.querySelectorAll("#rvPanel").forEach((p, i) => i && p.remove());
    toast(r.changed ? `${r.changed} file(s) changed since intake` : "All files unchanged since intake");
  } catch (err) { toast(err.message); }
  e.target.disabled = false;
  e.target.textContent = "🛡 Re-check integrity";
}

async function genSeal(e) {
  const open = S.data.findings.filter((f) => f.status === "open").length;
  if (open && !e.target.dataset.confirm) {
    e.target.dataset.confirm = "1";
    e.target.textContent = `${open} findings still open: click again to seal anyway`;
    return;
  }
  e.target.disabled = true;
  e.target.innerHTML = `<span class="spinner"></span> Sealing…`;
  try {
    const r = await post(`/api/cases/${S.cid}/seal`);
    toast(`${r.id} created · ${r.status}`);
    await reload();
  } catch (err) { toast(err.message); e.target.disabled = false; }
}

const fileById = (id) => S.data.files.find((f) => f.id === id);
const docById = (id) => S.data.documents.find((d) => d.id === id);

/* ---------------------------------------------------------------- findings */
function tabFindings() {
  const F = S.data.findings;
  if (!S.sel && F.length) S.sel = F[0].id;
  $("#tabbody").innerHTML = `<div class="split"><div class="flist">${F.map((f) => `
    <div class="fitem ${f.severity} ${S.sel === f.id ? "on" : ""} ${f.status !== "open" ? "done" : ""}" data-id="${f.id}">
      <div class="t">${esc(fx(f.data, "title"))}</div>
      <div class="m"><span class="chip ${f.severity}">${sevLabel(f.severity)}</span> rule ${f.rule} ${f.status !== "open" ? `· <b>${f.status}</b>` : ""}</div>
    </div>`).join("") || `<div class="panel">No findings. All records agree.</div>`}</div><div id="fdetail"></div></div>`;
  document.querySelectorAll(".fitem").forEach((el) => (el.onclick = () => { S.sel = el.dataset.id; tabFindings(); }));
  const f = F.find((x) => x.id === S.sel);
  if (f) renderFinding(f);
}

function renderFinding(f) {
  const d = f.data;
  const sugLink = f.rule === "T1" ? S.data.links.find((l) => l.rule === "FP-SIM" && l.b_id === d.file_id) : null;
  const ai = S.ai[f.id + LANG];
  $("#fdetail").innerHTML = `<div class="detail">
    <span class="chip ${f.severity}">${sevLabel(f.severity)}</span> <span class="muted">rule ${f.rule} · ${esc(d.ruleset)}${d.exhibit ? " · Exhibit " + esc(d.exhibit) : ""}</span>
    <h2>${esc(fx(d, "title"))}</h2>
    <div class="explain"><b>${t("explain")}:</b> ${esc(fx(d, "explanation"))}</div>
    <div class="fix"><b>${t("fix")}:</b> ${esc(fx(d, "fix"))}</div>
    ${ai ? `<div class="aibox"><b>Local AI (${esc(ai.model || "")}) — check against the sources:</b>\n${esc(ai.text)}</div>` : ""}
    <h3 style="margin:14px 0 4px;color:var(--navy)">${t("sources")}</h3>
    <div class="sources">${d.refs.map(renderRef).join("")}</div>
    ${sugLink ? `<div class="panel" style="margin-top:12px;background:#fbf6ec">
      <b>Tier 3 suggested link</b>: ${esc(fileById(sugLink.a_id)?.name)} → ${esc(fileById(sugLink.b_id)?.name)} · content similarity <b>${Math.round(sugLink.score * 100)}%</b> · status <span class="chip sug">${sugLink.status}</span>
      <div class="actions"><button class="small" data-link="confirmed">${t("confirm")}</button><button class="small red" data-link="rejected">${t("reject")}</button></div></div>` : ""}
    <div class="actions">
      ${f.status === "open" ? `<button class="small" data-st="accepted">${t("accept")}</button><button class="small light" data-st="fixed">${t("fixed")}</button><button class="small red" data-st="dismissed">${t("dismiss")}</button>`
      : `<span class="chip">${esc(f.status)}${f.note ? " · " + esc(f.note) : ""}</span><button class="small light" data-st="open">${t("reopen")}</button>`}
      <input id="note" placeholder="Reviewer note (optional)" style="flex:1;min-width:160px">
      <button class="small light" id="aiBtn">✨ ${t("aiExplain")}</button>
    </div></div>`;
  document.querySelectorAll("[data-st]").forEach((b) => (b.onclick = async () => {
    await post(`/api/cases/${S.cid}/findings/${f.id}/review`, { status: b.dataset.st, note: $("#note").value || null });
    toast("Review saved to the audit log");
    await reload();
  }));
  document.querySelectorAll("[data-link]").forEach((b) => (b.onclick = async () => {
    await post(`/api/cases/${S.cid}/links/${sugLink.id}/review`, { status: b.dataset.link, note: $("#note").value || null });
    toast(`Link ${b.dataset.link}`);
    await reload();
  }));
  $("#aiBtn").onclick = async (e) => {
    e.target.disabled = true;
    e.target.innerHTML = `<span class="spinner" style="border-top-color:var(--navy)"></span> thinking…`;
    try {
      const r = await post(`/api/cases/${S.cid}/findings/${f.id}/ai-explain?lang=${LANG}`);
      if (r.text) { S.ai[f.id + LANG] = r; renderFinding(f); } else { toast(r.message); e.target.disabled = false; e.target.textContent = t("aiExplain"); }
    } catch (err) { toast(err.message); e.target.disabled = false; }
  };
  document.querySelectorAll(".pageview img").forEach((img) => img.addEventListener("load", () => {
    const hl = img.parentElement.querySelector(".hl");
    const box = img.closest(".pageview");
    if (hl && box) box.scrollTop = Math.max(0, hl.offsetTop - 60);
  }));
}

function pageImg(url, w, h, bbox) {
  if (!bbox) return `<div class="pageview"><img src="${url}" loading="lazy"></div>`;
  const pad = 6;
  const s = `left:${((bbox[0] - pad) / w) * 100}%;top:${((bbox[1] - pad) / h) * 100}%;width:${((bbox[2] - bbox[0] + 2 * pad) / w) * 100}%;height:${((bbox[3] - bbox[1] + 2 * pad) / h) * 100}%`;
  return `<div class="pageview"><div class="pvin"><img src="${url}"><div class="hl" style="${s}"></div></div></div>`;
}

function renderRef(r) {
  if (r.type === "doc") {
    const doc = docById(r.doc_id) || {};
    const pages = doc.pages?.pages || [];
    const p = pages.find((x) => x.page === (r.page || 1));
    let body = "";
    if (p) body = pageImg(`/api/cases/${S.cid}/pages/${p.image}`, p.width, p.height, r.bbox);
    else if (doc.pages?.table && r.row) {
      const tb = doc.pages.table, rn = tb.row_numbers || tb.rows.map((_, k) => k + 2), i = rn.indexOf(r.row);
      const rows = tb.rows.map((row, k) => ({ row, k })).filter(({ k }) => Math.abs(k - i) <= 2);
      body = `<div class="scroll"><table class="t"><tr><th>#</th>${tb.headers.map((h) => `<th>${esc(h)}</th>`).join("")}</tr>${rows.map(({ row, k }) => `<tr class="${k === i ? "hlrow" : ""}"><td>${rn[k]}</td>${row.map((v) => `<td>${esc(v)}</td>`).join("")}</tr>`).join("")}</table></div>`;
    }
    const conf = r.conf != null ? ` · conf ${Math.round(r.conf * 100)}%` : "";
    return `<div class="src"><div class="h"><b>${esc(r.label)}</b><span class="muted">${esc(doc.name)}${r.page ? " · p." + r.page : ""}${r.row ? " · row " + r.row : ""} · ${esc(r.method)}${conf}</span></div>
      <div class="b"><b>${esc(r.field)}</b>: <span class="mono">${esc(r.value ?? "(blank)")}</span></div>${body}</div>`;
  }
  if (r.type === "frame") {
    const f = fileById(r.file_id), fs = f?.media?.clock?.frame_size || [640, 360];
    return `<div class="src"><div class="h"><b>${esc(r.label)}</b><span class="muted">AI OCR · conf ${Math.round((r.conf || 0) * 100)}%</span></div>
      <div class="b"><b>${esc(r.field)}</b>: <span class="mono">${esc(r.value)}</span></div>${pageImg(`/api/cases/${S.cid}/pages/${r.file_id}_frame.png`, fs[0], fs[1], r.bbox)}</div>`;
  }
  const f = fileById(r.file_id) || {};
  return `<div class="src"><div class="h"><b>${esc(r.label)}</b><span class="muted">evidence file${f.role ? " · " + f.role : ""}</span></div>
    <div class="b">${r.field ? `<b>${esc(r.field)}</b>: <span class="mono">${esc(r.value)}</span><br>` : ""}${r.note ? `<i class="muted">${esc(r.note)}</i><br>` : ""}
    <span class="muted mono">SHA-256 ${esc(f.sha256)}</span></div></div>`;
}

/* ------------------------------------------------------------------ ledger */
function tabLedger() {
  const ex = Object.fromEntries((S.data.case.info.exhibits || []).map((e) => [e.file_id, e]));
  $("#tabbody").innerHTML = `<div class="panel scroll"><table class="t"><tr><th>EVD-UUID / file</th><th>Role</th><th>Media</th><th>On-screen clock (AI)</th><th>Hashes</th><th>${t("completeness")}</th><th></th></tr>
  ${S.data.files.map((f) => {
    const m = f.media || {}, e = ex[f.id] || { score: 0, checks: [] };
    return `<tr><td><span class="mono muted">${esc(f.evd_uuid)}</span><br><b>${esc(f.name)}</b><br><span class="muted">${(f.size / 1024).toFixed(0)} KB${m.exhibit ? " · Exhibit " + esc(m.exhibit) : ""}</span>
      ${m.intake ? `<div style="margin-top:4px">${m.intake.verification?.matches_source ? `<span class="chip ok" title="${esc(m.intake.verification.method)} · ${esc(m.intake.verification.verified_at)}">✓ copy verified bit-for-bit</span>` : `<span class="chip bad">copy not verified</span>`}</div>
      <div class="muted" style="font-size:11px;margin-top:2px">Original file dates (UTC):<br>created ${esc((m.intake.source_times.created || "—").replace("T", " ").slice(0, 19))}<br>modified ${esc((m.intake.source_times.modified || "").replace("T", " ").slice(0, 19))}<br>accessed ${esc(m.intake.source_times.accessed.replace("T", " ").slice(0, 19))}</div>` : ""}</td>
      <td>${esc(f.role)}</td>
      <td>${f.kind === "media" ? `${esc(m.container)}<br>${esc(m.video_codec)} ${m.width || ""}x${m.height || ""}<br>${(+m.duration || 0).toFixed(1)} s${m.audio ? " · audio" : ""}<br><span class="muted">created ${esc(m.creation_time)}</span>` : `${esc((m.profile || {}).type || f.kind)}${(m.profile || {}).warning ? `<br><span class="chip sug">${esc(m.profile.warning)}</span>` : ""}`}</td>
      <td>${m.clock ? `<span class="mono">${esc(m.clock.value)}</span><br><span class="muted">conf ${Math.round(m.clock.conf * 100)}%</span>` : "—"}</td>
      <td class="mono" style="font-size:11px">SHA-256 ${esc(f.sha256)}<br>SHA-1 ${esc(f.sha1)}<br>MD5 ${esc(f.md5)}</td>
      <td><b>${e.score}%</b><div class="bar"><i style="width:${e.score}%"></i></div><div class="checks">${e.checks.map((c) => (c.ok ? "✔ " : "✘ ") + esc(c.label)).join("<br>")}</div></td>
      <td><button class="small light" onclick="window.open('/api/cases/${S.cid}/draft/${f.id}.pdf','_blank')">${t("draft")}</button>
        <br><label class="small light btnlike" title="Upload the certificate after Part A and Part B are signed with DSC or eSign">⬆ Signed §63
          <input type="file" accept="application/pdf" hidden onchange="uploadSigned('${f.id}', this)"></label>
        ${signedBadge(f.id)}</td></tr>`;
  }).join("")}</table></div>`;
}

function signedBadge(fid) {
  const r = (S.data.signed_certs || []).find((x) => x.file_id === fid);
  if (!r) return "";
  const d = r.data, cls = d.verdict === "VALID" ? "ok" : d.verdict === "INVALID" || d.verdict === "NOT SIGNED" ? "bad" : "warn";
  return `<div style="margin-top:6px"><span class="chip ${cls}" style="cursor:pointer" onclick="showSigned('${r.id}')">✍ ${esc(d.verdict)}</span></div>`;
}

async function uploadSigned(fid, input) {
  const file = input.files[0];
  if (!file) return;
  const fd = new FormData();
  fd.append("file", file, file.name);
  toast("Checking signatures…");
  try {
    await api(`/api/cases/${S.cid}/signed-certificate/${fid}`, { method: "POST", body: fd });
    S.data = await api(`/api/cases/${S.cid}`);
    renderCase();
    const r = S.data.signed_certs.find((x) => x.file_id === fid);
    if (r) showSigned(r.id);
  } catch (err) { toast(err.message); }
  input.value = "";
}

function showSigned(sid) {
  const r = (S.data.signed_certs || []).find((x) => x.id === sid);
  if (!r) return;
  const d = r.data, yes = (v) => (v ? "✔" : "✘");
  const cls = d.verdict === "VALID" ? "ok" : d.verdict === "INVALID" || d.verdict === "NOT SIGNED" ? "bad" : "warn";
  const box = document.createElement("div");
  box.className = "modal";
  box.innerHTML = `<div class="panel modalbox">
    <h3>Signed §63 certificate · ${esc(d.file_name)} <span class="chip ${cls}">${esc(d.verdict)}</span></h3>
    <p class="muted">Uploaded ${esc(r.created.replace("T", " ").slice(0, 19))} UTC · PDF SHA-256 <span class="mono">${esc(r.sha256.slice(0, 24))}…</span>
      · trusted roots installed: ${d.trust_roots}</p>
    ${d.problems.length ? `<div class="sigbad">${d.problems.map((x) => "✘ " + esc(x)).join("<br>")}</div>` : ""}
    ${d.warnings.length ? `<div class="sigwarn">${d.warnings.map((x) => "⚠ " + esc(x)).join("<br>")}</div>` : ""}
    <table class="t"><tr><th>Part</th><th>Signer</th><th>Issued by</th><th>Signed at</th><th>Intact</th><th>Valid</th><th>Trusted</th><th>Changed after signing</th></tr>
    ${d.signatures.map((s) => `<tr><td><b>${esc(s.part)}</b></td><td>${esc(s.signer || "—")}<br><span class="muted mono">serial ${esc(s.serial || "")}</span></td>
      <td>${esc(s.issuer || "—")}</td><td>${esc((s.signed_at || "—").replace("T", " ").slice(0, 19))}</td>
      <td>${yes(s.intact)}</td><td>${yes(s.crypto_valid)}</td><td>${yes(s.trusted)}</td><td>${esc(s.error || ({ NONE: "nothing", LTA_UPDATES: "only timestamps added", FORM_FILLING: "only later signatures added", ANNOTATIONS: "comments added" }[s.changes_after] || "content changed ✘"))}</td></tr>`).join("")}</table>
    <p>Hash in certificate matches the evidence file: <b>${d.hash_matches_file ? "✔ yes" : "✘ no"}</b></p>
    <p class="muted">Revocation: ${esc(d.revocation)}</p>
    <div class="row"><button class="light" onclick="window.open('/api/signed-certs/${r.id}.pdf','_blank')">Open signed PDF</button>
      <button onclick="this.closest('.modal').remove()">Close</button></div></div>`;
  box.onclick = (e) => { if (e.target === box) box.remove(); };
  document.body.appendChild(box);
}

/* ----------------------------------------------------------------- lineage */
function tabLineage() {
  const D = S.data;
  const media = D.files;
  const parents = new Set(D.links.filter((l) => l.a_type === "file" && l.b_type === "file").map((l) => l.a_id));
  const originals = media.filter((f) => parents.has(f.id));
  const derived = media.filter((f) => !parents.has(f.id));
  const hashPairs = new Set(D.links.filter((l) => l.rule === "CERT-HASH").map((l) => l.a_id + l.b_id));
  const certs = D.records.filter((r) => r.kind === "certificate");
  const W = 1100, rowH = 74, top = 50;
  const H = top + Math.max(originals.length, derived.length, certs.length, 1) * rowH + 30;
  const pos = {};
  const col = (items, x, key) => items.forEach((it, i) => (pos[key(it)] = { x, y: top + i * rowH }));
  col(originals, 40, (f) => f.id);
  col(derived, 420, (f) => f.id);
  col(certs, 800, (r) => r.id);
  const bw = 260, bh = 46;
  const edges = [];
  for (const l of D.links) {
    const a = pos[l.a_id], b = pos[l.b_id];
    if (!a || !b) continue;
    let cls = "#7c8798", dash = "", label = "";
    if (l.rule === "TX-LOG") { cls = "#1f6f6b"; label = `documented · ${Math.round((l.score || 0) * 100)}%`; }
    else if (l.rule === "FP-SIM") { cls = l.status === "rejected" ? "#bbb" : "#b8862b"; dash = l.status === "confirmed" ? "" : "7 5"; label = `AI ${Math.round(l.score * 100)}% · ${l.status}`; }
    else if (l.rule === "CERT-HASH") { cls = l.status === "conflict" ? "#a23b2a" : l.status === "verified" ? "#1f6f6b" : "#b8862b"; label = l.status === "conflict" ? "hash belongs here!" : l.status === "verified" ? "hash verified" : "hash (other algorithm)"; }
    else if (l.rule === "CERT-NAME") { if (hashPairs.has(l.a_id + l.b_id)) continue; label = "names file (hash wrong)"; dash = "3 4"; }
    else continue;
    // certificates are on the right: draw from the cert's left edge to the file's right edge
    const [p, q] = l.a_type === "record" ? [b, a] : [a, b];
    const x1 = p.x + bw, y1 = p.y + bh / 2, x2 = q.x, y2 = q.y + bh / 2;
    const mx = (x1 + x2) / 2;
    edges.push(`<path d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}" fill="none" stroke="${cls}" stroke-width="${l.status === "conflict" ? 3 : 2}" stroke-dasharray="${dash}"/>
      <text x="${mx}" y="${(y1 + y2) / 2 - 5}" font-size="11" text-anchor="middle" fill="${cls}">${esc(label)}</text>`);
  }
  const box = (x, y, title, sub, color) => `<rect x="${x}" y="${y}" width="${bw}" height="${bh}" rx="7" fill="#fff" stroke="${color}" stroke-width="2"/>
    <text x="${x + 10}" y="${y + 19}" font-size="12.5" font-weight="600" fill="#0f2342">${esc(title.length > 34 ? title.slice(0, 33) + "…" : title)}</text>
    <text x="${x + 10}" y="${y + 36}" font-size="11" fill="#5b6475">${esc(sub)}</text>`;
  const findCount = (fid) => D.findings.filter((f) => f.data.file_id === fid && f.status === "open").length;
  const nodes = [
    ...originals.map((f) => box(pos[f.id].x, pos[f.id].y, f.name, `original · ${f.sha256.slice(0, 10)}… · ${findCount(f.id)} open`, findCount(f.id) ? "#b8862b" : "#1f6f6b")),
    ...derived.map((f) => box(pos[f.id].x, pos[f.id].y, f.name, `${f.role} ·${f.sha256.slice(0, 10)}… · ${findCount(f.id)} open`, findCount(f.id) ? "#b8862b" : "#1f6f6b")),
    ...certs.map((r) => box(pos[r.id].x, pos[r.id].y, `§63 certificate · Exhibit ${r.data.exhibit || "?"}`, `${(r.data.algo || "?").toUpperCase()} ${(r.data.hash || "").slice(0, 10)}… · ${r.data.cert_date || ""}`, "#0f2342")),
  ];
  $("#tabbody").innerHTML = `<div class="panel"><div class="legend"><span class="l2">documented conversion</span><span class="l3">AI-suggested (needs human)</span><span class="l1">certificate names file</span><span class="lx">hash conflict</span></div>
    <div class="scroll"><svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="Evidence lineage graph">
    <text x="40" y="30" font-size="13" font-weight="700" fill="#b8862b">MASTER ORIGINALS</text><text x="420" y="30" font-size="13" font-weight="700" fill="#b8862b">SUBMITTED FILES</text><text x="800" y="30" font-size="13" font-weight="700" fill="#b8862b">§63 CERTIFICATES</text>
    ${edges.join("")}${nodes.join("")}</svg></div></div>`;
}

/* ---------------------------------------------------------------- overview */
async function tabOverview() {
  $("#tabbody").innerHTML = `<div class="panel">Loading overview…</div>`;
  const O = await api(`/api/cases/${S.cid}/overview`);
  if (S.tab !== "overview") return;
  S.ov = O;
  const icon = { media: "🎥", document: "📄", image: "💽", other: "📦" };
  const aiBox = (x, btnHtml) => x
    ? `<div class="panel" style="background:#f7f4ff;margin:8px 0"><b>🤖 Local AI explanation</b> <span class="sub">· ${esc(x.model)} · ${x.seconds}s</span>
        <div style="white-space:pre-wrap;margin-top:6px;font-size:15px">${esc(x.text)}</div><div class="sub" style="margin-top:6px">⚠ ${esc(x.note)}</div>${btnHtml}</div>`
    : btnHtml;
  const caseBtn = `<div class="actions"><button class="small gold" onclick="ovExplain(this)">🤖 ${O.ai ? "Explain again" : "Explain this whole evidence folder with local AI"}</button>
    <span class="sub">${O.llm ? "Model: " + esc(O.llm) + " (runs on this computer)" : "No local AI model running: start Ollama to enable."}</span></div>`;
  $("#tabbody").innerHTML = `<div class="panel"><h3 style="margin-top:0">What is in this evidence</h3>
      <div style="font-size:15px">${O.facts.map((f) => `<div>${esc(f)}</div>`).join("")}</div>
      <div class="sub" style="margin-top:6px">Measured facts: every line comes from the files themselves (no AI).</div>
      ${aiBox(O.ai, caseBtn)}</div>
    <div class="panel"><h3 style="margin-top:0">Every item (${O.items.length})</h3>
      ${O.items.map((it) => `<details class="panel" style="margin:8px 0" id="ov_${it.id}"><summary><b>${icon[it.kind] || "📦"} ${esc(it.name)}</b> <span class="sub">· ${esc(it.kind)}</span></summary>
        <div style="margin-top:6px">${it.facts.map((f) => `<div class="${f.startsWith("  ") ? "mono" : ""}" style="${f.startsWith("  ") ? "font-size:12px" : ""}">${esc(f)}</div>`).join("")}</div>
        ${aiBox(it.ai, `<div class="actions"><button class="small light" onclick="itemExplain('${it.id}', this)">🤖 ${it.ai ? "Explain again" : "Explain this file with local AI"}</button></div>`)}</details>`).join("")}</div>`;
}

async function ovExplain(btn) {
  btn.disabled = true; btn.innerHTML = `<span class="spinner"></span> Local AI is reading the facts (about 10–60 s)…`;
  try { await post(`/api/cases/${S.cid}/overview/ai-explain`); S.aiOut = null; if (S.tab === "overview") tabOverview(); }
  catch (e) { toast(e.message, 8000); btn.disabled = false; btn.textContent = "🤖 Explain this whole evidence folder with local AI"; }
}

async function itemExplain(fid, btn) {
  btn.disabled = true; btn.innerHTML = `<span class="spinner"></span> Local AI is reading this file's facts…`;
  try {
    await post(`/api/cases/${S.cid}/items/${fid}/ai-explain`); S.aiOut = null;
    if (S.tab === "overview") { await tabOverview(); const d = document.getElementById("ov_" + fid); if (d) { d.open = true; d.scrollIntoView({ block: "center" }); } }
  } catch (e) { toast(e.message, 8000); btn.disabled = false; btn.textContent = "🤖 Explain this file with local AI"; }
}

/* --------------------------------------------------------------- documents */
const DOC_ROWS = 200, AUDIT_ROWS = 300;
function tabDocs() {
  const D = S.data;
  if (!D.documents?.length) { $("#tabbody").innerHTML = `<div class="panel muted">No documents in this case.</div>`; return; }
  $("#tabbody").innerHTML = D.documents.map((d) => {
    const recs = D.records.filter((r) => r.doc_id === d.id);
    let preview = "";
    if (d.pages?.pages?.length) preview = d.pages.pages.map((p) => `<div class="pageview" style="max-height:360px"><img src="/api/cases/${S.cid}/pages/${p.image}" loading="lazy"></div>`).join("");
    else if (d.pages?.table) {
      const T = d.pages.table, rows = T.rows || [], shown = rows.slice(0, DOC_ROWS);
      preview = `<div class="scroll" style="max-height:300px"><table class="t"><tr>${(T.headers || []).map((h) => `<th>${esc(h)}</th>`).join("")}</tr>${shown.map((r) => `<tr>${r.map((v) => `<td>${esc(v)}</td>`).join("")}</tr>`).join("")}</table></div>
        ${rows.length > DOC_ROWS ? `<p class="muted">Showing first ${DOC_ROWS} of ${rows.length.toLocaleString()} rows. All rows are used in the checks.</p>` : ""}`;
    }
    if (!preview && d.pages?.profile?.preview) preview = `<pre class="scroll" style="max-height:300px;white-space:pre-wrap;font-size:12px">${esc(d.pages.profile.preview)}</pre>`;
    if (d.pages?.error) preview = `<div class="chip bad">Could not be fully read</div> <span class="muted">${esc(d.pages.error)}</span>` + preview;
    const cert = recs.find((r) => r.kind === "certificate");
    const fields = cert ? `<table class="t"><tr><th>Field</th><th>Extracted value</th><th>Confidence</th><th>Method</th></tr>${Object.entries(cert.data || {}).map(([k, v]) => {
      const s = (cert.sources || {})[k] || {};
      return `<tr><td>${esc(k)}</td><td class="mono">${esc(v ?? "(blank)")}</td><td>${s.conf != null ? Math.round(s.conf * 100) + "%" : "—"}</td><td>${esc(s.method)}</td></tr>`;
    }).join("")}</table>` : `<p class="muted">${recs.length} records extracted.</p>`;
    return `<div class="panel"><h3>${esc(d.name)} <span class="chip">${esc(d.doc_type)}</span> <span class="chip">${esc(d.method)}</span></h3>
      <div class="grid3" style="grid-template-columns:repeat(auto-fit,minmax(320px,1fr))"><div>${preview}</div><div class="scroll">${fields}</div></div></div>`;
  }).join("");
}

/* ---------------------------------------------------------------- timeline */
async function tabTimeline() {
  $("#tabbody").innerHTML = `<div class="panel">Loading…</div>`;
  const T = await api(`/api/cases/${S.cid}/timeline`);
  const bad = T.exhibits.reduce((n, x) => n + x.violations.length, 0);
  const ICON = { captured: "🎥", extracted: "📤", hashed: "#️⃣", converted: "🔁", certified: "📜", received: "📥", sealed: "🔏" };
  $("#tabbody").innerHTML = `<div class="panel" style="padding:12px 16px">
      <b>Chain of custody, rebuilt from every record.</b> Each exhibit must go
      🎥 recorded → 📤 extracted → #️⃣ hashed / 🔁 converted → 📜 certified → 📥 received → 🔏 sealed.
      ${bad ? `<span class="chip bad">${bad} impossible ordering${bad > 1 ? "s" : ""}</span>` : `<span class="chip ok">order consistent</span>`}
      <div class="note" style="margin-top:6px">Dates written without a time are compared by day only. Recording times come from timezone-aware metadata (IST); TraceSure intake and seal times are UTC.</div></div>
    ${T.exhibits.map((x) => {
      const badStages = new Set(x.violations.flatMap((v) => [v.later]));
      return `<div class="panel tl">
        <h3 style="margin:0 0 8px">${esc(x.name)} <span class="muted" style="font-weight:400;font-size:13px">${x.exhibit ? "Exhibit " + esc(x.exhibit) + " · " : ""}${esc(x.role)}</span>
          ${x.violations.length ? `<span class="chip bad">${x.violations.length} problem${x.violations.length > 1 ? "s" : ""}</span>` : `<span class="chip ok">in order</span>`}</h3>
        <div class="tlrow">${x.events.map((e, i) => `${i ? `<div class="tlarrow ${badStages.has(e.stage) ? "bad" : ""}">→</div>` : ""}
          <div class="tlstep ${badStages.has(e.stage) ? "bad" : ""} ${e.at ? "" : "missing"}">
            <div class="tlic">${ICON[e.stage] || "•"}</div><b>${esc(e.label)}</b>
            <div class="mono">${esc(e.at || "no record")}</div><div class="muted tlsrc">${esc(e.source)}</div>
            ${e.note ? `<div class="chip sug" style="margin-top:3px">${esc(e.note)}</div>` : ""}</div>`).join("")}</div>
        ${x.violations.map((v) => `<div class="res bad" style="margin-top:8px;padding:8px 12px;border-radius:6px;background:#f8e1dc;color:#7a2618">✘ ${esc(v.text)}<br><span style="font-size:12px">${esc(v.source_later)}${v.source_earlier ? " vs " + esc(v.source_earlier) : ""}</span></div>`).join("")}
      </div>`;
    }).join("")}`;
}

/* ------------------------------------------------------------------- audit */
async function tabAudit(all) {
  $("#tabbody").innerHTML = `<div class="panel">Loading audit log…</div>`;
  let a;
  try { a = await api(`/api/cases/${S.cid}/audit`); }
  catch (e) { $("#tabbody").innerHTML = `<div class="panel"><span class="chip bad">Could not load the audit log</span> ${esc(e.message)}</div>`; return; }
  if (S.tab !== "audit") return;
  const total = a.events.length, evs = all ? a.events : a.events.slice(-AUDIT_ROWS);
  const short = (p) => { const j = JSON.stringify(p) || ""; return j.length > 300 ? j.slice(0, 300) + "…" : j; };
  $("#tabbody").innerHTML = `<div class="panel"><p>Chain status: ${a.chain.valid ? `<span class="chip ok">intact</span>` : `<span class="chip bad">broken at event ${a.chain.broken_at}</span>`} · ${a.chain.count} events · head <span class="mono">${esc(a.chain.head)}</span></p>
  <p class="muted">Each event stores the SHA-256 of the previous one, so editing or deleting any past event breaks the chain.</p>
  <div class="scroll"><table class="t"><tr><th>#</th><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Details</th><th>Hash</th></tr>
  ${evs.map((e) => `<tr><td>${e.seq}</td><td>${esc(e.ts)}</td><td>${esc(e.actor)}</td><td>${esc(e.action)}</td><td class="mono" style="font-size:11px">${esc(short(e.payload))}</td><td class="mono" style="font-size:11px">${esc(String(e.hash || "").slice(0, 16))}…</td></tr>`).join("")}</table></div>
  ${!all && total > AUDIT_ROWS ? `<p class="muted">Showing the latest ${AUDIT_ROWS} of ${total.toLocaleString()} events (the chain check above covers all of them). <button class="small light" onclick="tabAudit(true)">Show all</button></p>` : ""}
  ${S.data.reports?.length ? `<h3 style="margin-top:16px">Issued reports</h3><table class="t"><tr><th>Report</th><th>Created</th><th>PDF SHA-256</th></tr>${S.data.reports.map((r) => `<tr><td><a href="/api/reports/${r.id}.pdf" target="_blank">${r.id}</a></td><td>${esc(r.created)}</td><td class="mono" style="font-size:11px">${r.sha256}</td></tr>`).join("")}</table>` : ""}</div>`;
}

/* ------------------------------------------------------------------ verify */
function renderVerify() {
  const q = new URLSearchParams((location.hash.split("?")[1]) || "");
  $("#app").innerHTML = `<div class="panel" style="max-width:720px;margin:0 auto">
    <h3>${t("verifyReport")}</h3>
    <p>Upload a TraceSure report PDF. Its SHA-256 is compared with the register of issued reports. Changing even one byte makes it fail.</p>
    ${q.get("report") ? `<p class="muted">QR code: report <b>${esc(q.get("report"))}</b>, content hash <span class="mono">${esc(q.get("content"))}</span></p>` : ""}
    <div class="drop"><input type="file" id="vf" accept="application/pdf"> <button id="vBtn">Verify</button></div>
    <div id="vres"></div></div>`;
  $("#vBtn").onclick = async () => {
    const f = $("#vf").files[0];
    if (!f) return toast("Choose a PDF");
    const fd = new FormData();
    fd.append("file", f);
    const r = await api("/api/verify-report", { method: "POST", body: fd });
    $("#vres").innerHTML = r.valid
      ? `<div class="result ok">✔ <b>Genuine.</b> This is report <b>${esc(r.report_id)}</b> issued ${esc(r.created)} for case ${esc(r.case_id)}.<br><span class="mono">${r.sha256}</span></div>`
      : `<div class="result bad">✘ <b>Not verified.</b> ${esc(r.message)}<br><span class="mono">${r.sha256}</span></div>`;
  };
}

/* -------------------------------------------------------------------- boot */
applyI18n();
route();

/* ------------------------------------------------------- login & security */
function showUser() {
  const box = $("#userBox");
  if (!ME) { box.innerHTML = ""; return; }
  box.innerHTML = `<button class="ghost" onclick="location.hash='#security'">🛡 Security</button>
    <span class="chip ok" title="${esc(ME.role_name)}">${esc(ME.username)} · ${esc(ME.role_name)}</span>
    <button class="ghost" onclick="doLogout()">Sign out</button>`;
}

function renderLogin(msg) {
  showUser();
  $("#caseSelect").innerHTML = "";
  $("#app").innerHTML = `<section class="panel login">
    <h2>Sign in</h2>
    <p class="sub">TraceSure runs on this machine only. Every sign-in and action is recorded in the audit log.</p>
    <form id="loginForm">
      <label>Username<input id="lu" autocomplete="username" required></label>
      <label>Password<input id="lp" type="password" autocomplete="current-password" required></label>
      <button class="gold" type="submit">Sign in</button>
      <p class="err" id="lerr">${esc(msg || "")}</p>
    </form>
    <p class="note">First run: the starting accounts are in <span class="mono">data/keys/initial_accounts.txt</span>. Change the passwords after signing in.</p>
    <p class="note"><a href="#verify">Verify a report</a> and the <a href="/seal_verify.html">seal verifier</a> work without an account.</p>
  </section>`;
  if (location.hash.startsWith("#verify")) return renderVerify();
  $("#loginForm").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const r = await post("/api/login", { username: $("#lu").value, password: $("#lp").value });
      ME = r.user;
      showUser();
      await refreshCases();
      route();
    } catch (err) { $("#lerr").textContent = err.message; }
  };
}

async function doLogout() {
  await post("/api/logout").catch(() => {});
  ME = null;
  S = { cid: null, data: null, tab: "findings", sel: null, ai: {} };
  location.hash = "#home";
  renderLogin();
}

async function renderSecurity() {
  $("#app").innerHTML = `<div class="panel">Loading…</div>`;
  const x = await api("/api/security");
  const e = x.encryption, m = x.models;
  const layer = (n, title, ok, body) => `<div class="panel"><b>Layer ${n} · ${title}</b>
    <span class="chip ${ok ? "ok" : "bad"}">${ok ? "active" : "attention"}</span><div style="margin-top:8px">${body}</div></div>`;
  const models = m.models.map((r) => `<tr><td>${esc(r.type)}</td><td>${esc(r.name)}</td>
    <td class="mono">${r.pinned ? esc(r.pinned.replace("sha256:", "").slice(0, 16)) + "…" : "not pinned"}</td>
    <td><span class="chip ${r.ok ? "ok" : (r.note ? "sug" : "bad")}">${r.ok ? "verified" : (r.note || "REFUSED")}</span></td></tr>`).join("");
  let users = "";
  if (ME.role === "admin") {
    const u = await api("/api/users");
    users = `<div class="panel"><b>Users (administrator only)</b>
      <table class="t"><tr><th>User</th><th>Name</th><th>Role</th><th>Status</th><th></th></tr>
      ${u.users.map((x) => `<tr><td>${esc(x.username)}</td><td>${esc(x.name)}</td><td>${esc(u.roles[x.role])}</td>
        <td>${x.active ? `<span class="chip ok">active</span>` : `<span class="chip bad">disabled</span>`}</td>
        <td>${x.username === ME.username ? "" : `<button class="small light" onclick="setActive('${x.username}', ${!x.active})">${x.active ? "Disable" : "Enable"}</button>`}</td></tr>`).join("")}</table>
      <form id="newUser" class="row" style="margin-top:8px;gap:6px;flex-wrap:wrap">
        <input id="nu" placeholder="username" required><input id="nn" placeholder="full name" required>
        <select id="nr">${Object.entries(u.roles).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join("")}</select>
        <input id="np" type="password" placeholder="password (10+ chars)" required><button class="small gold">Add user</button></form>
      <div class="actions"><button class="small light" onclick="repin()">Re-pin AI models after an approved update</button></div></div>`;
  }
  $("#app").innerHTML = `<h2>Security layers</h2>
  ${layer(1, "Network: nothing leaves this machine", m.ai_host.local,
    `The server listens on 127.0.0.1 only. The AI server address is checked before every call and must be loopback:
     <span class="mono">${esc(m.ai_host.url)}</span> → ${m.ai_host.local ? "local" : esc(m.ai_host.error)}.
     No cloud APIs, no telemetry. Recommended deployment adds an outbound firewall block.`)}
  ${layer(2, "Access control", true,
    `Signed in as <b>${esc(ME.username)}</b> (${esc(ME.role_name)}). Roles: ${Object.values(x.access.roles).map(esc).join(", ")}.
     scrypt password hashes, HttpOnly session cookie, ${x.access.session_hours} h sessions, lockout after ${esc(x.access.lockout)}.
     Every request is checked against the role's permissions (deny by default).`)}
  ${layer(3, "Encryption at rest", true,
    `${esc(e.algorithm)} with a separate key per file; the master key is protected by <b>${esc(e.key_protection)}</b> (key id <span class="mono">${esc(e.key_id)}</span>).
     Covers: ${e.covers.map(esc).join(", ")}. Hashes are taken of the original bytes, so they match any other tool.`)}
  ${layer(4, "AI model integrity", m.models.every((r) => r.ok || r.note),
    `Every model's hash is pinned in <span class="mono">${esc(m.lock_file)}</span> (${esc(m.pinned_at || "never")}). A changed or unknown model is refused and the run stops.
     <table class="t"><tr><th>Type</th><th>Model</th><th>Pinned hash</th><th>Now</th></tr>${models}</table>`)}
  ${layer(5, "Evidence integrity", true, `MD5, SHA-1 and SHA-256 at intake; <b>Re-check integrity</b> on any case decrypts every protected copy and recomputes them. AES-GCM also refuses any altered stored byte.`)}
  ${layer(6, "Tamper-evident audit log", x.system_audit.valid,
    `Hash-chained log of every action. System log: ${x.system_audit.valid ? `intact, ${x.system_audit.count} events` : `BROKEN at event ${x.system_audit.broken_at}`}.`)}
  ${layer(7, "Verifiable outputs", true, `Reports carry a QR code and are registered by SHA-256; seals are signed with Ed25519 (signing key encrypted at rest) and verify offline.`)}
  <div class="panel"><b>Change my password</b><form id="pwForm" class="row" style="gap:6px;margin-top:8px">
    <input id="po" type="password" placeholder="current password" required><input id="pn" type="password" placeholder="new password (10+ chars)" required>
    <button class="small gold">Change</button></form></div>
  ${users}`;
  $("#pwForm").onsubmit = async (ev) => {
    ev.preventDefault();
    try { await post("/api/me/password", { old: $("#po").value, new: $("#pn").value }); toast("Password changed. Please sign in again."); doLogout(); }
    catch (err) { toast(err.message); }
  };
  if ($("#newUser")) $("#newUser").onsubmit = async (ev) => {
    ev.preventDefault();
    try {
      await post("/api/users", { username: $("#nu").value, name: $("#nn").value, role: $("#nr").value, password: $("#np").value });
      toast("User added"); renderSecurity();
    } catch (err) { toast(err.message); }
  };
}

async function setActive(u, active) {
  try { await post(`/api/users/${encodeURIComponent(u)}/active?active=${active}`); renderSecurity(); } catch (e) { toast(e.message); }
}
async function repin() {
  try { await post("/api/admin/models/pin"); toast("Models re-pinned"); renderSecurity(); } catch (e) { toast(e.message); }
}

/* ------------------------------------------------------------ AI analysis */
async function tabAI() {
  const body = $("#tabbody");
  if (!S.aiOut) { body.innerHTML = `<div class="panel">Loading AI results…</div>`; S.aiOut = await api(`/api/cases/${S.cid}/ai`); }
  const outs = S.aiOut, name = (id) => (fileById(id) || {}).name || id;
  const prov = (o) => `<div class="sub mono" style="font-size:11px">${o.id} · input ${esc((o.input_sha256 || "").slice(0, 12))}… ·
    ${o.detail.models.map((m) => `${esc(m.name)} ${esc((m.sha256 || "").replace("sha256:", "").slice(0, 10))}…`).join(", ") || "deterministic"} ·
    output ${o.output_sha256.slice(0, 12)}… ${o.output_hash_ok ? `<span class="chip ok">hash verified</span>` : `<span class="chip bad">hash mismatch</span>`}</div>`;
  let html = `<div class="panel" style="background:#f4f7fb"><b>How the AI runs:</b> every model is a file on this machine, hash-pinned and checked before use.
    Vision: OpenCV MOG2 motion + YOLOv8n (ONNX). Text: RapidOCR (ONNX). Speech: faster-whisper. Explanations: local LLM via Ollama.
    Each output below is stored as a <b>derived item</b> with the input hash, model hash and output hash. These are indicators for human review, not evidence.
    <div class="actions"><button class="small gold" onclick="describeAll(this)">📝 Describe every video in sentences (local vision AI)</button></div></div>`;
  for (const o of outs.filter((o) => o.kind === "vision")) {
    const v = o.data, cc = v.clock_check;
    html += `<div class="panel"><b>🎥 ${esc(name(o.file_id))}</b> <span class="sub">· ${v.frames_analysed} frames at ${v.sample_fps} fps · ${esc(v.detector)}</span>
      <table class="t" style="margin-top:6px"><tr><th>#</th><th>Video time</th><th>Wall clock (IST)</th><th>What (AI)</th><th>Direction</th><th>Keyframe</th></tr>
      ${v.events.map((e) => `<tr><td>${e.n}</td><td>${e.start}–${e.end} s</td><td>${esc(e.wall_start || "—")}–${esc(e.wall_end || "—")}</td>
        <td>${esc(e.what)}</td><td>${esc(e.direction || "—")}</td>
        <td><img src="/api/cases/${S.cid}/pages/${e.keyframe}" style="width:180px;border-radius:4px"></td></tr>`).join("") || `<tr><td colspan=6>No activity detected</td></tr>`}</table>
      <div style="margin-top:6px">On-screen clock: ${cc ? `read ${cc.points.length}× ${cc.interval_s ? `(every ${cc.interval_s} s)` : ""}: ${cc.points[0].t}s→${esc(cc.points[0].clock)} … ${cc.points[cc.points.length - 1].t}s→${esc(cc.points[cc.points.length - 1].clock)}` + (cc.consistent ? ` <span class="chip ok">advances with playback</span>` : ` <span class="chip bad">jump: possible edit</span>`) : "not found"}
      · Sharpness median ${v.sharpness.median} ${v.sharpness.blurred_frames.length ? `<span class="chip sug">${v.sharpness.blurred_frames.length} blurred frames</span>` : `<span class="chip ok">no blurred frames</span>`}
      ${v.indicators.map((i) => `<div><span class="chip ${i.severity === "Major" ? "bad" : "sug"}">${esc(i.type)}</span> ${esc(i.text)}</div>`).join("")}
      ${v.overlay_text.length ? `<div>On-screen text: ${v.overlay_text.map((x) => `<span class="mono">${esc(x.text)}</span>`).join(", ")}</div>` : ""}</div>
      <div class="actions"><button class="small light" onclick="enhanceFrame('${o.file_id}', ${v.sharpness.blurriest_t}, this)">Enhance least-sharp frame (${v.sharpness.blurriest_t} s) – derived view</button></div>
      <div id="enh_${o.file_id}"></div>${descBlock(o.file_id)}${prov(o)}</div>`;
  }
  const images = ((S.data && S.data.files) || []).filter((f) => f.kind === "image");
  if (images.length) {
    html += `<div class="panel"><b>🧩 Deleted data in unallocated space</b>
      <div class="sub">A deleted file loses its name, but its blocks usually stay on the disk until something overwrites them.
      Each block is classified by <b>FragNet</b> (a local block classifier trained on this machine), then blocks are reassembled —
      including files whose blocks are <b>not next to each other</b>, which signature-only carvers cannot recover.
      The image is opened read-only. A file counts as recovered only when a real decoder opens it.</div>
      <div class="actions">${images.map((f) => `<button class="small gold" onclick="carveImage('${f.id}', this)">Recover deleted files from ${esc(f.name)}</button>`).join("")}</div>
      <div id="carveout"></div></div>`;
  }
  for (const o of outs.filter((o) => o.kind === "carving")) html += carvePanel(o.data, prov(o));
  for (const o of outs.filter((o) => o.kind === "transcript")) {
    const t = o.data;
    const notRepro = o.detail && o.detail.reproducible === false;
    html += `<div class="panel"><b>🗣 Transcript · ${esc(name(o.file_id))}</b> <span class="sub">· language ${esc(t.language)} (${Math.round(t.language_prob * 100)}%) · ${esc(t.model)}</span>
      ${notRepro ? `<div class="panel" style="background:#fff6e5;margin:8px 0"><b>Not bit-reproducible.</b> <span class="sub">The decoder retries unclear audio by sampling, which is not seeded, so re-running this recording may give different wording. The hashes below fix what <i>this</i> run produced. Treat the wording as an aid to review, not a verbatim record, and listen to the audio before relying on a line.</span></div>` : ""}
      <table class="t" style="margin-top:6px"><tr><th>Video time</th><th>Wall clock</th><th>Text</th><th>Confidence</th></tr>
      ${t.segments.map((g) => `<tr><td>${g.start}–${g.end} s</td><td>${esc(g.wall || "—")}</td><td>${esc(g.text)}</td>
        <td><span class="chip ${g.low_confidence ? "sug" : "ok"}">${Math.round(g.conf * 100)}%${g.low_confidence ? " · check" : ""}</span></td></tr>`).join("")}</table>${prov(o)}</div>`;
  }
  for (const cd of outs.filter((o) => o.kind === "cdr_analysis")) {
    const c = cd.data; if (!c.rows || !c.window) { html += `<div class="panel"><b>📡 ${esc(c.document || "CDR")}</b> · no dated call records could be read.</div>`; continue; }
    html += `<div class="panel"><b>📡 Tower dump / CDR analysis${c.document ? " · " + esc(c.document) : ""}</b> <span class="sub">· ${c.rows} records · ${c.in_window} in window ${esc(c.window[0])} – ${esc(c.window[1])} · ${c.unique_numbers} numbers</span>
      ${c.device_links.map((d) => `<div class="panel" style="background:#eef7f5;margin:8px 0"><b>Device match:</b> IMEI ${esc(d.imei)} (number ${esc(d.number)}) at ${esc(d.time)} on ${esc(d.tower)}
        = seized device of <b>${esc(d.file)}</b>. ${d.video_window ? (d.consistent_with_video ? `<span class="chip ok">consistent with video ${esc(d.video_window)}</span>` : `<span class="chip bad">${d.minutes_from_video} min from video</span>`) : ""} <span class="sub">(CDR row ${d.row})</span></div>`).join("")}
      ${c.target ? cdrTarget(c.target) : ""}
      <div class="grid3" ${c.target ? 'style="display:none"' : ""}><div><b>Strongest contact pairs</b><table class="t">${c.top_pairs.map((p) => `<tr><td>${esc(p.a)}</td><td>↔ ${esc(p.b)}</td><td>${p.calls}</td></tr>`).join("")}</table></div>
      <div><b>Most active numbers</b><table class="t">${c.top_numbers.slice(0, 8).map((n) => `<tr><td>${esc(n.number)}</td><td>${n.calls}</td><td>${esc(n.first)}–${esc(n.last)}</td></tr>`).join("")}</table></div></div>${prov(cd)}</div>`;
  }
  outs.filter((o) => o.kind === "bank_analysis").forEach((o) => { html += bankPanel(o, prov); });
  const en = outs.filter((o) => o.kind === "enhancement");
  if (en.length) html += `<div class="panel"><b>Derived enhancements</b>${en.map((o) => `<div>${esc(name(o.file_id))} @ ${o.detail.params.t}s</div>${prov(o)}`).join("")}</div>`;
  body.innerHTML = html;
}

function carvePanel(C, provHtml = "") {
  const rows = C.carved.map((r) => `<tr>
    <td>${r.recovered ? `<span class="chip ok">recovered</span>` : `<span class="chip sug">partial</span>`}</td>
    <td class="mono">${esc(r.file)}</td><td>${esc(r.kind)}</td><td>${r.bytes.toLocaleString()} B</td>
    <td>${r.fragmented ? `<span class="chip sug">${r.fragments} fragments</span> <span class="mono" style="font-size:11px">blocks ${esc(r.fragment_ranges.join(", "))}</span>`
      : `<span class="sub">one run of blocks</span>`}</td>
    <td>${esc(r.decoder_note)}</td>
    <td class="mono" style="font-size:11px">${esc(r.sha256.slice(0, 16))}…</td></tr>`).join("");
  const counts = Object.entries(C.block_counts).sort((a, b) => b[1] - a[1])
    .map(([k, v]) => `<span class="chip">${esc(k)} ${v}</span>`).join(" ");
  return `<div class="panel"><b>🧩 Recovered from ${esc(C.image)}</b>
    <span class="sub">· ${C.blocks} blocks of ${C.block_bytes} B · ${C.recovered} of ${C.carved.length} candidates opened by a decoder</span>
    <div style="margin-top:6px">What the classifier saw: ${counts}</div>
    <table class="t" style="margin-top:6px"><tr><th>Status</th><th>File</th><th>Type</th><th>Size</th><th>Layout on disk</th><th>Decoder check</th><th>SHA-256</th></tr>${rows}</table>
    <div class="sub" style="margin-top:6px">${esc(C.limits)}</div>${provHtml}</div>`;
}

async function carveImage(fid, btn) {
  btn.disabled = true;
  const was = btn.textContent;
  btn.textContent = "Classifying every block and reassembling…";
  try {
    await api(`/api/cases/${S.cid}/files/${fid}/carve`, { method: "POST" });
    S.aiOut = null;              // the stored result is the one we render
    await tabAI();
    return;
  } catch (e) {
    $("#carveout").innerHTML = `<div class="panel bad">${esc(e.message || e)}</div>`;
  }
  btn.disabled = false;
  btn.textContent = was;
}

function descBlock(fid) {
  const d = (S.aiOut || []).find((o) => o.kind === "video_description" && o.file_id === fid);
  const btn = `<button class="small light" onclick="describeOne('${fid}', this)">📝 ${d ? "Describe again" : "Describe in sentences (local vision AI)"}</button>`;
  if (!d) return `<div class="actions">${btn}</div>`;
  const v = d.data;
  return `<div class="panel" style="background:#f7f4ff;margin-top:8px"><b>📝 What happens (local vision AI · ${esc(v.model)})</b>
    ${v.segments.map((g) => `<div style="margin-top:6px"><span class="mono">${g.start}–${g.end} s${g.wall ? " · " + esc(g.wall) : ""}</span>
      <div style="font-size:15px">${esc(g.description || "—")}</div>
      ${g.people.length ? `<div class="sub">People: ${g.people.map((p) => esc((p.appearance || "?") + " — " + (p.action || "?"))).join("; ")}</div>` : ""}
      ${g.objects.length ? `<div class="sub">Objects: ${g.objects.map((x) => esc(typeof x === "string" ? x : (x.description || x.type || x.name || JSON.stringify(x)))).join(", ")}</div>` : ""}
      ${g.setting ? `<div class="sub">Setting: ${esc(g.setting)}</div>` : ""}
      ${g.uncertain.length ? `<div class="sub">Unclear: ${g.uncertain.map((x) => esc(typeof x === "string" ? x : JSON.stringify(x))).join(", ")}</div>` : ""}
      <div class="sub">from frames at ${g.frames_at.join(", ")} s</div></div>`).join("")}
    <div class="sub" style="margin-top:6px">⚠ ${esc(v.note)} · ${v.seconds}s</div>${btn}</div>`;
}

async function describeOne(fid, btn) {
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span> Looking at the frames…`;
  try { await post(`/api/cases/${S.cid}/files/${fid}/describe`); S.aiOut = null; tabAI(); }
  catch (e) { toast(e.message); btn.disabled = false; btn.textContent = "📝 Describe in sentences (local vision AI)"; }
}

async function describeAll(btn) {
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span> Describing every video (about 10–20 s each)…`;
  try { await post(`/api/cases/${S.cid}/describe-all`); S.aiOut = null; tabAI(); }
  catch (e) { toast(e.message); btn.disabled = false; btn.textContent = "📝 Describe every video in sentences (local vision AI)"; }
}

async function enhanceFrame(fid, t, btn) {
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span> Enhancing…`;
  try {
    const r = await post(`/api/cases/${S.cid}/files/${fid}/enhance?t=${t}`);
    $(`#enh_${fid}`).innerHTML = `<div class="grid3" style="margin-top:8px">
      <div><b>Original frame (evidence)</b><img src="data:image/png;base64,${r.original}" style="width:100%"></div>
      <div><b>Enhanced (DERIVED, not evidence)</b><img src="data:image/png;base64,${r.enhanced}" style="width:100%"></div></div>
      <div class="sub">${esc(r.params.method)} · sharpness ${r.params.sharpness_before} → ${r.params.sharpness_after} · recorded as ${r.id}.
      Enhancement cannot recover detail that was never recorded.</div>`;
    S.aiOut = null;
  } catch (e) { toast(e.message); }
  btn.disabled = false;
  btn.textContent = "Enhance again";
}

/* ---------------------------------------------------------------- Chronos */
async function tabChronos() {
  const body = $("#tabbody");
  if (!S.aiOut) { body.innerHTML = `<div class="panel">Loading…</div>`; S.aiOut = await api(`/api/cases/${S.cid}/ai`); }
  const row = S.aiOut.find((o) => o.kind === "chronos");
  if (!row) { body.innerHTML = `<div class="panel">Chronos needs at least one recording in a case.</div>`; return; }
  const C = row.data;
  const mode = C.mode || "absolute";
  const tlabel = mode === "absolute" ? "True time (IST)" : mode === "relative" ? "Baseline time" : "Device time";
  const hhmm = (s) => (s || "").slice(11, 21);
  const devs = C.devices.map((d) => `<tr><td><b>${esc(d.name)}</b><div class="sub">${esc(d.clock_source)}</div></td>
    <td class="mono">${esc(hhmm(d.shows_at_start))}</td><td class="mono"><b>${esc(hhmm(d.true_at_start) || "—")}</b></td>
    <td><b>${esc(d.offset_text)}</b> <span class="sub">± ${d.sigma_s} s</span></td><td>${d.anchors}</td>
    <td><span class="chip ${d.status.startsWith("cannot") ? "bad" : d.status === "corrected" || d.status.startsWith("baseline") || d.status.startsWith("checked") ? "sug" : "ok"}">${esc(d.status)}</span>
      ${d.clock_integrity === "INCONSISTENT" ? `<div><span class="chip bad">clock not continuous</span></div>` : ""}
      ${d.phone_metadata && !d.confirmed && C.raw ? `<div><button class="small light" onclick="confirmClock('${d.file_id}')">Confirm this phone clock…</button></div>` : ""}</td></tr>`).join("");
  const modeTxt = { absolute: ["ok", "Real time established"], relative: ["sug", "Relative timeline only"], single: ["sug", "Single recording"], unlinked: ["sug", "Recordings not linked"] }[mode];
  const refs = (C.references || []).map((a) => `<li><span class="chip ok">reference</span> ${esc((C.anchors.find((x) => x.anchor_id === a.id) || {}).detail || a.source)}
    <span class="sub">${esc(a.id)}</span> <button class="small light" onclick="delAnchor('${a.id}')">remove</button></li>`).join("");
  const devOpts = C.devices.map((d) => `<option value="${d.file_id}">${esc(d.name)}</option>`).join("");
  const anchors = C.anchors.filter((a) => a.type !== "reference").map((a) => `<li><span class="chip ${a.fits === false ? "bad" : a.corroborated === false ? "sug" : "ok"}">${esc(a.type)}</span> ${esc(a.detail)}
    ${a.fits === false ? `<b>does not fit (${a.residual_sigma}σ)</b>` : ""}</li>`).join("");
  const checks = C.checks.map((c) => `<li><span class="chip ${c.weak ? "sug" : c.ok ? "ok" : "bad"}">${c.weak ? "lead only" : c.ok ? "consistent" : "conflict"}</span> ${esc(c.text)}</li>`).join("") || "<li class='sub'>none</li>";
  const icon = { person: "🧍", call: "📞", speech: "🗣", anchor: "⚡" };
  const tl = C.timeline.map((x) => `<tr class="${x.kind === "call" && !x.subject?.startsWith("90000444") ? "muted" : ""}">
    <td class="mono"><b>${esc(x.time.slice(11, 21))}</b>${x.raw && x.raw.slice(11, 19) !== x.time.slice(11, 19) ? `<div class="sub">device showed ${esc(x.raw.slice(11, 19))}</div>` : ""}</td>
    <td>${icon[x.kind] || "•"} ${esc(x.text)}</td><td class="sub">${esc(x.source)}${x.t != null ? ` @ ${x.t}s` : ""}${x.row ? ` · row ${x.row}` : ""}</td>
    <td class="sub">${esc(x.confidence || "")}</td></tr>`).join("");
  body.innerHTML = `
  <div class="panel" style="background:#f4f7fb"><b>Test a statement against all the evidence.</b>
    Type what the accused, a witness or the chargesheet says. TraceSure proposes how to read it, you correct it, and fixed rules give the verdict on the clock-corrected timeline, citing every frame and record.
    <textarea id="stmt" rows="2" style="width:100%;margin-top:8px;box-sizing:border-box">The accused says he left the market at 8:50 pm and never entered the shop after that. He was wearing a red shirt.</textarea>
    <div class="actions"><button class="gold small" id="parseBtn">Read statement</button></div>
    <div id="claimForm"></div><div id="claimRes"></div></div>
  <div class="panel" style="border-width:2px"><span class="chip ${modeTxt[0]}" style="font-size:15px">${modeTxt[1]}</span> ${esc(C.summary || "")}
    ${(C.cannot_establish || []).length ? `<div style="margin-top:6px"><b>Not established:</b><ul>${C.cannot_establish.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>` : ""}
    ${(C.notes || []).map((x) => `<div class="sub">ⓘ ${esc(x)}</div>`).join("")}
    <div style="margin-top:6px"><b>Trusted time references</b> <span class="sub">· entered and confirmed by an officer; only these fix real time</span>
      <ul>${refs || "<li class='sub'>none yet</li>"}</ul>
      ${C.raw ? `<details><summary><b>+ Add a trusted time anchor</b></summary>
      <div class="row" style="gap:6px;flex-wrap:wrap;align-items:center;margin-top:6px">
        <span>Recording</span><select id="taFile">${devOpts}</select>
        <span>its clock showed</span><input id="taShown" placeholder="20:13:00" size="10">
        <span>when</span><input id="taSrc" placeholder="bank transaction record" size="22">
        <span>records</span><input id="taRef" placeholder="2026-11-20 21:00:00" size="19">
        <span>±</span><input id="taUnc" value="5" size="3"><span>s</span>
        <input id="taNote" placeholder="document / exhibit reference" size="24">
        <button class="small gold" onclick="addAnchor()">Confirm matching event</button></div>
      <div class="sub">Use the same moment in both: e.g. the card swipe seen on CCTV and the bank's transaction time, or the DVR clock photographed against a phone at seizure.</div></details>` : `<div class="sub">Re-run the analysis once to enable time anchors for this case.</div>`}
      <div id="taMsg"></div></div></div>
  <div class="panel"><b>⏱ Device clocks reconciled</b> <span class="sub">· ${esc(C.method)}</span>
    <table class="t" style="margin-top:6px"><tr><th>Device</th><th>Its clock showed</th><th>${tlabel}</th><th>Error</th><th>Anchors</th><th>Status</th></tr>${devs}</table>
    <div class="grid3" style="margin-top:8px"><div><b>Anchors (shared moments)</b><ul>${anchors}</ul></div><div><b>Independent checks</b><ul>${checks}</ul></div></div></div>
  <div class="panel"><b>${mode === "absolute" ? "One corrected case timeline" : mode === "relative" ? "One aligned timeline (baseline clock, not verified real time)" : "Timeline on the device's own clock"}</b><div class="scroll" style="max-height:420px"><table class="t"><tr><th>${tlabel}</th><th>Event</th><th>Source</th><th>Basis</th></tr>${tl}</table></div></div>
  <div class="sub mono">${row.id} · output ${row.output_sha256.slice(0, 16)}… ${row.output_hash_ok ? "· hash verified" : "· HASH MISMATCH"}</div>`;
  $("#parseBtn").onclick = parseClaim;
}

async function addAnchor() {
  try {
    const r = await post(`/api/cases/${S.cid}/time-anchors`, { file_id: $("#taFile").value, kind: "event", displayed: $("#taShown").value,
      reference: $("#taRef").value, uncertainty_s: parseFloat($("#taUnc").value) || 1, source: $("#taSrc").value, note: $("#taNote").value });
    S.aiOut = null; await tabChronos(); $("#taMsg").innerHTML = `<div class="sub">✓ ${esc(r.summary)}</div>`;
  } catch (e) { $("#taMsg").innerHTML = `<div class="chip bad">${esc(e.message || e)}</div>`; }
}

async function confirmClock(fid) {
  const how = prompt("How was this phone's clock checked against network time? (e.g. 'phone settings show automatic network time, photographed at seizure')");
  if (!how) return;
  try {
    const r = await post(`/api/cases/${S.cid}/time-anchors`, { file_id: fid, kind: "confirm", source: how, uncertainty_s: 1 });
    S.aiOut = null; await tabChronos(); $("#taMsg").innerHTML = `<div class="sub">✓ ${esc(r.summary)}</div>`;
  } catch (e) { alert(e.message || e); }
}

async function delAnchor(aid) {
  if (!confirm("Remove this time reference? Chronos will re-solve without it (the removal is logged).")) return;
  await api(`/api/cases/${S.cid}/time-anchors/${aid}`, { method: "DELETE" });
  S.aiOut = null; await tabChronos();
}

async function parseClaim() {
  const r = await post(`/api/cases/${S.cid}/claims/parse`, { text: $("#stmt").value });
  const c = r.claim;
  const opt = (v, cur) => `<option value="${esc(v)}" ${v === cur ? "selected" : ""}>${esc(v)}</option>`;
  $("#claimForm").innerHTML = `<div class="row" style="gap:6px;flex-wrap:wrap;margin-top:8px;align-items:center">
    <span>Who</span><select id="cSub">${r.subjects.map((s) => opt(s, c.subject)).join("")}</select>
    <span>was</span><select id="cPol">${opt("absent", c.polarity)}${opt("present", c.polarity)}</select>
    <span>at</span><select id="cPlace"><option value="">anywhere covered</option>${r.places.map((p) => `<option value="${p.id}" ${p.id === c.place ? "selected" : ""}>${esc(p.label)}</option>`).join("")}</select>
    <span>from</span><input id="cFrom" value="${esc(c.from || "")}" size="18"><span>to</span><input id="cTo" value="${esc(c.to || "")}" size="18">
    <button class="small gold" id="testBtn">Test against evidence</button></div>
    <div class="sub">Proposed reading of the statement. Check and correct it before testing.</div>`;
  $("#testBtn").onclick = testClaim;
}

async function testClaim() {
  const claim = { subject: $("#cSub").value, polarity: $("#cPol").value, place: $("#cPlace").value || null, from: $("#cFrom").value, to: $("#cTo").value };
  const r = await post(`/api/cases/${S.cid}/claims/test`, { text: $("#stmt").value, claim });
  const col = { CONTRADICTED: "bad", SUPPORTED: "ok", "NOT COVERED": "sug", INCOMPLETE: "sug" }[r.verdict];
  $("#claimRes").innerHTML = `<div class="panel" style="margin-top:8px;border-width:2px">
    <div style="font-size:20px"><span class="chip ${col}" style="font-size:18px">${esc(r.verdict)}</span></div>
    <p>${esc(r.reason || "")}</p>
    ${(r.evidence || []).length ? `<table class="t"><tr><th>True time</th><th>Evidence</th><th>Source</th><th>Basis</th></tr>${r.evidence.map((e) => `<tr><td class="mono"><b>${esc(e.time)}</b>${e.raw_time && e.raw_time !== e.time ? `<div class="sub">device showed ${esc(e.raw_time)}</div>` : ""}</td><td>${esc(e.text)}</td><td>${esc(e.source)}${e.t != null ? ` @ ${e.t}s` : ""}${e.row ? ` · row ${e.row}` : ""}</td><td class="sub">${esc(e.confidence || "")}</td></tr>`).join("")}</table>` : ""}
    ${r.clock_note ? `<div class="panel" style="background:#fbf6ec;margin-top:8px">⚠ ${esc(r.clock_note)}</div>` : ""}
    <div class="sub">${esc(r.rule || "")} · recorded as ${esc(r.id || "")}</div></div>`;
  S.aiOut = null;
}


// ---------------------------------------------------------------- CDR (one subscriber) and bank statements
const inr = (v) => v == null ? "—" : "₹" + Number(v).toLocaleString("en-IN", { maximumFractionDigits: 2 });
const mins = (s) => s >= 60 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${s} s`;

function cdrTarget(t) {
  const maxH = Math.max(...t.hours, 1);
  const bars = t.hours.map((h, i) => `<div title="${i}:00 · ${h} calls" style="flex:1;display:flex;flex-direction:column;justify-content:flex-end;align-items:center">
    <div style="width:80%;height:${Math.round(60 * h / maxH)}px;background:${i >= 23 || i < 5 ? "#c0504d" : "#2f6f8f"};border-radius:2px"></div><span class="sub" style="font-size:9px">${i}</span></div>`).join("");
  const tbl = (rows) => `<table class="t"><tr><th>Number</th><th>Calls</th><th>Talk time</th><th>In / Out / SMS</th><th>First – last</th></tr>${rows.map((r) =>
    `<tr><td class="mono">${esc(r.number)}</td><td>${r.calls}</td><td>${mins(r.secs)}</td><td>${r.in} / ${r.out} / ${r.sms}</td><td class="sub">${esc(r.first)} – ${esc(r.last)}</td></tr>`).join("")}</table>`;
  return `<div class="panel" style="background:#f4f8fb;margin:8px 0"><b>Subscriber CDR</b> · number <span class="mono">${esc(t.number)}</span>
    · ${esc(t.period[0])} – ${esc(t.period[1])} · ${t.calls} records · ${t.unique_contacts} contacts · ${t.talk_minutes} min talk
    <div class="sub">${Object.entries(t.types).map(([k, v]) => `${esc(k)} ${v}`).join(" · ")}</div></div>
    <div class="grid3"><div><b>Top contacts by number of calls</b>${tbl(t.top_by_calls)}</div>
    <div><b>Top contacts by talk time</b>${tbl(t.top_by_duration)}</div></div>
    <div class="grid3" style="margin-top:8px"><div><b>Handsets used (IMEI)</b> ${t.handsets.length > 1 ? `<span class="chip sug">${t.handsets.length} handsets: check the change</span>` : ""}
      <table class="t"><tr><th>IMEI</th><th>Calls</th><th>First – last used</th></tr>${t.handsets.map((h) => `<tr><td class="mono">${esc(h.imei)}</td><td>${h.calls}</td><td class="sub">${esc(h.first)} – ${esc(h.last)}</td></tr>`).join("")}</table></div>
    <div><b>Most used cell sites</b><table class="t"><tr><th>Cell (CGI)</th><th>Calls</th><th>Lat / Long</th><th>First – last</th></tr>${t.top_cells.map((c) =>
      `<tr><td class="mono">${esc(c.cell)}</td><td>${c.calls}</td><td class="sub">${c.lat ? esc(c.lat + ", " + c.lon) : "—"}</td><td class="sub">${esc(c.first)} – ${esc(c.last)}</td></tr>`).join("")}</table></div></div>
    <div style="margin-top:8px"><b>Calls by hour of day</b> <span class="sub">(red = 23:00–05:00)</span><div style="display:flex;gap:2px;height:76px;margin-top:4px">${bars}</div></div>
    ${t.night_contacts.length ? `<div style="margin-top:6px"><b>Night contacts (23:00–05:00):</b> ${t.night_contacts.map((n) => `<span class="mono">${esc(n.number)}</span> (${n.night})`).join(", ")}</div>` : ""}
    ${cdrMore(t)}
    ${t.silent_gaps.length ? `<div class="sub" style="margin-top:4px"><b>No activity for more than 3 days:</b> ${t.silent_gaps.map((g) => `${esc(g.from)} → ${esc(g.to)} (${g.days} d)`).join("; ")}</div>` : ""}`;
}

function bankPanel(o, prov) {
  const b = o.data;
  if (!b.rows) return `<div class="panel"><b>🏦 Bank statement</b> <span class="sub">· no transactions could be read</span>${prov(o)}</div>`;
  const bc = b.balance_check;
  const row = (x) => `<tr><td>${esc(x.date)}</td><td>${x.debit ? `<span style="color:#b03a2e">−${inr(x.debit)}</span>` : `<span style="color:#1e7d4f">+${inr(x.credit)}</span>`}</td><td>${esc(x.channel)}</td><td>${esc(x.party)}</td><td class="sub">row ${x.row}</td></tr>`;
  return `<div class="panel"><b>🏦 Bank statement analysis</b> <span class="sub">· ${esc(b.document || "")} · ${b.rows} transactions · ${esc(b.period[0])} – ${esc(b.period[1])}</span>
    <div class="grid3" style="margin:8px 0"><div class="panel"><div class="sub">Money in</div><b style="color:#1e7d4f">${inr(b.money_in)}</b></div>
      <div class="panel"><div class="sub">Money out</div><b style="color:#b03a2e">${inr(b.money_out)}</b></div>
      <div class="panel"><div class="sub">Opening → closing balance</div><b>${inr(b.opening_balance)} → ${inr(b.closing_balance)}</b></div></div>
    <div>${bc.checked ? (bc.ok ? `<span class="chip ok">Balance carries forward on all ${bc.checked} rows</span>` : `<span class="chip bad">Balance breaks at ${bc.breaks.length} row(s)</span>`) : `<span class="chip sug">No balance column: continuity not checked</span>`}
      ${b.flags.map((f) => `<div style="margin-top:4px">⚠ ${esc(f)}</div>`).join("")}</div>
    ${bc.breaks.length ? `<table class="t" style="margin-top:6px"><tr><th>Row</th><th>Date</th><th>Expected balance</th><th>Printed</th><th>Difference</th><th>Narration</th></tr>${bc.breaks.map((x) =>
      `<tr><td>${x.row}</td><td>${esc(x.date)}</td><td>${inr(x.expected)}</td><td>${inr(x.printed)}</td><td><b>${inr(x.difference)}</b></td><td class="sub">${esc(x.narration)}</td></tr>`).join("")}</table>` : ""}
    <div class="grid3" style="margin-top:8px"><div><b>Top counterparties</b> <span class="sub">(name as written in the narration)</span><table class="t"><tr><th>Party</th><th>In</th><th>Out</th><th>Txns</th></tr>${b.top_parties.map((p) =>
      `<tr><td>${esc(p.party)}</td><td>${inr(p.in)}</td><td>${inr(p.out)}</td><td>${p.count}</td></tr>`).join("")}</table></div>
    <div><b>Largest transactions</b><table class="t">${b.largest.map(row).join("")}</table></div></div>
    <div class="grid3" style="margin-top:8px"><div><b>By month</b><table class="t"><tr><th>Month</th><th>In</th><th>Out</th><th>Txns</th></tr>${b.months.map((m) => `<tr><td>${esc(m.month)}</td><td>${inr(m.in)}</td><td>${inr(m.out)}</td><td>${m.count}</td></tr>`).join("")}</table></div>
    <div><b>By channel</b><table class="t"><tr><th>Channel</th><th>In</th><th>Out</th><th>Txns</th></tr>${b.channels.map((m) => `<tr><td>${esc(m.channel)}</td><td>${inr(m.in)}</td><td>${inr(m.out)}</td><td>${m.count}</td></tr>`).join("")}</table>
      <div class="sub" style="margin-top:4px">Cash: deposits ${inr(b.cash.deposits)} · withdrawals ${inr(b.cash.withdrawals)} (${b.cash.count} txns)</div></div></div>
    ${b.pass_through.length ? `<div style="margin-top:8px"><b>Money in and straight out (within 48 h)</b><table class="t"><tr><th>Date in</th><th>From</th><th>In</th><th>Out</th><th>Out by</th><th>Rows</th></tr>${b.pass_through.map((p) =>
      `<tr><td>${esc(p.date)}</td><td>${esc(p.from)}</td><td>${inr(p.in)}</td><td>${inr(p.out)}</td><td>${esc(p.out_date)}</td><td class="sub">${p.row} → ${p.out_by_row}</td></tr>`).join("")}</table></div>` : ""}
    ${b.cash.near_pan_limit.length ? `<div style="margin-top:8px"><b>Cash deposits just under ₹50,000</b><table class="t">${b.cash.near_pan_limit.map(row).join("")}</table></div>` : ""}
    ${b.phones.length ? `<div style="margin-top:8px"><b>Phone numbers in narrations</b> ${b.phones.map((p) => `<span class="chip ${p.in_cdr ? "bad" : "sug"}">${esc(p.number)} ×${p.count}${p.in_cdr ? " · in call records" : ""}</span>`).join(" ")}</div>` : ""}
    <div class="sub" style="margin-top:6px">Leads for an investigator, not conclusions. Every item gives its statement row.</div>${prov(o)}</div>`;
}


function cdrMore(t) {
  if (!t.devices) return "";
  const T = (head, rows) => `<table class="t"><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr>${rows.join("")}</table>`;
  const maps = (la, lo) => `<span class="mono">${la}, ${lo}</span>`;  // offline tool: no map service is called
  return `
    <div class="grid3" style="margin-top:8px"><div><b>Handset + SIM pairs</b> ${t.device_changes.length ? `<span class="chip bad">${t.device_changes.length} change(s)</span>` : ""}
      ${T(["IMEI", "IMSI", "Calls", "First – last"], t.devices.map((d) => `<tr><td class="mono">${esc(d.imei)}</td><td class="mono">${esc(d.imsi)}</td><td>${d.calls}</td><td class="sub">${esc(d.first)} – ${esc(d.last)}</td></tr>`))}
      ${t.device_changes.map((c) => `<div class="sub">⚠ ${esc(c.time)}: changed ${esc(c.what)} (last old use ${esc(c.last_before)}, CDR row ${c.row})</div>`).join("")}</div>
    <div><b>Where the phone was</b> <span class="sub">(cell positions grouped to ~1 km)</span>
      ${T(["Location", "Calls", "Days", "Cells", "First – last"], t.places.map((p) => `<tr><td>${maps(p.lat, p.lon)}</td><td>${p.calls}</td><td>${p.days}</td><td>${p.cells}</td><td class="sub">${esc(p.first)} – ${esc(p.last)}</td></tr>`))}</div></div>
    <div class="grid3" style="margin-top:8px"><div><b>Movement between circles (roaming network)</b>
      ${T(["Circle", "From", "To", "Calls"], t.movement.map((m) => `<tr><td>${esc(m.circle)}</td><td>${esc(m.from)}</td><td>${esc(m.to)}</td><td>${m.calls}</td></tr>`))}</div>
    <div><b>SMS senders</b> <span class="sub">(banks, wallets and services the number deals with)</span>
      ${T(["Sender", "Messages"], t.sms_senders.map((x) => `<tr><td class="mono">${esc(x.sender)}</td><td>${x.count}</td></tr>`))}</div></div>
    <div class="grid3" style="margin-top:8px"><div><b>Contacts' operators</b>
      ${T(["Operator / circle", "Calls"], t.contact_operators.map((x) => `<tr><td>${esc(x.operator)}</td><td>${x.calls}</td></tr>`))}</div>
    <div><b>Busiest days</b> <span class="sub">(active on ${t.active_days} days · ${t.zero_duration_calls} unanswered/zero-second calls)</span>
      ${T(["Date", "Records"], t.busiest_days.map((x) => `<tr><td>${esc(x.date)}</td><td>${x.calls}</td></tr>`))}
      ${t.forwarded_to.length ? `<div style="margin-top:6px"><b>Calls forwarded to:</b> ${t.forwarded_to.map((x) => `<span class="mono">${esc(x.number)}</span> (${x.calls})`).join(", ")}</div>` : `<div class="sub" style="margin-top:6px">No call forwarding in this record.</div>`}
      ${t.vowifi_ips.length ? `<div style="margin-top:6px"><b>Wi-Fi calling IPs:</b> ${t.vowifi_ips.map((x) => `<span class="mono">${esc(x.ip)}</span> (${x.calls})`).join(", ")} <span class="sub">(ask the ISP who held the IP at that time)</span></div>` : ""}</div></div>`;
}


// ---------------------------------------------------------------- case chat (local AI, grounded, streamed)
const CHAT = {};
function chatDock(cid) {
  let dock = document.getElementById("chatDock");
  if (!dock) {
    dock = document.createElement("div");
    dock.id = "chatDock";
    document.body.appendChild(dock);
  }
  dock.dataset.cid = cid;
  CHAT[cid] = CHAT[cid] || [];
  const open = dock.classList.contains("open");
  dock.innerHTML = `
    <style>
      #chatDock{position:fixed;right:20px;bottom:20px;z-index:50;font-size:14px}
      #chatDock .cbtn{background:#173a5e;color:#fff;border:0;border-radius:24px;padding:12px 18px;box-shadow:0 4px 14px #0003;cursor:pointer}
      #chatDock .cwin{display:none;width:420px;height:560px;background:#fff;border-radius:12px;box-shadow:0 8px 30px #0004;flex-direction:column;overflow:hidden}
      #chatDock.open .cwin{display:flex} #chatDock.open .cbtn{display:none}
      #chatDock .chd{background:#173a5e;color:#fff;padding:10px 14px;display:flex;justify-content:space-between;align-items:center}
      #chatDock .cmsgs{flex:1;overflow:auto;padding:12px;background:#f6f8fa}
      #chatDock .m{margin:6px 0;padding:8px 11px;border-radius:10px;white-space:pre-wrap;line-height:1.45;max-width:92%}
      #chatDock .u{background:#173a5e;color:#fff;margin-left:auto} #chatDock .a{background:#fff;border:1px solid #e1e6eb}
      #chatDock .cin{display:flex;gap:6px;padding:8px;border-top:1px solid #e1e6eb} #chatDock .cin textarea{flex:1;resize:none;height:42px}
      #chatDock .sugg button{font-size:12px;margin:2px;padding:4px 8px}
    </style>
    <button class="cbtn" id="chatOpen">💬 Ask about this case</button>
    <div class="cwin">
      <div class="chd"><div><b>Case assistant</b><div style="font-size:11px;opacity:.8">Local AI · answers only from this case · cites rules and rows</div></div>
        <span><button class="small light" id="chatClear" title="Clear">⟲</button> <button class="small light" id="chatClose">✕</button></span></div>
      <div class="cmsgs" id="chatMsgs"></div>
      <div class="sugg" style="padding:4px 8px">${["Explain the problems in this case simply", "What should I verify first?", "Which numbers look suspicious and why?", "इस केस की समस्याएँ सरल भाषा में बताइए"]
        .map((q) => `<button class="light" data-q="${esc(q)}">${esc(q)}</button>`).join("")}</div>
      <div class="cin"><textarea id="chatQ" placeholder="Ask anything about this case, a finding (e.g. P3) or a phone number…"></textarea><button id="chatSend">Send</button></div>
    </div>`;
  if (open) dock.classList.add("open");
  const draw = () => {
    const box = document.getElementById("chatMsgs");
    if (!box) return;
    box.innerHTML = CHAT[cid].length ? CHAT[cid].map((m) => `<div class="m ${m.role === "user" ? "u" : "a"}">${esc(m.content)}</div>`).join("")
      : `<div class="sub">Ask in English or Hindi. The assistant sees this case's findings, records and summaries, and nothing else. It suggests what to check; a human decides.</div>`;
    box.scrollTop = box.scrollHeight;
  };
  draw();
  const send = async (q) => {
    q = (q || "").trim();
    if (!q || dock.dataset.busy) return;
    dock.dataset.busy = "1";
    const hist = CHAT[cid].slice(-6);
    CHAT[cid].push({ role: "user", content: q }, { role: "assistant", content: "…" });
    draw();
    const msg = CHAT[cid][CHAT[cid].length - 1];
    try {
      const r = await fetch(`/api/cases/${cid}/chat`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ question: q, history: hist }) });
      if (!r.ok) throw new Error((await r.text()) || r.statusText);
      const rd = r.body.getReader(), dec = new TextDecoder();
      msg.content = "";
      for (;;) {
        const { done, value } = await rd.read();
        if (done) break;
        msg.content += dec.decode(value, { stream: true });
        const box = document.getElementById("chatMsgs"); if (box && dock.dataset.cid === cid) { const last = box.lastElementChild; if (last) last.textContent = msg.content; box.scrollTop = box.scrollHeight; }
      }
    } catch (e) { msg.content = "Error: " + e.message; }
    delete dock.dataset.busy;
    if (dock.dataset.cid === cid) draw();
  };
  $("#chatOpen").onclick = () => { dock.classList.add("open"); $("#chatQ").focus(); };
  $("#chatClose").onclick = () => dock.classList.remove("open");
  $("#chatClear").onclick = () => { CHAT[cid] = []; draw(); };
  $("#chatSend").onclick = () => { const q = $("#chatQ").value; $("#chatQ").value = ""; send(q); };
  $("#chatQ").onkeydown = (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("#chatSend").click(); } };
  dock.querySelectorAll(".sugg button").forEach((b) => (b.onclick = () => send(b.dataset.q)));
}
