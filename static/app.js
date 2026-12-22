/* TraceSure web UI — plain JavaScript, no build step. */
const $ = (s, el = document) => el.querySelector(s);
const esc = (s) => String(s ?? "—").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const api = async (url, opt = {}) => {
  const r = await fetch(url, opt);
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
  return r.headers.get("content-type")?.includes("json") ? r.json() : r;
};
const post = (url, body) => api(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });

let LANG = "en";
try { LANG = localStorage.getItem("ts_lang") || "en"; } catch (e) {}
const I18N = {
  en: {
    tagline: "AI proposes · rules verify · a human decides", verifyReport: "Verify a report", findings: "Findings", ledger: "Evidence ledger",
    lineage: "Lineage", documents: "Documents", audit: "Audit log", files: "Evidence files", docs: "Documents", critical: "Critical",
    major: "Major", minor: "Minor", completeness: "Completeness", time: "Processing time", report: "Verification report", seal: "Create Court-Ready Seal",
    explain: "Explanation", fix: "What to do", sources: "Sources compared", accept: "Accept", fixed: "Mark fixed", dismiss: "Dismiss",
    reopen: "Reopen", aiExplain: "Explain with local AI", confirm: "Confirm link", reject: "Reject link", draft: "§63 draft",
    disclaimer: "TraceSure checks that records are consistent. It does not declare evidence authentic, tampered or admissible.",
  },
  hi: {
    tagline: "AI सुझाव देता है · नियम जाँचते हैं · निर्णय मनुष्य लेता है", verifyReport: "रिपोर्ट सत्यापित करें", findings: "निष्कर्ष",
    ledger: "साक्ष्य सूची", lineage: "वंशावली", documents: "दस्तावेज़", audit: "ऑडिट लॉग", files: "साक्ष्य फ़ाइलें", docs: "दस्तावेज़",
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

async function route() {
  const h = location.hash || "#home";
  if (h.startsWith("#case/")) {
    const [path, qs] = h.split("?");
    const cid = path.split("/")[1];
    const q = new URLSearchParams(qs || "");
    if (S.cid !== cid || !S.data) {
      S = { cid, data: null, tab: "findings", sel: null, ai: {} };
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
window.addEventListener("hashchange", route);

/* ------------------------------------------------------------------- home */
async function renderHome() {
  const st = await api("/api/status").catch(() => ({ ai: {} }));
  const ai = st.ai || {};
  $("#app").innerHTML = `
  <section class="hero">
    <h1>TraceSure</h1>
    <p>Checks a digital evidence package before it goes to court: every file, hash, inventory entry and BSA §63 certificate must describe the same evidence. Conflicts are shown side by side with their source, explained in English or Hindi, with a concrete fix.</p>
    <div class="row">
      <button class="gold" id="demoBtn">▶ Run the demo case (8 planted errors)</button>
    </div>
  </section>
  <div class="grid3">
    <div class="panel"><h3>Upload an evidence package</h3>
      <div class="drop">
        <p class="muted">Pick a folder holding the evidence files (video/audio) and the documents (certificates as PDF or scans, inventory and hash reports as CSV/XLSX).</p>
        <input type="text" id="caseName" placeholder="Case name" value="Uploaded case" style="width:100%;margin-bottom:8px">
        <input type="file" id="folder" webkitdirectory multiple><br><br>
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
  $("#upBtn").onclick = async (e) => {
    const files = $("#folder").files;
    if (!files.length) return toast("Choose a folder first");
    const fd = new FormData();
    fd.append("name", $("#caseName").value || "Uploaded case");
    for (const f of files) fd.append("files", f, f.webkitRelativePath || f.name);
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
  const D = S.data, c = D.case, info = c.info;
  const open = D.findings.filter((f) => f.status === "open").length;
  $("#app").innerHTML = `
  <div class="casehead">
    <div><h2>${esc(c.name)}</h2><div class="sub">Case ${c.id} · ruleset ${esc(info.ruleset)} · audit chain ${D.audit.valid ? `<span class="chip ok">intact · ${D.audit.count} events</span>` : `<span class="chip bad">BROKEN</span>`} · ${open} open</div></div>
    <div class="actions" style="margin:0"><button class="light" id="repBtn">${t("report")}</button><button class="gold" id="sealBtn">🔏 ${t("seal")}</button></div>
  </div>
  <div class="stats">
    <div class="stat"><div class="v">${info.files}</div><div class="l">${t("files")}</div></div>
    <div class="stat"><div class="v">${info.documents}</div><div class="l">${t("docs")}</div></div>
    <div class="stat crit"><div class="v">${info.counts.Critical}</div><div class="l">${t("critical")}</div></div>
    <div class="stat major"><div class="v">${info.counts.Major}</div><div class="l">${t("major")}</div></div>
    <div class="stat minor"><div class="v">${info.counts.Minor}</div><div class="l">${t("minor")}</div></div>
    <div class="stat"><div class="v">${info.completeness}%</div><div class="l">${t("completeness")}</div></div>
    <div class="stat"><div class="v">${info.timing.total}s</div><div class="l">${t("time")}</div></div>
  </div>
  <div class="tabs">${["findings", "ledger", "lineage", "documents", "audit"].map((k) => `<button data-tab="${k}" class="${S.tab === k ? "on" : ""}">${t(k)}</button>`).join("")}</div>
  <div id="tabbody"></div>
  <p class="note">${t("disclaimer")}</p>`;
  document.querySelectorAll(".tabs button").forEach((b) => (b.onclick = () => { S.tab = b.dataset.tab; renderCase(); }));
  $("#repBtn").onclick = genReport;
  $("#sealBtn").onclick = genSeal;
  if (D.seals?.length) {
    const s = D.seals[0];
    $(".casehead").insertAdjacentHTML("afterend", `<div class="panel" style="background:#fbf6ec;border-color:#e8d5ab">
      🔏 <b>${s.id}</b> · <span class="chip ${s.status === "CLEAN" ? "ok" : "sug"}">${esc(s.status)}</span> · sealed ${esc(s.created)}
      · manifest <span class="mono">${s.manifest_sha256.slice(0, 16)}…</span>
      <div class="actions"><button class="small" onclick="location.href='/api/seals/${s.id}.zip'">Download seal bundle (.zip)</button>
      <button class="small light" onclick="window.open('/seal_verify.html?seal=${s.id}','_blank')">Open verifier</button></div></div>`);
  }
  ({ findings: tabFindings, ledger: tabLedger, lineage: tabLineage, documents: tabDocs, audit: tabAudit })[S.tab]();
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
      const tb = doc.pages.table, i = r.row - 2;
      const rows = tb.rows.map((row, k) => ({ row, k })).filter(({ k }) => Math.abs(k - i) <= 2);
      body = `<div class="scroll"><table class="t"><tr><th>#</th>${tb.headers.map((h) => `<th>${esc(h)}</th>`).join("")}</tr>${rows.map(({ row, k }) => `<tr class="${k === i ? "hlrow" : ""}"><td>${k + 2}</td>${row.map((v) => `<td>${esc(v)}</td>`).join("")}</tr>`).join("")}</table></div>`;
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
    return `<tr><td><span class="mono muted">${esc(f.evd_uuid)}</span><br><b>${esc(f.name)}</b><br><span class="muted">${(f.size / 1024).toFixed(0)} KB${m.exhibit ? " · Exhibit " + esc(m.exhibit) : ""}</span></td>
      <td>${esc(f.role)}</td>
      <td>${esc(m.container)}<br>${esc(m.video_codec)} ${m.width || ""}x${m.height || ""}<br>${(m.duration || 0).toFixed(1)} s${m.audio ? " · audio" : ""}<br><span class="muted">created ${esc(m.creation_time)}</span></td>
      <td>${m.clock ? `<span class="mono">${esc(m.clock.value)}</span><br><span class="muted">conf ${Math.round(m.clock.conf * 100)}%</span>` : "—"}</td>
      <td class="mono" style="font-size:11px">SHA-256 ${esc(f.sha256)}<br>SHA-1 ${esc(f.sha1)}<br>MD5 ${esc(f.md5)}</td>
      <td><b>${e.score}%</b><div class="bar"><i style="width:${e.score}%"></i></div><div class="checks">${e.checks.map((c) => (c.ok ? "✔ " : "✘ ") + esc(c.label)).join("<br>")}</div></td>
      <td><button class="small light" onclick="window.open('/api/cases/${S.cid}/draft/${f.id}.pdf','_blank')">${t("draft")}</button></td></tr>`;
  }).join("")}</table></div>`;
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

/* --------------------------------------------------------------- documents */
function tabDocs() {
  const D = S.data;
  $("#tabbody").innerHTML = D.documents.map((d) => {
    const recs = D.records.filter((r) => r.doc_id === d.id);
    let preview = "";
    if (d.pages?.pages?.length) preview = d.pages.pages.map((p) => `<div class="pageview" style="max-height:360px"><img src="/api/cases/${S.cid}/pages/${p.image}" loading="lazy"></div>`).join("");
    else if (d.pages?.table) preview = `<div class="scroll" style="max-height:300px"><table class="t"><tr>${d.pages.table.headers.map((h) => `<th>${esc(h)}</th>`).join("")}</tr>${d.pages.table.rows.map((r) => `<tr>${r.map((v) => `<td>${esc(v)}</td>`).join("")}</tr>`).join("")}</table></div>`;
    const cert = recs.find((r) => r.kind === "certificate");
    const fields = cert ? `<table class="t"><tr><th>Field</th><th>Extracted value</th><th>Confidence</th><th>Method</th></tr>${Object.entries(cert.data).map(([k, v]) => {
      const s = cert.sources[k] || {};
      return `<tr><td>${esc(k)}</td><td class="mono">${esc(v ?? "(blank)")}</td><td>${s.conf != null ? Math.round(s.conf * 100) + "%" : "—"}</td><td>${esc(s.method)}</td></tr>`;
    }).join("")}</table>` : `<p class="muted">${recs.length} records extracted.</p>`;
    return `<div class="panel"><h3>${esc(d.name)} <span class="chip">${esc(d.doc_type)}</span> <span class="chip">${esc(d.method)}</span></h3>
      <div class="grid3" style="grid-template-columns:repeat(auto-fit,minmax(320px,1fr))"><div>${preview}</div><div class="scroll">${fields}</div></div></div>`;
  }).join("");
}

/* ------------------------------------------------------------------- audit */
async function tabAudit() {
  const a = await api(`/api/cases/${S.cid}/audit`);
  $("#tabbody").innerHTML = `<div class="panel"><p>Chain status: ${a.chain.valid ? `<span class="chip ok">intact</span>` : `<span class="chip bad">broken at event ${a.chain.broken_at}</span>`} · ${a.chain.count} events · head <span class="mono">${esc(a.chain.head)}</span></p>
  <p class="muted">Each event stores the SHA-256 of the previous one, so editing or deleting any past event breaks the chain.</p>
  <div class="scroll"><table class="t"><tr><th>#</th><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Details</th><th>Hash</th></tr>
  ${a.events.map((e) => `<tr><td>${e.seq}</td><td>${esc(e.ts)}</td><td>${esc(e.actor)}</td><td>${esc(e.action)}</td><td class="mono" style="font-size:11px">${esc(JSON.stringify(e.payload))}</td><td class="mono" style="font-size:11px">${esc(e.hash.slice(0, 16))}…</td></tr>`).join("")}</table></div>
  ${S.data.reports.length ? `<h3 style="margin-top:16px">Issued reports</h3><table class="t"><tr><th>Report</th><th>Created</th><th>PDF SHA-256</th></tr>${S.data.reports.map((r) => `<tr><td><a href="/api/reports/${r.id}.pdf" target="_blank">${r.id}</a></td><td>${esc(r.created)}</td><td class="mono" style="font-size:11px">${r.sha256}</td></tr>`).join("")}</table>` : ""}</div>`;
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
refreshCases().then(route);
