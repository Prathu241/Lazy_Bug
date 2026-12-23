// FORENSIC-X dashboard. Plain JS, no build step.
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "—").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtB = (n) => n == null ? "—" : n >= 1 << 30 ? (n / (1 << 30)).toFixed(2) + " GiB" : n >= 1 << 20 ? (n / (1 << 20)).toFixed(2) + " MiB" : n >= 1024 ? (n / 1024).toFixed(1) + " KiB" : n + " B";
const st = (s) => `<span class="st ${esc(String(s).split(" ")[0])}">${esc(s)}</span>`;
let poll = null;

async function api(path, opts = {}) {
  const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  const t = await r.text();
  let j; try { j = JSON.parse(t); } catch { j = t; }
  if (!r.ok) throw new Error((j && j.detail) || r.statusText);
  return j;
}
const post = (p, body) => api(p, { method: "POST", body: JSON.stringify(body || {}) });
function toast(m, ms = 4000) { const t = $("#toast"); t.textContent = m; t.hidden = false; clearTimeout(toast.h); toast.h = setTimeout(() => (t.hidden = true), ms); }

// return link to the main application: use the page we came from when it is TraceSure
(() => {
  try { const r = new URL(document.referrer); if (r.host && r.host !== location.host) $(".back").href = r.origin + "/"; } catch {}
})();

async function route() {
  clearInterval(poll);
  const [name, arg] = (location.hash.slice(1) || "overview").split("/");
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("on", a.getAttribute("href") === "#" + name));
  const views = { overview, acquire, repo, analysis, recovery, fragments, timeline, integrity, reports, validation, acq: acqDetail };
  try { await (views[name] || overview)(arg); } catch (e) { $("#view").innerHTML = `<div class="errbox">${esc(e.message)}</div>`; }
  api("/api/custody").then((c) => {
    const b = $("#custodyBadge");
    b.textContent = c.verify.intact ? `custody chain intact · ${c.verify.events} events` : `custody chain BROKEN at #${c.verify.broken_at}`;
    b.style.color = c.verify.intact ? "var(--ok)" : "var(--bad)";
  }).catch(() => {});
}
window.addEventListener("hashchange", route);

function acqTable(list, empty = "No acquisitions yet.") {
  if (!list.length) return `<div class="empty">${empty}</div>`;
  return `<table><tr><th>Evidence ID</th><th>Case</th><th>Source</th><th>Bytes</th><th>Bad sectors</th><th>Status</th><th>Started (UTC)</th></tr>
  ${list.map((a) => `<tr class="click" onclick="location.hash='#acq/${a.id}'"><td class="mono">${esc(a.evidence_id)}</td><td>${esc(a.case_id)}</td>
    <td class="mono">${esc(a.source_path.split(/[\\/]/).pop())}</td><td>${fmtB(a.bytes_acquired)}</td><td>${a.bad_sector_count || 0}</td>
    <td>${st(a.status)}</td><td>${esc((a.started || "").replace("T", " ").slice(0, 19))}</td></tr>`).join("")}</table>`;
}

async function overview() {
  const o = await api("/api/overview");
  $("#view").innerHTML = `<h1>Overview</h1><p class="sub">Acquisition, integrity and recovery status across all cases.</p>
  <div class="stats">
    <div class="stat"><div class="n">${o.cases}</div><div class="l">Evidence cases</div></div>
    <div class="stat"><div class="n">${o.devices}</div><div class="l">Acquired devices / images</div></div>
    <div class="stat"><div class="n">${o.completed}</div><div class="l">Completed acquisitions</div></div>
    <div class="stat ok"><div class="n">${o.verified}</div><div class="l">Integrity verified</div></div>
    <div class="stat"><div class="n">${o.recovered}</div><div class="l">Recovered files (validated)</div></div>
    <div class="stat ${o.failed ? "bad" : ""}"><div class="n">${o.failed}</div><div class="l">Failed / incomplete / unverified</div></div>
  </div>
  ${o.admin ? "" : `<div class="warnbox">Running without Administrator rights: physical-device acquisition is disabled. Disk images can be acquired.</div>`}
  <div class="panel"><h2 style="margin-top:0">Recent acquisitions</h2>${acqTable(o.recent)}</div>`;
}

const pickBtn = (t, p, sec, label) => `<button class="sec" data-t="${esc(t)}" data-p="${esc(p)}" data-s="${sec}" onclick="pickSrc(this.dataset.t, this.dataset.p, +this.dataset.s)">${esc(label)}</button>`;
async function acquire() {
  const [cases, imgs, dev] = await Promise.all([api("/api/cases"), api("/api/test-images"), api("/api/devices").catch(() => ({ admin: false, devices: [] }))]);
  const devRows = dev.devices.map((d) => `<tr class="${d.system ? "sys" : ""}"><td class="mono">${esc(d.path)}</td><td>${esc(d.model)}<br><span class="muted">${esc(d.interface)} · ${esc(d.media)} · S/N ${esc(d.serial)}</span></td>
      <td>${fmtB(d.size)}</td><td>${d.volumes.map((v) => `<b>${esc(v.letter)}:</b> ${esc(v.label || "")} ${esc(v.fs || "")} ${fmtB(v.size)}`).join("<br>") || "—"}</td>
      <td>${d.system ? '<span class="st MISMATCH">SYSTEM DISK</span>' : pickBtn("physical", d.path, d.sector, "Image whole disk")}
      ${d.volumes.map((v) => pickBtn("volume", "\\\\.\\" + v.letter + ":", 512, `Image ${v.letter}:`) + " " + pickBtn("logical", v.letter + ":\\", 0, `Copy files from ${v.letter}:`)).join(" ")}</td></tr>`).join("");
  $("#view").innerHTML = `<h1>New Acquisition</h1><p class="sub">Copy evidence bit for bit. <b>Disk / volume image</b>: every sector, including deleted data and free space, into one RAW .img file. <b>File / folder copy</b>: each file copied byte for byte. Either way every copy is checked with SHA-256 and the source is opened read-only.</p>
  ${dev.admin ? "" : `<div class="warnbox">FORENSIC-X is not running as Administrator. Imaging a whole disk or volume needs it: close this window and start <b>run_admin.ps1</b>. File / folder copy and disk-image files work without it.</div>`}
  <div class="panel"><h2 style="margin-top:0">Drives on this computer</h2>${devRows ? `<table><tr><th>Device</th><th>Model</th><th>Size</th><th>Volumes</th><th>Choose</th></tr>${devRows}</table>` : `<div class="empty">No drives listed.</div>`}
   <p class="muted">Connect a USB drive or the seized disk (through a write blocker), then <a href="#acquire" onclick="route();return false">refresh</a>. The system disk cannot be imaged while Windows runs from it.</p></div>
  <div class="row">
   <div class="panel"><h2 style="margin-top:0">1 · Case</h2>
    <label>Existing case</label><select id="caseSel"><option value="">— create a new case —</option>
      ${cases.map((c) => `<option value="${c.id}">${esc(c.id)} · ${esc(c.name)}</option>`).join("")}</select>
    <div id="newCase"><label>New case name</label><input id="caseName" placeholder="e.g. FIR 0417/2026 – seized pen drive">
    <label>Examiner</label><input id="examiner" placeholder="Name of examiner"></div>
   </div>
   <div class="panel"><h2 style="margin-top:0">2 · Source</h2>
    <label>Source type</label><select id="srcType">
      <option value="image">Disk image file (.img / .dd / .raw)</option>
      <option value="physical">Whole physical disk (\\\\.\\PhysicalDriveN)</option>
      <option value="volume">Whole volume / partition (\\\\.\\E:)</option>
      <option value="logical">Files or folder (verified copy)</option></select>
    <label>Source path</label><input id="srcPath" placeholder="C:\\evidence\\disk.img">
    ${imgs.length ? `<div id="testBox"><label>Synthetic test images</label><select id="testImg"><option value="">—</option>${imgs.map((i) => `<option value="${esc(i.path)}">${esc(i.name)} (${fmtB(i.size)})</option>`).join("")}</select></div>` : ""}
    <div class="row"><div id="sectorBox"><label>Sector size</label><select id="sector"><option>512</option><option>4096</option></select></div>
    <div><label>Output name</label><input id="outName" placeholder="auto"></div></div>
    <label>Save to folder (optional, ideally a separate evidence drive)</label><input id="outDir" placeholder="default: forensic-x\\data\\evidence\\&lt;case&gt;">
    <div id="physBox" hidden>
      <div class="warnbox">This reads a real device. FORENSIC-X opens it read-only and never writes to, formats or mounts it. Use at least one write blocker below (both is best).</div>
      <label class="check"><input type="checkbox" id="swb" checked> <b>Software write blocker (recommended):</b> Windows marks the whole disk READ-ONLY at driver level for the entire acquisition, checks it, then restores it. Logged in the chain of custody.</label>
      <label class="check"><input type="checkbox" id="wb"> A validated <b>hardware</b> write blocker is attached between the device and this computer (court-preferred).</label>
      <label class="check"><input type="checkbox" id="confirm"> I am authorised to acquire this device and confirm the path above is the evidence device.</label>
    </div>
    <details style="margin-top:12px"><summary class="muted">Test controls (synthetic images only)</summary>
      <label>Simulate unreadable sectors (comma-separated sector numbers)</label><input id="simBad" placeholder="e.g. 2100, 2101, 9000">
      <label>Simulate interruption after N bytes</label><input id="simStop" placeholder="e.g. 5000000">
    </details>
   </div>
  </div>
  <div class="actions"><button id="go">Start acquisition</button></div>`;
  const caseSel = $("#caseSel"); caseSel.onchange = () => ($("#newCase").hidden = !!caseSel.value);
  const sync = () => { const t = $("#srcType").value; $("#physBox").hidden = !(t === "physical" || t === "volume");
    $("#sectorBox").hidden = t === "logical"; if ($("#testBox")) $("#testBox").hidden = t !== "image";
    $("#srcPath").placeholder = { image: "C:\\evidence\\disk.img", physical: "\\\\.\\PhysicalDrive1", volume: "\\\\.\\E:", logical: "E:\\  or  D:\\Cases\\phone_export" }[t]; };
  $("#srcType").onchange = sync; sync();
  window.pickSrc = (type, path, sector) => { $("#srcType").value = type; $("#srcPath").value = path; if (sector) $("#sector").value = String(sector); sync(); $("#srcPath").scrollIntoView({ behavior: "smooth", block: "center" }); };
  if ($("#testImg")) $("#testImg").onchange = (e) => e.target.value && ($("#srcPath").value = e.target.value);
  $("#go").onclick = async () => {
    const btn = $("#go"); btn.disabled = true;
    try {
      let cid = caseSel.value;
      if (!cid) {
        if (!$("#caseName").value.trim()) throw new Error("Enter a case name or choose an existing case.");
        cid = (await post("/api/cases", { name: $("#caseName").value, examiner: $("#examiner").value })).id;
      }
      const t = $("#srcType").value, dev_ = t === "physical" || t === "volume";
      const body = { case_id: cid, source_path: $("#srcPath").value.trim(), sector_size: +$("#sector").value, mode: t === "logical" ? "logical" : "image",
        output_name: $("#outName").value.trim() || null, output_dir: $("#outDir").value.trim() || null,
        confirm_physical: dev_ && $("#confirm").checked, write_blocker: dev_ && $("#wb").checked, software_blocker: dev_ && $("#swb").checked,
        simulate_bad_sectors: $("#simBad").value.split(",").map((x) => parseInt(x)).filter((x) => !isNaN(x)),
        simulate_stop_after_bytes: $("#simStop").value ? parseInt($("#simStop").value) : null };
      if (!body.source_path) throw new Error("Enter a source path.");
      const r = await post("/api/acquisitions", body);
      location.hash = `#acq/${r.id}`;
    } catch (e) { toast(e.message, 8000); btn.disabled = false; }
  };
}

function verdictBox(a) {
  const cls = { VERIFIED: "okbox", MISMATCH: "errbox", FAILED: "errbox" }[a.status] || (a.status === "running" ? "panel" : "warnbox");
  return `<div class="${cls}"><b>${esc(a.status)}</b> — ${esc(a.message || "acquisition in progress")}</div>`;
}

function hashCompare(a) {
  const v = a.verification || {};
  const same = a.source_sha256 && a.source_sha256 === a.image_sha256;
  return `<div class="hashcmp">
    <div class="hash"><div class="t">Original (source) SHA-256</div><div class="mono">${esc(a.source_sha256 || (a.status === "running" ? "computing…" : "not established — " + (a.bad_sector_count ? "unreadable sectors" : "acquisition incomplete")))}</div></div>
    <div class="hash"><div class="t">Acquired image SHA-256 ${same ? "✓ matches" : ""}</div><div class="mono">${esc(a.image_sha256 || "…")}</div></div>
    <div class="hash"><div class="t">Source re-read SHA-256 (after acquisition)</div><div class="mono">${esc(a.source_rehash_sha256 || "not performed")}</div></div>
    <div class="hash"><div class="t">Chunk-level verification</div><div>${v.chunks ? `${v.chunks} chunks of 1 MiB · ${(v.chunk_mismatches || []).length} mismatched` : "—"}</div></div>
  </div>`;
}

async function acqDetail(id) {
  const draw = async () => {
    const a = await api(`/api/acquisitions/${id}`);
    const p = a.progress || {};
    const total = (a.source_info || {}).size_bytes || 1;
    const cur = p.step > 1 ? (p.phase_bytes || 0) : ((p.bytes ?? a.bytes_acquired) || 0);
    const pct = Math.min(100, Math.round(cur * 100 / total));
    const eta = p.eta_s == null ? "" : p.eta_s >= 3600 ? `${Math.floor(p.eta_s / 3600)} h ${Math.round(p.eta_s % 3600 / 60)} min left` : `${Math.max(1, Math.round(p.eta_s / 60))} min left`;
    const speed = p.rate_mb_s ? `${p.rate_mb_s} MB/s` : "";
    const info = a.source_info || {};
    $("#view").innerHTML = `<h1>${esc(a.evidence_id)}</h1><p class="sub">Case ${esc(a.case_id)} · ${esc(a.source_path)}</p>
    ${verdictBox(a)}
    ${a.status === "running" ? `<div class="panel"><div class="row" style="align-items:center"><div style="flex:4"><div class="bar"><div style="width:${pct}%"></div></div></div>
      <div>${p.step ? `Step ${p.step} of ${p.steps}: ` : ""}${esc(p.phase || "")} · ${pct}%${speed ? " · " + speed : ""}${eta ? " · about " + eta : ""}</div><button class="danger" style="flex:none" onclick="post('/api/acquisitions/${id}/cancel').then(()=>toast('Cancel requested'))">Stop</button></div></div>` : ""}
    <div class="row">
      <div class="panel"><h2 style="margin-top:0">Acquisition</h2><div class="kv">
        <span>Source type</span><span>${esc(a.source_kind)}</span><span>Source size</span><span>${fmtB(info.size_bytes)} (${(info.size_bytes || 0).toLocaleString()} bytes)</span>
        ${a.source_kind === "logical" ? `<span>Files</span><span>${(a.total_sectors || 0).toLocaleString()}</span><span>Files processed</span><span>${(a.sectors_read || 0).toLocaleString()}</span>` : `<span>Sector size</span><span>${a.sector_size}</span><span>Total sectors</span><span>${(a.total_sectors || 0).toLocaleString()}</span>
        <span>Sectors processed</span><span>${(a.sectors_read || 0).toLocaleString()}</span>`}<span>Bytes acquired</span><span>${(a.bytes_acquired || 0).toLocaleString()}</span>
        <span>${a.source_kind === "logical" ? "Unreadable files" : "Unreadable sectors"}</span><span style="color:${a.bad_sector_count ? "var(--bad)" : "inherit"}">${a.bad_sector_count || 0}</span>
        ${a.source_kind === "physical" ? `<span>Write blocker</span><span>${[info.software_write_blocker ? `Software: disk ${info.software_write_blocker.disk} set READ-ONLY by Windows (confirmed)` : "", info.hardware_write_blocker ? "Hardware (examiner confirmed)" : ""].filter(Boolean).join(" + ") || "none recorded"}</span>` : ""}
        <span>Output</span><span class="mono">${esc(a.output_path)}</span><span>Format</span><span>${esc(a.output_format)}</span>
        <span>Started (UTC)</span><span>${esc(a.started)}</span><span>Completed (UTC)</span><span>${esc(a.completed)}</span>
      </div></div>
      ${a.source_kind === "logical" ? "" : `
      <div class="panel"><h2 style="margin-top:0">Chunk map</h2><p class="muted">Each square is a 1 MiB chunk; red contains unreadable sectors.</p>
        <div class="sectormap">${(a.chunks || []).map((c) => `<i class="${c.bad_sectors ? "b" : ""}" title="chunk ${c.idx} @ ${c.offset}: ${c.bad_sectors} bad"></i>`).join("")}</div>
        ${a.bad_sectors.length ? `<p class="muted">Unreadable sectors: <span class="mono">${a.bad_sectors.map((b) => b.sector).join(", ")}</span></p>` : ""}</div>`}
    </div>
    <div class="panel"><h2 style="margin-top:0">Integrity</h2>${a.source_kind === "logical" ? (a.verification ? `<div class="kv"><span>Files</span><span>${a.verification.files}</span><span>Verified (source = copy = re-read)</span><span>${a.verification.verified}</span>
      <span>Mismatched</span><span>${a.verification.mismatch}</span><span>Unreadable</span><span>${a.verification.failed}</span><span>Manifest SHA-256</span><span class="mono">${esc(a.verification.manifest_sha256)}</span></div>` : "Copying…") : hashCompare(a)}</div>
    ${a.source_kind === "logical" ? `<div class="panel" style="margin-top:16px"><h2 style="margin-top:0">Files copied</h2>${a.manifest ? `<p class="muted">Manifest SHA-256 <span class="mono">${esc((a.verification || {}).manifest_sha256)}</span></p>
        <div style="max-height:520px;overflow:auto"><table><tr><th>File</th><th>Size</th><th>Modified (UTC)</th><th>Status</th><th>SHA-256 (source = copy)</th></tr>${a.manifest.files.map((f) => `<tr><td class="mono" style="word-break:break-all">${esc(f.path)}</td><td style="white-space:nowrap">${fmtB(f.size)}</td><td style="white-space:nowrap">${esc((f.modified || "").replace("T", " ").slice(0, 19))}</td><td>${st(f.status)}</td><td class="mono" style="word-break:break-all;font-size:11px">${esc(f.source_sha256 || f.error)}</td></tr>`).join("")}</table></div>` : `<div class="empty">${p.files_done || 0} files copied so far…</div>`}</div>` : ""}
    ${a.status !== "running" && a.source_kind === "logical" ? `<div class="actions"><button class="sec" onclick="location.hash='#integrity/${id}'">Re-verify copies</button>
      <button class="sec" onclick="window.open('/api/acquisitions/${id}/report')">Acquisition report</button></div>` : ""}
    ${a.status !== "running" && a.source_kind !== "logical" ? `<div class="actions">
      <button onclick="location.hash='#analysis/${id}'">Disk analysis</button>
      <button onclick="location.hash='#recovery/${id}'">File recovery</button>
      <button onclick="location.hash='#fragments/${id}'">Fragment analysis</button>
      <button class="sec" onclick="location.hash='#timeline/${id}'">Timeline</button>
      <button class="sec" onclick="location.hash='#integrity/${id}'">Re-verify image</button>
      <button class="sec" onclick="window.open('/api/acquisitions/${id}/report')">Acquisition report</button></div>` : ""}
    <div class="panel" style="margin-top:16px"><h2 style="margin-top:0">Chain of custody</h2><table><tr><th>Time (UTC)</th><th>Event</th><th>Detail</th><th>Hash</th></tr>
      ${a.custody.map((c) => `<tr><td>${esc(c.ts.replace("T", " ").slice(0, 23))}</td><td>${esc(c.event)}</td><td class="mono">${esc(JSON.stringify(c.detail)).slice(0, 220)}</td><td class="mono">${esc(c.hash.slice(0, 12))}…</td></tr>`).join("")}</table></div>`;
    if (a.status !== "running") clearInterval(poll);
  };
  await draw();
  poll = setInterval(() => draw().catch(() => {}), 700);
}

async function pickAcq(title, sub, target) {
  const all = (await api("/api/acquisitions")).filter((a) => a.image_sha256);
  // disk analysis, recovery and fragments need a raw disk image; a file/folder copy has no partitions or filesystem
  const needsImage = ["analysis", "recovery", "carve", "fragments"].includes(target);
  const list = needsImage ? all.filter((a) => a.source_kind !== "logical") : all;
  const hidden = all.length - list.length;
  $("#view").innerHTML = `<h1>${title}</h1><p class="sub">${sub}</p>
    ${hidden ? `<div class="warnbox">${hidden} file/folder cop${hidden > 1 ? "ies are" : "y is"} not listed here: ${title} needs a <b>disk or volume image</b>. A folder copy holds only the files themselves, with no partitions, filesystem or deleted data. Open folder copies under Evidence Repository or Integrity.</div>` : ""}
    <div class="panel">${list.length ? `<div class="cards">${list.map((a) => `
    <div class="card" onclick="location.hash='#${target}/${a.id}'"><div class="t">${esc(a.evidence_id)}</div>
    <div class="muted">${esc(a.source_path.split(/[\\/]/).pop())} · ${fmtB(a.bytes_acquired)}</div><div style="margin-top:6px">${st(a.status)}</div></div>`).join("")}</div>` : `<div class="empty">${needsImage ? "No disk or volume images yet. Image a disk, volume or .img file under New Acquisition." : "No finished acquisitions. Start one under New Acquisition."}</div>`}</div>`;
}

async function repo() {
  const [cases, acqs] = await Promise.all([api("/api/cases"), api("/api/acquisitions")]);
  $("#view").innerHTML = `<h1>Evidence Repository</h1><p class="sub">Cases and acquired images. Images are stored read-only.</p>
   <div class="panel"><h2 style="margin-top:0">Cases</h2>${cases.length ? `<table><tr><th>Case</th><th>Name</th><th>Examiner</th><th>Acquisitions</th><th>Created (UTC)</th></tr>
   ${cases.map((c) => `<tr><td class="mono">${esc(c.id)}</td><td>${esc(c.name)}</td><td>${esc(c.examiner)}</td><td>${c.acquisitions}</td><td>${esc(c.created.slice(0, 19).replace("T", " "))}</td></tr>`).join("")}</table>` : `<div class="empty">No cases.</div>`}</div>
   <div class="panel"><h2 style="margin-top:0">Acquired images</h2>${acqTable(acqs)}</div>`;
}

async function analysis(id) {
  if (!id) return pickAcq("Disk Analysis", "Partitions, filesystems and file entries, read from the acquired image with The Sleuth Kit.", "analysis");
  const a = await api(`/api/acquisitions/${id}`);
  const show = (r) => {
    const fsHtml = r.filesystems.map((fs) => `<div class="panel"><h2 style="margin-top:0">${esc(fs.type)} filesystem ${fs.partition != null ? "· partition " + fs.partition : "(no partition table)"}</h2>
      <div class="kv"><span>Block size</span><span>${fs.block_size} bytes</span><span>Blocks</span><span>${fs.block_count.toLocaleString()}</span>
      <span>Files</span><span>${fs.file_count}</span><span>Deleted entries</span><span>${fs.deleted_count}</span></div>
      <table style="margin-top:10px"><tr><th>Path</th><th>Size</th><th>Modified</th><th>Inode</th><th>State</th></tr>
      ${fs.files.filter((f) => !f.virtual).map((f) => `<tr><td class="mono">${esc(f.path)}</td><td>${f.type === "dir" ? "dir" : fmtB(f.size)}</td><td>${esc((f.modified || "").replace("T", " ").slice(0, 19))}</td><td>${f.inode}</td>
        <td>${f.deleted ? '<span class="st PARTIAL">DELETED</span>' : '<span class="st VERIFIED">ALLOCATED</span>'}</td></tr>`).join("")}</table></div>`).join("");
    $("#res").innerHTML = `${r.image_unchanged ? `<div class="okbox">Image hash re-checked before and after analysis: unchanged.</div>` : `<div class="errbox">Image hash changed during analysis.</div>`}
      <div class="panel"><h2 style="margin-top:0">Partitions ${r.partition_table ? "· " + esc(r.partition_table) : "· no partition table found"}</h2>
      ${r.partitions.length ? `<table><tr><th>#</th><th>Start sector</th><th>End sector</th><th>Length</th><th>Description</th><th>Filesystem</th></tr>
      ${r.partitions.map((p) => `<tr><td>${p.index}</td><td>${p.start_sector}</td><td>${p.end_sector}</td><td>${fmtB(p.length_sectors * p.sector_size)}</td><td>${esc(p.description)}</td><td>${esc(p.filesystem)}</td></tr>`).join("")}</table>` : `<div class="empty">None</div>`}
      <p class="muted">Unallocated space: ${fmtB(r.unallocated_bytes)} in ${r.unallocated.length} region(s).</p></div>
      ${fsHtml || `<div class="warnbox">No filesystem recognised. Carving will scan the whole image.</div>`}`;
  };
  $("#view").innerHTML = `<h1>Disk Analysis</h1><p class="sub">${esc(a.evidence_id)} · ${esc(a.output_path)}</p>
    <div class="actions" style="margin:0 0 14px"><button id="run">${a.analysis ? "Run again" : "Analyse image"}</button></div><div id="res"></div>`;
  if (a.analysis) show(a.analysis.result);
  $("#run").onclick = async () => { $("#run").disabled = true; $("#res").innerHTML = `<div class="panel">Analysing…</div>`;
    try { show(await post(`/api/acquisitions/${id}/analyse`)); } catch (e) { $("#res").innerHTML = `<div class="errbox">${esc(e.message)}</div>`; } $("#run").disabled = false; };
}

async function recovery(id) {
  if (!id) return pickAcq("File Recovery", "Carve JPEG, PNG, PDF and ZIP files from unallocated space. Only files that decode are counted as recovered.", "recovery");
  const a = await api(`/api/acquisitions/${id}`);
  const show = (list, unchanged) => {
    const n = (s) => list.filter((r) => r.status === s).length;
    $("#res").innerHTML = (unchanged === false ? `<div class="errbox">Image hash changed during carving.</div>` : unchanged ? `<div class="okbox">Image hash re-checked before and after carving: unchanged. Recovered files are stored separately.</div>` : "") +
      `<div class="stats" style="grid-template-columns:repeat(3,1fr)"><div class="stat ok"><div class="n">${n("RECOVERED")}</div><div class="l">Recovered (decoder validated)</div></div>
      <div class="stat"><div class="n">${n("PARTIAL")}</div><div class="l">Partial (structure found, does not decode)</div></div>
      <div class="stat"><div class="n">${n("SIGNATURE ONLY")}</div><div class="l">Signature only (not recovered)</div></div></div>
      <div class="panel">${list.length ? `<table><tr><th>Type</th><th>Source offset</th><th>Length</th><th>Status</th><th>Confidence</th><th>Method / validation</th><th>SHA-256</th><th></th></tr>
      ${list.map((r) => `<tr><td>${esc(r.ftype.toUpperCase())}</td><td class="mono">${r.offset} (0x${r.offset.toString(16)})<br><span class="muted">sector ${Math.floor(r.offset / 512)}</span></td><td>${fmtB(r.length)}</td><td>${st(r.status)}</td><td>${r.confidence ? conf(r.confidence) : "—"}</td>
        <td>${esc(r.method)}<br><span class="muted">${esc((r.detail || {}).validation || "")}</span></td><td class="mono">${esc(r.sha256)}</td>
        <td>${r.path ? `<a href="/api/carved/${r.id}" target="_blank">open</a>` : ""}</td></tr>`).join("")}</table>` : `<div class="empty">Nothing carved yet.</div>`}</div>`;
  };
  $("#view").innerHTML = `<h1>File Recovery</h1><p class="sub">${esc(a.evidence_id)} · scans ${a.analysis && a.analysis.result.filesystems.length ? "unallocated space found by disk analysis" : "the whole image (no filesystem analysis yet)"}</p>
    <div class="actions" style="margin:0 0 14px"><button id="run">${a.carved.length ? "Carve again" : "Carve unallocated space"}</button></div><div id="res"></div>`;
  if (a.carved.length) show(a.carved);
  $("#run").onclick = async () => { $("#run").disabled = true; $("#res").innerHTML = `<div class="panel">Carving…</div>`;
    try { const r = await post(`/api/acquisitions/${id}/carve`); show(r.results, r.image_unchanged); } catch (e) { $("#res").innerHTML = `<div class="errbox">${esc(e.message)}</div>`; } $("#run").disabled = false; };
}

const conf = (c) => `<span class="conf" title="${esc(Object.entries(c.breakdown).map(([k, v]) => k + " " + v).join(" · "))}"><b>${c.score}</b>/100</span>`;

async function fragments(id) {
  if (!id) return pickAcq("Fragment Analysis", "Classify leftover blocks, find headerless fragments, rebuild fragmented JPEG and PNG files, and score every result.", "fragments");
  const a = await api(`/api/acquisitions/${id}`);
  const show = (r) => {
    const ok = r.files.filter((f) => f.status === "RECONSTRUCTED").length;
    const lab = Object.entries(r.labels).sort((x, y) => y[1] - x[1]).map(([k, v]) => `${esc(k)} ${v}`).join(" · ");
    $("#res").innerHTML = `${r.image_unchanged ? `<div class="okbox">Image hash re-checked before and after: unchanged.</div>` : `<div class="errbox">Image hash changed during analysis.</div>`}
      <div class="stats" style="grid-template-columns:repeat(4,1fr)"><div class="stat ok"><div class="n">${ok}</div><div class="l">Reconstructed (validated)</div></div>
      <div class="stat"><div class="n">${r.fragments.length}</div><div class="l">Headerless fragments</div></div>
      <div class="stat"><div class="n">${r.groups.length}</div><div class="l">Fragment groups</div></div>
      <div class="stat"><div class="n">${r.high_entropy_blocks}</div><div class="l">High-entropy blocks (type unprovable)</div></div></div>
      <div class="panel"><h2 style="margin-top:0">Block classification</h2><p class="muted">${esc(r.classifier)}${r.model_sha256 ? ` · model <span class="mono">${esc(r.model_sha256.slice(0, 16))}…</span>` : ""} · ${r.blocks_examined} blocks of ${r.block_bytes} bytes examined, ${r.blocks_skipped_claimed} skipped (already recovered)</p><p class="mono">${lab}</p><p class="muted">${esc(r.high_entropy_note)}</p></div>
      <div class="panel"><h2 style="margin-top:0">Reconstructed files</h2>${r.files.length ? `<table><tr><th>Type</th><th>Header offset</th><th>Fragments (offset · length)</th><th>Status</th><th>Confidence</th><th>Validation</th><th>SHA-256</th><th></th></tr>
      ${r.files.map((f) => `<tr><td>${esc(f.ftype.toUpperCase())}</td><td class="mono">0x${f.header_offset.toString(16)}</td>
        <td class="mono">${f.fragments.map((x) => `0x${x.offset.toString(16)} · ${fmtB(x.length)}`).join("<br>") || "—"}${f.gap_bytes ? `<br><span class="muted">gap ${fmtB(f.gap_bytes)}</span>` : ""}</td>
        <td>${st(f.status)}</td><td>${conf(f.confidence)}</td><td>${esc(f.validation || f.reason)}<br><span class="muted">${f.candidates_tried} joins tested</span></td>
        <td class="mono">${esc(f.sha256)}</td><td>${f.path ? `<a href="/api/reconstructed/${id}/${f.id}" target="_blank">open</a>` : ""}</td></tr>`).join("")}</table>` : `<div class="empty">No file headers left in unallocated space.</div>`}</div>
      <div class="panel"><h2 style="margin-top:0">Headerless fragments</h2>${r.fragments.length ? `<table><tr><th>Type</th><th>Offset</th><th>Length</th><th>Entropy</th><th>JPEG structure</th><th>Type confidence</th><th>Group</th></tr>
      ${r.fragments.map((f) => `<tr><td>${esc(f.type)}</td><td class="mono">0x${f.offset.toString(16)}</td><td>${fmtB(f.length)}</td><td>${f.entropy}</td><td>${f.jpeg_structure ?? "—"}</td><td>${conf(f.confidence)}</td><td class="mono">${esc(f.group || "")}</td></tr>`).join("")}</table>` : `<div class="empty">None.</div>`}
      ${r.groups.map((g) => `<p class="muted"><b class="mono">${esc(g.id)}</b>: ${g.fragments.length} ${esc(g.type)} fragments, similarity ${g.similarity}. ${esc(g.note)}. Not a recovered file.</p>`).join("")}</div>`;
  };
  $("#view").innerHTML = `<h1>Fragment Analysis</h1><p class="sub">${esc(a.evidence_id)} · runs on unallocated space left after file recovery. Read-only.</p>
    <div class="actions" style="margin:0 0 14px"><button id="run">${a.fragments ? "Run again" : "Analyse fragments"}</button></div><div id="res"></div>`;
  if (a.fragments) show(a.fragments);
  $("#run").onclick = async () => { $("#run").disabled = true; $("#res").innerHTML = `<div class="panel">Classifying blocks and testing joins…</div>`;
    try { show(await post(`/api/acquisitions/${id}/fragments`)); } catch (e) { $("#res").innerHTML = `<div class="errbox">${esc(e.message)}</div>`; } $("#run").disabled = false; };
}

async function timeline(id) {
  if (!id) return pickAcq("Evidence Timeline", "File times, photo capture times and custody events for one acquisition, each with its clock source.", "timeline");
  const [a, t] = await Promise.all([api(`/api/acquisitions/${id}`), api(`/api/acquisitions/${id}/timeline`)]);
  const src = { filesystem: "VERIFIED", exif: "PARTIAL", custody: "MATCH" };
  $("#view").innerHTML = `<h1>Evidence Timeline</h1><p class="sub">${esc(a.evidence_id)} · ${t.events.length} events. Times are shown as recorded; clocks are not corrected.</p>
    <div class="panel"><p class="muted">${Object.entries(t.clocks).map(([k, v]) => `<b>${esc(k)}</b>: ${esc(v)}`).join(" · ")}</p>
    <p class="muted">Run Disk Analysis and Fragment Analysis first to add file and photo times.</p>
    ${t.events.length ? `<table><tr><th>Time</th><th>Source</th><th>Event</th><th>Item</th><th>Note</th></tr>
    ${t.events.map((e) => `<tr><td class="mono">${esc(e.ts.replace("T", " ").slice(0, 19))}</td><td><span class="st ${src[e.source]}">${esc(e.source)}</span></td><td>${esc(e.event)}</td><td class="mono">${esc(e.item)}</td><td class="muted">${esc(e.note)}</td></tr>`).join("")}</table>` : `<div class="empty">No events.</div>`}</div>`;
}

async function integrity(id) {
  if (!id) return pickAcq("Integrity Verification", "Re-hash a stored image and compare it with the hashes recorded at acquisition, chunk by chunk.", "integrity");
  const a = await api(`/api/acquisitions/${id}`);
  $("#view").innerHTML = `<h1>Integrity Verification</h1><p class="sub">${esc(a.evidence_id)}</p>${verdictBox(a)}
    <div class="panel">${hashCompare(a)}</div>
    <div class="actions" style="margin:0 0 14px"><button id="run">Re-verify stored image now</button></div><div id="res"></div>`;
  $("#run").onclick = async () => {
    try {
      const r = await post(`/api/acquisitions/${id}/reverify`);
      $("#res").innerHTML = `<div class="${r.result === "MATCH" ? "okbox" : "errbox"}"><b>${esc(r.result)}</b> — ${esc(r.message)}</div>
        <div class="panel"><div class="kv"><span>Recorded image SHA-256</span><span class="mono">${esc(r.recorded_sha256)}</span><span>Current image SHA-256</span><span class="mono">${esc(r.current_sha256)}</span></div>
        ${(r.changed_chunks || []).length ? `<h2>Changed chunks</h2><table><tr><th>Chunk</th><th>Offset</th><th>Length</th></tr>${r.changed_chunks.map((c) => `<tr><td>${c.chunk}</td><td class="mono">${c.offset}</td><td>${fmtB(c.length)}</td></tr>`).join("")}</table>` : ""}</div>`;
    } catch (e) { toast(e.message); }
  };
}

async function reports() {
  const list = (await api("/api/acquisitions")).filter((a) => a.status !== "running");
  $("#view").innerHTML = `<h1>Acquisition Reports</h1><p class="sub">Printable report per acquisition: source, sectors, hashes, errors, analysis, carving and chain of custody. Use the browser's Print → Save as PDF.</p>
   <div class="panel">${list.length ? `<table><tr><th>Evidence ID</th><th>Source</th><th>Status</th><th>Completed (UTC)</th><th></th></tr>
   ${list.map((a) => `<tr><td class="mono">${esc(a.evidence_id)}</td><td class="mono">${esc(a.source_path.split(/[\\/]/).pop())}</td><td>${st(a.status)}</td><td>${esc((a.completed || "").slice(0, 19).replace("T", " "))}</td>
   <td><a href="/api/acquisitions/${a.id}/report" target="_blank">open report</a></td></tr>`).join("")}</table>` : `<div class="empty">No finished acquisitions.</div>`}</div>`;
}

route();

async function validation() {
  const v = await api("/api/validation");
  const r = v.report;
  const badge = (s) => `<span class="st ${{ PASS: "VERIFIED", FAIL: "MISMATCH", WARN: "PARTIAL", "NOT RUN": "SIGNATURE", SKIP: "SIGNATURE", PARTIAL: "PARTIAL", RUN: "VERIFIED" }[s] || ""}">${esc(s)}</span>`;
  const head = `<h1>Validation &amp; Testing</h1><p class="sub">Controlled tests of acquisition, integrity, filesystems, recovery and security. Synthetic images and virtual disks only${r && r.physical_hardware_tested ? "" : ": <b>no physical hardware has been tested</b>"}.</p>
    <div class="actions" style="margin:0 0 14px"><button id="runv" ${v.running ? "disabled" : ""}>${v.running ? "Validation running… (several minutes)" : "Run validation now"}</button>
    ${v.reports.map((n) => `<a class="sec" style="margin-left:8px" href="/api/validation/reports/${n}" target="_blank">${esc(n.replace(/^\d+_/, "").replace(".md", ""))}</a>`).join("")}</div>`;
  if (!r) { $("#view").innerHTML = head + `<div class="empty">No validation run yet.</div>`; bindRun(); return; }
  const s = r.summary, rc = r.recovery || {};
  const suites = Object.entries(r.suites).map(([n, list]) => {
    const k = (t) => list.filter((x) => x.status === t).length;
    return `<details class="panel"><summary><b>${esc(n)}</b> · <span style="color:var(--ok)">${k("PASS")} pass</span>${k("FAIL") ? ` · <span style="color:var(--bad)">${k("FAIL")} fail</span>` : ""}${k("WARN") ? ` · ${k("WARN")} warn` : ""}${k("NOT RUN") + k("SKIP") ? ` · ${k("NOT RUN") + k("SKIP")} not run` : ""}</summary>
      <table style="margin-top:8px"><tr><th>Check</th><th>Result</th><th>Detail</th></tr>${list.map((x) => `<tr><td>${esc(x.name)}</td><td>${badge(x.status)}</td><td class="mono">${x.status === "PASS" ? "" : esc(JSON.stringify(x.detail)).slice(0, 220)}</td></tr>`).join("")}</table></details>`;
  }).join("");
  $("#view").innerHTML = head + `
    <div class="stats" style="grid-template-columns:repeat(5,1fr)">
      <div class="stat"><div class="n">${s.total}</div><div class="l">Checks executed</div></div>
      <div class="stat ok"><div class="n">${s.passed}</div><div class="l">Passed</div></div>
      <div class="stat ${s.failed ? "bad" : ""}"><div class="n">${s.failed}</div><div class="l">Failed</div></div>
      <div class="stat"><div class="n">${s.not_run}</div><div class="l">Not run (missing hardware/tools)</div></div>
      <div class="stat ok"><div class="n">${Math.round((rc.recall || 0) * 100)}%</div><div class="l">Recovery recall · precision ${Math.round((rc.precision || 0) * 100)}%</div></div></div>
    <p class="muted">Last run ${esc(r.run_at)} · ${s.seconds} s · custody head <span class="mono">${esc((v.custody_head || "").slice(0, 16))}…</span></p>
    <div class="row">
      <div class="panel"><h2 style="margin-top:0">Filesystem compatibility</h2><table><tr><th>Filesystem</th><th>Result</th><th>Partition start</th><th>Deleted listed</th></tr>
        ${Object.entries(r.filesystems).map(([n, f]) => `<tr><td>${esc(n)}</td><td>${badge(f.status)}</td><td>${f.partition_start ?? "—"}</td><td>${f.status === "NOT RUN" ? `<span class="muted">${esc(f.reason)}</span>` : `${f.deleted_listed} / ${f.deleted_expected}`}</td></tr>`).join("")}</table></div>
      <div class="panel"><h2 style="margin-top:0">Recovery against ground truth</h2><table><tr><th>File</th><th>Expected</th><th>Result</th></tr>
        ${(rc.rows || []).map((x) => `<tr><td class="mono" style="white-space:nowrap">${esc(x.file)}</td><td>${esc(x.expected)}</td><td>${badge(/byte-exact|correctly/.test(x.result) ? "PASS" : "FAIL")} ${esc(x.result)}</td></tr>`).join("")}</table>
        <p class="muted">${rc.signature_only || 0} signature-only detections listed, not counted as recovered.</p></div></div>
    <div class="row">
      <div class="panel"><h2 style="margin-top:0">Acquisition &amp; device tests</h2><p>Device tests: ${badge(r.devices.status)} ${Object.entries(r.devices.kinds || {}).map(([k, x]) => `<br>${esc(k)}: ${esc(x)}`).join("")}</p>
        <p class="muted">Physical hardware (USB/SATA/NVMe, hardware write blocker): <b>not tested</b>.</p></div>
      <div class="panel"><h2 style="margin-top:0">Tool comparison</h2><table>${Object.entries(r.tools).map(([n, t]) => `<tr><td>${esc(n)}</td><td>${badge(t.status)}</td><td class="muted">${esc(t.reason || t.note || "")}</td></tr>`).join("")}</table></div></div>
    <div class="panel"><h2 style="margin-top:0">Security findings</h2><table><tr><th>ID</th><th>Severity</th><th>Status</th><th>Finding</th></tr>
      ${r.security_findings.map((f) => `<tr><td>${esc(f.id)}</td><td>${esc(f.severity)}</td><td>${esc(f.status)}</td><td><b>${esc(f.title)}</b><br><span class="muted">${esc(f.detail)}</span></td></tr>`).join("")}</table></div>
    <h2>All checks</h2>${suites}
    <div class="panel"><h2 style="margin-top:0">Known limitations</h2><ul>${r.limitations.map((l) => `<li>${esc(l)}</li>`).join("")}</ul></div>`;
  bindRun();
  if (v.running) poll = setInterval(() => api("/api/validation").then((x) => { if (!x.running) { clearInterval(poll); route(); } }), 3000);
}
function bindRun() { const b = $("#runv"); if (b) b.onclick = async () => { b.disabled = true; try { await post("/api/validation/run"); toast("Validation started"); route(); } catch (e) { toast(e.message); b.disabled = false; } }; }
