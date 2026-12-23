"""FORENSIC-X API: an independent FastAPI app (default http://127.0.0.1:8100).

Run from the forensic-x folder:   python -m uvicorn backend.main:app --host 127.0.0.1 --port 8100
It listens on 127.0.0.1 only: it is a local workstation tool.
"""
from __future__ import annotations

import html
import json
import os
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import acquire, analyze, carve, custody, db, devices, fragments, logical, timeline, writeblock
from .safety import SafetyError, is_admin, validate_output, validate_source

app = FastAPI(title="FORENSIC-X", version="1.0")
db.init()
LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]", "testserver"}   # testserver = in-process test client only


@app.middleware("http")
async def local_only(request: Request, call_next):
    """Security: refuse requests that did not come from this computer's own FORENSIC-X page.
    A foreign Host header means DNS rebinding (a website pointing its name at 127.0.0.1); a foreign
    Origin means another site's page is calling the API."""
    host = (request.headers.get("host") or "").rsplit(":", 1)[0].lower()
    if host not in LOCAL_HOSTS:
        return JSONResponse({"detail": "refused: FORENSIC-X only answers requests addressed to 127.0.0.1"}, 403)
    origin = request.headers.get("origin")
    if origin and origin != "null":
        from urllib.parse import urlparse
        if (urlparse(origin).hostname or "").lower() not in LOCAL_HOSTS | {"::1"} or \
                urlparse(origin).port != request.url.port:
            return JSONResponse({"detail": "refused: request from another web origin"}, 403)
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        ct = request.headers.get("content-type", "")
        if ct and not ct.startswith("application/json"):
            return JSONResponse({"detail": "refused: JSON requests only"}, 415)
    return await call_next(request)


def recover_interrupted():
    """An acquisition still marked 'running' at start-up was cut off when FORENSIC-X stopped
    (crash, power loss, closed window). Mark it INCOMPLETE, never leave it looking live or verified."""
    for a in db.select("acquisitions", "status='running'"):
        if a["id"] in acquire.JOBS:
            continue
        msg = "Interrupted: FORENSIC-X stopped while this acquisition was running. The partial output is not verified."
        db.update("acquisitions", "id", a["id"], {"status": "INCOMPLETE", "message": msg, "completed": custody.now()})
        custody.log("acquisition.interrupted", {"reason": "found running at start-up", "bytes_acquired": a.get("bytes_acquired")},
                    a["case_id"], a["id"])


recover_interrupted()
FRONT = db.ROOT / "frontend"
EVIDENCE = db.DATA / "evidence"
TEST_IMAGES = db.DATA / "test_images"


class CaseIn(BaseModel):
    name: str
    examiner: str = ""
    notes: str = ""


class AcqIn(BaseModel):
    case_id: str
    source_path: str
    sector_size: int = 512
    output_name: str | None = None
    mode: str = "image"            # "image" = bit-stream disk/volume image, "logical" = verified file/folder copy
    output_dir: str | None = None  # where to store the evidence (default: forensic-x/data/evidence/<case>)
    confirm_physical: bool = False
    write_blocker: bool = False
    software_blocker: bool = False
    # TEST ONLY: simulate unreadable sectors / an interruption on synthetic images
    simulate_bad_sectors: list[int] = []
    simulate_stop_after_bytes: int | None = None


def _case(cid):
    c = db.one("cases", "id=?", (cid,))
    if not c:
        raise HTTPException(404, "case not found")
    return c


def _acq(aid):
    a = db.one("acquisitions", "id=?", (aid,))
    if not a:
        raise HTTPException(404, "acquisition not found")
    return a


@app.get("/api/overview")
def overview():
    acqs = db.select("acquisitions")
    carved = db.select("carved")
    return {"cases": len(db.select("cases")), "devices": len({a["source_path"] for a in acqs}),
            "completed": sum(a["status"] in ("VERIFIED", "NOT VERIFIED", "MISMATCH") for a in acqs),
            "verified": sum(a["status"] == "VERIFIED" for a in acqs),
            "failed": sum(a["status"] in ("FAILED", "INCOMPLETE", "MISMATCH", "NOT VERIFIED") for a in acqs),
            "running": sum(a["status"] == "running" for a in acqs),
            "recovered": sum(c["status"] == "RECOVERED" for c in carved),
            "custody": custody.verify(), "admin": is_admin(),
            "recent": sorted(acqs, key=lambda a: a["started"] or "", reverse=True)[:8]}


@app.get("/api/cases")
def cases():
    out = db.select("cases", order="created desc")
    for c in out:
        c["acquisitions"] = len(db.select("acquisitions", "case_id=?", (c["id"],)))
    return out


@app.post("/api/cases")
def new_case(c: CaseIn):
    if not c.name.strip():
        raise HTTPException(400, "case name required")
    cid = "FX-" + uuid.uuid4().hex[:8].upper()
    db.insert("cases", {"id": cid, "name": c.name.strip(), "examiner": c.examiner, "notes": c.notes, "created": custody.now()})
    custody.log("case.created", {"name": c.name, "examiner": c.examiner}, cid, actor=c.examiner or "examiner")
    return {"id": cid}


@app.get("/api/test-images")
def test_images():
    TEST_IMAGES.mkdir(parents=True, exist_ok=True)
    return [{"name": p.name, "path": str(p), "size": p.stat().st_size} for p in sorted(TEST_IMAGES.glob("*.img"))]


@app.post("/api/acquisitions")
def new_acquisition(a: AcqIn):
    _case(a.case_id)
    if a.sector_size not in (512, 4096):
        raise HTTPException(400, "sector size must be 512 or 4096")
    if a.mode == "logical":
        return _logical(a)
    try:
        src = validate_source(a.source_path, a.confirm_physical, a.write_blocker, a.software_blocker)
        name = (a.output_name or f"{a.case_id}_{uuid.uuid4().hex[:6]}").strip().replace(" ", "_")
        if not name.lower().endswith((".img", ".raw", ".dd")):
            name += ".img"
        base = Path(a.output_dir) if a.output_dir else EVIDENCE / a.case_id
        out = validate_output(src["path"], str(base / Path(name).name))
    except SafetyError as e:
        custody.log("acquisition.refused", {"source": a.source_path, "reason": str(e)}, a.case_id)
        raise HTTPException(400, str(e))
    extra, on_finish = {}, None
    if src["kind"] == "physical":
        extra = {"write_blocker_confirmed": a.write_blocker, "hardware_write_blocker": a.write_blocker}
        if a.software_blocker:
            try:
                wb = writeblock.engage(src["path"])
            except writeblock.WriteBlockError as e:
                custody.log("acquisition.refused", {"source": a.source_path, "reason": f"write blocker: {e}"}, a.case_id)
                raise HTTPException(400, f"Software write blocker could not be engaged: {e}")
            custody.log("writeblock.engaged", wb, a.case_id)
            extra["software_write_blocker"] = wb

            def on_finish(wb=wb, case=a.case_id):
                custody.log("writeblock.released", writeblock.release(wb), case)
    try:
        aid = acquire.start(a.case_id, src["path"], str(out), a.sector_size, fault_sectors=set(a.simulate_bad_sectors),
                            stop_after_bytes=a.simulate_stop_after_bytes, source_info_extra=extra, on_finish=on_finish)
    except Exception as e:
        if on_finish:
            on_finish()
        if isinstance(e, SafetyError):
            custody.log("acquisition.refused", {"source": a.source_path, "reason": str(e)}, a.case_id)
            raise HTTPException(400, str(e))
        raise
    return {"id": aid}


def _logical(a: AcqIn):
    src = Path(a.source_path.strip().strip('"'))
    try:
        if not src.exists():
            raise SafetyError(f"Source not found: {src}")
        if not os.access(src, os.R_OK):
            raise SafetyError(f"No read permission on {src}")
        src = src.resolve()
        base = Path(a.output_dir).resolve() if a.output_dir else (EVIDENCE / a.case_id).resolve()
        name = (a.output_name or f"{a.case_id}_files_{uuid.uuid4().hex[:6]}").strip().replace(" ", "_")
        out = base / Path(name).name
        if out.exists():
            raise SafetyError(f"Output already exists and will not be overwritten: {out}")
        if out == src or src in out.parents:
            raise SafetyError("The output folder cannot be inside the source.")
        if src.is_dir() and not any(p.is_file() for p in src.rglob("*")):
            raise SafetyError("The source folder has no files.")
    except SafetyError as e:
        custody.log("acquisition.refused", {"source": a.source_path, "reason": str(e)}, a.case_id)
        raise HTTPException(400, str(e))
    try:
        return {"id": logical.start(a.case_id, str(src), out)}
    except SafetyError as e:
        custody.log("acquisition.refused", {"source": a.source_path, "reason": str(e)}, a.case_id)
        raise HTTPException(400, str(e))


@app.get("/api/devices")
def list_devices():
    return {"admin": is_admin(), "devices": devices.list_devices()}


@app.get("/api/acquisitions")
def acquisitions():
    return db.select("acquisitions", order="started desc")


@app.get("/api/acquisitions/{aid}")
def acquisition(aid: str):
    a = _acq(aid)
    job = acquire.JOBS.get(aid, {})
    a["progress"] = {k: v for k, v in job.items() if k != "cancel"}
    a["bad_sectors"] = db.select("bad_sectors", "acq_id=?", (aid,), "sector limit 500")
    # a sector map of at most 2,000 cells: an 800 GB image has 800,000 chunks, far too many to send each poll
    with db.conn() as c:
        n = c.execute("select count(*) from chunks where acq_id=?", (aid,)).fetchone()[0]
        step = max(1, -(-n // 2000))
        rows = c.execute("select min(idx), min(offset), sum(length), sum(bad_sectors) from chunks where acq_id=? "
                         "group by idx / ? order by 1", (aid, step)).fetchall()
    a["chunks"] = [{"idx": r[0], "offset": r[1], "length": r[2], "bad_sectors": r[3] or 0} for r in rows]
    a["chunk_count"] = n
    a["analysis"] = (db.select("analyses", "acq_id=?", (aid,), "created desc limit 1") or [None])[0]
    a["carved"] = db.select("carved", "acq_id=?", (aid,), "offset")
    for c in a["carved"]:
        c["confidence"] = fragments.score_carved(c)
    rec = (db.select("reconstructions", "acq_id=?", (aid,), "created desc limit 1") or [None])[0]
    a["fragments"] = rec["result"] if rec else None
    a["custody"] = db.select("custody", "acq_id=?", (aid,), "seq")
    if a.get("source_kind") == "logical" and a["status"] != "running":
        a["manifest"] = logical.manifest(a)
    return a


def _image_only(a):
    if a.get("source_kind") == "logical":
        raise HTTPException(400, "This is a logical file copy, not a disk image: disk analysis, carving and fragment analysis need a disk image.")


@app.post("/api/acquisitions/{aid}/cancel")
def cancel(aid: str):
    _acq(aid)
    acquire.cancel(aid)
    return {"ok": True}


@app.post("/api/acquisitions/{aid}/reverify")
def reverify(aid: str):
    a = _acq(aid)
    if a.get("source_kind") == "logical":
        m = logical.manifest(a)
        if not m:
            raise HTTPException(400, "manifest missing")
        changed = []
        for f in m["files"]:
            if f["status"] != "VERIFIED":
                continue
            p = Path(a["output_path"]) / "files" / f["path"]
            now = logical._hash(str(p)) if p.exists() else None
            if now != f["copy_sha256"]:
                changed.append({"path": f["path"], "recorded": f["copy_sha256"], "current": now})
        res = {"result": "MISMATCH" if changed else "MATCH", "changed_files": changed, "changed_chunks": [],
               "message": f"{len(changed)} copied file(s) changed or missing since acquisition." if changed else "All copied files unchanged since acquisition."}
        custody.log("image.reverified", {"result": res["result"], "changed_files": len(changed)}, a["case_id"], aid)
        return res
    try:
        res = acquire.reverify(aid)
        logged = [e for e in db.select("custody", "acq_id=? and event='acquisition.completed'", (aid,), "seq")]
        if logged:
            rec = (logged[-1]["detail"] or {}).get("image_sha256")
            res["custody_recorded_sha256"] = rec
            res["database_matches_custody"] = rec == a["image_sha256"]
            if rec != a["image_sha256"]:
                res["result"] = "MISMATCH"
                res["message"] = ("The image hash stored in the database differs from the hash written to the chain of custody "
                                  "at acquisition time: the database record has been altered. " + res.get("message", ""))
                custody.log("database.tamper_detected", {"field": "image_sha256", "custody": rec, "database": a["image_sha256"]},
                            a["case_id"], aid)
        return res
    except KeyError:
        raise HTTPException(400, "this acquisition has no image hash to compare")


@app.post("/api/acquisitions/{aid}/analyse")
def analyse(aid: str):
    a = _acq(aid)
    _image_only(a)
    if a["status"] in ("running",) or not a.get("image_sha256"):
        raise HTTPException(400, "acquisition not finished")
    before = acquire._hash_file(a["output_path"])[0]
    try:
        res = analyze.analyse(a["output_path"])
    except Exception as e:
        raise HTTPException(500, f"analysis failed: {e}")
    after = acquire._hash_file(a["output_path"])[0]
    res["image_unchanged"] = before == after == a["image_sha256"]
    rid = uuid.uuid4().hex[:10]
    db.insert("analyses", {"id": rid, "acq_id": aid, "created": custody.now(), "result": res})
    custody.log("image.analysed", {"partitions": len(res["partitions"]), "filesystems": [f["type"] for f in res["filesystems"]],
                                   "files": sum(f["file_count"] for f in res["filesystems"]),
                                   "deleted_entries": sum(f["deleted_count"] for f in res["filesystems"]),
                                   "image_unchanged": res["image_unchanged"]}, a["case_id"], aid)
    return res


@app.post("/api/acquisitions/{aid}/carve")
def do_carve(aid: str):
    a = _acq(aid)
    _image_only(a)
    if not a.get("image_sha256"):
        raise HTTPException(400, "acquisition not finished")
    an = (db.select("analyses", "acq_id=?", (aid,), "created desc limit 1") or [None])[0]
    if an is None:
        an = {"result": analyse(aid)}
    ranges = an["result"].get("unallocated") if an["result"].get("filesystems") else None
    out_dir = db.DATA / "recovered" / a["case_id"] / aid
    before = acquire._hash_file(a["output_path"])[0]
    res = carve.carve(a["output_path"], ranges, out_dir)
    unchanged = acquire._hash_file(a["output_path"])[0] == before == a["image_sha256"]
    for r in res:
        db.insert("carved", {**r, "acq_id": aid, "created": custody.now()})
    summary = {s: sum(r["status"] == s for r in res) for s in ("RECOVERED", "PARTIAL", "SIGNATURE ONLY")}
    custody.log("image.carved", {**summary, "scanned": "unallocated space" if ranges else "whole image",
                                 "image_unchanged": unchanged}, a["case_id"], aid)
    return {"results": res, "summary": summary, "image_unchanged": unchanged}


@app.post("/api/acquisitions/{aid}/fragments")
def do_fragments(aid: str):
    """Fragment classification, headerless detection, reconstruction, association, scoring."""
    a = _acq(aid)
    _image_only(a)
    if not a.get("image_sha256"):
        raise HTTPException(400, "acquisition not finished")
    if not db.select("carved", "acq_id=?", (aid,)):
        do_carve(aid)                      # contiguous files first, so they are not counted twice
    an = (db.select("analyses", "acq_id=?", (aid,), "created desc limit 1") or [None])[0]["result"]
    ranges = an.get("unallocated") if an.get("filesystems") else None
    claimed = [(c["offset"], c["length"]) for c in db.select("carved", "acq_id=?", (aid,)) if c["status"] == "RECOVERED"]
    out_dir = db.DATA / "recovered" / a["case_id"] / aid
    before = acquire._hash_file(a["output_path"])[0]
    res = fragments.analyse(a["output_path"], ranges, claimed, out_dir)
    res["image_unchanged"] = acquire._hash_file(a["output_path"])[0] == before == a["image_sha256"]
    rid = uuid.uuid4().hex[:12]
    db.insert("reconstructions", {"id": rid, "acq_id": aid, "created": custody.now(), "result": res})
    custody.log("image.fragments_analysed", {
        "classifier": res["classifier"], "blocks": res["blocks_examined"],
        "reconstructed": sum(f["status"] == "RECONSTRUCTED" for f in res["files"]),
        "headerless_fragments": len(res["fragments"]), "groups": len(res["groups"]),
        "image_unchanged": res["image_unchanged"]}, a["case_id"], aid)
    return res


@app.get("/api/reconstructed/{aid}/{fid}")
def reconstructed_file(aid: str, fid: str):
    rec = (db.select("reconstructions", "acq_id=?", (aid,), "created desc limit 1") or [None])[0]
    f = next((f for f in (rec or {}).get("result", {}).get("files", []) if f["id"] == fid), None)
    if not f or not f.get("path") or not os.path.exists(f["path"]):
        raise HTTPException(404)
    return FileResponse(f["path"], filename=os.path.basename(f["path"]))


@app.get("/api/acquisitions/{aid}/timeline")
def get_timeline(aid: str):
    a = acquisition(aid)
    an = (a.get("analysis") or {}).get("result")
    cust = db.select("custody", "acq_id=? or (case_id=? and acq_id is null)", (aid, a["case_id"]), "seq")
    return {"events": timeline.build(an, a["carved"], a.get("fragments"), cust), "clocks": timeline.CLOCK}


@app.get("/api/carved/{cid}")
def carved_file(cid: str):
    c = db.one("carved", "id=?", (cid,))
    if not c or not c.get("path") or not os.path.exists(c["path"]):
        raise HTTPException(404)
    return FileResponse(c["path"], filename=os.path.basename(c["path"]))


VALIDATION = db.ROOT / "validation"
VAL_JOB: dict = {}


@app.get("/api/validation")
def validation_results():
    f = VALIDATION / "results" / "validation_report.json"
    rep = json.loads(f.read_text(encoding="utf-8")) if f.exists() else None
    reports = sorted(p.name for p in (VALIDATION / "reports").glob("*.md")) if (VALIDATION / "reports").exists() else []
    proc = VAL_JOB.get("proc")
    return {"report": rep, "reports": reports, "running": bool(proc and proc.poll() is None),
            "custody_head": custody.verify().get("head")}


@app.post("/api/validation/run")
def validation_run():
    import subprocess
    import sys
    proc = VAL_JOB.get("proc")
    if proc and proc.poll() is None:
        raise HTTPException(409, "validation already running")
    log = open(VALIDATION / "results" / "last_run.log", "w", encoding="utf-8")
    VAL_JOB["proc"] = subprocess.Popen([sys.executable, "-m", "validation.run_validation"], cwd=str(db.ROOT),
                                       stdout=log, stderr=subprocess.STDOUT, creationflags=0x08000000 if os.name == "nt" else 0)
    return {"started": True}


@app.get("/api/validation/reports/{name}")
def validation_report(name: str):
    p = (VALIDATION / "reports" / Path(name).name)
    if p.suffix != ".md" or not p.exists():
        raise HTTPException(404)
    return FileResponse(p, media_type="text/markdown; charset=utf-8")


@app.get("/api/custody")
def custody_log():
    return {"verify": custody.verify(), "events": db.select("custody", order="seq desc limit 300")}


@app.get("/api/acquisitions/{aid}/report", response_class=HTMLResponse)
def report(aid: str):
    a = acquisition(aid)
    c = _case(a["case_id"])
    e = lambda v: html.escape(str(v if v is not None else "—"))
    v = a.get("verification") or {}
    info = a.get("source_info") or {}
    rows = [("Case", f"{c['id']} · {c['name']}"), ("Examiner", c.get("examiner")), ("Evidence ID", a["evidence_id"]),
            ("Source", a["source_path"]), ("Source type", a["source_kind"]), ("Source size", f"{info.get('size_bytes', 0):,} bytes"),
            ("Sector size", a["sector_size"]), ("Total sectors", a["total_sectors"]), ("Sectors processed", a["sectors_read"]),
            ("Bytes acquired", f"{a['bytes_acquired'] or 0:,}"), ("Unreadable sectors", a["bad_sector_count"]),
            ("Output", a["output_path"]), ("Format", a["output_format"]), ("Started (UTC)", a["started"]),
            ("Completed (UTC)", a["completed"]), ("Source SHA-256", a["source_sha256"] or "not established (incomplete or unreadable sectors)"),
            ("Image SHA-256", a["image_sha256"]), ("Source re-read SHA-256", a["source_rehash_sha256"]),
            ("Chunks verified", f"{v.get('chunks', 0)} × 1 MiB, mismatches: {len(v.get('chunk_mismatches') or [])}"),
            ("RESULT", a["status"]), ("Statement", a["message"])]
    bad = ", ".join(str(b["sector"]) for b in a["bad_sectors"][:200]) or "none"
    an = (a.get("analysis") or {}).get("result") or {}
    parts = "".join(f"<tr><td>{p['index']}</td><td>{p['start_sector']}</td><td>{p['end_sector']}</td><td>{e(p['description'])}</td><td>{e(p.get('filesystem'))}</td></tr>"
                    for p in an.get("partitions", []))
    carved = "".join(f"<tr><td>{e(r['ftype'])}</td><td>{r['offset']:#x}</td><td>{r['length']:,}</td><td>{e(r['status'])}</td><td class=m>{e(r['sha256'])}</td></tr>" for r in a["carved"])
    cus = "".join(f"<tr><td>{e(x['ts'])}</td><td>{e(x['event'])}</td><td class=m>{e(x['hash'][:16])}…</td></tr>" for x in a["custody"])
    page = f"""<!doctype html><meta charset=utf-8><title>FORENSIC-X report {e(a['evidence_id'])}</title>
<style>body{{font:13px Segoe UI,Arial;margin:28px;color:#111}}h1{{font-size:20px}}h2{{font-size:15px;margin-top:22px}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #bbb;padding:4px 6px;text-align:left;vertical-align:top}}
th{{background:#eee}}.m{{font-family:Consolas,monospace;font-size:11px;word-break:break-all}}.k{{width:200px;background:#f6f6f6}}
.r{{font-weight:700}}</style>
<h1>FORENSIC-X · Acquisition report</h1><p>Generated {e(custody.now())}. This report records what the tool did; it is not a legal or forensic certification.</p>
<table>{''.join(f"<tr><td class=k>{e(k)}</td><td class='{'m' if 'SHA' in k else ('r' if k=='RESULT' else '')}'>{e(val)}</td></tr>" for k, val in rows)}</table>
<h2>Unreadable sectors</h2><p class=m>{e(bad)}</p>
<h2>Partitions</h2><table><tr><th>#</th><th>Start</th><th>End</th><th>Description</th><th>Filesystem</th></tr>{parts or '<tr><td colspan=5>not analysed</td></tr>'}</table>
<h2>Carved files</h2><table><tr><th>Type</th><th>Offset</th><th>Length</th><th>Status</th><th>SHA-256</th></tr>{carved or '<tr><td colspan=5>none</td></tr>'}</table>
<h2>Chain of custody</h2><table><tr><th>Time (UTC)</th><th>Event</th><th>Hash</th></tr>{cus}</table>
<p>Chain of custody check: {e(custody.verify())}</p>"""
    custody.log("report.viewed", {}, a["case_id"], aid)
    return page


@app.get("/")
def index():
    return FileResponse(FRONT / "index.html")


app.mount("/static", StaticFiles(directory=FRONT), name="static")
