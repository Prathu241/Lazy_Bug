"""TraceSure API + web UI.  Run:  python -m uvicorn app.main:app --port 8000"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import zipfile

from . import ai, audit, db, explain, pipeline, report, seal

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo" / "case_shop_theft"
app = FastAPI(title="TraceSure", version="0.1")
_run_lock = threading.Lock()


def _case(cid: str) -> dict:
    c = db.one("cases", "id=?", (cid,))
    if not c:
        raise HTTPException(404, "case not found")
    return c


@app.get("/api/status")
def status():
    return {"ai": ai.status(), "demo_available": DEMO.exists()}


@app.get("/api/cases")
def cases():
    return db.select("cases", order="created desc")


@app.post("/api/cases/demo")
def load_demo():
    if not DEMO.exists():
        subprocess.run([sys.executable, str(ROOT / "demo" / "make_demo.py")], check=True)
    with _run_lock:
        cid = pipeline.run_case("Demo · Shop theft, FIR 0417/2026 (synthetic)", DEMO)
    return {"id": cid}


@app.post("/api/cases/upload")
async def upload(name: str = Form("Uploaded case"), files: list[UploadFile] = File(...)):
    tmp = Path(tempfile.mkdtemp(prefix="ts_upload_"))
    try:
        for uf in files:
            rel = Path(uf.filename.replace("\\", "/"))
            if rel.is_absolute() or ".." in rel.parts:
                raise HTTPException(400, f"bad path {uf.filename}")
            dst = tmp / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            with open(dst, "wb") as fo:
                shutil.copyfileobj(uf.file, fo)
        with _run_lock:
            cid = pipeline.run_case(name, tmp)
        return {"id": cid}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@app.get("/api/cases/{cid}")
def get_case(cid: str):
    c = _case(cid)
    docs = db.select("documents", "case_id=?", (cid,))
    for d in docs:
        d.pop("spans", None)
        d.pop("stored_path", None)
    files = db.select("files", "case_id=?", (cid,))
    for f in files:
        f.pop("stored_path", None)
        (f.get("media") or {}).pop("fingerprint", None)
    return {"case": c, "files": files, "documents": docs,
            "records": db.select("records", "case_id=?", (cid,)),
            "links": db.select("links", "case_id=?", (cid,)),
            "findings": db.select("findings", "case_id=?", (cid,)),
            "reports": db.select("reports", "case_id=?", (cid,), "created desc"),
            "seals": db.select("seals", "case_id=?", (cid,), "created desc"),
            "audit": audit.verify(cid)}


@app.get("/api/cases/{cid}/pages/{name}")
def page_image(cid: str, name: str):
    p = (db.DATA / "cases" / cid / "pages" / Path(name).name)
    if not p.exists():
        raise HTTPException(404)
    return FileResponse(p)


class Review(BaseModel):
    status: str
    note: str | None = None
    reviewer: str = "reviewer"


@app.post("/api/cases/{cid}/findings/{fid}/review")
def review_finding(cid: str, fid: str, r: Review):
    if r.status not in {"open", "accepted", "dismissed", "fixed"}:
        raise HTTPException(400, "bad status")
    f = db.one("findings", "id=? and case_id=?", (fid, cid))
    if not f:
        raise HTTPException(404)
    db.update("findings", fid, {"status": r.status, "note": r.note})
    audit.log(cid, "finding.reviewed", {"finding": fid, "rule": f["rule"], "status": r.status, "note": r.note}, actor=r.reviewer)
    return {"ok": True}


@app.post("/api/cases/{cid}/links/{lid}/review")
def review_link(cid: str, lid: str, r: Review):
    if r.status not in {"confirmed", "rejected", "suggested"}:
        raise HTTPException(400, "bad status")
    l = db.one("links", "id=? and case_id=?", (lid, cid))
    if not l:
        raise HTTPException(404)
    db.update("links", lid, {"status": r.status})
    audit.log(cid, "link.reviewed", {"link": lid, "tier": l["tier"], "status": r.status, "note": r.note}, actor=r.reviewer)
    return {"ok": True}


@app.post("/api/cases/{cid}/findings/{fid}/ai-explain")
def ai_explain(cid: str, fid: str, lang: str = "en"):
    f = db.one("findings", "id=? and case_id=?", (fid, cid))
    if not f:
        raise HTTPException(404)
    text = explain.ai_explain(f, lang)
    if not text:
        return JSONResponse({"text": None, "message": ai.LAST_ERROR["msg"] or "No answer from the local model."})
    audit.log(cid, "finding.ai_explained", {"finding": fid, "model": ai.pick_llm()})
    return {"text": text, "model": ai.pick_llm()}


@app.post("/api/cases/{cid}/report")
def make_report(cid: str, request: Request):
    _case(cid)
    base = str(request.base_url).rstrip("/")
    return report.build_report(cid, base)


@app.get("/api/reports/{rid}.pdf")
def get_report(rid: str):
    r = db.one("reports", "id=?", (rid,))
    if not r:
        raise HTTPException(404)
    return FileResponse(r["path"], media_type="application/pdf", filename=f"{rid}.pdf")


@app.post("/api/verify-report")
async def verify(file: UploadFile = File(...)):
    return report.verify_report(await file.read())


@app.get("/api/cases/{cid}/draft/{file_id}.pdf")
def draft(cid: str, file_id: str):
    try:
        pdf = report.build_draft(cid, file_id)
    except KeyError:
        raise HTTPException(404)
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'inline; filename="S63_draft_{file_id}.pdf"'})


@app.post("/api/cases/{cid}/seal")
def make_seal(cid: str, request: Request):
    _case(cid)
    return seal.build_seal(cid, str(request.base_url).rstrip("/"))


@app.get("/api/seals/{sid}.zip")
def get_seal_zip(sid: str):
    s = db.one("seals", "id=?", (sid,))
    if not s:
        raise HTTPException(404)
    return FileResponse(s["path"], media_type="application/zip", filename=f"{sid}.zip")


@app.get("/api/seals/{sid}/seal.json")
def get_seal_json(sid: str):
    s = db.one("seals", "id=?", (sid,))
    if not s:
        raise HTTPException(404)
    with zipfile.ZipFile(s["path"]) as z:
        return Response(z.read("seal.json"), media_type="application/json")


@app.get("/api/seal-key")
def seal_key():
    k = seal.public_info()
    return {"fingerprint": k["fingerprint"], "issuer": k["issuer"], "public_key": k["public_key"]}


@app.get("/api/cases/{cid}/audit")
def get_audit(cid: str):
    return {"chain": audit.verify(cid), "events": audit.events(cid)}


app.mount("/", StaticFiles(directory=ROOT / "static", html=True), name="static")
