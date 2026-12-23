"""TraceSure API + web UI.  Run:  python -m uvicorn app.main:app --port 8000"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import zipfile
import uuid

import requests

import io

import base64
from datetime import datetime

from . import dsc
from . import ai, audit, auth, carve, chat, claims, db, describe, media, explain, intake, modelguard, pipeline, provenance, report, seal, summary, transcribe, vault, vision

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo" / "case_shop_theft"
DEMO2 = ROOT / "demo" / "case_market_chase"
DEMO3 = ROOT / "demo" / "unallocated" / "image"
DEMO4 = ROOT / "demo" / "case_market_chase_edited"
app = FastAPI(title="TraceSure", version="0.1")
_run_lock = threading.Lock()

_first_run = auth.bootstrap()
if _first_run:
    print(f"[TraceSure] First run: accounts created. Passwords are in {_first_run}")
if not modelguard.LOCK.exists():  # trust on first use; the administrator re-pins after any model change
    modelguard.pin(ai.OLLAMA)
    audit.log("system", "models.pinned", {"by": "first run"})

# Reachable without signing in: the login itself, and what a court needs to verify our outputs.
PUBLIC = ("/api/login", "/api/seal-key", "/api/verify-report")


def _is_public(path: str) -> bool:
    return (not path.startswith("/api/") or path in PUBLIC
            or (path.startswith("/api/seals/") and path.endswith("/seal.json")))


@app.middleware("http")
async def security(request: Request, call_next):
    path = request.url.path
    if not _is_public(path):
        user = auth.session_user(request.cookies.get(auth.COOKIE))
        if not user:
            return JSONResponse({"detail": "sign in required"}, status_code=401)
        if not auth.allowed(request.method, path, user["role"]):
            audit.log("system", "access.denied", {"user": user["username"], "method": request.method, "path": path},
                      actor=user["username"])
            return JSONResponse({"detail": f"your role ({user['role_name']}) cannot do this"}, status_code=403)
        request.state.user = user
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data: blob:; "
                                               "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                                               "connect-src 'self'")
    return resp


def _user(request: Request) -> str:
    return request.state.user["username"]


class Login(BaseModel):
    username: str
    password: str


@app.post("/api/login")
def do_login(body: Login, request: Request):
    try:
        token = auth.login(body.username.strip(), body.password, request.client.host if request.client else "")
    except PermissionError as e:
        raise HTTPException(401, str(e))
    r = JSONResponse({"ok": True, "user": auth.session_user(token)})
    r.set_cookie(auth.COOKIE, token, httponly=True, samesite="strict", max_age=auth.SESSION_HOURS * 3600)
    return r


@app.post("/api/logout")
def do_logout(request: Request):
    auth.logout(request.cookies.get(auth.COOKIE))
    audit.log("system", "logout", {"user": _user(request)}, actor=_user(request))
    r = JSONResponse({"ok": True})
    r.delete_cookie(auth.COOKIE)
    return r


@app.get("/api/me")
def me(request: Request):
    return request.state.user


class PwChange(BaseModel):
    old: str
    new: str


@app.post("/api/me/password")
def change_pw(body: PwChange, request: Request):
    try:
        auth.change_password(_user(request), body.old, body.new)
    except (PermissionError, ValueError) as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


class NewUser(BaseModel):
    username: str
    name: str
    role: str
    password: str


@app.get("/api/users")
def users():
    return {"users": auth.list_users(), "roles": auth.ROLES}


@app.post("/api/users")
def add_user(body: NewUser, request: Request):
    try:
        auth.create_user(body.username.strip(), body.name.strip(), body.role, body.password, by=_user(request))
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


@app.post("/api/users/{username}/active")
def user_active(username: str, active: bool, request: Request):
    if username == _user(request):
        raise HTTPException(400, "you cannot disable your own account")
    auth.set_active(username, active, _user(request))
    return {"ok": True}


@app.get("/api/security")
def security_status():
    return {"encryption": vault.info(), "models": modelguard.status(ai.OLLAMA),
            "access": {"roles": auth.ROLES, "session_hours": auth.SESSION_HOURS,
                       "lockout": f"{auth.MAX_FAILS} failures -> {auth.LOCK_SECONDS // 60} min"},
            "system_audit": audit.verify("system")}


@app.post("/api/admin/models/pin")
def repin(request: Request):
    d = modelguard.pin(ai.OLLAMA)
    audit.log("system", "models.pinned", {"ocr": list(d["ocr"]), "llm": list(d["llm"])}, actor=_user(request))
    return {"ok": True}


def _case(cid: str) -> dict:
    c = db.one("cases", "id=?", (cid,))
    if not c:
        raise HTTPException(404, "case not found")
    return c


@app.get("/api/status")
def status():
    return {"ai": {**ai.status(), "vision": "YOLOv8n ONNX + OpenCV MOG2" if vision.yolo_available() else "motion only",
                   "speech": f"faster-whisper {transcribe.SIZE}" if transcribe.available() else None,
                   "video_description": describe.VLM if describe.available() else None,
                   "carver": carve.status()},
            "demo_available": DEMO.exists()}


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


@app.post("/api/cases/demo-chronos")
def load_demo2():
    if not DEMO2.exists():
        subprocess.run([sys.executable, str(ROOT / "demo" / "make_chronos.py")], check=True)
    with _run_lock:
        cid = pipeline.run_case("Demo · Market chase, 4 devices with wrong clocks (synthetic)", DEMO2)
    return {"id": cid}


@app.post("/api/cases/demo-chronos-edited")
def load_demo4():
    """The Chronos case with six seconds cut out of the shop DVR. Two independent
    checks catch it: the on-screen clock scan finds the jump inside the file, and the
    anchors inside it stop agreeing with the other recordings."""
    if not DEMO4.exists():
        subprocess.run([sys.executable, str(ROOT / "demo" / "make_chronos_tampered.py")], check=True)
    with _run_lock:
        cid = pipeline.run_case("Demo · Market chase with an EDITED DVR (synthetic)", DEMO4)
    return {"id": cid}


@app.post("/api/cases/demo-carve")
def load_demo3():
    """A disk image whose deleted files are fragmented. Ground truth is kept
    outside the evidence folder, in demo/unallocated/ground_truth."""
    if not DEMO3.exists():
        subprocess.run([sys.executable, str(ROOT / "demo" / "make_unallocated.py")], check=True)
    with _run_lock:
        cid = pipeline.run_case("Demo · Deleted files in unallocated space (synthetic)", DEMO3)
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
            "signed_certs": dsc.for_case(cid),
            "seals": db.select("seals", "case_id=?", (cid,), "created desc"),
            "audit": audit.verify(cid)}


@app.get("/api/cases/{cid}/pages/{name}")
def page_image(cid: str, name: str):
    p = (db.DATA / "cases" / cid / "pages" / (Path(name).name + ".enc"))
    if not p.exists():
        raise HTTPException(404)
    return Response(vault.decrypt_bytes(p), media_type="image/png")


class Review(BaseModel):
    status: str
    note: str | None = None
    reviewer: str = "reviewer"


@app.post("/api/cases/{cid}/findings/{fid}/review")
def review_finding(cid: str, fid: str, r: Review, request: Request):
    if r.status not in {"open", "accepted", "dismissed", "fixed"}:
        raise HTTPException(400, "bad status")
    f = db.one("findings", "id=? and case_id=?", (fid, cid))
    if not f:
        raise HTTPException(404)
    db.update("findings", fid, {"status": r.status, "note": r.note})
    audit.log(cid, "finding.reviewed", {"finding": fid, "rule": f["rule"], "status": r.status, "note": r.note}, actor=_user(request))
    return {"ok": True}


@app.post("/api/cases/{cid}/links/{lid}/review")
def review_link(cid: str, lid: str, r: Review, request: Request):
    if r.status not in {"confirmed", "rejected", "suggested"}:
        raise HTTPException(400, "bad status")
    l = db.one("links", "id=? and case_id=?", (lid, cid))
    if not l:
        raise HTTPException(404)
    db.update("links", lid, {"status": r.status})
    audit.log(cid, "link.reviewed", {"link": lid, "tier": l["tier"], "status": r.status, "note": r.note}, actor=_user(request))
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


class ChatIn(BaseModel):
    question: str
    history: list[dict] = []


@app.post("/api/cases/{cid}/chat")
def case_chat(cid: str, body: ChatIn, request: Request):
    """Real-time, grounded answers about this case from the local model (streamed as plain text)."""
    _case(cid)
    q = body.question.strip()[:2000]
    if not q:
        raise HTTPException(400, "empty question")
    audit.log(cid, "chat.asked", {"question": q, "model": ai.pick_llm() or "facts only", "by": _user(request)})
    return StreamingResponse(chat.stream(cid, body.history, q), media_type="text/plain; charset=utf-8",
                             headers={"Cache-Control": "no-cache", "X-Model": ai.pick_llm() or "facts-only"})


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
    return Response(vault.decrypt_bytes(r["path"]), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{rid}.pdf"'})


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


@app.post("/api/cases/{cid}/signed-certificate/{file_id}")
async def signed_certificate(cid: str, file_id: str, request: Request, file: UploadFile = File(...)):
    """Upload the §63 certificate after Part A and Part B were signed with DSC / eSign; verify and keep it."""
    _case(cid)
    if not dsc.available():
        raise HTTPException(503, "signature checking library (pyHanko) is not installed")
    data = await file.read()
    if len(data) > 50 * 1024 * 1024 or not data.startswith(b"%PDF"):
        raise HTTPException(400, "upload the signed certificate as a PDF (max 50 MB)")
    try:
        from starlette.concurrency import run_in_threadpool  # pyHanko runs its own event loop
        return await run_in_threadpool(dsc.accept, cid, file_id, data, _user(request))
    except KeyError:
        raise HTTPException(404)


@app.get("/api/signed-certs/{sid}.pdf")
def get_signed_cert(sid: str):
    r = db.one("signed_certs", "id=?", (sid,))
    if not r:
        raise HTTPException(404)
    return Response(vault.decrypt_bytes(r["path"]), media_type="application/pdf",
                    headers={"Content-Disposition": f'inline; filename="{sid}.pdf"'})


@app.post("/api/cases/{cid}/seal")
def make_seal(cid: str, request: Request):
    _case(cid)
    return seal.build_seal(cid, str(request.base_url).rstrip("/"))


@app.get("/api/seals/{sid}.zip")
def get_seal_zip(sid: str):
    s = db.one("seals", "id=?", (sid,))
    if not s:
        raise HTTPException(404)
    return Response(vault.decrypt_bytes(s["path"]), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{sid}.zip"'})


@app.get("/api/seals/{sid}/seal.json")
def get_seal_json(sid: str):
    s = db.one("seals", "id=?", (sid,))
    if not s:
        raise HTTPException(404)
    with zipfile.ZipFile(io.BytesIO(vault.decrypt_bytes(s["path"]))) as z:
        return Response(z.read("seal.json"), media_type="application/json")


@app.get("/api/seal-key")
def seal_key():
    k = seal.public_info()
    return {"fingerprint": k["fingerprint"], "issuer": k["issuer"], "public_key": k["public_key"]}


@app.post("/api/cases/{cid}/reverify")
def reverify(cid: str, request: Request):
    """Tamper check: decrypt every protected copy, recompute its hashes and compare with the intake hashes."""
    _case(cid)
    out = []
    for f in db.select("files", "case_id=?", (cid,)) + db.select("documents", "case_id=?", (cid,)):
        r = intake.reverify(f["stored_path"])
        same = r.get("readable") and r["sha256"] == f["sha256"]
        out.append({"name": f["name"], "intake_sha256": f["sha256"], "now_sha256": r.get("sha256"),
                    "result": "unchanged" if same else "CHANGED", "detail": r.get("error")})
    changed = [o["name"] for o in out if o["result"] != "unchanged"]
    audit.log(cid, "integrity.reverified", {"files": len(out), "changed": changed}, actor=_user(request))
    return {"checked": len(out), "changed": len(changed), "files": out, "audit": audit.verify(cid)}


@app.get("/api/cases/{cid}/ai")
def ai_outputs(cid: str):
    _case(cid)
    rows = db.select("ai_outputs", "case_id=?", (cid,), "created")
    for r in rows:
        r["output_hash_ok"] = provenance.verify(r)
    return rows


def _latest(cid, kind, fid=None):
    rows = [r for r in db.select("ai_outputs", "case_id=?", (cid,), "created") if r["kind"] == kind and r.get("file_id") == fid]
    return rows[-1] if rows else None


@app.get("/api/cases/{cid}/overview")
def overview(cid: str):
    """What is in this evidence folder: measured facts for the case and for every item (no AI needed)."""
    _case(cid)
    cf = summary.case_facts(cid)
    items = []
    for f in db.select("files", "case_id=?", (cid,)) + db.select("documents", "case_id=?", (cid,)):
        try:
            ff = summary.file_facts(cid, f["id"])
        except Exception as e:
            ff = {"id": f["id"], "name": f["name"], "kind": f.get("kind", "document"), "facts": [f"Could not summarise: {e}"]}
        x = _latest(cid, "file_explanation", f["id"])
        ff["ai"] = x["data"] if x else None
        items.append(ff)
    x = _latest(cid, "case_summary")
    return {**cf, "ai": x["data"] if x else None, "items": items, "llm": ai.pick_llm()}


@app.post("/api/cases/{cid}/overview/ai-explain")
def overview_ai(cid: str, request: Request):
    _case(cid)
    cf = summary.case_facts(cid)
    t0 = time.time()
    text = summary.narrate(cf["name"], cf["facts"], "the evidence folder of case")
    if not text:
        raise HTTPException(503, ai.LAST_ERROR["msg"] or "Local AI is not available.")
    model = ai.pick_llm()
    out = {"text": text, "model": model, "seconds": round(time.time() - t0, 1),
           "note": "Written by a local AI from the measured facts only. An aid for review, not evidence."}
    provenance.record(cid, "case_summary", None, None, [model], {"facts": len(cf["facts"])}, out, actor=_user(request))
    return out


@app.post("/api/cases/{cid}/items/{fid}/ai-explain")
def item_ai(cid: str, fid: str, request: Request):
    _case(cid)
    try:
        ff = summary.file_facts(cid, fid)
    except KeyError:
        raise HTTPException(404, "no such file in this case")
    t0 = time.time()
    text = summary.narrate(ff["name"], ff["facts"], "the evidence file")
    if not text:
        raise HTTPException(503, ai.LAST_ERROR["msg"] or "Local AI is not available.")
    model = ai.pick_llm()
    out = {"text": text, "model": model, "seconds": round(time.time() - t0, 1),
           "note": "Written by a local AI from the measured facts only. An aid for review, not evidence."}
    row = db.one("files", "id=?", (fid,)) or db.one("documents", "id=?", (fid,))
    provenance.record(cid, "file_explanation", fid, row.get("sha256"), [model], {"facts": len(ff["facts"])}, out,
                      actor=_user(request))
    return out


@app.post("/api/cases/{cid}/files/{fid}/enhance")
def enhance(cid: str, fid: str, t: float, request: Request):
    f = db.one("files", "id=? and case_id=?", (fid, cid))
    if not f:
        raise HTTPException(404)
    with vault.plaintext_copy(f["stored_path"], suffix=Path(f["name"]).suffix) as tmp:
        try:
            orig, enh, params = vision.enhance_frame(tmp, t)
        except ValueError as e:
            raise HTTPException(400, str(e))
    import hashlib
    rec = provenance.record(cid, "enhancement", fid, f["sha256"], [], {**params, "frame_sha256": hashlib.sha256(orig).hexdigest()},
                            {"enhanced_png_sha256": hashlib.sha256(enh).hexdigest(), "label": "DERIVED - not original evidence"},
                            actor=_user(request))
    return {"id": rec["id"], "params": params, "original": base64.b64encode(orig).decode(),
            "enhanced": base64.b64encode(enh).decode(), "output_sha256": rec["output_sha256"]}


@app.get("/api/cases/{cid}/timeline")
def get_timeline(cid: str):
    from . import timeline
    c = _case(cid)
    ev = [{"stage": "received", "at": c["created"][:19].replace("T", " "), "source": "TraceSure intake (UTC)"}]
    s = db.select("seals", "case_id=?", (cid,), "created desc")
    if s:
        ev.append({"stage": "sealed", "at": s[0]["created"][:19].replace("T", " "), "source": f"{s[0]['id']} (UTC)"})
    files = db.select("files", "case_id=?", (cid,))
    for f in files:
        (f.get("media") or {}).pop("fingerprint", None)
    return {"exhibits": timeline.build(files, db.select("records", "case_id=?", (cid,)),
                                       db.select("links", "case_id=?", (cid,)), ev)}


def _describe_file(cid: str, f: dict, user: str) -> dict:
    if not describe.available():
        raise HTTPException(503, f"Local vision model {describe.VLM} is not available in Ollama (start Ollama; "
                                 f"install once with: ollama pull {describe.VLM})")
    vis = next((o["data"] for o in db.select("ai_outputs", "case_id=? and file_id=?", (cid, f["id"]))
                if o["kind"] == "vision"), {})
    with vault.plaintext_copy(f["stored_path"], suffix=Path(f["name"]).suffix) as tmp:
        try:
            res = describe.describe_video(tmp, vis, media.creation_ist(f.get("media") or {}))
        except modelguard.ModelIntegrityError as e:
            raise HTTPException(409, f"Refused: {e}")
        except requests.RequestException as e:
            raise HTTPException(503, f"Local vision model error: {e}")
    for old in db.select("ai_outputs", "case_id=? and file_id=?", (cid, f["id"])):
        if old["kind"] == "video_description":
            with db._lock, db.conn() as c:
                c.execute("delete from ai_outputs where id=?", (old["id"],))
    rec = provenance.record(cid, "video_description", f["id"], f["sha256"], [describe.VLM],
                            {"frames_per_event": 3, "temperature": 0, "seed": 7, "max_events": 4,
                             "frames_sha256": res["frames_sha256"]}, res, actor=user)
    return {"id": rec["id"], "file": f["name"], **res}


@app.post("/api/cases/{cid}/files/{fid}/describe")
def describe_one(cid: str, fid: str, request: Request):
    f = db.one("files", "id=? and case_id=?", (fid, cid))
    if not f or not (f.get("media") or {}).get("video_codec"):
        raise HTTPException(404, "video not found")
    return _describe_file(cid, f, _user(request))


@app.post("/api/cases/{cid}/describe-all")
def describe_all(cid: str, request: Request):
    _case(cid)
    vids = [f for f in db.select("files", "case_id=?", (cid,)) if (f.get("media") or {}).get("video_codec")]
    return {"videos": [_describe_file(cid, f, _user(request)) for f in vids]}


@app.post("/api/cases/{cid}/files/{fid}/carve")
def carve_file(cid: str, fid: str, request: Request):
    """Recover deleted files from a raw image held as evidence in this case.

    The image is only ever read.  Everything recovered is stored as derived
    material, encrypted like any other file, and is clearly marked as recovered
    rather than seized.
    """
    f = db.one("files", "id=? and case_id=?", (fid, cid))
    if not f:
        raise HTTPException(404, "file not found")
    if not carve.available():
        raise HTTPException(503, "The block classifier models/fragnet.npz is not trained yet "
                                 "(administrator: python -m tools.train_carver)")
    user = _user(request)
    out_dir = Path(f["stored_path"]).parent / "carved"
    with vault.plaintext_copy(f["stored_path"], suffix=Path(f["name"]).suffix) as tmp:
        with tempfile.TemporaryDirectory() as td:
            try:
                res = carve.carve(tmp, td)
            except modelguard.ModelIntegrityError as e:
                raise HTTPException(409, f"Refused: {e}")
            res["image"] = f["name"]          # report the exhibit's own name
            out_dir.mkdir(parents=True, exist_ok=True)
            for r in res["carved"]:                   # keep the recovered bytes, encrypted
                with open(os.path.join(td, r["file"]), "rb") as fh:
                    vault.encrypt_bytes(fh.read(), str(out_dir / (r["file"] + ".enc")))
                r["stored_path"] = str(out_dir / (r["file"] + ".enc"))

    for old in db.select("ai_outputs", "case_id=? and file_id=?", (cid, fid)):
        if old["kind"] == "carving":
            with db._lock, db.conn() as c:
                c.execute("delete from ai_outputs where id=?", (old["id"],))
    rec = provenance.record(cid, "carving", fid, f["sha256"], ["fragnet"],
                            {"block_bytes": carve.BLOCK, "model_sha256": res["model"]["sha256"]},
                            res, actor=user)
    audit.log(cid, "evidence.carved", {
        "file": f["name"], "image_sha256": res["image_sha256"],
        "candidates": len(res["carved"]), "recovered": res["recovered"],
        "note": "recovered data is derived material, not a seized original"}, actor=user)
    return {"id": rec["id"], "file": f["name"], **res}


def _chronos(cid: str) -> dict:
    row = next((o for o in db.select("ai_outputs", "case_id=?", (cid,)) if o["kind"] == "chronos"), None)
    if not row:
        raise HTTPException(404, "Chronos needs at least one recording in the case")
    return row["data"]


class AnchorIn(BaseModel):
    file_id: str
    kind: str = "event"            # event: the device showed X when a reference records Y · confirm: device clock is correct
    displayed: str = ""
    reference: str = ""
    uncertainty_s: float = 1.0
    source: str = ""
    note: str = ""


def _rechronos(cid: str, user: str) -> dict:
    """Re-solve the clocks from the stored measurements with the case's current references (no media decode)."""
    from . import chronos
    row = next((o for o in db.select("ai_outputs", "case_id=?", (cid,)) if o["kind"] == "chronos"), None)
    if not row or "raw" not in row["data"]:
        raise HTTPException(409, "Re-run the analysis once so Chronos keeps its measurements, then add the reference")
    trs = {o["file_id"]: o["data"] for o in db.select("ai_outputs", "case_id=?", (cid,)) if o["kind"] == "transcript"}
    refs = chronos.references(cid)
    ch = chronos.assemble(row["data"]["raw"], db.select("records", "case_id=?", (cid,)), trs, refs)
    with db._lock, db.conn() as c:
        c.execute("delete from ai_outputs where id=?", (row["id"],))
    rec = provenance.record(cid, "chronos", None, None, ["rapidocr"],
                            {"method": ch["method"], "mode": ch["mode"], "anchors": ["flash", "audio", "reference"],
                             "references": [a["id"] for a in refs], "replaces": row["id"]}, ch, actor=user)
    return {"id": rec["id"], "mode": ch["mode"], "summary": ch["summary"]}


@app.post("/api/cases/{cid}/time-anchors")
def add_time_anchor(cid: str, body: AnchorIn, request: Request):
    from . import chronos
    _case(cid)
    ch = _chronos(cid)
    raw = ch.get("raw") or {}
    if body.file_id not in (raw.get("clocks") or {}):
        raise HTTPException(400, "Pick a recording whose clock Chronos could read")
    if body.kind not in ("event", "confirm"):
        raise HTTPException(400, "kind must be 'event' or 'confirm'")
    if not body.source.strip():
        raise HTTPException(400, "Say where the reference time comes from (e.g. bank record, call record, DVR photo at seizure)")
    a = {**body.model_dump(), "by": _user(request)}
    a["id"] = "TA-" + uuid.uuid4().hex[:8]
    try:  # validate before storing
        clk = {**raw["clocks"][body.file_id]}
        clk["base"] = datetime.fromisoformat(clk["base"])
        chronos.reference_prior(a, clk, raw["names"][body.file_id])
    except (ValueError, KeyError) as e:
        raise HTTPException(400, str(e))
    from datetime import timezone
    db.insert("time_anchors", {"id": a["id"], "case_id": cid, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                               "data": {k: v for k, v in a.items() if k != "id"}})
    audit.log(cid, "time_anchor.added", {k: v for k, v in a.items()}, actor=_user(request))
    return {"anchor": a["id"], **_rechronos(cid, _user(request))}


@app.delete("/api/cases/{cid}/time-anchors/{aid}")
def del_time_anchor(cid: str, aid: str, request: Request):
    if not db.one("time_anchors", "id=? and case_id=?", (aid, cid)):
        raise HTTPException(404, "No such reference")
    with db._lock, db.conn() as c:
        c.execute("delete from time_anchors where id=? and case_id=?", (aid, cid))
    audit.log(cid, "time_anchor.removed", {"id": aid}, actor=_user(request))
    return _rechronos(cid, _user(request))


class ClaimIn(BaseModel):
    text: str = ""
    claim: dict | None = None


@app.post("/api/cases/{cid}/claims/parse")
def claim_parse(cid: str, body: ClaimIn):
    ch = _chronos(cid)
    day = next((datetime.strptime(x["time"][:19], "%Y-%m-%d %H:%M:%S") for x in ch["timeline"] if x["kind"] != "call"),
               datetime.now())
    return {"claim": claims.parse(body.text, claims.places_from(ch), day),
            "places": [{"id": p["id"], "label": p["label"]} for p in claims.places_from(ch)],
            "subjects": sorted({x["subject"] for x in ch["timeline"] if x.get("subject")})}


@app.post("/api/cases/{cid}/claims/test")
def claim_test(cid: str, body: ClaimIn, request: Request):
    ch = _chronos(cid)
    res = claims.evaluate(body.claim or {}, ch)
    if ch.get("mode", "absolute") != "absolute":  # times are not verified real time: say so with the verdict
        warn = {"relative": "No time reference has been confirmed: times are on one recording's clock, not verified "
                            "real time. The order of events holds; the time of day does not.",
                "single": "Only one recording and no reference: times are the device's own clock, not verified real time.",
                "unlinked": "The recordings are not linked and no reference is confirmed: times are each device's own "
                            "clock and cannot be compared across recordings."}.get(ch["mode"], "")
        res["clock_note"] = (warn + (" " + res["clock_note"] if res.get("clock_note") else "")).strip()
    rec = provenance.record(cid, "claim_test", None, None, [], {"statement": body.text, "claim": body.claim},
                            {"verdict": res["verdict"], "evidence": res.get("evidence"), "uncorrected": res.get("uncorrected_verdict")},
                            actor=_user(request))
    return {**res, "id": rec["id"], "output_sha256": rec["output_sha256"]}


@app.get("/api/cases/{cid}/audit")
def get_audit(cid: str):
    return {"chain": audit.verify(cid), "events": audit.events(cid)}


app.mount("/", StaticFiles(directory=ROOT / "static", html=True), name="static")
