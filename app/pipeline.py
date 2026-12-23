"""End-to-end case processing: intake → extraction → media AI → rules → stored findings."""
from __future__ import annotations

import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import audit, bank, cdr, chronos, db, extract, intake, media, provenance, transcribe, vault, vision
from .rules import RULESET_VERSION, Engine


def case_dir(case_id: str) -> Path:
    d = db.DATA / "cases" / case_id
    (d / "pages").mkdir(parents=True, exist_ok=True)
    return d


def analyse_media(f: dict, pages: Path) -> dict:
    m = media.ffprobe(f["work_path"])
    if m.get("video_codec"):
        m["clock"] = media.burned_clock(f["work_path"])
        if m["clock"]:
            # keep the frame for the source viewer
            img = media._frame(f["work_path"], 0.1)
            if img is not None:
                from PIL import Image
                Image.fromarray(img[:, :, ::-1]).save(pages / f"{f['id']}_frame.png")
        m["fingerprint"] = media.fingerprint(f["work_path"])
    return m


def run_case(name: str, src: Path, case_id: str | None = None) -> str:
    case_id = case_id or uuid.uuid4().hex[:10]
    cdir = case_dir(case_id)
    t0 = time.perf_counter()
    timing = {}
    db.insert("cases", {"id": case_id, "name": name, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        "status": "processing", "info": {}})
    audit.log(case_id, "case.created", {"name": name, "source": str(src), "ruleset": RULESET_VERSION})

    # 1-2. intake + registration + hashing
    t = time.perf_counter()
    items = intake.intake(src, cdir)
    timing["intake_hash"] = time.perf_counter() - t
    for it in items:
        audit.log(case_id, "evidence.registered", {"evd_uuid": it["evd_uuid"], "name": it["rel_path"],
                                                   "sha256": it["sha256"], "size": it["size"],
                                                   "source_times": it["source_times"]})
        audit.log(case_id, "evidence.copy_verified", {"name": it["rel_path"], **it["verification"]})

    files = [it for it in items if it["kind"] == "media"]
    docs_in = [it for it in items if it["kind"] == "document"]
    # Raw forensic images are held as evidence but not parsed: their contents
    # are blocks of a device, examined on request by the carver.
    images = [it for it in items if it["kind"] == "image"]

    # 3. document extraction (OCR/PDF/tables) and media analysis, in parallel
    t = time.perf_counter()
    with ThreadPoolExecutor(max_workers=6) as ex:
        media_jobs = {f["id"]: ex.submit(analyse_media, f, cdir / "pages") for f in files}
        doc_jobs = {d["id"]: ex.submit(extract.extract_document, d["work_path"], d["id"], cdir / "pages") for d in docs_in}
        for f in files:
            f["media"] = media_jobs[f["id"]].result()
        doc_results = {k: v.result() for k, v in doc_jobs.items()}
    timing["extract_ai"] = time.perf_counter() - t

    docs, records = [], []
    for d in docs_in:
        r = doc_results[d["id"]]
        docs.append({"id": d["id"], "case_id": case_id, "name": d["name"], "rel_path": d["rel_path"],
                     "stored_path": d["stored_path"], "sha256": d["sha256"], "doc_type": r["doc_type"],
                     "method": r["method"], "pages": {"pages": r["pages"], "table": r.get("table"),
                               "intake": {"source_times": d["source_times"], "verification": d["verification"]}},
                     "spans": r["spans"]})
        for rec in r["records"]:
            records.append({"id": uuid.uuid4().hex[:12], "case_id": case_id, "doc_id": d["id"], **rec})
        audit.log(case_id, "document.extracted", {"name": d["rel_path"], "type": r["doc_type"], "method": r["method"],
                                                  "records": len(r["records"])})

    # 4-6. linking + rules
    t = time.perf_counter()
    eng = Engine(case_id, files, docs, records)
    links, findings, exhibits = eng.run()
    timing["rules"] = time.perf_counter() - t

    # 7. AI / computer vision on media, and communication-data analysis
    t = time.perf_counter()
    ai_out = []  # (kind, file_id, input_sha, models, params, output)
    windows = []

    def ai_media(f):
        res = []
        m = f["media"]
        start = media.creation_ist(m)
        if m.get("video_codec"):
            v = vision.analyse_video(f["work_path"], f["id"], cdir / "pages", start, fp=f["media"].get("fingerprint"))
            res.append(("vision", f["id"], f["sha256"], (["yolov8n.onnx"] if vision.yolo_available() else []) + ["rapidocr"],
                        {"sample_fps": vision.SAMPLE_FPS, "motion": "MOG2(history=20,var=25)", "yolo_conf": 0.35,
                         "time_reference": "container creation_time (IST)" if start else "none"}, v))
        if m.get("audio") and transcribe.available():
            tr = transcribe.transcribe(f["work_path"], start)
            res.append(("transcript", f["id"], f["sha256"], [f"whisper-{transcribe.SIZE}/model.bin"],
                        {"beam_size": 5, "vad_filter": True, "temperature": 0.0}, tr))
        return res

    with ThreadPoolExecutor(max_workers=3) as ex:
        for r in ex.map(ai_media, files):
            ai_out.extend(r)
    for f in files:
        st = media.creation_ist(f["media"])
        if st and f["media"].get("duration"):
            windows.append((f["id"], st, st + timedelta(seconds=f["media"]["duration"])))
    cdr_rows = [r for r in records if r["kind"] == "cdr_row"]
    if cdr_rows:
        inv = [r for r in records if r["kind"] == "inventory_row"]
        ca = cdr.analyse(cdr_rows, inv, files, windows)
        cdr_doc = next((d for d in docs if d["id"] == cdr_rows[0]["doc_id"]), None)
        ai_out.append(("cdr_analysis", None, cdr_doc["sha256"] if cdr_doc else None, [],
                       {"window": ca.get("window_basis", "video evidence span +/- 30 min"), "imei_match": "first 14 digits"}, ca))
        tg = ca.get("target") or {}
        recs_by_row = {r["sources"].get("start", {}).get("row"): r for r in cdr_rows}
        for ch in tg.get("device_changes", [])[:5]:
            rec = recs_by_row.get(ch["row"])
            refs = [eng.ref_rec(rec, f, f"CDR row {ch['row']}") for f in ("imei", "imsi", "start") if rec and rec["data"].get(f)]
            eng.find("P1", {"number": tg["number"], **ch}, refs)
        for dl in ca.get("device_links", []):
            if dl.get("file_id"):
                links.append({"id": uuid.uuid4().hex[:12], "case_id": case_id, "a_type": "record", "a_id": dl["record_id"],
                              "b_type": "file", "b_id": dl["file_id"], "tier": 2, "rule": "CDR-IMEI", "score": None,
                              "status": "documented", "detail": {"imei": dl["imei"], "time": dl["time"], "cell": dl["cell"],
                                                                 "consistent_with_video": dl.get("consistent_with_video")}})
    bank_rows = [r for r in records if r["kind"] == "bank_row"]
    if bank_rows:
        nums = {cdr.digits(r["data"].get(k))[-10:] for r in cdr_rows for k in ("a_party", "b_party")} - {""}
        for did in dict.fromkeys(r["doc_id"] for r in bank_rows):  # one analysis per statement
            ba = bank.analyse([r for r in bank_rows if r["doc_id"] == did], nums)
            bdoc = next((d for d in docs if d["id"] == did), None)
            ba["document"] = bdoc["name"] if bdoc else None
            ai_out.append(("bank_analysis", None, bdoc["sha256"] if bdoc else None, [],
                           {"balance_tolerance": 0.01, "pass_through": "credit >= 10000 out again 90-110% within 48 h",
                            "structuring": "cash deposits 45000-49999", "method": "deterministic"}, ba))
    timing["ai_vision"] = time.perf_counter() - t

    # 8. Chronos: reconcile every device clock and build one corrected timeline
    t = time.perf_counter()
    # one recording is enough: alone it gets a single-device check, with an officer's reference it gets real time
    if any(f["media"].get("video_codec") or f["media"].get("audio") for f in files):
        trs = {fid: out for kind, fid, _, _, _, out in ai_out if kind == "transcript"}
        integ = {fid: out.get("clock_check") for kind, fid, _, _, _, out in ai_out if kind == "vision" and out.get("clock_check")}
        try:
            refs = chronos.references(case_id)
            ch = chronos.run(files, records, trs, refs, integ)
            ai_out.append(("chronos", None, None, ["rapidocr"], {"method": ch["method"], "mode": ch["mode"],
                                                                 "anchors": ["flash", "audio", "reference"],
                                                                 "references": [a["id"] for a in refs],
                                                                 "checks": ["transit", "speech", "clock_continuity", "drift"]}, ch))
        except Exception as e:  # never block the case on Chronos
            audit.log(case_id, "chronos.failed", {"error": str(e)})
    timing["chronos"] = time.perf_counter() - t
    timing["total"] = time.perf_counter() - t0

    # store
    db.delete_case_rows(case_id)
    for f in files:
        db.insert("files", {"id": f["id"], "case_id": case_id, "evd_uuid": f["evd_uuid"], "name": f["name"],
                            "rel_path": f["rel_path"], "stored_path": f["stored_path"], "size": f["size"],
                            "md5": f["md5"], "sha1": f["sha1"], "sha256": f["sha256"], "kind": f["kind"],
                            "role": f.get("role"), "media": {**f["media"], "exhibit": f.get("exhibit"),
                                                            "intake": {"source_times": f["source_times"],
                                                                       "verification": f["verification"]}}})
    for im in images:
        db.insert("files", {"id": im["id"], "case_id": case_id, "evd_uuid": im["evd_uuid"],
                            "name": im["name"], "rel_path": im["rel_path"],
                            "stored_path": im["stored_path"], "size": im["size"],
                            "md5": im["md5"], "sha1": im["sha1"], "sha256": im["sha256"],
                            "kind": im["kind"], "role": im.get("role"),
                            "media": {"raw_image": True, "exhibit": im.get("exhibit"),
                                      "intake": {"source_times": im["source_times"],
                                                 "verification": im["verification"]}}})
    for d in docs:
        db.insert("documents", d)
    db.insert_many("records", [{"id": r["id"], "case_id": case_id, "doc_id": r["doc_id"], "kind": r["kind"],
                                "data": r["data"], "sources": r["sources"]} for r in records])
    for l in links:
        db.insert("links", l)
    for fd in findings:
        db.insert("findings", fd)
    for kind, fid, isha, models, params, out in ai_out:
        provenance.record(case_id, kind, fid, isha, models, params, out)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("Critical", "Major", "Minor")}
    overall = round(sum(e["score"] for e in exhibits) / len(exhibits)) if exhibits else 0
    info = {"timing": {k: round(v, 2) for k, v in timing.items()}, "counts": counts, "exhibits": exhibits,
            "completeness": overall, "ruleset": RULESET_VERSION, "files": len(files) + len(images),
            "documents": len(docs), "raw_images": len(images)}
    # rendered pages and video frames are evidence-derived too: encrypt them at rest
    for p in (cdir / "pages").iterdir():
        if p.is_file() and p.suffix != ".enc":
            vault.encrypt_file_inplace(p)
    db.update("cases", case_id, {"status": "ready", "info": info})
    audit.log(case_id, "reconciliation.completed", {"findings": len(findings), "links": len(links), **counts,
                                                    "seconds": info["timing"]["total"]})
    return case_id
