"""End-to-end case processing: intake → extraction → media AI → rules → stored findings."""
from __future__ import annotations

import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import audit, db, extract, intake, media
from .rules import RULESET_VERSION, Engine


def case_dir(case_id: str) -> Path:
    d = db.DATA / "cases" / case_id
    (d / "pages").mkdir(parents=True, exist_ok=True)
    return d


def analyse_media(f: dict, pages: Path) -> dict:
    m = media.ffprobe(f["stored_path"])
    if m.get("video_codec"):
        m["clock"] = media.burned_clock(f["stored_path"])
        if m["clock"]:
            # keep the frame for the source viewer
            img = media._frame(f["stored_path"], 0.1)
            if img is not None:
                from PIL import Image
                Image.fromarray(img[:, :, ::-1]).save(pages / f"{f['id']}_frame.png")
        m["fingerprint"] = media.fingerprint(f["stored_path"])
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
                                                   "sha256": it["sha256"], "size": it["size"]})

    files = [it for it in items if it["kind"] == "media"]
    docs_in = [it for it in items if it["kind"] == "document"]

    # 3. document extraction (OCR/PDF/tables) and media analysis, in parallel
    t = time.perf_counter()
    with ThreadPoolExecutor(max_workers=6) as ex:
        media_jobs = {f["id"]: ex.submit(analyse_media, f, cdir / "pages") for f in files}
        doc_jobs = {d["id"]: ex.submit(extract.extract_document, d["stored_path"], d["id"], cdir / "pages") for d in docs_in}
        for f in files:
            f["media"] = media_jobs[f["id"]].result()
        doc_results = {k: v.result() for k, v in doc_jobs.items()}
    timing["extract_ai"] = time.perf_counter() - t

    docs, records = [], []
    for d in docs_in:
        r = doc_results[d["id"]]
        docs.append({"id": d["id"], "case_id": case_id, "name": d["name"], "rel_path": d["rel_path"],
                     "stored_path": d["stored_path"], "sha256": d["sha256"], "doc_type": r["doc_type"],
                     "method": r["method"], "pages": {"pages": r["pages"], "table": r.get("table")},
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
    timing["total"] = time.perf_counter() - t0

    # store
    db.delete_case_rows(case_id)
    for f in files:
        db.insert("files", {"id": f["id"], "case_id": case_id, "evd_uuid": f["evd_uuid"], "name": f["name"],
                            "rel_path": f["rel_path"], "stored_path": f["stored_path"], "size": f["size"],
                            "md5": f["md5"], "sha1": f["sha1"], "sha256": f["sha256"], "kind": f["kind"],
                            "role": f.get("role"), "media": {**f["media"], "exhibit": f.get("exhibit")}})
    for d in docs:
        db.insert("documents", d)
    for r in records:
        db.insert("records", {"id": r["id"], "case_id": case_id, "doc_id": r["doc_id"], "kind": r["kind"],
                              "data": r["data"], "sources": r["sources"]})
    for l in links:
        db.insert("links", l)
    for fd in findings:
        db.insert("findings", fd)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("Critical", "Major", "Minor")}
    overall = round(sum(e["score"] for e in exhibits) / len(exhibits)) if exhibits else 0
    info = {"timing": {k: round(v, 2) for k, v in timing.items()}, "counts": counts, "exhibits": exhibits,
            "completeness": overall, "ruleset": RULESET_VERSION, "files": len(files), "documents": len(docs)}
    db.update("cases", case_id, {"status": "ready", "info": info})
    audit.log(case_id, "reconciliation.completed", {"findings": len(findings), "links": len(links), **counts,
                                                    "seconds": info["timing"]["total"]})
    return case_id
