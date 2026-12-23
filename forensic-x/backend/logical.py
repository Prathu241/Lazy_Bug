"""Logical acquisition: a verified, byte-exact copy of selected files or a whole folder.

For each file:
  1. read the source read-only, hashing (SHA-256) while copying to the evidence folder
  2. re-hash the written copy from disk independently
  3. re-read the source and hash it again (it must not have changed)
  VERIFIED only when all three hashes are equal and the byte count matches.
Original timestamps are recorded in the manifest and applied to the copy; the
copy is then made read-only. Nothing is ever written to the source.
Use it when a whole-disk image is not possible or not needed (e.g. a shared
folder, a phone export, files on a live system). Deleted files and slack space
are NOT captured by a logical copy: use disk imaging for those.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import custody, db
from .acquire import JOBS, _progress, preflight
from .safety import O_BINARY

CHUNK = 1 << 20


def _iso(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")


def _hash(path: str) -> str:
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | O_BINARY)
    try:
        while b := os.read(fd, CHUNK):
            h.update(b)
    finally:
        os.close(fd)
    return h.hexdigest()


def plan(source: str) -> tuple[Path, list[Path]]:
    src = Path(source).resolve()
    if src.is_file():
        return src.parent, [src]
    if not src.is_dir():
        raise FileNotFoundError(source)
    files = [p for p in src.rglob("*") if p.is_file() and not p.is_symlink()]
    return src, sorted(files)


def start(case_id: str, source: str, out_dir: Path) -> str:
    base, files = plan(source)
    acq_id = uuid.uuid4().hex[:12]
    evidence_id = f"EVD-{datetime.now(timezone.utc):%Y%m%d}-{acq_id[:5].upper()}"
    sizes = [p.stat().st_size for p in files]
    total = sum(sizes)
    probe = Path(out_dir)
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    # same checks as imaging: enough free space, and no single file too big for a FAT32 destination
    preflight(total, str(probe / "_"), largest_file=max(sizes, default=0))
    info = {"path": str(Path(source).resolve()), "kind": "logical", "size_bytes": total, "file_count": len(files)}
    db.insert("acquisitions", {"id": acq_id, "case_id": case_id, "evidence_id": evidence_id, "source_path": info["path"],
                               "source_kind": "logical", "source_info": info, "output_path": str(out_dir),
                               "output_format": "logical copy", "sector_size": 0, "total_sectors": len(files),
                               "status": "running", "started": custody.now()})
    custody.log("acquisition.started", {"mode": "logical copy", "source": info["path"], "files": len(files),
                                        "bytes": total, "output": str(out_dir)}, case_id, acq_id)
    JOBS[acq_id] = {"status": "running", "bytes": 0, "total": total, "bad": 0, "phase": "copying files", "step": 1, "steps": 1, "passes_after": 0, "cancel": False}
    threading.Thread(target=_run, args=(acq_id, case_id, base, files, out_dir), daemon=True).start()
    return acq_id


def _run(acq_id, case_id, base: Path, files: list[Path], out_dir: Path):
    job = JOBS[acq_id]
    out_dir.mkdir(parents=True, exist_ok=False)
    manifest, done, failed, mismatch = [], 0, 0, 0
    try:
        for i, p in enumerate(files):
            if job.get("cancel"):
                break
            rel = p.relative_to(base) if p != base else Path(p.name)
            dst = out_dir / "files" / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            rec = {"path": str(rel).replace("\\", "/"), "size": None, "status": None}
            try:
                st = p.stat()
                rec.update(size=st.st_size, modified=_iso(st.st_mtime), accessed=_iso(st.st_atime),
                           created=_iso(getattr(st, "st_birthtime", st.st_ctime)))
                h, n = hashlib.sha256(), 0
                fd = os.open(str(p), os.O_RDONLY | O_BINARY)
                try:
                    with open(dst, "xb") as out:          # "x": never overwrite
                        while b := os.read(fd, CHUNK):
                            h.update(b)
                            out.write(b)
                            n += len(b)
                            job["bytes"] = done + n
                            _progress(job, done + n)
                finally:
                    os.close(fd)
                src_hash, copy_hash, reread = h.hexdigest(), _hash(str(dst)), _hash(str(p))
                os.utime(dst, (st.st_atime, st.st_mtime))
                os.chmod(dst, stat.S_IREAD)
                ok = src_hash == copy_hash == reread and n == st.st_size
                rec.update(bytes_copied=n, source_sha256=src_hash, copy_sha256=copy_hash, source_rehash_sha256=reread,
                           status="VERIFIED" if ok else "MISMATCH")
                mismatch += not ok
                done += n
            except OSError as e:
                rec.update(status="FAILED", error=f"{type(e).__name__}: {e}")
                failed += 1
            manifest.append(rec)
            job["files_done"] = i + 1
        complete = len(manifest) == len(files)
        status = ("INCOMPLETE" if not complete else "FAILED" if failed == len(files) and files
                  else "MISMATCH" if mismatch else "NOT VERIFIED" if failed else "VERIFIED")
        mpath = out_dir / "manifest.json"
        body = {"evidence_acquisition": acq_id, "source": str(base), "created": custody.now(), "status": status, "files": manifest}
        mpath.write_text(json.dumps(body, indent=2), encoding="utf-8")
        msha = _hash(str(mpath))
        os.chmod(mpath, stat.S_IREAD)
        msg = {"VERIFIED": f"All {len(files)} files copied byte-for-byte; source, copy and re-read hashes match.",
               "MISMATCH": f"{mismatch} file(s) differ between source and copy (or the source changed during copying).",
               "NOT VERIFIED": f"{failed} file(s) could not be read; the rest are verified.",
               "INCOMPLETE": f"Stopped after {len(manifest)} of {len(files)} files.",
               "FAILED": "No file could be read."}[status]
        db.update("acquisitions", "id", acq_id, {
            "status": status, "message": msg, "bytes_acquired": done, "sectors_read": len(manifest),
            "bad_sector_count": failed, "image_sha256": msha, "completed": custody.now(),
            "verification": {"result": status, "files": len(files), "verified": sum(r["status"] == "VERIFIED" for r in manifest),
                             "mismatch": mismatch, "failed": failed, "manifest_sha256": msha, "manifest": str(mpath)}})
        custody.log("acquisition.completed", {"mode": "logical copy", "status": status, "files": len(manifest),
                                              "bytes": done, "failed": failed, "mismatch": mismatch,
                                              "manifest_sha256": msha}, case_id, acq_id)
        job.update(status=status, phase="done", bytes=done)
    except Exception as e:
        db.update("acquisitions", "id", acq_id, {"status": "FAILED", "message": f"{type(e).__name__}: {e}", "completed": custody.now()})
        custody.log("acquisition.failed", {"error": str(e)}, case_id, acq_id)
        job.update(status="FAILED", phase="failed", error=str(e))


def manifest(acq: dict) -> dict | None:
    m = (acq.get("verification") or {}).get("manifest")
    if m and os.path.exists(m):
        return json.loads(Path(m).read_text(encoding="utf-8"))
    return None
