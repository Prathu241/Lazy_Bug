"""Controlled intake: copy originals into protected storage and hash them in one read."""
from __future__ import annotations

import hashlib
import os
import stat
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MEDIA_EXT = {".dav", ".mp4", ".mkv", ".avi", ".mov", ".3gp", ".h264", ".ts", ".wav", ".mp3", ".m4a", ".amr"}
DOC_EXT = {".pdf", ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".csv", ".xlsx", ".xls"}
CHUNK = 4 * 1024 * 1024


def classify(path: Path) -> str | None:
    ext = path.suffix.lower()
    if ext in MEDIA_EXT:
        return "media"
    if ext in DOC_EXT:
        return "document"
    return None


def copy_and_hash(src: Path, dst: Path) -> dict:
    """Read the source once: write the protected copy and compute MD5, SHA-1, SHA-256 together."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    size = 0
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        while chunk := fi.read(CHUNK):
            size += len(chunk)
            for x in h.values():
                x.update(chunk)
            fo.write(chunk)
    os.chmod(dst, stat.S_IREAD)  # protected original: read-only
    return {"size": size, **{k: v.hexdigest() for k, v in h.items()}}


def intake(src_root: Path, store: Path) -> list[dict]:
    items = []
    for p in sorted(src_root.rglob("*")):
        if p.is_file() and (kind := classify(p)):
            rel = p.relative_to(src_root).as_posix()
            items.append({"src": p, "rel": rel, "kind": kind})

    def work(it):
        fid = uuid.uuid4().hex[:12]
        dst = store / "originals" / fid / it["src"].name
        hs = copy_and_hash(it["src"], dst)
        return {"id": fid, "evd_uuid": f"EVD-{uuid.uuid4()}", "name": it["src"].name, "rel_path": it["rel"],
                "stored_path": str(dst), "kind": it["kind"], **hs}

    with ThreadPoolExecutor(max_workers=min(8, (os.cpu_count() or 2))) as ex:
        return list(ex.map(work, items))
