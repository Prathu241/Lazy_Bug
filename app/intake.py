"""Controlled intake: copy originals into protected storage and hash them in one read."""
from __future__ import annotations

import hashlib
import os
import stat
import uuid

from . import vault
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MEDIA_EXT = {".dav", ".mp4", ".mkv", ".avi", ".mov", ".3gp", ".h264", ".ts", ".wav", ".mp3", ".m4a", ".amr"}
DOC_EXT = {".pdf", ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".csv", ".xlsx", ".xls", ".docx", ".txt"}
CHUNK = 4 * 1024 * 1024


def classify(path: Path) -> str | None:
    ext = path.suffix.lower()
    if ext in MEDIA_EXT:
        return "media"
    if ext in DOC_EXT:
        return "document"
    return None


def copy_and_hash(src: Path, dst: Path) -> dict:
    """Read the source once: write the encrypted protected copy and compute MD5, SHA-1, SHA-256 together.
    Hashes are of the original plaintext bytes, so they match what any other tool computes."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    size = 0
    with open(src, "rb") as fi, vault.Writer(dst) as fo:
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
        dst = store / "originals" / fid / (it["src"].name + ".enc")
        hs = copy_and_hash(it["src"], dst)
        return {"id": fid, "evd_uuid": f"EVD-{uuid.uuid4()}", "name": it["src"].name, "rel_path": it["rel"],
                "stored_path": str(dst), "work_path": str(it["src"]), "kind": it["kind"], **hs}

    with ThreadPoolExecutor(max_workers=min(8, (os.cpu_count() or 2))) as ex:
        return list(ex.map(work, items))


def reverify(stored_path: str) -> dict:
    """Decrypt the protected copy and recompute its hashes (GCM also detects any change to the stored bytes)."""
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    size = 0
    try:
        for chunk in vault.iter_plain(stored_path):
            size += len(chunk)
            for x in h.values():
                x.update(chunk)
    except vault.TamperError as e:
        return {"readable": False, "error": str(e)}
    except FileNotFoundError:
        return {"readable": False, "error": "protected copy is missing"}
    return {"readable": True, "size": size, **{k: v.hexdigest() for k, v in h.items()}}
