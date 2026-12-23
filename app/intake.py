"""Controlled intake: copy originals into protected storage and hash them in one read."""
from __future__ import annotations

import hashlib
import os
import stat
import uuid
from datetime import datetime, timezone

from . import vault
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MEDIA_EXT = {".dav", ".mp4", ".mkv", ".avi", ".mov", ".3gp", ".h264", ".ts", ".wav", ".mp3", ".m4a", ".amr",
             ".webm", ".flv", ".wmv", ".m4v", ".mpg", ".mpeg", ".ogg", ".opus", ".aac", ".flac", ".wma", ".3ga", ".asf"}
TEXT_EXT = {".json", ".xml", ".html", ".htm", ".log", ".md", ".eml", ".ini", ".cfg", ".yaml", ".yml", ".vcf", ".ics",
            ".srt", ".vtt", ".sql", ".tsv", ".rtf"}
DOC_EXT = {".pdf", ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".csv", ".xlsx", ".xls", ".xlsm", ".ods", ".docx", ".txt"} | TEXT_EXT
# Raw forensic images: a bit-stream copy of a whole device or partition,
# produced upstream by an imaging tool. Held as one file and never parsed
# as a document, it is the input the carver works on.
IMAGE_EXT = {".img", ".dd", ".raw", ".e01", ".001", ".bin"}
CHUNK = 4 * 1024 * 1024


def classify(path: Path) -> str | None:
    ext = path.suffix.lower()
    if ext in MEDIA_EXT:
        return "media"
    if ext in DOC_EXT:
        return "document"
    if ext in IMAGE_EXT:
        return "image"
    return "other"  # any other format is still taken in, hashed, protected and profiled


class CopyVerificationError(Exception):
    """The protected copy does not match what was read, or the source changed during the copy."""


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def source_times(st: os.stat_result) -> dict:
    """The original file's file-system dates, captured BEFORE it is read (reading can update 'accessed')."""
    out = {"modified": _iso(st.st_mtime), "accessed": _iso(st.st_atime), "size_bytes": st.st_size}
    # on Windows st_ctime is the creation time; on Linux/macOS it is the metadata-change time
    out["created" if os.name == "nt" else "metadata_changed"] = _iso(st.st_ctime)
    if hasattr(st, "st_birthtime"):
        out["created"] = _iso(st.st_birthtime)
    return out


def copy_and_hash(src: Path, dst: Path) -> dict:
    """Forensic intake of one file.

    1. Record the source's size and file-system dates before touching it.
    2. Read every byte once, in order (4 MB blocks), computing MD5, SHA-1 and SHA-256 together while
       writing the bytes into an encrypted, read-only protected copy.
    3. Check the source did not change while it was being copied (size and modified time).
    4. Verify-after-copy: read the protected copy back, decrypt it and recompute its SHA-256.
       It must equal the hash taken from the source.  Any mismatch stops the intake (fail closed).
    Hashes are of the original bytes, so they match what any other forensic tool computes."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    st0 = os.stat(src)
    times = source_times(st0)
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    size = 0
    with open(src, "rb") as fi, vault.Writer(dst) as fo:
        while chunk := fi.read(CHUNK):
            size += len(chunk)
            for x in h.values():
                x.update(chunk)
            fo.write(chunk)
    os.chmod(dst, stat.S_IREAD)  # protected original: read-only
    hashes = {k: v.hexdigest() for k, v in h.items()}

    st1 = os.stat(src)
    if st1.st_size != st0.st_size or st1.st_mtime != st0.st_mtime or size != st0.st_size:
        raise CopyVerificationError(f"{src.name}: the source changed while it was being copied")

    back = reverify(str(dst))
    if not back.get("readable") or back["sha256"] != hashes["sha256"] or back["size"] != size:
        raise CopyVerificationError(f"{src.name}: verify-after-copy failed "
                                    f"({back.get('error') or 'protected copy hash differs from source hash'})")
    verification = {"method": "read back + decrypt + SHA-256 recomputed", "copy_sha256": back["sha256"],
                    "matches_source": True, "source_unchanged_during_copy": True,
                    "verified_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    return {"size": size, **hashes, "source_times": times, "verification": verification}


def intake(src_root: Path, store: Path) -> list[dict]:
    items = []
    for p in sorted(src_root.rglob("*")):
        if p.is_file() and not p.name.startswith("~$") and (kind := classify(p)):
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
