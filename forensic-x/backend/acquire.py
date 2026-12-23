"""RAW (bit-stream) acquisition with integrity verification.

How one acquisition runs
  1. The source is opened read-only (safety.Source).  Its size and details are recorded.
  2. It is read in 1 MiB chunks, in order.  If a chunk cannot be read, that chunk is re-read sector by
     sector; each unreadable sector is written to the image as zeros (so every later offset stays
     correct) and recorded in bad_sectors.  Nothing is skipped silently.
  3. The bytes read are hashed (SHA-256, whole source and per chunk) while being written to the image.
  4. Verification, done independently of step 3:
       a. the finished image file is read back from disk and hashed again, whole and per chunk;
       b. if the read was complete and error-free, the source is read a second time and hashed, which
          shows it did not change during acquisition.
  5. The image is made read-only.  Every step goes into the chain of custody.

Result
  VERIFIED     every sector read, image hash == source hash == second source hash
  NOT VERIFIED unreadable sectors: the image is a best-effort copy and cannot be proven identical
  INCOMPLETE   acquisition stopped before the end (cancelled or the source ended early)
  MISMATCH     hashes differ
An acquisition is never reported VERIFIED unless the comparison covered every byte.
"""
from __future__ import annotations

import hashlib
import os
import stat
import threading
import time
import uuid

from . import custody, db
from .safety import Source

CHUNK = 1024 * 1024
JOBS: dict[str, dict] = {}  # live progress, by acquisition id


def _read_full(src: Source, offset: int, length: int) -> bytes:
    out = b""
    while len(out) < length:
        b = src.read(offset + len(out), length - len(out))
        if not b:
            break
        out += b
    return out


def _hash_file(path: str, chunk_lengths: list[int] | None = None) -> tuple[str, list[str]]:
    h, parts = hashlib.sha256(), []
    with open(path, "rb") as f:
        if chunk_lengths:
            for n in chunk_lengths:
                b = f.read(n)
                h.update(b)
                parts.append(hashlib.sha256(b).hexdigest())
        else:
            while b := f.read(CHUNK):
                h.update(b)
    return h.hexdigest(), parts


def start(case_id: str, source_path: str, output_path: str, sector_size: int = 512, *,
          fault_sectors=None, stop_after_bytes: int | None = None, source_info_extra: dict | None = None) -> str:
    acq_id = uuid.uuid4().hex[:12]
    evidence_id = f"EVD-{time.strftime('%Y%m%d')}-{acq_id[:6].upper()}"
    src = Source(source_path, sector_size, fault_sectors)
    info = {**src.info(), **(source_info_extra or {})}
    db.insert("acquisitions", {"id": acq_id, "case_id": case_id, "evidence_id": evidence_id, "source_path": source_path,
                               "source_kind": src.kind, "source_info": info, "output_path": output_path,
                               "output_format": "RAW", "sector_size": sector_size, "total_sectors": info["total_sectors"],
                               "status": "running", "started": custody.now()})
    custody.log("acquisition.started", {"evidence_id": evidence_id, "source": source_path, "source_kind": src.kind,
                                        "size_bytes": src.size, "output": output_path, "format": "RAW",
                                        "simulated_faults": sorted(fault_sectors or [])}, case_id, acq_id)
    JOBS[acq_id] = {"status": "running", "bytes": 0, "total": src.size, "bad": 0, "phase": "reading source",
                    "cancel": False, "started": time.time()}
    threading.Thread(target=_run, args=(acq_id, case_id, src, output_path, stop_after_bytes), daemon=True).start()
    return acq_id


def cancel(acq_id: str):
    if acq_id in JOBS:
        JOBS[acq_id]["cancel"] = True


def _run(acq_id, case_id, src: Source, output_path, stop_after_bytes):
    job = JOBS[acq_id]
    ss, size = src.sector_size, src.size
    h_src = hashlib.sha256()
    chunk_rows, bad = [], []
    done, stopped_reason = 0, None
    try:
        with open(output_path, "xb") as out:  # 'x': never overwrite
            idx = 0
            while done < size:
                if job["cancel"]:
                    stopped_reason = "cancelled by examiner"
                    break
                if stop_after_bytes is not None and done >= stop_after_bytes:
                    stopped_reason = "source stopped responding (simulated interruption)"
                    break
                n = min(CHUNK, size - done)
                chunk_bad = 0
                try:
                    data = _read_full(src, done, n)
                except OSError:
                    parts = []  # fall back to sector-by-sector for this chunk
                    for s_off in range(done, done + n, ss):
                        ln = min(ss, done + n - s_off)
                        try:
                            parts.append(_read_full(src, s_off, ln))
                        except OSError as e:
                            sec = s_off // ss
                            bad.append(sec)
                            chunk_bad += 1
                            db.insert("bad_sectors", {"acq_id": acq_id, "sector": sec, "error": str(e)})
                            parts.append(b"\x00" * ln)
                    data = b"".join(parts)
                if len(data) < n:  # the source ended before its reported size
                    if data:
                        out.write(data)
                        h_src.update(data)
                        chunk_rows.append((idx, done, len(data), hashlib.sha256(data).hexdigest(), chunk_bad))
                        done += len(data)
                    stopped_reason = f"source returned only {done:,} of {size:,} bytes"
                    break
                out.write(data)
                h_src.update(data)
                chunk_rows.append((idx, done, n, hashlib.sha256(data).hexdigest(), chunk_bad))
                done += n
                idx += 1
                job.update(bytes=done, bad=len(bad))
                if idx % 16 == 0:
                    db.update("acquisitions", "id", acq_id, {"bytes_acquired": done, "sectors_read": done // ss,
                                                             "bad_sector_count": len(bad)})
            out.flush()
            os.fsync(out.fileno())
        source_sha = h_src.hexdigest()

        # verification (independent read of the finished image)
        job["phase"] = "verifying image"
        img_sha, img_parts = _hash_file(output_path, [r[2] for r in chunk_rows])
        for (i, off, ln, s_sha, cb), i_sha in zip(chunk_rows, img_parts):
            db.insert("chunks", {"acq_id": acq_id, "idx": i, "offset": off, "length": ln, "source_sha256": s_sha,
                                 "image_sha256": i_sha, "bad_sectors": cb})
        chunk_mismatch = [r[0] for r, i_sha in zip(chunk_rows, img_parts) if r[3] != i_sha]

        rehash = None
        if not stopped_reason and not bad:
            job["phase"] = "re-reading source"
            h2 = hashlib.sha256()
            off = 0
            while off < size:
                b = _read_full(src, off, min(CHUNK, size - off))
                h2.update(b)
                off += CHUNK
            rehash = h2.hexdigest()

        os.chmod(output_path, stat.S_IREAD)
        complete = stopped_reason is None and done == size
        if not complete:
            status = "INCOMPLETE"
            msg = f"Acquisition stopped: {stopped_reason}. {done:,} of {size:,} bytes acquired. Not verified."
        elif bad:
            status = "NOT VERIFIED"
            msg = (f"{len(bad)} unreadable sector(s) were replaced with zeros in the image. The image cannot be proven "
                   f"identical to the source, so it is not reported as verified.")
        elif img_sha != source_sha or rehash != source_sha or chunk_mismatch:
            status = "MISMATCH"
            msg = "Hashes do not agree: " + ("image differs from data read. " if img_sha != source_sha else "") + \
                  ("source changed during acquisition." if rehash != source_sha else "")
        else:
            status = "VERIFIED"
            msg = "Every sector was read. Image SHA-256 equals the source SHA-256, and a second read of the source gives the same hash."
        verification = {"result": status, "complete": complete, "bad_sectors": len(bad),
                        "source_sha256": source_sha if complete and not bad else None,
                        "data_read_sha256": source_sha, "image_sha256": img_sha, "source_rehash_sha256": rehash,
                        "chunks": len(chunk_rows), "chunk_mismatches": chunk_mismatch,
                        "method": "SHA-256 while reading; image re-read from disk; source re-read when complete"}
        db.update("acquisitions", "id", acq_id, {
            "bytes_acquired": done, "sectors_read": -(-done // ss), "bad_sector_count": len(bad),
            "source_sha256": source_sha if complete and not bad else None, "image_sha256": img_sha,
            "source_rehash_sha256": rehash, "status": status, "verification": verification, "message": msg,
            "completed": custody.now()})
        custody.log("acquisition.completed", {"status": status, "bytes": done, "bad_sectors": len(bad),
                                              "image_sha256": img_sha, "source_sha256": verification["source_sha256"],
                                              "message": msg}, case_id, acq_id)
        job.update(status=status, phase="done", bytes=done, bad=len(bad))
    except Exception as e:
        db.update("acquisitions", "id", acq_id, {"status": "FAILED", "message": f"{type(e).__name__}: {e}",
                                                 "bytes_acquired": done, "completed": custody.now()})
        custody.log("acquisition.failed", {"error": f"{type(e).__name__}: {e}", "bytes": done}, case_id, acq_id)
        job.update(status="FAILED", phase="failed", error=str(e))
    finally:
        src.close()


def reverify(acq_id: str) -> dict:
    """Re-hash a stored image and compare it with the hashes recorded at acquisition, chunk by chunk."""
    a = db.one("acquisitions", "id=?", (acq_id,))
    if not a or not a.get("image_sha256"):
        raise KeyError(acq_id)
    if not os.path.exists(a["output_path"]):
        res = {"result": "MISSING", "message": "The image file is missing."}
    else:
        chunks = db.select("chunks", "acq_id=?", (acq_id,), "idx")
        now_sha, parts = _hash_file(a["output_path"], [c["length"] for c in chunks])
        extra = os.path.getsize(a["output_path"]) - sum(c["length"] for c in chunks)
        changed = [{"chunk": c["idx"], "offset": c["offset"], "length": c["length"]}
                   for c, p in zip(chunks, parts) if p != c["image_sha256"]]
        ok = now_sha == a["image_sha256"] and not changed and extra == 0
        res = {"result": "MATCH" if ok else "MISMATCH", "recorded_sha256": a["image_sha256"], "current_sha256": now_sha,
               "changed_chunks": changed, "size_difference": extra,
               "message": "Image unchanged since acquisition." if ok else
               f"Image has changed since acquisition: {len(changed)} chunk(s) differ" + (f", size differs by {extra} bytes" if extra else "") + "."}
    custody.log("image.reverified", {"result": res["result"], "changed_chunks": len(res.get("changed_chunks", []))},
                a["case_id"], acq_id)
    return res
