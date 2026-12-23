"""Signature-based file carving from unallocated space (JPEG, PNG, PDF, ZIP).

Method (header/footer carving with structural validation)
  1. Only the unallocated byte ranges from analyze.py are scanned (or the whole image when no
     filesystem is recognised).
  2. A header signature marks a candidate.  The end is found from the format's own structure:
       JPEG  FFD8FF ... FFD9          (walks JPEG segments, then scans the entropy data for EOI)
       PNG   89PNG...                 (walks chunks by length until IEND, checking each CRC)
       PDF   %PDF- ... last %%EOF     (within a size limit)
       ZIP   PK\\x03\\x04 ... end-of-central-directory record + comment length
  3. The candidate is VALIDATED by actually decoding it (Pillow for images, PyMuPDF for PDF,
     zipfile.testzip for ZIP).
  4. Status:  RECOVERED            decodes completely
              PARTIAL              structure found but the decoder fails (e.g. overwritten or fragmented)
              SIGNATURE ONLY       a header was found but no valid end/structure
     Only RECOVERED files are counted as recovered.  Everything else is listed, never claimed.
  5. Recovered bytes go to a separate folder, never into the evidence image, with the source offset,
     length, method and SHA-256 recorded.  This does not handle fragmented files (blocks not next to
     each other): those come out PARTIAL.
"""
from __future__ import annotations

import hashlib
import io
import mmap
import os
import struct
import uuid
import zipfile
import zlib
from pathlib import Path

MAX = {"jpg": 30 << 20, "png": 30 << 20, "pdf": 50 << 20, "zip": 100 << 20}
SIGS = [(b"\xff\xd8\xff", "jpg"), (b"\x89PNG\r\n\x1a\n", "png"), (b"%PDF-", "pdf"), (b"PK\x03\x04", "zip")]


def _end_jpeg(m, s, limit):
    """Walk the header segments to start-of-scan; after that, FFD9 (EOI) can only be the end marker,
    because the encoder stuffs FF bytes in image data as FF00."""
    i = s + 2
    while i + 4 <= limit:
        if m[i] != 0xFF:
            return None
        marker = m[i + 1]
        if marker == 0xFF:
            i += 1
            continue
        if marker == 0xD9:
            return i + 2
        ln = struct.unpack(">H", m[i + 2:i + 4])[0]
        if ln < 2:
            return None
        if marker == 0xDA:
            k = m.find(b"\xff\xd9", i + 2 + ln, limit)
            return k + 2 if k >= 0 else None
        i += 2 + ln
    return None


def _end_png(m, s, limit):
    i = s + 8
    while i + 12 <= limit:
        ln = struct.unpack(">I", m[i:i + 4])[0]
        typ = m[i + 4:i + 8]
        if ln > limit - i or not typ.isalpha():
            return None
        crc = struct.unpack(">I", m[i + 8 + ln:i + 12 + ln])[0]
        if zlib.crc32(m[i + 4:i + 8 + ln]) & 0xFFFFFFFF != crc:
            return None
        i += 12 + ln
        if typ == b"IEND":
            return i
    return None


def _end_pdf(m, s, limit):
    region = m[s:limit]
    k = region.rfind(b"%%EOF")
    if k < 0:
        return None
    # stop at the next PDF header if one follows (two PDFs back to back)
    nxt = region.find(b"%PDF-", 5)
    if 0 < nxt < k:
        k2 = region.rfind(b"%%EOF", 0, nxt)
        if k2 < 0:
            return None
        k = k2
    end = s + k + 5
    while end < limit and m[end] in (0x0D, 0x0A):
        end += 1
    return end


def _end_zip(m, s, limit):
    region_end = limit
    k = m.find(b"PK\x05\x06", s, region_end)
    if k < 0 or k + 22 > limit:
        return None
    clen = struct.unpack("<H", m[k + 20:k + 22])[0]
    return k + 22 + clen


ENDS = {"jpg": _end_jpeg, "png": _end_png, "pdf": _end_pdf, "zip": _end_zip}


def validate(ftype: str, data: bytes) -> tuple[bool, str]:
    try:
        if ftype in ("jpg", "png"):
            from PIL import Image
            im = Image.open(io.BytesIO(data))
            im.load()
            return True, f"decoded {im.format} {im.size[0]}x{im.size[1]}"
        if ftype == "pdf":
            import pymupdf
            d = pymupdf.open(stream=data, filetype="pdf")
            n = d.page_count
            d[0].get_text() if n else None
            return n > 0, f"opened PDF, {n} page(s)"
        if ftype == "zip":
            z = zipfile.ZipFile(io.BytesIO(data))
            bad = z.testzip()
            return bad is None, (f"ZIP with {len(z.namelist())} entr(ies), CRCs ok" if bad is None else f"bad entry {bad}")
    except Exception as e:
        return False, f"decoder failed: {type(e).__name__}: {str(e)[:120]}"
    return False, "unknown type"


def carve(image_path: str, ranges: list[dict] | None, out_dir: Path) -> list[dict]:
    out_dir.mkdir(parents=True, exist_ok=True)
    size = os.path.getsize(image_path)
    if size == 0:
        return []                          # nothing to carve (and an empty file cannot be memory-mapped)
    ranges = ranges or [{"start": 0, "end": size}]
    results = []
    with open(image_path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        for r in ranges:
            pos, end = r["start"], min(r["end"], size)
            while pos < end:
                hits = [(m.find(sig, pos, end), t) for sig, t in SIGS]
                hits = [(h, t) for h, t in hits if h >= 0]
                if not hits:
                    break
                s, ftype = min(hits)
                limit = min(end, s + MAX[ftype])
                e = ENDS[ftype](m, s, limit)
                rid = uuid.uuid4().hex[:10]
                if e is None:
                    results.append({"id": rid, "ftype": ftype, "offset": s, "length": 0, "status": "SIGNATURE ONLY",
                                    "method": "header signature; no valid end structure found", "sha256": None,
                                    "path": None, "detail": {"range": [r["start"], r["end"]]}})
                    pos = s + 1
                    continue
                data = m[s:e]
                ok, why = validate(ftype, data)
                status = "RECOVERED" if ok else "PARTIAL"
                sub = out_dir / ("recovered" if ok else "unvalidated")
                sub.mkdir(exist_ok=True)
                p = sub / f"{status.lower()}_{s:012x}.{ftype}"
                p.write_bytes(data)
                results.append({"id": rid, "ftype": ftype, "offset": s, "length": e - s, "status": status,
                                "method": f"header/footer carve ({ftype}) + decoder validation", "sha256": hashlib.sha256(data).hexdigest(),
                                "path": str(p), "detail": {"validation": why, "range": [r["start"], r["end"]]}})
                pos = e if ok else s + 1
    return results
