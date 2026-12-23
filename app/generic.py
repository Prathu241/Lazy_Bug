"""Analysis for ANY file, whatever its format.

Every file that comes in gets a profile: its real type (from its first bytes, not
its name), whether the name and the content agree, entropy (packed/encrypted
data is close to 8 bits per byte), a readable text preview, and format details
where they are cheap to read (archive listing, image size, PDF pages, EXIF).
Nothing is executed and nothing is changed; the file is only read.
"""
from __future__ import annotations

import math
import re
import zipfile
from collections import Counter
from pathlib import Path

SAMPLE = 1 << 20  # read at most 1 MiB for the profile

# (magic bytes, offset, type, usual extensions)
MAGIC = [
    (b"%PDF", 0, "PDF document", {".pdf"}),
    (b"\xff\xd8\xff", 0, "JPEG image", {".jpg", ".jpeg"}),
    (b"\x89PNG\r\n\x1a\n", 0, "PNG image", {".png"}),
    (b"GIF8", 0, "GIF image", {".gif"}),
    (b"BM", 0, "BMP image", {".bmp"}),
    (b"II*\x00", 0, "TIFF image", {".tif", ".tiff"}),
    (b"MM\x00*", 0, "TIFF image", {".tif", ".tiff"}),
    (b"RIFF", 0, "RIFF (WAV/AVI/WEBP)", {".wav", ".avi", ".webp"}),
    (b"ftyp", 4, "MP4/MOV/3GP video", {".mp4", ".mov", ".m4a", ".3gp", ".m4v", ".heic"}),
    (b"\x1aE\xdf\xa3", 0, "Matroska/WebM video", {".mkv", ".webm"}),
    (b"ID3", 0, "MP3 audio", {".mp3"}),
    (b"OggS", 0, "Ogg audio", {".ogg", ".opus"}),
    (b"fLaC", 0, "FLAC audio", {".flac"}),
    (b"#!AMR", 0, "AMR audio", {".amr"}),
    (b"PK\x03\x04", 0, "ZIP container (zip/docx/xlsx/apk/jar)", {".zip", ".docx", ".xlsx", ".pptx", ".apk", ".jar", ".odt", ".ods"}),
    (b"Rar!", 0, "RAR archive", {".rar"}),
    (b"7z\xbc\xaf\x27\x1c", 0, "7-Zip archive", {".7z"}),
    (b"\x1f\x8b", 0, "GZIP archive", {".gz", ".tgz"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "MS Office legacy (doc/xls/ppt/msg)", {".doc", ".xls", ".ppt", ".msg"}),
    (b"SQLite format 3\x00", 0, "SQLite database", {".db", ".sqlite", ".sqlite3"}),
    (b"MZ", 0, "Windows executable", {".exe", ".dll", ".sys"}),
    (b"\x7fELF", 0, "Linux executable", {".so", ".elf", ""}),
    (b"{\\rtf", 0, "RTF document", {".rtf"}),
    (b"EVF\x09\x0d\x0a\xff\x00", 0, "EnCase evidence file (E01)", {".e01"}),
    (b"BEGIN:VCARD", 0, "vCard contacts", {".vcf"}),
    (b"BEGIN:VCALENDAR", 0, "Calendar", {".ics"}),
]


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(b).values()), 3)


def _text(b: bytes) -> tuple[str | None, str | None]:
    """Decode as text if the bytes look like text; returns (text, encoding)."""
    if not b:
        return "", "empty"
    for enc, bom in (("utf-8-sig", b"\xef\xbb\xbf"), ("utf-16", b"\xff\xfe"), ("utf-16", b"\xfe\xff")):
        if b.startswith(bom):
            try:
                return b.decode(enc, errors="replace"), enc
            except Exception:
                pass
    ctrl = sum(1 for x in b[:65536] if x < 9 or 13 < x < 32)
    if ctrl > len(b[:65536]) * 0.02:
        return None, None
    try:
        return b.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return b.decode("latin-1"), "latin-1"


def strings(b: bytes, min_len: int = 6, limit: int = 60) -> list[str]:
    out = [m.decode("ascii") for m in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, b)]
    out += [m.decode("utf-16le") for m in re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, b)]
    seen, res = set(), []
    for s in out:
        if s not in seen:
            seen.add(s)
            res.append(s[:200])
        if len(res) >= limit:
            break
    return res


IND = {
    "phone numbers": re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{9}(?!\d)"),
    "email addresses": re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"),
    "URLs": re.compile(r"https?://[^\s\"'<>]+"),
    "IP addresses": re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)"),
    "IMEI-like numbers": re.compile(r"(?<!\d)\d{15}(?!\d)"),
    "SHA-256 hashes": re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])"),
    "dates": re.compile(r"\b\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}\b|\b\d{4}-\d{2}-\d{2}\b"),
}


def indicators(text: str) -> dict:
    out = {}
    for k, rx in IND.items():
        found = list(dict.fromkeys(rx.findall(text)))
        if found:
            out[k] = {"count": len(found), "examples": found[:5]}
    return out


def profile(path: str) -> dict:
    p = Path(path)
    size = p.stat().st_size
    with open(p, "rb") as f:
        head = f.read(SAMPLE)
    ext = p.suffix.lower()
    if size == 0:
        return {"type": "Empty file (0 bytes)", "extension": ext or "(none)", "size": 0, "entropy_bits_per_byte": 0,
                "sampled_bytes": 0, "name_matches_content": True, "warning": "The file is empty: it holds no data.",
                "indicators": {}}
    kind, expected = "Unknown binary data", set()
    for magic, off, name, exts in MAGIC:
        if head[off:off + len(magic)] == magic:
            kind, expected = name, exts
            break
    text, enc = (None, None)
    if kind == "Unknown binary data" or kind in ("RTF document", "vCard contacts", "Calendar"):
        text, enc = _text(head)
        if text is not None and kind == "Unknown binary data":
            kind = "Text"
            s = text.lstrip()[:200]
            if s.startswith(("{", "[")):
                kind = "JSON / structured text"
            elif s.startswith("<"):
                kind = "XML / HTML"
            elif re.match(r"(?im)^(from|received|subject|to):", s):
                kind = "E-mail message"
    ent = entropy(head)
    out = {"type": kind, "extension": ext or "(none)", "size": size, "entropy_bits_per_byte": ent,
           "sampled_bytes": len(head)}
    out["name_matches_content"] = (not expected) or (ext in expected)
    if expected and ext not in expected:
        out["warning"] = f"The name says '{ext or 'no extension'}' but the content is {kind}. The file may have been renamed."
    elif kind == "Unknown binary data" and ent > 7.9 and size > 4096:
        out["warning"] = "Almost random content (entropy near 8): likely encrypted or compressed data."
    if text is not None:
        out["encoding"] = enc
        out["lines"] = text.count("\n") + 1
        out["preview"] = text[:4000]
        out["indicators"] = indicators(text)
    else:
        st = strings(head)
        out["strings"] = st
        out["indicators"] = indicators("\n".join(st))
    try:
        if head.startswith(b"PK\x03\x04"):
            with zipfile.ZipFile(p) as z:
                infos = z.infolist()
                out["archive"] = {"entries": len(infos),
                                  "files": [{"name": i.filename, "size": i.file_size} for i in infos[:100]],
                                  "encrypted": any(i.flag_bits & 1 for i in infos)}
        elif kind.endswith("image"):
            from PIL import Image
            with Image.open(p) as im:
                out["image"] = {"width": im.width, "height": im.height, "mode": im.mode}
                ex = im.getexif()
                if ex:
                    from PIL.ExifTags import TAGS
                    out["exif"] = {TAGS.get(k, str(k)): str(v)[:120] for k, v in ex.items()
                                   if TAGS.get(k) in ("Make", "Model", "DateTime", "Software", "DateTimeOriginal")}
        elif kind == "PDF document":
            import fitz
            with fitz.open(p) as d:
                out["pdf"] = {"pages": d.page_count, "metadata": {k: v for k, v in (d.metadata or {}).items() if v}}
                t = "".join(d[i].get_text() for i in range(min(3, d.page_count)))
                out["preview"] = t[:4000]
                out["indicators"] = indicators(t)
        elif kind == "SQLite database":
            import sqlite3
            c = sqlite3.connect(f"file:{p.as_posix()}?mode=ro&immutable=1", uri=True)
            try:
                tabs = [r[0] for r in c.execute("select name from sqlite_master where type='table'")]
                out["sqlite"] = {"tables": [{"name": t, "rows": c.execute(f'select count(*) from "{t}"').fetchone()[0]}
                                            for t in tabs[:50]]}
            finally:
                c.close()
    except Exception as e:  # a damaged file still gets its basic profile
        out["detail_error"] = f"{type(e).__name__}: {e}"[:300]
    return out


def describe(pr: dict) -> str:
    """One plain-language paragraph from a profile (no AI needed)."""
    parts = [f"{pr['type']}, {pr['size']:,} bytes."]
    if pr.get("warning"):
        parts.append(pr["warning"])
    if pr.get("pdf"):
        parts.append(f"{pr['pdf']['pages']} page(s).")
    if pr.get("image"):
        parts.append(f"{pr['image']['width']}×{pr['image']['height']} pixels.")
    if pr.get("exif"):
        parts.append("Camera data: " + ", ".join(f"{k} {v}" for k, v in pr["exif"].items()) + ".")
    if pr.get("archive"):
        a = pr["archive"]
        parts.append(f"Archive with {a['entries']} entries" + (" (password-protected)." if a["encrypted"] else "."))
    if pr.get("sqlite"):
        parts.append("Database tables: " + ", ".join(f"{t['name']} ({t['rows']} rows)" for t in pr["sqlite"]["tables"][:8]) + ".")
    if pr.get("lines"):
        parts.append(f"Readable text, {pr['lines']:,} lines.")
    ind = pr.get("indicators") or {}
    if ind:
        parts.append("Contains " + ", ".join(f"{v['count']} {k}" for k, v in ind.items()) + ".")
    return " ".join(parts)
