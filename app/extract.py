"""Document extraction: PDFs, scanned images, CSV and Excel.

Every extracted value keeps where it came from (page + box, or row + column) and a confidence.
"""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

import pandas as pd
import pymupdf

from . import ai

ZOOM = 2.0  # PDF pages are rendered at 144 dpi for the viewer


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


# ------------------------------------------------------------------------- spans

def pdf_spans(path: str, page_dir: Path, doc_id: str) -> tuple[list[dict], list[dict], str]:
    doc = pymupdf.open(path)
    spans, pages, method = [], [], "pdf-text"
    for pno, page in enumerate(doc, start=1):
        pix = page.get_pixmap(matrix=pymupdf.Matrix(ZOOM, ZOOM))
        img_path = page_dir / f"{doc_id}_p{pno}.png"
        pix.save(img_path)
        pages.append({"page": pno, "image": img_path.name, "width": pix.width, "height": pix.height})
        lines = []
        for b in page.get_text("dict")["blocks"]:
            for ln in b.get("lines", []):
                text = "".join(s["text"] for s in ln["spans"]).strip()
                if text:
                    lines.append({"text": text, "bbox": [v * ZOOM for v in ln["bbox"]], "conf": 1.0, "page": pno})
        if not lines:  # scanned PDF: OCR the rendered page
            method = "ocr"
            for s in ai.ocr_image(str(img_path)):
                lines.append({**s, "page": pno})
        spans += lines
    return spans, pages, method


def image_spans(path: str, page_dir: Path, doc_id: str) -> tuple[list[dict], list[dict], str]:
    from PIL import Image
    im = Image.open(path)
    img_path = page_dir / f"{doc_id}_p1.png"
    im.convert("RGB").save(img_path)
    spans = [{**s, "page": 1} for s in ai.ocr_image(str(img_path))]
    return spans, [{"page": 1, "image": img_path.name, "width": im.width, "height": im.height}], "ocr"


LINE_H = 20  # synthetic layout for text documents: one line = 20 units high, labels left, values right


def _text_lines_docx(path: str) -> list[list[str]]:
    """Read a .docx without extra libraries: paragraphs become one-cell lines, table rows become cell lists."""
    import zipfile
    from xml.etree import ElementTree as ET
    W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    with zipfile.ZipFile(path) as z:
        root = ET.fromstring(z.read("word/document.xml"))
    body = root.find(f"{W}body")
    text = lambda el: "".join(t.text or "" for t in el.iter(f"{W}t")).strip()
    lines: list[list[str]] = []
    for el in list(body) if body is not None else []:
        if el.tag == f"{W}p":
            s = text(el)
            if s:
                lines.append([s])
        elif el.tag == f"{W}tbl":
            for tr in el.iter(f"{W}tr"):
                cells = [text(tc) for tc in tr.findall(f"{W}tc")]
                if any(cells):
                    lines.append(cells)
    return lines


def _text_lines_txt(path: str) -> list[list[str]]:
    raw = Path(path).read_bytes()
    for enc in ("utf-8-sig", "utf-16", "cp1252"):
        try:
            txt = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    lines = []
    for ln in txt.splitlines():
        ln = ln.strip().strip("|").strip()
        if not ln:
            continue
        cells = [c.strip() for c in re.split(r"\t|\s*\|\s*|\s{3,}", ln) if c.strip()]
        lines.append(cells or [ln])
    return lines


def text_spans(path: str) -> tuple[list[dict], dict, str]:
    """Turn DOCX/TXT lines into positioned spans so the same certificate parser works on them."""
    ext = Path(path).suffix.lower()
    lines = _text_lines_docx(path) if ext == ".docx" else _text_lines_txt(path)
    spans = []
    for i, cells in enumerate(lines):
        y = i * LINE_H
        for j, c in enumerate(cells):
            x0 = 0 if j == 0 else 500 + 200 * (j - 1)
            spans.append({"text": c, "bbox": [x0, y, x0 + 180, y + LINE_H - 10], "conf": 1.0, "page": 1, "line": i})
    table = {"headers": ["Text"], "rows": [["  |  ".join(c)] for c in lines]}
    return spans, table, ("docx-text" if ext == ".docx" else "plain-text")


# -------------------------------------------------------------- certificate parse

CERT_FIELDS_A = [("filename", "file_name"), ("devicemake", "device"), ("deviceserial", "serial_a"),
                 ("dateofextraction", "extraction_date"), ("nameofperson", "party"), ("exhibit", "exhibit")]
CERT_FIELDS_B = [("hashalgorithm", "algo"), ("hashvalue", "hash"), ("deviceserial", "serial_b"),
                 ("nameofexpert", "expert"), ("designation", "designation")]
ANYWHERE = [("dateofcertificate", "cert_date")]
CERT_ALL = ["exhibit", "file_name", "device", "serial_a", "extraction_date", "party",
            "algo", "hash", "serial_b", "expert", "designation", "cert_date"]


def is_certificate(spans: list[dict]) -> bool:
    t = norm(" ".join(s["text"] for s in spans[:40]))
    return "certificate" in t and ("63" in t or "sakshya" in t)


def _rows(spans: list[dict]) -> list[list[dict]]:
    rows: list[list[dict]] = []
    for s in sorted(spans, key=lambda s: (s["page"], (s["bbox"][1] + s["bbox"][3]) / 2)):
        y0, y1 = s["bbox"][1], s["bbox"][3]
        placed = False
        for r in rows[-3:]:
            r0 = min(x["bbox"][1] for x in r)
            r1 = max(x["bbox"][3] for x in r)
            ov = min(y1, r1) - max(y0, r0)
            if r[0]["page"] == s["page"] and ov > 0.4 * min(y1 - y0, r1 - r0):
                r.append(s)
                placed = True
                break
        if not placed:
            rows.append([s])
    return [sorted(r, key=lambda s: s["bbox"][0]) for r in rows]


def _union(spans):
    return [min(s["bbox"][0] for s in spans), min(s["bbox"][1] for s in spans),
            max(s["bbox"][2] for s in spans), max(s["bbox"][3] for s in spans)]


def parse_certificate(spans: list[dict], doc_id: str, page_w: float) -> tuple[dict, dict]:
    data: dict = {k: None for k in CERT_ALL}
    src: dict = {}
    part = "A"
    rows = _rows(spans)
    # merge label text that wrapped onto a second line inside a table cell
    merged: list[list[dict]] = []
    for row in rows:
        prev = merged[-1] if merged else None
        if (prev and len(row) == 1 and len(prev) > 1 and row[0]["page"] == prev[0]["page"]
                and abs(row[0]["bbox"][0] - prev[0]["bbox"][0]) < 6
                and row[0]["bbox"][1] - prev[0]["bbox"][3] < 0.6 * (prev[0]["bbox"][3] - prev[0]["bbox"][1])):
            p0 = prev[0]
            prev[0] = {**p0, "text": p0["text"] + " " + row[0]["text"], "bbox": _union([p0, row[0]]),
                       "conf": min(p0["conf"], row[0]["conf"])}
            continue
        merged.append(list(row))
    for row in merged:
        joined = norm(" ".join(s["text"] for s in row))
        if "partb" in joined:
            part = "B"
            continue
        if "parta" in joined:
            part = "A"
            continue
        label = row[0]
        if label["bbox"][0] > page_w * 0.45:
            continue
        ln = norm(label["text"])
        table = ANYWHERE + (CERT_FIELDS_B if part == "B" else CERT_FIELDS_A)
        field = next((f for key, f in table if key in ln), None)
        if not field or (data[field] is not None and field in src):
            continue
        value, vspans = None, []
        if ":" in label["text"] and label["text"].split(":", 1)[1].strip(" _"):
            value = label["text"].split(":", 1)[1].strip(" _")
            vspans = [label]
        else:
            vspans = [s for s in row[1:] if s["bbox"][0] >= label["bbox"][2] - 4 and "signature" not in norm(s["text"])]
            value = " ".join(s["text"] for s in vspans).strip(" _") or None
        data[field] = value
        box_spans = vspans or [label]
        src[field] = {"doc_id": doc_id, "page": label["page"], "bbox": _union(box_spans + [label]),
                      "conf": round(min(s["conf"] for s in box_spans), 3), "raw": value}
    # tidy values
    if data["hash"]:
        h = re.sub(r"\s", "", data["hash"]).lower()
        h = h.translate(str.maketrans({"o": "0", "l": "1", "i": "1"}))
        data["hash"] = h if re.fullmatch(r"[0-9a-f]+", h) else data["hash"]
    if data["algo"]:
        data["algo"] = normalise_algo(data["algo"]) or data["algo"]
    return data, src


def normalise_algo(a: str | None) -> str | None:
    n = norm(a or "")
    return {"md5": "md5", "sha1": "sha1", "sha256": "sha256", "sha2256": "sha256"}.get(n)


def parse_date(s: str | None) -> datetime | None:
    if not s:
        return None
    s = s.strip()
    for fmt in ("%d-%m-%Y", "%d/%m/%Y", "%d.%m.%Y", "%Y-%m-%d", "%Y-%m-%d %H:%M:%S", "%d-%m-%Y %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    m = re.search(r"(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})", s)
    if m:
        try:
            return datetime(int(m[3]), int(m[2]), int(m[1]))
        except ValueError:
            return None
    return None


# ------------------------------------------------------------------------ tables

def _col(cols: list[str], *keys, exclude=()) -> str | None:
    for c in cols:
        n = norm(c)
        if all(k in n for k in keys) and not any(e in n for e in exclude):
            return c
    return None


def parse_table(path: str, doc_id: str) -> tuple[str, list[dict], dict]:
    if path.lower().endswith(".csv"):
        df = pd.read_csv(path, dtype=str).fillna("")
    else:
        df = pd.read_excel(path, dtype=str).fillna("")
    cols = list(df.columns)
    n = norm(" ".join(cols))
    table = {"headers": cols, "rows": df.values.tolist()}
    records = []

    def rec(kind, i, mapping):
        data = {f: (str(df.iloc[i][c]).strip() if c else "") or None for f, c in mapping.items()}
        sources = {f: {"doc_id": doc_id, "row": i + 2, "col": c, "conf": 1.0} for f, c in mapping.items() if c}
        records.append({"kind": kind, "data": data, "sources": sources})

    if "source" in n and "output" in n:
        kind = "transform_log"
        m = {"source_file": _col(cols, "source", "file"), "source_sha256": _col(cols, "source", "sha"),
             "output_file": _col(cols, "output", "file"), "output_sha256": _col(cols, "output", "sha"),
             "tool": _col(cols, "tool"), "params": _col(cols, "param"), "operator": _col(cols, "operator"),
             "when": _col(cols, "date")}
        for i in range(len(df)):
            rec("transform_row", i, m)
    elif "hash" in n and "algorithm" in n:
        kind = "hash_report"
        m = {"exhibit": _col(cols, "exhibit"), "file_name": _col(cols, "file"), "algo": _col(cols, "algorithm"),
             "hash": _col(cols, "hash", exclude=("algorithm",)), "examiner": _col(cols, "examiner"),
             "date": _col(cols, "date")}
        for i in range(len(df)):
            rec("hash_row", i, m)
        for r in records:
            r["data"]["algo"] = normalise_algo(r["data"]["algo"]) or r["data"]["algo"]
            if r["data"]["hash"]:
                r["data"]["hash"] = r["data"]["hash"].strip().lower()
    elif "file" in n and ("device" in n or "capture" in n or "seized" in n):
        kind = "inventory"
        capture = _col(cols, "capture") or _col(cols, "time")
        m = {"exhibit": _col(cols, "exhibit"), "file_name": _col(cols, "file"), "device": _col(cols, "device", exclude=("serial",)),
             "device_serial": _col(cols, "serial"), "channel": _col(cols, "channel"), "capture_time": capture,
             "seized_by": _col(cols, "seized")}
        for i in range(len(df)):
            rec("inventory_row", i, m)
        tz = "IST" if capture and "ist" in norm(capture) else ("UTC" if capture and "utc" in norm(capture) else None)
        for r in records:
            r["data"]["capture_tz_label"] = tz
    elif ("cell" in n or "tower" in n) and ("imei" in n or "calling" in n or "msisdn" in n):
        kind = "cdr"
        m = {"a_party": _col(cols, "calling") or _col(cols, "a party") or _col(cols, "msisdn"),
             "b_party": _col(cols, "called") or _col(cols, "b party"), "start": _col(cols, "start") or _col(cols, "time"),
             "duration": _col(cols, "duration"), "type": _col(cols, "type"), "imei": _col(cols, "imei"),
             "cell_id": _col(cols, "cell"), "tower": _col(cols, "tower", "address") or _col(cols, "address"),
             "lat": _col(cols, "lat"), "lon": _col(cols, "lon")}
        for i in range(len(df)):
            rec("cdr_row", i, m)
    else:
        kind = "table"
    return kind, records, table


# --------------------------------------------------------------------- dispatcher

def extract_document(path: str, doc_id: str, page_dir: Path) -> dict:
    ext = Path(path).suffix.lower()
    if ext in (".csv", ".xlsx", ".xls"):
        kind, records, table = parse_table(path, doc_id)
        return {"doc_type": kind, "method": "table", "pages": [], "table": table, "records": records, "spans": []}

    if ext in (".docx", ".txt"):
        spans, table, method = text_spans(path)
        out = {"doc_type": "document", "method": method, "pages": [], "table": table, "records": [], "spans": spans}
        if is_certificate(spans):
            data, src = parse_certificate(spans, doc_id, 1000)
            for f, s in src.items():  # point each value at its line in the text preview
                s.update({"row": int(s["bbox"][1] // LINE_H) + 2, "col": "Text", "page": None, "bbox": None,
                          "method": method})
            out["doc_type"] = "s63_certificate"
            out["records"] = [{"kind": "certificate", "data": data, "sources": src}]
        return out

    if ext == ".pdf":
        spans, pages, method = pdf_spans(path, page_dir, doc_id)
    else:
        spans, pages, method = image_spans(path, page_dir, doc_id)

    out = {"doc_type": "document", "method": method, "pages": pages, "records": [], "spans": spans}
    if is_certificate(spans):
        data, src = parse_certificate(spans, doc_id, pages[0]["width"] if pages else 1000)
        # Optional VLM pass for low-confidence or missing values (only if a vision model is configured)
        weak = [f for f in CERT_ALL if f not in src or src[f]["conf"] < 0.8]
        if weak and method == "ocr" and pages:
            v = ai.vlm_extract(str(page_dir / pages[0]["image"]), weak)
            for f in weak:
                if v and v.get(f):
                    data[f] = str(v[f])
                    src[f] = {"doc_id": doc_id, "page": 1, "bbox": None, "conf": 0.75, "raw": v[f], "method": "vlm"}
        for f in src:
            src[f].setdefault("method", method)
        out["doc_type"] = "s63_certificate"
        out["records"] = [{"kind": "certificate", "data": data, "sources": src}]
    return out
