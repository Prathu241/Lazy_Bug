"""Section 63(4)(c) BSA certificate draft, laid out like the Schedule to the Bharatiya Sakshya Adhiniyam, 2023.

Part A (the party in charge of the device) and Part B (the expert) are pre-filled ONLY from verified data:
hashes TraceSure computed itself, the seizure inventory and the existing certificate. Pre-filled values are
printed in blue so the signatory can see exactly what was filled in; blanks are left for what only a person
can state. Every page carries a DRAFT watermark. TraceSure never signs."""
from __future__ import annotations

import io
import os
import re
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

from . import audit, db

INK = colors.HexColor("#111111")
FILL = colors.HexColor("#0b3a8c")      # pre-filled values
RULE = colors.HexColor("#8a8f99")
SOFT = colors.HexColor("#f4f6fa")
RED = colors.HexColor("#a23b2a")

SERIF, SERIF_B, SERIF_I, MONO, SYM = "Times-Roman", "Times-Bold", "Times-Italic", "Courier", None
try:
    from reportlab.lib.fonts import addMapping
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    for name, f in [("TNR", "times.ttf"), ("TNR-B", "timesbd.ttf"), ("TNR-I", "timesi.ttf"), ("TNR-BI", "timesbi.ttf"),
                    ("Consolas", "consola.ttf")]:
        pdfmetrics.registerFont(TTFont(name, f"C:/Windows/Fonts/{f}"))
    addMapping("TNR", 0, 0, "TNR"); addMapping("TNR", 1, 0, "TNR-B")
    addMapping("TNR", 0, 1, "TNR-I"); addMapping("TNR", 1, 1, "TNR-BI")
    SERIF, SERIF_B, SERIF_I, MONO = "TNR", "TNR-B", "TNR-I", "Consolas"
    pdfmetrics.registerFont(TTFont("SegoeSym", "C:/Windows/Fonts/seguisym.ttf"))
    SYM = "SegoeSym"
except Exception:
    pass

P = ParagraphStyle("p", fontName=SERIF, fontSize=10.5, leading=14, textColor=INK, alignment=TA_JUSTIFY, spaceAfter=4.5)
PC = ParagraphStyle("pc", parent=P, alignment=TA_CENTER, spaceAfter=0)
TITLE = ParagraphStyle("t", parent=PC, fontName=SERIF_B, fontSize=14, leading=17)
SUB = ParagraphStyle("s", parent=PC, fontName=SERIF_I, fontSize=10.5, leading=14)
PART = ParagraphStyle("pt", parent=PC, fontName=SERIF_B, fontSize=13, leading=17, spaceBefore=4)
CELL = ParagraphStyle("c", parent=P, fontSize=10, leading=12.5, alignment=0, spaceAfter=0)
SMALL = ParagraphStyle("sm", parent=P, fontSize=9, leading=12, textColor=colors.HexColor("#333333"), alignment=0)
H = ParagraphStyle("h", parent=P, fontName=SERIF_B, fontSize=12, leading=16, spaceBefore=8, spaceAfter=4, alignment=0)

BLANK = "_" * 26
SOURCES = ["Computer / Storage Media", "DVR", "Mobile", "Flash Drive", "CD / DVD", "Server", "Cloud", "Other"]


# ------------------------------------------------------------------ small helpers

def _esc(s) -> str:
    return str(s if s is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def tidy(v) -> str:
    """Put back spaces OCR drops in names and designations ('DVR,8channel' -> 'DVR, 8 channel',
    'ScientificOfficer' -> 'Scientific Officer'). Never used on hashes or serial numbers."""
    s = str(v or "").strip()
    s = re.sub(r"([,;)])(?=[^\s,;)])", r"\1 ", s)
    s = re.sub(r"(?<=[a-z]{3})(?=[A-Z][a-z])", " ", s)
    s = re.sub(r"(?<=\w)\(", " (", s)
    s = re.sub(r"(?<=\d)(?=[a-z]{3,})", " ", s)
    s = re.sub(r"(?<=\b[A-Z]\.)(?=[A-Z][a-z])", " ", s)  # 'S.Rao' -> 'S. Rao' 
    return re.sub(r"\s{2,}", " ", s)


def _v(value, blank=BLANK) -> str:
    """A filled value (blue, bold) or a blank line for the signatory."""
    if value in (None, ""):
        return blank
    return f"<font color='{FILL.hexval().replace('0x', '#')}'><b>{_esc(value)}</b></font>"


def _box(on: bool) -> str:
    ch = ("\u2611" if on else "\u2610") if SYM else ("[X]" if on else "[  ]")
    return f"<font name='{SYM}' size='12'>{ch}</font>" if SYM else ch


def _ticks(options, chosen) -> Table:
    cells = [Paragraph(f"{_box(o in chosen)}&nbsp; {_esc(o)}", CELL) for o in options]
    rows = [cells[i:i + 4] for i in range(0, len(cells), 4)]
    rows[-1] += [""] * (4 - len(rows[-1]))
    t = Table(rows, colWidths=[52 * mm, 40 * mm, 40 * mm, 40 * mm])
    t.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 2), ("TOPPADDING", (0, 0), (-1, -1), 1),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
    return t


def _fields(rows) -> Table:
    t = Table([[Paragraph(_esc(a), CELL), Paragraph(b, CELL)] for a, b in rows], colWidths=[62 * mm, 110 * mm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, RULE), ("BACKGROUND", (0, 0), (0, -1), SOFT),
                           ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("TOPPADDING", (0, 0), (-1, -1), 3),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("LEFTPADDING", (0, 0), (-1, -1), 5)]))
    return t


def _hashbox(alg: str, value: str) -> Table:
    t = Table([[Paragraph(f"<font name='{SERIF_B}'>{_esc(alg)}</font>", CELL),
                Paragraph(f"<font name='{MONO}' size='9.5' color='#0b3a8c'>{_esc(value)}</font>", CELL)]],
              colWidths=[24 * mm, 148 * mm])
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.8, INK), ("LINEAFTER", (0, 0), (0, 0), 0.4, RULE),
                           ("BACKGROUND", (0, 0), (0, 0), SOFT), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                           ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    return t


def _signature(lines) -> Table:
    left = [Paragraph(f"{a}: {b}", CELL) for a, b in lines]
    sig = [Spacer(1, 12 * mm), Paragraph("_" * 32, CELL), Paragraph("<b>Signature</b>", CELL)]
    t = Table([[left, sig]], colWidths=[100 * mm, 72 * mm])
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "BOTTOM"), ("ALIGN", (1, 0), (1, 0), "CENTER"),
                           ("LEFTPADDING", (0, 0), (-1, -1), 0)]))
    return t


def _source_kind(device: str, name: str) -> set:
    s = f"{device} {name}".lower()
    if "dvr" in s or "nvr" in s or name.lower().endswith((".dav", ".h264")):
        return {"DVR"}
    if any(k in s for k in ("android", "iphone", "mobile", "phone", "samsung", "redmi", "vivo", "oppo")) \
            or os.path.basename(name).upper().startswith(("VID_", "IMG_", "AUD_", "PXL_")):
        return {"Mobile"}
    return set()


def _media_line(name: str, m: dict) -> str:
    parts = [os.path.splitext(name)[1].lstrip(".").upper()]
    if m.get("video_codec"):
        parts.append(str(m["video_codec"]).upper())
        if m.get("width") and m.get("height"):
            parts.append(f"{m['width']}\u00d7{m['height']}")
    if m.get("audio"):
        parts.append("with audio")
    if m.get("duration"):
        parts.append(f"{round(m['duration'], 1)} s")
    return " \u00b7 ".join(p for p in parts if p)


def _date_ddmmyyyy(s) -> str:
    s = str(s or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%d.%m.%Y"):
        try:
            return datetime.strptime(s[:len(datetime.now().strftime(fmt))], fmt).strftime("%d/%m/%Y")
        except ValueError:
            continue
    return s


# ------------------------------------------------------------------ gather the facts

def _facts(case_id: str, file_id: str) -> dict:
    f = db.one("files", "id=? and case_id=?", (file_id, case_id))
    if not f:
        raise KeyError(file_id)
    recs = db.select("records", "case_id=?", (case_id,))
    links = db.select("links", "case_id=?", (case_id,))
    cert = next((r for r in recs if r["kind"] == "certificate" and
                 any(l["a_id"] == r["id"] and l["b_id"] == file_id and l["rule"] == "CERT-NAME" for l in links)), None)
    parent_id = next((l["a_id"] for l in links if l["b_id"] == file_id and l["a_type"] == "file"), None)
    parent = db.one("files", "id=?", (parent_id,)) if parent_id else None
    inv_of = lambda name: next((r for r in recs if r["kind"] == "inventory_row" and r["data"].get("file_name") == name), None)
    inv, pinv = inv_of(f["name"]), (inv_of(parent["name"]) if parent else None)
    cd = (cert or {}).get("data", {})
    iv, pv = (inv or {}).get("data", {}), (pinv or {}).get("data", {})

    own_dev = iv.get("device") or ""
    if "derived" in own_dev.lower() or "copy" in own_dev.lower():
        own_dev = ""
    device = tidy(pv.get("device") or own_dev or cd.get("device"))
    serial = iv.get("device_serial") or pv.get("device_serial") or cd.get("serial_a") or ""
    party = tidy(iv.get("seized_by") if own_dev else "") or tidy(pv.get("seized_by")) or tidy(cd.get("party"))
    if party.upper() in ("FSL", "LAB"):
        party = tidy(cd.get("party"))
    m = f["media"] or {}
    src = lambda r, what: f"Seizure inventory, row {r['data'].get('row') or ''}".strip(", ") if r else what
    return {
        "f": f, "m": m, "parent": parent, "cert": cert, "cd": cd,
        "exhibit": cd.get("exhibit") or m.get("exhibit") or iv.get("exhibit") or "",
        "device": device, "serial": serial, "party": party,
        "kind": _source_kind(device, (parent or f)["name"]),
        "extraction": _date_ddmmyyyy(cd.get("extraction_date")),
        "expert": tidy(cd.get("expert")), "designation": tidy(cd.get("designation")),
        "prov": [
            ("Hash values, size, format", "Computed by TraceSure from the file itself at intake"),
            ("Device make / model", "Seizure inventory" if (pv.get("device") or own_dev) else
             ("Existing certificate (read by OCR)" if cd.get("device") else "not available")),
            ("Device serial number", "Seizure inventory" if (iv.get("device_serial") or pv.get("device_serial")) else
             ("Existing certificate (read by OCR)" if cd.get("serial_a") else "not available")),
            ("Name of the party", "Seizure inventory ('seized by')" if party and party != tidy(cd.get("party")) else
             ("Existing certificate (read by OCR)" if party else "not available")),
            ("Date of extraction", "Existing certificate (read by OCR)" if cd.get("extraction_date") else "not available"),
            ("Expert name and designation", "Existing certificate (read by OCR)" if cd.get("expert") else "not available"),
        ],
    }


# ------------------------------------------------------------------ the document

def _header(story, part, who):
    story += [Paragraph("THE SCHEDULE", TITLE), Paragraph("[See section 63(4)(c)]", SUB), Spacer(1, 2 * mm),
              Paragraph("CERTIFICATE", TITLE), Paragraph(f"{part} &nbsp;<font name='{SERIF_I}' size='10.5'>({who})</font>", PART),
              Spacer(1, 3 * mm)]


def _device_block(x, story, verb):
    story.append(Paragraph(f"{verb} from the following device / digital record source (tick mark):", P))
    story.append(_ticks(SOURCES, x["kind"]))
    story.append(Spacer(1, 2 * mm))
    f = x["f"]
    raw = str(x["serial"] or "")
    digits = re.sub(r"\D", "", raw)
    imei = re.sub(r"(?i)^\s*imei[\s:#-]*", "", raw) if ("imei" in raw.lower() or len(digits) == 15) else ""
    story.append(_fields([
        ("Make & Model", _v(x["device"])),
        ("Colour", BLANK),
        ("Serial Number", BLANK if imei else _v(x["serial"])),
        ("IMEI / UIN / UID / MAC / Cloud ID", _v(imei) if imei else BLANK),
        ("Any other relevant information", _v(
            f"Exhibit {x['exhibit']} \u2014 file {f['name']} ({f['size']:,} bytes; {_media_line(f['name'], x['m'])})"
            if x["exhibit"] else f"File {f['name']} ({f['size']:,} bytes; {_media_line(f['name'], x['m'])})")),
    ]))
    story.append(Spacer(1, 3 * mm))


def _hash_block(x, story):
    story.append(Paragraph("I state that the HASH value(s) of the electronic / digital record(s) is:", P))
    story.append(_hashbox("SHA-256", x["f"]["sha256"]))
    story.append(Spacer(1, 2.5 * mm))
    story.append(Paragraph("obtained through the following algorithm:", P))
    story.append(_ticks(["SHA1", "SHA256", "MD5", "Other ____________"], {"SHA256"}))
    story.append(Paragraph("<i>(Legally acceptable standard. Hash report to be enclosed with the certificate: "
                           "see the Annexure, which also gives SHA-1 and MD5.)</i>", SMALL))
    story.append(Spacer(1, 3 * mm))


def build(case_id: str, file_id: str) -> bytes:
    x = _facts(case_id, file_id)
    f = x["f"]
    made = datetime.now(timezone.utc).astimezone().strftime("%d/%m/%Y %H:%M")
    s: list = []

    # ---------------- PART A
    _header(s, "PART A", "To be filled by the Party")
    s.append(Paragraph(f"I, {_v(x['party'])}, son / daughter / spouse of {BLANK}, residing / employed at "
                       f"{BLANK}{BLANK[:10]}, do hereby solemnly affirm and sincerely state and submit as follows:", P))
    _device_block(x, s, "I have produced the electronic record / output of the digital record taken")
    s.append(Paragraph(
        "The digital device or the digital record source was under lawful control for regularly creating, storing "
        "or processing information for the purposes of carrying out regular activities, and during this period the "
        "computer or the communication device was working properly and the relevant information was regularly fed "
        "into the computer during the ordinary course of business. If the computer / digital device at any point of "
        "time was not working properly or was out of operation, it has not affected the electronic / digital record "
        "or its accuracy.", P))
    s.append(Paragraph("The digital device or the source of the digital record is:", P))
    s.append(_ticks(["Owned", "Maintained", "Managed", "Operated"], set()))
    s.append(Paragraph("by me <i>(select as applicable)</i>.", P))
    _hash_block(x, s)
    s.append(KeepTogether(_signature([("Name", _v(x["party"])), ("Date (DD/MM/YYYY)", BLANK[:14]),
                                      ("Time (IST, hh:mm, 24-hour)", BLANK[:10]), ("Place", BLANK[:18])])))
    s.append(PageBreak())

    # ---------------- PART B
    _header(s, "PART B", "To be filled by the Expert")
    s.append(Paragraph(f"I, {_v(x['expert'])}, son / daughter / spouse of {BLANK}, residing / employed at "
                       f"{BLANK}{BLANK[:10]}, do hereby solemnly affirm and sincerely state and submit as follows:", P))
    _device_block(x, s, "The produced electronic record / output of the digital record is obtained")
    if x["parent"]:
        s.append(Paragraph(f"This record is a converted copy of <b>{_esc(x['parent']['name'])}</b> "
                           f"(SHA-256 <font name='{MONO}' size='9'>{x['parent']['sha256'][:16]}\u2026</font>); "
                           "the conversion is described in the Annexure.", P))
    if x["extraction"]:
        s.append(Paragraph(f"Date of extraction: {_v(x['extraction'])}.", P))
    _hash_block(x, s)
    s.append(KeepTogether(_signature([("Name", _v(x["expert"])), ("Designation", _v(x["designation"])),
                                      ("Date (DD/MM/YYYY)", BLANK[:14]), ("Time (IST, hh:mm, 24-hour)", BLANK[:10]),
                                      ("Place", BLANK[:18])])))
    s.append(PageBreak())

    # ---------------- ANNEXURE: hash report + where each pre-filled value came from
    s += [Paragraph("ANNEXURE", TITLE), Paragraph("Hash report enclosed with the certificate", SUB), Spacer(1, 5 * mm)]
    ver = ((x["m"].get("intake") or {}).get("verification") or {})
    rows = [("Exhibit", _v(x["exhibit"] or "\u2014")), ("File name", _v(f["name"])),
            ("Evidence ID", f"<font name='{MONO}' size='9'>{_esc(f.get('evd_uuid') or '')}</font>"),
            ("Size", f"{f['size']:,} bytes"), ("Format", _esc(_media_line(f["name"], x["m"]))),
            ("SHA-256", f"<font name='{MONO}' size='9'>{f['sha256']}</font>"),
            ("SHA-1", f"<font name='{MONO}' size='9'>{f['sha1']}</font>"),
            ("MD5", f"<font name='{MONO}' size='9'>{f['md5']}</font>"),
            ("How computed", "All three hashes computed in one read of the original file at intake; the protected "
                             "copy was read back and its SHA-256 re-computed and matched"
                             + (f" (at {_esc(str(ver['verified_at']).replace('T', ' ').replace('+00:00', ''))} UTC)" if ver.get("verified_at") else "") + ".")]
    if x["parent"]:
        p = x["parent"]
        rows.append(("Converted from", f"{_esc(p['name'])}<br/><font name='{MONO}' size='9'>SHA-256 {p['sha256']}</font>"))
    s.append(_fields(rows))
    s.append(Spacer(1, 6 * mm))
    s.append(Paragraph("Where each pre-filled value came from", H))
    s.append(_fields([(a, _esc(b)) for a, b in x["prov"]]))
    s.append(Spacer(1, 6 * mm))
    s.append(Paragraph("Before signing", H))
    for line in ["Check every value printed in <font color='#0b3a8c'><b>blue</b></font> against the device and your "
                 "own records; correct anything that is wrong.",
                 "Fill in the blanks that only you can state (parentage, address, colour, IMEI or ID, ownership).",
                 "Re-compute the hash yourself, or confirm it from the enclosed hash report, before signing.",
                 "Values read from an earlier certificate by OCR may contain reading errors, especially in names."]:
        s.append(Paragraph(f"\u2022&nbsp; {line}", SMALL))

    def page(c, d):
        c.saveState()
        c.setFont(SERIF_B, 70)
        c.setFillColor(colors.Color(0.75, 0.1, 0.1, alpha=0.07))
        c.translate(A4[0] / 2, A4[1] / 2)
        c.rotate(40)
        c.drawCentredString(0, -20, "DRAFT")
        c.restoreState()
        c.saveState()
        c.setStrokeColor(RULE)
        c.setLineWidth(0.4)
        c.line(20 * mm, 14 * mm, A4[0] - 20 * mm, 14 * mm)
        c.setFont(SERIF, 8)
        c.setFillColor(colors.HexColor("#555555"))
        c.drawString(20 * mm, 10 * mm, f"Section 63(4)(c) BSA \u00b7 {f['name']} \u00b7 "
                                       f"pre-filled by TraceSure {made} \u00b7 not valid until signed")
        c.drawRightString(A4[0] - 20 * mm, 10 * mm, f"Page {d.page}")
        c.setFillColor(RED)
        c.setFont(SERIF_B, 8.5)
        c.drawRightString(A4[0] - 20 * mm, A4[1] - 11 * mm, "DRAFT \u2014 to be checked and signed")
        c.restoreState()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=19 * mm, rightMargin=19 * mm, topMargin=15 * mm,
                            bottomMargin=18 * mm, title=f"Section 63 certificate draft - {f['name']}",
                            author="TraceSure (draft, unsigned)")
    doc.build(s, onFirstPage=page, onLaterPages=page)
    audit.log(case_id, "draft.generated", {"file": f["name"], "sha256": f["sha256"]})
    return buf.getvalue()
