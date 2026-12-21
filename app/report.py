"""Verification report (tamper-evident) and §63 certificate draft, as PDFs."""
from __future__ import annotations

import hashlib
import io
import json
import uuid
from datetime import datetime, timezone

import qrcode
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (Image, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

from . import audit, db

NAVY = colors.HexColor("#0f2342")
GOLD = colors.HexColor("#b8862b")
SEV_COL = {"Critical": colors.HexColor("#a23b2a"), "Major": colors.HexColor("#b8862b"), "Minor": colors.HexColor("#1f6f6b")}

FONT, FONT_B, MONO = "Helvetica", "Helvetica-Bold", "Courier"
try:  # a TTF font renders symbols such as → that the built-in PDF fonts lack
    from reportlab.lib.fonts import addMapping
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    pdfmetrics.registerFont(TTFont("Arial", "C:/Windows/Fonts/arial.ttf"))
    pdfmetrics.registerFont(TTFont("Arial-Bold", "C:/Windows/Fonts/arialbd.ttf"))
    pdfmetrics.registerFont(TTFont("Arial-Italic", "C:/Windows/Fonts/ariali.ttf"))
    pdfmetrics.registerFont(TTFont("Consolas", "C:/Windows/Fonts/consola.ttf"))
    addMapping("Arial", 0, 0, "Arial")
    addMapping("Arial", 1, 0, "Arial-Bold")
    addMapping("Arial", 0, 1, "Arial-Italic")
    addMapping("Arial", 1, 1, "Arial-Bold")
    FONT, FONT_B, MONO = "Arial", "Arial-Bold", "Consolas"
except Exception:
    pass

ss = getSampleStyleSheet()
H1 = ParagraphStyle("h1", parent=ss["Title"], textColor=NAVY, fontSize=20, spaceAfter=4, fontName=FONT_B)
H2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=NAVY, fontSize=13, spaceBefore=10, spaceAfter=4, fontName=FONT_B)
B = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12, fontName=FONT)
SM = ParagraphStyle("sm", parent=B, fontSize=7.5, leading=9.5, textColor=colors.HexColor("#444444"))


def esc(s):
    return (str(s) if s is not None else "—").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _table(rows, widths, header=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    st = [("FONTSIZE", (0, 0), (-1, -1), 8), ("FONTNAME", (0, 0), (-1, -1), FONT), ("FONTNAME", (0, 0), (-1, 0), FONT_B) if header else ("FONTNAME", (0, 0), (-1, -1), FONT), ("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c9ced8")),
          ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f5f9")])]
    if header:
        st += [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]
    t.setStyle(TableStyle(st))
    return t


def _qr(text: str, size=28 * mm):
    img = qrcode.make(text, box_size=6, border=1)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return Image(buf, width=size, height=size)


def build_report(case_id: str, base_url: str) -> dict:
    case = db.one("cases", "id=?", (case_id,))
    files = db.select("files", "case_id=?", (case_id,))
    docs = db.select("documents", "case_id=?", (case_id,))
    findings = db.select("findings", "case_id=?", (case_id,))
    links = db.select("links", "case_id=?", (case_id,))
    chain = audit.verify(case_id)
    info = case["info"]
    report_id = "RPT-" + uuid.uuid4().hex[:10].upper()
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    sev = {"Critical": 0, "Major": 1, "Minor": 2}
    findings.sort(key=lambda f: (sev[f["severity"]], f["rule"]))

    # content hash: canonical JSON of everything the report states
    content = {"case": case_id, "report": report_id, "created": created, "ruleset": info.get("ruleset"),
               "files": [[f["name"], f["sha256"]] for f in files],
               "findings": [[f["rule"], f["severity"], f["data"]["title"], f["status"], f["note"]] for f in findings],
               "audit_head": chain.get("head")}
    content_hash = hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=14 * mm,
                            bottomMargin=16 * mm, title=f"TraceSure verification report {report_id}")
    el = []
    head = Table([[Paragraph("TRACESURE · Verification report", H1),
                   _qr(f"{base_url}/#verify?report={report_id}&content={content_hash}")]],
                 colWidths=[150 * mm, 30 * mm])
    head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    el.append(head)
    el.append(Paragraph(f"Case: <b>{esc(case['name'])}</b> &nbsp;·&nbsp; Report ID: <b>{report_id}</b> &nbsp;·&nbsp; "
                        f"Generated: {created} UTC &nbsp;·&nbsp; Ruleset {esc(info.get('ruleset'))}", B))
    el.append(Paragraph(f"Content hash (SHA-256): <font face='{MONO}'>{content_hash}</font>", SM))
    el.append(Paragraph(f"Audit log: {chain['count']} events, chain {'intact' if chain['valid'] else 'BROKEN'}; head "
                        f"<font face='{MONO}'>{esc(chain.get('head'))}</font>", SM))
    el.append(Spacer(1, 6))
    c = info["counts"]
    summ = [["Evidence files", "Documents", "Critical", "Major", "Minor", "Completeness", "Processing time"],
            [info["files"], info["documents"], c["Critical"], c["Major"], c["Minor"], f"{info['completeness']}%",
             f"{info['timing']['total']} s"]]
    el.append(_table(summ, [26 * mm] * 7))
    el.append(Paragraph("TraceSure checks that evidence records are consistent. It does not declare evidence authentic, "
                        "tampered or legally admissible. Every finding below must be reviewed by a competent person.", SM))

    el.append(Paragraph("1. Findings and corrective actions", H2))
    for i, f in enumerate(findings, 1):
        d = f["data"]
        srcs = "<br/>".join(
            f"• {esc(r.get('label'))}{' p.' + str(r['page']) if r.get('page') else ''}{' row ' + str(r['row']) if r.get('row') else ''}"
            + (f" — {esc(r.get('field'))}: <font face='{MONO}'>{esc(r.get('value') or '(blank)')}</font>" if r.get("field")
               else " — evidence file")
            + (f" <i>({esc(r.get('note'))})</i>" if r.get("note") else "") for r in d["refs"])
        status = f["status"] + (f" — {esc(f['note'])}" if f.get("note") else "")
        block = _table([[Paragraph(f"<b>{i}. [{f['severity']}] {esc(d['title'])}</b> &nbsp;<font size=7>rule {f['rule']}</font>", B)],
                        [Paragraph(esc(d["explanation"]), B)],
                        [Paragraph(f"<b>Fix:</b> {esc(d['fix'])}", B)],
                        [Paragraph(f"<b>Sources:</b><br/>{srcs}", SM)],
                        [Paragraph(f"<b>Review status:</b> {status}", SM)]], [180 * mm], header=False)
        block.setStyle(TableStyle([("LINEBEFORE", (0, 0), (0, -1), 3, SEV_COL[f["severity"]])]))
        el.append(KeepTogether([block, Spacer(1, 5)]))

    el.append(Paragraph("2. Exhibit completeness", H2))
    rows = [["File", "Exhibit", "Role", "Score", "Checks"]]
    for e in info["exhibits"]:
        rows.append([Paragraph(esc(e["name"]), SM), esc(e.get("exhibit")), esc(e.get("role")), f"{e['score']}%",
                     Paragraph("<br/>".join(("[OK] " if ch["ok"] else "[FAIL] ") + esc(ch["label"]) for ch in e["checks"]), SM)])
    el.append(_table(rows, [55 * mm, 15 * mm, 18 * mm, 14 * mm, 78 * mm]))

    el.append(Paragraph("3. Evidence inventory (computed hashes)", H2))
    rows = [["EVD-UUID / file", "Size", "SHA-256 / SHA-1 / MD5"]]
    for f in files:
        rows.append([Paragraph(f"{esc(f['evd_uuid'])}<br/><b>{esc(f['name'])}</b>", SM), f"{f['size']:,}",
                     Paragraph(f"<font face='{MONO}' size=6.5>{f['sha256']}<br/>{f['sha1']}<br/>{f['md5']}</font>", SM)])
    el.append(_table(rows, [62 * mm, 18 * mm, 100 * mm]))

    el.append(Paragraph("4. Evidence links", H2))
    names = {f["id"]: f["name"] for f in files}
    tier = {1: "1 · Verified (hash)", 2: "2 · Documented", 3: "3 · Suggested (needs human)"}
    rows = [["From", "To", "Tier", "Rule", "Status"]]
    recs = {r["id"]: r for r in db.select("records", "case_id=?", (case_id,))}
    dnames = {d["id"]: d["name"] for d in docs}
    for l in links:
        a = names.get(l["a_id"]) or dnames.get(recs.get(l["a_id"], {}).get("doc_id"), l["a_id"])
        rows.append([Paragraph(esc(a), SM), Paragraph(esc(names.get(l["b_id"], l["b_id"])), SM), tier[l["tier"]], l["rule"],
                     f"{l['status']}" + (f" ({round(l['score'] * 100)}%)" if l.get("score") else "")])
    el.append(_table(rows, [52 * mm, 52 * mm, 32 * mm, 22 * mm, 22 * mm]))

    def footer(canvas, d):
        canvas.saveState()
        canvas.setFont(FONT, 7)
        canvas.setFillColor(colors.grey)
        canvas.drawString(15 * mm, 9 * mm, f"TraceSure · {report_id} · content {content_hash[:16]}… · verify at {base_url}/#verify")
        canvas.drawRightString(195 * mm, 9 * mm, f"page {d.page}")
        canvas.restoreState()

    doc.build(el, onFirstPage=footer, onLaterPages=footer)
    pdf = buf.getvalue()
    sha = hashlib.sha256(pdf).hexdigest()
    path = db.DATA / "cases" / case_id / f"{report_id}.pdf"
    path.write_bytes(pdf)
    db.insert("reports", {"id": report_id, "case_id": case_id, "created": created, "sha256": sha,
                          "content_hash": content_hash, "path": str(path)})
    audit.log(case_id, "report.generated", {"report_id": report_id, "pdf_sha256": sha, "content_hash": content_hash})
    return {"id": report_id, "sha256": sha, "path": str(path)}


def verify_report(data: bytes) -> dict:
    sha = hashlib.sha256(data).hexdigest()
    r = db.one("reports", "sha256=?", (sha,))
    if r:
        return {"valid": True, "sha256": sha, "report_id": r["id"], "case_id": r["case_id"], "created": r["created"]}
    return {"valid": False, "sha256": sha,
            "message": "This file does not match any report issued by TraceSure. It may have been altered."}


def build_draft(case_id: str, file_id: str) -> bytes:
    """Pre-filled §63 certificate draft for the competent person to check and sign."""
    f = db.one("files", "id=? and case_id=?", (file_id, case_id))
    if not f:
        raise KeyError(file_id)
    recs = db.select("records", "case_id=?", (case_id,))
    links = db.select("links", "case_id=?", (case_id,))
    cert = next((r for r in recs if r["kind"] == "certificate" and
                 any(l["a_id"] == r["id"] and l["b_id"] == file_id and l["rule"] == "CERT-NAME" for l in links)), None)
    parent_id = next((l["a_id"] for l in links if l["b_id"] == file_id and l["a_type"] == "file"), None)
    inv = next((r for r in recs if r["kind"] == "inventory_row" and r["data"].get("file_name") in (f["name"],)), None)
    pinv = None
    if parent_id:
        pf = db.one("files", "id=?", (parent_id,))
        pinv = next((r for r in recs if r["kind"] == "inventory_row" and pf and r["data"].get("file_name") == pf["name"]), None)
    cd = (cert or {}).get("data", {})
    m = f["media"] or {}
    serial = ((inv or {}).get("data", {}).get("device_serial") or (pinv or {}).get("data", {}).get("device_serial")
              or cd.get("serial_a") or "")

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm)
    el = [Paragraph("DRAFT — to be checked, corrected and signed by the competent person", ParagraphStyle(
        "w", parent=B, textColor=colors.HexColor("#a23b2a"), fontSize=10, alignment=1)),
          Paragraph("CERTIFICATE", H1),
          Paragraph("Under Section 63(4)(c) of the Bharatiya Sakshya Adhiniyam, 2023 (pre-filled by TraceSure from verified records)", B),
          Spacer(1, 8), Paragraph("PART A", H2)]
    blank = "____________________"
    rowsA = [["Exhibit", cd.get("exhibit") or m.get("exhibit") or blank], ["File name", f["name"]],
             ["Device make / model", cd.get("device") or (inv or {}).get("data", {}).get("device") or blank],
             ["Device serial", serial or blank], ["Date of extraction", cd.get("extraction_date") or blank],
             ["Name of person", cd.get("party") or blank], ["Signature / date", blank]]
    el.append(_table([[a, Paragraph(esc(b), B)] for a, b in rowsA], [55 * mm, 119 * mm], header=False))
    el.append(Paragraph("PART B", H2))
    rowsB = [["Hash algorithm", "SHA-256 (MD5 and SHA-1 also given)"],
             ["SHA-256", Paragraph(f"<font face='{MONO}' size=8>{f['sha256']}</font>", B)],
             ["SHA-1", Paragraph(f"<font face='{MONO}' size=8>{f['sha1']}</font>", B)],
             ["MD5", Paragraph(f"<font face='{MONO}' size=8>{f['md5']}</font>", B)],
             ["File size", f"{f['size']:,} bytes"],
             ["Media", f"{m.get('container')} · {m.get('video_codec')} · {m.get('width')}x{m.get('height')} · {round(m.get('duration') or 0, 1)} s"],
             ["Device serial", serial or blank], ["Name of expert", cd.get("expert") or blank],
             ["Designation", cd.get("designation") or blank], ["Signature / date", blank]]
    el.append(_table([[a, b if not isinstance(b, str) else Paragraph(esc(b), B)] for a, b in rowsB], [55 * mm, 119 * mm], header=False))
    el.append(Spacer(1, 10))
    el.append(Paragraph("Values above come from TraceSure's computed hashes and the case records. The signatory must "
                        "verify every field independently before signing. TraceSure does not sign certificates.", SM))
    doc.build(el)
    audit.log(case_id, "draft.generated", {"file": f["name"], "sha256": f["sha256"]})
    return buf.getvalue()
