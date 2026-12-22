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
        itk = (f.get("media") or {}).get("intake") or {}
        vtxt = ""
        if itk:
            stt = itk.get("source_times", {})
            vtxt = ("<br/>Copy verified after intake (SHA-256 re-computed from protected copy)" if itk.get("verification", {}).get("matches_source") else "<br/>COPY NOT VERIFIED") \
                + f"<br/>Original modified {esc(stt.get('modified', ''))}, created {esc(stt.get('created', '—'))}"
        rows.append([Paragraph(f"{esc(f['evd_uuid'])}<br/><b>{esc(f['name'])}</b>{vtxt}", SM), f"{f['size']:,}",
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
    el.extend(_ai_sections(case_id, files, docs, links, recs))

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
    from . import vault
    path = db.DATA / "cases" / case_id / f"{report_id}.pdf.enc"
    vault.encrypt_bytes(pdf, path)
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


def _tidy(v) -> str:
    """Put back spaces that OCR drops in names and designations ('DVR,8channel' -> 'DVR, 8 channel',
    'ScientificOfficer' -> 'Scientific Officer'). Never used on hashes or serial numbers."""
    import re
    s = str(v or "").strip()
    s = re.sub(r"([,;)])(?=[^\s,;)])", r"\1 ", s)
    s = re.sub(r"(?<=[a-z]{3})(?=[A-Z][a-z])", " ", s)
    s = re.sub(r"(?<=\w)\(", " (", s)
    s = re.sub(r"(?<=\d)(?=[a-z]{3,})", " ", s)
    return re.sub(r"\s{2,}", " ", s)


def _media_line(f: dict, m: dict) -> str:
    """Short, readable media description; skips values that are missing (e.g. audio-only files)."""
    import os
    parts = [os.path.splitext(f["name"])[1].lstrip(".").upper() or (m.get("container") or "").split(",")[0].upper()]
    if m.get("video_codec"):
        parts.append(m["video_codec"].upper())
        if m.get("width") and m.get("height"):
            parts.append(f"{m['width']}x{m['height']}")
    if m.get("audio"):
        parts.append(f"audio {m['audio']}" if isinstance(m["audio"], str) else "audio")
    if m.get("duration"):
        parts.append(f"{round(m['duration'], 1)} s")
    return " · ".join(p for p in parts if p)


def _device(inv, pinv, cd) -> str:
    """The recording device: for a converted copy that is the ORIGINAL's device (from the inventory),
    otherwise this file's inventory entry (typed, so cleaner than OCR), else what the certificate says."""
    own = (inv or {}).get("data", {}).get("device") or ""
    if "derived" in own.lower() or "copy" in own.lower():
        own = ""
    return (pinv or {}).get("data", {}).get("device") or own or cd.get("device") or ""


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
             ["Device make / model", _tidy(_device(inv, pinv, cd)) or blank],
             ["Device serial", serial or blank], ["Date of extraction", cd.get("extraction_date") or blank],
             ["Name of person", _tidy(cd.get("party")) or blank], ["Signature / date", blank]]
    el.append(_table([[a, Paragraph(esc(b), B)] for a, b in rowsA], [55 * mm, 119 * mm], header=False))
    el.append(Paragraph("PART B", H2))
    rowsB = [["Hash algorithm", "SHA-256 (MD5 and SHA-1 also given)"],
             ["SHA-256", Paragraph(f"<font face='{MONO}' size=8>{f['sha256']}</font>", B)],
             ["SHA-1", Paragraph(f"<font face='{MONO}' size=8>{f['sha1']}</font>", B)],
             ["MD5", Paragraph(f"<font face='{MONO}' size=8>{f['md5']}</font>", B)],
             ["File size", f"{f['size']:,} bytes"],
             ["Media", _media_line(f, m)],
             ["Device serial", serial or blank], ["Name of expert", _tidy(cd.get("expert")) or blank],
             ["Designation", _tidy(cd.get("designation")) or blank], ["Signature / date", blank]]
    el.append(_table([[a, b if not isinstance(b, str) else Paragraph(esc(b), B)] for a, b in rowsB], [55 * mm, 119 * mm], header=False))
    el.append(Spacer(1, 10))
    el.append(Paragraph("Values above come from TraceSure's computed hashes and the case records. The signatory must "
                        "verify every field independently before signing. TraceSure does not sign certificates.", SM))
    doc.build(el)
    audit.log(case_id, "draft.generated", {"file": f["name"], "sha256": f["sha256"]})
    return buf.getvalue()


def _ai_sections(case_id, files, docs, links, recs) -> list:
    """Sections 5-10: AI / computer vision, transcripts, CDR, relationships, provenance, security."""
    import io as _io
    from reportlab.platypus import Image as RLImage
    from . import modelguard, provenance, vault, ai as _ai
    outs = db.select("ai_outputs", "case_id=?", (case_id,), "created")
    names = {f["id"]: f["name"] for f in files}
    el = [Paragraph("5. AI and computer-vision analysis (indicators for human review)", H2),
          Paragraph("Motion detection (OpenCV MOG2) and object detection (YOLOv8n, ONNX) on frames sampled at 2 fps; "
                    "on-screen text by RapidOCR; clock continuity and content-jump checks for possible edits; sharpness for "
                    "blur. Wall-clock times use the file's recorded creation time (IST).", SM)]
    for o in [o for o in outs if o["kind"] == "vision"]:
        v = o["data"]
        el.append(Paragraph(f"<b>{esc(names.get(o['file_id'], o['file_id']))}</b> · {v.get('frames_analysed')} frames · "
                            f"{esc(v.get('detector'))}", B))
        rows = [["#", "Video time", "Wall clock (IST)", "What", "Direction"]]
        for e in v.get("events", []):
            rows.append([e["n"], f"{e['start']}–{e['end']} s", f"{e.get('wall_start', '—')}–{e.get('wall_end', '—')}",
                         Paragraph(esc(e["what"]), SM), e.get("direction") or "—"])
        if len(rows) > 1:
            el.append(_table(rows, [8 * mm, 26 * mm, 34 * mm, 80 * mm, 26 * mm]))
            kf = db.DATA / "cases" / case_id / "pages" / (v["events"][0]["keyframe"] + ".enc")
            if kf.exists():
                el.append(RLImage(_io.BytesIO(vault.decrypt_bytes(kf)), width=72 * mm, height=40.5 * mm))
        dsc = next((x for x in outs if x["kind"] == "video_description" and x["file_id"] == o["file_id"]), None)
        if dsc:
            for g in dsc["data"]["segments"]:
                el.append(Paragraph(f"<b>Description ({esc(dsc['data']['model'])}, {g['start']}–{g['end']} s"
                                    + (f", {esc(g['wall'])}" if g.get("wall") else "") + f"):</b> {esc(g['description'])}", SM))
            el.append(Paragraph("Generated by a local vision-language model from the listed frames: an aid for review, not evidence.", SM))
        cc = v.get("clock_check")
        ind = "; ".join(i["text"] for i in v.get("indicators", [])) or "no edit or quality indicators"
        el.append(Paragraph(("On-screen clock: " + ", ".join(f"{p['t']} s → {p['clock']}" for p in cc["points"])
                             + (" (advances with playback)" if cc["consistent"] else " (DOES NOT advance with playback)")
                             if cc else "On-screen clock: not found") + f". Indicators: {esc(ind)}.", SM))
    tr = [o for o in outs if o["kind"] == "transcript"]
    el.append(Paragraph("6. Speech transcripts (faster-whisper, offline)", H2))
    if not tr:
        el.append(Paragraph("No media with speech.", SM))
    for o in tr:
        t = o["data"]
        el.append(Paragraph(f"<b>{esc(names.get(o['file_id'], o['file_id']))}</b> · language {esc(t['language'])} "
                            f"({t['language_prob']:.0%}) · {esc(t['model'])}", B))
        rows = [["Time", "Wall clock", "Text", "Conf."]]
        for sgm in t["segments"]:
            rows.append([f"{sgm['start']}–{sgm['end']} s", sgm.get("wall", "—"), Paragraph(esc(sgm["text"]), SM),
                         f"{sgm['conf']:.0%}" + (" (low)" if sgm["low_confidence"] else "")])
        el.append(_table(rows, [24 * mm, 20 * mm, 118 * mm, 12 * mm]))
    cd = next((o for o in outs if o["kind"] == "cdr_analysis"), None)
    el.append(Paragraph("7. Call detail records / tower dump", H2))
    if cd:
        c = cd["data"]
        el.append(Paragraph(f"{c['rows']} records; {c['in_window']} in the incident window {c['window'][0]} – {c['window'][1]} "
                            f"(video evidence ± 30 min); {c['unique_numbers']} distinct numbers on "
                            f"{len(c['towers'])} tower(s).", B))
        rows = [["Number A", "Number B", "Contacts in window"]] + [[p["a"], p["b"], p["calls"]] for p in c["top_pairs"][:6]]
        el.append(_table(rows, [50 * mm, 50 * mm, 40 * mm]))
        for dl in c["device_links"]:
            el.append(Paragraph(f"Device match: IMEI {esc(dl['imei'])} (number {esc(dl['number'])}) seen at {esc(dl['time'])} on "
                                f"{esc(dl['tower'])}, the same IMEI as the seized device for <b>{esc(dl['file'])}</b>. "
                                + (f"Consistent with that video's recording window {dl['video_window']}." if dl.get("consistent_with_video")
                                   else f"{dl.get('minutes_from_video', '?')} min away from the video's recording window." if dl.get("video_window") else ""), SM))
    else:
        el.append(Paragraph("No call detail records in this package.", SM))
    el.append(Paragraph("8. How each item relates to the case", H2))
    rows = [["Evidence", "Recorded in", "Linked to", "AI summary"]]
    for f in files:
        ins = [l for l in links if l["b_id"] == f["id"]]
        docs_in = sorted({(next((d["name"] for d in docs if d["id"] == recs.get(l["a_id"], {}).get("doc_id")), None) or names.get(l["a_id"], "")) for l in ins} - {""})
        outs_from = [names.get(l["b_id"], "") for l in links if l["a_id"] == f["id"]]
        v = next((o["data"] for o in outs if o["kind"] == "vision" and o["file_id"] == f["id"]), None)
        t = next((o["data"] for o in outs if o["kind"] == "transcript" and o["file_id"] == f["id"]), None)
        summ = []
        if v:
            summ.append(f"{len(v['events'])} activity event(s)" + (f" from {v['events'][0].get('wall_start')}" if v["events"] and v["events"][0].get("wall_start") else ""))
        if t:
            summ.append("speech: \u201c" + t["text"][:90] + ("…\u201d" if len(t["text"]) > 90 else "\u201d"))
        if any(l["rule"] == "CDR-IMEI" for l in ins):
            summ.append("device seen in tower dump")
        rows.append([Paragraph(f"<b>{esc(f['name'])}</b><br/>{esc((f.get('media') or {}).get('exhibit') or '')}", SM),
                     Paragraph(esc(", ".join(docs_in) or "—"), SM), Paragraph(esc(", ".join(outs_from) or "—"), SM),
                     Paragraph(esc("; ".join(summ) or "—"), SM)])
    el.append(_table(rows, [42 * mm, 52 * mm, 34 * mm, 52 * mm]))
    el.append(Paragraph("9. AI output provenance (each output is a derived item with its own hashes)", H2))
    rows = [["ID", "Kind", "Input", "Model (pinned SHA-256)", "Output SHA-256", "OK"]]
    for o in outs:
        ms = ", ".join(f"{m['name']} {(m['sha256'] or '')[:10]}" for m in o["detail"]["models"]) or "deterministic analysis"
        rows.append([o["id"], o["kind"], Paragraph(esc(names.get(o["file_id"], "CDR document" if o["kind"] == "cdr_analysis" else "—")), SM),
                     Paragraph(f"<font face='{MONO}' size=6>{esc(ms)}</font>", SM),
                     Paragraph(f"<font face='{MONO}' size=6>{o['output_sha256'][:32]}</font>", SM),
                     "yes" if provenance.verify(o) else "NO"])
    el.append(_table(rows, [24 * mm, 20 * mm, 34 * mm, 50 * mm, 40 * mm, 10 * mm]))
    ch = next((o for o in outs if o["kind"] == "chronos"), None)
    if ch:
        C = ch["data"]
        el.append(Paragraph("11. Chronos: device clocks reconciled and one corrected timeline", H2))
        el.append(Paragraph("Shared moments recorded by several devices (light flashes, the same sound, network time) give "
                            "equations between device clocks, solved together by weighted least squares.", SM))
        rows = [["Device", "Clock showed", "True time", "Error", "Status"]]
        for d in C["devices"]:
            rows.append([Paragraph(esc(d["name"]), SM), d["shows_at_start"][11:21], (d["true_at_start"] or "—")[11:21],
                         Paragraph(f"{esc(d['offset_text'])} ± {d['sigma_s']} s", SM), Paragraph(esc(d["status"]), SM)])
        el.append(_table(rows, [50 * mm, 26 * mm, 26 * mm, 42 * mm, 36 * mm]))
        for c in C["checks"]:
            el.append(Paragraph(("✓ " if c["ok"] else "✗ ").replace("✓", "[OK]").replace("✗", "[CONFLICT]") + esc(c["text"]), SM))
        rows = [["True time", "Event", "Source"]]
        for x in C["timeline"]:
            rows.append([x["time"][11:21], Paragraph(esc(x["text"]), SM), Paragraph(esc(x["source"]), SM)])
        el.append(_table(rows[:45], [24 * mm, 104 * mm, 52 * mm]))
        tests = [o for o in outs if o["kind"] == "claim_test"]
        if tests:
            el.append(Paragraph("12. Statements tested against the evidence", H2))
            rows = [["Statement", "Verdict", "Raw clocks would say", "Evidence"]]
            for o in tests:
                ev = "; ".join(f"{e['time']} {e['source']}" for e in (o["data"].get("evidence") or [])[:4]) or "—"
                rows.append([Paragraph(esc(o["detail"]["params"].get("statement") or ""), SM), o["data"]["verdict"],
                             o["data"].get("uncorrected") or "—", Paragraph(esc(ev), SM)])
            el.append(_table(rows, [70 * mm, 26 * mm, 30 * mm, 54 * mm]))
    for o in [o for o in outs if o["kind"] == "carving"]:
        C = o["data"]
        el.append(Paragraph("13. Deleted data recovered from unallocated space", H2))
        el.append(Paragraph(
            "When a file is deleted its name is removed but its data blocks usually remain until "
            "something overwrites them. Each block of the image was classified by FragNet, a local "
            "block classifier, and blocks of the same kind were reassembled. A file is reported as "
            "recovered only where a decoder for that format opens the result; the image itself was "
            "opened read-only and is unchanged. Recovered data carries no original file name, folder "
            "or timestamp, and is derived material, not a seized original.", SM))
        el.append(Paragraph(f"Image <b>{esc(C['image'])}</b> · {C['blocks']} blocks of "
                            f"{C['block_bytes']} bytes · SHA-256 {C['image_sha256'][:32]}…", SM))
        rows = [["Recovered file", "Type", "Status", "Size", "Layout on disk", "SHA-256"]]
        for r in C["carved"]:
            rows.append([Paragraph(esc(r["file"]), SM), r["kind"],
                         "recovered" if r["recovered"] else "partial",
                         f"{r['bytes']:,} B",
                         Paragraph(("fragmented: blocks " + ", ".join(r["fragment_ranges"]))
                                   if r["fragmented"] else "single run of blocks", SM),
                         Paragraph(r["sha256"][:24] + "…", SM)])
        el.append(_table(rows, [38 * mm, 14 * mm, 20 * mm, 18 * mm, 52 * mm, 38 * mm]))
        for r in C["carved"]:
            el.append(Paragraph(f"{esc(r['file'])}: {esc(r['decoder_note'])} "
                                f"({esc(r['strategy'])})", SM))

    ms = modelguard.status(_ai.OLLAMA)
    vi = vault.info()
    el.append(Paragraph("Security and integrity at the time of this report", H2))
    el.append(Paragraph(
        f"Encryption at rest: {esc(vi['algorithm'])}, per-file keys, master key protected by {esc(vi['key_protection'])} "
        f"(key id {vi['key_id']}). AI models pinned: {sum(m['ok'] for m in ms['models'])}/{len(ms['models'])} verified "
        f"({esc(ms['pinned_at'] or '')}). AI host local only: {'yes' if ms['ai_host']['local'] else 'NO'}. "
        "Access is role-based and every action is in the hash-chained audit log.", SM))
    return el
