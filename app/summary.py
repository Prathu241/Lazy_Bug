"""What is in this evidence? A plain-language overview of a whole case and of each file.

Two layers, so there is always an answer:
  1. A factual overview built only from what TraceSure measured (types, hashes,
     transcripts, CDR/bank analysis, findings). No AI, instant, always available.
  2. On request, a local LLM (Ollama, on this machine) rewrites those facts as a
     short narrative. It sees only the facts listed, and its output is stored with
     its provenance (model, input and output hashes) like every AI output.
"""
from __future__ import annotations

from . import ai, db, generic

MAX_FACTS = 9000


def _outs(case_id):
    return db.select("ai_outputs", "case_id=?", (case_id,), "created")


def _fmt_dur(s):
    try:
        s = float(s)
    except (TypeError, ValueError):
        return None
    return f"{int(s // 60)} min {int(s % 60)} s" if s >= 60 else f"{s:.1f} s"


def _transcript_text(t: dict, limit=1500) -> str:
    txt = " ".join(g.get("text", "").strip() for g in t.get("segments", []))
    return txt[:limit] + ("…" if len(txt) > limit else "")


def file_facts(case_id: str, fid: str) -> dict:
    """Everything measured about one file or document, as plain facts."""
    f = db.one("files", "id=?", (fid,))
    d = None if f else db.one("documents", "id=?", (fid,))
    if not f and not d:
        raise KeyError(fid)
    outs = [o for o in _outs(case_id) if o.get("file_id") == fid]
    facts = []
    if f:
        m = f.get("media") or {}
        prof = m.get("profile") or {}
        name, kind = f["name"], f["kind"]
        facts.append(f"File: {f['rel_path']} ({f['size']:,} bytes), SHA-256 {f['sha256']}.")
        if prof:
            facts.append("Content: " + generic.describe(prof))
        if kind == "media":
            bits = [x for x in (m.get("video_codec") and f"video {m.get('video_codec')} {m.get('width')}x{m.get('height')}",
                                m.get("audio") and "has audio", _fmt_dur(m.get("duration")) and f"duration {_fmt_dur(m.get('duration'))}",
                                m.get("creation_time") and f"recorded {m.get('creation_time')}") if x]
            if bits:
                facts.append("Media: " + ", ".join(bits) + ".")
            if m.get("error"):
                facts.append(f"Media analysis problem: {m['error']}")
        if kind == "image":
            facts.append("Raw disk image: can be searched for deleted files (Recover deleted files, AI analysis tab).")
    else:
        name, kind = d["name"], "document"
        pg = d.get("pages") or {}
        facts.append(f"Document: {d['rel_path']}, type {d['doc_type']}, read by {d['method']}, SHA-256 {d['sha256']}.")
        if pg.get("profile"):
            facts.append("Content: " + generic.describe(pg["profile"]))
        if pg.get("error"):
            facts.append(f"Could not be fully read: {pg['error']}")
        t = pg.get("table") or {}
        if t.get("rows"):
            facts.append(f"Table with {len(t['rows']):,} rows; columns: {', '.join(map(str, t.get('headers', [])[:20]))}.")
            for r in t["rows"][:5]:
                facts.append("  row: " + " | ".join(str(v) for v in r)[:300])
        recs = db.select("records", "doc_id=?", (fid,))
        if recs:
            kinds = {}
            for r in recs:
                kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
            facts.append("Records extracted: " + ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in kinds.items()) + ".")
            cert = next((r for r in recs if r["kind"] == "certificate"), None)
            if cert:
                facts.append("Certificate fields: " + "; ".join(f"{k}={v}" for k, v in (cert["data"] or {}).items() if v)[:800])
        if not t.get("rows") and (pg.get("profile") or {}).get("preview"):
            facts.append("Text begins: " + pg["profile"]["preview"][:1200])
    for o in outs:
        v = o["data"] or {}
        if o["kind"] == "transcript":
            facts.append(f"Speech transcript (language {v.get('language')}): {_transcript_text(v)}")
        elif o["kind"] == "vision":
            ev = v.get("events", [])
            facts.append(f"Video analysis: {len(ev)} activity event(s)" + (": " + "; ".join(
                f"{e.get('start')}-{e.get('end')} s {e.get('what')}" for e in ev[:8]) if ev else "") + ".")
            for i in v.get("indicators", [])[:5]:
                facts.append(f"Indicator: {i.get('text')}")
        elif o["kind"] == "video_description":
            facts.append("Scene description: " + " ".join(g.get("description", "") for g in v.get("segments", []))[:1200])
        elif o["kind"] == "carving":
            facts.append(f"Deleted-file recovery: {v.get('recovered')} of {len(v.get('carved', []))} candidates recovered.")
    for fd in db.select("findings", "case_id=?", (case_id,)):
        dd = fd["data"] or {}
        if dd.get("file_id") == fid or any(r.get("file_id") == fid or r.get("doc_id") == fid for r in dd.get("refs", [])):
            facts.append(f"Finding ({fd['severity']}): {dd.get('title')}")
    return {"id": fid, "name": name, "kind": kind, "facts": facts}


def case_facts(case_id: str) -> dict:
    c = db.one("cases", "id=?", (case_id,))
    files = db.select("files", "case_id=?", (case_id,))
    docs = db.select("documents", "case_id=?", (case_id,))
    outs = _outs(case_id)
    findings = db.select("findings", "case_id=?", (case_id,))
    by = {}
    for f in files:
        by[f["kind"]] = by.get(f["kind"], 0) + 1
    if docs:
        by["document"] = len(docs)
    label = {"media": "audio/video recordings", "document": "documents", "image": "raw disk images", "other": "other files"}
    facts = [f"Case: {c['name']}. Evidence items: " + (", ".join(f"{v} {label.get(k, k)}" for k, v in by.items()) or "none") + "."]
    for f in files:
        prof = (f.get("media") or {}).get("profile") or {}
        m = f.get("media") or {}
        extra = f", {_fmt_dur(m.get('duration'))}" if m.get("duration") else ""
        facts.append(f"- {f['rel_path']}: {prof.get('type', f['kind'])}{extra}" + (f" — {prof['warning']}" if prof.get("warning") else ""))
    for d in docs:
        t = (d.get("pages") or {}).get("table") or {}
        pw = ((d.get("pages") or {}).get("profile") or {}).get("warning")
        facts.append(f"- {d['rel_path']}: {d['doc_type']} ({d['method']})" + (f", {len(t['rows']):,} rows" if t.get("rows") else "")
                     + (" — could not be read" if d["doc_type"] == "unreadable" else "") + (f" — {pw}" if pw else ""))
    names = {f["id"]: f["name"] for f in files}
    for o in outs:
        v = o["data"] or {}
        if o["kind"] == "transcript":
            facts.append(f"Speech in {names.get(o['file_id'], o['file_id'])}: {_transcript_text(v, 600)}")
        elif o["kind"] == "vision":
            facts.append(f"Video {names.get(o['file_id'], o['file_id'])}: {len(v.get('events', []))} activity events"
                         + "".join(f"; {i.get('text')}" for i in v.get("indicators", [])[:3]))
        elif o["kind"] == "cdr_analysis":
            tg = v.get("target") or {}
            facts.append(f"Call records{' in ' + v['document'] if v.get('document') else ''}: {v.get('rows')} records, {v.get('unique_numbers')} distinct numbers"
                         + (f"; subscriber {tg.get('number')} made {tg.get('calls')} calls with {tg.get('unique_contacts')} contacts "
                            f"between {(tg.get('period') or ['?', '?'])[0]} and {(tg.get('period') or ['?', '?'])[1]}, "
                            f"{len(tg.get('handsets', []))} handset(s)" if tg else "")
                         + "".join(f"; device match IMEI {x.get('imei')} with {x.get('file')}" for x in v.get("device_links", [])[:3]))
        elif o["kind"] == "bank_analysis":
            facts.append(f"Bank statement {v.get('document') or ''}: {v.get('rows')} transactions, money in {v.get('money_in')}, "
                         f"out {v.get('money_out')}" + "".join(f"; {x}" for x in v.get("flags", [])[:4]))
        elif o["kind"] == "chronos":
            facts.append("Clock reconciliation (Chronos) was run on the recordings.")
    sev = {}
    for fd in findings:
        sev[fd["severity"]] = sev.get(fd["severity"], 0) + 1
    if findings:
        facts.append("Consistency findings: " + ", ".join(f"{v} {k}" for k, v in sev.items()) + ".")
        order = {"Critical": 0, "Major": 1, "Minor": 2}
        for fd in sorted(findings, key=lambda x: order.get(x["severity"], 3))[:12]:
            facts.append(f"  [{fd['severity']}] {(fd['data'] or {}).get('title')}")
    else:
        facts.append("No consistency findings were raised.")
    return {"name": c["name"], "facts": facts, "counts": by}


SYSTEM = ("You are a careful digital-evidence assistant for Indian police. Use ONLY the facts given. "
          "Never invent names, times or numbers. Never say evidence is authentic, tampered or admissible.")


def narrate(title: str, facts: list[str], scope: str) -> str | None:
    text = "\n".join(facts)[:MAX_FACTS]
    prompt = (f"Facts measured by the forensic tool about {scope} '{title}':\n{text}\n\n"
              "Write a clear explanation for an Investigating Officer in plain English: "
              "1) what this evidence contains, 2) the most important points to look at, "
              "3) what should be checked next. Use short paragraphs or bullets, at most 250 words.")
    out = ai.llm(prompt, system=SYSTEM, num_predict=600)
    if out:  # plain text for the screen and the PDF: drop markdown markers
        import re
        out = re.sub(r"(?m)^#{1,6}\s*", "", out).replace("**", "").replace("__", "").strip()
    return out
