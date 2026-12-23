"""Case chat: ask about a case in plain English or Hindi and get an answer in real time.

Grounded, not free-form:
  - the local model (Ollama, pinned by digest, loopback only) sees only facts taken from this case:
    the findings, the CDR / bank / media summaries, and, for any phone number, date or rule named in
    the question, the matching records pulled straight from the database
  - it is told to cite the rule (e.g. P3) or CDR / statement row for every claim, and never to
    say that evidence is tampered, authentic or admissible
  - with no local model running, a deterministic answer is built from the same facts
Every question is written to the hash-chained audit log with the model used.
"""
from __future__ import annotations

import json
import re
from collections import Counter

import requests

from . import ai, db, modelguard

SYSTEM = ("You are TraceSure's case assistant for Indian police investigating officers. Answer ONLY from the CASE FACTS "
          "given. Cite the source for each point in brackets, for example [P3] for a finding or [CDR row 2680]. If the facts "
          "do not contain the answer, say so plainly and say which document would answer it. Never say evidence is "
          "tampered, authentic or admissible: say what the records show and what to verify. Keep answers short and "
          "practical: what it means, why it matters, what to do next. Reply in the language of the question "
          "(Hindi if asked in Hindi).")

PHONE = re.compile(r"(?<!\d)(\+?\d{10,13})(?!\d)")
RULE = re.compile(r"\b([A-Z]\d)\b")


def _outputs(cid):
    return {o["kind"]: o for o in db.select("ai_outputs", "case_id=?", (cid,))} if _has_table() else {}


def _has_table():
    try:
        db.select("ai_outputs", "1=0")
        return True
    except Exception:
        return False


def _number_facts(cid: str, number: str) -> str:
    """Everything the CDR and bank records hold about one number, counted from the records themselves."""
    n10 = re.sub(r"\D", "", number)[-10:]
    lines = []
    rows = db.select("records", "case_id=? and kind='cdr_row'", (cid,))
    hits = [r for r in rows if n10 and n10 in re.sub(r"\D", "", (r["data"].get("b_party") or "") + " " + (r["data"].get("a_party") or ""))]
    if hits:
        ty = Counter((r["data"].get("type") or "?") for r in hits)
        secs = sum(int(float(r["data"].get("duration") or 0)) for r in hits if str(r["data"].get("duration") or "0").replace(".", "").isdigit())
        times = sorted(r["data"].get("start") or "" for r in hits)
        night = sum(1 for r in hits if re.search(r" (23|0[0-4]):", r["data"].get("start") or ""))
        cells = Counter(r["data"].get("cell_id") for r in hits if r["data"].get("cell_id")).most_common(3)
        imeis = sorted({r["data"].get("imei") for r in hits if r["data"].get("imei")})
        rws = [r["sources"].get("start", {}).get("row") for r in hits][:6]
        lines.append(f"CDR: {number} appears in {len(hits)} records ({', '.join(f'{k} {v}' for k, v in ty.items())}), total talk "
                     f"{secs} s, first {times[0]}, last {times[-1]}, {night} between 23:00 and 05:00. Target handsets during these "
                     f"calls: {', '.join(imeis) or 'n/a'}. Main cells: {', '.join(f'{c} ({k})' for c, k in cells) or 'n/a'}. "
                     f"Example rows: {', '.join(f'CDR row {x}' for x in rws)}.")
    brows = db.select("records", "case_id=? and kind='bank_row'", (cid,))
    bh = [r for r in brows if n10 and n10 in re.sub(r"\D", "", r["data"].get("narration") or "")]
    if bh:
        lines.append("Bank: " + "; ".join(f"row {r['sources'].get('date', {}).get('row')}: {r['data'].get('date')} "
                                         f"debit {r['data'].get('debit') or '-'} credit {r['data'].get('credit') or '-'} "
                                         f"'{(r['data'].get('narration') or '')[:60]}'" for r in bh[:6]))
    if not lines:
        lines.append(f"{number} does not appear in any call or bank record of this case.")
    return "\n".join(lines)


def facts(cid: str, question: str) -> str:
    hindi = bool(re.search(r"[\u0900-\u097F]", question))
    case = db.one("cases", "id=?", (cid,)) or {}
    info = case.get("info") or {}
    out = [f"Case: {case.get('name')} · {info.get('files', 0)} evidence file(s), {info.get('documents', 0)} document(s); "
           f"findings: {json.dumps(info.get('counts', {}))}."]
    docs = db.select("documents", "case_id=?", (cid,))
    if docs:
        out.append("Documents: " + "; ".join(f"{d['name']} ({d.get('doc_type')})" for d in docs[:20]))
    files = db.select("files", "case_id=?", (cid,))
    if files:
        out.append("Evidence files: " + "; ".join(f"{f['name']} ({f.get('kind')})" for f in files[:20]))
    fs = db.select("findings", "case_id=?", (cid,))
    for f in fs:
        d = f["data"]
        refs = ", ".join(f"{r.get('label')}" + (f" {r.get('field')}={r.get('value')}" if r.get("field") else "") for r in d.get("refs", [])[:4])
        if hindi and d.get("title_hi"):
            out.append(f"[{f['rule']}] {f['severity']}: {d.get('title_hi')}। {d.get('explanation_hi')} क्या करें: {d.get('fix_hi')} स्रोत: {refs}")
        else:
            out.append(f"[{f['rule']}] {f['severity']}, status {f['status']}: {d.get('title')}. {d.get('explanation')} "
                       f"What to do: {d.get('fix')} Sources: {refs}")
    outs = _outputs(cid)
    c = (outs.get("cdr_analysis") or {}).get("data") or {}
    t = c.get("target")
    if t:
        out.append(f"CDR summary: number {t['number']}, {t['period'][0]} to {t['period'][1]}, {t['calls']} records, "
                   f"{t['unique_contacts']} contacts, {t['talk_minutes']} min talk, types {t['types']}. "
                   f"Top contacts by calls: {', '.join(x['number'] + ' (' + str(x['calls']) + ')' for x in t['top_by_calls'][:8])}. "
                   f"Handset/SIM pairs: {'; '.join(d['imei'] + '/' + d['imsi'] + ' ' + d['first'] + ' to ' + d['last'] for d in t.get('devices', []))}. "
                   f"Places: {'; '.join(str(p['lat']) + ',' + str(p['lon']) + ' ' + str(p['days']) + ' days' for p in t.get('places', [])[:4])}. "
                   f"Movement: {'; '.join(m['circle'] + ' ' + m['from'] + ' to ' + m['to'] for m in t.get('movement', [])[:8])}. "
                   f"SMS senders: {', '.join(x['sender'] for x in t.get('sms_senders', [])[:10])}.")
    elif c.get("rows"):
        out.append(f"Tower dump: {c['rows']} records, {c['in_window']} in window {c['window']}, top pairs "
                   f"{', '.join(p['a'] + '-' + p['b'] + ' (' + str(p['calls']) + ')' for p in c.get('top_pairs', [])[:5])}.")
    for o in db.select("ai_outputs", "case_id=? and kind='bank_analysis'", (cid,)) if _has_table() else []:
        b = o["data"]
        if b.get("rows"):
            out.append(f"Bank statement {b.get('document')}: {b['rows']} transactions {b['period']}, in Rs {b['money_in']}, out Rs "
                       f"{b['money_out']}; balance check {'OK' if b['balance_check']['ok'] else str(len(b['balance_check']['breaks'])) + ' break(s)'}; "
                       f"top parties {', '.join(p['party'] + ' in ' + str(p['in']) + ' out ' + str(p['out']) for p in b['top_parties'][:6])}.")
    ch = (outs.get("chronos") or {}).get("data") or {}
    if ch.get("summary"):
        out.append(f"Chronos (clock reconciliation): mode {ch.get('mode')}. {ch.get('summary')}")
    for num in dict.fromkeys(m for m in PHONE.findall(question)):
        out.append(_number_facts(cid, num))
        hit = [f for f in fs if num[-10:] in json.dumps(f["data"], ensure_ascii=False)]
        if hit:
            out.append(f"KEY POINT: {num} is named in {len(hit)} finding(s): " + "; ".join(f"[{f['rule']}] {f['data'].get('title')}" for f in hit)
                       + ". Mention every one of them in the answer.")
    text = "\n".join(out)
    return text[:14000]


def _fallback(cid: str, question: str) -> str:
    """No local model: answer from the same facts by matching the question to findings and numbers."""
    q = question.lower()
    fs = db.select("findings", "case_id=?", (cid,))
    parts = [_number_facts(cid, n) for n in dict.fromkeys(PHONE.findall(question))]
    wanted = set(RULE.findall(question.upper()))
    words = [w for w in re.findall(r"[a-z]{4,}", q) if w not in {"what", "this", "that", "with", "from", "explain", "tell", "about", "problem", "does", "mean"}]
    for f in fs:
        d = f["data"]
        blob = (d.get("title", "") + " " + d.get("explanation", "")).lower()
        if f["rule"] in wanted or any(w in blob for w in words) or not (wanted or words or parts):
            parts.append(f"[{f['rule']}] {d.get('title')}\n{d.get('explanation')}\nWhat to do: {d.get('fix')}")
    if not parts:
        parts.append("I could not match the question to a finding or record. Ask about a rule (e.g. P3), a phone number or a topic.")
    return ("(No local AI model is running, so this answer lists the matching facts directly.)\n\n" + "\n\n".join(parts[:6]))


def _hindi(cid: str, question: str) -> str:
    """Hindi answer built from the findings' own Hindi text (used when the local model does not write Hindi)."""
    fs = db.select("findings", "case_id=?", (cid,))
    nums = [n[-10:] for n in PHONE.findall(question)]
    if nums:
        fs = [f for f in fs if any(n in json.dumps(f["data"], ensure_ascii=False) for n in nums)] or fs
    if not fs:
        return "इस केस में कोई समस्या (finding) नहीं मिली।"
    parts = [f"[{f['rule']}] {f['data'].get('title_hi') or f['data'].get('title')}\n{f['data'].get('explanation_hi') or ''}\n"
             f"क्या करें: {f['data'].get('fix_hi') or f['data'].get('fix')}" for f in fs[:8]]
    return f"इस केस में {len(fs)} बिंदु जाँचने योग्य हैं:\n\n" + "\n\n".join(parts)


def stream(cid: str, history: list[dict], question: str):
    """Yields the answer in pieces as the local model writes it."""
    if re.search(r"[\u0900-\u097F]", question) and "14b" not in (ai.pick_llm() or "") and "7b" not in (ai.pick_llm() or ""):
        # the small default model writes poor Hindi; the findings' own Hindi text is exact
        yield _hindi(cid, question)
        return
    model = ai.pick_llm()
    ctx = facts(cid, question)
    if not model:
        yield _fallback(cid, question)
        return
    try:
        modelguard.verify_llm(ai.OLLAMA, model)
    except modelguard.ModelIntegrityError as e:
        yield f"(Local model refused: {e}.)\n\n" + _fallback(cid, question)
        return
    hindi = bool(re.search(r"[\u0900-\u097F]", question))
    lead = ("IMPORTANT: The officer asked in Hindi. Write your whole answer in Hindi (Devanagari script), keeping numbers, "
            "rule codes and dates as they are. उत्तर पूरी तरह हिंदी में दें।\n\n") if hindi else ""
    msgs = [{"role": "system", "content": lead + SYSTEM + "\n\nCASE FACTS:\n" + ctx}]
    for m in history[-6:]:
        if m.get("role") in ("user", "assistant") and m.get("content"):
            msgs.append({"role": m["role"], "content": str(m["content"])[:2000]})
    msgs.append({"role": "user", "content": question + ("\n\n(हिंदी में उत्तर दें।)" if hindi else "")})
    try:
        with requests.post(f"{ai.OLLAMA}/api/chat", stream=True, timeout=(5, 300), json={
                "model": model, "messages": msgs, "stream": True, "keep_alive": "30m",
                "options": {"temperature": 0.1, "num_predict": 500, "num_ctx": 8192}}) as r:
            got, buf = False, []
            for line in r.iter_lines():
                if not line:
                    continue
                j = json.loads(line)
                piece = (j.get("message") or {}).get("content", "")
                if piece:
                    got = True
                    if hindi:
                        buf.append(piece)  # checked below: small models often answer Hindi questions in English
                    else:
                        yield piece
                if j.get("done"):
                    break
            if hindi:
                text = "".join(buf)
                if len(re.findall(r"[\u0900-\u097F]", text)) > 0.3 * max(1, len(re.findall(r"[A-Za-z\u0900-\u097F]", text))):
                    yield text
                else:
                    yield _hindi(cid, question)
            elif not got:
                yield _fallback(cid, question)
    except Exception as e:
        yield f"(Local model error: {e}.)\n\n" + _fallback(cid, question)
