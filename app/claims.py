"""Statement testing: check what someone says against all the evidence, on one corrected clock.

An investigator types a statement (accused's alibi, witness account, or the IO's own chargesheet
sentence).  It is turned into a structured claim:
    subject   who: an appearance ("person in red") or a phone number
    polarity  present / absent
    place     a camera / location, or anywhere covered by evidence
    window    from / to (IST)
The parsing is a proposal the investigator can correct.  The verdict is computed by fixed rules
over the Chronos timeline, never by the language model:
    CONTRADICTED     evidence places the subject where the statement says they were not (or vice versa)
    SUPPORTED        evidence agrees
    NOT COVERED      no evidence source covered that place and time, so nothing can be said
Every verdict lists the exact frames / records it rests on, and the verdict the raw, uncorrected
device clocks would have given, so the effect of clock correction is visible.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta

COLORS = ["red", "blue", "green", "yellow", "orange", "purple", "white", "black", "grey", "cyan"]
ABSENT = re.compile(r"\b(never|not|nowhere|wasn'?t|didn'?t|left|no one|was at home|away)\b", re.I)


def _parse_time(s: str, day: datetime) -> datetime | None:
    m = re.search(r"\b(\d{1,2})(?:[:.](\d{2}))?\s*(am|pm|a\.m\.|p\.m\.)?", s, re.I)
    if not m:
        return None
    h, mi = int(m.group(1)), int(m.group(2) or 0)
    ap = (m.group(3) or "").lower().replace(".", "")
    if ap == "pm" and h < 12:
        h += 12
    if ap == "am" and h == 12:
        h = 0
    if not ap and h < 12 and day.hour >= 12:  # "8:50" in an evening case means 20:50
        h += 12
    if h > 23 or mi > 59:
        return None
    return day.replace(hour=h, minute=mi, second=0, microsecond=0)


def parse(text: str, places: list[dict], day: datetime) -> dict:
    """Deterministic parse of a statement into a claim (editable by the investigator)."""
    t = text.lower()
    subject = next((f"person in {c}" for c in COLORS if c in t), None)
    num = re.search(r"\b(\d{10})\b", text)
    if num:
        subject = num.group(1)
    polarity = "absent" if ABSENT.search(t) else "present"
    place = None
    for p in places:
        for kw in p["keywords"]:
            if kw and re.search(rf"\b{re.escape(kw)}\b", t):
                place = p["id"]
                break
        if place:
            break
    frm = to = None
    after = re.search(r"\b(?:after|since|from|left[^.]*?at)\s+([0-9:. apm]+)", t)
    before = re.search(r"\b(?:before|until|till)\s+([0-9:. apm]+)", t)
    between = re.search(r"\bbetween\s+([0-9:. apm]+)\s+and\s+([0-9:. apm]+)", t)
    at = re.search(r"\bat\s+([0-9:. apm]+)", t)
    if between:
        frm, to = _parse_time(between.group(1), day), _parse_time(between.group(2), day)
    else:
        if after:
            frm = _parse_time(after.group(1), day)
        if before:
            to = _parse_time(before.group(1), day)
        if not frm and not to and at:
            x = _parse_time(at.group(1), day)
            if x:
                frm, to = x - timedelta(minutes=5), x + timedelta(minutes=5)
    if frm and not to:
        to = frm.replace(hour=23, minute=59, second=59)
    if to and not frm:
        frm = to.replace(hour=0, minute=0, second=0)
    return {"subject": subject, "polarity": polarity, "place": place,
            "from": frm.strftime("%Y-%m-%d %H:%M:%S") if frm else None,
            "to": to.strftime("%Y-%m-%d %H:%M:%S") if to else None}


def places_from(chronos: dict) -> list[dict]:
    out = []
    for d in chronos.get("devices", []):
        words = re.findall(r"[a-z]+", d["name"].lower())
        kws = [w for w in words if w not in {"cam", "dav", "mp", "vid", "dvr"} and len(w) > 2]
        out.append({"id": d["file_id"], "label": d["name"], "keywords": kws})
    return out


def _dt(s):
    return datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S") if s else None


def evaluate(claim: dict, chronos: dict) -> dict:
    subj, pol, place = claim.get("subject"), claim.get("polarity"), claim.get("place")
    frm, to = _dt(claim.get("from")), _dt(claim.get("to"))
    if not subj or not frm or not to:
        return {"verdict": "INCOMPLETE", "reason": "Say who, and when (from / to)."}

    def matches(e, use_raw=False):
        if e["kind"] == "person" and subj.startswith("person in") and e.get("color") == subj.split()[-1]:
            pass
        elif e["kind"] == "call" and e.get("number") == subj:
            pass
        else:
            return None
        if place and e.get("file_id") != place:
            return None
        t = _dt(e.get("raw")) if use_raw and e.get("raw") else _dt(e["time"])
        if not t:
            return None
        return t if frm <= t <= to else None

    def covered(use_raw=False):
        if subj.isdigit():
            return True  # call records cover the whole network window
        for c in chronos.get("coverage", []):
            if place and c["file_id"] != place:
                continue
            a, b = _dt(c["from"]), _dt(c["to"])
            if use_raw:
                dev = next((d for d in chronos["devices"] if d["file_id"] == c["file_id"]), None)
                if dev:
                    shift = timedelta(seconds=dev["offset_s"])
                    a, b = a - shift, b - shift
            if a <= to and b >= frm:
                return True
        return False

    def verdict(use_raw=False):
        hits = [(e, matches(e, use_raw)) for e in chronos.get("timeline", [])]
        hits = [(e, t) for e, t in hits if t]
        cov = covered(use_raw)
        if pol == "absent":
            v = "CONTRADICTED" if hits else ("SUPPORTED" if cov else "NOT COVERED")
        else:
            v = "SUPPORTED" if hits else ("CONTRADICTED" if cov else "NOT COVERED")
        return v, hits

    v, hits = verdict()
    raw_v, raw_hits = verdict(use_raw=True)
    ev = [{"time": t.strftime("%H:%M:%S"), "source": e["source"], "text": e["text"], "file_id": e.get("file_id"),
           "t": e.get("t"), "row": e.get("row"), "confidence": e.get("confidence"),
           "raw_time": e.get("raw", "")[11:19] if e.get("raw") else None} for e, t in hits]
    where = next((d["name"] for d in chronos.get("devices", []) if d["file_id"] == place), "any covered place")
    reason = {
        ("absent", "CONTRADICTED"): f"The statement says {subj} was not at {where} between {frm:%H:%M} and {to:%H:%M}, but the evidence shows {subj} there {len(ev)} time(s).",
        ("absent", "SUPPORTED"): f"Sources covering {where} in that window do not show {subj}.",
        ("present", "SUPPORTED"): f"The evidence shows {subj} at {where} in that window.",
        ("present", "CONTRADICTED"): f"Sources covering {where} in that window do not show {subj}.",
    }.get((pol, v), f"No evidence source covers {where} between {frm:%H:%M} and {to:%H:%M}.")
    note = None
    if raw_v != v:
        note = (f"With the devices' own (uncorrected) clocks the result would have been {raw_v}"
                + (f": the camera showed {raw_hits[0][0]['raw'][11:19]} instead of the true {raw_hits[0][1]:%H:%M:%S}" if raw_hits else
                   f": the true sightings at {', '.join(x['time'] for x in ev)} appear at the wrong time on the device clock") + ".")
    return {"verdict": v, "reason": reason, "evidence": ev, "uncorrected_verdict": raw_v, "clock_note": note,
            "rule": "verdict by fixed rules over the clock-corrected timeline; appearance matches are AI suggestions a human must confirm"}
