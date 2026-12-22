"""Custody timeline: rebuild the life of each exhibit from all records and flag impossible orderings.

Stages, in the order they must happen:
  0 captured  →  1 extracted  →  2 hashed by lab / converted  →  3 certified  →  4 received by TraceSure  →  5 sealed

A later stage dated before an earlier one is impossible. Dates written without a time are compared
by day only, so "15-11-2026" vs "15-11-2026 11:20" is never a false alarm.
"""
from __future__ import annotations

from datetime import datetime

from . import media
from .extract import norm, parse_date

STAGES = ["captured", "extracted", "hashed", "converted", "certified", "received", "sealed"]
RANK = {"captured": 0, "extracted": 1, "hashed": 2, "converted": 2, "certified": 3, "received": 4, "sealed": 5}
LABEL = {"captured": "Recorded", "extracted": "Extracted", "hashed": "Hashed by lab", "converted": "Converted",
         "certified": "§63 certified", "received": "Received by TraceSure", "sealed": "Sealed"}


def _when(s) -> tuple[datetime, bool] | None:
    """(datetime, has_time) or None."""
    if isinstance(s, datetime):
        return s, True
    d = parse_date(s)
    if not d:
        return None
    has_time = bool(s and ":" in str(s))
    return d, has_time


def _ev(stage, value, source, ref=None, note=None):
    w = _when(value)
    if not w:
        return None
    return {"stage": stage, "label": LABEL[stage], "at": w[0].isoformat(sep=" ", timespec="seconds" if w[1] else "seconds")
            if w[1] else w[0].strftime("%Y-%m-%d"), "has_time": w[1], "source": source, "ref": ref, "note": note,
            "_dt": w[0]}


def _before(a, b) -> bool:
    """True if event b is impossibly earlier than event a."""
    if a["has_time"] and b["has_time"]:
        return b["_dt"] < a["_dt"]
    return b["_dt"].date() < a["_dt"].date()


def build(files: list[dict], records: list[dict], links: list[dict], case_events: list[dict] | None = None,
          now: datetime | None = None) -> list[dict]:
    """Return one timeline per media file: events in order plus violations."""
    now = now or datetime.now()
    by_name = {norm(f["name"]): f for f in files}
    fname = lambda n: by_name.get(norm(n or ""))
    parent = {}
    for l in links:
        if l["a_type"] == "file" and l["b_type"] == "file" and l.get("status") != "rejected":
            parent[l["b_id"]] = l["a_id"]
    fid = {f["id"]: f for f in files}
    cert_for = {}
    for l in links:
        if l["rule"] == "CERT-NAME":
            cert_for[l["b_id"]] = l["a_id"]
    recs = {r["id"]: r for r in records}

    out = []
    for f in files:
        if f.get("kind") != "media":
            continue
        evs = []
        src = fid.get(parent.get(f["id"])) or f  # recording time comes from the original
        meta = media.creation_ist(src.get("media"))
        inv = next((r for r in records if r["kind"] == "inventory_row" and fname(r["data"].get("file_name")) is src), None)
        if meta:
            evs.append(_ev("captured", meta, f"metadata of {src['name']} (IST)"))
        elif inv and inv["data"].get("capture_time"):
            evs.append(_ev("captured", inv["data"]["capture_time"], "seizure inventory",
                           {"record_id": inv["id"], "field": "capture_time"},
                           None if inv["data"].get("capture_tz_label") else "timezone not stated"))
        cert = recs.get(cert_for.get(f["id"]))
        if cert and cert["data"].get("extraction_date"):
            evs.append(_ev("extracted", cert["data"]["extraction_date"], "§63 certificate, Part A",
                           {"record_id": cert["id"], "field": "extraction_date"}))
        for r in records:
            if r["kind"] == "hash_row" and fname(r["data"].get("file_name")) is f and r["data"].get("date"):
                evs.append(_ev("hashed", r["data"]["date"], "lab hash report", {"record_id": r["id"], "field": "date"}))
            if r["kind"] == "transform_row" and fname(r["data"].get("output_file")) is f and r["data"].get("when"):
                evs.append(_ev("converted", r["data"]["when"], f"conversion log (from {r['data'].get('source_file')})",
                               {"record_id": r["id"], "field": "when"}))
        if f["id"] in parent and not any(e and e["stage"] == "converted" for e in evs):
            evs.append({"stage": "converted", "label": LABEL["converted"], "at": None, "has_time": False,
                        "source": "no conversion record", "ref": None, "note": "undocumented", "_dt": None})
        if cert and cert["data"].get("cert_date"):
            evs.append(_ev("certified", cert["data"]["cert_date"], "§63 certificate", {"record_id": cert["id"], "field": "cert_date"}))
        for ce in case_events or []:
            evs.append(_ev(ce["stage"], ce["at"], ce["source"]))
        evs = [e for e in evs if e]

        violations = []
        dated = [e for e in evs if e["_dt"]]
        for a in dated:
            for b in dated:
                if RANK[b["stage"]] > RANK[a["stage"]] and _before(a, b):
                    violations.append({"later": b["stage"], "earlier": a["stage"],
                                       "text": f"{b['label']} ({b['at']}) is dated before {a['label']} ({a['at']})",
                                       "ref_later": b.get("ref"), "ref_earlier": a.get("ref"),
                                       "source_later": b["source"], "source_earlier": a["source"]})
        for e in dated:
            if e["stage"] not in ("received", "sealed") and e["_dt"] > now:
                violations.append({"later": e["stage"], "earlier": None, "text": f"{e['label']} is dated in the future ({e['at']})",
                                   "ref_later": e.get("ref"), "ref_earlier": None, "source_later": e["source"], "source_earlier": None})
        evs.sort(key=lambda e: (e["_dt"] or datetime.max, RANK[e["stage"]]))
        for e in evs:
            e.pop("_dt", None)
        out.append({"file_id": f["id"], "name": f["name"], "exhibit": (f.get("media") or {}).get("exhibit") or f.get("exhibit"),
                    "role": f.get("role"), "events": evs, "violations": violations})
    return out
