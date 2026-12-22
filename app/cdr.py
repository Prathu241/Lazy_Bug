"""Call detail record (CDR) / cell tower dump analysis, and its links to the rest of the case.

Deterministic data analysis (no AI guessing):
  - incident window from the video evidence (earliest start to latest end, +/- 30 min)
  - numbers seen on the towers in that window, with first/last seen and call counts
  - contact pairs (who called whom, how often), the strongest pairs first
  - device match: an IMEI in the dump that equals a device serial in the seizure inventory links
    that row to the evidence file seized from that device ("Documented" tier)
  - time consistency: the device's tower activity is compared with its video's recording time
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta


def _dt(s: str | None):
    if not s:
        return None
    for f in ("%Y-%m-%d %H:%M:%S", "%d-%m-%Y %H:%M:%S", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M:%S"):
        try:
            return datetime.strptime(s.strip(), f)
        except ValueError:
            pass
    return None


def digits(s: str | None) -> str:
    return re.sub(r"\D", "", s or "")


def analyse(rows: list[dict], inventory: list[dict], files: list[dict], video_windows: list[tuple]) -> dict:
    """rows: cdr_row records; inventory: inventory_row records; video_windows: [(file_id, start_ist, end_ist)]."""
    calls = []
    for r in rows:
        d = r["data"]
        t = _dt(d.get("start"))
        if t:
            calls.append({**d, "t": t, "row": r["sources"].get("start", {}).get("row"), "record_id": r["id"]})
    if not calls:
        return {"rows": 0}
    if video_windows:
        w0 = min(v[1] for v in video_windows) - timedelta(minutes=30)
        w1 = max(v[2] for v in video_windows) + timedelta(minutes=30)
    else:
        w0, w1 = min(c["t"] for c in calls), max(c["t"] for c in calls)
    in_win = [c for c in calls if w0 <= c["t"] <= w1]

    numbers = defaultdict(lambda: {"calls": 0, "first": None, "last": None, "cells": set(), "imei": set()})
    for c in in_win:
        for num in (c.get("a_party"), c.get("b_party")):
            if not num:
                continue
            n = numbers[num]
            n["calls"] += 1
            n["first"] = min(filter(None, [n["first"], c["t"]]))
            n["last"] = max(filter(None, [n["last"], c["t"]]))
        a = numbers[c["a_party"]] if c.get("a_party") else None
        if a is not None:
            if c.get("cell_id"):
                a["cells"].add(c["cell_id"])
            if c.get("imei"):
                a["imei"].add(c["imei"])
    pairs = Counter(tuple(sorted((c["a_party"], c["b_party"]))) for c in in_win if c.get("a_party") and c.get("b_party"))

    # device match against the seizure inventory
    serials = {}
    for inv in inventory:
        sd = digits(inv["data"].get("device_serial"))
        if len(sd) >= 14:
            serials[sd[:14]] = inv
    fname_to_file = {f["name"]: f for f in files}
    vw = {v[0]: v for v in video_windows}
    device_links = []
    for c in calls:
        im = digits(c.get("imei"))[:14]
        if im and im in serials:
            inv = serials[im]
            f = fname_to_file.get(inv["data"].get("file_name"))
            link = {"imei": c.get("imei"), "number": c.get("a_party"), "time": c["t"].strftime("%Y-%m-%d %H:%M:%S"),
                    "cell": c.get("cell_id"), "tower": c.get("tower"), "inventory_device": inv["data"].get("device"),
                    "file_id": f["id"] if f else None, "file": inv["data"].get("file_name"), "record_id": c["record_id"],
                    "row": c["row"]}
            if f and f["id"] in vw:
                _, s, e = vw[f["id"]]
                gap = 0 if s - timedelta(minutes=5) <= c["t"] <= e + timedelta(minutes=5) else \
                    round(min(abs((c["t"] - s).total_seconds()), abs((c["t"] - e).total_seconds())) / 60)
                link["video_window"] = f"{s:%H:%M:%S}–{e:%H:%M:%S}"
                link["consistent_with_video"] = gap == 0
                link["minutes_from_video"] = gap
            device_links.append(link)

    top = sorted(numbers.items(), key=lambda kv: -kv[1]["calls"])[:12]
    timeline = sorted(({"time": c["t"].strftime("%H:%M:%S"), "a": c.get("a_party"), "b": c.get("b_party"),
                        "type": c.get("type"), "cell": c.get("cell_id"), "duration": c.get("duration"), "row": c["row"]}
                       for c in in_win), key=lambda x: x["time"])
    return {
        "rows": len(calls), "window": [w0.strftime("%Y-%m-%d %H:%M"), w1.strftime("%Y-%m-%d %H:%M")],
        "in_window": len(in_win), "unique_numbers": len(numbers),
        "towers": sorted({(c.get("cell_id"), c.get("tower")) for c in calls if c.get("cell_id")}),
        "top_numbers": [{"number": k, "calls": v["calls"], "first": v["first"].strftime("%H:%M:%S"),
                         "last": v["last"].strftime("%H:%M:%S"), "cells": sorted(v["cells"]), "imei": sorted(v["imei"])}
                        for k, v in top],
        "top_pairs": [{"a": a, "b": b, "calls": n} for (a, b), n in pairs.most_common(8)],
        "device_links": device_links, "timeline": timeline[:60],
    }
