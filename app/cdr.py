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
    window_basis = "video evidence span +/- 30 min" if video_windows else "whole record"
    if video_windows and not in_win:  # the recordings are from another period: analyse the whole record
        w0, w1 = min(c["t"] for c in calls), max(c["t"] for c in calls)
        in_win, window_basis = calls, "whole record (no calls during the video evidence)"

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
    target = subscriber_profile(calls)
    if target:  # one subscriber's CDR: every call involves the target, so rank the other parties
        top = [kv for kv in sorted(numbers.items(), key=lambda kv: -kv[1]["calls"]) if kv[0] != target["number"]][:12]
    return {
        "kind": "subscriber" if target else "tower_dump", "target": target, "window_basis": window_basis,
        "rows": len(calls), "window": [w0.strftime("%Y-%m-%d %H:%M"), w1.strftime("%Y-%m-%d %H:%M")],
        "in_window": len(in_win), "unique_numbers": len(numbers),
        "towers": sorted({(c.get("cell_id"), c.get("tower")) for c in calls if c.get("cell_id")}),
        "top_numbers": [{"number": k, "calls": v["calls"], "first": v["first"].strftime("%H:%M:%S"),
                         "last": v["last"].strftime("%H:%M:%S"), "cells": sorted(v["cells"]), "imei": sorted(v["imei"])}
                        for k, v in top],
        "top_pairs": [{"a": a, "b": b, "calls": n} for (a, b), n in pairs.most_common(8)],
        "device_links": device_links, "timeline": timeline[:60],
    }


def _dur(v) -> int:
    try:
        return int(float(str(v).strip() or 0))
    except ValueError:
        return 0


def subscriber_profile(calls: list[dict]) -> dict | None:
    """A subscriber CDR (one target number, from the operator) rather than a tower dump.
    Deterministic counts only: contacts, handsets (IMEI changes), locations, hours."""
    a = Counter(c.get("a_party") for c in calls if c.get("a_party"))
    if not a:
        return None
    num, n = a.most_common(1)[0]
    if n < 0.9 * len(calls):
        return None
    t0, t1 = min(c["t"] for c in calls), max(c["t"] for c in calls)
    types = Counter((c.get("type") or "?").upper() for c in calls)
    contacts = defaultdict(lambda: {"calls": 0, "secs": 0, "in": 0, "out": 0, "sms": 0, "first": None, "last": None, "night": 0})
    for c in calls:
        b = c.get("b_party")
        if not b:
            continue
        k = contacts[b]
        k["calls"] += 1
        k["secs"] += _dur(c.get("duration"))
        ty = (c.get("type") or "").upper()
        if ty.startswith("SM") or "SMS" in (c.get("service") or "").upper():
            k["sms"] += 1
        elif "IN" in ty:
            k["in"] += 1
        else:
            k["out"] += 1
        k["first"] = min(filter(None, [k["first"], c["t"]]))
        k["last"] = max(filter(None, [k["last"], c["t"]]))
        if c["t"].hour >= 23 or c["t"].hour < 5:
            k["night"] += 1
    fmt = lambda d: d.strftime("%Y-%m-%d %H:%M")
    rank = lambda key: [{"number": b, **{x: v[x] for x in ("calls", "secs", "in", "out", "sms", "night")},
                         "first": fmt(v["first"]), "last": fmt(v["last"])}
                        for b, v in sorted(contacts.items(), key=lambda kv: -kv[1][key])[:10]]
    # handsets: each IMEI with when it was used; a change of handset is a lead worth checking
    imeis = defaultdict(lambda: {"calls": 0, "first": None, "last": None})
    for c in calls:
        im = digits(c.get("imei"))
        if len(im) >= 14:
            v = imeis[im[:14]]
            v["calls"] += 1
            v["first"] = min(filter(None, [v["first"], c["t"]]))
            v["last"] = max(filter(None, [v["last"], c["t"]]))
    handsets = sorted(({"imei": k, "calls": v["calls"], "first": fmt(v["first"]), "last": fmt(v["last"])}
                       for k, v in imeis.items()), key=lambda x: x["first"])
    cells = defaultdict(lambda: {"calls": 0, "lat": None, "lon": None, "first": None, "last": None})
    for c in calls:
        if c.get("cell_id"):
            v = cells[c["cell_id"]]
            v["calls"] += 1
            v["lat"], v["lon"] = v["lat"] or c.get("lat"), v["lon"] or c.get("lon")
            v["first"] = min(filter(None, [v["first"], c["t"]]))
            v["last"] = max(filter(None, [v["last"], c["t"]]))
    top_cells = [{"cell": k, "calls": v["calls"], "lat": v["lat"], "lon": v["lon"], "first": fmt(v["first"]), "last": fmt(v["last"])}
                 for k, v in sorted(cells.items(), key=lambda kv: -kv[1]["calls"])[:8]]
    hours = [0] * 24
    for c in calls:
        hours[c["t"].hour] += 1
    days = sorted({c["t"].date() for c in calls})
    gaps = []
    for d0, d1 in zip(days, days[1:]):
        if (d1 - d0).days > 3:
            gaps.append({"from": d0.isoformat(), "to": d1.isoformat(), "days": (d1 - d0).days - 1})
    # contacts that are not phone numbers are SMS senders (banks, wallets, services, operator)
    senders = Counter(c["b_party"] for c in calls if c.get("b_party") and not re.fullmatch(r"\+?\d{6,}", c["b_party"]))
    for k in senders:
        contacts.pop(k, None)
    # handset + SIM pairs: a new IMEI or a new IMSI is a device change or SIM swap
    pairs = defaultdict(lambda: {"calls": 0, "first": None, "last": None})
    for c in calls:
        k = (digits(c.get("imei"))[:15] or "?", digits(c.get("imsi")) or "?")
        v = pairs[k]
        v["calls"] += 1
        v["first"] = min(filter(None, [v["first"], c["t"]]))
        v["last"] = max(filter(None, [v["last"], c["t"]]))
    devices = sorted(({"imei": k[0], "imsi": k[1], "calls": v["calls"], "first": fmt(v["first"]), "last": fmt(v["last"])}
                      for k, v in pairs.items()), key=lambda x: x["first"])
    changes = []
    prev = None
    for c in sorted(calls, key=lambda c: c["t"]):
        k = (digits(c.get("imei"))[:15], digits(c.get("imsi")))
        if prev and k != prev[0] and all(k) and all(prev[0]):
            what = " and ".join(x for x, a, b in (("handset (IMEI)", k[0], prev[0][0]), ("SIM (IMSI)", k[1], prev[0][1])) if a != b)
            changes.append({"time": c["t"].strftime("%Y-%m-%d %H:%M:%S"), "what": what, "from_imei": prev[0][0], "to_imei": k[0],
                            "from_imsi": prev[0][1], "to_imsi": k[1], "row": c.get("row"), "last_before": prev[1].strftime("%Y-%m-%d %H:%M:%S")})
        prev = (k, c["t"])
    # places: group cell positions to about 1 km and show where the phone was, and when
    places = defaultdict(lambda: {"calls": 0, "first": None, "last": None, "days": set(), "cells": set()})
    for c in calls:
        try:
            la, lo = float(c.get("lat")), float(c.get("lon"))
        except (TypeError, ValueError):
            continue
        v = places[(round(la, 2), round(lo, 2))]
        v["calls"] += 1
        v["days"].add(c["t"].date())
        if c.get("cell_id"):
            v["cells"].add(c["cell_id"])
        v["first"] = min(filter(None, [v["first"], c["t"]]))
        v["last"] = max(filter(None, [v["last"], c["t"]]))
    top_places = [{"lat": k[0], "lon": k[1], "calls": v["calls"], "days": len(v["days"]), "cells": len(v["cells"]),
                   "first": fmt(v["first"]), "last": fmt(v["last"])}
                  for k, v in sorted(places.items(), key=lambda kv: -kv[1]["calls"])[:10]]
    # stays: consecutive days in the same roaming circle, i.e. movement between states
    stays = []
    for c in sorted(calls, key=lambda c: c["t"]):
        r = c.get("roam") or "?"
        if stays and stays[-1]["circle"] == r:
            stays[-1]["to"], stays[-1]["calls"] = c["t"].strftime("%Y-%m-%d %H:%M"), stays[-1]["calls"] + 1
        else:
            stays.append({"circle": r, "from": c["t"].strftime("%Y-%m-%d %H:%M"), "to": c["t"].strftime("%Y-%m-%d %H:%M"), "calls": 1})
    stays = [x for x in stays if x["calls"] >= 3] or stays
    merged = []
    for x in stays:
        if merged and merged[-1]["circle"] == x["circle"]:
            merged[-1]["to"], merged[-1]["calls"] = x["to"], merged[-1]["calls"] + x["calls"]
        else:
            merged.append(dict(x))
    ops = Counter(c.get("operator") for c in calls if c.get("operator") and c.get("b_party") not in senders)
    daily = Counter(c["t"].date().isoformat() for c in calls)
    fwd = Counter(c["fwd"] for c in calls if c.get("fwd"))
    ips = Counter(c["ip"] for c in calls if c.get("ip"))
    zero = sum(1 for c in calls if _dur(c.get("duration")) == 0 and "SM" not in (c.get("type") or "").upper()
               and "SMS" not in (c.get("service") or "").upper())
    extra = {"sms_senders": [{"sender": k, "count": v} for k, v in senders.most_common(15)],
             "devices": devices, "device_changes": changes[:20], "places": top_places, "movement": merged[:30],
             "contact_operators": [{"operator": k, "calls": v} for k, v in ops.most_common(10)],
             "busiest_days": [{"date": k, "calls": v} for k, v in daily.most_common(7)],
             "active_days": len(daily), "forwarded_to": [{"number": k, "calls": v} for k, v in fwd.most_common(10)],
             "vowifi_ips": [{"ip": k, "calls": v} for k, v in ips.most_common(10)], "zero_duration_calls": zero}
    return {**extra, "number": num, "period": [fmt(t0), fmt(t1)], "calls": len(calls), "types": dict(types.most_common()),
            "unique_contacts": len(contacts), "talk_minutes": round(sum(_dur(c.get("duration")) for c in calls) / 60),
            "top_by_calls": rank("calls"), "top_by_duration": rank("secs"),
            "night_contacts": [x for x in rank("night") if x["night"]][:8],
            "handsets": handsets, "top_cells": top_cells, "hours": hours, "silent_gaps": gaps[:10]}


def _km(a, b):
    from math import asin, cos, radians, sin, sqrt
    la1, lo1, la2, lo2 = map(radians, (a[0], a[1], b[0], b[1]))
    h = sin((la2 - la1) / 2) ** 2 + cos(la1) * cos(la2) * sin((lo2 - lo1) / 2) ** 2
    return 6371 * 2 * asin(sqrt(h))


def _ll(c):
    try:
        return float(c.get("lat")), float(c.get("lon"))
    except (TypeError, ValueError):
        return None


def leads(rows: list[dict], profile: dict) -> list[dict]:
    """Investigative leads from one subscriber's CDR. Each: rule, values, rows (CDR rows to cite).
    Counting and distance only; every one is a lead for the officer, never a conclusion."""
    calls = sorted(({**r["data"], "t": _dt(r["data"].get("start")), "row": r["sources"].get("start", {}).get("row")}
                    for r in rows), key=lambda c: (c["t"] is None, c["t"]))
    calls = [c for c in calls if c["t"]]
    num = profile["number"]
    out = []
    is_phone = lambda b: bool(b) and re.fullmatch(r"\+?\d{6,}", b)

    # P2: two records too far apart for the time between them (> 250 km/h over > 100 km)
    moves, last = [], None
    for c in calls:
        p = _ll(c)
        if not p:
            continue
        if last:
            d = _km(last[1], p)
            h = max((c["t"] - last[0]["t"]).total_seconds() / 3600, 1 / 60)
            if d > 100 and d / h > 250:
                moves.append({"from_time": last[0]["t"].strftime("%Y-%m-%d %H:%M:%S"), "to_time": c["t"].strftime("%Y-%m-%d %H:%M:%S"),
                              "km": round(d), "minutes": round(h * 60), "speed": round(d / h),
                              "from_ll": f"{last[1][0]}, {last[1][1]}", "to_ll": f"{p[0]}, {p[1]}", "rows": [last[0]["row"], c["row"]]})
        last = (c, p)
    if moves:
        top = sorted(moves, key=lambda m: -m["speed"])[:5]
        out.append({"rule": "P2", "values": {"number": num, "count": len(moves), "examples": top},
                    "rows": [r for m in top[:3] for r in m["rows"]]})

    # P3: contacts that stop at the handset/SIM change, and new ones that start
    ch = profile.get("device_changes") or []
    if ch:
        cut = datetime.strptime(ch[0]["time"], "%Y-%m-%d %H:%M:%S")
        before, after, first_row = Counter(), Counter(), {}
        for c in calls:
            b = c.get("b_party")
            if is_phone(b):
                (before if c["t"] < cut else after)[b] += 1
                first_row.setdefault((b, c["t"] < cut), c["row"])
        stopped = [{"number": b, "calls": n} for b, n in before.most_common() if n >= 10 and after[b] == 0][:8]
        started = [{"number": b, "calls": n} for b, n in after.most_common() if n >= 10 and before[b] == 0][:8]
        kept = sum(1 for b in before if before[b] >= 10 and after[b] > 0)
        if stopped or started:
            out.append({"rule": "P3", "values": {"number": num, "date": ch[0]["time"], "stopped": stopped, "started": started, "kept": kept},
                        "rows": [first_row.get((x["number"], True)) for x in stopped[:2]] + [first_row.get((x["number"], False)) for x in started[:2]]})

    # P4: regular night contacts (23:00-05:00)
    night = Counter(c["b_party"] for c in calls if is_phone(c.get("b_party")) and (c["t"].hour >= 23 or c["t"].hour < 5))
    heavy = [{"number": b, "night": n} for b, n in night.most_common(6) if n >= 5]
    if heavy:
        rows_ = [next(c["row"] for c in calls if c.get("b_party") == heavy[0]["number"] and (c["t"].hour >= 23 or c["t"].hour < 5))]
        out.append({"rule": "P4", "values": {"number": num, "contacts": heavy}, "rows": rows_})

    # P5: burst contacts: 10+ calls, all within 3 days, then never again
    span = defaultdict(list)
    for c in calls:
        if is_phone(c.get("b_party")):
            span[c["b_party"]].append(c)
    bursts = []
    for b, cs in span.items():
        if len(cs) >= 10 and (cs[-1]["t"] - cs[0]["t"]).days <= 3:
            bursts.append({"number": b, "calls": len(cs), "from": cs[0]["t"].strftime("%Y-%m-%d %H:%M"),
                           "to": cs[-1]["t"].strftime("%Y-%m-%d %H:%M"), "row": cs[0]["row"]})
    if bursts:
        bursts.sort(key=lambda x: -x["calls"])
        out.append({"rule": "P5", "values": {"number": num, "contacts": bursts[:8]}, "rows": [x["row"] for x in bursts[:3]]})

    # P6: long stays away from the usual location (> 100 km, 3+ days)
    pl = profile.get("places") or []
    if len(pl) > 1:
        home, done = (pl[0]["lat"], pl[0]["lon"]), []
        for p in pl[1:]:
            d = _km(home, (p["lat"], p["lon"]))
            if any(_km(q, (p["lat"], p["lon"])) < 25 for q in done):
                continue  # same area as one already reported
            if d > 100 and p["days"] >= 3:
                done.append((p["lat"], p["lon"]))
                row = next((c["row"] for c in calls if _ll(c) and round(_ll(c)[0], 2) == p["lat"] and round(_ll(c)[1], 2) == p["lon"]), None)
                out.append({"rule": "P6", "values": {"number": num, "home": f"{home[0]}, {home[1]}", "place": f"{p['lat']}, {p['lon']}",
                                                     "km": round(d), "days": p["days"], "calls": p["calls"], "first": p["first"], "last": p["last"]},
                            "rows": [row]})
                if sum(1 for o in out if o["rule"] == "P6") >= 3:
                    break

    # P7: silences of more than 3 days inside the record
    for g in profile.get("silent_gaps", [])[:3]:
        out.append({"rule": "P7", "values": {"number": num, **g}, "rows": []})
    return out
