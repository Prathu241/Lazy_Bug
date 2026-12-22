"""Chronos: one provable timeline from many wrong clocks.

Every device keeps its own clock and most are wrong (DVRs drift, cameras show UTC, nobody resets
them after a power cut).  Chronos finds moments that several devices recorded at the same instant
("anchors"), turns each into an equation between two device clocks, and solves all the clock
errors together by weighted least squares.  Each correction comes with its uncertainty and the
anchors that support it; an anchor that does not fit the others is flagged (possible edit).

Anchors
  flash     a full-frame light change (power flicker, headlights) seen by several cameras   ~0.1 s
  audio     the same sound in two recordings, found by cross-correlating the waveforms      ~0.01 s
  network   phone metadata / call records carry operator network time (the reference)       ~1 s
Checks (validate the solution, not used to solve it)
  transit   the same person (re-identified by appearance) must move camera to camera in a
            plausible order and time
  speech    a time spoken in a recording ("it is around eight fifty eight") must agree
"""
from __future__ import annotations

import re
import subprocess
from datetime import datetime, timedelta

import cv2
import numpy as np

from . import media

# ---------------------------------------------------------------- device clocks

def _clock_value(path: str, t: float):
    c = media.burned_clock(path, at=t)
    return datetime.fromisoformat(c["value"]) if c else None


def device_clock(f: dict) -> dict | None:
    """Displayed time at video t=0, from the burned-in clock (sub-second via the tick) or metadata."""
    path, m = f["work_path"], f["media"]
    v0 = _clock_value(path, 0.05)
    if v0:
        # find when the seconds digit changes (~0.1 s precision) by halving the 1 s window: ~4 OCR reads, not 12
        tick = None
        lo, hi = 0.05, 1.05
        v_hi = _clock_value(path, hi)
        if v_hi and v_hi > v0:
            while hi - lo > 0.1:
                mid = (lo + hi) / 2
                v = _clock_value(path, mid)
                if v and v > v0:
                    hi = mid
                else:
                    lo = mid
            tick = hi - 0.05
        base = v0 + timedelta(seconds=1) - timedelta(seconds=tick) if tick else v0
        return {"source": "burned-in clock (OCR)", "base": base, "sigma": 0.15 if tick else 0.8,
                "network_synced": False}
    ct = media.creation_ist(m)
    if ct:
        phone = "android" in (m.get("comment") or "").lower() or "iphone" in (m.get("comment") or "").lower() \
            or f["name"].upper().startswith("VID_")
        return {"source": "file metadata (creation time)", "base": ct, "sigma": 1.0, "network_synced": phone}
    return None


# ---------------------------------------------------------------- anchors

def flash_times(path: str) -> list[float]:
    p = subprocess.run(["ffmpeg", "-v", "error", "-i", path, "-vf", "scale=64:36,format=gray", "-f", "rawvideo", "-"],
                       capture_output=True, timeout=600)
    meta = media.ffprobe(path)
    num, den = (meta.get("fps") or "10/1").split("/")
    fps = float(num) / float(den or 1)
    raw = np.frombuffer(p.stdout, np.uint8)
    n = raw.size // (64 * 36)
    if n < 5:
        return []
    mean = raw[: n * 64 * 36].reshape(n, -1).mean(1)
    med = np.median(mean)
    hot = np.where(mean - med > 40)[0]
    out, grp = [], []
    for i in hot:
        if grp and i - grp[-1] > 1:
            out.append(float(np.mean(grp)) / fps)
            grp = []
        grp.append(i)
    if grp:
        out.append(float(np.mean(grp)) / fps)
    return out


def _audio(path: str, sr: int = 8000) -> np.ndarray:
    p = subprocess.run(["ffmpeg", "-v", "error", "-i", path, "-vn", "-ac", "1", "-ar", str(sr), "-f", "f32le", "-"],
                       capture_output=True, timeout=600)
    return np.frombuffer(p.stdout, np.float32).astype(np.float64)


def audio_lag(a: np.ndarray, b: np.ndarray, sr: int = 8000):
    """Lag (s) such that a sound at time x in b is at time x + lag in a; with peak-to-sidelobe ratio."""
    if len(a) < sr or len(b) < sr:
        return None
    a, b = a - a.mean(), b - b.mean()
    # transient emphasis: first difference whitens steady noise and speech
    a, b = np.diff(a), np.diff(b)
    n = 1 << int(np.ceil(np.log2(len(a) + len(b))))
    c = np.fft.irfft(np.fft.rfft(a, n) * np.conj(np.fft.rfft(b, n)), n)
    c = np.concatenate([c[-(len(b) - 1):], c[:len(a)]])
    k = int(np.argmax(np.abs(c)))
    lag = (k - (len(b) - 1)) / sr
    env = np.abs(c)
    side = np.delete(env, range(max(0, k - sr // 20), min(len(env), k + sr // 20)))
    psr = float((env[k] - side.mean()) / (side.std() + 1e-12))
    return lag, psr


# ---------------------------------------------------------------- people (appearance re-identification)

COLOR_NAMES = [(0, "red"), (15, "orange"), (30, "yellow"), (75, "green"), (95, "cyan"), (125, "blue"), (150, "purple"), (180, "red")]


def _color_name(hsv_mean) -> str:
    h, s, v = hsv_mean
    if s < 70:
        return "white" if v > 180 else ("black" if v < 60 else "grey")
    best = min(COLOR_NAMES, key=lambda c: min(abs(h - c[0]), 180 - abs(h - c[0])))
    return best[1]


def person_tracks(path: str, flashes: list[float]) -> list[dict]:
    fps = 5
    meta = media.ffprobe(path)
    W, H = 320, int((meta.get("height") or 360) * 320 / (meta.get("width") or 640)) // 2 * 2
    p = subprocess.run(["ffmpeg", "-v", "error", "-i", path, "-vf", f"fps={fps},scale={W}:{H}", "-pix_fmt", "bgr24",
                        "-f", "rawvideo", "-"], capture_output=True, timeout=900)
    raw = np.frombuffer(p.stdout, np.uint8)
    n = raw.size // (W * H * 3)
    frames = raw[: n * W * H * 3].reshape(n, H, W, 3)
    mog = cv2.createBackgroundSubtractorMOG2(history=25, varThreshold=30, detectShadows=False)
    k = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
    dets = []
    for i, fr in enumerate(frames):
        t = i / fps
        mask = mog.apply(fr)
        if i < 4 or any(abs(t - f) < 0.5 for f in flashes):
            continue
        mask[: int(H * 0.13)] = 0
        mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN, k)
        cnts, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        for c in cnts:
            x, y, w, h = cv2.boundingRect(c)
            if w * h < W * H * 0.008 or w * h > W * H * 0.4 or h < w:
                continue
            m = np.zeros(mask.shape, np.uint8)
            cv2.drawContours(m, [c], -1, 255, -1)
            m &= mask
            hsv = cv2.cvtColor(fr, cv2.COLOR_BGR2HSV)
            sel = hsv[m > 0]
            if len(sel) < 30:
                continue
            hue = sel[:, 0].astype(float)
            ang = np.angle(np.mean(np.exp(1j * hue * np.pi / 90))) * 90 / np.pi % 180  # circular mean of hue
            dets.append({"t": t, "x": x + w / 2, "color": _color_name((ang, sel[:, 1].mean(), sel[:, 2].mean())),
                         "box": [x * 2, y * 2, (x + w) * 2, (y + h) * 2]})
    tracks = []
    for d in sorted(dets, key=lambda d: d["t"]):
        tr = next((t for t in tracks if t["color"] == d["color"] and d["t"] - t["end"] <= 2.0), None)
        if tr:
            tr["end"], tr["xs"] = d["t"], tr["xs"] + [d["x"]]
        else:
            tracks.append({"color": d["color"], "start": d["t"], "end": d["t"], "xs": [d["x"]]})
    out = []
    for tr in tracks:
        if tr["end"] - tr["start"] < 1.0:
            continue
        xs = tr.pop("xs")
        tr["direction"] = ("left → right" if xs[-1] > xs[0] else "right → left") if abs(xs[-1] - xs[0]) > W * 0.15 else "stationary"
        tr["end"] = round(tr["end"] + 1 / fps, 1)
        tr["start"] = round(tr["start"], 1)
        out.append(tr)
    return out


# ---------------------------------------------------------------- spoken times

NUM = {w: i for i, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen "
                                   "fifteen sixteen seventeen eighteen nineteen".split())}
NUM.update({"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50})


def spoken_times(text: str) -> list[tuple[int, int, str]]:
    out = []
    for m in re.finditer(r"\b(\d{1,2})[:.](\d{2})\b", text):
        out.append((int(m.group(1)), int(m.group(2)), m.group(0)))
    for m in re.finditer(r"\b(?:around|about|at|is|was)\s+(\d{1,2})(\d{2})\b", text, re.I):
        h, mi = int(m.group(1)), int(m.group(2))
        if h <= 23 and mi < 60:
            out.append((h, mi, m.group(0)))
    words = re.findall(r"[a-z]+", text.lower())
    for i, w in enumerate(words):
        if w in NUM and NUM[w] <= 12 and i + 1 < len(words) and words[i + 1] in NUM and NUM[words[i + 1]] >= 20:
            mm = NUM[words[i + 1]] + (NUM[words[i + 2]] if i + 2 < len(words) and words[i + 2] in NUM and NUM[words[i + 2]] < 10 else 0)
            out.append((NUM[w], mm, " ".join(words[i:i + 3])))
    return out


# ---------------------------------------------------------------- solver

def solve(devices: list[str], equations: list[dict], priors: list[dict]) -> dict:
    """equations: {i, j, value, sigma} meaning o_i - o_j = value; priors: {i, value, sigma} meaning o_i = value."""
    idx = {d: k for k, d in enumerate(devices)}
    rows, b, w = [], [], []
    for e in equations:
        r = np.zeros(len(devices)); r[idx[e["i"]]] = 1; r[idx[e["j"]]] = -1
        rows.append(r); b.append(e["value"]); w.append(1 / e["sigma"] ** 2)
    for p in priors:
        r = np.zeros(len(devices)); r[idx[p["i"]]] = 1
        rows.append(r); b.append(p["value"]); w.append(1 / p["sigma"] ** 2)
    if not rows:
        return {}
    A, B, Wt = np.array(rows), np.array(b), np.diag(w)
    # devices not connected to a reference stay unresolved
    connected = set(p["i"] for p in priors)
    changed = True
    while changed:
        changed = False
        for e in equations:
            if (e["i"] in connected) != (e["j"] in connected):
                connected |= {e["i"], e["j"]}
                changed = True
    N = A.T @ Wt @ A + np.eye(len(devices)) * 1e-9
    x = np.linalg.solve(N, A.T @ Wt @ B)
    cov = np.linalg.inv(N)
    res = (A @ x - B) * np.sqrt(np.array(w))
    k = 0
    for e in equations + priors:
        e["residual_sigma"] = round(float(abs(res[k])), 2)
        e["fits"] = bool(abs(res[k]) <= 3.0)
        k += 1
    return {d: {"offset": float(x[idx[d]]), "sigma": float(np.sqrt(cov[idx[d], idx[d]])), "resolved": d in connected}
            for d in devices}


def fmt_offset(s: float) -> str:
    sign = "+" if s >= 0 else "−"
    s = abs(s)
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return f"{sign}{int(h)} h {int(m):02d} min {sec:04.1f} s" if h else f"{sign}{int(m)} min {sec:04.1f} s" if m else f"{sign}{sec:.1f} s"


# ---------------------------------------------------------------- main entry

def run(files: list[dict], records: list[dict], transcripts: dict) -> dict:
    vids = [f for f in files if f["media"].get("video_codec") or f["media"].get("audio")]
    clocks, flashes, tracks, audios = {}, {}, {}, {}
    def per_file(f):  # independent per device: ffmpeg decodes and OCR run in parallel
        c = device_clock(f)
        fl = tr = au = None
        if f["media"].get("video_codec"):
            fl = flash_times(f["work_path"])
            tr = person_tracks(f["work_path"], fl)
        if f["media"].get("audio"):
            au = _audio(f["work_path"])
        return f["id"], c, fl, tr, au

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=min(6, max(1, len(vids)))) as ex:
        for fid, c, fl, tr, au in ex.map(per_file, vids):
            if c:
                clocks[fid] = c
            if fl is not None:
                flashes[fid], tracks[fid] = fl, tr
            if au is not None:
                audios[fid] = au
    names = {f["id"]: f["name"] for f in vids}
    dur = {f["id"]: f["media"].get("duration") or 0 for f in vids}
    devs = [d for d in clocks]
    anchors, equations = [], []
    # flash anchors: match flashes across cameras whose displayed windows could overlap after correction
    fl_ids = [d for d in devs if flashes.get(d)]
    for a_i in range(len(fl_ids)):
        for b_i in range(a_i + 1, len(fl_ids)):
            a, b = fl_ids[a_i], fl_ids[b_i]
            if len(flashes[a]) == 1 and len(flashes[b]) == 1:
                ta, tb = flashes[a][0], flashes[b][0]
                val = ((clocks[b]["base"] - clocks[a]["base"]).total_seconds() + tb - ta)
                e = {"type": "flash", "i": a, "j": b, "value": val, "sigma": 0.2,
                     "detail": f"light flash at {ta:.1f} s in {names[a]} and {tb:.1f} s in {names[b]}",
                     "refs": [{"file_id": a, "t": round(ta, 1)}, {"file_id": b, "t": round(tb, 1)}]}
                equations.append(e)
    au_ids = [d for d in devs if d in audios]
    for a_i in range(len(au_ids)):
        for b_i in range(a_i + 1, len(au_ids)):
            a, b = au_ids[a_i], au_ids[b_i]
            r = audio_lag(audios[a], audios[b])
            if r and r[1] > 12:
                lag, psr = r
                # sound at tb in b is at tb+lag in a
                val = (clocks[b]["base"] - clocks[a]["base"]).total_seconds() - lag
                equations.append({"type": "audio", "i": a, "j": b, "value": val, "sigma": 0.05,
                                  "detail": f"same sound: {names[b]} at t is {names[a]} at t{lag:+.2f} s (match strength {psr:.0f})",
                                  "refs": [{"file_id": a}, {"file_id": b}], "strength": round(psr, 1)})
    priors = [{"type": "network", "i": d, "value": 0.0, "sigma": clocks[d]["sigma"],
               "detail": f"{names[d]}: phone creation time is set from the operator network (reference clock)"}
              for d in devs if clocks[d]["network_synced"]]
    sol = solve(devs, equations, priors)

    def true_time(d, t):
        return clocks[d]["base"] + timedelta(seconds=t + sol[d]["offset"]) if sol.get(d, {}).get("resolved") else None

    devices = []
    for d in devs:
        s = sol.get(d, {"offset": 0, "sigma": 0, "resolved": False})
        sup = [e for e in equations if d in (e["i"], e["j"])] + [p for p in priors if p["i"] == d]
        devices.append({
            "file_id": d, "name": names[d], "clock_source": clocks[d]["source"],
            "shows_at_start": clocks[d]["base"].strftime("%Y-%m-%d %H:%M:%S.%f")[:-5],
            "true_at_start": (clocks[d]["base"] + timedelta(seconds=s["offset"])).strftime("%Y-%m-%d %H:%M:%S.%f")[:-5] if s["resolved"] else None,
            "offset_s": round(s["offset"], 2), "offset_text": "unknown" if not s["resolved"] else (fmt_offset(abs(s["offset"]))[1:] + (" slow" if s["offset"] > 0 else " fast")) if abs(s["offset"]) > 0.5 else "on time",
            "sigma_s": round(s["sigma"], 2), "resolved": s["resolved"], "anchors": len(sup),
            "status": ("reference (network time)" if clocks[d]["network_synced"] else
                       "correct" if s["resolved"] and abs(s["offset"]) <= max(1.0, 3 * s["sigma"]) else
                       "corrected" if s["resolved"] else "cannot be corrected: no shared anchor"),
        })

    # unified timeline
    tl = []
    for d, trs in tracks.items():
        for k, tr in enumerate(trs):
            t0, t1 = true_time(d, tr["start"]), true_time(d, tr["end"])
            raw0 = clocks[d]["base"] + timedelta(seconds=tr["start"]) if d in clocks else None
            tl.append({"time": t0, "end": t1, "raw": raw0, "source": names[d], "file_id": d, "kind": "person",
                       "subject": f"person in {tr['color']}", "color": tr["color"],
                       "text": f"Person in {tr['color']} seen ({tr['direction']})", "t": tr["start"], "t_end": tr["end"],
                       "confidence": "AI (motion + appearance) · needs human confirmation"})
    seen_flash = set()
    for e in equations:
        if e["type"] == "flash":
            tt = true_time(e["i"], e["refs"][0]["t"])
            if not tt or round(tt.timestamp()) in seen_flash:
                continue
            seen_flash.add(round(tt.timestamp()))
            tl.append({"time": tt, "source": "multiple cameras", "kind": "anchor", "text": "Light flash seen by cameras (anchor)",
                       "file_id": e["i"], "t": e["refs"][0]["t"], "confidence": "measured"})
    for fid, tr in transcripts.items():
        if fid not in clocks:
            continue
        for sg in tr.get("segments", []):
            tl.append({"time": true_time(fid, sg["start"]), "source": names.get(fid, fid), "file_id": fid, "kind": "speech",
                       "text": f"“{sg['text']}”", "t": sg["start"], "confidence": f"speech-to-text {round(sg['conf'] * 100)}%"})
    for r in records:
        if r["kind"] != "cdr_row":
            continue
        d = r["data"]
        try:
            t = datetime.strptime(d.get("start") or "", "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        tl.append({"time": t, "end": t + timedelta(seconds=int(d.get("duration") or 0)), "source": "call records (network time)",
                   "kind": "call", "subject": d.get("a_party"), "number": d.get("a_party"),
                   "text": f"{d.get('a_party')} calls {d.get('b_party')} ({d.get('duration')} s) via {d.get('tower')}",
                   "tower": d.get("tower"), "row": r["sources"].get("start", {}).get("row"), "confidence": "operator record"})
    known = [x for x in tl if x["time"]]
    if known:
        lo = min(x["time"] for x in known if x["kind"] != "call") if any(x["kind"] != "call" for x in known) else None
        hi = max((x.get("end") or x["time"]) for x in known if x["kind"] != "call") if lo else None
        if lo:
            known = [x for x in known if x["kind"] != "call" or lo - timedelta(minutes=10) <= x["time"] <= hi + timedelta(minutes=5)]
    known.sort(key=lambda x: x["time"])

    # checks: person transits between cameras, spoken times
    checks = []
    people = [x for x in known if x["kind"] == "person"]
    for c in sorted({p["color"] for p in people}):
        seq = [p for p in people if p["color"] == c]
        for a, b in zip(seq, seq[1:]):
            if a["file_id"] == b["file_id"]:
                continue
            gap = (b["time"] - a["end"]).total_seconds()
            overlap = b["time"] <= a["end"] and b["time"] >= a["time"]
            ok = overlap or -2 <= gap <= 300
            checks.append({"type": "transit", "ok": ok, "text": f"Person in {c}: {a['source']} → {b['source']}, " + (
                "seen by both at the same time after correction (overlapping views)" if overlap else
                f"{gap:.0f} s later after correction" + ("" if ok else " (implausible)"))})
            ra = a.get("raw")
            rb = b.get("raw")
            if ra and rb:
                raw_gap = (rb - ra).total_seconds()
                if not (-60 <= raw_gap <= 600):
                    checks[-1]["text"] += f"; with the devices' own clocks this would be {raw_gap / 60:+.0f} min (impossible)"
    for fid, tr in transcripts.items():
        if fid not in clocks or not sol.get(fid, {}).get("resolved"):
            continue
        for sg in tr.get("segments", []):
            for hh, mm, said in spoken_times(sg["text"]):
                tt = true_time(fid, sg["start"])
                cands = [tt.replace(hour=(hh % 12) + h12, minute=mm, second=0, microsecond=0) for h12 in (0, 12)]
                diff = min(abs((c - tt).total_seconds()) for c in cands)
                checks.append({"type": "speech", "ok": diff <= 120,
                               "text": f"Witness says “{said}”; recording time after correction is {tt:%H:%M:%S} "
                                       f"({'agrees' if diff <= 120 else 'disagrees'}, {diff / 60:.1f} min)"})
    for e in equations + priors:
        if not e.get("fits", True):
            checks.append({"type": "anchor_conflict", "ok": False,
                           "text": f"Anchor does not fit the other evidence ({e['residual_sigma']}σ): {e['detail']}. Possible edit or wrong match."})

    coverage = []
    for d in devs:
        if sol.get(d, {}).get("resolved") and d in dur:
            coverage.append({"file_id": d, "name": names[d], "from": true_time(d, 0), "to": true_time(d, dur[d])})

    def ser(x):
        return {k: (v.strftime("%Y-%m-%d %H:%M:%S.%f")[:-5] if isinstance(v, datetime) else v) for k, v in x.items()}

    return {"devices": devices, "anchors": [ser({k: v for k, v in e.items()}) for e in equations + priors],
            "timeline": [ser(x) for x in known], "checks": checks, "coverage": [ser(c) for c in coverage],
            "method": "weighted least squares over clock-offset equations; network time as reference"}
