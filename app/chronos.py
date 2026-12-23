"""Chronos: one provable timeline from many wrong clocks.

Every device keeps its own clock and most are wrong (DVRs drift, cameras show UTC, nobody resets
them after a power cut).  Chronos finds moments that several devices recorded at the same instant
("anchors"), turns each into an equation between two device clocks, and solves all the clock
errors together by weighted least squares.  Each correction comes with its uncertainty and the
anchors that support it; an anchor that does not fit the others is flagged (possible edit).

Anchors
  flash     a full-frame light change (power flicker, headlights) seen by several cameras   ~0.1 s
  audio     the same sound in two recordings, found by cross-correlating the waveforms      ~0.01 s
  reference a time an officer has confirmed: a bank record, a call record, the DVR clock photographed
            at seizure, or a phone clock checked against network time                      as stated

Modes (chosen from what the evidence allows; Chronos says which and what it cannot establish)
  single    one recording, no reference: only its internal consistency can be tested
  relative  several recordings, no confirmed reference: their clocks are aligned to each other
            (times are on one recording's clock, not verified real time)
  absolute  at least one confirmed reference: real (IST) time for every recording linked to it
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

from . import db, media

with db.conn() as _c:
    _c.execute("create table if not exists time_anchors(id text primary key, case_id text, created text, data text)")


def references(case_id: str) -> list[dict]:
    """Time references entered or confirmed by officers for this case (kept across re-analysis)."""
    return [{**r["data"], "id": r["id"], "created": r["created"]}
            for r in db.select("time_anchors", "case_id=?", (case_id,), "created")]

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
                "phone_metadata": False}
    ct = media.creation_ist(m)
    if ct:
        phone = "android" in (m.get("comment") or "").lower() or "iphone" in (m.get("comment") or "").lower() \
            or f["name"].upper().startswith("VID_")
        # a phone usually sets this from the operator network, but nothing in the file proves it: only a candidate
        # reference until an officer confirms it (a renamed file or a phone with a manual clock looks the same)
        return {"source": "file metadata (creation time)" + (" · phone, unverified" if phone else ""), "base": ct,
                "sigma": 1.0, "phone_metadata": phone}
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


def blame(devices: list[str], equations: list[dict], priors: list[dict]) -> list[str]:
    """Which recording is the odd one out?

    A least-squares fit spreads one bad anchor over the whole solution, so after an
    edit nearly every anchor looks wrong.  To point at a file rather than shrug, refit
    the system with each device left out in turn: the device whose removal makes every
    remaining anchor agree is the one the evidence disagrees with.

    A refit only counts if the anchors that remain still over-determine the clocks
    (more independent equations than unknowns).  Dropping a device until nothing is
    left to contradict proves nothing, and is skipped.
    """
    if all(e.get("fits", True) for e in equations + priors):
        return []
    out = []
    for d in devices:
        eqs = [dict(e) for e in equations if d not in (e["i"], e["j"])]
        prs = [dict(p) for p in priors if p["i"] != d]
        devs = [x for x in devices if x != d]
        if len(devs) < 2 or not eqs:
            continue
        if not prs:  # no reference left: fix one clock (relative comparison is still a valid test)
            prs = [{"type": "gauge", "i": devs[0], "value": 0.0, "sigma": 0.001}]
        A = np.array([[1 if x == e["i"] else -1 if x == e["j"] else 0 for x in devs] for e in eqs]
                     + [[1 if x == p["i"] else 0 for x in devs] for p in prs], float)
        if A.shape[0] <= np.linalg.matrix_rank(A):
            continue                      # nothing redundant left: the refit cannot disagree
        solve(devs, eqs, prs)             # operates on copies; the real anchors are untouched
        if all(e.get("fits", True) for e in eqs + prs):
            out.append(d)
    return out


def fmt_offset(s: float) -> str:
    sign = "+" if s >= 0 else "−"
    s = abs(s)
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return f"{sign}{int(h)} h {int(m):02d} min {sec:04.1f} s" if h else f"{sign}{int(m)} min {sec:04.1f} s" if m else f"{sign}{sec:.1f} s"


# ---------------------------------------------------------------- flash matching

def match_flashes(fa: list[float], fb: list[float], base_diff: float, tol: float = 0.3):
    """Pair the flashes of two cameras by their pattern, not one at a time.

    Every pairing (flash i in a, flash j in b) proposes an offset.  The offset backed by the most
    flashes wins.  One flash each is accepted but marked uncorroborated; with several flashes the
    pattern must be backed by at least two of them and beat every other pattern, or nothing is used.
    Returns (value, n_matched, corroborated, pairs) or None.
    """
    cands = [(base_diff + tb - ta, ta, tb) for ta in fa for tb in fb]
    if not cands:
        return None
    if len(fa) == 1 and len(fb) == 1:
        v, ta, tb = cands[0]
        return v, 1, False, [(ta, tb)]
    best = []
    for v, _, _ in cands:
        sup = [(ta, tb) for w, ta, tb in cands if abs(w - v) < tol]
        sup = list({ta: (ta, tb) for ta, tb in sup}.values())          # one partner per flash
        best.append((len(sup), v, sup))
    best.sort(key=lambda x: -x[0])
    n, v, sup = best[0]
    rival = next((b for b in best[1:] if abs(b[1] - v) >= 2 * tol), None)
    if n < 2 or (rival and rival[0] >= n):
        return None
    v = float(np.mean([base_diff + tb - ta for ta, tb in sup]))
    return v, n, True, sup


# ---------------------------------------------------------------- measurement (slow: decodes media)

def measure(files: list[dict], integrity: dict | None = None) -> dict:
    """Everything Chronos reads from the media. Stored with the result so references can be added
    and the clocks re-solved later without decoding the recordings again."""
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
    devs = list(clocks)
    equations, notes = [], []
    fl_ids = [d for d in devs if flashes.get(d)]
    for a_i in range(len(fl_ids)):
        for b_i in range(a_i + 1, len(fl_ids)):
            a, b = fl_ids[a_i], fl_ids[b_i]
            m = match_flashes(flashes[a], flashes[b], (clocks[b]["base"] - clocks[a]["base"]).total_seconds())
            if not m:
                notes.append(f"{names[a]} and {names[b]} both show light flashes, but no single pattern of flashes "
                             f"matches between them; the flashes were not used as an anchor.")
                continue
            val, n, corr, pairs = m
            ta, tb = pairs[0]
            detail = (f"{n} light flashes match the same pattern in {names[a]} and {names[b]} (first at {ta:.1f} s / {tb:.1f} s)"
                      if corr else f"one light flash at {ta:.1f} s in {names[a]} and {tb:.1f} s in {names[b]}: "
                                   f"single event, not corroborated by a second flash")
            equations.append({"type": "flash", "i": a, "j": b, "value": val, "sigma": 0.2, "detail": detail,
                              "corroborated": corr, "matched": n,
                              "refs": [{"file_id": a, "t": round(ta, 1)}, {"file_id": b, "t": round(tb, 1)}]})
    au_ids = [d for d in devs if d in audios]
    for a_i in range(len(au_ids)):
        for b_i in range(a_i + 1, len(au_ids)):
            a, b = au_ids[a_i], au_ids[b_i]
            r = audio_lag(audios[a], audios[b])
            if r and r[1] > 12:
                lag, psr = r
                val = (clocks[b]["base"] - clocks[a]["base"]).total_seconds() - lag
                equations.append({"type": "audio", "i": a, "j": b, "value": val, "sigma": 0.05, "corroborated": True,
                                  "detail": f"same sound: {names[b]} at t is {names[a]} at t{lag:+.2f} s (match strength {psr:.0f})",
                                  "refs": [{"file_id": a}, {"file_id": b}], "strength": round(psr, 1)})
    return {"names": names, "dur": {f["id"]: f["media"].get("duration") or 0 for f in vids},
            "clocks": {d: {**c, "base": c["base"].isoformat()} for d, c in clocks.items()},
            "no_clock": [names[f["id"]] for f in vids if f["id"] not in clocks],
            "equations": equations, "tracks": tracks, "notes": notes, "integrity": integrity or {}}


# ---------------------------------------------------------------- references entered by an officer

def _parse_dt(s: str, day: datetime | None = None) -> datetime:
    s = (s or "").strip().replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    for fmt in ("%H:%M:%S.%f", "%H:%M:%S", "%H:%M"):
        try:
            t = datetime.strptime(s, fmt)
        except ValueError:
            continue
        if not day:
            raise ValueError("a time of day needs a date")
        return day.replace(hour=t.hour, minute=t.minute, second=t.second, microsecond=t.microsecond)
    raise ValueError(f"cannot read the time '{s}' (use YYYY-MM-DD HH:MM:SS or HH:MM:SS)")


def reference_prior(a: dict, clock: dict, name: str) -> dict:
    """An officer's reference -> a prior on one device's clock error (o = true − displayed)."""
    unc = max(0.05, float(a.get("uncertainty_s") or 1.0))
    src = a.get("source") or "reference"
    if a["kind"] == "confirm":
        return {"type": "reference", "i": a["file_id"], "value": 0.0, "sigma": max(unc, clock["sigma"]), "anchor_id": a["id"],
                "detail": f"{name}: clock confirmed correct by {a.get('by') or 'officer'} ({src}, ± {unc:g} s)"
                          + (f". {a['note']}" if a.get("note") else "")}
    ref = _parse_dt(a["reference"])
    shown = _parse_dt(a["displayed"], ref)
    if not re.match(r"\s*(\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{4})", a.get("displayed") or ""):
        # only a time of day was given: take the date that puts it nearest the reference
        shown = min((shown + timedelta(days=k) for k in (-1, 0, 1)), key=lambda x: abs((ref - x).total_seconds()))
    return {"type": "reference", "i": a["file_id"], "value": (ref - shown).total_seconds(), "sigma": unc,
            "anchor_id": a["id"], "shown": shown.isoformat(sep=" "), "reference": ref.isoformat(sep=" "),
            "detail": f"{name} showed {shown:%H:%M:%S} when {src} records {ref:%Y-%m-%d %H:%M:%S} (± {unc:g} s, "
                      f"entered by {a.get('by') or 'officer'})" + (f". {a['note']}" if a.get("note") else "")}


# ---------------------------------------------------------------- solving and the timeline (fast)

def assemble(raw: dict, records: list[dict], transcripts: dict, anchors: list[dict] | None = None) -> dict:
    import copy
    names, dur = raw["names"], {k: v for k, v in raw["dur"].items()}
    clocks = {d: {**c, "base": datetime.fromisoformat(c["base"])} for d, c in raw["clocks"].items()}
    equations = copy.deepcopy(raw["equations"])
    tracks = raw.get("tracks") or {}
    devs = list(clocks)
    anchors = [a for a in (anchors or []) if a.get("file_id") in clocks]
    priors = [reference_prior(a, clocks[a["file_id"]], names[a["file_id"]]) for a in anchors]

    # mode: what can be established from this evidence
    connected_any = bool(priors)
    if priors:
        mode, baseline = "absolute", None
    elif len(devs) >= 2 and equations:
        mode = "relative"
        # baseline: the phone (most likely near network time), else the best-connected device
        deg = {d: sum(d in (e["i"], e["j"]) for e in equations) for d in devs}
        phones = [d for d in devs if clocks[d].get("phone_metadata")]
        baseline = max(phones or devs, key=lambda d: deg[d])
        priors = [{"type": "gauge", "i": baseline, "value": 0.0, "sigma": 0.001,
                   "detail": f"{names[baseline]}'s own clock taken as the baseline (not verified)"}]
    else:
        mode, baseline = "single", None
    sol = solve(devs, equations, priors) if devs else {}
    if mode == "single":
        sol = {d: {"offset": 0.0, "sigma": 0.0, "resolved": False} for d in devs}

    def true_time(d, t):
        return clocks[d]["base"] + timedelta(seconds=t + sol[d]["offset"]) if sol.get(d, {}).get("resolved") else None

    ref_of = {p["i"] for p in priors if p["type"] == "reference"}
    integ = raw.get("integrity") or {}
    devices = []
    for d in devs:
        s = sol.get(d, {"offset": 0, "sigma": 0, "resolved": False})
        sup = [e for e in equations if d in (e["i"], e["j"])] + [p for p in priors if p["i"] == d and p["type"] == "reference"]
        off = s["offset"]
        if not s["resolved"]:
            otext = "unknown"
        elif abs(off) <= 0.5:
            otext = "on time" if mode == "absolute" else f"same as {names[baseline]}"
        else:
            otext = fmt_offset(abs(off))[1:] + (" slow" if off > 0 else " fast") + ("" if mode == "absolute" else f" vs {names[baseline]}")
        if mode == "absolute":
            status = ("reference (confirmed)" if d in ref_of else
                      "correct" if s["resolved"] and abs(off) <= max(1.0, 3 * s["sigma"]) else
                      "corrected" if s["resolved"] else "cannot be corrected: not linked to a reference")
        elif mode == "relative":
            status = ("baseline (not verified)" if d == baseline else
                      "aligned to baseline" if s["resolved"] else "cannot be aligned: no shared moment")
        else:
            status = "checked on its own: real time not established"
        ic = integ.get(d) or {}
        devices.append({
            "file_id": d, "name": names[d], "clock_source": clocks[d]["source"],
            "phone_metadata": bool(clocks[d].get("phone_metadata")), "confirmed": d in ref_of,
            "shows_at_start": clocks[d]["base"].strftime("%Y-%m-%d %H:%M:%S.%f")[:-5],
            "true_at_start": (clocks[d]["base"] + timedelta(seconds=off)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-5] if s["resolved"] else None,
            "offset_s": round(off, 2), "offset_text": otext, "sigma_s": round(s["sigma"], 2), "resolved": s["resolved"],
            "anchors": len(sup), "status": status,
            "clock_integrity": ("consistent" if ic.get("consistent") else "INCONSISTENT" if ic.get("consistent") is False else "not checked"),
            "clock_events": ic.get("events") or [],
        })

    # unified timeline
    tl = []
    for d, trs in tracks.items():
        if d not in clocks:
            continue
        for tr in trs:
            raw0 = clocks[d]["base"] + timedelta(seconds=tr["start"])
            t0, t1 = true_time(d, tr["start"]), true_time(d, tr["end"])
            if mode == "single":
                t0, t1 = raw0, clocks[d]["base"] + timedelta(seconds=tr["end"])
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
                       "file_id": e["i"], "t": e["refs"][0]["t"], "confidence": "measured" if e.get("corroborated") else "measured · single flash"})
    for fid, tr in transcripts.items():
        if fid not in clocks:
            continue
        for sg in tr.get("segments", []):
            t = true_time(fid, sg["start"]) or (clocks[fid]["base"] + timedelta(seconds=sg["start"]) if mode == "single" else None)
            tl.append({"time": t, "source": names.get(fid, fid), "file_id": fid, "kind": "speech",
                       "text": f"“{sg['text']}”", "t": sg["start"], "confidence": f"speech-to-text {round(sg['conf'] * 100)}%"})
    if mode != "single":
        call_conf = "operator record" if mode == "absolute" else \
            "operator record (network time) · placed against an unverified baseline clock"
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
                       "tower": d.get("tower"), "row": r["sources"].get("start", {}).get("row"), "confidence": call_conf})
    known = [x for x in tl if x["time"]]
    if known:
        lo = min(x["time"] for x in known if x["kind"] != "call") if any(x["kind"] != "call" for x in known) else None
        hi = max((x.get("end") or x["time"]) for x in known if x["kind"] != "call") if lo else None
        if lo:
            known = [x for x in known if x["kind"] != "call" or lo - timedelta(minutes=10) <= x["time"] <= hi + timedelta(minutes=5)]
    known.sort(key=lambda x: x["time"])

    # checks
    checks = []
    for d in devices:
        for ev in d["clock_events"]:
            checks.append({"type": "clock_continuity", "ok": False, "file_id": d["file_id"],
                           "text": f"{d['name']}: {ev['text']}"})
    people = [x for x in known if x["kind"] == "person"]
    if mode != "single":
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
                ra, rb = a.get("raw"), b.get("raw")
                if ra and rb:
                    raw_gap = (rb - ra).total_seconds()
                    if not (-60 <= raw_gap <= 600):
                        checks[-1]["text"] += f"; with the devices' own clocks this would be {raw_gap / 60:+.0f} min (impossible)"
    if mode == "absolute":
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
    # several references on one device: is one constant correction valid for the whole recording?
    for d in devs:
        refs = sorted([p for p in priors if p["type"] == "reference" and p["i"] == d and p.get("shown")], key=lambda p: p["shown"])
        if len(refs) >= 2:
            a, b = refs[0], refs[-1]
            span = (datetime.fromisoformat(b["shown"]) - datetime.fromisoformat(a["shown"])).total_seconds()
            diff = b["value"] - a["value"]
            tol = 3 * (a["sigma"] ** 2 + b["sigma"] ** 2) ** 0.5
            ok = abs(diff) <= tol
            txt = (f"{names[d]}: {len(refs)} references give the same clock error within {tol:.1f} s: constant offset."
                   if ok else
                   f"{names[d]}: the clock error changes by {diff:+.1f} s over {span / 60:.0f} min between references "
                   + (f"(about {abs(diff) / span * 86400:.0f} s per day: drift, or a clock reset in between). "
                      if span > 0 else ". ")
                   + "One correction is not valid for the whole recording; apply it only near each reference.")
            checks.append({"type": "drift", "ok": ok, "file_id": d, "text": txt})
    suspects = blame(devs, equations, priors) if mode != "single" else []
    if suspects:
        worst = max((e for e in equations + priors if not e.get("fits", True)), key=lambda e: e["residual_sigma"])
        for d in suspects:
            kinds = sorted({e["type"] for e in equations if d in (e["i"], e["j"])})
            checks.append({"type": "anchor_conflict", "ok": False, "file_id": d,
                           "text": f"{names[d]} disagrees with the rest of the evidence. Its anchors "
                                   f"({' and '.join(kinds)}) imply different clock corrections for the same recording, "
                                   f"off by up to {worst['residual_sigma']}σ. Every other recording agrees once this one "
                                   f"is set aside. Consistent with a cut or an inserted stretch; the file must be examined."})
    for e in equations + priors:
        if not e.get("fits", True) and e["type"] != "gauge":
            checks.append({"type": "anchor_conflict", "ok": False,
                           "text": ("Anchor does not fit" + (" (affected by the conflict above)" if suspects else " the other evidence"))
                                   + f" ({e['residual_sigma']}σ): {e['detail']}."
                                   + ("" if suspects else " Possible edit or wrong match.")})

    # corroboration per link: one shared moment is a lead, two independent kinds agreeing is a finding
    pairs = {}
    for e in equations:
        pairs.setdefault(tuple(sorted((e["i"], e["j"]))), []).append(e)
    for (a, b), es in pairs.items():
        kinds = sorted({e["type"] for e in es})
        if len(es) == 1 and not es[0].get("corroborated", True):
            checks.append({"type": "corroboration", "ok": True, "weak": True,
                           "text": f"{names[a]} ↔ {names[b]} rests on a single flash only; treat as a lead until a second "
                                   f"signal (sound, another flash, a reference) agrees."})
        elif len(kinds) >= 2 and all(e.get("fits", True) for e in es):
            checks.append({"type": "corroboration", "ok": True,
                           "text": f"{names[a]} ↔ {names[b]}: {' and '.join(kinds)} independently give the same clock difference."})

    coverage = []
    for d in devs:
        if d in dur and (sol.get(d, {}).get("resolved") or mode == "single"):
            st = true_time(d, 0) or clocks[d]["base"]
            coverage.append({"file_id": d, "name": names[d], "from": st, "to": st + timedelta(seconds=dur[d])})

    linked = [d for d in devices if d["resolved"]]
    if mode == "absolute":
        summary = (f"Real time (IST) established for {len(linked)} of {len(devices)} recordings from "
                   f"{len([p for p in priors if p['type'] == 'reference'])} confirmed reference(s).")
        cannot = [f"{d['name']}: not linked to any reference or shared moment, so its real time is not established."
                  for d in devices if not d["resolved"]]
    elif mode == "relative":
        summary = (f"Clocks of {len(linked)} recordings aligned to each other. No reference has been confirmed, so all "
                   f"times are on {names[baseline]}'s clock: the order of events and the gaps between them hold, "
                   f"the real time of day does not.")
        cannot = ["Real (IST) time of day: needs a confirmed reference (add a time anchor, or confirm a device clock)."] + \
                 [f"{d['name']}: no shared moment with the others." for d in devices if not d["resolved"]]
    elif len(devices) > 1:
        bad = [d["name"] for d in devices if d["clock_integrity"] == "INCONSISTENT"]
        summary = (f"{len(devices)} recordings, but no moment shared between them and no reference: each was tested "
                   f"on its own (clock continuity: {'problems in ' + ', '.join(bad) if bad else 'consistent'}). "
                   "Times shown are each device's own clock and cannot be compared across recordings.")
        cannot = ["Order of events across recordings: no shared flash or sound links them.",
                  "Real (IST) time of day: needs a confirmed reference (add a time anchor)."]
    else:
        summary = ("One recording without a reference: only its internal consistency was tested "
                   f"(clock continuity: {devices[0]['clock_integrity'] if devices else 'not checked'}). "
                   "Times shown are the device's own clock.") if devices else "No recording with a readable clock."
        cannot = ["Real (IST) time of day: needs a confirmed reference (add a time anchor)."]
    if any(d["phone_metadata"] and not d["confirmed"] for d in devices):
        cannot.append("Phone creation time is not trusted automatically; an officer can confirm it against network time.")
    cannot += [f"{n}: no readable clock or creation time." for n in raw.get("no_clock", [])]

    def ser(x):
        return {k: (v.strftime("%Y-%m-%d %H:%M:%S.%f")[:-5] if isinstance(v, datetime) else v) for k, v in x.items()}

    if mode == "single" and len(devices) > 1:
        mode = "unlinked"
    return {"mode": mode, "baseline": baseline, "summary": summary, "cannot_establish": cannot, "notes": raw.get("notes", []),
            "devices": devices, "anchors": [ser(e) for e in equations + priors if e["type"] != "gauge"],
            "references": anchors, "timeline": [ser(x) for x in known], "checks": checks,
            "coverage": [ser(c) for c in coverage], "raw": raw,
            "method": "weighted least squares over clock-offset equations; "
                      + {"absolute": "officer-confirmed references fix real time",
                         "relative": "no confirmed reference: clocks aligned to one baseline",
                         "single": "single recording: internal consistency only",
                         "unlinked": "recordings not linked: internal consistency only"}[mode]}


def run(files: list[dict], records: list[dict], transcripts: dict, anchors: list[dict] | None = None,
        integrity: dict | None = None) -> dict:
    return assemble(measure(files, integrity), records, transcripts, anchors)
