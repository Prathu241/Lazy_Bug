"""Computer-vision analysis of video evidence, fully offline.

For each video:
  1. Motion detection  - OpenCV MOG2 background subtraction at 2 fps finds moving regions.
  2. Object detection  - YOLOv8n (ONNX, run by onnxruntime) labels people, vehicles, bags, phones.
                         Moving regions YOLO cannot label stay "moving object (unclassified)".
  3. Event log         - consecutive frames with activity become timestamped events, with the video
                         offset, the wall-clock time (IST) and a keyframe for the viewer.
  4. On-screen text    - RapidOCR reads overlay text (camera names, number plates, captions).
  5. Edit indicators   - burned-in clock read at several points must advance with playback time;
                         sudden content jumps (perceptual hash) mark possible cuts.
  6. Quality           - sharpness (variance of the Laplacian) per frame flags blurred frames.

Nothing here declares a video authentic or tampered: the results are indicators with confidence,
for a human to review.  Enhancement (enhance_frame) is labelled DERIVED and never replaces evidence.
"""
from __future__ import annotations

import subprocess
from datetime import datetime, timedelta
from pathlib import Path

import cv2
import numpy as np

from . import ai, media
from .db_paths import ROOT

MODEL_DIR = ROOT / "models"
YOLO_PATH = MODEL_DIR / "yolov8n.onnx"
SAMPLE_FPS = 2
COCO = ("person bicycle car motorcycle airplane bus train truck boat traffic_light fire_hydrant stop_sign "
        "parking_meter bench bird cat dog horse sheep cow elephant bear zebra giraffe backpack umbrella handbag "
        "tie suitcase frisbee skis snowboard sports_ball kite baseball_bat baseball_glove skateboard surfboard "
        "tennis_racket bottle wine_glass cup fork knife spoon bowl banana apple sandwich orange broccoli carrot "
        "hot_dog pizza donut cake chair couch potted_plant bed dining_table toilet tv laptop mouse remote keyboard "
        "cell_phone microwave oven toaster sink refrigerator book clock vase scissors teddy_bear hair_drier "
        "toothbrush").split()
INTEREST = {"person", "bicycle", "car", "motorcycle", "bus", "truck", "backpack", "handbag", "suitcase",
            "knife", "cell_phone", "laptop", "bottle", "scissors", "baseball_bat"}

_yolo = None


def yolo_session():
    global _yolo
    if _yolo is None:
        from . import modelguard
        import onnxruntime as ort
        modelguard.verify_local("yolov8n.onnx")  # pinned hash, refuse if changed
        _yolo = ort.InferenceSession(str(YOLO_PATH), providers=["CPUExecutionProvider"])
    return _yolo


def yolo_available() -> bool:
    return YOLO_PATH.exists()


def detect_objects(bgr: np.ndarray, conf_th: float = 0.35) -> list[dict]:
    """YOLOv8n on one frame. Returns [{label, conf, box:[x0,y0,x1,y1]}] in frame pixels."""
    if not yolo_available():
        return []
    h, w = bgr.shape[:2]
    s = 640 / max(h, w)
    nh, nw = int(round(h * s)), int(round(w * s))
    canvas = np.full((640, 640, 3), 114, np.uint8)
    canvas[:nh, :nw] = cv2.resize(bgr, (nw, nh))
    x = canvas[:, :, ::-1].transpose(2, 0, 1)[None].astype(np.float32) / 255.0
    sess = yolo_session()
    out = sess.run(None, {sess.get_inputs()[0].name: x})[0][0]  # (84, 8400)
    scores = out[4:]
    cls = scores.argmax(0)
    conf = scores.max(0)
    keep = conf > conf_th
    if not keep.any():
        return []
    cx, cy, bw, bh = out[0][keep], out[1][keep], out[2][keep], out[3][keep]
    boxes = np.stack([cx - bw / 2, cy - bh / 2, bw, bh], 1) / s
    idx = cv2.dnn.NMSBoxes(boxes.tolist(), conf[keep].tolist(), conf_th, 0.45)
    res = []
    for i in np.array(idx).flatten():
        x0, y0, bw_, bh_ = boxes[i]
        res.append({"label": COCO[int(cls[keep][i])], "conf": round(float(conf[keep][i]), 3),
                    "box": [int(max(0, x0)), int(max(0, y0)), int(min(w, x0 + bw_)), int(min(h, y0 + bh_))]})
    return res


def _frames(path: str, fps: int, width: int = 640):
    """Decode frames at `fps` as BGR arrays (ffmpeg pipe, no temp files)."""
    meta = media.ffprobe(path)
    W, H = meta.get("width") or 640, meta.get("height") or 360
    if W > width:
        H, W = int(H * width / W) // 2 * 2, width
    p = subprocess.run(["ffmpeg", "-v", "error", "-i", path, "-vf", f"fps={fps},scale={W}:{H}",
                        "-pix_fmt", "bgr24", "-f", "rawvideo", "-"], capture_output=True, timeout=900)
    raw = np.frombuffer(p.stdout, np.uint8)
    n = raw.size // (W * H * 3)
    return raw[: n * W * H * 3].reshape(n, H, W, 3), meta


def _iou(a, b) -> float:
    ix = max(0, min(a[2], b[2]) - max(a[0], b[0]))
    iy = max(0, min(a[3], b[3]) - max(a[1], b[1]))
    inter = ix * iy
    u = (a[2] - a[0]) * (a[3] - a[1]) + (b[2] - b[0]) * (b[3] - b[1]) - inter
    return inter / u if u else 0.0


def sharpness(bgr: np.ndarray) -> float:
    return float(cv2.Laplacian(cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY), cv2.CV_64F).var())


def _clock_at(path: str, t: float):
    c = media.burned_clock(path, at=t)
    return datetime.fromisoformat(c["value"]) if c else None



def clock_scan(path: str, dur: float, max_points: int = 24, tol: float = 2.0) -> dict | None:
    """Adaptive check of the burned-in clock against playback time.

    Sample every few seconds over the whole recording (not just start/middle/end), then narrow each
    stretch where the clock and playback disagree to about one second.  Reports forward jumps (frames
    missing / a cut), backward steps, a frozen clock, and a clock running slow against playback.
    Very short anomalies between samples that leave the clock in step again can still be missed.
    """
    if not dur or dur < 1.5:
        return None
    step = max(5.0, dur / max_points)
    ts = [0.1] + [round(k * step, 2) for k in range(1, int((dur - 1.0) / step) + 1)] + [max(0.1, dur - 1.0)]
    ts = sorted(set(ts))
    pts = [(t, _clock_at(path, t)) for t in ts]
    pts = [(t, c) for t, c in pts if c]
    if len(pts) < 2:
        return None
    reads = len(ts)

    def dev(t0, c0, t1, c1):
        return (c1 - c0).total_seconds() - (t1 - t0)

    events, worst = [], 0.0
    for (t0, c0), (t1, c1) in zip(pts, pts[1:]):
        d = dev(t0, c0, t1, c1)
        worst = max(worst, abs(d))
        if abs(d) <= tol:
            continue
        lo, hi, chi = t0, t1, c1            # narrow to where it happens (clock reads only whole seconds)
        while hi - lo > 1.0 and reads < max_points + 40:
            mid = (lo + hi) / 2
            cm = _clock_at(path, mid); reads += 1
            if cm and abs(dev(t0, c0, mid, cm)) > tol:
                hi, chi = mid, cm
            else:
                lo = mid
        adv = (c1 - c0).total_seconds()
        span = t1 - t0
        if d > 0:
            kind, txt = "jump_forward", f"clock jumps ahead by about {d:.0f} s between {lo:.1f} s and {hi:.1f} s of playback (frames missing or a cut)"
        elif adv < 0:
            kind, txt = "backward", f"clock goes back by {abs(adv):.0f} s between {lo:.1f} s and {hi:.1f} s of playback (clock reset or footage re-ordered)"
        elif adv <= 0.25 * span:
            kind, txt = "frozen", f"clock stops for about {abs(d):.0f} s from {lo:.1f} s of playback (frozen or repeated frames)"
        else:
            kind, txt = "slow", f"clock falls {abs(d):.0f} s behind playback between {lo:.1f} s and {hi:.1f} s (repeated frames or wrong frame rate)"
        events.append({"kind": kind, "t_before": round(lo, 1), "t_after": round(hi, 1), "deviation_s": round(d, 1),
                       "clock_before": c0.strftime("%H:%M:%S"), "clock_after": chi.strftime("%H:%M:%S"),
                       "text": "On-screen " + txt + ". Compare the frames either side before relying on this stretch."})
    return {"points": [{"t": round(t, 1), "clock": c.strftime("%H:%M:%S")} for t, c in pts],
            "interval_s": round(step, 1), "reads": reads, "max_deviation_s": round(worst, 1),
            "consistent": not events, "events": events}

def analyse_video(path: str, file_id: str, keyframe_dir: Path, start_ist: datetime | None, fp: list | None = None) -> dict:
    frames, meta = _frames(path, SAMPLE_FPS)
    dur = meta.get("duration") or len(frames) / SAMPLE_FPS
    if not len(frames):
        return {"error": "no decodable frames"}
    mog = cv2.createBackgroundSubtractorMOG2(history=20, varThreshold=25, detectShadows=False)
    kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5))
    min_area = frames.shape[1] * frames.shape[2] * 0.004
    per_frame, sharp = [], []
    overlay_h = int(frames.shape[1] * 0.13)  # ignore the clock / label strip at the top
    for i, fr in enumerate(frames):
        t = i / SAMPLE_FPS
        sharp.append(sharpness(fr))
        mask = mog.apply(fr)
        if i < 3:  # background model warm-up
            per_frame.append({"t": t, "moving": [], "objects": []})
            continue
        mask[:overlay_h] = 0
        mask = cv2.morphologyEx(cv2.morphologyEx(mask, cv2.MORPH_OPEN, kernel), cv2.MORPH_DILATE, kernel, iterations=2)
        cnts, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        moving = [[x, y, x + w, y + h] for x, y, w, h in (cv2.boundingRect(c) for c in cnts) if w * h >= min_area]
        objects = []
        if moving and i % SAMPLE_FPS == 0:  # classify once per second while something moves
            objects = [o for o in detect_objects(fr) if o["label"] in INTEREST]
        per_frame.append({"t": t, "moving": moving, "objects": objects})

    # group activity into events (gap tolerance 1.5 s)
    events, cur = [], None
    for k, pf in enumerate(per_frame):
        if pf["moving"] or pf["objects"]:
            if cur and pf["t"] - cur["end"] <= 1.5:
                cur["end"] = pf["t"]
                cur["frames"].append(k)
            else:
                cur = {"start": pf["t"], "end": pf["t"], "frames": [k]}
                events.append(cur)
    out_events = []
    for n, ev in enumerate(events):
        labels = {}
        for k in ev["frames"]:
            for o in per_frame[k]["objects"]:
                labels[o["label"]] = max(labels.get(o["label"], 0), o["conf"])
        boxes = [b for k in ev["frames"] for b in per_frame[k]["moving"]]
        xs = [(b[0] + b[2]) / 2 for k in ev["frames"] for b in per_frame[k]["moving"][:1]]
        direction = None
        if len(xs) >= 3 and abs(xs[-1] - xs[0]) > frames.shape[2] * 0.1:
            direction = "left → right" if xs[-1] > xs[0] else "right → left"
        mid = ev["frames"][len(ev["frames"]) // 2]
        kf = frames[mid].copy()
        for b in per_frame[mid]["moving"]:
            cv2.rectangle(kf, (b[0], b[1]), (b[2], b[3]), (0, 200, 255), 2)
        for o in per_frame[mid]["objects"]:
            b = o["box"]
            cv2.rectangle(kf, (b[0], b[1]), (b[2], b[3]), (60, 220, 60), 2)
            cv2.putText(kf, f"{o['label']} {o['conf']:.2f}", (b[0], max(12, b[1] - 4)), cv2.FONT_HERSHEY_SIMPLEX, 0.45, (60, 220, 60), 1)
        kname = f"{file_id}_ev{n + 1}.png"
        cv2.imwrite(str(keyframe_dir / kname), kf)
        what = ", ".join(f"{l.replace('_', ' ')} ({c:.0%})" for l, c in sorted(labels.items(), key=lambda x: -x[1])) \
            or "moving object (unclassified)"
        e = {"n": n + 1, "start": round(ev["start"], 1), "end": round(ev["end"] + 1 / SAMPLE_FPS, 1), "what": what,
             "labels": labels, "direction": direction, "keyframe": kname, "max_regions": max(len(per_frame[k]["moving"]) for k in ev["frames"]),
             "region_area_px": int(np.median([(b[2] - b[0]) * (b[3] - b[1]) for b in boxes])) if boxes else 0}
        if start_ist:
            e["wall_start"] = (start_ist + timedelta(seconds=ev["start"])).strftime("%H:%M:%S")
            e["wall_end"] = (start_ist + timedelta(seconds=e["end"])).strftime("%H:%M:%S")
        out_events.append(e)

    # on-screen text (once every 5 s)
    texts = {}
    for i in range(0, len(frames), SAMPLE_FPS * 5):
        for s in ai.ocr_image(frames[i]):
            tx = s["text"].strip()
            if len(tx) >= 3 and not media.CLOCK_RE.search(tx.replace(" ", "")) and s["conf"] > 0.6:
                texts.setdefault(tx, {"text": tx, "first_seen": round(i / SAMPLE_FPS, 1), "conf": round(s["conf"], 2)})

    # edit indicators: clock continuity + content jumps
    indicators = []
    clock_check = clock_scan(path, dur)
    for ev in (clock_check or {}).get("events", []):
        indicators.append({"type": "clock_jump", "severity": "Major", "t": ev["t_after"], "text": ev["text"]})
    fp = fp or media.fingerprint(path)  # reuse the fingerprint computed at analysis time
    cuts = []
    for i in range(1, len(fp)):
        a = np.unpackbits(np.frombuffer(bytes.fromhex(fp[i - 1]), np.uint8))
        b = np.unpackbits(np.frombuffer(bytes.fromhex(fp[i]), np.uint8))
        d = float((a != b).mean())
        if d > 0.35:
            cuts.append({"t": i, "change": round(d, 2)})
    if cuts:
        indicators.append({"type": "content_jump", "severity": "Minor",
                           "text": f"{len(cuts)} abrupt scene change(s) at " + ", ".join(f"{c['t']} s" for c in cuts[:5]) + ": check for edits or camera switching."})

    sharp_arr = np.array(sharp)
    med = float(np.median(sharp_arr))
    blurred = [round(i / SAMPLE_FPS, 1) for i, v in enumerate(sharp) if v < max(25.0, 0.35 * med)]
    if blurred:
        indicators.append({"type": "blur", "severity": "Minor",
                           "text": f"{len(blurred)} blurred frame(s) (e.g. {blurred[0]} s). Enhancement is available as a labelled derived view."})
    return {
        "frames_analysed": int(len(frames)), "sample_fps": SAMPLE_FPS, "duration": round(dur, 1),
        "events": out_events, "overlay_text": list(texts.values())[:20], "clock_check": clock_check,
        "content_jumps": cuts, "indicators": indicators,
        "sharpness": {"median": round(med, 1), "min": round(float(sharp_arr.min()), 1),
                      "blurriest_t": round(float(sharp_arr.argmin()) / SAMPLE_FPS, 1), "blurred_frames": blurred[:20]},
        "detector": "YOLOv8n (ONNX)" if yolo_available() else "motion only (YOLO model not installed)",
    }


def enhance_frame(path: str, t: float) -> tuple[bytes, bytes, dict]:
    """Classical, deterministic enhancement for viewing: 2x upscale, CLAHE contrast, unsharp mask.
    It cannot recover detail that was never recorded; the output is watermarked DERIVED."""
    fr = media._frame(path, t)
    if fr is None:
        raise ValueError("no frame at that time")
    big = cv2.resize(fr, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
    lab = cv2.cvtColor(big, cv2.COLOR_BGR2LAB)
    lab[:, :, 0] = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8)).apply(lab[:, :, 0])
    big = cv2.cvtColor(lab, cv2.COLOR_LAB2BGR)
    blur = cv2.GaussianBlur(big, (0, 0), 2.0)
    sharp = cv2.addWeighted(big, 1.6, blur, -0.6, 0)
    after = sharpness(cv2.resize(sharp, (fr.shape[1], fr.shape[0]), interpolation=cv2.INTER_AREA))  # same scale as original
    h, w = sharp.shape[:2]
    cv2.rectangle(sharp, (0, h - 30), (w, h), (0, 0, 0), -1)
    cv2.putText(sharp, "DERIVED - ENHANCED FOR VIEWING - NOT ORIGINAL EVIDENCE", (10, h - 10),
                cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 215, 255), 1, cv2.LINE_AA)
    _, a = cv2.imencode(".png", fr)
    _, b = cv2.imencode(".png", sharp)
    params = {"method": "bicubic x2 + CLAHE(clip 2.0, 8x8) + unsharp(sigma 2.0, amount 0.6)", "t": t,
              "sharpness_before": round(sharpness(fr), 1), "sharpness_after": round(after, 1)}
    return a.tobytes(), b.tobytes(), params
