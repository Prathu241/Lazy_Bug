"""Media analysis: ffprobe metadata, burned-in clock OCR, and content fingerprints."""
from __future__ import annotations

import io
import json
import re
import subprocess
from datetime import datetime, timedelta, timezone

import numpy as np
from PIL import Image

from . import ai

IST = timezone(timedelta(hours=5, minutes=30))
CLOCK_RE = re.compile(r"(20\d{2})[-/.](\d{2})[-/.](\d{2})\s*[T ]?\s*(\d{2})[:.]?(\d{2})[:.]?(\d{2})")
FP_W, FP_H = 17, 16  # difference hash: 16x16 = 256 bits per sampled frame


def ffprobe(path: str) -> dict:
    try:
        out = subprocess.run(["ffprobe", "-v", "error", "-print_format", "json", "-show_format", "-show_streams", path],
                             capture_output=True, text=True, timeout=60).stdout
        j = json.loads(out or "{}")
    except Exception as e:
        return {"error": str(e)}
    fmt = j.get("format", {})
    tags = {k.lower(): v for k, v in (fmt.get("tags") or {}).items()}
    v = next((s for s in j.get("streams", []) if s.get("codec_type") == "video"), {})
    a = next((s for s in j.get("streams", []) if s.get("codec_type") == "audio"), None)
    for s in j.get("streams", []):
        for k, val in (s.get("tags") or {}).items():
            tags.setdefault(k.lower(), val)
    return {
        "container": fmt.get("format_name"), "duration": float(fmt.get("duration", 0) or 0),
        "video_codec": v.get("codec_name"), "width": v.get("width"), "height": v.get("height"),
        "fps": v.get("avg_frame_rate"), "audio": bool(a), "audio_codec": (a or {}).get("codec_name"),
        "creation_time": tags.get("creation_time"), "comment": tags.get("comment"),
        "encoder": tags.get("encoder"), "tags": tags,
    }


def _frame(path: str, t: float) -> np.ndarray | None:
    p = subprocess.run(["ffmpeg", "-v", "error", "-ss", str(t), "-i", path, "-frames:v", "1", "-f", "image2pipe",
                        "-vcodec", "png", "-"], capture_output=True, timeout=60)
    if not p.stdout:
        return None
    return np.asarray(Image.open(io.BytesIO(p.stdout)).convert("RGB"))[:, :, ::-1]


def burned_clock(path: str, at: float = 0.1) -> dict | None:
    """OCR the on-screen DVR clock from the first frame."""
    img = _frame(path, at)
    if img is None:
        return None
    for s in ai.ocr_image(img):
        m = CLOCK_RE.search(s["text"].replace(" ", ""))
        if m:
            y, mo, d, h, mi, se = map(int, m.groups())
            try:
                dt = datetime(y, mo, d, h, mi, se)
            except ValueError:
                continue
            return {"value": dt.isoformat(sep=" "), "raw": s["text"], "conf": s["conf"], "bbox": s["bbox"],
                    "frame_size": [int(img.shape[1]), int(img.shape[0])]}
    return None


def fingerprint(path: str) -> list[str]:
    """Perceptual difference hash of frames sampled at 1 fps."""
    p = subprocess.run(["ffmpeg", "-v", "error", "-i", path, "-vf", f"fps=1,scale={FP_W}:{FP_H},format=gray",
                        "-f", "rawvideo", "-"], capture_output=True, timeout=600)
    raw = np.frombuffer(p.stdout, dtype=np.uint8)
    n = raw.size // (FP_W * FP_H)
    if n == 0:
        return []
    fr = raw[: n * FP_W * FP_H].reshape(n, FP_H, FP_W).astype(np.int16)
    bits = fr[:, :, 1:] > fr[:, :, :-1]
    return [np.packbits(b.flatten()).tobytes().hex() for b in bits]


def similarity(a: list[str], b: list[str]) -> float:
    """1.0 = same content. Best alignment within ±2 s."""
    if not a or not b:
        return 0.0
    A = np.array([np.unpackbits(np.frombuffer(bytes.fromhex(x), np.uint8)) for x in a])
    B = np.array([np.unpackbits(np.frombuffer(bytes.fromhex(x), np.uint8)) for x in b])
    best = 0.0
    for off in range(-2, 3):
        a0, b0 = max(0, off), max(0, -off)
        n = min(len(A) - a0, len(B) - b0)
        if n < max(2, int(0.6 * min(len(A), len(B)))):
            continue
        ham = (A[a0:a0 + n] != B[b0:b0 + n]).mean()
        best = max(best, 1.0 - float(ham))
    return round(best, 3)


def creation_ist(meta: dict) -> datetime | None:
    ct = (meta or {}).get("creation_time")
    if not ct:
        return None
    try:
        dt = datetime.fromisoformat(ct.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None  # unknown timezone: never assume
    return dt.astimezone(IST).replace(tzinfo=None)
