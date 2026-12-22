"""Offline speech-to-text for audio and video evidence.

faster-whisper (OpenAI Whisper weights converted for CTranslate2) runs on this machine; the model
lives in tracesure/models/whisper-<size> and its files are hash-pinned like every other model.
Whisper is multilingual (Hindi, English and most Indian languages) and gives per-segment timings,
so each line of the transcript links back to a moment in the recording and to wall-clock time.
"""
from __future__ import annotations

import math
import os
import subprocess
import tempfile
import threading
from datetime import datetime, timedelta
from pathlib import Path

from .db_paths import ROOT

SIZE = os.environ.get("TRACESURE_WHISPER", "base")
MODEL_DIR = ROOT / "models" / f"whisper-{SIZE}"
_model = None
_lock = threading.RLock()


def available() -> bool:
    try:
        import faster_whisper  # noqa: F401
    except ImportError:
        return False
    return (MODEL_DIR / "model.bin").exists()


def download():
    """One-time setup (needs internet once): fetch the model into tracesure/models."""
    from huggingface_hub import snapshot_download
    snapshot_download(f"Systran/faster-whisper-{SIZE}", local_dir=str(MODEL_DIR))


def model():
    global _model
    with _lock:
        if _model is None:
            from . import modelguard
            from faster_whisper import WhisperModel
            modelguard.verify_local(f"whisper-{SIZE}/model.bin")
            os.environ["HF_HUB_OFFLINE"] = "1"  # never reach out at run time
            _model = WhisperModel(str(MODEL_DIR), device="cpu", compute_type="int8")
    return _model


def transcribe(path: str, start_ist: datetime | None = None) -> dict:
    import numpy as np
    # decode to 16 kHz mono float32 with ffmpeg (no temp file, no PyAV dependency)
    p = subprocess.run(["ffmpeg", "-v", "error", "-i", path, "-vn", "-ac", "1", "-ar", "16000", "-f", "f32le", "-"],
                       capture_output=True, check=True, timeout=600)
    audio = np.frombuffer(p.stdout, np.float32)
    with _lock:
        segs, info = model().transcribe(audio, beam_size=5, vad_filter=True, temperature=0.0)
        segs = list(segs)
    out = []
    for s in segs:
        conf = round(math.exp(s.avg_logprob), 2)
        row = {"start": round(s.start, 1), "end": round(s.end, 1), "text": s.text.strip(), "conf": conf,
               "low_confidence": conf < 0.5 or s.no_speech_prob > 0.5}
        if start_ist:
            row["wall"] = (start_ist + timedelta(seconds=s.start)).strftime("%H:%M:%S")
        out.append(row)
    return {"language": info.language, "language_prob": round(info.language_probability, 2),
            "segments": out, "model": f"faster-whisper {SIZE} (int8, CPU)",
            "text": " ".join(r["text"] for r in out)}
