"""Offline speech-to-text for audio and video evidence.

faster-whisper (OpenAI Whisper weights converted for CTranslate2) runs on this machine; the model
lives in tracesure/models/whisper-<size> and its files are hash-pinned like every other model.
Whisper is multilingual (Hindi, English and most Indian languages) and gives per-segment timings,
so each line of the transcript links back to a moment in the recording and to wall-clock time.
"""
from __future__ import annotations

import math
import os
import re
import subprocess
import tempfile
import threading
from datetime import datetime, timedelta
from pathlib import Path

from .db_paths import ROOT

# Default: Whisper small fine-tuned on Hindi (collabora/faster-whisper-small-hindi).
# Generic Whisper is close to useless on Indian-language telephone audio - on a real Hindi call
# the base model wrote the speech in Urdu script at 12% confidence, and generic small reached
# only 0.3.  The Hindi fine-tune reads the same call at 0.89-0.95, covers 100 s of 102 instead
# of 35, runs faster, and still transcribes English (it keeps code-switched words like "FIR"
# and "transfer" in Latin script, as spoken).  Set TRACESURE_WHISPER to use another model
# "hindi-large" is more accurate on Hindi - on a real call it heard "bail nikaal lo" where
# this one heard "bill nikaal lo", and in a case about an FIR only one of those is evidence -
# but it TRANSLITERATES English into Devanagari ("it is around eight fifty-eight" becomes
# "इट इज अराउंड एट फिफ्टी एट"), which breaks the Chronos speech anchor and anything else that
# reads times out of a transcript.  Default stays on the model that handles both languages;
# set TRACESURE_WHISPER=hindi-large for Hindi-only evidence, where accuracy matters most.
SIZE = os.environ.get("TRACESURE_WHISPER", "hindi-small")
MODEL_DIR = ROOT / "models" / f"whisper-{SIZE}"
_model = None
_DEVICE = "cpu/int8"
_DLL_DIRS = []  # keep add_dll_directory handles alive for the process lifetime
_lock = threading.RLock()


def _add_cuda_dlls():
    """Put the pip-installed CUDA libraries on the DLL search path (Windows).

    CTranslate2 needs cuBLAS and cuDNN at run time but does not ship them; they arrive as
    the nvidia-* wheels inside site-packages, which Windows does not search by default.
    This must run BEFORE anything imports ctranslate2 - the extension resolves its
    dependencies once, at import, so registering the directory later has no effect and the
    failure surfaces much further on as "cublas64_12.dll is not found" from inside encode().
    """
    if not hasattr(os, "add_dll_directory"):
        return
    try:
        import nvidia
    except Exception:
        return
    # nvidia is a namespace package: no __file__, and it may span several roots.  Wheels put
    # the DLLs either in <root>/bin or in <root>/<component>/bin.
    for root in list(getattr(nvidia, "__path__", [])):
        try:
            dirs = [Path(root)] + [p for p in Path(root).iterdir() if p.is_dir()]
        except Exception:
            continue
        for d in dirs:
            if (d / "bin").is_dir():
                try:
                    # The handle must be kept: when it is garbage-collected the directory
                    # drops off the search path again.
                    _DLL_DIRS.append(os.add_dll_directory(str(d / "bin")))
                except Exception:
                    pass
    # Adding the directory is not enough on its own.  CTranslate2's native code asks for
    # "cublas64_12.dll" by bare name through a call that does not consult the directories
    # added above, so it still fails even though Python can load the very same file.  Loading
    # each library here puts it in the process by name, and that later request then resolves
    # to the module already mapped.
    import ctypes
    for root in list(getattr(__import__("nvidia"), "__path__", [])):
        for dll in sorted(Path(root).glob("*/bin/*.dll")):
            if dll.name.startswith(("cudart", "cublas", "cudnn", "nvrtc")):
                try:
                    _DLL_DIRS.append(ctypes.WinDLL(str(dll)))
                except Exception:
                    pass


_add_cuda_dlls()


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


def device() -> tuple[str, str]:
    """Use the GPU when there is one: ("cuda", "float16"), else ("cpu", "int8").

    This was pinned to CPU int8, which on a machine with an NVIDIA card leaves the work on
    the slowest hardware available - a 102 s call took 177 s on CPU.  float16 on the GPU is
    also more accurate than int8, so the faster path is the better one.  Nothing leaves the
    machine either way: the GPU is local hardware, so the offline guarantee is unchanged.
    Set TRACESURE_DEVICE=cpu to force CPU.
    """
    want = os.environ.get("TRACESURE_DEVICE", "").strip().lower()
    if want == "cpu":
        return "cpu", "int8"
    try:
        _add_cuda_dlls()
        import ctranslate2
        if ctranslate2.get_cuda_device_count() > 0:
            # int8_float16, not float16: the weights are halved, which is what lets a large
            # model fit beside beam search on an 8 GB card.  At float16 a large-v2 model
            # filled 7 GB of 8 and then stalled at 0% utilisation instead of failing cleanly.
            return "cuda", "int8_float16"
    except Exception:
        pass
    return "cpu", "int8"


def model():
    global _model
    with _lock:
        if _model is None:
            from . import modelguard
            from faster_whisper import WhisperModel
            modelguard.verify_local(f"whisper-{SIZE}/model.bin")
            os.environ["HF_HUB_OFFLINE"] = "1"  # never reach out at run time
            dev, ct = device()
            try:
                _model = WhisperModel(str(MODEL_DIR), device=dev, compute_type=ct)
            except Exception:
                # A GPU can be present but unusable (no cuDNN, VRAM already taken by another
                # case running in parallel).  Falling back keeps the case processing instead
                # of failing it; the model string below records which path actually ran.
                dev, ct = "cpu", "int8"
                _model = WhisperModel(str(MODEL_DIR), device=dev, compute_type=ct)
            globals()["_DEVICE"] = f"{dev}/{ct}"
    return _model


def degenerate(text: str) -> bool:
    """True if a segment is a decoder repetition loop rather than speech.

    The temperature ladder in transcribe() stops most of these, but not all, and a loop is
    dangerous in evidence precisely because it reads as fluent, confident text.  Two words
    repeating for thirty seconds is a decoder artefact, never a transcript, so the segment is
    marked and its confidence set to zero rather than shown to a reviewer as if it were speech.
    """
    # Character-level runs: "ओ़।।।।।।।।।।।।।।।।।।" is a loop too, but it is a single token, so
    # the word test below never sees it.  A punctuation mark or syllable repeated eight times
    # is not speech in any script.
    if re.search(r"(.)\1{7,}", text):
        return True
    body = re.sub(r"\s", "", text)
    if len(body) >= 20 and len(set(body)) <= 3:
        return True
    w = text.split()
    if len(w) < 12:
        return False
    return len(set(w)) <= max(2, len(w) // 12)


def params() -> dict:
    """The exact decoder settings used, so provenance records what actually ran.

    These were hard-coded a second time in pipeline.py for the provenance entry, which then
    went stale the moment the decoder was retuned: the stored record claimed temperature 0.0
    while the run used the ladder below.  A reviewer re-running an output has to be able to
    trust that record, so there is now one definition and the pipeline reads it from here.
    """
    return {
        "beam_size": 5,
        "vad_filter": True,
        # A single temperature disables Whisper's own fallback, so a decode that collapses into
        # a repetition loop ("एक एक एक एक ...") is returned as if it were speech, with a high
        # confidence, because each repeated token is individually very likely.  The ladder lets
        # it retry a failed window hotter; the thresholds are what tell it the window failed.
        "temperature": [0.0, 0.2, 0.4, 0.6, 0.8, 1.0],
        # The repetition defence.  Not log_prob_threshold - see below.
        "compression_ratio_threshold": 2.4,
        # Whisper drops a window as silence when the log-prob AND no-speech checks both trip.
        # Accented telephone speech decodes at about -1.1, so the usual -1.0 threw away real
        # evidence: on a 102 s Hindi call it kept 9 s and silently discarded the rest; at -2.0
        # the same call keeps 67 s.  Discarding a reviewer's audio is far worse than passing it
        # on marked low-confidence, which is what the rows below already do.  Turning the check
        # off is not the answer either - the no-speech check then runs unopposed and drops just
        # as much.
        "log_prob_threshold": -2.0,
        "no_speech_threshold": 0.6,
        # Without this each window is primed with the previous window's text, so once a loop
        # starts it feeds itself to the end of the recording.
        "condition_on_previous_text": False,
        "language": os.environ.get("TRACESURE_LANG") or None,
    }


def mark_repeated_runs(rows: list[dict], run: int = 4):
    """Flag a loop that is spread across segments instead of sitting inside one.

    A decoder can stall into emitting one token per window: twenty consecutive segments each
    reading just "e".  Every one of those passes degenerate(), which only ever sees a single
    short segment and cannot tell it from a genuine one-word utterance.  The repetition is
    only visible in the sequence, so it is checked here, once the segments are assembled.
    """
    i = 0
    while i < len(rows):
        j = i
        while j + 1 < len(rows) and rows[j + 1]["text"].strip() == rows[i]["text"].strip():
            j += 1
        if j - i + 1 >= run and rows[i]["text"].strip():
            for r in rows[i:j + 1]:
                r["degenerate"] = True
                r["low_confidence"] = True
                r["conf"] = 0.0
        i = j + 1


def transcribe(path: str, start_ist: datetime | None = None) -> dict:
    import numpy as np
    # decode to 16 kHz mono float32 with ffmpeg (no temp file, no PyAV dependency)
    p = subprocess.run(["ffmpeg", "-v", "error", "-i", path, "-vn", "-ac", "1", "-ar", "16000", "-f", "f32le", "-"],
                       capture_output=True, check=True, timeout=600)
    audio = np.frombuffer(p.stdout, np.float32)
    with _lock:
        segs, info = model().transcribe(audio, **params())
        segs = list(segs)
    out = []
    for s in segs:
        conf = round(math.exp(s.avg_logprob), 2)
        text = s.text.strip()
        row = {"start": round(s.start, 1), "end": round(s.end, 1), "text": text, "conf": conf,
               "low_confidence": conf < 0.5 or s.no_speech_prob > 0.5 or degenerate(text)}
        if degenerate(text):
            row["degenerate"] = True
            row["conf"] = 0.0
        if start_ist:
            row["wall"] = (start_ist + timedelta(seconds=s.start)).strftime("%H:%M:%S")
        out.append(row)
    mark_repeated_runs(out)
    return {"language": info.language, "language_prob": round(info.language_probability, 2),
            "segments": out, "model": f"faster-whisper {SIZE} ({_DEVICE})",
            "text": " ".join(r["text"] for r in out)}
