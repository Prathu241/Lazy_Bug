"""Local AI services: OCR (RapidOCR / ONNX) and optional Ollama models. Nothing leaves the machine."""
from __future__ import annotations

import base64
import json
import os
import threading
import unicodedata

import requests

OLLAMA = os.environ.get("TRACESURE_OLLAMA", "http://127.0.0.1:11434")
LLM_MODEL = os.environ.get("TRACESURE_LLM", "")       # e.g. qwen2.5:7b ; empty = auto-pick
VLM_MODEL = os.environ.get("TRACESURE_VLM", "")       # e.g. qwen2.5vl:7b ; empty = OCR only

_ocr = None
_ocr_lock = threading.Lock()


def ocr_engine():
    global _ocr
    with _ocr_lock:
        if _ocr is None:
            from . import modelguard
            modelguard.verify_ocr()  # fail closed if an OCR model file was swapped or altered
            from rapidocr_onnxruntime import RapidOCR
            _ocr = RapidOCR()
    return _ocr


def ocr_image(path_or_array) -> list[dict]:
    """Return spans: text, bbox [x0,y0,x1,y1] in image pixels, confidence."""
    eng = ocr_engine()
    with _ocr_lock:
        res, _ = eng(path_or_array)
    spans = []
    for box, text, conf in res or []:
        xs = [p[0] for p in box]
        ys = [p[1] for p in box]
        text = unicodedata.normalize("NFKC", text)  # full-width brackets etc. -> plain ASCII
        spans.append({"text": text, "bbox":[min(xs), min(ys), max(xs), max(ys)], "conf": float(conf)})
    return spans


_SIZES: dict[str, int] = {}


def ollama_models() -> list[str]:
    try:
        r = requests.get(f"{OLLAMA}/api/tags", timeout=2)
        ms = r.json().get("models", [])
        _SIZES.update({m["name"]: int(m.get("size") or 0) for m in ms})
        return [m["name"] for m in ms]
    except Exception:
        return []


def pick_llm() -> str | None:
    """The model used for explanations. Prefers general text models, then the smallest one,
    so an explanation comes back in seconds on a laptop rather than minutes."""
    models = ollama_models()
    if LLM_MODEL:
        return LLM_MODEL if LLM_MODEL in models else None
    if not models:
        return None
    vis = ("vl", "llava", "vision", "moondream")
    rank = lambda m: (any(k in m.lower() for k in vis) and 1 or 0) + ("coder" in m.lower() and 2 or 0)
    general = [m for m in models if rank(m) == 0]
    pool = general or models
    return min(pool, key=lambda m: (rank(m) if not general else 0, _SIZES.get(m, 0)))


def status() -> dict:
    models = ollama_models()
    return {"ocr": "RapidOCR (ONNX, offline)", "ollama": bool(models), "models": models,
            "llm": pick_llm(), "vlm": VLM_MODEL if VLM_MODEL in models else None}


LAST_ERROR = {"msg": None}


def llm(prompt: str, system: str = "", timeout: int = 300, num_predict: int = 220) -> str | None:
    model = pick_llm()
    if not model:
        LAST_ERROR["msg"] = "No local LLM available (start Ollama). Template explanation shown."
        return None
    from . import modelguard
    try:
        modelguard.verify_llm(OLLAMA, model)
    except modelguard.ModelIntegrityError as e:
        LAST_ERROR["msg"] = f"Refused: {e}. Template explanation shown."
        return None
    try:
        r = requests.post(f"{OLLAMA}/api/generate", timeout=timeout, json={
            "model": model, "prompt": prompt, "system": system, "stream": False, "keep_alive": "30m",
            "options": {"temperature": 0.1, "num_predict": num_predict}})
        return r.json().get("response", "").strip() or None
    except requests.Timeout:
        LAST_ERROR["msg"] = f"The local model {model} took too long on this computer. Try a smaller model (set TRACESURE_LLM)."
    except Exception as e:
        LAST_ERROR["msg"] = f"Local model error: {e}"
    return None


def vlm_extract(image_path: str, fields: list[str]) -> dict | None:
    """Ask a local vision-language model to read certificate fields (used only if TRACESURE_VLM is set)."""
    model = VLM_MODEL if VLM_MODEL in ollama_models() else None
    if not model:
        return None
    from . import modelguard
    try:
        modelguard.verify_llm(OLLAMA, model)
    except modelguard.ModelIntegrityError:
        return None
    with open(image_path, "rb") as f:
        img = base64.b64encode(f.read()).decode()
    prompt = ("Read this BSA Section 63 certificate (it may be in Hindi and English). Return only JSON with keys: "
              + ", ".join(fields) + ". Use null when a field is blank. Copy hash values exactly.")
    try:
        r = requests.post(f"{OLLAMA}/api/generate", timeout=180, json={
            "model": model, "prompt": prompt, "images": [img], "stream": False, "format": "json",
            "options": {"temperature": 0}})
        return json.loads(r.json().get("response", "{}"))
    except Exception:
        return None
