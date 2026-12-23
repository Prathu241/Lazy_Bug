"""AI model integrity (security layer 4) and no-egress check (layer 1).

models.lock.json records the SHA-256 of every OCR model file and the content digest of every
local LLM.  Before a model is used its hash is recomputed; a model that is missing from the
lock or whose hash changed is refused, and the pipeline stops (fail closed).

  python -m app.modelguard pin      # record the current models (run once by the administrator)
  python -m app.modelguard check    # show the status
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from .db_paths import ROOT

LOCK = ROOT / "models.lock.json"
MODELS = ROOT / "models"


def _local_models() -> list[str]:
    """Model weight files shipped in tracesure/models (YOLO ONNX, Whisper)."""
    if not MODELS.exists():
        return []
    return sorted(p.relative_to(MODELS).as_posix() for p in MODELS.rglob("*")
                  if p.is_file() and p.suffix in (".onnx", ".bin", ".npz"))


def verify_local(rel: str):
    want = _lock().get("local", {}).get(rel)
    if not want:
        raise ModelIntegrityError(f"model {rel} is not pinned (administrator: python -m app.modelguard pin)")
    if not (MODELS / rel).exists():
        raise ModelIntegrityError(f"pinned model {rel} is missing")
    key = "local:" + rel
    if _cache.get(key) is None:
        _cache[key] = _sha256(MODELS / rel) == want
    if not _cache[key]:
        raise ModelIntegrityError(f"model {rel} has changed since it was pinned; refusing to use it")


class ModelIntegrityError(Exception):
    pass


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while c := f.read(1 << 20):
            h.update(c)
    return h.hexdigest()


def ocr_model_files() -> list[Path]:
    import rapidocr_onnxruntime
    return sorted((Path(rapidocr_onnxruntime.__file__).parent / "models").glob("*.onnx"))


def assert_local(url: str):
    """The AI server must be on this machine: refuse any address that is not loopback."""
    host = urlparse(url).hostname or ""
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(host, None)}
    except socket.gaierror:
        raise ModelIntegrityError(f"cannot resolve AI host {host!r}")
    if not addrs or not all(ipaddress.ip_address(a.split("%")[0]).is_loopback for a in addrs):
        raise ModelIntegrityError(f"AI host {host!r} is not on this machine; refusing to send evidence to it")


def _ollama_digests(base: str) -> dict:
    import requests
    try:
        r = requests.get(f"{base}/api/tags", timeout=2)
        return {m["name"]: m.get("digest", "") for m in r.json().get("models", [])}
    except Exception:
        return {}


def _lock() -> dict:
    return json.loads(LOCK.read_text(encoding="utf-8")) if LOCK.exists() else {}


def pin(base: str) -> dict:
    assert_local(base)
    data = {"pinned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ocr": {p.name: _sha256(p) for p in ocr_model_files()},
            "llm": _ollama_digests(base),
            "local": {rel: _sha256(MODELS / rel) for rel in _local_models()}}
    LOCK.write_text(json.dumps(data, indent=2), encoding="utf-8")
    _cache.clear()
    return data


_cache: dict = {}


def verify_ocr():
    """Raise unless every OCR model file matches the lock."""
    if "ocr" in _cache:
        if _cache["ocr"] is not True:
            raise ModelIntegrityError(_cache["ocr"])
        return
    lock = _lock().get("ocr")
    err = None
    if not lock:
        err = "OCR models are not pinned (run: python -m app.modelguard pin)"
    else:
        files = {p.name: p for p in ocr_model_files()}
        for name, digest in lock.items():
            if name not in files:
                err = f"pinned OCR model {name} is missing"
                break
            if _sha256(files[name]) != digest:
                err = f"OCR model {name} has changed since it was pinned; refusing to use it"
                break
        else:
            extra = set(files) - set(lock)
            if extra:
                err = f"unpinned OCR model files present: {', '.join(sorted(extra))}"
    _cache["ocr"] = err or True
    if err:
        raise ModelIntegrityError(err)


def verify_llm(base: str, model: str):
    assert_local(base)
    want = _lock().get("llm", {}).get(model)
    if not want:
        raise ModelIntegrityError(f"local model {model} is not pinned")
    got = _ollama_digests(base).get(model)
    if got != want:
        raise ModelIntegrityError(f"local model {model} digest changed since it was pinned; refusing to use it")


def status(base: str) -> dict:
    lock = _lock()
    out = {"lock_file": LOCK.name, "pinned_at": lock.get("pinned_at"), "models": []}
    try:
        files = {p.name: p for p in ocr_model_files()}
    except Exception:
        files = {}
    for name in sorted(set(files) | set(lock.get("ocr", {}))):
        want = lock.get("ocr", {}).get(name)
        got = _sha256(files[name]) if name in files else None
        out["models"].append({"type": "OCR (ONNX)", "name": name, "pinned": want, "current": got,
                              "ok": bool(want) and want == got})
    for rel in sorted(set(_local_models()) | set(lock.get("local", {}))):
        want = lock.get("local", {}).get(rel)
        got = _sha256(MODELS / rel) if (MODELS / rel).exists() else None
        kind = "Vision (YOLO ONNX)" if rel.endswith(".onnx") else "Speech (Whisper)"
        out["models"].append({"type": kind, "name": rel, "pinned": want, "current": got, "ok": bool(want) and want == got})
    live = _ollama_digests(base)
    for name in sorted(set(live) | set(lock.get("llm", {}))):
        want, got = lock.get("llm", {}).get(name), live.get(name)
        out["models"].append({"type": "LLM (Ollama)", "name": name, "pinned": want, "current": got,
                              "ok": bool(want) and want == got,
                              "note": None if got else "not running now"})
    try:
        assert_local(base)
        out["ai_host"] = {"url": base, "local": True}
    except ModelIntegrityError as e:
        out["ai_host"] = {"url": base, "local": False, "error": str(e)}
    return out


if __name__ == "__main__":
    from .ai import OLLAMA
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    if cmd == "pin":
        d = pin(OLLAMA)
        print(f"Pinned {len(d['ocr'])} OCR model files and {len(d['llm'])} local LLMs into {LOCK}")
    else:
        for m in status(OLLAMA)["models"]:
            print(("OK      " if m["ok"] else "REFUSED ") + f"{m['type']:14} {m['name']}")
