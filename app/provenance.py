"""Provenance for every AI / analysis output: AI results get their own chain of custody.

Each output is stored as a derived item with: the SHA-256 of the input evidence, the model name
and the SHA-256 of the model file, the parameters, the time, and the SHA-256 of the output itself.
The same record goes into the hash-chained audit log, so anyone can later re-run the same model
on the same input and check that the output hash matches.  Outputs are never mixed with evidence.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone

from . import audit, db

with db.conn() as _c:
    _c.execute("create table if not exists ai_outputs(id text primary key, case_id text, file_id text, kind text, "
               "created text, input_sha256 text, output_sha256 text, detail text, data text)")


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")


def model_hash(name: str) -> str | None:
    """SHA-256 of the pinned model file(s) behind a model name, from models.lock.json."""
    from . import modelguard
    lock = modelguard._lock()
    if name in lock.get("local", {}):
        return lock["local"][name]
    if name in lock.get("llm", {}):
        return lock["llm"][name]
    ocr = lock.get("ocr", {})
    if name == "rapidocr" and ocr:
        return hashlib.sha256(_canon(ocr)).hexdigest()
    return None


def record(case_id: str, kind: str, file_id: str | None, input_sha256: str | None, models: list[str],
           params: dict, output, actor: str = "system", reproducible: bool = True) -> dict:
    out_sha = hashlib.sha256(_canon(output)).hexdigest()
    detail = {"models": [{"name": m, "sha256": model_hash(m)} for m in models], "params": params,
              "derived": True, "note": "AI/analysis output: an indicator for human review, not evidence.",
              "reproducible": reproducible}
    if not reproducible:
        # Recording the inputs, the model hash and the parameters is only half of reproducibility:
        # it also matters whether re-running them returns the same answer.  Speech decoding
        # retries a failed window by sampling, which is random and cannot be seeded, so two runs
        # of the same audio differ.  Saying so here is what stops output_sha256 from being read
        # as a promise the pipeline cannot keep.
        detail["reproducibility_note"] = (
            "Re-running this step on the same input may produce a different output: the decoder "
            "retries unclear audio by sampling, which is not seeded. output_sha256 fixes what this "
            "run produced; it does not predict what a re-run will produce.")
    row = {"id": "AIO-" + uuid.uuid4().hex[:10], "case_id": case_id, "file_id": file_id, "kind": kind,
           "created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "input_sha256": input_sha256,
           "output_sha256": out_sha, "detail": detail, "data": output}
    db.insert("ai_outputs", row)
    audit.log(case_id, "ai.output_recorded", {"id": row["id"], "kind": kind, "file": file_id, "input_sha256": input_sha256,
                                              "models": detail["models"], "output_sha256": out_sha}, actor=actor)
    return row


def verify(row: dict) -> bool:
    return hashlib.sha256(_canon(row["data"])).hexdigest() == row["output_sha256"]
