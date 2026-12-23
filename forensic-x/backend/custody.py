"""Append-only chain of custody.

Every event stores the SHA-256 of the previous event, so removing or editing any past event breaks
the chain and verify() reports exactly where.  The database also refuses UPDATE and DELETE on this
table (triggers in db.py)."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from . import db

GENESIS = "0" * 64


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _digest(ts, case_id, acq_id, actor, event, detail, prev) -> str:
    body = json.dumps([ts, case_id, acq_id, actor, event, detail, prev], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def log(event: str, detail: dict | None = None, case_id: str | None = None, acq_id: str | None = None,
        actor: str = "examiner") -> dict:
    with db._lock:
        last = db.select("custody", order="seq desc limit 1")
        prev = last[0]["hash"] if last else GENESIS
        ts = now()
        d = json.dumps(detail or {}, sort_keys=True)
        h = _digest(ts, case_id, acq_id, actor, event, d, prev)
        db.insert("custody", {"ts": ts, "case_id": case_id, "acq_id": acq_id, "actor": actor, "event": event,
                              "detail": d, "prev_hash": prev, "hash": h})
        return {"event": event, "hash": h}


def verify() -> dict:
    rows = db.select("custody", order="seq")
    prev = GENESIS
    for r in rows:
        d = r["detail"] if isinstance(r["detail"], str) else json.dumps(r["detail"], sort_keys=True)
        if r["prev_hash"] != prev or _digest(r["ts"], r["case_id"], r["acq_id"], r["actor"], r["event"], d, prev) != r["hash"]:
            return {"intact": False, "events": len(rows), "broken_at": r["seq"]}
        prev = r["hash"]
    return {"intact": True, "events": len(rows), "head": prev}
