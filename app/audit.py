"""Hash-chained audit log: each event stores the hash of the previous one."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from . import db

GENESIS = "0" * 64


def _digest(prev: str, ts: str, actor: str, action: str, payload: dict) -> str:
    body = json.dumps({"prev": prev, "ts": ts, "actor": actor, "action": action, "payload": payload},
                      sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(body.encode()).hexdigest()


def log(case_id: str, action: str, payload: dict | None = None, actor: str = "system") -> str:
    payload = payload or {}
    with db._lock:
        last = db.select("audit", "case_id=?", (case_id,), "seq desc limit 1")
        prev = last[0]["hash"] if last else GENESIS
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        h = _digest(prev, ts, actor, action, payload)
        with db.conn() as c:
            c.execute("insert into audit(case_id,ts,actor,action,payload,prev_hash,hash) values(?,?,?,?,?,?,?)",
                      (case_id, ts, actor, action, db.seal_text(json.dumps(payload, ensure_ascii=False)), prev, h))
    return h


def events(case_id: str) -> list[dict]:
    return db.select("audit", "case_id=?", (case_id,), "seq")


def verify(case_id: str) -> dict:
    prev = GENESIS
    evs = events(case_id)
    for e in evs:
        payload = e["payload"] if isinstance(e["payload"], dict) else json.loads(e["payload"] or "{}")
        if e["prev_hash"] != prev or _digest(prev, e["ts"], e["actor"], e["action"], payload) != e["hash"]:
            return {"valid": False, "broken_at": e["seq"], "count": len(evs)}
        prev = e["hash"]
    return {"valid": True, "count": len(evs), "head": prev}
