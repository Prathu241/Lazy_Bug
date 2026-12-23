"""FORENSIC-X storage: its own SQLite database, separate from TraceSure's.

Tables
  cases         investigation cases
  acquisitions  one row per imaging job (source, output, hashes, sector counts, status)
  chunks        per-chunk SHA-256 of source and image (chunk-level verification)
  bad_sectors   every sector that could not be read
  analyses      partition / filesystem analysis results (JSON)
  carved        file-carving results
  reconstructions  fragment analysis / reconstruction results (JSON)
  custody       append-only, hash-chained chain-of-custody events (see custody.py)
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("FORENSICX_DATA", ROOT / "data"))
DB_PATH = DATA / "forensicx.db"
_lock = threading.RLock()

SCHEMA = """
create table if not exists cases(id text primary key, name text, examiner text, created text, notes text);
create table if not exists acquisitions(
  id text primary key, case_id text, evidence_id text, source_path text, source_kind text,
  source_info text, output_path text, output_format text, sector_size integer, total_sectors integer,
  sectors_read integer default 0, bytes_acquired integer default 0, bad_sector_count integer default 0,
  source_sha256 text, image_sha256 text, source_rehash_sha256 text,
  status text, verification text, message text, started text, completed text);
create table if not exists chunks(acq_id text, idx integer, offset integer, length integer,
  source_sha256 text, image_sha256 text, bad_sectors integer, primary key(acq_id, idx));
create table if not exists bad_sectors(acq_id text, sector integer, error text);
create table if not exists analyses(id text primary key, acq_id text, created text, result text);
create table if not exists reconstructions(id text primary key, acq_id text, created text, result text);
create table if not exists carved(id text primary key, acq_id text, created text, ftype text, offset integer,
  length integer, status text, method text, sha256 text, path text, detail text);
create table if not exists custody(seq integer primary key autoincrement, ts text, case_id text, acq_id text,
  actor text, event text, detail text, prev_hash text, hash text);
create trigger if not exists custody_no_update before update on custody
  begin select raise(abort, 'chain of custody is append-only'); end;
create trigger if not exists custody_no_delete before delete on custody
  begin select raise(abort, 'chain of custody is append-only'); end;
"""


def conn() -> sqlite3.Connection:
    DATA.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


def init():
    with _lock, conn() as c:
        c.executescript(SCHEMA)


def _row(r):
    if r is None:
        return None
    d = dict(r)
    for k in ("source_info", "result", "detail", "verification"):
        if isinstance(d.get(k), str) and d[k][:1] in "{[":
            try:
                d[k] = json.loads(d[k])
            except ValueError:
                pass
    return d


def _val(v):
    return json.dumps(v) if isinstance(v, (dict, list)) else v


def insert(table: str, row: dict):
    with _lock, conn() as c:
        keys = list(row)
        c.execute(f"insert into {table}({','.join(keys)}) values({','.join('?' * len(keys))})",
                  [_val(row[k]) for k in keys])


def insert_many(table: str, rows: list[dict]):
    """Many rows in one transaction: an 800 GB image has 800,000 chunk rows."""
    if not rows:
        return
    keys = list(rows[0])
    with _lock, conn() as c:
        c.executemany(f"insert into {table}({','.join(keys)}) values({','.join('?' * len(keys))})",
                      [[_val(r[k]) for k in keys] for r in rows])


def update(table: str, key: str, kv, row: dict):
    if table == "custody":
        raise PermissionError("chain of custody is append-only")
    with _lock, conn() as c:
        c.execute(f"update {table} set {','.join(k + '=?' for k in row)} where {key}=?",
                  [_val(v) for v in row.values()] + [kv])


def select(table: str, where: str = "1", args=(), order: str | None = None) -> list[dict]:
    with _lock, conn() as c:
        q = f"select * from {table} where {where}" + (f" order by {order}" if order else "")
        return [_row(r) for r in c.execute(q, args).fetchall()]


def one(table: str, where: str, args=()) -> dict | None:
    r = select(table, where, args)
    return r[0] if r else None
