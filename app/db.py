"""SQLite storage. Rows hold JSON columns so the schema stays small for the MVP."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path

from .db_paths import DATA, ROOT
from . import vault
DB_PATH = DATA / "tracesure.db"

_lock = threading.RLock()

SCHEMA = """
create table if not exists cases(id text primary key, name text, created text, status text, info text);
create table if not exists files(id text primary key, case_id text, evd_uuid text, name text, rel_path text,
  stored_path text, size integer, md5 text, sha1 text, sha256 text, kind text, role text, media text);
create table if not exists documents(id text primary key, case_id text, name text, rel_path text, stored_path text,
  sha256 text, doc_type text, method text, pages text, spans text);
create table if not exists records(id text primary key, case_id text, doc_id text, kind text, data text, sources text);
create table if not exists links(id text primary key, case_id text, a_type text, a_id text, b_type text, b_id text,
  tier integer, rule text, score real, status text, detail text);
create table if not exists findings(id text primary key, case_id text, rule text, severity text, data text,
  status text, note text);
create table if not exists audit(seq integer primary key autoincrement, case_id text, ts text, actor text,
  action text, payload text, prev_hash text, hash text);
create table if not exists reports(id text primary key, case_id text, created text, sha256 text,
  content_hash text, path text);
"""

JSON_COLS = {"info", "media", "pages", "spans", "data", "sources", "detail", "payload"}


def conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


with conn() as _c:
    _c.executescript(SCHEMA)


def _enc(v, col: str = ""):
    if isinstance(v, (dict, list)):
        v = json.dumps(v, ensure_ascii=False)
    if col in JSON_COLS and isinstance(v, str):
        v = vault.enc_field(v)  # sensitive JSON columns are encrypted at rest
    return v


def seal_text(v: str) -> str:
    return vault.enc_field(v)


def insert(table: str, row: dict):
    cols = ",".join(row)
    q = ",".join("?" for _ in row)
    with _lock, conn() as c:
        c.execute(f"insert or replace into {table}({cols}) values({q})", [_enc(v, k) for k, v in row.items()])


def insert_many(table: str, rows: list[dict]):
    """Many rows in one transaction (a 7,000-row CDR would otherwise be 7,000 commits)."""
    if not rows:
        return
    cols = list(rows[0])
    q = f"insert or replace into {table}({','.join(cols)}) values({','.join('?' for _ in cols)})"
    with _lock, conn() as c:
        c.executemany(q, [[_enc(r.get(k), k) for k in cols] for r in rows])


def update(table: str, key: str, row: dict):
    sets = ",".join(f"{k}=?" for k in row)
    with _lock, conn() as c:
        c.execute(f"update {table} set {sets} where id=?", [_enc(v, k) for k, v in row.items()] + [key])


def _dec(r: sqlite3.Row) -> dict:
    d = dict(r)
    for k in JSON_COLS & d.keys():
        if isinstance(d[k], str) and d[k].startswith(vault.FIELD_PREFIX):
            d[k] = vault.dec_field(d[k])
        if isinstance(d[k], str) and d[k][:1] in "[{":
            d[k] = json.loads(d[k])
    return d


def select(table: str, where: str = "1=1", args=(), order: str = "") -> list[dict]:
    with _lock, conn() as c:
        rows = c.execute(f"select * from {table} where {where} {('order by ' + order) if order else ''}", args).fetchall()
    return [_dec(r) for r in rows]


def one(table: str, where: str, args=()) -> dict | None:
    r = select(table, where, args)
    return r[0] if r else None


def delete_case_rows(case_id: str):
    with _lock, conn() as c:
        for t in ["files", "documents", "records", "links", "findings", "ai_outputs"]:
            c.execute(f"delete from {t} where case_id=?", (case_id,))


def update_by(table: str, keycol: str, key, row: dict):
    sets = ",".join(f"{k}=?" for k in row)
    with _lock, conn() as c:
        c.execute(f"update {table} set {sets} where {keycol}=?", [_enc(v, k) for k, v in row.items()] + [key])
