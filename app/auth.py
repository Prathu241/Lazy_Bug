"""Login, sessions and roles (security layer 2).

Roles
  admin   manage users and everything below
  expert  forensic expert: run cases, review findings and links, AI explanations, reports, §63 drafts, seals
  io      investigating officer: run cases, review findings, generate reports
  pp      public prosecutor: read-only, download reports and seals

Passwords are stored as scrypt hashes.  Sessions are random 256-bit tokens kept only as SHA-256
hashes in the database, sent in an HttpOnly SameSite=Strict cookie, and expire after 8 hours.
Five wrong passwords lock the account for 10 minutes.  Logins, failures and user changes go to
the hash-chained audit log under case "system".
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from datetime import datetime, timezone

from . import audit, db

ROLES = {
    "admin": "Administrator",
    "expert": "Forensic expert",
    "io": "Investigating officer",
    "pp": "Public prosecutor",
}
SESSION_HOURS = 8
MAX_FAILS, LOCK_SECONDS = 5, 600
COOKIE = "ts_session"

with db.conn() as _c:
    _c.executescript("""
    create table if not exists users(username text primary key, name text, role text, pw text,
      created text, active integer, fails integer default 0, locked_until real default 0);
    create table if not exists sessions(token_hash text primary key, username text, expires real, created text);
    """)


def _hash_pw(pw: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${h.hex()}"


def _check_pw(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
    except ValueError:
        return False
    return hmac.compare_digest(_hash_pw(pw, bytes.fromhex(salt)).split("$")[2], h)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def validate_password(pw: str):
    if len(pw) < 10 or pw.isalpha() or pw.isdigit():
        raise ValueError("password must be at least 10 characters and mix letters with digits or symbols")


def create_user(username: str, name: str, role: str, pw: str, by: str = "system"):
    if role not in ROLES:
        raise ValueError("unknown role")
    if not username.isidentifier() and not username.replace(".", "").isalnum():
        raise ValueError("username may contain letters, digits, dot and underscore")
    if db.one("users", "username=?", (username,)):
        raise ValueError("user already exists")
    validate_password(pw)
    db.insert("users", {"username": username, "name": name, "role": role, "pw": _hash_pw(pw),
                        "created": _now(), "active": 1, "fails": 0, "locked_until": 0})
    audit.log("system", "user.created", {"user": username, "role": role}, actor=by)


def bootstrap():
    """First start: create one account per role with random passwords, written to a local file."""
    if db.select("users"):
        return None
    lines = ["TraceSure first-run accounts. Sign in as admin, change these passwords, then delete this file.", ""]
    for u, role in [("admin", "admin"), ("expert1", "expert"), ("io1", "io"), ("pp1", "pp")]:
        pw = secrets.token_urlsafe(9) + "-7"
        create_user(u, ROLES[role], role, pw)
        lines.append(f"{u:9} {ROLES[role]:22} {pw}")
    out = db.DATA / "keys" / "initial_accounts.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def login(username: str, pw: str, ip: str = "") -> str:
    u = db.one("users", "username=?", (username,))
    if u and u["locked_until"] and u["locked_until"] > time.time():
        audit.log("system", "login.locked", {"user": username, "ip": ip}, actor=username)
        raise PermissionError("account locked after repeated failures; try again in a few minutes")
    if not u or not u["active"] or not _check_pw(pw, u["pw"]):
        if u:
            fails = (u["fails"] or 0) + 1
            db.update_by("users", "username", username, {
                "fails": 0 if fails >= MAX_FAILS else fails,
                "locked_until": time.time() + LOCK_SECONDS if fails >= MAX_FAILS else 0})
        audit.log("system", "login.failed", {"user": username, "ip": ip}, actor=username or "?")
        raise PermissionError("wrong username or password")
    db.update_by("users", "username", username, {"fails": 0, "locked_until": 0})
    token = secrets.token_urlsafe(32)
    db.insert("sessions", {"token_hash": hashlib.sha256(token.encode()).hexdigest(), "username": username,
                           "expires": time.time() + SESSION_HOURS * 3600, "created": _now()})
    audit.log("system", "login.ok", {"user": username, "role": u["role"], "ip": ip}, actor=username)
    return token


def session_user(token: str | None) -> dict | None:
    if not token:
        return None
    th = hashlib.sha256(token.encode()).hexdigest()
    s = db.one("sessions", "token_hash=?", (th,))
    if not s or s["expires"] < time.time():
        return None
    u = db.one("users", "username=?", (s["username"],))
    if not u or not u["active"]:
        return None
    return {"username": u["username"], "name": u["name"], "role": u["role"], "role_name": ROLES[u["role"]]}


def logout(token: str | None):
    if token:
        with db._lock, db.conn() as c:
            c.execute("delete from sessions where token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))


def change_password(username: str, old: str, new: str):
    u = db.one("users", "username=?", (username,))
    if not u or not _check_pw(old, u["pw"]):
        raise PermissionError("current password is wrong")
    validate_password(new)
    db.update_by("users", "username", username, {"pw": _hash_pw(new)})
    with db._lock, db.conn() as c:
        c.execute("delete from sessions where username=?", (username,))
    audit.log("system", "user.password_changed", {"user": username}, actor=username)


def set_active(username: str, active: bool, by: str):
    db.update_by("users", "username", username, {"active": 1 if active else 0})
    if not active:
        with db._lock, db.conn() as c:
            c.execute("delete from sessions where username=?", (username,))
    audit.log("system", "user.enabled" if active else "user.disabled", {"user": username}, actor=by)


def list_users() -> list[dict]:
    return [{k: u[k] for k in ("username", "name", "role", "created", "active")} for u in db.select("users", order="created")]


# ---------- permissions ----------
# (method, path prefix) -> roles allowed.  The first matching entry wins; anything not listed
# requires a signed-in user of any role for GET and the admin role otherwise (deny by default).
ALL = set(ROLES)
RULES = [
    ("POST", "/api/cases/demo", {"admin", "expert", "io"}),
    ("POST", "/api/cases/upload", {"admin", "expert", "io"}),
    ("POST", "/api/cases/demo-chronos", {"admin", "expert", "io"}),
    ("POST", "/api/cases/", None),  # resolved per action below
    ("POST", "/api/users", {"admin"}),
    ("GET", "/api/users", {"admin"}),
    ("POST", "/api/verify-report", ALL),
    ("POST", "/api/me/password", ALL),
]
CASE_ACTIONS = {
    "/report": {"admin", "expert", "io"},
    "/seal": {"admin", "expert"},
    "/ai-explain": {"admin", "expert", "io"},
    "/reverify": {"admin", "expert", "io"},
    "/enhance": {"admin", "expert", "io"},
    "/describe": {"admin", "expert", "io"},
    "/describe-all": {"admin", "expert", "io"},
    "/carve": {"admin", "expert"},
}
# reviewing: experts and admins decide on links; officers may also decide on findings
REVIEW = {"findings": {"admin", "expert", "io"}, "links": {"admin", "expert"}}


def allowed(method: str, path: str, role: str) -> bool:
    if method in ("GET", "HEAD"):
        for m, pre, roles in RULES:
            if m == "GET" and path.startswith(pre):
                return role in roles
        return True
    if path.startswith("/api/cases/") and not path.startswith(("/api/cases/demo", "/api/cases/upload")):
        if "/claims/" in path or path.endswith("/chat"):  # questions change nothing; every role may ask
            return role in ALL
        if "/time-anchors" in path:  # officer-confirmed time references for Chronos
            return role in {"admin", "expert", "io"}
        if "/signed-certificate/" in path:  # upload of a DSC-signed §63 certificate
            return role in {"admin", "expert", "io"}
        if path.endswith("/review"):
            kind = "links" if "/links/" in path else "findings"
            return role in REVIEW[kind]
        for suffix, roles in CASE_ACTIONS.items():
            if path.endswith(suffix):
                return role in roles
        return role == "admin"
    for m, pre, roles in RULES:
        if m == method and roles is not None and path.startswith(pre):
            return role in roles
    return role == "admin"
