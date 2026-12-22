"""Encryption at rest (security layer 3).

Every stored evidence copy, rendered page, report, seal bundle and sensitive database field is
encrypted with AES-256-GCM.

Key hierarchy
  master key (32 bytes)  -- protected by Windows DPAPI (tied to this Windows user account),
                            or by the TRACESURE_MASTER_KEY environment variable (hex) elsewhere
  per-file data key      -- random for every file, stored wrapped (encrypted) by the master key
                            in the file's own header

File format  "TSE1" | wrapped key (12 nonce + 48) | chunks
  chunk = 4-byte length | AES-GCM(ciphertext + tag)
  The nonce is derived from a random prefix + chunk counter, and the associated data marks the
  chunk index and whether it is the last one, so chunks cannot be reordered, dropped or truncated
  without decryption failing.  GCM's tag means any changed byte is detected on read.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import os
import struct
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .db_paths import DATA

KEY_DIR = DATA / "keys"
MASTER_FILE = KEY_DIR / "master.key.dpapi"
MAGIC = b"TSE1"
FIELD_PREFIX = "enc1:"
CHUNK = 4 * 1024 * 1024


class TamperError(Exception):
    """Stored ciphertext failed authentication: it was altered, truncated or the key is wrong."""


# ---------- master key protection ----------
class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(data, len(data))
    inp = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = _Blob()
    entropy_raw = b"TraceSure master key v1"
    ebuf = ctypes.create_string_buffer(entropy_raw, len(entropy_raw))
    ent = _Blob(len(entropy_raw), ctypes.cast(ebuf, ctypes.POINTER(ctypes.c_char)))
    if protect:
        ok = crypt32.CryptProtectData(ctypes.byref(inp), "TraceSure", ctypes.byref(ent), None, None, 0x1, ctypes.byref(out))
    else:
        ok = crypt32.CryptUnprotectData(ctypes.byref(inp), None, ctypes.byref(ent), None, None, 0x1, ctypes.byref(out))
    if not ok:
        raise OSError("DPAPI call failed: the master key belongs to a different Windows account or was altered")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def _load_master() -> tuple[bytes, str]:
    env = os.environ.get("TRACESURE_MASTER_KEY")
    if env:
        k = bytes.fromhex(env)
        if len(k) != 32:
            raise ValueError("TRACESURE_MASTER_KEY must be 64 hex characters")
        return k, "environment variable"
    if sys.platform != "win32":
        raise RuntimeError("Set TRACESURE_MASTER_KEY (64 hex chars) on non-Windows systems")
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    if MASTER_FILE.exists():
        return _dpapi(MASTER_FILE.read_bytes(), protect=False), "Windows DPAPI"
    k = AESGCM.generate_key(256)
    MASTER_FILE.write_bytes(_dpapi(k, protect=True))
    return k, "Windows DPAPI"


_MASTER, KEY_PROTECTION = _load_master()
_MK = AESGCM(_MASTER)
KEY_ID = hashlib.sha256(b"key-id" + _MASTER).hexdigest()[:16]


def _wrap(dek: bytes) -> bytes:
    n = os.urandom(12)
    return n + _MK.encrypt(n, dek, b"TSE1-dek")


def _unwrap(blob: bytes) -> bytes:
    try:
        return _MK.decrypt(blob[:12], blob[12:], b"TSE1-dek")
    except InvalidTag:
        raise TamperError("file key could not be unwrapped")


WRAPPED_LEN = 12 + 32 + 16


# ---------- streaming file encryption ----------
class Writer:
    """Write plaintext in pieces; the output on disk is encrypted."""

    def __init__(self, path: Path):
        self.f = open(path, "wb")
        self.dek = AESGCM.generate_key(256)
        self.g = AESGCM(self.dek)
        self.prefix = os.urandom(8)
        self.i = 0
        self.buf = b""
        self.f.write(MAGIC + _wrap(self.dek) + self.prefix)

    def _emit(self, data: bytes, last: bool):
        nonce = self.prefix + struct.pack(">I", self.i)
        ct = self.g.encrypt(nonce, data, struct.pack(">I?", self.i, last))
        self.f.write(struct.pack(">I", len(ct)) + ct)
        self.i += 1

    def write(self, data: bytes):
        self.buf += data
        while len(self.buf) > CHUNK:
            self._emit(self.buf[:CHUNK], False)
            self.buf = self.buf[CHUNK:]

    def close(self):
        self._emit(self.buf, True)
        self.f.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def iter_plain(path: str | Path):
    """Yield decrypted chunks, raising TamperError on any alteration."""
    with open(path, "rb") as f:
        if f.read(4) != MAGIC:
            raise TamperError("not a TraceSure encrypted file")
        g = AESGCM(_unwrap(f.read(WRAPPED_LEN)))
        prefix = f.read(8)
        i = 0
        while True:
            hdr = f.read(4)
            if len(hdr) < 4:
                raise TamperError("encrypted file is truncated")
            ct = f.read(struct.unpack(">I", hdr)[0])
            nonce = prefix + struct.pack(">I", i)
            for last in (False, True):
                try:
                    pt = g.decrypt(nonce, ct, struct.pack(">I?", i, last))
                    break
                except InvalidTag:
                    pt = None
            if pt is None:
                raise TamperError(f"chunk {i} failed authentication (altered or reordered)")
            yield pt
            if last:
                if f.read(1):
                    raise TamperError("extra data after the final chunk")
                return
            i += 1


def encrypt_bytes(data: bytes, path: Path):
    with Writer(path) as w:
        w.write(data)


def decrypt_bytes(path: str | Path) -> bytes:
    return b"".join(iter_plain(path))


def encrypt_file_inplace(path: Path) -> Path:
    """Encrypt a plaintext file to <path>.enc and remove the plaintext."""
    out = path.with_name(path.name + ".enc")
    with open(path, "rb") as fi, Writer(out) as w:
        while c := fi.read(CHUNK):
            w.write(c)
    path.unlink()
    return out


@contextmanager
def plaintext_copy(path: str | Path, suffix: str = ""):
    """Decrypt to a short-lived temp file (for tools that need a path), then delete it."""
    fd, tmp = tempfile.mkstemp(prefix="ts_", suffix=suffix)
    try:
        with os.fdopen(fd, "wb") as fo:
            for c in iter_plain(path):
                fo.write(c)
        yield tmp
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


def is_encrypted(path: str | Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) == MAGIC
    except OSError:
        return False


# ---------- database field encryption ----------
def enc_field(text: str) -> str:
    n = os.urandom(12)
    return FIELD_PREFIX + base64.b64encode(n + _MK.encrypt(n, text.encode("utf-8"), b"TSE1-field")).decode()


def dec_field(value: str) -> str:
    raw = base64.b64decode(value[len(FIELD_PREFIX):])
    try:
        return _MK.decrypt(raw[:12], raw[12:], b"TSE1-field").decode("utf-8")
    except InvalidTag:
        raise TamperError("database field failed authentication")


def info() -> dict:
    return {"algorithm": "AES-256-GCM (chunked, authenticated)", "key_protection": KEY_PROTECTION,
            "key_id": KEY_ID, "per_file_keys": True,
            "covers": ["evidence copies", "rendered pages and frames", "reports", "seal bundles",
                       "seal signing key", "database JSON fields and audit payloads"]}
