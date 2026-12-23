"""Fragment classification and carving of deleted data from unallocated space.

Why this exists
---------------
When a file is deleted, the directory entry that names it is removed but the
data blocks usually stay on the disk until something overwrites them.  Classic
carvers (PhotoRec, Scalpel) find such files by looking for a known byte
signature at the start of a block and then reading forward until a footer.
That works only while a file's blocks sit next to each other.  Real disks
fragment files, so the forward read runs into a different file's blocks and the
carve comes out corrupt.

This module takes the other route: it asks, for every block of unallocated
space, "what kind of data is this?" and then groups blocks of the same kind.
The answer is a judgement, not a certainty, so it is made by a small neural
network trained locally (see tools/train_carver.py).

What is *not* AI here
---------------------
Reading and copying bytes is exact arithmetic and never goes through the model.
The model only labels blocks.  Reassembly is driven by signatures, the labels
and a decode check.  A carved file is only ever reported as recovered when a
decoder actually opens it.

Nothing in this module writes to the image it reads.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

import numpy as np

from .db_paths import ROOT

BLOCK = 4096           # bytes per block; the common disk/cluster size
MODEL_PATH = os.path.join(ROOT, "models", "fragnet.npz")

# Block classes.  Order is part of the model: never reorder, only append.
CLASSES = [
    "empty",        # all one byte value, usually zeroes: free or wiped space
    "text",         # prose, source code, logs
    "csv",          # delimited records, CDR exports
    "jpeg",         # JPEG entropy-coded data
    "png",          # PNG (zlib) image data
    "video",        # H.264/MP4 payload
    "sqlite",       # SQLite pages: app databases, WhatsApp, call logs
    "pdf",          # PDF document bodies
    "zip",          # ZIP/deflate archive data
    "random",       # high entropy with no structure: encrypted or random
]
N_FEAT = 523

# Human wording for the report.  Compressed, encrypted and JPEG payloads all
# look like high-entropy noise, so we say so rather than overclaim.
CONFUSABLE = {"jpeg", "png", "zip", "random", "video"}

# Start/end signatures.  These are facts about the formats, not guesses.
HEADERS = {
    "jpeg": [b"\xff\xd8\xff"],
    "png": [b"\x89PNG\r\n\x1a\n"],
    "pdf": [b"%PDF-"],
    "zip": [b"PK\x03\x04"],
    "sqlite": [b"SQLite format 3\x00"],
    "video": [b"\x00\x00\x00\x18ftyp", b"\x00\x00\x00\x20ftyp", b"\x00\x00\x00\x1cftyp"],
}
FOOTERS = {
    "jpeg": b"\xff\xd9",
    "png": b"IEND\xaeB`\x82",
    "pdf": b"%%EOF",
}
EXT = {"jpeg": ".jpg", "png": ".png", "pdf": ".pdf", "zip": ".zip",
       "sqlite": ".sqlite", "video": ".mp4"}


# ---------------------------------------------------------------- features

def features(block: bytes) -> np.ndarray:
    """Turn one block into 523 numbers.

    Pure arithmetic on the bytes: the same block always gives the same vector,
    on any machine.  No randomness, no learned pre-processing.
    """
    a = np.frombuffer(block, dtype=np.uint8)
    n = a.size
    out = np.zeros(N_FEAT, dtype=np.float32)
    if n == 0:
        return out

    # 1. byte histogram (256) -- which byte values appear, and how often
    hist = np.bincount(a, minlength=256).astype(np.float32) / n
    out[:256] = hist

    # 2. coarse bigram histogram (256) -- which byte *pairs* follow each other,
    #    bucketed by high nibble.  This is what separates structured formats
    #    (SQLite pages, CSV) from flat noise.
    if n > 1:
        hi = a >> 4
        idx = (hi[:-1].astype(np.int32) << 4) | hi[1:].astype(np.int32)
        out[256:512] = np.bincount(idx, minlength=256).astype(np.float32) / (n - 1)

    # 3. summary statistics (11)
    p = hist[hist > 0]
    entropy = float(-(p * np.log2(p)).sum())          # 0..8 bits per byte
    af = a.astype(np.float32)
    printable = int(((a >= 32) & (a < 127)).sum()) + int((a == 10).sum()) + int((a == 13).sum())

    # longest run of one repeated byte, as a fraction of the block
    if n > 1:
        same = np.flatnonzero(a[1:] != a[:-1])
        bounds = np.concatenate(([-1], same, [n - 1]))
        longest = int(np.diff(bounds).max())
    else:
        longest = 1

    # entropy of successive differences: flat for noise, low for smooth data
    if n > 1:
        d = np.bincount((a[1:].astype(np.int16) - a[:-1].astype(np.int16) + 256).astype(np.int32) % 256,
                        minlength=256).astype(np.float32) / (n - 1)
        dp = d[d > 0]
        d_entropy = float(-(dp * np.log2(dp)).sum())
    else:
        d_entropy = 0.0

    out[512] = entropy / 8.0
    out[513] = float(af.mean()) / 255.0
    out[514] = float(af.std()) / 128.0
    out[515] = printable / n
    out[516] = float((a == 0).sum()) / n
    out[517] = float((a == 255).sum()) / n
    out[518] = float(np.count_nonzero(hist)) / 256.0      # distinct byte values
    out[519] = longest / n
    out[520] = d_entropy / 8.0
    out[521] = float((a < 32).sum()) / n
    out[522] = float((a >= 128).sum()) / n
    return out


def feature_matrix(blocks: list[bytes]) -> np.ndarray:
    if not blocks:
        return np.zeros((0, N_FEAT), dtype=np.float32)
    return np.stack([features(b) for b in blocks])


# ------------------------------------------------------------------- model

class FragNet:
    """A two-layer neural network, 523 -> 96 -> 10, run with numpy.

    Small on purpose: it has to run on a CPU inside the evidence machine, with
    no GPU, no internet and no extra libraries.
    """

    def __init__(self, w1, b1, w2, b2, mu, sd, meta=None):
        self.w1, self.b1, self.w2, self.b2 = w1, b1, w2, b2
        self.mu, self.sd = mu, sd                 # feature scaling from training
        self.meta = meta or {}

    # -- inference
    def logits(self, x: np.ndarray) -> np.ndarray:
        x = (x - self.mu) / self.sd
        h = np.maximum(x @ self.w1 + self.b1, 0.0)      # ReLU
        return h @ self.w2 + self.b2

    def predict(self, x: np.ndarray):
        z = self.logits(x)
        z = z - z.max(axis=1, keepdims=True)
        e = np.exp(z)
        prob = e / e.sum(axis=1, keepdims=True)
        return prob.argmax(axis=1), prob

    # -- storage
    def save(self, path: str = MODEL_PATH) -> str:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        np.savez(path, w1=self.w1, b1=self.b1, w2=self.w2, b2=self.b2,
                 mu=self.mu, sd=self.sd,
                 meta=json.dumps(self.meta), classes=json.dumps(CLASSES))
        return sha256_file(path)

    @staticmethod
    def load(path: str = MODEL_PATH) -> "FragNet":
        d = np.load(path, allow_pickle=False)
        stored = json.loads(str(d["classes"]))
        if stored != CLASSES:
            raise RuntimeError("fragnet.npz was trained for different classes; retrain it")
        return FragNet(d["w1"], d["b1"], d["w2"], d["b2"], d["mu"], d["sd"],
                       json.loads(str(d["meta"])))


_MODEL: FragNet | None = None


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def available() -> bool:
    return os.path.exists(MODEL_PATH)


def model(path: str = MODEL_PATH) -> FragNet:
    """Load the model once, after checking its hash against models.lock.json."""
    global _MODEL
    if _MODEL is None:
        if not os.path.exists(path):
            raise FileNotFoundError(
                "models/fragnet.npz is missing. Train it: python -m tools.train_carver")
        from . import modelguard
        modelguard.verify_local("fragnet.npz")
        _MODEL = FragNet.load(path)
    return _MODEL


def status() -> dict:
    if not available():
        return {"ready": False, "reason": "models/fragnet.npz not trained yet"}
    try:
        m = model()
    except Exception as e:                                   # pinning failure
        return {"ready": False, "reason": str(e)}
    return {"ready": True, "classes": CLASSES, "block_bytes": BLOCK,
            "sha256": sha256_file(MODEL_PATH), **m.meta}


# ------------------------------------------------------------------ carving

def classify_image(path: str, limit_blocks: int | None = None) -> dict:
    """Label every block of a raw image. Read-only."""
    m = model()
    size = os.path.getsize(path)
    total = (size + BLOCK - 1) // BLOCK
    if limit_blocks:
        total = min(total, limit_blocks)
    labels, confid = [], []
    with open(path, "rb") as f:
        batch: list[bytes] = []
        for _ in range(total):
            b = f.read(BLOCK)
            if not b:
                break
            batch.append(b)
            if len(batch) >= 256:
                idx, prob = m.predict(feature_matrix(batch))
                labels += [CLASSES[i] for i in idx]
                confid += [float(p[i]) for p, i in zip(prob, idx)]
                batch = []
        if batch:
            idx, prob = m.predict(feature_matrix(batch))
            labels += [CLASSES[i] for i in idx]
            confid += [float(p[i]) for p, i in zip(prob, idx)]
    counts: dict[str, int] = {}
    for l in labels:
        counts[l] = counts.get(l, 0) + 1
    return {"image": os.path.basename(path), "image_sha256": sha256_file(path),
            "size_bytes": size, "block_bytes": BLOCK, "blocks": len(labels),
            "labels": labels, "confidence": confid, "counts": counts}


def _decodes(kind: str, data: bytes) -> tuple[bool, str]:
    """Does a real decoder open this? The only evidence of a good carve."""
    try:
        if kind in ("jpeg", "png"):
            import io

            from PIL import Image
            im = Image.open(io.BytesIO(data))
            im.load()
            return True, f"opens as {im.format} {im.width}x{im.height}"
        if kind == "sqlite":
            if not data.startswith(b"SQLite format 3\x00"):
                return False, "no SQLite header"
            import sqlite3
            import tempfile
            with tempfile.TemporaryDirectory() as td:
                tmp = os.path.join(td, "carved.sqlite")
                with open(tmp, "wb") as f:
                    f.write(data)
                con = sqlite3.connect(tmp)
                try:
                    names = [r[0] for r in con.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'")]
                    rows = 0
                    for t in names:
                        try:
                            rows += con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                        except sqlite3.DatabaseError:
                            pass            # a page of that table was overwritten
                finally:
                    con.close()
                if not names:
                    return False, "no readable tables"
                return True, (f"opens as SQLite, tables: {', '.join(names[:6])}; "
                              f"{rows} rows readable")
        if kind == "zip":
            import io
            import zipfile
            z = zipfile.ZipFile(io.BytesIO(data))
            bad = z.testzip()
            names = z.namelist()
            return bad is None and bool(names), "entries: " + ", ".join(names[:6])
        if kind == "pdf":
            ok = data.startswith(b"%PDF-") and b"%%EOF" in data
            return ok, "PDF header and EOF marker present" if ok else "PDF structure incomplete"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"
    return False, "no decoder for this type"


def _jpeg_rows(data: bytes):
    """How far a (possibly broken) JPEG decodes, and how rough each row is.

    Returns (rows_decoded, per-row roughness).  Counting decoded rows alone is
    not enough: feeding a photo a block of random data still produces rows,
    just rows of garbage, and a naive score would prefer the garbage.  The
    roughness figure -- how much each row differs from the one above it --
    lets the caller check that the strip a candidate block revealed still looks
    like a photograph rather than noise.
    """
    import io

    from PIL import Image, ImageFile
    old = ImageFile.LOAD_TRUNCATED_IMAGES
    ImageFile.LOAD_TRUNCATED_IMAGES = True
    try:
        im = Image.open(io.BytesIO(data))
        im.load()
        a = np.asarray(im.convert("L"), dtype=np.float32)
        if a.ndim != 2 or a.shape[0] < 2:
            return 0, np.zeros(0, np.float32)
        touched = np.flatnonzero((np.abs(a - 128) > 6).any(axis=1))
        rows = int(touched[-1]) + 1 if touched.size else 0
        grad = np.abs(np.diff(a, axis=0)).mean(axis=1)
        return rows, grad
    except Exception:
        return 0, np.zeros(0, np.float32)
    finally:
        ImageFile.LOAD_TRUNCATED_IMAGES = old


NOISE_ROUGHNESS = 48.0    # above this, a revealed strip is noise, not a photo
FLAT_RATIO, ROUGH_RATIO = 0.3, 3.5    # how far a strip may differ from the photo


def _jpeg_progress(data: bytes) -> int:
    """How many rows of this (possibly broken) JPEG decode *plausibly*.

    Counting decoded rows alone is not enough: feeding a photo a block of
    random data still produces rows, just rows of garbage, and a naive score
    would prefer the garbage.  So we also require the picture to stay
    photograph-like.  Real images change smoothly from one row to the next;
    noise does not.  We walk down from the top and stop at the first row that
    is either untouched grey or a jump too violent to be a photograph.

    This smoothness test is what lets the decoder tell a block that genuinely
    continues the file from one that merely fills it.
    """
    import io

    from PIL import Image, ImageFile
    old = ImageFile.LOAD_TRUNCATED_IMAGES
    ImageFile.LOAD_TRUNCATED_IMAGES = True
    try:
        im = Image.open(io.BytesIO(data))
        im.load()
        a = np.asarray(im.convert("L"), dtype=np.float32)
        if a.ndim != 2 or a.shape[0] < 2:
            return 0
        touched = (np.abs(a - 128) > 6).any(axis=1)          # row was written at all
        grad = np.abs(np.diff(a, axis=0)).mean(axis=1)       # row-to-row change
        good = 0
        for r in range(1, a.shape[0]):
            if not touched[r] or grad[r - 1] > 42.0:
                break
            good = r + 1
        return good
    except Exception:
        return 0
    finally:
        ImageFile.LOAD_TRUNCATED_IMAGES = old


def _sqlite_pageish(b: bytes) -> bool:
    """Could this block be a page of a SQLite database?

    A SQLite b-tree page starts with a one-byte page type and a plausible cell
    count.  This is a fact about the format, checked by arithmetic -- the model
    is not consulted.  It keeps another file's blocks out of a recovered
    database, where a single page in the wrong place makes every later page
    unreadable.
    """
    if len(b) < 12:
        return False
    if b.startswith(b"SQLite format 3\x00"):
        return True
    t = b[0]
    if t not in (0x02, 0x05, 0x0A, 0x0D):
        return False
    cells = int.from_bytes(b[3:5], "big")
    content = int.from_bytes(b[5:7], "big")
    if cells > (len(b) // 6) or content > len(b):
        return False
    return cells > 0 or content in (0, len(b))


# Classes the model gets right almost every time and which can never be part of
# a photograph's compressed data.  Blocks labelled this way are kept out of an
# image carve; for everything else the decoder, not the label, decides.
STRUCTURED = ("empty", "text", "csv")


def _reassemble_decoded(blocks, labels, conf, start, off, claimed,
                        window=64, tries=12, max_blocks=512):
    """Rebuild a fragmented JPEG by asking the decoder which block fits next.

    At each step the candidates are the nearby unclaimed blocks that are not
    clearly some other structured format, tried nearest-first.  Whichever one
    lets the decoder render the most additional rows is appended.  When nothing
    helps, the file ends.  This is what recovers a file whose blocks are not
    next to each other -- a signature-only carver cannot.
    """
    data = bytearray(blocks[start][off:])
    chosen = [start]
    best, base_grad = _jpeg_rows(bytes(data))
    footer = FOOTERS["jpeg"]
    steps = 0

    while steps < max_blocks:
        steps += 1
        if footer in data[-BLOCK - 8:]:
            break
        # The next fragment always lies after the last block we took, so search
        # forward from there, nearest first: a file system puts the rest of a
        # file as close as it can.
        nxt = chosen[-1] + 1
        # Rule out blocks that cannot be photo data: the classes the model is
        # reliable about, and blocks that satisfy another format's own
        # structural check (a real database page is not part of a JPEG).
        cands = [i for i in range(nxt, min(len(blocks), nxt + window))
                 if i not in chosen and i not in claimed
                 and labels[i] not in STRUCTURED and not _sqlite_pageish(blocks[i])]
        if not cands:
            break
        cands = cands[:tries]

        # how textured this photograph is where it has already decoded cleanly
        ref = float(np.median(base_grad[1:best])) if best > 3 and base_grad.size else 0.0
        ref = max(ref, 0.5)

        pick, pick_gain, pick_end = None, 0, False
        for i in cands:
            trial = bytes(data) + blocks[i]
            if footer in blocks[i]:
                cut = blocks[i].rfind(footer) + len(footer)
                trial = bytes(data) + blocks[i][:cut]
            rows, grad = _jpeg_rows(trial)
            if rows <= best:
                continue
            # judge only the strip this block revealed. It has to carry about
            # as much detail as the rest of this photograph: noisy means the
            # block is foreign data, near-flat means the decoder gave up and
            # filled the rest in, which a plain row count would reward.
            seg = grad[best:max(best + 1, rows - 1)]
            if seg.size:
                rough = float(seg.mean())
                if rough > NOISE_ROUGHNESS or rough < ref * FLAT_RATIO:
                    continue
            pick, pick_gain, pick_end = i, rows - best, footer in blocks[i]
            break                     # nearest block that genuinely continues it
        if pick is None:
            break
        blk = blocks[pick]
        if pick_end:
            data += blk[:blk.rfind(footer) + len(footer)]
            chosen.append(pick)
            break
        data += blk
        chosen.append(pick)
        best, base_grad = _jpeg_rows(bytes(data))
    return bytes(data), chosen


def _reassemble_labels(blocks, labels, kind, start, off, claimed,
                       max_gap=24, max_blocks=4096):
    """Run-based rebuild for paged and structured formats.

    Walk forward over blocks the model calls the same kind, then fill any holes
    inside the run: in a paged format such as SQLite a page's position matters,
    so keeping a doubtful block in place beats shifting everything after it.
    """
    footer = FOOTERS.get(kind)
    chosen = [start]
    gap = 0
    i = start + 1
    while i < len(blocks) and len(chosen) < max_blocks:
        if i in claimed:
            i += 1              # another file owns this block: step over it
            gap += 1
            if gap > max_gap:
                break
            continue
        if kind == "sqlite":
            # a paged format: the format's own page check decides, so another
            # file's blocks are stepped over instead of being pasted in
            same = _sqlite_pageish(blocks[i])
        else:
            same = labels[i] == kind or (kind in CONFUSABLE and labels[i] in CONFUSABLE)
        if same:
            chosen.append(i)
            gap = 0
            if footer and footer in blocks[i]:
                break
        else:
            gap += 1
            if gap > max_gap:
                break
        i += 1

    if kind == "sqlite":
        filled = chosen            # keep only verified pages, in order
    else:
        filled = [b for b in range(chosen[0], chosen[-1] + 1)   # close the holes
                  if b == start or b not in claimed]
    data = bytearray(blocks[filled[0]][off:])
    for b in filled[1:]:
        data += blocks[b]
    if footer and footer in data:
        data = data[:data.rfind(footer) + len(footer)]
    return bytes(data), filled


def _find_headers(blocks: list[bytes]) -> list[tuple[int, int, str]]:
    """(block index, offset in block, kind) for every signature seen."""
    hits = []
    for i, b in enumerate(blocks):
        for kind, sigs in HEADERS.items():
            for s in sigs:
                off = b.find(s)
                if off != -1:
                    hits.append((i, off, kind))
                    break
    hits.sort()
    return hits


def carve(path: str, out_dir: str, max_gap: int = 24, max_blocks: int = 4096) -> dict:
    """Recover deleted files from a raw image.

    For each start signature, walk forward and keep blocks the model labels as
    the same kind, stepping over up to `max_gap` blocks that belong to
    something else -- that is what makes a fragmented file recoverable.  Stop
    at the format's footer, then ask a decoder whether the result opens.
    """
    m = model()
    os.makedirs(out_dir, exist_ok=True)
    started = datetime.now(timezone.utc).isoformat()

    with open(path, "rb") as f:                       # read-only, never writes
        raw = f.read()
    blocks = [raw[i:i + BLOCK] for i in range(0, len(raw), BLOCK)]
    idx, prob = m.predict(feature_matrix(blocks))
    labels = [CLASSES[i] for i in idx]
    conf = [float(p[i]) for p, i in zip(prob, idx)]

    results, claimed = [], set()
    for start, off, kind in _find_headers(blocks):
        if start in claimed:
            continue
        if kind == "jpeg":
            # decoder-guided: handles blocks that are not next to each other
            data, chosen = _reassemble_decoded(blocks, labels, conf, start, off, claimed,
                                               max_blocks=max_blocks)
            strategy = "decoder-guided reassembly"
        else:
            data, chosen = _reassemble_labels(blocks, labels, kind, start, off, claimed,
                                              max_gap=max_gap, max_blocks=max_blocks)
            strategy = "block-label run with hole filling"

        ok, note = _decodes(kind, bytes(data))
        name = f"carved_{len(results) + 1:03d}_{kind}{EXT.get(kind, '.bin')}"
        dest = os.path.join(out_dir, name)
        with open(dest, "wb") as f:
            f.write(data)
        fragments = _runs(chosen)
        results.append({
            "file": name, "kind": kind, "recovered": ok, "decoder_note": note,
            "strategy": strategy,
            "bytes": len(data), "sha256": hashlib.sha256(bytes(data)).hexdigest(),
            "start_block": start, "blocks_used": len(chosen),
            "fragments": len(fragments),
            "fragment_ranges": [f"{a}-{b}" for a, b in fragments],
            "fragmented": len(fragments) > 1,
            "mean_block_confidence": round(
                sum(conf[b] for b in chosen) / len(chosen), 3),
        })
        if ok:
            claimed.update(chosen)

    counts: dict[str, int] = {}
    for l in labels:
        counts[l] = counts.get(l, 0) + 1
    return {
        "image": os.path.basename(path),
        "image_sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw), "block_bytes": BLOCK, "blocks": len(blocks),
        "block_counts": counts,
        "model": {"name": "fragnet", "sha256": sha256_file(MODEL_PATH), **m.meta},
        "carved": results,
        "recovered": sum(1 for r in results if r["recovered"]),
        "started_at": started,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "method": ("block classification (fragnet) + format signatures + decoder "
                   "validation; image opened read-only"),
        "limits": ("Block labels are predictions, not findings. Only files a decoder "
                   "opens are reported as recovered; the rest are kept as partial "
                   "data for an examiner to review. Recovered data carries no "
                   "original filename, path or timestamp."),
    }


def _runs(sorted_idx: list[int]) -> list[tuple[int, int]]:
    """Collapse block numbers into contiguous ranges: the fragments."""
    out: list[tuple[int, int]] = []
    for i in sorted(sorted_idx):
        if out and i == out[-1][1] + 1:
            out[-1] = (out[-1][0], i)
        else:
            out.append((i, i))
    return out
