"""Build a synthetic disk image whose deleted files are fragmented.

This is the demo the carver is meant to prove.  We lay out a raw image block by
block the way a real file system does after a few months of use: files written,
deleted, partly overwritten, and interleaved with each other.  The image
contains *no directory entries at all* for the deleted files -- so a tool can
only find them by looking at the data itself.

Everything here is synthetic.  No real case material is used.

    python -m demo.make_unallocated
"""
from __future__ import annotations

import io
import os
import random
import sqlite3
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.carve import BLOCK  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "unallocated")
SEED = 4242


def _blocks(data: bytes) -> list[bytes]:
    b = [data[i:i + BLOCK] for i in range(0, len(data), BLOCK)]
    if b and len(b[-1]) < BLOCK:
        b[-1] = b[-1] + b"\x00" * (BLOCK - len(b[-1]))   # pad like a real cluster
    return b


def _photo(rng: random.Random, text: str) -> bytes:
    """A photo with a legible caption, so a carve can be checked by eye."""
    from PIL import Image, ImageDraw
    w, h = 800, 600
    yy, xx = np.mgrid[0:h, 0:w]
    a = np.zeros((h, w, 3), np.float32)
    for _ in range(6):
        cy, cx = rng.randint(0, h), rng.randint(0, w)
        d = np.exp(-((yy - cy) ** 2 + (xx - cx) ** 2) / (2 * 220 ** 2))
        a += d[:, :, None] * np.array([rng.randint(30, 230) for _ in range(3)])
    im = Image.fromarray(np.clip(a, 0, 255).astype(np.uint8))
    d = ImageDraw.Draw(im)
    d.rectangle([20, 20, 780, 90], fill=(15, 15, 15))
    d.text((40, 45), text, fill=(255, 220, 90))
    d.rectangle([20, 520, 420, 575], fill=(15, 15, 15))
    d.text((40, 540), "SYNTHETIC DEMO IMAGE - NOT REAL EVIDENCE", fill=(230, 230, 230))
    buf = io.BytesIO()
    im.save(buf, "JPEG", quality=80)
    return buf.getvalue()


def _chat_db(rng: random.Random, tmp: str) -> bytes:
    path = os.path.join(tmp, "chat.sqlite")
    if os.path.exists(path):
        os.unlink(path)
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, peer TEXT, ts TEXT, body TEXT)")
    rows = [("9000044444", "2026-11-14 20:51:10", "reaching market in 10"),
            ("9000044444", "2026-11-14 20:57:02", "wait near the shutter"),
            ("9000044444", "2026-11-14 21:03:48", "deleted the photos")]
    filler = ["ok", "call me", "on the way", "send location", "done", "tomorrow then"]
    for i in range(1200):
        rows.append((f"90000{rng.randint(10000, 99999)}",
                     f"2026-11-{rng.randint(1, 28):02d} {rng.randint(0,23):02d}:"
                     f"{rng.randint(0,59):02d}:{rng.randint(0,59):02d}",
                     rng.choice(filler)))
    con.executemany("INSERT INTO messages (peer, ts, body) VALUES (?,?,?)", rows)
    con.commit()
    con.close()
    with open(path, "rb") as f:
        data = f.read()
    os.unlink(path)
    return data


def _text(rng: random.Random, n: int) -> bytes:
    w = "system cache index temporary journal entry buffer page log record".split()
    return ("\n".join(" ".join(rng.choice(w) for _ in range(12)) for _ in range(n))).encode()


def main():
    rng = random.Random(SEED)
    img_dir = os.path.join(OUT, "image")
    truth_dir = os.path.join(OUT, "ground_truth")
    os.makedirs(img_dir, exist_ok=True)
    os.makedirs(truth_dir, exist_ok=True)

    # the deleted files we are hiding in the image
    photo1 = _photo(rng, "CAM2  2026-11-14  20:58  MARKET LANE")
    photo2 = _photo(rng, "PHONE GALLERY  IMG_2281")
    chat = _chat_db(rng, truth_dir)

    targets = {
        "deleted_photo_fragmented.jpg": photo1,
        "deleted_photo_contiguous.jpg": photo2,
        "deleted_chat_fragmented.sqlite": chat,
    }

    # filler that is not evidence: free space, old text, overwritten noise
    def filler(n: int) -> list[bytes]:
        out = []
        for _ in range(n):
            r = rng.random()
            if r < 0.45:
                out.append(b"\x00" * BLOCK)
            elif r < 0.75:
                out.append(_text(rng, 60)[:BLOCK].ljust(BLOCK, b"\x00"))
            else:
                out.append(os.urandom(BLOCK))
        return out

    # --- lay out the image -------------------------------------------------
    p1 = _blocks(photo1)
    p2 = _blocks(photo2)
    db = _blocks(chat)

    image: list[bytes] = []
    plan: list[str] = []

    def put(blocks, tag):
        start = len(image)
        image.extend(blocks)
        plan.append(f"{tag}: blocks {start}-{len(image) - 1}")

    put(filler(12), "free/overwritten space")
    # photo 1 broken into three pieces with other data in between
    third = max(1, len(p1) // 3)
    put(p1[:third], "deleted_photo_fragmented.jpg part 1")
    put(filler(7), "free/overwritten space")
    put(p1[third:2 * third], "deleted_photo_fragmented.jpg part 2")
    put(db[:len(db) // 2], "deleted_chat_fragmented.sqlite part 1")
    put(p1[2 * third:], "deleted_photo_fragmented.jpg part 3")
    put(filler(5), "free/overwritten space")
    put(db[len(db) // 2:], "deleted_chat_fragmented.sqlite part 2")
    put(filler(9), "free/overwritten space")
    put(p2, "deleted_photo_contiguous.jpg (single piece)")
    put(filler(14), "free/overwritten space")

    img_path = os.path.join(img_dir, "unallocated_space.img")
    with open(img_path, "wb") as f:
        for b in image:
            f.write(b)

    # ground truth, so the carve can be scored honestly
    import hashlib
    lines = ["# Ground truth - synthetic unallocated-space image", "",
             f"Image: unallocated_space.img ({len(image)} blocks of {BLOCK} bytes, "
             f"{len(image) * BLOCK / 1024:.0f} KB)", "",
             "The image holds no directory entries, no file names and no timestamps for",
             "these files. They can only be found from the data itself.", "",
             "## Files hidden in it", ""]
    for name, data in targets.items():
        lines.append(f"- **{name}** - {len(data)} bytes, "
                     f"SHA-256 `{hashlib.sha256(data).hexdigest()}`")
        with open(os.path.join(truth_dir, "truth_" + name), "wb") as f:
            f.write(data)
    lines += ["", "## Block layout", ""] + [f"- {p}" for p in plan]
    lines += ["", "## How to carve it", "",
              "```", "python -m app.carve_cli demo/unallocated/image/unallocated_space.img", "```", "",
              "A correct carve recovers all three files and the SHA-256 of each carved",
              "file matches the truth_* file above. Everything here is synthetic.", ""]
    with open(os.path.join(truth_dir, "GROUND_TRUTH.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"Wrote {img_path}")
    print(f"  {len(image)} blocks, {os.path.getsize(img_path) / 1024:.0f} KB")
    for p in plan:
        print("  " + p)


if __name__ == "__main__":
    main()
