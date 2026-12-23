"""Build the training set for the fragment classifier, entirely on this machine.

No dataset is downloaded and no real case data is used.  We generate ordinary
files of each kind with the libraries already installed, then cut them into
blocks.  The label of a block is the kind of file it came from, so the labels
are correct by construction -- nobody has to annotate anything.
"""
from __future__ import annotations

import io
import os
import random
import sqlite3
import string
import zipfile
import zlib

import numpy as np

WORDS = ("case evidence officer station district vehicle witness statement recovered seized "
         "camera footage timestamp report inspector constable accused complaint mobile tower "
         "record transfer custody exhibit sample analysis laboratory signature verified copy "
         "the of and to in for with from that this was were been has have will shall may").split()


def _words(rng: random.Random, n: int) -> str:
    return " ".join(rng.choice(WORDS) for _ in range(n))


# ------------------------------------------------------------- generators
# Each returns the bytes of one plausible file of its class.

def gen_empty(rng: random.Random) -> bytes:
    fill = rng.choice([0x00, 0x00, 0x00, 0xFF, 0xF6, 0x20])
    return bytes([fill]) * (4096 * rng.randint(2, 30))


def gen_text(rng: random.Random) -> bytes:
    mode = rng.random()
    out = []
    if mode < 0.4:                                           # prose / notes
        for _ in range(rng.randint(60, 400)):
            out.append(_words(rng, rng.randint(6, 18)) + ".")
        body = "\n".join(out)
    elif mode < 0.7:                                         # source code
        for i in range(rng.randint(40, 300)):
            out.append(rng.choice([
                f"def {_words(rng, 1).replace(' ', '_')}_{i}(a, b):",
                f"    return {_words(rng, 1)!r} + str(a * {rng.randint(2, 99)})",
                f"    # {_words(rng, rng.randint(3, 9))}",
                f"    if a > {rng.randint(1, 500)}: raise ValueError('{_words(rng, 2)}')",
                "",
            ]))
        body = "\n".join(out)
    else:                                                    # log file
        for i in range(rng.randint(80, 500)):
            out.append(f"2026-11-{rng.randint(10,28):02d} {rng.randint(0,23):02d}:"
                       f"{rng.randint(0,59):02d}:{rng.randint(0,59):02d} "
                       f"[{rng.choice(['INFO','WARN','ERROR','DEBUG'])}] {_words(rng, 8)}")
        body = "\n".join(out)
    return body.encode("utf-8", "replace")


def gen_csv(rng: random.Random) -> bytes:
    cols = rng.choice([
        "calling,called,start,duration,imei,imsi,cell_id,type",
        "id,name,station,date,remark",
        "timestamp,lat,lon,speed,heading",
    ])
    rows = [cols]
    for _ in range(rng.randint(200, 2000)):
        if cols.startswith("calling"):
            rows.append(f"9{rng.randint(10**8, 10**9-1)},9{rng.randint(10**8, 10**9-1)},"
                        f"2026-11-{rng.randint(1,28):02d} {rng.randint(0,23):02d}:"
                        f"{rng.randint(0,59):02d}:{rng.randint(0,59):02d},"
                        f"{rng.randint(5,900)},{rng.randint(10**14, 10**15-1)},"
                        f"4040{rng.randint(10**5,10**6-1)},{rng.randint(1000,99999)},"
                        f"{rng.choice(['IN','OUT','SMS'])}")
        elif cols.startswith("id,"):
            rows.append(f"{rng.randint(1,99999)},{_words(rng,2)},{_words(rng,1)},"
                        f"2026-{rng.randint(1,12):02d}-{rng.randint(1,28):02d},{_words(rng,4)}")
        else:
            rows.append(f"{rng.randint(10**9,10**10)},{rng.uniform(8,34):.6f},"
                        f"{rng.uniform(68,97):.6f},{rng.uniform(0,120):.1f},{rng.randint(0,359)}")
    return "\n".join(rows).encode()


def _image(rng: random.Random):
    from PIL import Image, ImageDraw
    w, h = rng.choice([(640, 480), (800, 600), (1280, 720), (1024, 768)])
    style = rng.random()
    if style < 0.35:                                   # smooth gradient + shapes
        x = np.linspace(0, 255, w, dtype=np.float32)
        y = np.linspace(0, 255, h, dtype=np.float32)
        a = np.stack([np.add.outer(y * 0.5, x * 0.5),
                      np.add.outer(y, x * 0.2),
                      np.add.outer(y * 0.2, x)], axis=2) % 256
        im = Image.fromarray(a.astype(np.uint8))
    elif style < 0.7:                                  # camera-like noisy scene
        base = np.zeros((h, w, 3), np.float32)
        for _ in range(rng.randint(3, 10)):
            cy, cx = rng.randint(0, h - 1), rng.randint(0, w - 1)
            yy, xx = np.mgrid[0:h, 0:w]
            d = np.exp(-((yy - cy) ** 2 + (xx - cx) ** 2) / (2 * (rng.randint(40, 300) ** 2)))
            base += d[:, :, None] * np.array([rng.randint(0, 255) for _ in range(3)])
        base += np.random.default_rng(rng.randint(0, 10**6)).normal(0, 8, base.shape)
        im = Image.fromarray(np.clip(base, 0, 255).astype(np.uint8))
    else:                                              # flat graphic / document scan
        im = Image.new("RGB", (w, h), (235, 235, 230))
        d = ImageDraw.Draw(im)
        for _ in range(rng.randint(20, 120)):
            x0, y0 = rng.randint(0, w - 2), rng.randint(0, h - 2)
            d.rectangle([x0, y0, x0 + rng.randint(2, 200), y0 + rng.randint(2, 20)],
                        fill=tuple(rng.randint(0, 120) for _ in range(3)))
    return im


def gen_jpeg(rng: random.Random) -> bytes:
    buf = io.BytesIO()
    _image(rng).save(buf, "JPEG", quality=rng.choice([35, 50, 65, 75, 85, 92]),
                     progressive=rng.random() < 0.3)
    return buf.getvalue()


def gen_png(rng: random.Random) -> bytes:
    buf = io.BytesIO()
    _image(rng).save(buf, "PNG", optimize=rng.random() < 0.5)
    return buf.getvalue()


def gen_video(rng: random.Random, tmp: str) -> bytes:
    import cv2
    path = os.path.join(tmp, f"v{rng.randint(0, 10**9)}.mp4")
    w, h = rng.choice([(320, 240), (640, 480), (800, 600)])
    vw = cv2.VideoWriter(path, cv2.VideoWriter_fourcc(*"mp4v"),
                         rng.choice([10, 15, 25]), (w, h))
    frame = np.random.default_rng(rng.randint(0, 10**6)).integers(0, 255, (h, w, 3), dtype=np.uint8)
    for i in range(rng.randint(40, 150)):
        frame = np.roll(frame, rng.randint(1, 6), axis=rng.choice([0, 1]))
        cv2.rectangle(frame, (i % w, i % h), ((i * 3) % w, (i * 2) % h),
                      (int(i * 7) % 255, 200, 60), -1)
        vw.write(frame)
    vw.release()
    with open(path, "rb") as f:
        data = f.read()
    os.unlink(path)
    return data


def gen_sqlite(rng: random.Random, tmp: str) -> bytes:
    path = os.path.join(tmp, f"d{rng.randint(0, 10**9)}.sqlite")
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, peer TEXT, ts INTEGER, body TEXT)")
    con.execute("CREATE TABLE contacts (id INTEGER PRIMARY KEY, name TEXT, number TEXT)")
    con.executemany("INSERT INTO messages (peer, ts, body) VALUES (?,?,?)",
                    [(f"9{rng.randint(10**8, 10**9-1)}", rng.randint(1_600_000_000, 1_790_000_000),
                      _words(rng, rng.randint(3, 30))) for _ in range(rng.randint(300, 3000))])
    con.executemany("INSERT INTO contacts (name, number) VALUES (?,?)",
                    [(_words(rng, 2), f"9{rng.randint(10**8, 10**9-1)}") for _ in range(200)])
    con.commit()
    con.close()
    with open(path, "rb") as f:
        data = f.read()
    for suf in ("", "-wal", "-shm"):
        if os.path.exists(path + suf):
            os.unlink(path + suf)
    return data


def gen_pdf(rng: random.Random) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    for _ in range(rng.randint(2, 12)):
        y = 800
        c.setFont("Helvetica", rng.choice([9, 10, 11, 12]))
        for _ in range(rng.randint(20, 45)):
            c.drawString(50, y, _words(rng, rng.randint(6, 14)))
            y -= 18
        c.showPage()
    c.save()
    return buf.getvalue()


def gen_zip(rng: random.Random) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(rng.randint(2, 8)):
            kind = rng.random()
            if kind < 0.5:
                z.writestr(f"notes_{i}.txt", gen_text(rng))
            elif kind < 0.8:
                z.writestr(f"img_{i}.jpg", gen_jpeg(rng))
            else:
                z.writestr(f"data_{i}.csv", gen_csv(rng))
    return buf.getvalue()


def gen_random(rng: random.Random) -> bytes:
    n = 4096 * rng.randint(4, 60)
    if rng.random() < 0.3:          # deflate stream: compressed, looks encrypted
        return zlib.compress(os.urandom(n), 9)
    if rng.random() < 0.2:          # AES-GCM-like: random with a short header
        return bytes(f"TSE1".encode()) + os.urandom(n)
    return os.urandom(n)


# ------------------------------------------------------------------ driver

def generate(per_class: int, tmp: str, seed: int = 20261223):
    """Yield (class_name, file_bytes). Deterministic for a given seed."""
    rng = random.Random(seed)
    makers = {
        "empty": lambda: gen_empty(rng),
        "text": lambda: gen_text(rng),
        "csv": lambda: gen_csv(rng),
        "jpeg": lambda: gen_jpeg(rng),
        "png": lambda: gen_png(rng),
        "video": lambda: gen_video(rng, tmp),
        "sqlite": lambda: gen_sqlite(rng, tmp),
        "pdf": lambda: gen_pdf(rng),
        "zip": lambda: gen_zip(rng),
        "random": lambda: gen_random(rng),
    }
    os.makedirs(tmp, exist_ok=True)
    for name, make in makers.items():
        for _ in range(per_class):
            yield name, make()
