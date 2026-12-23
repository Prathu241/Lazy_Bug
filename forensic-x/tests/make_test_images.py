"""Build synthetic disk images for FORENSIC-X tests.  No real device is touched.

disk_fat16.img (16 MiB)
  MBR partition table, one FAT16 partition at sector 2048.
  Existing files:  README.TXT, PHOTO1.JPG, CHART.PNG, REPORT.PDF, DOCS/ARCHIVE.ZIP, DOCS/NOTES.TXT
  Deleted files (directory entry marked 0xE5, clusters freed, data left in place, as a real delete does):
      DELETED1.JPG, DELETED2.JPG          intact: should be RECOVERED by carving
      BROKEN.JPG                          deleted, then its middle overwritten by NEWFILE.BIN
                                          (allocated): must NOT be reported as recovered
  Unallocated space outside the partition (sectors 64..): HIDDEN.JPG bytes, no filesystem entry.

blank_noisy.img (2 MiB)   no partition table, no filesystem, random data + one PNG.

The ground truth is written to test_images/ground_truth.json.
"""
from __future__ import annotations

import io
import json
import os
import random
import struct
import sys
import zipfile
from pathlib import Path

from PIL import Image, ImageDraw

SECTOR = 512
SPC = 4                       # sectors per cluster
CLUSTER = SECTOR * SPC
PART_START = 2048
TOTAL_SECTORS = 16 * 1024 * 1024 // SECTOR
PART_SECTORS = TOTAL_SECTORS - PART_START
RESERVED, NFATS, FAT_SECTORS, ROOT_ENTRIES = 1, 2, 32, 512
ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR
DATA_START = RESERVED + NFATS * FAT_SECTORS + ROOT_SECTORS  # relative to partition


def jpeg(seed: int, w=320, h=200, quality=85, taken: str | None = None) -> bytes:
    rnd = random.Random(seed)
    im = Image.new("RGB", (w, h), tuple(rnd.randrange(256) for _ in range(3)))
    d = ImageDraw.Draw(im)
    for _ in range(40):
        x, y = rnd.randrange(w), rnd.randrange(h)
        d.ellipse([x, y, x + rnd.randrange(10, 80), y + rnd.randrange(10, 80)], fill=tuple(rnd.randrange(256) for _ in range(3)))
    d.text((10, 10), f"FORENSIC-X test image {seed}", fill=(255, 255, 255))
    b = io.BytesIO()
    if taken:
        ex = Image.Exif()
        ex.get_ifd(0x8769)[36867] = taken          # DateTimeOriginal
        im.save(b, "JPEG", quality=quality, exif=ex)
    else:
        im.save(b, "JPEG", quality=quality)
    return b.getvalue()


def png(seed: int) -> bytes:
    im = Image.new("RGB", (200, 120), (20, 30, 40))
    d = ImageDraw.Draw(im)
    for i in range(10):
        d.rectangle([10 + i * 18, 110 - (seed * 7 + i * 13) % 90, 22 + i * 18, 110], fill=(60, 140, 220))
    b = io.BytesIO()
    im.save(b, "PNG")
    return b.getvalue()


def pdf() -> bytes:
    import pymupdf
    d = pymupdf.open()
    p = d.new_page()
    p.insert_text((72, 72), "FORENSIC-X synthetic test report. Not real evidence.")
    return d.tobytes()


def zipf() -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("ledger.csv", "date,amount\n2026-11-14,1200\n2026-11-15,880\n")
        z.writestr("memo.txt", "synthetic memo for testing\n")
    return b.getvalue()


class Fat16:
    def __init__(self, img: bytearray):
        self.img = img
        self.n_clusters = (PART_SECTORS - DATA_START) // SPC
        self.fat = [0] * (self.n_clusters + 2)
        self.fat[0], self.fat[1] = 0xFFF8, 0xFFFF
        self.next_free = 2
        self.root = []  # 32-byte entries

    def off(self, sector_rel: int) -> int:
        return (PART_START + sector_rel) * SECTOR

    def cluster_off(self, c: int) -> int:
        return self.off(DATA_START + (c - 2) * SPC)

    def alloc(self, nbytes: int, at: int | None = None) -> list[int]:
        n = max(1, -(-nbytes // CLUSTER))
        start = at if at is not None else self.next_free
        chain = list(range(start, start + n))
        for a, b in zip(chain, chain[1:] + [None]):
            self.fat[a] = b if b else 0xFFFF
        if at is None:
            self.next_free = start + n
        return chain

    def write_data(self, chain, data: bytes):
        for i, c in enumerate(chain):
            part = data[i * CLUSTER:(i + 1) * CLUSTER]
            o = self.cluster_off(c)
            self.img[o:o + len(part)] = part

    @staticmethod
    def entry(name: str, attr: int, cluster: int, size: int) -> bytearray:
        base, _, ext = name.partition(".")
        e = bytearray(32)
        e[0:11] = (base.upper().ljust(8)[:8] + ext.upper().ljust(3)[:3]).encode()
        e[11] = attr
        # 2026-11-14 10:32:00
        t = (10 << 11) | (32 << 5)
        d = ((2026 - 1980) << 9) | (11 << 5) | 14
        struct.pack_into("<HHHH", e, 14, t, d, d, 0)
        struct.pack_into("<HHHI", e, 22, t, d, cluster, size)
        return e

    def add_file(self, entries: list, name: str, data: bytes, at: int | None = None) -> dict:
        chain = self.alloc(len(data), at)
        self.write_data(chain, data)
        entries.append(self.entry(name, 0x20, chain[0], len(data)))
        return {"name": name, "chain": chain, "offset": self.cluster_off(chain[0]), "size": len(data)}

    def delete(self, entries: list, info: dict):
        for e in entries:
            if e[0:11] == self.entry(info["name"], 0, 0, 0)[0:11]:
                e[0] = 0xE5
        for c in info["chain"]:
            self.fat[c] = 0

    def finish(self):
        b = bytearray(SECTOR)
        b[0:3] = b"\xeb\x3c\x90"
        b[3:11] = b"FORENSX "
        struct.pack_into("<HBHBHHBHHHII", b, 11, SECTOR, SPC, RESERVED, NFATS, ROOT_ENTRIES, 0, 0xF8,
                         FAT_SECTORS, 63, 255, PART_START, PART_SECTORS)
        b[36] = 0x80
        b[38] = 0x29
        struct.pack_into("<I", b, 39, 0x20261114)
        b[43:54] = b"FX_TESTDISK"
        b[54:62] = b"FAT16   "
        b[510:512] = b"\x55\xaa"
        o = self.off(0)
        self.img[o:o + SECTOR] = b
        fat = bytearray(FAT_SECTORS * SECTOR)
        for i, v in enumerate(self.fat[: FAT_SECTORS * SECTOR // 2]):
            struct.pack_into("<H", fat, i * 2, v)
        for k in range(NFATS):
            o = self.off(RESERVED + k * FAT_SECTORS)
            self.img[o:o + len(fat)] = fat
        o = self.off(RESERVED + NFATS * FAT_SECTORS)
        vol = bytearray(32)
        vol[0:11] = b"FX_TESTDISK"
        vol[11] = 0x08
        root = vol + b"".join(self.root)
        self.img[o:o + len(root)] = root


def mbr(img: bytearray):
    b = bytearray(SECTOR)
    struct.pack_into("<I", b, 440, 0x46584458)
    pe = bytearray(16)
    pe[0] = 0x00
    pe[4] = 0x06  # FAT16 (>32 MiB style id is fine for TSK; 0x06 = FAT16B)
    struct.pack_into("<II", pe, 8, PART_START, PART_SECTORS)
    b[446:462] = pe
    b[510:512] = b"\x55\xaa"
    img[0:SECTOR] = b


def build(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(7)
    img = bytearray(TOTAL_SECTORS * SECTOR)
    mbr(img)
    fs = Fat16(img)
    truth = {"existing": [], "deleted": [], "hidden": [], "must_not_recover": []}

    readme = b"FORENSIC-X synthetic evidence disk. All content is generated for testing.\r\n"
    for name, data in [("README.TXT", readme), ("PHOTO1.JPG", jpeg(1)), ("CHART.PNG", png(1)), ("REPORT.PDF", pdf())]:
        fs.add_file(fs.root, name, data)
        truth["existing"].append(name)
    # sub-directory DOCS
    docs_entries = []
    dchain = fs.alloc(CLUSTER)
    fs.root.append(fs.entry("DOCS", 0x10, dchain[0], 0))
    docs_entries.append(fs.entry(".", 0x10, dchain[0], 0))
    docs_entries.append(fs.entry("..", 0x10, 0, 0))
    docs_entries[0][0:11] = b".          "
    docs_entries[1][0:11] = b"..         "
    for name, data in [("ARCHIVE.ZIP", zipf()), ("NOTES.TXT", b"interview notes, synthetic\r\n")]:
        fs.add_file(docs_entries, name, data)
        truth["existing"].append("DOCS/" + name)

    d1 = fs.add_file(fs.root, "DELETED1.JPG", jpeg(11, 480, 320))
    d2 = fs.add_file(fs.root, "DELETED2.JPG", jpeg(12, 400, 300))
    br = fs.add_file(fs.root, "BROKEN.JPG", jpeg(13, 640, 480, 92))
    for info in (d1, d2, br):
        fs.delete(fs.root, info)
    truth["deleted"] = [{"name": i["name"], "offset": i["offset"], "size": i["size"]} for i in (d1, d2)]
    # a new file overwrites the middle clusters of BROKEN.JPG
    mid = br["chain"][len(br["chain"]) // 3]
    fs.add_file(fs.root, "NEWFILE.BIN", bytes(rnd.randrange(256) for _ in range(CLUSTER * 3)), at=mid)
    truth["must_not_recover"].append({"name": "BROKEN.JPG", "offset": br["offset"], "size": br["size"]})
    fs.write_data(dchain, b"".join(docs_entries))
    fs.finish()

    hidden = jpeg(99, 200, 140)
    off = 64 * SECTOR
    img[off:off + len(hidden)] = hidden
    truth["hidden"].append({"name": "HIDDEN.JPG", "offset": off, "size": len(hidden)})

    p = out_dir / "disk_fat16.img"
    p.write_bytes(img)

    noisy = bytearray(rnd.randbytes(2 * 1024 * 1024))
    pg = png(5)
    noisy[300_000:300_000 + len(pg)] = pg
    (out_dir / "blank_noisy.img").write_bytes(noisy)
    truth["noisy_png_offset"] = 300_000

    truth["fragmented"] = build_fragmented(out_dir)
    (out_dir / "ground_truth.json").write_text(json.dumps(truth, indent=2))
    return truth


def noisy_png(seed: int, w=220, h=160) -> bytes:
    rnd = random.Random(seed)
    im = Image.new("RGB", (w, h))
    im.putdata([(rnd.randrange(256), (x * 3) % 256, (y * 2) % 256) for y in range(h) for x in range(w)])
    b = io.BytesIO()
    im.save(b, "PNG")
    return b.getvalue()


def build_fragmented(out_dir: Path, B: int = 4096) -> dict:
    """frag_unalloc.img: 1 MiB of unallocated space with fragmented files.
    A: JPEG split in two with 9 blocks of other data between the halves
    B: PNG split in two with 13 blocks between
    C: two headerless pieces of one JPEG (its header is gone)
    D: a headerless block of text (a deleted call log)"""
    rnd = random.Random(42)
    nblk = 256
    img = bytearray(rnd.randbytes(nblk * B))

    def put(blk, data):
        img[blk * B:blk * B + len(data)] = data

    def split(data, k):
        return data[:k * B], data[k * B:]
    a = jpeg(21, 640, 480, 90, taken="2026:11:13 21:47:05")
    b = noisy_png(22)
    c = jpeg(23, 640, 480, 90)
    a1, a2 = split(a, 4)
    b1, b2 = split(b, 5)
    put(10, a1)
    a2_at = 10 + 4 + 9
    put(a2_at, a2)
    put(80, b1)
    b2_at = 80 + 5 + 13
    put(b2_at, b2)
    c_frag1, c_frag2 = c[2 * B:5 * B], c[6 * B:8 * B]
    put(170, c_frag1)
    put(176, c_frag2)
    text = ("CALL LOG 2026-11-14 10:3%d +91-98xxxxxx%02d duration 00:0%d:12 outgoing\r\n" * 1)
    put(200, "".join(text % (i % 10, i, i % 9) for i in range(60)).encode()[:B])
    p = out_dir / "frag_unalloc.img"
    p.write_bytes(img)
    import hashlib
    return {"image": p.name, "block": B,
            "jpeg_a": {"sha256": hashlib.sha256(a).hexdigest(), "fragments": [[10 * B, len(a1)], [a2_at * B, len(a2)]]},
            "png_b": {"sha256": hashlib.sha256(b).hexdigest(), "fragments": [[80 * B, len(b1)], [b2_at * B, len(b2)]]},
            "headerless_jpeg_c": [[170 * B, 3 * B], [176 * B, 2 * B]],
            "headerless_text_d": [200 * B, B]}


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "data" / "test_images"
    print(json.dumps(build(out), indent=2))
