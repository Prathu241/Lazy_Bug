"""Controlled test images for FORENSIC-X validation. Every byte is synthetic.

fat32_recovery.img  (288 MiB, MBR, FAT32 at sector 2048, 4 KiB clusters, built here byte by byte)
    the recovery corpus: existing files, deleted JPEG/PDF/PNG/ZIP, a partly overwritten JPEG,
    fragmented deleted JPEG and PNG, a deleted random binary, and a fake JPEG header (trap)
ext4.img            (MBR + EXT4 at sector 2048, built with mkfs.ext4 + debugfs in WSL, no root, no mount)
malformed/*.img     truncated, zero-byte, garbage, MBR pointing past the end, FAT with a cluster loop
Windows NTFS / exFAT / FAT32 images come from windows_devices.ps1 (formatted by Windows itself).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

from PIL import Image, ImageDraw

HERE = Path(__file__).resolve().parent
SECTOR = 512


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ payload
def jpeg(seed, w=480, h=360, q=88):
    rnd = random.Random(seed)
    im = Image.new("RGB", (w, h), tuple(rnd.randrange(256) for _ in range(3)))
    d = ImageDraw.Draw(im)
    for _ in range(50):
        x, y = rnd.randrange(w), rnd.randrange(h)
        d.ellipse([x, y, x + rnd.randrange(10, 90), y + rnd.randrange(10, 90)], fill=tuple(rnd.randrange(256) for _ in range(3)))
    d.text((8, 8), f"FX validation image {seed}", fill=(255, 255, 255))
    b = io.BytesIO()
    im.save(b, "JPEG", quality=q)
    return b.getvalue()


def png(seed, w=260, h=180):
    rnd = random.Random(seed)
    im = Image.new("RGB", (w, h))
    im.putdata([(rnd.randrange(256), (x * 3 + seed) % 256, (y * 2) % 256) for y in range(h) for x in range(w)])
    b = io.BytesIO()
    im.save(b, "PNG")
    return b.getvalue()


def pdf(seed):
    import pymupdf
    d = pymupdf.open()
    for i in range(3):
        p = d.new_page()
        p.insert_text((72, 72), f"FORENSIC-X validation document {seed}, page {i + 1}. Synthetic.")
        p.insert_text((72, 100), "x" * 80 + str(random.Random(seed + i).random()))
    return d.tobytes()


def zipf(seed):
    b = io.BytesIO()
    rnd = random.Random(seed)
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("ledger.csv", "".join(f"2026-11-{i % 28 + 1:02d},{rnd.randrange(99999)}\n" for i in range(400)))
        z.writestr("blob.bin", rnd.randbytes(6000))
    return b.getvalue()


def payload(seed=1):
    """Files used by every filesystem test. name -> bytes, and which ones get deleted."""
    files = {
        "README.TXT": b"FORENSIC-X validation volume. Synthetic data only.\r\n",
        "PHOTO_A.JPG": jpeg(seed + 1), "CHART.PNG": png(seed + 2), "REPORT.PDF": pdf(seed + 3),
        "DOCS/ARCHIVE.ZIP": zipf(seed + 4), "DOCS/NOTES.TXT": b"interview notes (synthetic)\r\n",
        "DEL_PHOTO.JPG": jpeg(seed + 11), "DEL_DOC.PDF": pdf(seed + 12), "DEL_ARCH.ZIP": zipf(seed + 13),
    }
    deleted = ["DEL_PHOTO.JPG", "DEL_DOC.PDF", "DEL_ARCH.ZIP"]
    return files, deleted


def write_payload(folder: Path, seed=1) -> dict:
    files, deleted = payload(seed)
    for n, b in files.items():
        p = folder / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b)
    return {"files": {n: {"size": len(b), "sha256": sha(b)} for n, b in files.items()}, "deleted": deleted}


def mbr(img: bytearray, start: int, count: int, ptype: int):
    b = bytearray(SECTOR)
    struct.pack_into("<I", b, 440, 0x46584458)
    pe = bytearray(16)
    pe[4] = ptype
    struct.pack_into("<II", pe, 8, start, count)
    b[446:462] = pe
    b[510:512] = b"\x55\xaa"
    img[0:SECTOR] = b


# ------------------------------------------------------------------ FAT32
class Fat32:
    """A minimal, spec-following FAT32 writer (8.3 names) for building ground-truth images."""
    SPC = 8                                    # 4 KiB clusters
    CL = SECTOR * SPC

    def __init__(self, img: bytearray, part_start: int, part_sectors: int):
        self.img, self.ps, self.n = img, part_start, part_sectors
        rsvd = 32
        n_cl = (part_sectors - rsvd) // self.SPC
        fatsz = -(-(n_cl + 2) * 4 // SECTOR)
        while (rsvd + 2 * fatsz) % self.SPC:  # align the data area to 4 KiB
            rsvd += 1
        self.rsvd, self.fatsz = rsvd, fatsz
        self.data = rsvd + 2 * fatsz
        self.n_cl = (part_sectors - self.data) // self.SPC
        self.fat = [0] * (self.n_cl + 2)
        self.fat[0], self.fat[1] = 0x0FFFFFF8, 0x0FFFFFFF
        self.next = 3                          # cluster 2 = root directory
        self.fat[2] = 0x0FFFFFFF
        self.dirs = {"": {"cluster": 2, "entries": []}}

    def coff(self, c):
        return (self.ps + self.data + (c - 2) * self.SPC) * SECTOR

    def chain(self, clusters):
        for a, b in zip(clusters, clusters[1:] + [None]):
            self.fat[a] = b if b else 0x0FFFFFFF

    def take(self, n):
        cl = list(range(self.next, self.next + n))
        self.next += n
        return cl

    def write(self, clusters, data):
        for i, c in enumerate(clusters):
            part = data[i * self.CL:(i + 1) * self.CL]
            o = self.coff(c)
            self.img[o:o + len(part)] = part

    @staticmethod
    def entry(name, attr, cluster, size):
        base, _, ext = name.partition(".")
        e = bytearray(32)
        e[0:11] = (base.upper().ljust(8)[:8] + ext.upper().ljust(3)[:3]).encode()
        e[11] = attr
        t = (10 << 11) | (32 << 5)
        d = ((2026 - 1980) << 9) | (11 << 5) | 14
        struct.pack_into("<HHHH", e, 14, t, d, d, cluster >> 16)
        struct.pack_into("<HHHI", e, 22, t, d, cluster & 0xFFFF, size)
        return e

    def mkdir(self, name):
        c = self.take(1)
        self.chain(c)
        self.dirs[""]["entries"].append(self.entry(name, 0x10, c[0], 0))
        dot, dotdot = self.entry(".", 0x10, c[0], 0), self.entry("..", 0x10, 0, 0)
        dot[0:11], dotdot[0:11] = b".          ", b"..         "
        self.dirs[name] = {"cluster": c[0], "entries": [dot, dotdot]}

    def add(self, path, data, clusters=None):
        d, _, name = path.rpartition("/")
        n = max(1, -(-len(data) // self.CL))
        clusters = clusters or self.take(n)
        self.chain(clusters)
        self.write(clusters, data)
        self.dirs[d]["entries"].append(self.entry(name, 0x20, clusters[0], len(data)))
        return {"path": path, "clusters": clusters, "size": len(data), "sha256": sha(data),
                "fragments": self.runs(clusters, len(data))}

    def runs(self, clusters, size):
        out, start, prev = [], clusters[0], clusters[0]
        for c in clusters[1:] + [None]:
            if c != prev + 1:
                n = prev - start + 1
                out.append([self.coff(start), n * self.CL])
                start = c
            prev = c if c else prev
        left = size - sum(x[1] for x in out[:-1])
        out[-1][1] = left
        return out

    def delete(self, info):
        d, _, name = info["path"].rpartition("/")
        key = self.entry(name, 0, 0, 0)[0:11]
        for e in self.dirs[d]["entries"]:
            if e[0:11] == key:
                e[0] = 0xE5
        for c in info["clusters"]:
            self.fat[c] = 0

    def finish(self):
        for name, d in self.dirs.items():
            raw = b"".join(d["entries"])
            if name == "":
                vol = bytearray(32)
                vol[0:11], vol[11] = b"FX_FAT32   ", 0x08
                raw = bytes(vol) + raw
            assert len(raw) <= self.CL
            o = self.coff(d["cluster"])
            self.img[o:o + len(raw)] = raw
        b = bytearray(SECTOR)
        b[0:3], b[3:11] = b"\xeb\x58\x90", b"FORENSX "
        struct.pack_into("<HBHBHHBHHHII", b, 11, SECTOR, self.SPC, self.rsvd, 2, 0, 0, 0xF8, 0, 63, 255, self.ps, self.n)
        struct.pack_into("<IHHIHH", b, 36, self.fatsz, 0, 0, 2, 1, 6)
        b[64], b[66] = 0x80, 0x29
        struct.pack_into("<I", b, 67, 0x20261223)
        b[71:82], b[82:90] = b"FX_FAT32   ", b"FAT32   "
        b[510:512] = b"\x55\xaa"
        fsi = bytearray(SECTOR)
        struct.pack_into("<I", fsi, 0, 0x41615252)
        struct.pack_into("<III", fsi, 484, 0x61417272, 0xFFFFFFFF, 0xFFFFFFFF)
        struct.pack_into("<I", fsi, 508, 0xAA550000)
        for s, blk in ((0, b), (1, fsi), (6, b), (7, fsi)):
            o = (self.ps + s) * SECTOR
            self.img[o:o + SECTOR] = blk
        fat = bytearray(self.fatsz * SECTOR)
        for i, v in enumerate(self.fat):
            struct.pack_into("<I", fat, i * 4, v)
        for k in range(2):
            o = (self.ps + self.rsvd + k * self.fatsz) * SECTOR
            self.img[o:o + len(fat)] = fat


def build_fat32(out: Path) -> dict:
    total = 288 * 1024 * 1024 // SECTOR
    img = bytearray(total * SECTOR)
    ps = 2048
    mbr(img, ps, total - ps, 0x0C)
    fs = Fat32(img, ps, total - ps)
    rnd = random.Random(2026)
    truth = {"image": out.name, "filesystem": "FAT32", "partition": {"start_sector": ps, "length_sectors": total - ps},
             "existing": [], "deleted_names": [], "expect_recovered": [], "expect_reconstructed": [], "must_not_recover": []}
    fs.mkdir("DOCS")
    for path, data in [("README.TXT", b"FAT32 validation volume\r\n"), ("PHOTO_A.JPG", jpeg(1)), ("CHART.PNG", png(2)),
                       ("REPORT.PDF", pdf(3)), ("DOCS/ARCHIVE.ZIP", zipf(4)), ("DOCS/NOTES.TXT", b"notes\r\n")]:
        i = fs.add(path, data)
        truth["existing"].append({"path": path, "sha256": i["sha256"], "offset": i["fragments"][0][0]})
    # deleted, contiguous: must be RECOVERED byte-exact
    dels = []
    for path, data, t in [("DEL_JPG1.JPG", jpeg(11), "jpg"), ("DEL_DOC.PDF", pdf(12), "pdf"), ("DEL_PNG.PNG", png(13), "png"),
                          ("DEL_ARCH.ZIP", zipf(14), "zip"), ("DEL_JPG2.JPG", jpeg(15, 640, 480), "jpg")]:
        i = fs.add(path, data)
        dels.append(i)
        truth["expect_recovered"].append({"name": path, "type": t, "sha256": i["sha256"], "offset": i["fragments"][0][0], "size": i["size"]})
    # deleted, fragmented in two (another file's clusters sit between the halves)
    for path, data, t in [("FRAG_JPG.JPG", jpeg(21, 640, 480, 90), "jpg"), ("FRAG_PNG.PNG", png(22), "png")]:
        n = -(-len(data) // fs.CL)
        k = max(1, n // 3)
        first = fs.take(k)
        spacer = fs.add(f"SPACER{t[0].upper()}.BIN", rnd.randbytes(fs.CL * 6))
        truth["existing"].append({"path": spacer["path"], "sha256": spacer["sha256"], "offset": spacer["fragments"][0][0]})
        rest = fs.take(n - k)
        i = fs.add(path, data, first + rest)
        dels.append(i)
        truth["expect_reconstructed"].append({"name": path, "type": t, "sha256": i["sha256"], "fragments": i["fragments"]})
    # deleted, then partly overwritten by a new allocated file: must NOT be claimed
    br = fs.add("BROKEN.JPG", jpeg(31, 640, 480, 92))
    dels.append(br)
    truth["must_not_recover"].append({"name": "BROKEN.JPG", "sha256": br["sha256"], "offset": br["fragments"][0][0]})
    # deleted random binary: nothing should be recovered from it
    rb = fs.add("RANDOM.BIN", rnd.randbytes(fs.CL * 10))
    dels.append(rb)
    # a fake JPEG: valid-looking header followed by garbage, deleted: signature only, never recovered
    fake = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + rnd.randbytes(fs.CL * 3)
    fk = fs.add("FAKE.JPG", fake)
    dels.append(fk)
    truth["must_not_recover"].append({"name": "FAKE.JPG", "sha256": fk["sha256"], "offset": fk["fragments"][0][0]})
    for i in dels:
        fs.delete(i)
        truth["deleted_names"].append(i["path"])
    mid = br["clusters"][len(br["clusters"]) // 3]
    ow = fs.add("NEWFILE.BIN", rnd.randbytes(fs.CL * 3), [mid, mid + 1, mid + 2])
    truth["existing"].append({"path": "NEWFILE.BIN", "sha256": ow["sha256"], "offset": ow["fragments"][0][0]})
    fs.finish()
    out.write_bytes(img)
    truth["image_sha256"] = sha(img)
    return truth


# ------------------------------------------------------------------ EXT4 (WSL)
def wsl_path(p: Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    return "/mnt/" + s[0].lower() + s[2:]


def build_ext4(out: Path, work: Path) -> dict | None:
    """mkfs.ext4 + debugfs inside WSL (no root, no mount), then wrapped in an MBR disk."""
    if sys.platform != "win32" and not shutil.which("mkfs.ext4"):
        return None
    work.mkdir(parents=True, exist_ok=True)
    pl = work / "payload"
    if pl.exists():
        shutil.rmtree(pl)
    meta = write_payload(pl, seed=40)
    fsimg = work / "ext4_fs.raw"
    if fsimg.exists():
        fsimg.unlink()
    cmds = ["mkdir docs"] + [f"write {wsl_path(pl / n)} {n.lower()}" for n in meta["files"]] + \
           [f"rm {n.lower()}" for n in meta["deleted"]]
    (work / "debugfs.cmd").write_text("\n".join(cmds) + "\n", newline="\n")
    sh = (f"set -e\ntruncate -s 96M {wsl_path(fsimg)}\n"
          f"mkfs.ext4 -F -q -b 4096 -L FX_EXT4 -E lazy_itable_init=0,lazy_journal_init=0 {wsl_path(fsimg)}\n"
          f"debugfs -w -f {wsl_path(work / 'debugfs.cmd')} {wsl_path(fsimg)} >/dev/null 2>&1\n"
          f"mkfs.ext4 -V 2>&1 | head -1\n")
    (work / "mk.sh").write_text(sh, newline="\n")
    cmd = ["wsl", "-d", "Ubuntu", "--", "bash", wsl_path(work / "mk.sh")] if sys.platform == "win32" else ["bash", str(work / "mk.sh")]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=180)
    except Exception as e:
        return {"error": f"WSL not available: {e}"}
    if r.returncode != 0 or not fsimg.exists():
        return {"error": (r.stderr or r.stdout).decode("utf-8", "replace").replace("\x00", "")[-400:]}
    fsb = fsimg.read_bytes()
    ps = 2048
    img = bytearray(ps * SECTOR) + bytearray(fsb)
    mbr(img, ps, len(fsb) // SECTOR, 0x83)
    out.write_bytes(img)
    return {"image": out.name, "filesystem": "EXT4", "tool": r.stdout.decode("utf-8", "replace").strip(),
            "partition": {"start_sector": ps, "length_sectors": len(fsb) // SECTOR},
            "files": {n.lower(): v for n, v in meta["files"].items()}, "deleted": [n.lower() for n in meta["deleted"]],
            "image_sha256": sha(img)}


# ------------------------------------------------------------------ malformed
def build_malformed(folder: Path) -> dict:
    folder.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(9)
    out = {}
    (folder / "zero_bytes.img").write_bytes(b"")
    out["zero_bytes.img"] = "empty file"
    (folder / "garbage.img").write_bytes(rnd.randbytes(3 * 1024 * 1024 + 123))
    out["garbage.img"] = "random bytes, odd length, no structure"
    img = bytearray(2 * 1024 * 1024)
    mbr(img, 2048, 10_000_000, 0x07)
    (folder / "mbr_past_end.img").write_bytes(img)
    out["mbr_past_end.img"] = "MBR partition that claims 4.7 GiB on a 2 MiB image"
    fat = bytearray((folder.parent / "fat32_recovery.img").read_bytes()[:8 * 1024 * 1024]) \
        if (folder.parent / "fat32_recovery.img").exists() else bytearray(8 * 1024 * 1024)
    (folder / "fat32_truncated.img").write_bytes(fat)
    out["fat32_truncated.img"] = "FAT32 disk cut to 8 MiB: filesystem says 287 MiB"
    # FAT32 with a cluster chain that loops back on itself and a directory pointing to itself
    full = bytearray((folder.parent / "fat32_recovery.img").read_bytes()) if (folder.parent / "fat32_recovery.img").exists() else None
    if full:
        ps = 2048
        rsvd, = struct.unpack_from("<H", full, ps * SECTOR + 14)
        f = (ps + rsvd) * SECTOR
        struct.pack_into("<III", full, f + 3 * 4, 4, 5, 3)   # clusters 3 -> 4 -> 5 -> 3 ...
        struct.pack_into("<I", full, f + 2 * 4, 2)          # root directory chain points to itself
        (folder / "fat32_loop.img").write_bytes(full[:64 * 1024 * 1024])
        out["fat32_loop.img"] = "FAT32 with a looping cluster chain and a self-referencing root directory"
    hdr = bytearray(4 * 1024 * 1024)
    for o in range(0, len(hdr), 4096):
        hdr[o:o + 4] = b"\xff\xd8\xff\xe0"
    (folder / "header_storm.img").write_bytes(hdr)
    out["header_storm.img"] = "1024 JPEG headers with nothing behind them"
    return out


def build_all(folder: Path) -> dict:
    folder.mkdir(parents=True, exist_ok=True)
    truth = {"fat32": build_fat32(folder / "fat32_recovery.img")}
    truth["ext4"] = build_ext4(folder / "ext4.img", folder / "_ext4_work")
    truth["malformed"] = build_malformed(folder / "malformed")
    (folder / "validation_truth.json").write_text(json.dumps(truth, indent=2))
    return truth


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "test_images"
    t = build_all(out)
    print(json.dumps({k: (v if k == "malformed" else {kk: vv for kk, vv in (v or {}).items() if kk in ("image", "filesystem", "error", "tool")})
                      for k, v in t.items()}, indent=1))
