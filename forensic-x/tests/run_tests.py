"""FORENSIC-X end-to-end tests against the real API, on synthetic images, in a throw-away data folder.

Run from the forensic-x folder:   python -m tests.run_tests
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import time
from pathlib import Path

TMP = Path(tempfile.mkdtemp(prefix="fx_test_"))
os.environ["FORENSICX_DATA"] = str(TMP / "data")

from fastapi.testclient import TestClient  # noqa: E402

from backend import db  # noqa: E402
from backend.main import app  # noqa: E402
from tests.make_test_images import build  # noqa: E402

c = TestClient(app)
results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def wait(aid, timeout=120):
    t = time.time()
    while time.time() - t < timeout:
        a = c.get(f"/api/acquisitions/{aid}").json()
        if a["status"] != "running":
            return a
        time.sleep(0.2)
    raise TimeoutError(aid)


def acquire(src, **kw):
    r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": str(src), **kw})
    assert r.status_code == 200, r.text
    return wait(r.json()["id"])


imgs = TMP / "data" / "test_images"
truth = build(imgs)
disk, noisy = imgs / "disk_fat16.img", imgs / "blank_noisy.img"
orig_disk, orig_noisy = sha(disk), sha(noisy)
CASE = c.post("/api/cases", json={"name": "Synthetic test case", "examiner": "test-runner"}).json()["id"]

# 1. valid disk image, clean acquisition
a1 = acquire(disk)
check("1 valid image: acquisition VERIFIED", a1["status"] == "VERIFIED", a1["status"])
check("1 image SHA-256 == source SHA-256 == known file hash",
      a1["image_sha256"] == a1["source_sha256"] == a1["source_rehash_sha256"] == orig_disk)
check("1 all sectors processed, no errors", a1["sectors_read"] == a1["total_sectors"] == 32768 and a1["bad_sector_count"] == 0)
check("1 image stored read-only", not (os.stat(a1["output_path"]).st_mode & stat.S_IWRITE))

# 2. existing files found by filesystem analysis
an = c.post(f"/api/acquisitions/{a1['id']}/analyse").json()
fs = an["filesystems"][0] if an["filesystems"] else {}
paths = {f["path"].lstrip("/").upper() for f in fs.get("files", []) if not f.get("deleted")}
check("2 MBR partition table + FAT16 partition at sector 2048",
      an["partition_table"] == "DOS" and any(p["start_sector"] == 2048 and p.get("filesystem") == "FAT16" for p in an["partitions"]))
check("2 every existing file listed", all(n in paths for n in truth["existing"]), sorted(paths))
check("2 deleted entries listed from metadata", fs.get("deleted_count") == 3, fs.get("deleted_count"))
check("2 analysis did not change the image", an["image_unchanged"])

# 3 + 4. deleted JPEGs and unallocated space
cv = c.post(f"/api/acquisitions/{a1['id']}/carve").json()
rec = {r["offset"]: r for r in cv["results"] if r["status"] == "RECOVERED"}
for d in truth["deleted"]:
    r = rec.get(d["offset"])
    check(f"3 deleted {d['name']} recovered at its true offset with its true size", r and r["length"] == d["size"])
h = truth["hidden"][0]
check("4 JPEG in unallocated space outside the partition recovered", h["offset"] in rec and rec[h["offset"]]["length"] == h["size"])
broken = truth["must_not_recover"][0]["offset"]
check("3 partly overwritten deleted JPEG NOT claimed as recovered", broken not in rec,
      next((r["status"] for r in cv["results"] if r["offset"] == broken), "not listed"))
alloc_offsets = {1069056}  # PHOTO1.JPG (allocated) must not be carved: only unallocated space is scanned
check("4 allocated files are not carved (unallocated only)", not any(r["ftype"] == "jpg" and r["offset"] < 1120768 and r["offset"] > 1048576 for r in cv["results"]))
check("4 carving did not change the image", cv["image_unchanged"])
check("4 recovered files stored outside the evidence folder", all("recovered" in (r["path"] or "") and "evidence" not in (r["path"] or "") for r in rec.values()))
n2 = c.post(f"/api/acquisitions/{(acquire(noisy))['id']}/carve").json()
check("4 no filesystem: whole image scanned, PNG among random data recovered",
      any(r["status"] == "RECOVERED" and r["offset"] == truth["noisy_png_offset"] for r in n2["results"]))

# 5. unreadable / damaged regions
# ---- 8-10: fragments, reconstruction, confidence, timeline
ft = truth["fragmented"]
fa = acquire(imgs / ft["image"])
fcv = c.post(f"/api/acquisitions/{fa['id']}/carve").json()
check("8 header/footer carver alone cannot recover the fragmented JPEG",
      not any(r["offset"] == ft["jpeg_a"]["fragments"][0][0] and r["status"] == "RECOVERED" for r in fcv["results"]))
fr = c.post(f"/api/acquisitions/{fa['id']}/fragments").json()
byoff = {f["header_offset"]: f for f in fr["files"]}
for key, label in (("jpeg_a", "JPEG"), ("png_b", "PNG")):
    g = ft[key]
    f = byoff.get(g["fragments"][0][0], {})
    check(f"8 fragmented {label} reconstructed byte-exact (SHA-256 matches original)",
          f.get("status") == "RECONSTRUCTED" and f.get("sha256") == g["sha256"], f.get("status"))
    check(f"8 {label} fragments located at their true offsets and lengths",
          [[x["offset"], x["length"]] for x in f.get("fragments", [])] == g["fragments"], f.get("fragments"))
    check(f"8 {label} confidence score >= 80 with breakdown",
          f.get("confidence", {}).get("score", 0) >= 80 and set(f["confidence"]["breakdown"]) == {"decoder", "structure", "classifier", "fragmentation"},
          f.get("confidence"))
offs = {x["offset"]: x for x in fr["fragments"]}
cfr = [o for o, _ in ft["headerless_jpeg_c"]]
check("9 headerless JPEG fragments detected (no header present)",
      all(o in offs and offs[o]["type"] == "jpeg" and not offs[o]["has_header"] for o in cfr), sorted(offs))
check("9 the two JPEG fragments associated as possibly one file",
      offs.get(cfr[0], {}).get("group") is not None and offs.get(cfr[0], {}).get("group") == offs.get(cfr[1], {}).get("group"))
check("9 headerless text fragment detected", offs.get(ft["headerless_text_d"][0], {}).get("type") in ("text", "csv"))
check("9 random filler never claimed as a file fragment", set(offs) <= set(cfr) | {ft["headerless_text_d"][0]}, sorted(offs))
check("9 fragment analysis did not change the image", fr["image_unchanged"])
check("9 classifier recorded (FragNet used unchanged or fallback named)", "FragNet" in fr["classifier"] or "fallback" in fr["classifier"], fr["classifier"])
d1 = c.post(f"/api/acquisitions/{a1['id']}/fragments").json()
check("8 overwritten BROKEN.JPG is NOT reconstructed",
      not any(f["status"] == "RECONSTRUCTED" and f["header_offset"] == truth["must_not_recover"][0]["offset"] for f in d1["files"]),
      [(f["header_offset"], f["status"]) for f in d1["files"]])
tl = c.get(f"/api/acquisitions/{a1['id']}/timeline").json()["events"]
check("10 timeline has filesystem times of deleted files",
      any(e["source"] == "filesystem" and e["deleted"] and "ELETED1.JPG" in e["item"].upper() and e["ts"] == "2026-11-14T10:32:00" and e["event"] == "file modified" for e in tl))
check("10 timeline includes custody events and is in time order",
      any(e["source"] == "custody" for e in tl) and [e["ts"] for e in tl] == sorted(e["ts"] for e in tl))
tl2 = c.get(f"/api/acquisitions/{fa['id']}/timeline").json()["events"]
check("10 EXIF capture time of the reconstructed photo on the timeline",
      any(e["source"] == "exif" and e["ts"] == "2026-11-13T21:47:05" for e in tl2), [e for e in tl2 if e["source"] == "exif"])
check("10 every timeline event names its clock source", all(e.get("clock") for e in tl + tl2))

# ---- 11: verified file / folder copy (logical acquisition)
lsrc = TMP / "pendrive"
(lsrc / "DCIM").mkdir(parents=True)
(lsrc / "DCIM" / "IMG_0001.JPG").write_bytes(Path(imgs / "frag_unalloc.img").read_bytes()[:3_000_000])
(lsrc / "notes.txt").write_text("synthetic notes")
(lsrc / "empty.bin").write_bytes(b"")
src_before = {p.name: sha(p) for p in lsrc.rglob("*") if p.is_file()}
r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": str(lsrc), "mode": "logical", "output_dir": str(TMP / "evidence_drive")}).json()
la = wait(r["id"])
man = la.get("manifest") or {"files": []}
check("11 folder copy: VERIFIED, every file copied byte-for-byte", la["status"] == "VERIFIED" and len(man["files"]) == 3
      and all(f["source_sha256"] == f["copy_sha256"] == f["source_rehash_sha256"] for f in man["files"]), la.get("message"))
check("11 copies identical to originals and stored in the chosen folder",
      all(sha(Path(la["output_path"]) / "files" / f["path"]) == src_before[Path(f["path"]).name] for f in man["files"])
      and str(TMP / "evidence_drive") in la["output_path"])
check("11 source folder unchanged", src_before == {p.name: sha(p) for p in lsrc.rglob("*") if p.is_file()})
check("11 copies re-verify as MATCH", c.post(f"/api/acquisitions/{la['id']}/reverify").json()["result"] == "MATCH")
check("11 output inside the source refused",
      c.post("/api/acquisitions", json={"case_id": CASE, "source_path": str(lsrc), "mode": "logical", "output_dir": str(lsrc / "out")}).status_code == 400)
r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": "\\\\.\\E:"})
check("safety: whole-volume imaging refused without confirmation", r.status_code == 400, r.json().get("detail"))

bad = [2100, 2101, 2102, 9000]
a5 = acquire(disk, simulate_bad_sectors=bad)
check("5 damaged source: NOT VERIFIED (never VERIFIED)", a5["status"] == "NOT VERIFIED", a5["status"])
check("5 every unreadable sector recorded", sorted(b["sector"] for b in a5["bad_sectors"]) == bad)
check("5 source hash withheld, image still full size", a5["source_sha256"] is None and a5["bytes_acquired"] == disk.stat().st_size)
img5 = Path(a5["output_path"]).read_bytes()
check("5 unreadable sectors zero-filled, neighbours intact",
      img5[2100 * 512:2103 * 512] == b"\0" * 1536 and img5[2099 * 512:2100 * 512] == disk.read_bytes()[2099 * 512:2100 * 512])

# 6. incomplete acquisition
a6 = acquire(disk, simulate_stop_after_bytes=5 * 1024 * 1024)
check("6 interrupted acquisition: INCOMPLETE, not verified", a6["status"] == "INCOMPLETE" and a6["source_sha256"] is None, a6["status"])
check("6 bytes acquired recorded correctly", a6["bytes_acquired"] == 5 * 1024 * 1024)

# 7. integrity mismatch: the stored image is altered after acquisition
p = Path(a1["output_path"])
os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
with open(p, "r+b") as f:
    f.seek(3 * 1024 * 1024 + 77)
    f.write(b"X")
rv = c.post(f"/api/acquisitions/{a1['id']}/reverify").json()
check("7 altered image detected: MISMATCH", rv["result"] == "MISMATCH")
check("7 changed chunk located (chunk 3)", [x["chunk"] for x in rv["changed_chunks"]] == [3], rv.get("changed_chunks"))
clean = c.post(f"/api/acquisitions/{a5['id']}/reverify").json()
check("7 untouched image re-verifies as MATCH", clean["result"] == "MATCH")

# safety
r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": r"\\.\PhysicalDrive0"})
check("safety: physical device refused without confirmation", r.status_code == 400, r.json().get("detail"))
r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": str(TMP / "missing.img")})
check("safety: missing source refused", r.status_code == 400)
from backend.safety import SafetyError, validate_output  # noqa: E402
try:
    validate_output(str(disk), str(disk))
    check("safety: output == source refused", False)
except SafetyError:
    check("safety: output == source refused", True)
try:
    validate_output(str(disk), a5["output_path"])
    check("safety: existing output never overwritten", False)
except SafetyError:
    check("safety: existing output never overwritten", True)

# originals untouched, custody intact and append-only
check("original test images unchanged after every test", sha(disk) == orig_disk and sha(noisy) == orig_noisy)
cu = c.get("/api/custody").json()
check("chain of custody intact", cu["verify"]["intact"], cu["verify"])
try:
    with db.conn() as con:
        con.execute("delete from custody where seq=1")
    check("chain of custody is append-only (delete refused)", False)
except Exception as e:
    check("chain of custody is append-only (delete refused)", "append-only" in str(e))
rp = c.get(f"/api/acquisitions/{a5['id']}/report")
check("acquisition report renders", rp.status_code == 200 and "NOT VERIFIED" in rp.text and "2100" in rp.text)

passed = sum(ok for _, ok, _ in results)
print(f"\n{passed}/{len(results)} checks passed")
(Path(__file__).resolve().parent / "last_results.json").write_text(json.dumps(
    [{"check": n, "pass": ok, "detail": str(d)} for n, ok, d in results], indent=1))
for root, dirs, files in os.walk(TMP):
    for f in files:
        os.chmod(os.path.join(root, f), stat.S_IWRITE | stat.S_IREAD)
shutil.rmtree(TMP, ignore_errors=True)
sys.exit(0 if passed == len(results) else 1)
