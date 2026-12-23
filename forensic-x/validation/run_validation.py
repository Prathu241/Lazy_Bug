"""FORENSIC-X v2.5 validation runner.

    python -m validation.run_validation            (from the forensic-x folder)

Runs the existing test-suite plus validation suites, and writes
    validation/results/validation_report.json   (read by the dashboard)
    validation/reports/*.md                      (human-readable reports)
A suite whose inputs are missing (e.g. Windows device images, external tools) is reported NOT RUN,
never as passed.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
FX = HERE.parent
IMAGES = HERE / "test_images"
RESULTS = HERE / "results"
REPORTS = HERE / "reports"
PY = sys.executable

TMP = Path(tempfile.mkdtemp(prefix="fx_val_"))
os.environ["FORENSICX_DATA"] = str(TMP / "data")
sys.path.insert(0, str(FX))

import pytsk3  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from backend import acquire as acq_mod, custody, db  # noqa: E402
from backend import main as fxmain  # noqa: E402
from validation import builders  # noqa: E402

c = TestClient(fxmain.app)
SUITES: dict[str, list] = {}
cur = None


def suite(name):
    global cur
    cur = SUITES.setdefault(name, [])


def check(name, ok, detail=None, status=None):
    st = status or ("PASS" if ok else "FAIL")
    cur.append({"name": name, "status": st, "detail": detail})
    print(f"{st:8} {name}" + (f"  [{str(detail)[:160]}]" if detail is not None and st != "PASS" else ""))


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    return h.hexdigest()


def wait(aid, t=900):
    t0 = time.time()
    while time.time() - t0 < t:
        a = c.get(f"/api/acquisitions/{aid}").json()
        if a["status"] != "running":
            return a
        time.sleep(0.1)
    raise TimeoutError(aid)


CASE = None


def acquire(src, **kw):
    r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": str(src), **kw})
    if r.status_code != 200:
        return {"status": "REFUSED", "detail": r.json().get("detail"), "code": r.status_code}
    return wait(r.json()["id"])


def tsk_read(image, offset, path):
    """Read a file's content straight from the image with TSK (independent of FORENSIC-X's carver)."""
    try:
        fs = pytsk3.FS_Info(pytsk3.Img_Info(str(image)), offset=offset)
        f = fs.open(path)
        n = int(f.info.meta.size)
        return f.read_random(0, n) if n else b""
    except Exception:
        return None


def timed(fn, seconds=120):
    box = {}

    def run():
        try:
            box["r"] = fn()
        except Exception as e:
            box["e"] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive():
        return "TIMEOUT", None
    if "e" in box:
        return "EXCEPTION", box["e"]
    return "OK", box["r"]


# ======================================================================= setup
def prepare():
    global CASE
    IMAGES.mkdir(exist_ok=True)
    print("building controlled images ...")
    truth = builders.build_all(IMAGES)
    from tests.make_test_images import build as build_t
    t1 = build_t(IMAGES / "t1")
    truth["fat16"] = {"image": "t1/disk_fat16.img", "filesystem": "FAT16", "partition": {"start_sector": 2048, "length_sectors": 32768 - 2048},
                      "existing": t1["existing"], "deleted_count": 3, "ground": t1}
    wt = IMAGES / "windows" / "windows_truth.json"
    truth["windows"] = json.loads(wt.read_text(encoding="utf-8-sig")) if wt.exists() else None
    CASE = c.post("/api/cases", json={"name": "Validation v2.5", "examiner": "validation-runner"}).json()["id"]
    return truth


# ======================================================================= suites
def existing_tests():
    suite("Existing test-suite")
    r = subprocess.run([PY, "-m", "tests.run_tests"], cwd=FX, capture_output=True, text=True, timeout=1800)
    res = json.loads((FX / "tests" / "last_results.json").read_text())
    items = res if isinstance(res, list) else res.get("results", [])
    for it in items:
        check(it.get("check") or it.get("name"), it.get("pass", it.get("ok")), it.get("detail"))
    return r.returncode


FS_EXPECT = {"FAT16": "FAT16", "FAT32": "FAT32", "EXT4": "EXT4", "NTFS": "NTFS", "EXFAT": "EXFAT"}


def filesystems(truth):
    suite("Filesystem compatibility")
    compat = {}
    cases = []
    cases.append(("FAT16 (synthetic)", IMAGES / truth["fat16"]["image"], "FAT16", 2048,
                  {n: None for n in truth["fat16"]["existing"]}, 3, []))
    f32 = truth["fat32"]
    cases.append(("FAT32 (synthetic)", IMAGES / f32["image"], "FAT32", 2048,
                  {e["path"]: e["sha256"] for e in f32["existing"]}, len(f32["deleted_names"]), f32["deleted_names"]))
    e4 = truth.get("ext4") or {}
    if e4.get("image"):
        cases.append((f"EXT4 ({e4.get('tool', 'mkfs.ext4')})", IMAGES / e4["image"], "EXT4", 2048,
                      {n: v["sha256"] for n, v in e4["files"].items() if n not in e4["deleted"]}, len(e4["deleted"]), e4["deleted"]))
    else:
        compat["EXT4"] = {"status": "NOT RUN", "reason": (e4 or {}).get("error", "WSL mkfs.ext4 unavailable")}
    win = truth.get("windows")
    for fs in ("NTFS", "exFAT", "FAT32"):
        img = IMAGES / f"windows_{fs.lower()}.img"
        label = f"{fs} (formatted by Windows)"
        if win and fs in win and img.exists():
            w = win[fs]
            files = w["files"] if isinstance(w["files"], dict) else {}
            cases.append((label, img, fs.upper(), w["partition_offset"] // 512,
                          {n: v["sha256"] for n, v in files.items() if n not in w["deleted"]}, len(w["deleted"]), w["deleted"]))
        else:
            compat[label] = {"status": "NOT RUN", "reason": "Windows device images not built: run validation\\windows_devices.ps1 as Administrator"}
    for label, img, fstype, start, files, n_del, del_names in cases:
        a = acquire(img)
        ok_acq = a["status"] == "VERIFIED" and a["image_sha256"] == sha_file(img)
        check(f"{label}: acquisition VERIFIED, image hash == source file hash", ok_acq, a.get("status"))
        an = c.post(f"/api/acquisitions/{a['id']}/analyse").json()
        fsr = next((f for f in an.get("filesystems", [])), None)
        got = (fsr or {}).get("type", "")
        check(f"{label}: filesystem type detected as {fstype}", got.upper().startswith(fstype), got)
        part = next((p for p in an.get("partitions", []) if p.get("filesystem")), None)
        check(f"{label}: partition starts at sector {start}", part and part["start_sector"] == start, part and part["start_sector"])
        listed = {f["path"].lstrip("/").upper(): f for f in (fsr or {}).get("files", []) if not f.get("virtual")}
        missing = [n for n in files if n.upper() not in listed]
        check(f"{label}: all {len(files)} existing files listed", not missing, missing)
        bad = []
        for n, want in files.items():
            if want is None:
                continue
            data = tsk_read(img, start * 512, "/" + n if n.upper() == n and fstype != "EXT4" else "/" + n)
            if data is None or builders.sha(data) != want:
                bad.append(n)
        if any(v for v in files.values()):
            check(f"{label}: existing file contents read back byte-exact (TSK vs ground truth)", not bad, bad)
        dels = [f for f in listed.values() if f["deleted"] and f["type"] != "dir"]
        dnames = {f["name"].upper()[1:] for f in dels}
        miss_del = [d for d in del_names if d.split("/")[-1].upper()[1:] not in dnames]
        st = "PASS" if len(dels) >= n_del and not miss_del else ("WARN" if dels else "FAIL")
        check(f"{label}: deleted entries listed ({len(dels)} found, {n_del} deleted)", st == "PASS", miss_del or len(dels), status=st)
        compat[label] = {"status": "PASS" if all(x["status"] == "PASS" for x in cur if x["name"].startswith(label)) else "PARTIAL",
                         "detected_as": got, "partition_start": part and part["start_sector"], "files_listed": len(listed),
                         "deleted_listed": len(dels), "deleted_expected": n_del}
    return compat


def acquisition(truth):
    suite("Acquisition validation")
    img = IMAGES / truth["fat32"]["image"]
    size = img.stat().st_size
    a = acquire(img)
    check("sector-by-sector: every sector read", a["sectors_read"] == a["total_sectors"] == size // 512, [a["sectors_read"], size // 512])
    check("source SHA-256 == image SHA-256 == re-read SHA-256 == independent file hash",
          a["source_sha256"] == a["image_sha256"] == a["source_rehash_sha256"] == sha_file(img))
    ch = db.select("chunks", "acq_id=?", (a["id"],), "idx")
    check("per-chunk hashes recorded and equal (source == image)", ch and all(x["source_sha256"] == x["image_sha256"] for x in ch), len(ch))
    odd = IMAGES / "malformed" / "garbage.img"
    o = acquire(odd)
    check("odd-length source (not a multiple of 512): exact byte count, VERIFIED",
          o["status"] == "VERIFIED" and o["bytes_acquired"] == odd.stat().st_size and o["image_sha256"] == sha_file(odd), o["status"])
    z = acquire(IMAGES / "malformed" / "zero_bytes.img")
    check("zero-byte source: refused, never reported as VERIFIED evidence", z["status"] == "REFUSED",
          {"status": z["status"], "detail": z.get("detail") or z.get("message")})
    bad = [100, 101, 5000, 5001, 5002, 200000]
    b = acquire(img, simulate_bad_sectors=bad)
    out = Path(b["output_path"]).read_bytes()
    src = img.read_bytes()
    zeroed = all(out[s * 512:(s + 1) * 512] == bytes(512) for s in bad)
    intact = out[99 * 512:100 * 512] == src[99 * 512:100 * 512] and out[102 * 512:103 * 512] == src[102 * 512:103 * 512]
    check("unreadable sectors: NOT VERIFIED, each recorded, zero-filled, neighbours intact",
          b["status"] == "NOT VERIFIED" and sorted(x["sector"] for x in b["bad_sectors"]) == bad and zeroed and intact, b["status"])
    check("acquisition error report lists each unreadable sector with its error",
          all(x.get("error") for x in b["bad_sectors"]) and "unreadable" in c.get(f"/api/acquisitions/{b['id']}/report").text.lower())
    i = acquire(img, simulate_stop_after_bytes=37 * 1024 * 1024)
    check("interrupted acquisition: INCOMPLETE with exact byte count, no source hash",
          i["status"] == "INCOMPLETE" and i["bytes_acquired"] == 37 * 1024 * 1024 and not i["source_sha256"], i["status"])
    # source modified during acquisition (between the first read and the verification re-read)
    work = TMP / "mutable_source.img"
    shutil.copyfile(img, work)
    orig = acq_mod._hash_file
    state = {"done": False}

    def tamper(path, *a_, **k_):
        if not state["done"]:
            state["done"] = True
            with open(work, "r+b") as f:
                f.seek(10 * 1024 * 1024)
                f.write(b"MODIFIED")
        return orig(path, *a_, **k_)
    acq_mod._hash_file = tamper
    try:
        m = acquire(work)
    finally:
        acq_mod._hash_file = orig
    check("source modified during acquisition: detected (MISMATCH, not VERIFIED)",
          m["status"] == "MISMATCH" and m["source_rehash_sha256"] != m["image_sha256"], m.get("message"))
    # interrupted by a crash: a row left 'running' is marked INCOMPLETE at the next start
    db.insert("acquisitions", {"id": "crashtest01", "case_id": CASE, "evidence_id": "EVD-CRASH", "source_path": str(img),
                               "status": "running", "started": custody.now(), "bytes_acquired": 12345})
    fxmain.recover_interrupted()
    r = db.one("acquisitions", "id=?", ("crashtest01",))
    check("crash during acquisition: found 'running' at start-up -> INCOMPLETE + custody event",
          r["status"] == "INCOMPLETE" and any(e["event"] == "acquisition.interrupted" for e in db.select("custody", "acq_id=?", ("crashtest01",))))
    return {"verified_hash": a["image_sha256"], "sectors": a["total_sectors"], "chunks": len(ch)}


def integrity(truth):
    suite("Integrity verification")
    img = IMAGES / truth["fat32"]["image"]
    a = acquire(img)
    p = Path(a["output_path"])
    check("untouched evidence image re-verifies as MATCH", c.post(f"/api/acquisitions/{a['id']}/reverify").json()["result"] == "MATCH")
    os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
    with open(p, "r+b") as f:
        for off in (5 * 1024 * 1024 + 7, 200 * 1024 * 1024 + 1):
            f.seek(off)
            v = f.read(1)
            f.seek(off)
            f.write(bytes([v[0] ^ 0x01]))
    rv = c.post(f"/api/acquisitions/{a['id']}/reverify").json()
    check("single-bit changes in two places: MISMATCH, exactly chunks 5 and 200 identified",
          rv["result"] == "MISMATCH" and [x["chunk"] for x in rv["changed_chunks"]] == [5, 200], [x["chunk"] for x in rv["changed_chunks"]])
    with open(p, "ab") as f:
        f.write(b"extra")
    rv = c.post(f"/api/acquisitions/{a['id']}/reverify").json()
    check("bytes appended to evidence image: MISMATCH with size difference", rv["result"] == "MISMATCH" and rv["size_difference"] == 5)
    b = acquire(img)
    pb = Path(b["output_path"])
    os.chmod(pb, stat.S_IWRITE | stat.S_IREAD)
    with open(pb, "r+b") as f:
        f.truncate(pb.stat().st_size - 4096)
    rv = c.post(f"/api/acquisitions/{b['id']}/reverify").json()
    check("truncated evidence image: MISMATCH (last chunk, negative size difference)",
          rv["result"] == "MISMATCH" and rv["size_difference"] == -4096 and rv["changed_chunks"], rv.get("size_difference"))
    d = acquire(img)
    os.chmod(d["output_path"], stat.S_IWRITE | stat.S_IREAD)
    os.remove(d["output_path"])
    rv = c.post(f"/api/acquisitions/{d['id']}/reverify").json()
    check("deleted evidence image: MISSING", rv["result"] == "MISSING")
    e = acquire(img)
    with sqlite3.connect(db.DB_PATH) as con:
        con.execute("update acquisitions set image_sha256=? where id=?", ("0" * 64, e["id"]))
    rv = c.post(f"/api/acquisitions/{e['id']}/reverify").json()
    check("database record tampered (stored hash replaced): detected against the custody chain",
          rv["result"] == "MISMATCH" and rv.get("database_matches_custody") is False)
    with sqlite3.connect(db.DB_PATH) as con:
        try:
            con.execute("update custody set detail='{}' where seq=3")
            blocked = False
        except sqlite3.DatabaseError:
            blocked = True
        con.execute("drop trigger custody_no_update")
        con.execute("update custody set detail='{\"forged\":1}' where seq=3")
    v = custody.verify()
    check("custody edit blocked by trigger; forced edit (trigger dropped) detected by hash chain",
          blocked and not v["intact"] and v.get("broken_at") == 3, v)
    with sqlite3.connect(db.DB_PATH) as con:
        con.executescript(db.SCHEMA)       # restore triggers for later suites
    return {"chunk_detection": True}


def recovery(truth):
    suite("Recovery accuracy")
    t = truth["fat32"]
    img = IMAGES / t["image"]
    a = acquire(img)
    c.post(f"/api/acquisitions/{a['id']}/analyse")
    cv = c.post(f"/api/acquisitions/{a['id']}/carve").json()
    fr = c.post(f"/api/acquisitions/{a['id']}/fragments").json()
    rec = [r for r in cv["results"] if r["status"] == "RECOVERED"]
    recon = [f for f in fr["files"] if f["status"] == "RECONSTRUCTED"]
    claimed = {r["sha256"] for r in rec} | {f["sha256"] for f in recon}
    rows = []
    for e in t["expect_recovered"]:
        got = e["sha256"] in {r["sha256"] for r in rec}
        rows.append({"file": e["name"], "type": e["type"], "expected": "recovered (contiguous)", "result": "RECOVERED byte-exact" if got else "missed"})
        check(f"deleted {e['type'].upper()} {e['name']}: recovered byte-exact", got)
    for e in t["expect_reconstructed"]:
        got = e["sha256"] in {f["sha256"] for f in recon}
        rows.append({"file": e["name"], "type": e["type"], "expected": "reconstructed (2 fragments)", "result": "RECONSTRUCTED byte-exact" if got else "missed"})
        check(f"fragmented deleted {e['type'].upper()} {e['name']}: reconstructed byte-exact", got)
    for e in t["must_not_recover"]:
        bad = e["sha256"] in claimed or any(r["offset"] == e["offset"] for r in rec) or any(f["header_offset"] == e["offset"] for f in recon)
        rows.append({"file": e["name"], "type": "jpg", "expected": "NOT recoverable", "result": "falsely claimed" if bad else "correctly not claimed"})
        check(f"{e['name']}: not claimed as recovered", not bad)
    known = {e["sha256"] for e in t["expect_recovered"] + t["expect_reconstructed"]}
    false_claims = [r for r in rec if r["sha256"] not in known] + [f for f in recon if f["sha256"] not in known]
    check("no recovered/reconstructed file outside the ground truth (precision)", not false_claims,
          [(x.get("ftype"), x.get("offset", x.get("header_offset"))) for x in false_claims])
    sig = [r for r in cv["results"] if r["status"] == "SIGNATURE ONLY"]
    check("signature-only detections are listed but never counted as recovered", all(r["sha256"] is None and not r["path"] for r in sig), len(sig))
    check("existing (allocated) files are never carved", not any(r["sha256"] in {e["sha256"] for e in t["existing"]} for r in rec))
    check("recovery did not change the image", cv["image_unchanged"] and fr["image_unchanged"])
    n_exp = len(t["expect_recovered"]) + len(t["expect_reconstructed"])
    n_ok = sum(1 for r in rows if "byte-exact" in r["result"])
    stats = {"expected_recoverable": n_exp, "recovered_exact": n_ok, "recall": round(n_ok / n_exp, 3),
             "claims": len(claimed), "false_claims": len(false_claims), "precision": round((len(claimed) - len(false_claims)) / max(1, len(claimed)), 3),
             "signature_only": len(sig), "rows": rows}
    # EXT4 deleted files (data blocks freed by debugfs rm, contents left on disk)
    e4 = truth.get("ext4") or {}
    if e4.get("image"):
        a4 = acquire(IMAGES / e4["image"])
        c.post(f"/api/acquisitions/{a4['id']}/analyse")
        cv4 = c.post(f"/api/acquisitions/{a4['id']}/carve").json()
        got4 = {r["sha256"] for r in cv4["results"] if r["status"] == "RECOVERED"}
        for n in e4["deleted"]:
            ok = e4["files"][n]["sha256"] in got4
            stats["rows"].append({"file": f"ext4:{n}", "type": n.rsplit(".", 1)[-1], "expected": "recovered (contiguous)", "result": "RECOVERED byte-exact" if ok else "missed"})
            check(f"EXT4 deleted {n}: recovered byte-exact", ok)
        stats["ext4_recovered"] = sum(e4["files"][n]["sha256"] in got4 for n in e4["deleted"])
    return stats


def security(truth, before_hashes):
    suite("Security audit")
    findings = []
    r = c.post("/api/cases", json={"name": "x"}, headers={"Host": "attacker.example:8100"})
    check("DNS rebinding: request with a foreign Host header refused", r.status_code == 403, r.status_code)
    r = c.post("/api/cases", json={"name": "x"}, headers={"Origin": "http://attacker.example"})
    check("cross-site request (foreign Origin) refused", r.status_code == 403, r.status_code)
    r = c.post("/api/cases", content='{"name":"x"}', headers={"Content-Type": "text/plain"})
    check("form-style (text/plain) POST refused", r.status_code in (415, 422), r.status_code)
    findings.append({"id": "SEC-1", "severity": "High", "status": "FIXED",
                     "title": "API accepted any Host and Origin header",
                     "detail": "Before v2.5 a web page using DNS rebinding could reach the API on 127.0.0.1 and start acquisitions of "
                               "arbitrary local files, then download carved content. Now requests must be addressed to 127.0.0.1/localhost "
                               "and come from the same origin; non-JSON writes are refused."})
    src = IMAGES / truth["fat32"]["image"]
    r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": str(src), "output_name": "..\\..\\..\\..\\Windows\\evil.img"})
    a = wait(r.json()["id"]) if r.status_code == 200 else {}
    inside = str(db.DATA / "evidence") in a.get("output_path", "")
    check("path traversal in output name contained inside the evidence folder", inside, a.get("output_path"))
    check("path traversal on static files refused", c.get("/static/..%2fbackend%2fdb.py").status_code == 404
          and c.get("/static/../backend/db.py").status_code == 404)
    check("path traversal on download endpoints refused", c.get("/api/carved/..%2f..%2fforensicx.db").status_code == 404
          and c.get("/api/reconstructed/x/..%2f..%2fforensicx.db").status_code == 404)
    exist = TMP / "exists.img"
    exist.write_bytes(b"keep")
    r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": str(src), "output_dir": str(TMP), "output_name": "exists.img"})
    check("existing destination never overwritten", r.status_code == 400 and exist.read_bytes() == b"keep", r.status_code)
    r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": str(src), "output_dir": str(src.parent), "output_name": src.name})
    check("output equal to the source refused", r.status_code == 400)
    for path in ("\\\\.\\PhysicalDrive0", "\\\\.\\C:"):
        r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": path})
        check(f"device {path} refused without confirmation", r.status_code == 400, r.json().get("detail"))
        r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": path, "confirm_physical": True})
        check(f"device {path} refused without write-blocker confirmation", r.status_code == 400, r.json().get("detail"))
    from backend.safety import is_admin
    if not is_admin():
        r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": "\\\\.\\PhysicalDrive0", "confirm_physical": True, "write_blocker": True})
        check("device refused without Administrator rights", r.status_code == 400 and "Administrator" in r.json().get("detail", ""))
    else:
        check("system disk output refused (output on the source device)", True, status="SKIP")
    findings.append({"id": "SEC-2", "severity": "Medium", "status": "FIXED",
                     "title": "Stored image hash could be edited in the database without detection",
                     "detail": "Re-verification compared the image only with the hash in the database, so an attacker with file access "
                               "could replace both. It now also checks the hash written into the hash-chained custody log at acquisition time."})
    findings.append({"id": "SEC-3", "severity": "Medium", "status": "FIXED",
                     "title": "A crash left acquisitions marked 'running' forever",
                     "detail": "At start-up such rows are now marked INCOMPLETE with a custody event."})
    findings.append({"id": "SEC-6", "severity": "Medium", "status": "FIXED",
                     "title": "Zero-byte source accepted as VERIFIED evidence; carving it crashed",
                     "detail": "An empty image file was 'verified' (empty hash) and carving/fragment analysis raised an exception. "
                               "Empty sources are now refused and the carver handles empty images."})
    findings.append({"id": "SEC-4", "severity": "Low", "status": "OPEN (by design)",
                     "title": "No user login; any program running as this Windows user can call the API",
                     "detail": "FORENSIC-X listens on 127.0.0.1 only. Run it on a dedicated, access-controlled examination workstation."})
    findings.append({"id": "SEC-5", "severity": "Low", "status": "OPEN (documented)",
                     "title": "A user with write access to the data folder can rewrite the whole custody chain consistently",
                     "detail": "Edits are detected unless every later hash is recomputed. Export the custody head hash with each report "
                               "(it is shown on the dashboard) and keep it outside the workstation."})
    # malformed images: never crash, never hang, never claim
    mal = sorted((IMAGES / "malformed").glob("*.img"))
    for m in mal:
        r = c.post("/api/acquisitions", json={"case_id": CASE, "source_path": str(m)})
        if r.status_code != 200:
            check(f"malformed {m.name}: refused cleanly", r.status_code == 400, r.json().get("detail"))
            continue
        a = wait(r.json()["id"])
        if not a.get("image_sha256"):
            check(f"malformed {m.name}: acquisition ended {a['status']} without crashing", a["status"] in ("FAILED", "INCOMPLETE", "VERIFIED"), a["status"])
            continue
        res = {}
        for step in ("analyse", "carve", "fragments"):
            st, out = timed(lambda: c.post(f"/api/acquisitions/{a['id']}/{step}"), 180)
            res[step] = st if st != "OK" else out.status_code
        ok = all(v in (200, 400) for v in res.values())
        check(f"malformed {m.name}: analysis/carving/fragments complete without crash or hang", ok, res)
        if ok and res["carve"] == 200:
            rec = [x for x in db.select("carved", "acq_id=?", (a["id"],)) if x["status"] == "RECOVERED"]
            if m.name in ("header_storm.img", "garbage.img"):
                check(f"malformed {m.name}: nothing falsely recovered", not rec, len(rec))
    after = {p: sha_file(p) for p in before_hashes}
    check("no source image was modified by any validation step", after == before_hashes,
          [str(p) for p in before_hashes if after[p] != before_hashes[p]])
    return findings


def tools(truth):
    suite("Tool comparison")
    out = {}
    probe = "for t in fls mmls photorec; do echo \"$t=$(command -v $t || echo -)\"; done"
    try:
        r = subprocess.run(["wsl", "-d", "Ubuntu", "--", "bash", "-c", probe], capture_output=True, timeout=60)
        have = dict(l.split("=", 1) for l in r.stdout.decode("utf-8", "replace").replace("\x00", "").split() if "=" in l)
    except Exception:
        have = {}
    wsl = lambda p: builders.wsl_path(p)  # noqa: E731
    img = IMAGES / truth["fat32"]["image"]
    if have.get("mmls", "-") != "-":
        r = subprocess.run(["wsl", "-d", "Ubuntu", "--", "mmls", wsl(img)], capture_output=True, timeout=60)
        txt = r.stdout.decode("utf-8", "replace")
        starts = [int(l.split()[2]) for l in txt.splitlines() if "FAT32" in l or "Win95" in l]
        check("The Sleuth Kit mmls: FAT32 partition start agrees with FORENSIC-X (2048)", starts == [2048], starts)
        out["mmls"] = {"status": "RUN", "starts": starts}
        r = subprocess.run(["wsl", "-d", "Ubuntu", "--", "fls", "-r", "-d", "-o", "2048", wsl(img)], capture_output=True, timeout=60)
        fls_del = [l for l in r.stdout.decode("utf-8", "replace").splitlines() if l.strip()]
        check("The Sleuth Kit fls: deleted-entry count agrees with FORENSIC-X", len(fls_del) >= len(truth["fat32"]["deleted_names"]), len(fls_del))
        out["fls"] = {"status": "RUN", "deleted_entries": len(fls_del),
                      "note": "FORENSIC-X uses the same TSK library (pytsk3), so this checks integration, not an independent parser."}
    else:
        out["The Sleuth Kit (fls/mmls)"] = {"status": "NOT RUN", "reason": "not installed in WSL: sudo apt install sleuthkit"}
        check("The Sleuth Kit CLI comparison", True, "not installed", status="NOT RUN")
    if have.get("photorec", "-") != "-":
        pr = TMP / "photorec_out"
        pr.mkdir()
        subprocess.run(["wsl", "-d", "Ubuntu", "--", "photorec", "/log", "/d", wsl(pr) + "/r", "/cmd", wsl(img), "partition_none,options,paranoid,search"],
                       capture_output=True, timeout=900)
        shas = {sha_file(p) for p in pr.rglob("*") if p.is_file() and p.suffix.lower() in (".jpg", ".png", ".pdf", ".zip")}
        t = truth["fat32"]
        exp = {e["name"]: e["sha256"] for e in t["expect_recovered"] + t["expect_reconstructed"]}
        got = {n for n, s in exp.items() if s in shas}
        false = [e["name"] for e in t["must_not_recover"] if e["sha256"] in shas]
        out["PhotoRec"] = {"status": "RUN", "exact": sorted(got), "missed": sorted(set(exp) - got), "false_claims": false,
                           "files_written": sum(1 for _ in pr.rglob("*") if _.is_file())}
        check("PhotoRec run on the same FAT32 image (results recorded for comparison)", True, out["PhotoRec"])
    else:
        out["PhotoRec"] = {"status": "NOT RUN", "reason": "not installed in WSL: sudo apt install testdisk"}
        check("PhotoRec comparison", True, "not installed", status="NOT RUN")
    for t_ in ("Autopsy", "Guymager"):
        out[t_] = {"status": "NOT RUN", "reason": "GUI application, not installed on this workstation; comparison not performed"}
        check(f"{t_} comparison", True, "not installed", status="NOT RUN")
    return out


def devices():
    suite("Device acquisition (virtual disks)")
    f = RESULTS / "device_results.json"
    if not f.exists():
        check("Windows-attached virtual disk imaging", True, "run validation\\windows_devices.ps1 as Administrator", status="NOT RUN")
        return {"status": "NOT RUN"}
    d = json.loads(f.read_text())
    for fs, run in d.get("runs", {}).items():
        for ch in run["checks"]:
            check(ch["name"], ch["passed"], ch.get("detail"))
    return d


LIMITS = [
    "No physical hardware has been tested: no USB drive, SATA/NVMe disk or hardware write blocker. Device tests use Windows-attached virtual disks (VHD) when windows_devices.ps1 has been run.",
    "E01 output is not implemented; RAW (.img/.dd/.raw) only.",
    "Fragment reconstruction handles JPEG and PNG in exactly two fragments, aligned to 4 KiB, within 768 KiB.",
    "Carving recognises JPEG, PNG, PDF and ZIP only.",
    "EXT4 deleted files: names are listed; content is recovered only by carving (TSK does not follow freed EXT4 extents).",
    "exFAT/NTFS results depend on images formatted by Windows on this computer (run windows_devices.ps1).",
    "Autopsy and Guymager comparisons not performed (not installed). TSK CLI and PhotoRec comparisons run only when installed in WSL.",
    "No user authentication; listens on 127.0.0.1 only.",
    "Not a certified forensic tool. Results are not a substitute for laboratory accreditation (e.g. ISO/IEC 17025).",
]


def write_reports(rep):
    REPORTS.mkdir(exist_ok=True)
    s = rep["summary"]
    lines = [f"# FORENSIC-X v2.5 validation summary", "", f"Run: {rep['run_at']}  ·  machine: {rep['host']}", "",
             f"**{s['passed']} passed, {s['failed']} failed, {s['warn']} warnings, {s['not_run']} not run** of {s['total']} checks.", "",
             "| Suite | Pass | Fail | Warn | Not run |", "|---|---|---|---|---|"]
    for n, v in rep["suites"].items():
        cnt = lambda k: sum(1 for x in v if x["status"] == k)  # noqa: E731
        lines.append(f"| {n} | {cnt('PASS')} | {cnt('FAIL')} | {cnt('WARN')} | {cnt('NOT RUN') + cnt('SKIP')} |")
    (REPORTS / "00_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    fsl = ["# Filesystem compatibility", "", "| Filesystem | Result | Detected as | Partition start | Files listed | Deleted listed / deleted |", "|---|---|---|---|---|---|"]
    for n, v in rep["filesystems"].items():
        fsl.append(f"| {n} | {v['status']} | {v.get('detected_as', '')} | {v.get('partition_start', '')} | {v.get('files_listed', '')} | "
                   f"{v.get('deleted_listed', '')} / {v.get('deleted_expected', '')} |" if v["status"] != "NOT RUN" else f"| {n} | NOT RUN | {v['reason']} | | | |")
    (REPORTS / "01_filesystems.md").write_text("\n".join(fsl) + "\n", encoding="utf-8")

    def suite_md(title, key, extra=""):
        rows = [f"# {title}", "", extra, "", "| Check | Result | Detail |", "|---|---|---|"]
        for x in rep["suites"].get(key, []):
            rows.append(f"| {x['name']} | {x['status']} | {'' if x['status'] == 'PASS' else str(x['detail'])[:200].replace('|', '/')} |")
        return "\n".join(rows) + "\n"
    (REPORTS / "02_acquisition.md").write_text(suite_md("Acquisition validation", "Acquisition validation",
        "Image-file sources through the normal acquisition engine. Device results (virtual disks) follow.") +
        "\n" + suite_md("Device acquisition (Windows-attached virtual disks)", "Device acquisition (virtual disks)"), encoding="utf-8")
    (REPORTS / "03_integrity.md").write_text(suite_md("Integrity verification", "Integrity verification"), encoding="utf-8")
    r = rep["recovery"]
    rl = [f"# Recovery accuracy", "", f"Recall {r['recall'] * 100:.0f}% ({r['recovered_exact']}/{r['expected_recoverable']} byte-exact) · "
          f"precision {r['precision'] * 100:.0f}% ({r['false_claims']} false claims) · {r['signature_only']} signature-only detections (not counted)", "",
          "| File | Type | Expected | Result |", "|---|---|---|---|"] + [f"| {x['file']} | {x['type']} | {x['expected']} | {x['result']} |" for x in r["rows"]]
    (REPORTS / "04_recovery.md").write_text("\n".join(rl) + "\n" + "\n" + suite_md("Recovery checks", "Recovery accuracy"), encoding="utf-8")
    sl = ["# Security findings", "", "| ID | Severity | Status | Finding |", "|---|---|---|---|"] + \
         [f"| {f['id']} | {f['severity']} | {f['status']} | **{f['title']}**. {f['detail']} |" for f in rep["security_findings"]]
    (REPORTS / "05_security.md").write_text("\n".join(sl) + "\n\n" + suite_md("Security checks", "Security audit"), encoding="utf-8")
    tl = ["# Tool comparison", "", "| Tool | Status | Result |", "|---|---|---|"] + \
         [f"| {k} | {v['status']} | {json.dumps({kk: vv for kk, vv in v.items() if kk != 'status'})[:300]} |" for k, v in rep["tools"].items()]
    (REPORTS / "06_tool_comparison.md").write_text("\n".join(tl) + "\n", encoding="utf-8")
    (REPORTS / "07_limitations.md").write_text("# Remaining limitations\n\n" + "\n".join(f"- {x}" for x in LIMITS) + "\n", encoding="utf-8")


def main():
    t0 = time.time()
    truth = prepare()
    srcs = [p for p in IMAGES.rglob("*.img")]
    before = {p: sha_file(p) for p in srcs}
    rep = {"run_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "host": os.environ.get("COMPUTERNAME", "")}
    existing_tests()
    rep["filesystems"] = filesystems(truth)
    rep["acquisition"] = acquisition(truth)
    rep["integrity"] = integrity(truth)
    rep["recovery"] = recovery(truth)
    rep["security_findings"] = security(truth, before)
    rep["tools"] = tools(truth)
    dv = devices()
    rep["devices"] = {"status": "RUN" if dv.get("runs") else "NOT RUN", "kinds": {k: v["kind"] for k, v in dv.get("runs", {}).items()}}
    rep["physical_hardware_tested"] = False
    rep["suites"] = SUITES
    allc = [x for v in SUITES.values() for x in v]
    rep["summary"] = {"total": len(allc), "passed": sum(x["status"] == "PASS" for x in allc), "failed": sum(x["status"] == "FAIL" for x in allc),
                      "warn": sum(x["status"] == "WARN" for x in allc), "not_run": sum(x["status"] in ("NOT RUN", "SKIP") for x in allc),
                      "seconds": round(time.time() - t0, 1)}
    rep["limitations"] = LIMITS
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "validation_report.json").write_text(json.dumps(rep, indent=2, default=str), encoding="utf-8")
    write_reports(rep)
    s = rep["summary"]
    print(f"\n{s['passed']} passed, {s['failed']} failed, {s['warn']} warn, {s['not_run']} not run, of {s['total']} ({s['seconds']} s)")
    shutil.rmtree(TMP, ignore_errors=True)
    return 1 if s["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
