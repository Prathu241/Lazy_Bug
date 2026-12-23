"""Device acquisition tests on Windows-attached virtual disks. Called by windows_devices.ps1 (Administrator).

Each check uses FORENSIC-X's normal API and acquisition engine on \\\\.\\PhysicalDriveN and \\\\.\\X:.
Ground truth is the VHD file itself: a fixed VHD is the raw disk followed by a 512-byte footer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
OUT = RESULTS / "device_results.json"
IMAGES = HERE / "test_images"


def sha_range(path, start=0, length=None):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        f.seek(start)
        left = length if length is not None else os.path.getsize(path) - start
        while left > 0:
            b = f.read(min(1 << 20, left))
            if not b:
                break
            h.update(b)
            left -= len(b)
    return h.hexdigest()


def load():
    return json.loads(OUT.read_text()) if OUT.exists() else {"runs": {}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fs")
    ap.add_argument("--disk", type=int)
    ap.add_argument("--letter", default="")
    ap.add_argument("--vhd")
    ap.add_argument("--finish", action="store_true")
    a = ap.parse_args()
    RESULTS.mkdir(exist_ok=True)
    data = load()
    if a.finish:
        data["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        OUT.write_text(json.dumps(data, indent=2))
        return
    tmp = Path(tempfile.mkdtemp(prefix="fx_dev_"))
    os.environ["FORENSICX_DATA"] = str(tmp / "data")
    sys.path.insert(0, str(HERE.parent))
    from fastapi.testclient import TestClient
    from backend.main import app
    from backend.safety import is_admin
    c = TestClient(app)
    checks = []

    def check(name, ok, detail=""):
        checks.append({"name": name, "passed": bool(ok), "detail": detail if isinstance(detail, (str, int, float, list, dict)) else str(detail)})
        print(("PASS " if ok else "FAIL ") + name, detail if not ok else "")

    def wait(aid, t=900):
        t0 = time.time()
        while time.time() - t0 < t:
            r = c.get(f"/api/acquisitions/{aid}").json()
            if r["status"] != "running":
                return r
            time.sleep(0.3)
        raise TimeoutError

    truth = json.loads((IMAGES / "windows" / "windows_truth.json").read_text(encoding="utf-8-sig"))[a.fs]
    vhd = a.vhd
    disk_bytes = os.path.getsize(vhd) - 512
    disk_sha = sha_range(vhd, 0, disk_bytes)
    vol_sha = sha_range(vhd, truth["partition_offset"], truth["partition_size"])
    raw = IMAGES / f"windows_{a.fs.lower()}.img"
    if raw.exists():
        os.chmod(raw, stat.S_IWRITE | stat.S_IREAD)
        raw.unlink()
    with open(vhd, "rb") as s, open(raw, "wb") as d:
        left = disk_bytes
        while left:
            b = s.read(min(1 << 20, left))
            d.write(b)
            left -= len(b)
    check(f"{a.fs}: running as Administrator", is_admin())
    case = c.post("/api/cases", json={"name": f"Device validation {a.fs}", "examiner": "validation"}).json()["id"]
    src = f"\\\\.\\PhysicalDrive{a.disk}"
    # whole disk
    r = c.post("/api/acquisitions", json={"case_id": case, "source_path": src, "confirm_physical": True, "write_blocker": True})
    check(f"{a.fs}: whole-disk acquisition accepted", r.status_code == 200, r.text[:200])
    if r.status_code == 200:
        d = wait(r.json()["id"])
        check(f"{a.fs}: whole disk VERIFIED", d["status"] == "VERIFIED", d.get("message"))
        check(f"{a.fs}: every sector read ({disk_bytes // 512:,})", d["sectors_read"] == d["total_sectors"] == disk_bytes // 512,
              [d["sectors_read"], d["total_sectors"]])
        check(f"{a.fs}: disk image SHA-256 == VHD disk bytes SHA-256 (independent)", d["image_sha256"] == disk_sha == d["source_sha256"],
              {"image": d["image_sha256"], "vhd": disk_sha})
        an = c.post(f"/api/acquisitions/{d['id']}/analyse").json()
        parts = [p for p in an.get("partitions", []) if p.get("filesystem")]
        check(f"{a.fs}: partition boundary matches Windows (offset {truth['partition_offset']})",
              parts and parts[0]["start_sector"] * 512 == truth["partition_offset"] and parts[0]["length_sectors"] * 512 == truth["partition_size"],
              [(p["start_sector"], p["length_sectors"]) for p in parts])
        fsr = an["filesystems"][0] if an.get("filesystems") else {}
        check(f"{a.fs}: filesystem recognised", bool(fsr), fsr.get("type"))
        os.chmod(d["output_path"], stat.S_IWRITE | stat.S_IREAD)
        os.remove(d["output_path"])
    # volume
    if a.letter:
        r = c.post("/api/acquisitions", json={"case_id": case, "source_path": f"\\\\.\\{a.letter}:", "confirm_physical": True, "write_blocker": True})
        check(f"{a.fs}: volume acquisition accepted", r.status_code == 200, r.text[:200])
        if r.status_code == 200:
            v = wait(r.json()["id"])
            check(f"{a.fs}: volume VERIFIED", v["status"] == "VERIFIED", v.get("message"))
            check(f"{a.fs}: volume image == VHD bytes at the partition boundary", v["image_sha256"] == vol_sha,
                  {"image": v["image_sha256"], "vhd_slice": vol_sha, "bytes": v["bytes_acquired"], "partition_size": truth["partition_size"]})
            os.chmod(v["output_path"], stat.S_IWRITE | stat.S_IREAD)
            os.remove(v["output_path"])
    else:
        check(f"{a.fs}: volume letter available for volume imaging", False, "Windows gave the read-only volume no drive letter")
    # error handling on the real device path (simulated faults injected at the read layer)
    r = c.post("/api/acquisitions", json={"case_id": case, "source_path": src, "confirm_physical": True, "write_blocker": True,
                                          "simulate_bad_sectors": [4096, 4097, 300000]})
    if r.status_code == 200:
        b = wait(r.json()["id"])
        check(f"{a.fs}: unreadable sectors on device -> NOT VERIFIED, recorded", b["status"] == "NOT VERIFIED" and b["bad_sector_count"] == 3, b["status"])
        os.chmod(b["output_path"], stat.S_IWRITE | stat.S_IREAD)
        os.remove(b["output_path"])
    r = c.post("/api/acquisitions", json={"case_id": case, "source_path": src, "confirm_physical": True, "write_blocker": True,
                                          "simulate_stop_after_bytes": 50 * 1024 * 1024})
    if r.status_code == 200:
        b = wait(r.json()["id"])
        check(f"{a.fs}: interrupted device acquisition -> INCOMPLETE", b["status"] == "INCOMPLETE" and b["bytes_acquired"] == 50 * 1024 * 1024, b["status"])
        os.chmod(b["output_path"], stat.S_IWRITE | stat.S_IREAD)
        os.remove(b["output_path"])
    check(f"{a.fs}: VHD unchanged by imaging (read-only attach)", sha_range(vhd, 0, disk_bytes) == disk_sha)
    data["runs"][a.fs] = {"when": datetime.now(timezone.utc).isoformat(timespec="seconds"), "disk": src, "volume": a.letter,
                          "kind": "Windows-attached fixed VHD (virtual disk), read-only attach", "checks": checks,
                          "raw_image": raw.name, "disk_sha256": disk_sha}
    OUT.write_text(json.dumps(data, indent=2))
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
