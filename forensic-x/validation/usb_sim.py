"""Pendrive rehearsal on a virtual USB-style disk (run by usb_sim.ps1 as Administrator).

Goes through the same steps an examiner would with a real pendrive, through the FORENSIC-X API:
software write blocker on -> a deliberate write attempt (must be refused by Windows) -> full disk
image -> triple SHA-256 verification -> write blocker released -> disk analysis, deleted-file
recovery, fragment analysis, timeline. The case appears in the FORENSIC-X app afterwards.

    python -m validation.usb_sim acquire <disk_number> <drive_letter>
    python -m validation.usb_sim compare <vhd_path>
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

HERE = Path(__file__).parent
OUT = HERE / "results" / "usb_sim.json"
results = {"checks": [], "started": time.strftime("%Y-%m-%d %H:%M:%S")}


def check(name, ok, info=""):
    results["checks"].append({"check": name, "pass": bool(ok), "info": str(info)[:300]})
    print(("PASS " if ok else "FAIL ") + name + (f"  [{info}]" if info else ""), flush=True)


def acquire(disk: int, letter: str):
    from backend import writeblock
    from backend.main import app
    c = TestClient(app)
    cid = c.post("/api/cases", json={"name": "USB rehearsal (virtual pendrive)", "examiner": "rehearsal"}).json()["id"]
    results["case"] = cid
    src = rf"\\.\PhysicalDrive{disk}"
    r = c.post("/api/acquisitions", json={"case_id": cid, "source_path": src, "confirm_physical": True,
                                           "software_blocker": True, "output_name": f"{cid}_usb.img"})
    check("acquisition accepted with the software write blocker", r.status_code == 200, r.text[:200])
    if r.status_code != 200:
        return
    aid = r.json()["id"]
    results["acq"] = aid
    st = writeblock.status(disk)
    check("Windows reports the USB disk READ-ONLY during imaging", st["read_only"], st)
    try:
        with open(f"{letter}:\\WRITE_TEST_must_fail.txt", "w") as f:
            f.write("x")
        wrote = True
    except OSError as e:
        wrote, err = False, e
    check("a write to the USB during imaging is refused by Windows", not wrote,
          "write succeeded!" if wrote else f"{type(err).__name__}: {err}")
    for _ in range(600):
        a = c.get(f"/api/acquisitions/{aid}").json()
        if a["status"] != "running":
            break
        time.sleep(0.5)
    time.sleep(2)  # let the release step finish
    check("image VERIFIED (source hash = image hash = second source read)", a["status"] == "VERIFIED",
          f"{a['status']} · {a.get('message')}")
    check("every sector read, 0 unreadable", a.get("bad_sector_count") == 0 and a["bytes_acquired"] == a["source_info"]["size_bytes"],
          f"{a['bytes_acquired']:,} of {a['source_info']['size_bytes']:,} bytes")
    wb = a["source_info"].get("software_write_blocker") or {}
    check("write blocker recorded in the acquisition", wb.get("read_only_confirmed"), wb)
    st = writeblock.status(disk)
    check("write blocker released afterwards (disk writable again)", not st["read_only"], st)
    ev = [e.get("action") or e.get("event") for e in c.get("/api/custody").json().get("events", [])]
    check("custody log has writeblock.engaged and writeblock.released",
          "writeblock.engaged" in ev and "writeblock.released" in ev)
    results["image"] = a["output_path"]
    results["image_sha256"] = a["image_sha256"]

    r = c.post(f"/api/acquisitions/{aid}/analyse")
    an = r.json() if r.ok else {}
    fss = an.get("filesystems", [])
    check("disk analysis: partition table and filesystem found", r.ok and an.get("partitions") and fss,
          f"{an.get('partition_table')} · " + ", ".join(f"{f['type']} {f['file_count']} files, {f['deleted_count']} deleted" for f in fss))
    names = [f["path"] for fs in fss for f in fs["files"]]
    deleted = [f["path"] for fs in fss for f in fs["files"] if f.get("deleted") and not f.get("virtual")]
    check("files on the pendrive are listed", any("report_final.pdf" in n for n in names), f"{len(names)} entries")
    check("deleted files are listed", len(deleted) >= 2, deleted[:6])
    check("image unchanged by analysis", an.get("image_unchanged"))
    r = c.post(f"/api/acquisitions/{aid}/carve")
    cv = r.json() if r.ok else {}
    check("deleted-file recovery ran (image unchanged)", r.ok and cv.get("image_unchanged"), cv.get("summary") if r.ok else r.text[:150])
    r = c.post(f"/api/acquisitions/{aid}/fragments")
    check("fragment analysis ran", r.ok, r.text[:150] if not r.ok else f"{len(r.json().get('files', []))} files")
    r = c.get(f"/api/acquisitions/{aid}/timeline")
    check("timeline built", r.ok, f"{len(r.json().get('events', []))} events" if r.ok else r.text[:150])
    r = c.post(f"/api/acquisitions/{aid}/reverify")
    check("re-verify the stored image", r.ok and r.json().get("result") == "VERIFIED", r.text[:150])


def compare(vhd: str):
    """Independent check: the image must equal the virtual disk's own bytes (VHD file minus its 512-byte footer)."""
    prev = json.loads(OUT.read_text(encoding="utf-8"))
    results.update({k: v for k, v in prev.items() if k != "checks"})
    results["checks"] = prev["checks"]
    data = Path(vhd).read_bytes()[:-512]
    truth = hashlib.sha256(data).hexdigest()
    check("image is byte-identical to the disk (independent SHA-256 of the virtual disk)",
          truth == prev.get("image_sha256"), f"disk {truth[:16]}… image {str(prev.get('image_sha256'))[:16]}…")


if __name__ == "__main__":
    if sys.argv[1] == "acquire":
        acquire(int(sys.argv[2]), sys.argv[3])
    else:
        compare(sys.argv[2])
    OUT.parent.mkdir(exist_ok=True)
    results["passed"] = sum(c["pass"] for c in results["checks"])
    results["total"] = len(results["checks"])
    OUT.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"{results['passed']}/{results['total']} checks passed")
