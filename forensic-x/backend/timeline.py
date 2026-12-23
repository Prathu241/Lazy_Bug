"""Evidence timeline for one acquisition, built only from recorded facts.

Sources, each event labelled with where its time came from:
  filesystem   created / modified / accessed times from the analysed image
               (FAT stores local time with no timezone; access is date-only)
  exif         DateTimeOriginal inside recovered or reconstructed photos
               (set by the camera's clock, which may be wrong)
  custody      FORENSIC-X's own chain-of-custody events (this workstation, UTC)
Times are shown exactly as recorded; nothing is adjusted or inferred.
"""
from __future__ import annotations

import os
from datetime import datetime

from PIL import Image

CLOCK = {"filesystem": "as stored in the filesystem (FAT: local time, no timezone)",
         "exif": "camera clock (unverified)", "custody": "FORENSIC-X workstation clock, UTC"}


def _exif(path):
    try:
        with Image.open(path) as im:
            ex = im.getexif()
            v = ex.get_ifd(0x8769).get(36867) or ex.get(306)
            if v:
                d, _, t = str(v).partition(" ")
                return d.replace(":", "-") + "T" + t
    except Exception:
        pass
    return None


def build(analysis: dict | None, carved: list[dict], recon: dict | None, custody: list[dict]) -> list[dict]:
    ev = []
    allf = [(fs.get("type", ""), f) for fs in (analysis or {}).get("filesystems", []) for f in fs.get("files", [])]
    for fstype, f in allf:
        if f.get("virtual") or f.get("type") == "dir":
            continue
        for kind in ("created", "modified", "accessed"):
            if f.get(kind):
                ts = f[kind]
                if "FAT" in fstype.upper():
                    # TSK turned FAT's zone-less local time into UTC using this PC's zone; undo that
                    ts = datetime.fromisoformat(ts).astimezone().replace(tzinfo=None).isoformat(timespec="seconds")
                ev.append({"ts": ts, "source": "filesystem", "event": f"file {kind}", "item": f["path"],
                           "note": "deleted entry (FAT erases the first letter of the name)" if f.get("deleted") and "FAT" in fstype.upper() else "deleted entry" if f.get("deleted") else "", "deleted": bool(f.get("deleted"))})
    files = [(c.get("path"), f"carved {c['ftype']} @ {c['offset']:#x}") for c in carved if c.get("status") == "RECOVERED"]
    files += [(r.get("path"), f"reconstructed {r['ftype']} @ {r['header_offset']:#x}")
              for r in (recon or {}).get("files", []) if r.get("status") == "RECONSTRUCTED"]
    for path, label in files:
        if path and os.path.exists(path):
            t = _exif(path)
            if t:
                ev.append({"ts": t, "source": "exif", "event": "photo taken", "item": label, "note": "", "deleted": True})
    for c in custody:
        ev.append({"ts": c["ts"], "source": "custody", "event": c["event"], "item": c.get("acq_id") or c.get("case_id") or "",
                   "note": "", "deleted": False})
    for e in ev:
        e["clock"] = CLOCK[e["source"]]
    return sorted(ev, key=lambda e: e["ts"])
