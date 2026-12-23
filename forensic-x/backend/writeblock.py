"""Software write blocker for Windows (used when no hardware write blocker is available).

Before a disk or volume is imaged, FORENSIC-X asks Windows to mark the whole
disk READ-ONLY at the storage-driver level (Set-Disk -IsReadOnly). From then on
Windows itself refuses every write to that disk, from any program, not only
from FORENSIC-X. The flag is checked again after it is set, kept for the whole
acquisition, and returned to its previous state afterwards. Every step goes into
the chain of custody.

Two more layers already exist and stay in place:
  * the device is opened with read-only access (GENERIC_READ), and
  * the source is hashed twice, so any change during acquisition is detected.

A hardware write blocker is still the court-preferred choice; this is the
recommended fallback (the same approach as NIST-tested software blockers).
"""
from __future__ import annotations

import json
import re
import subprocess
import sys

PHYS = re.compile(r"^\\\\\.\\PhysicalDrive(\d+)$", re.I)
VOL = re.compile(r"^\\\\\.\\([A-Z]):$", re.I)


class WriteBlockError(Exception):
    pass


def _ps(script: str) -> dict:
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                        "$ErrorActionPreference='Stop'; " + script],
                       capture_output=True, text=True, timeout=60, creationflags=0x08000000)
    if r.returncode != 0:
        raise WriteBlockError((r.stderr or r.stdout).strip().splitlines()[0] if (r.stderr or r.stdout).strip()
                              else "PowerShell failed")
    return json.loads(r.stdout or "{}")


def disk_number(source: str) -> int:
    m = PHYS.match(source)
    if m:
        return int(m.group(1))
    m = VOL.match(source)
    if m:
        return int(_ps(f"@{{n=[int](Get-Partition -DriveLetter {m.group(1)}).DiskNumber}} | ConvertTo-Json")["n"])
    raise WriteBlockError("The software write blocker works on Windows disks and volumes only.")


def status(n: int) -> dict:
    return _ps(f"$d=Get-Disk -Number {n}; @{{number=$d.Number; read_only=[bool]$d.IsReadOnly; "
               f"system=[bool]($d.IsSystem -or $d.IsBoot); model=$d.FriendlyName; bus=\"$($d.BusType)\"}} "
               f"| ConvertTo-Json")


def engage(source: str) -> dict:
    if sys.platform != "win32":
        raise WriteBlockError("The software write blocker needs Windows.")
    n = disk_number(source)
    before = status(n)
    if before["system"]:
        raise WriteBlockError(f"Disk {n} is the Windows system/boot disk. It cannot be write-blocked while "
                              "Windows runs from it. Image it from another computer with a hardware write blocker.")
    if not before["read_only"]:
        _ps(f"Set-Disk -Number {n} -IsReadOnly $true; @{{ok=1}} | ConvertTo-Json")
    after = status(n)
    if not after["read_only"]:
        raise WriteBlockError(f"Windows did not confirm disk {n} as read-only. Acquisition stopped for safety.")
    return {"disk": n, "model": after.get("model"), "bus": after.get("bus"),
            "was_read_only": before["read_only"], "read_only_confirmed": True,
            "method": "Windows storage driver read-only flag (Set-Disk -IsReadOnly) + read-only handle + double hash"}


def release(state: dict) -> dict:
    """Put the disk back as it was. If it was read-only before, it stays read-only."""
    n = state["disk"]
    if not state.get("was_read_only"):
        _ps(f"Set-Disk -Number {n} -IsReadOnly $false; @{{ok=1}} | ConvertTo-Json")
    return {"disk": n, "read_only_now": status(n)["read_only"]}
