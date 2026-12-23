"""List the disks and volumes attached to this Windows computer (read-only query).

Uses Windows' own inventory (CIM / WMI through PowerShell). Nothing is opened,
mounted or written. The system disk is flagged so it is not picked by mistake.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys

PS = r"""
$sys = $env:SystemDrive.TrimEnd(':')
$out = foreach ($d in Get-CimInstance Win32_DiskDrive) {
  $vols = @()
  foreach ($p in (Get-CimAssociatedInstance -InputObject $d -ResultClassName Win32_DiskPartition)) {
    foreach ($l in (Get-CimAssociatedInstance -InputObject $p -ResultClassName Win32_LogicalDisk)) {
      $vols += [pscustomobject]@{letter=$l.DeviceID.TrimEnd(':'); label=$l.VolumeName; fs=$l.FileSystem; size=[int64]$l.Size; free=[int64]$l.FreeSpace}
    }
  }
  [pscustomobject]@{index=[int]$d.Index; path=$d.DeviceID; model=$d.Model; serial=("$($d.SerialNumber)").Trim();
    interface=$d.InterfaceType; media=$d.MediaType; size=[int64]$d.Size; sector=[int]$d.BytesPerSector;
    volumes=@($vols); system=[bool]($vols | Where-Object { $_.letter -eq $sys })}
}
@($out) | ConvertTo-Json -Depth 4 -Compress
"""


def list_devices() -> list[dict]:
    if sys.platform != "win32":
        return []
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", PS],
                           capture_output=True, text=True, timeout=30, creationflags=0x08000000)
        data = json.loads(r.stdout or "[]")
    except Exception:
        return []
    data = data if isinstance(data, list) else [data]
    for d in data:
        d["volumes"] = d.get("volumes") or []
        if isinstance(d["volumes"], dict):
            d["volumes"] = [d["volumes"]]
    return sorted(data, key=lambda d: d["index"])


def letters_of(source: str) -> set[str]:
    """Drive letters that live on the source device (to keep the output off it)."""
    m = re.match(r"^\\\\\.\\([A-Z]):$", source, re.I)
    if m:
        return {m.group(1).upper()}
    m = re.match(r"^\\\\\.\\PhysicalDrive(\d+)$", source, re.I)
    if not m:
        return set()
    for d in list_devices():
        if d["index"] == int(m.group(1)):
            return {v["letter"].upper() for v in d["volumes"] if v.get("letter")}
    return set()
