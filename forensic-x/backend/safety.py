"""Evidence-handling safeguards and the read-only source reader.

Rules enforced here
  * Sources are only ever opened read-only (os.O_RDONLY | O_BINARY).  Nothing in FORENSIC-X opens a
    source for writing, formats it, initialises it or mounts it.
  * A physical device (\\\\.\\PhysicalDriveN) needs: an explicit confirmation flag, Administrator rights,
    and the examiner's statement that a validated hardware write blocker is attached.
  * The output can never be the source, can never be on/inside the source, and never overwrites an
    existing file.
"""
from __future__ import annotations

import ctypes
import os
import re
import sys
from pathlib import Path

PHYS_RE = re.compile(r"^\\\\\.\\PhysicalDrive(\d+)$", re.I)
VOL_RE = re.compile(r"^\\\\\.\\([A-Z]):$", re.I)   # a whole volume, e.g. \\.\E:
O_BINARY = getattr(os, "O_BINARY", 0)


class SafetyError(Exception):
    pass


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin()) if sys.platform == "win32" else os.geteuid() == 0
    except Exception:
        return False


def source_kind(path: str) -> str:
    if PHYS_RE.match(path) or VOL_RE.match(path) or path.startswith("/dev/"):
        return "physical"
    return "image"


def validate_source(path: str, confirm_physical: bool = False, write_blocker: bool = False,
                    software_blocker: bool = False) -> dict:
    kind = source_kind(path)
    if kind == "physical":
        if not confirm_physical:
            raise SafetyError("Physical-device acquisition needs explicit confirmation.")
        if not (write_blocker or software_blocker):
            raise SafetyError("Choose a write blocker: confirm a hardware write blocker is attached, or turn on the "
                              "FORENSIC-X software write blocker.")
        if not is_admin():
            raise SafetyError("Reading a physical device needs Administrator rights. Start FORENSIC-X as Administrator.")
        return {"kind": kind, "path": path}
    p = Path(path)
    if not p.is_file():
        raise SafetyError(f"Source image not found: {path}")
    if not os.access(p, os.R_OK):
        raise SafetyError(f"No read permission on {path}")
    if p.stat().st_size == 0:
        raise SafetyError(f"Source is empty (0 bytes): {path}. There is nothing to acquire.")
    return {"kind": kind, "path": str(p.resolve())}


def validate_output(source: str, output: str) -> Path:
    out = Path(output).resolve()
    if out.exists():
        raise SafetyError(f"Output already exists and will not be overwritten: {out}")
    if source_kind(source) == "image":
        src = Path(source).resolve()
        if out == src:
            raise SafetyError("The output cannot be the source.")
        if src in out.parents:
            raise SafetyError("The output cannot be inside the source.")
    else:
        if PHYS_RE.match(str(output)) or VOL_RE.match(str(output)) or str(output).startswith("/dev/"):
            raise SafetyError("The output cannot be a physical device.")
        from . import devices
        letters = devices.letters_of(source)
        if out.drive[:1].upper() in letters:
            raise SafetyError(f"The output folder is on the source device (drive {out.drive}). Choose an output on another disk.")
    if out.suffix.lower() not in (".img", ".raw", ".dd"):
        raise SafetyError("RAW output must end in .img, .raw or .dd")
    out.parent.mkdir(parents=True, exist_ok=True)
    return out


class Source:
    """Read-only access to an image file or a physical device, by sector."""

    def __init__(self, path: str, sector_size: int = 512, fault_sectors: set[int] | None = None):
        self.path = path
        self.sector_size = sector_size
        self.kind = source_kind(path)
        # fault_sectors: TEST ONLY. Simulates unreadable sectors on a synthetic image so the error
        # handling can be tested without damaging real hardware.
        self.fault_sectors = set(fault_sectors or ())
        self.fd = os.open(path, os.O_RDONLY | O_BINARY)
        self.extended_dasd = self._allow_extended_dasd() if VOL_RE.match(path) else None
        self.size = self._size()

    def _allow_extended_dasd(self) -> bool:
        """Windows hides the last sectors of a mounted NTFS volume (beyond the filesystem's own end,
        where its backup boot sector lives) unless FSCTL_ALLOW_EXTENDED_DASD_IO is sent on the handle.
        It is a read-permission flag on this handle only: nothing is written to the volume."""
        if sys.platform != "win32":
            return False
        import msvcrt
        from ctypes import wintypes
        ret = wintypes.DWORD(0)
        return bool(ctypes.windll.kernel32.DeviceIoControl(wintypes.HANDLE(msvcrt.get_osfhandle(self.fd)), 0x00090083,
                                                          None, 0, None, 0, ctypes.byref(ret), None))

    def _size(self) -> int:
        if self.kind == "image":
            return os.fstat(self.fd).st_size
        if sys.platform == "win32":  # IOCTL_DISK_GET_LENGTH_INFO
            import msvcrt
            from ctypes import wintypes
            h = msvcrt.get_osfhandle(self.fd)
            length = ctypes.c_longlong(0)
            ret = wintypes.DWORD(0)
            ok = ctypes.windll.kernel32.DeviceIoControl(wintypes.HANDLE(h), 0x7405C, None, 0, ctypes.byref(length),
                                                        8, ctypes.byref(ret), None)
            if not ok:
                raise SafetyError("Could not read the device size")
            return length.value
        return os.lseek(self.fd, 0, os.SEEK_END)

    def info(self) -> dict:
        d = {"path": self.path, "kind": self.kind, "extended_dasd_io": self.extended_dasd, "size_bytes": self.size, "sector_size": self.sector_size,
             "total_sectors": -(-self.size // self.sector_size)}
        if self.kind == "image":
            st = os.stat(self.path)
            d.update({"modified": st.st_mtime, "file_name": os.path.basename(self.path)})
        else:
            try:
                import psutil
                d["host_disks"] = [p.device for p in psutil.disk_partitions(all=False)]
            except Exception:
                pass
        return d

    def read(self, offset: int, length: int) -> bytes:
        """Read bytes; raises OSError for an unreadable range (real or simulated)."""
        if self.fault_sectors:
            first, last = offset // self.sector_size, (offset + length - 1) // self.sector_size
            bad = [s for s in range(first, last + 1) if s in self.fault_sectors]
            if bad:
                raise OSError(5, f"simulated read error at sector {bad[0]}")
        os.lseek(self.fd, offset, os.SEEK_SET)
        return os.read(self.fd, length)

    def close(self):
        try:
            os.close(self.fd)
        except OSError:
            pass
