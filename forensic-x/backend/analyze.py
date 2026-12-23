"""Partition and filesystem analysis of an ACQUIRED image (never the original device), using
The Sleuth Kit through pytsk3.  The image is only read.

Output
  partitions   start/end sector, length, description, whether it is allocated space
  filesystems  type, block size, block count, label-ish metadata TSK exposes
  files        path, size, times, inode, allocated or deleted (deleted only where metadata survives)
  unallocated  byte ranges not used by any allocated file (used by the carver)
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytsk3

MAX_FILES = 5000

FS_NAMES = {getattr(pytsk3, n): n.replace("TSK_FS_TYPE_", "") for n in dir(pytsk3) if n.startswith("TSK_FS_TYPE_")
            and isinstance(getattr(pytsk3, n), int)}


VS_NAMES = {int(getattr(pytsk3, n)): n.replace("TSK_VS_TYPE_", "") for n in dir(pytsk3)
            if n.startswith("TSK_VS_TYPE_") and isinstance(getattr(pytsk3, n), int) and not n.endswith(("DETECT", "UNSUPP"))}


def _ts(v):
    try:
        return datetime.fromtimestamp(int(v), timezone.utc).isoformat(timespec="seconds") if v else None
    except (OverflowError, OSError, ValueError):
        return None


def _fs_type(fs) -> str:
    t = int(fs.info.ftype)
    return (FS_NAMES.get(t) or "").replace("_DETECT", "") or next((n for k, n in FS_NAMES.items() if k and t & k == k and n not in ("DETECT",)), str(t))


def _walk(fs, directory, path, out, alloc_runs, seen, depth=0):
    if depth > 32:
        return
    for entry in directory:
        if len(out) >= MAX_FILES:
            return
        name = entry.info.name.name.decode("utf-8", "replace")
        if name in (".", "..") or entry.info.meta is None:
            continue
        meta = entry.info.meta
        flags = int(meta.flags)
        allocated = bool(flags & int(pytsk3.TSK_FS_META_FLAG_ALLOC))
        name_alloc = bool(int(entry.info.name.flags) & int(pytsk3.TSK_FS_NAME_FLAG_ALLOC))
        is_dir = int(meta.type) == int(pytsk3.TSK_FS_META_TYPE_DIR)
        full = f"{path}/{name}"
        rec = {"path": full, "name": name, "inode": int(meta.addr), "size": int(meta.size),
               "type": "dir" if is_dir else "file", "deleted": not (allocated and name_alloc),
               "modified": _ts(meta.mtime), "accessed": _ts(meta.atime), "created": _ts(meta.crtime),
               "virtual": name.startswith("$")}  # TSK's own entries such as $MBR, $FAT1, $OrphanFiles
        out.append(rec)
        if allocated and not is_dir:
            try:
                for attr in entry:
                    for run in attr:
                        if int(run.len) > 0 and int(run.addr) > 0:
                            alloc_runs.append((int(run.addr), int(run.len)))
            except Exception:
                pass
        if is_dir and allocated and (int(meta.addr) not in seen):
            seen.add(int(meta.addr))
            try:
                _walk(fs, entry.as_directory(), full, out, alloc_runs, seen, depth + 1)
            except (IOError, OSError):
                pass


def _ntfs_unlinked(fs, files, limit=200_000):
    """NTFS: Windows removes a deleted file from its folder's index, so a directory walk never sees it,
    but its MFT record usually survives, marked unallocated. Scan the MFT for such records and take the
    name and parent folder from the record's own $FILE_NAME attribute."""
    import struct
    known = {f.get("inode") for f in files}
    paths = {f["inode"]: f["path"] for f in files if f.get("type") == "dir"}
    paths[5] = ""                                           # MFT record 5 = root directory
    out = []
    first, last = int(fs.info.first_inum), min(int(fs.info.last_inum), limit)
    for inum in range(max(first, 16), last + 1):           # 0-15 are NTFS system records
        if inum in known:
            continue
        try:
            f = fs.open_meta(inode=inum)
        except (IOError, OSError):
            continue
        meta = f.info.meta
        if meta is None or int(meta.flags) & int(pytsk3.TSK_FS_META_FLAG_ALLOC) or not int(meta.flags) & int(pytsk3.TSK_FS_META_FLAG_USED):
            continue
        name, parent = None, None
        try:
            for attr in f:
                if int(attr.info.type) == 0x30:            # $FILE_NAME
                    raw = f.read_random(0, int(attr.info.size), attr.info.type, int(attr.info.id))
                    if len(raw) >= 0x42:
                        n = raw[0x40]
                        nm = raw[0x42:0x42 + 2 * n].decode("utf-16-le", "replace")
                        if name is None or raw[0x41] != 2:  # prefer the long (Win32) name over the DOS 8.3 one
                            name, parent = nm, struct.unpack("<Q", raw[0:8])[0] & 0xFFFFFFFFFFFF
        except (IOError, OSError):
            pass
        if not name:
            continue
        is_dir = int(meta.type) == int(pytsk3.TSK_FS_META_TYPE_DIR)
        out.append({"path": f"{paths.get(parent, '/$OrphanFiles')}/{name}", "name": name, "inode": inum, "size": int(meta.size),
                    "type": "dir" if is_dir else "file", "deleted": True, "modified": _ts(meta.mtime), "accessed": _ts(meta.atime),
                    "created": _ts(meta.crtime), "virtual": False, "source": "unallocated MFT record"})
    return out


def _analyse_fs(img, offset_bytes: int, length_bytes: int) -> dict | None:
    try:
        fs = pytsk3.FS_Info(img, offset=offset_bytes)
    except (IOError, OSError):
        return None
    bs = int(fs.info.block_size)
    files, runs = [], []
    try:
        _walk(fs, fs.open_dir(path="/"), "", files, runs, set())
    except (IOError, OSError) as e:
        files.append({"path": "(error)", "error": str(e)})
    if _fs_type(fs).startswith("NTFS"):
        files += _ntfs_unlinked(fs, files)
    # data area: allocated runs are relative to the filesystem start
    used = sorted((offset_bytes + a * bs, offset_bytes + (a + l) * bs) for a, l in runs)
    unalloc, pos, end = [], offset_bytes + int(fs.info.first_block) * bs, offset_bytes + length_bytes
    # skip the metadata area at the start of the volume: begin after the first allocated run or 1st data block
    for s, e in used:
        if s > pos:
            unalloc.append((pos, s))
        pos = max(pos, e)
    if pos < end:
        unalloc.append((pos, end))
    return {"type": _fs_type(fs), "block_size": bs, "block_count": int(fs.info.block_count),
            "first_block": int(fs.info.first_block), "last_block": int(fs.info.last_block),
            "offset": offset_bytes, "files": files, "file_count": sum(1 for f in files if f.get("type") == "file" and not f.get("virtual")),
            "deleted_count": sum(1 for f in files if f.get("deleted") and not f.get("virtual")),
            "unallocated": [{"start": s, "end": e} for s, e in unalloc if e - s > 0]}


def analyse(image_path: str) -> dict:
    img = pytsk3.Img_Info(image_path)
    size = int(img.get_size())
    res = {"image": image_path, "size": size, "partition_table": None, "partitions": [], "filesystems": []}
    try:
        vol = pytsk3.Volume_Info(img)
        res["partition_table"] = VS_NAMES.get(int(vol.info.vstype), str(vol.info.vstype))
        ss = int(vol.info.block_size)
        for p in vol:
            desc = p.desc.decode("utf-8", "replace")
            part = {"index": int(p.addr), "start_sector": int(p.start), "length_sectors": int(p.len),
                    "end_sector": int(p.start) + int(p.len) - 1, "description": desc,
                    "allocated": bool(int(p.flags) & int(pytsk3.TSK_VS_PART_FLAG_ALLOC)), "sector_size": ss}
            res["partitions"].append(part)
            if part["allocated"]:
                fs = _analyse_fs(img, part["start_sector"] * ss, part["length_sectors"] * ss)
                if fs:
                    fs["partition"] = part["index"]
                    part["filesystem"] = fs["type"]
                    res["filesystems"].append(fs)
    except (IOError, OSError):
        fs = _analyse_fs(img, 0, size)  # no partition table: a bare filesystem
        if fs:
            fs["partition"] = None
            res["filesystems"].append(fs)
    # unallocated ranges for carving: unallocated FS space + space outside any filesystem/partition
    ranges = [(u["start"], u["end"]) for fs in res["filesystems"] for u in fs["unallocated"]]
    covered = sorted([(fs["offset"], fs["offset"] + (fs["last_block"] + 1) * fs["block_size"]) for fs in res["filesystems"]])
    pos = 0
    for s, e in covered:
        if s > pos:
            ranges.append((pos, s))
        pos = max(pos, e)
    if pos < size:
        ranges.append((pos, size))
    res["unallocated"] = [{"start": s, "end": e} for s, e in sorted(ranges) if e > s]
    res["unallocated_bytes"] = sum(e - s for s, e in ranges if e > s)
    return res
