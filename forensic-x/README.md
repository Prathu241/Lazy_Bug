# FORENSIC-X · Digital Evidence Acquisition & Recovery (V1)

An independent module beside TraceSure. It has its own backend (FastAPI, port 8100), its own front end,
its own SQLite database and its own data folder. It shares no code with TraceSure or with the FragNet
block classifier. The only link is one launch card on the TraceSure homepage.

**It is not a certified forensic tool.** It was built and tested on synthetic disk images.

## What it does

| Module | What it does |
|---|---|
| Acquisition | Bit-stream RAW (.img) imaging of a disk image or an authorised physical device. Reads in 1 MiB chunks and falls back to sector-by-sector reads on errors. Unreadable sectors are zero-filled and recorded. Shows live progress and records source details and start/end times. |
| Drive picker | Lists the disks attached to this computer (model, serial, size, volumes) from Windows' own inventory. The system disk is flagged and can't be picked for whole-disk imaging. Each disk and volume has buttons for **Image whole disk**, **Image E:** and **Copy files from E:**. |
| Whole-volume imaging | `\\.\E:` images one partition sector by sector, with the same verification and safety rules as a whole disk. |
| File / folder copy | A byte-for-byte copy of a folder, a drive's files or a single file. Each file is hashed while reading, the copy is re-hashed, and the source is read again. Original timestamps go into a manifest and onto the copy, and copies are made read-only. A file copy does **not** capture deleted files or free space; use disk or volume imaging for those. |
| Output folder | Choose where evidence is saved, ideally a separate evidence drive. An output on the source device or inside the source is refused. |
| Integrity | SHA-256 of the data while reading, an independent re-hash of the finished image from disk, and a second read of the source when the first was complete. Per-chunk (1 MiB) hashes. Results: **VERIFIED**, **NOT VERIFIED** (unreadable sectors), **INCOMPLETE**, **MISMATCH**. It never says VERIFIED unless every byte was compared. You can re-verify a stored image at any time; changed chunks are pinpointed. |
| Disk analysis | Uses The Sleuth Kit (pytsk3) on the **acquired image**. Finds the partition table, partition boundaries, filesystem type and metadata, files, and deleted entries where metadata survives. The image hash is checked before and after. |
| File recovery | Carves JPEG, PNG, PDF and ZIP from unallocated space only (or the whole image if there's no filesystem). The file's own structure gives its end, then a decoder validates it. Only files that decode count as **RECOVERED**. **PARTIAL** and **SIGNATURE ONLY** results are listed but never claimed as recovered. Recovered files go in `data/recovered/`, separate from the evidence, with offset, length, method and SHA-256. |
| Fragment analysis | Runs on unallocated space left after file recovery. Labels every 4 KiB block with TraceSure's **FragNet** classifier, imported unchanged (a plain statistical labeller is used, and named, if FragNet is unavailable). JPEG data is also checked structurally (FF00 byte stuffing), which separates it from other noise. **Headerless fragments** are listed with a type confidence. Compressed PNG, ZIP and video data without a header is counted as "high entropy" and never claimed. **Association** groups fragments of the same type that sit close together and have near-identical byte statistics; this is shown as a possibility, not a recovered file. **Reconstruction** rebuilds JPEG and PNG files split into two fragments by testing every candidate join. A PNG join must pass every chunk CRC and decode. A JPEG join must decode without the 8×8 block artefacts a wrong join produces. Rebuilt files are marked **RECONSTRUCTED** and stored separately. |
| Confidence scores | Every recovered or rebuilt file gets a 0–100 score: decoder 40, structure 25, classifier 20, fragmentation 15. The breakdown is shown alongside it. Headerless fragments get a separate *type confidence* score. |
| Evidence timeline | File created/modified/accessed times from the analysed image, EXIF capture times from recovered photos, and custody events, sorted. Each event names its clock: FAT local time with no timezone, an unverified camera clock, or the workstation in UTC. Times are never adjusted. |
| Chain of custody | Append-only, hash-chained event log. The database refuses UPDATE and DELETE on it. |
| Reports | A printable HTML report per acquisition. Use Print → Save as PDF. |

## Safety
- Sources are opened read-only (`O_RDONLY`). Nothing writes to, formats, initialises or mounts a source.
- A physical device (`\\.\PhysicalDriveN`) needs all three: an explicit confirmation, the examiner's statement that a hardware write blocker is attached, and Administrator rights.
- The output can't be the source, can't be inside the source, and never overwrites a file. Images are made read-only after acquisition.
- Errors are recorded, never silently skipped.
- The "simulate unreadable sectors / interruption" controls are for synthetic test images only.

## Install and run (Windows)
```powershell
cd C:\Users\PRATHAM\IMP\Lazy_Bug\tracesure\forensic-x
.\run.ps1
```
Then open http://127.0.0.1:8100. The script installs `requirements.txt` into the TraceSure virtual environment if needed, and generates the synthetic test images on first run. To image a physical drive, start PowerShell **as Administrator**.

Manual start:
```powershell
& "$env:USERPROFILE\.venvs\tracesure\Scripts\python.exe" -m uvicorn backend.main:app --host 127.0.0.1 --port 8100
```

## Imaging a real USB drive or disk
1. Connect the drive, through a hardware write blocker for real evidence.
2. Start FORENSIC-X as Administrator: right-click `run_admin.ps1` → Run with PowerShell, and accept the Windows prompt.
3. Open http://127.0.0.1:8100 → New Acquisition. The drive appears under "Drives on this computer". Click **Image whole disk** (or **Image E:**), tick both confirmations, set the output folder and start.
4. Copying files only (**Copy files from E:**, or any folder path) does not need Administrator rights.

## Tests
```powershell
& "$env:USERPROFILE\.venvs\tracesure\Scripts\python.exe" -m tests.run_tests
```
The tests build synthetic images in a temporary folder (`tests/make_test_images.py`): a 16 MiB disk with an MBR and a FAT16 partition, existing files, deleted JPEGs, a deleted JPEG partly overwritten by a newer file, and a JPEG hidden outside the partition. A second image has random data and a PNG. A third (`frag_unalloc.img`) holds a JPEG and a PNG each split in two with other data between, two headerless pieces of a JPEG whose header is gone, and a headerless block of text.

They cover all 7 required cases (valid image, existing files, deleted JPEGs, unallocated space, unreadable sectors, incomplete acquisition, integrity mismatch), plus the safety rules, the original being unchanged, and the custody log being append-only. Further checks: both fragmented files rebuilt byte-exact (SHA-256 equals the original) at their true offsets, the overwritten JPEG not rebuilt, headerless fragments found and grouped, random filler never claimed, confidence scores, and the timeline (deleted-file times, EXIF time, clock sources). The latest results are in `tests/last_results.json`.

## Not done yet
- **E01 output.** `libewf-python` is available for Python 3.12 on Windows, but the E01 writer still needs to be built and validated.
- **Physical-device imaging.** The code path exists (IOCTL size, read-only open, Administrator check) but has not been tested on real hardware.
- **Fragmented files.** Only JPEG and PNG are rebuilt, and only when split into two fragments (header part plus one later part holding the end) within 768 KiB. Files in three or more pieces, or with missing pieces, stay PARTIAL or NOT RECONSTRUCTED. Blocks are 4 KiB, so a split that isn't on a 4 KiB boundary is not found.
- **No login.** The server listens on 127.0.0.1 only.

## Validation (v2.5)
```powershell
& "$env:USERPROFILE\.venvs\tracesure\Scripts\python.exe" -m validation.run_validation
```
This builds controlled images (FAT32 and EXT4 recovery corpora, plus malformed images), runs the 57 existing tests, and runs the filesystem, acquisition, integrity, recovery, security and tool-comparison suites. Results go to `validation/results/validation_report.json` and `validation/reports/*.md`, and appear in the dashboard under **Validation & Testing**. Anything that couldn't run is reported as NOT RUN, never as passed.

Optional extra coverage:
- **NTFS, exFAT and Windows-formatted FAT32, plus device imaging:** run `validation\windows_devices.ps1` as Administrator. It creates three 256 MiB virtual disks (VHD) in `validation\test_images\windows`, formats them with Windows, then images each one as `\\.\PhysicalDriveN` and `\\.\X:` while attached read-only. These are virtual disks, not physical hardware.
- **Sleuth Kit CLI and PhotoRec comparison:** in WSL, run `sudo apt install sleuthkit testdisk`.
