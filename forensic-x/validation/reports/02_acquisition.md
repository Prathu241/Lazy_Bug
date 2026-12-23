# Acquisition validation

Image-file sources through the normal acquisition engine. Device results (virtual disks) follow.

| Check | Result | Detail |
|---|---|---|
| sector-by-sector: every sector read | PASS |  |
| source SHA-256 == image SHA-256 == re-read SHA-256 == independent file hash | PASS |  |
| per-chunk hashes recorded and equal (source == image) | PASS |  |
| odd-length source (not a multiple of 512): exact byte count, VERIFIED | PASS |  |
| zero-byte source: refused, never reported as VERIFIED evidence | PASS |  |
| unreadable sectors: NOT VERIFIED, each recorded, zero-filled, neighbours intact | PASS |  |
| acquisition error report lists each unreadable sector with its error | PASS |  |
| interrupted acquisition: INCOMPLETE with exact byte count, no source hash | PASS |  |
| source modified during acquisition: detected (MISMATCH, not VERIFIED) | PASS |  |
| crash during acquisition: found 'running' at start-up -> INCOMPLETE + custody event | PASS |  |

# Device acquisition (Windows-attached virtual disks)



| Check | Result | Detail |
|---|---|---|
| NTFS: running as Administrator | PASS |  |
| NTFS: whole-disk acquisition accepted | PASS |  |
| NTFS: whole disk VERIFIED | PASS |  |
| NTFS: every sector read (524,288) | PASS |  |
| NTFS: disk image SHA-256 == VHD disk bytes SHA-256 (independent) | PASS |  |
| NTFS: partition boundary matches Windows (offset 65536) | PASS |  |
| NTFS: filesystem recognised | PASS |  |
| NTFS: volume acquisition accepted | PASS |  |
| NTFS: volume VERIFIED | PASS |  |
| NTFS: volume image == VHD bytes at the partition boundary | PASS |  |
| NTFS: unreadable sectors on device -> NOT VERIFIED, recorded | PASS |  |
| NTFS: interrupted device acquisition -> INCOMPLETE | PASS |  |
| NTFS: VHD unchanged by imaging (read-only attach) | PASS |  |
| exFAT: running as Administrator | PASS |  |
| exFAT: whole-disk acquisition accepted | PASS |  |
| exFAT: whole disk VERIFIED | PASS |  |
| exFAT: every sector read (524,288) | PASS |  |
| exFAT: disk image SHA-256 == VHD disk bytes SHA-256 (independent) | PASS |  |
| exFAT: partition boundary matches Windows (offset 65536) | PASS |  |
| exFAT: filesystem recognised | PASS |  |
| exFAT: volume acquisition accepted | PASS |  |
| exFAT: volume VERIFIED | PASS |  |
| exFAT: volume image == VHD bytes at the partition boundary | PASS |  |
| exFAT: unreadable sectors on device -> NOT VERIFIED, recorded | PASS |  |
| exFAT: interrupted device acquisition -> INCOMPLETE | PASS |  |
| exFAT: VHD unchanged by imaging (read-only attach) | PASS |  |
| FAT32: running as Administrator | PASS |  |
| FAT32: whole-disk acquisition accepted | PASS |  |
| FAT32: whole disk VERIFIED | PASS |  |
| FAT32: every sector read (524,288) | PASS |  |
| FAT32: disk image SHA-256 == VHD disk bytes SHA-256 (independent) | PASS |  |
| FAT32: partition boundary matches Windows (offset 65536) | PASS |  |
| FAT32: filesystem recognised | PASS |  |
| FAT32: volume acquisition accepted | PASS |  |
| FAT32: volume VERIFIED | PASS |  |
| FAT32: volume image == VHD bytes at the partition boundary | PASS |  |
| FAT32: unreadable sectors on device -> NOT VERIFIED, recorded | PASS |  |
| FAT32: interrupted device acquisition -> INCOMPLETE | PASS |  |
| FAT32: VHD unchanged by imaging (read-only attach) | PASS |  |
