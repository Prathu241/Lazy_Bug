# Filesystem compatibility

| Filesystem | Result | Detected as | Partition start | Files listed | Deleted listed / deleted |
|---|---|---|---|---|---|
| FAT16 (synthetic) | PASS | FAT16 | 2048 | 11 | 3 / 3 |
| FAT32 (synthetic) | PASS | FAT32 | 2048 | 20 | 10 / 10 |
| EXT4 (mke2fs 1.47.2 (1-Jan-2025)) | PASS | EXT4 | 2048 | 11 | 3 / 3 |
| NTFS (formatted by Windows) | PASS | NTFS | 128 | 12 | 3 / 3 |
| exFAT (formatted by Windows) | PASS | EXFAT | 128 | 14 | 3 / 3 |
| FAT32 (formatted by Windows) | PASS | FAT32 | 128 | 14 | 3 / 3 |
