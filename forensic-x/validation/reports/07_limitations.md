# Remaining limitations

- No physical hardware has been tested: no USB drive, SATA/NVMe disk or hardware write blocker. Device tests use Windows-attached virtual disks (VHD) when windows_devices.ps1 has been run.
- E01 output is not implemented; RAW (.img/.dd/.raw) only.
- Fragment reconstruction handles JPEG and PNG in exactly two fragments, aligned to 4 KiB, within 768 KiB.
- Carving recognises JPEG, PNG, PDF and ZIP only.
- EXT4 deleted files: names are listed; content is recovered only by carving (TSK does not follow freed EXT4 extents).
- exFAT/NTFS results depend on images formatted by Windows on this computer (run windows_devices.ps1).
- Autopsy and Guymager comparisons not performed (not installed). TSK CLI and PhotoRec comparisons run only when installed in WSL.
- No user authentication; listens on 127.0.0.1 only.
- Not a certified forensic tool. Results are not a substitute for laboratory accreditation (e.g. ISO/IEC 17025).
