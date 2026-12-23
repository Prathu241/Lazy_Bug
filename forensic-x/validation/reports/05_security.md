# Security findings

| ID | Severity | Status | Finding |
|---|---|---|---|
| SEC-1 | High | FIXED | **API accepted any Host and Origin header**. Before v2.5 a web page using DNS rebinding could reach the API on 127.0.0.1 and start acquisitions of arbitrary local files, then download carved content. Now requests must be addressed to 127.0.0.1/localhost and come from the same origin; non-JSON writes are refused. |
| SEC-2 | Medium | FIXED | **Stored image hash could be edited in the database without detection**. Re-verification compared the image only with the hash in the database, so an attacker with file access could replace both. It now also checks the hash written into the hash-chained custody log at acquisition time. |
| SEC-3 | Medium | FIXED | **A crash left acquisitions marked 'running' forever**. At start-up such rows are now marked INCOMPLETE with a custody event. |
| SEC-6 | Medium | FIXED | **Zero-byte source accepted as VERIFIED evidence; carving it crashed**. An empty image file was 'verified' (empty hash) and carving/fragment analysis raised an exception. Empty sources are now refused and the carver handles empty images. |
| SEC-4 | Low | OPEN (by design) | **No user login; any program running as this Windows user can call the API**. FORENSIC-X listens on 127.0.0.1 only. Run it on a dedicated, access-controlled examination workstation. |
| SEC-5 | Low | OPEN (documented) | **A user with write access to the data folder can rewrite the whole custody chain consistently**. Edits are detected unless every later hash is recomputed. Export the custody head hash with each report (it is shown on the dashboard) and keep it outside the workstation. |

# Security checks



| Check | Result | Detail |
|---|---|---|
| DNS rebinding: request with a foreign Host header refused | PASS |  |
| cross-site request (foreign Origin) refused | PASS |  |
| form-style (text/plain) POST refused | PASS |  |
| path traversal in output name contained inside the evidence folder | PASS |  |
| path traversal on static files refused | PASS |  |
| path traversal on download endpoints refused | PASS |  |
| existing destination never overwritten | PASS |  |
| output equal to the source refused | PASS |  |
| device \\.\PhysicalDrive0 refused without confirmation | PASS |  |
| device \\.\PhysicalDrive0 refused without write-blocker confirmation | PASS |  |
| device \\.\C: refused without confirmation | PASS |  |
| device \\.\C: refused without write-blocker confirmation | PASS |  |
| device refused without Administrator rights | PASS |  |
| malformed fat32_loop.img: analysis/carving/fragments complete without crash or hang | PASS |  |
| malformed fat32_truncated.img: analysis/carving/fragments complete without crash or hang | PASS |  |
| malformed garbage.img: analysis/carving/fragments complete without crash or hang | PASS |  |
| malformed garbage.img: nothing falsely recovered | PASS |  |
| malformed header_storm.img: analysis/carving/fragments complete without crash or hang | PASS |  |
| malformed header_storm.img: nothing falsely recovered | PASS |  |
| malformed mbr_past_end.img: analysis/carving/fragments complete without crash or hang | PASS |  |
| malformed zero_bytes.img: refused cleanly | PASS |  |
| no source image was modified by any validation step | PASS |  |
