# Integrity verification



| Check | Result | Detail |
|---|---|---|
| untouched evidence image re-verifies as MATCH | PASS |  |
| single-bit changes in two places: MISMATCH, exactly chunks 5 and 200 identified | PASS |  |
| bytes appended to evidence image: MISMATCH with size difference | PASS |  |
| truncated evidence image: MISMATCH (last chunk, negative size difference) | PASS |  |
| deleted evidence image: MISSING | PASS |  |
| database record tampered (stored hash replaced): detected against the custody chain | PASS |  |
| custody edit blocked by trigger; forced edit (trigger dropped) detected by hash chain | PASS |  |
