# Recovery accuracy

Recall 100% (7/7 byte-exact) · precision 100% (0 false claims) · 4 signature-only detections (not counted)

| File | Type | Expected | Result |
|---|---|---|---|
| DEL_JPG1.JPG | jpg | recovered (contiguous) | RECOVERED byte-exact |
| DEL_DOC.PDF | pdf | recovered (contiguous) | RECOVERED byte-exact |
| DEL_PNG.PNG | png | recovered (contiguous) | RECOVERED byte-exact |
| DEL_ARCH.ZIP | zip | recovered (contiguous) | RECOVERED byte-exact |
| DEL_JPG2.JPG | jpg | recovered (contiguous) | RECOVERED byte-exact |
| FRAG_JPG.JPG | jpg | reconstructed (2 fragments) | RECONSTRUCTED byte-exact |
| FRAG_PNG.PNG | png | reconstructed (2 fragments) | RECONSTRUCTED byte-exact |
| BROKEN.JPG | jpg | NOT recoverable | correctly not claimed |
| FAKE.JPG | jpg | NOT recoverable | correctly not claimed |
| ext4:del_photo.jpg | jpg | recovered (contiguous) | RECOVERED byte-exact |
| ext4:del_doc.pdf | pdf | recovered (contiguous) | RECOVERED byte-exact |
| ext4:del_arch.zip | zip | recovered (contiguous) | RECOVERED byte-exact |

# Recovery checks



| Check | Result | Detail |
|---|---|---|
| deleted JPG DEL_JPG1.JPG: recovered byte-exact | PASS |  |
| deleted PDF DEL_DOC.PDF: recovered byte-exact | PASS |  |
| deleted PNG DEL_PNG.PNG: recovered byte-exact | PASS |  |
| deleted ZIP DEL_ARCH.ZIP: recovered byte-exact | PASS |  |
| deleted JPG DEL_JPG2.JPG: recovered byte-exact | PASS |  |
| fragmented deleted JPG FRAG_JPG.JPG: reconstructed byte-exact | PASS |  |
| fragmented deleted PNG FRAG_PNG.PNG: reconstructed byte-exact | PASS |  |
| BROKEN.JPG: not claimed as recovered | PASS |  |
| FAKE.JPG: not claimed as recovered | PASS |  |
| no recovered/reconstructed file outside the ground truth (precision) | PASS |  |
| signature-only detections are listed but never counted as recovered | PASS |  |
| existing (allocated) files are never carved | PASS |  |
| recovery did not change the image | PASS |  |
| EXT4 deleted del_photo.jpg: recovered byte-exact | PASS |  |
| EXT4 deleted del_doc.pdf: recovered byte-exact | PASS |  |
| EXT4 deleted del_arch.zip: recovered byte-exact | PASS |  |
