# TraceSure — working prototype

Offline, AI-assisted reconciliation of a digital evidence package with its hash reports, inventory,
conversion records and BSA §63 certificates. **AI proposes → rules verify → a human decides.**

Team VERITAS · Surakshit Bharat Innovation Challenge 2026.

## Run it

Requirements: Windows, Python 3.12, `ffmpeg`/`ffprobe` on PATH, Microsoft Edge or Chrome (used only to
render the demo certificates). Ollama is optional.

```powershell
.\run.ps1
```

It prints the URL it chose (`http://127.0.0.1:8000`, or the next free port if something else already
holds 8000) and opens it. Click **Run the demo case**.

> The virtual environment is created at `%USERPROFILE%\.venvs\tracesure` because onnxruntime (used by the
> OCR) fails to load from very long Windows paths.

## What the demo shows

`demo/make_demo.py` builds a fictional shop-theft case: 2 DVR clips (`.dav`), 2 converted MP4 exhibits,
1 phone video, an FSL hash report (CSV), a conversion log (CSV), a seizure inventory (XLSX), one digital
§63 certificate (PDF) and two **scanned** certificates (PNG, one bilingual Hindi/English).

Eight errors are planted (see `demo/case_shop_theft/ANSWER_KEY.md`). TraceSure finds all 8 with
no false alarms, in about 10 seconds on a laptop:

| # | Planted error | Rule | Severity |
|---|---|---|---|
| 1 | Certificate for Exhibit A carries Exhibit B's SHA-256 | H2 | Critical |
| 2 | Exhibit B certificate says SHA-256 but the value is the SHA-1 | H3 | Major |
| 3 | Exhibit B (MP4) has no conversion record; AI fingerprint links it to CH02 at 98% | T1 | Major |
| 4 | CH02 on-screen DVR clock is 47 min behind (read by AI OCR from the video) | Z1 | Major |
| 5 | Phone video time typed as UTC in an IST column | Z2 | Minor |
| 6 | Inventory lists CH03 but the file is missing | I1 | Major |
| 7 | Exhibit B Part B leaves the device serial blank | C2 | Major |
| 8 | Exhibit C certificate dated before the extraction | D1 | Critical |

Three further demo cases can be built and run from the home page:

| Demo | Builder | What it shows |
|---|---|---|
| Market chase, 4 devices with wrong clocks | `demo/make_chronos.py` | a DVR 47 min slow and a camera 5½ h out are corrected to within a second, from a flash and a horn |
| Market chase with an **edited** DVR | `demo/make_chronos_tampered.py` | 6 s cut out of one recording, caught because its own anchors stop agreeing |
| Deleted files in unallocated space | `demo/make_unallocated.py` | three fragmented deleted files recovered byte-exact |

## Features

- **Controlled intake**: originals copied to read-only storage, EVD-UUID per item, MD5 + SHA-1 + SHA-256 in one read.
- **AI certificate reader**: digital PDFs by text layer, scans by local OCR (RapidOCR/ONNX); every value keeps page, box and confidence.
  Optional local vision model (`TRACESURE_VLM=qwen2.5vl:7b`) fills low-confidence or Hindi-only fields.
- **AI CCTV clock check**: reads the burned-in DVR clock from the first frame and compares it with metadata and inventory.
- **AI content fingerprint**: perceptual hashes of frames at 1 fps link converted copies to originals (Tier 3, human confirms).
- **Three-tier linking**: 1 Verified (same-algorithm hash), 2 Documented (named in a record), 3 Suggested (AI).
- **17 deterministic rules** (H1–H4, I1–I2, T1–T3, C0–C3, D1, Z1–Z3), versioned as `2026.12-mvp1`.
- **Findings UI**: severity, English/Hindi explanation, concrete fix, sources side by side with the exact cell highlighted.
- **Review workflow**: accept / fixed / dismiss findings, confirm / reject suggested links; every action goes to the audit log.
- **Local LLM explanations** (Ollama, optional): grounded only in the finding's cited values.
- **Verification report PDF** with QR code; `Verify a report` page detects a one-byte edit.
- **§63 certificate draft** pre-filled from computed hashes and records, clearly marked as a draft to be signed.
- **Clock reconciliation (Chronos)**: every device's clock error solved together from shared anchors, each with an uncertainty; an edited recording shows up as anchors that contradict each other, and leave-one-out refitting names the file.
- **Hash-chained audit log**: editing any past event breaks the chain.
- **Lineage graph**: originals → submitted files → certificates, with conflicts in red.

## Layout

```
app/        intake.py  media.py  extract.py  rules.py  explain.py  report.py  audit.py  pipeline.py  main.py  ai.py  db.py
            chronos.py (clock reconciliation + edit detection)  claims.py  carve.py (deleted-data recovery)
            vault.py  seal.py  modelguard.py  auth.py  provenance.py
tools/      train_carver.py  synth_blocks.py  test_carve.py
static/     index.html  app.js  style.css            (no build step)
demo/       make_demo.py  make_chronos.py  make_chronos_tampered.py  make_unallocated.py  case_*/
data/       SQLite DB, protected originals, page images, reports (created at runtime)
```

## Uploading your own package

Use **Upload an evidence package** and pick a folder. Video/audio files are treated as evidence;
PDF/PNG/JPG/CSV/XLSX as documents. Tables are recognised by their column names
(hash report: *file, algorithm, hash*; conversion log: *source…, output…*; inventory: *file name, device, capture time*).

## Known limits (prototype)

- OCR drops spaces between words in scanned text (e.g. `SIK.Verma`); hashes, serials and dates read correctly.
- Hindi-only handwritten fields need the optional vision model.
- Audio fingerprinting, E01 images, proprietary DVR codecs and eSakshya/ICJS integration are roadmap items.
- Use synthetic data only. TraceSure never declares evidence authentic, tampered or admissible.

## Security layers

| # | Layer | How |
|---|---|---|
| 1 | Network | Server binds to 127.0.0.1; the AI server address must be loopback or the call is refused. No cloud APIs. |
| 2 | Access | Login with roles (admin, forensic expert, investigating officer, public prosecutor), scrypt password hashes, HttpOnly session cookie, 8 h sessions, lockout after 5 failures. Deny by default. |
| 3 | Encryption at rest | AES-256-GCM per file (evidence copies, pages, reports, seals, signing key) and for sensitive database fields. Master key protected by Windows DPAPI. |
| 4 | AI model integrity | `models.lock.json` pins the SHA-256 of every OCR model and the digest of every local LLM; a changed model is refused. Re-pin: `python -m app.modelguard pin`. |
| 5 | Evidence integrity | Hashes at intake; **Re-check integrity** decrypts and re-hashes every protected copy. |
| 6 | Audit | Hash-chained log, including sign-ins, denials and user changes (case `system`). |
| 7 | Outputs | Report QR + SHA-256 register; Ed25519-signed seal that verifies offline. |

First run creates one account per role; the passwords are written to `data/keys/initial_accounts.txt`. Sign in as admin, change them, then delete that file.

## AI / computer vision (all offline)

| Task | Model / method | Runs with |
|---|---|---|
| Activity in CCTV | OpenCV MOG2 background subtraction, 2 fps | OpenCV |
| Object labels (person, vehicle, bag, phone, knife…) | YOLOv8n | onnxruntime (`models/yolov8n.onnx`) |
| On-screen text, certificates, number plates | PaddleOCR v4 models | RapidOCR / onnxruntime |
| Edit indicators | burned-in clock continuity, perceptual-hash content jumps | OpenCV + OCR |
| Blur | variance of the Laplacian; enhancement = bicubic x2 + CLAHE + unsharp, watermarked DERIVED | OpenCV |
| Speech transcript (Hindi, English, …) | Whisper base | faster-whisper (`models/whisper-base`) |
| CDR / tower dump | incident window, contact pairs, IMEI ↔ seized device match | pandas |
| Explanations | qwen2.5-coder (any local model) | Ollama on 127.0.0.1 |
| Deleted data in unallocated space | **FragNet** block classifier (our own, trained on this machine) + decoder-guided reassembly | numpy (`models/fragnet.npz`) |

### Recovering deleted data (the carver)

A deleted file loses its directory entry, but its blocks usually stay on the disk. Signature
carvers (PhotoRec, Scalpel) read forward from a known header, so they fail when a file is
**fragmented** — the blocks are not next to each other. TraceSure labels every 4 KB block with
FragNet, a 523-96-10 neural network trained locally on synthetic files (held-out accuracy
**90.1%**, split by file so no block leaks between train and test), then reassembles:

* **photos** — decoder-guided: a candidate block is kept only if the JPEG decoder renders more
  of the picture *and* the newly revealed strip is as textured as the rest of the photo, which
  rejects both noise and the flat filler a failing decoder emits;
* **databases** — SQLite's own page check decides, so another file's blocks are stepped over
  rather than pasted in;
* nothing is reported as recovered unless a real decoder opens it.

The image is opened **read-only**. Recovered data is stored encrypted as derived material and is
never presented as a seized original; it carries no original name, path or timestamp.

```
python -m tools.train_carver            # train (a few minutes, CPU, offline)
python -m app.modelguard pin            # pin its hash
python -m demo.make_unallocated         # build the demo image
python -m app.carve_cli demo/unallocated/image/unallocated_space.img
python -m tools.test_carve 8080         # end-to-end check against ground truth
```

On the demo image all three deleted files — including one photo split into three fragments and a
chat database split into two — come back **byte-exact** (SHA-256 equal to the originals).

### Detecting an edited recording (Chronos)

Chronos corrects every device's clock by finding moments that several recordings captured at the
same physical instant — a light flash, the same sound matched by audio cross-correlation, and a
phone's network time as the reference. Each shared moment is one equation between two clocks, and
they are solved together by weighted least squares.

Because a case usually has **more anchors than unknowns**, the solve is over-determined, and a
recording that has been cut can no longer agree with itself. Nothing here looks for tampering;
the detection is a by-product of the redundancy that corrects the clocks.

`demo/make_chronos_tampered.py` builds the same market-chase case with **6 seconds cut out of the
shop DVR** (picture and sound). The edited file is internally tidy: it plays smoothly, its duration
matches its frame count and its metadata is untouched, so no per-file check flags it. A hash proves
nobody changed the file *after* seizure; it says nothing about an edit made *before* it.

That DVR carries two anchors — the power flicker **before** the cut and the vehicle horn **after**
it — so the cut moves one and not the other, and the two now imply clock corrections 6 s apart:

| Anchor | Residual | |
|---|---|---|
| flash CAM1 ↔ **CAM2** | 28.66σ | conflict |
| flash **CAM2** ↔ CAM3 | 28.63σ | conflict |
| audio CAM1 ↔ **CAM2** | 5.56σ | conflict |
| audio **CAM2** ↔ CAM3 | 5.27σ | conflict |
| audio **CAM2** ↔ phone | 3.49σ | conflict |
| audio CAM3 ↔ phone | 1.79σ | fits |
| audio CAM1 ↔ phone | 1.70σ | fits |
| audio CAM1 ↔ CAM3 | 0.09σ | fits |
| flash CAM1 ↔ CAM3 | 0.02σ | fits |

Every failing anchor touches CAM2; every anchor that avoids it fits. A least-squares fit spreads one
bad measurement over the whole solution, so naming the file takes a second step: `chronos.blame()`
refits the system with each recording left out in turn, and the one whose removal makes all the
others agree is the suspect. A refit only counts if what remains still over-determines the clocks —
dropping recordings until nothing can contradict proves nothing.

```
python -m demo.make_chronos_tampered    # build the edited case (~1 min)
```
Then **✂ Run the edited-footage demo (6 s cut from the DVR)** on the home page, or
`POST /api/cases/demo-chronos-edited`.

**Honest limits.** This needs **at least three recordings that share anchors**. With only one path to
a reference clock, an edit shifts every clock together and no anchor disagrees — the error hides
perfectly. A wrongly matched anchor looks similar to an edit, so the finding reads *"consistent with
a cut or an inserted stretch; the file must be examined"* and names the anchors involved; it is a
file to examine, never a verdict. On the unedited case the identical check raises nothing.

Every AI output is stored as a derived item with the input hash, the pinned model hash, the parameters and the output hash (`ai_outputs` table, audit log, report section 9).

One-time model setup (needs internet once; the models are not in git):
```
python -c "from app import transcribe; transcribe.download()"
pip install ultralytics && yolo export model=yolov8n.pt format=onnx opset=12   # in a separate venv; copy yolov8n.onnx to models/
python -m app.modelguard pin
```
