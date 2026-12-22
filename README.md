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

Then open http://127.0.0.1:8000 and click **Run the demo case**.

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
- **Hash-chained audit log**: editing any past event breaks the chain.
- **Lineage graph**: originals → submitted files → certificates, with conflicts in red.

## Court-Ready Seal

Click **Create Court-Ready Seal** on a case. TraceSure signs a manifest (every exhibit's hashes, certificate
data, lineage, findings with review status, audit-chain head) with an **Ed25519** key and produces a ZIP:

| File | Purpose |
|---|---|
| `seal.json` | the exact signed manifest text, signature and public key |
| `verify.html` | stand-alone offline verifier: checks the signature and recomputes each evidence file's SHA-256 in the browser (WebCrypto) |
| `seal_certificate.pdf` | one-page summary with QR code (seal ID, manifest hash, key fingerprint) |
| `verification_report.pdf` | full findings report |
| `public_key.pem`, `README.txt` | key and instructions |

Anyone (prosecutor, defence, court) can verify without trusting TraceSure: an edited manifest fails the
signature; an evidence file with even one changed byte shows as "altered". The prototype key in
`data/keys/` is a demo key; a real deployment would use the issuing lab's key, published by fingerprint.

## Layout

```
app/        intake.py  media.py  extract.py  rules.py  explain.py  report.py  audit.py  pipeline.py  main.py  ai.py  db.py
static/     index.html  app.js  style.css            (no build step)
demo/       make_demo.py  case_shop_theft/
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
