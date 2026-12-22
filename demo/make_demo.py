"""Build the synthetic TraceSure demo case with 8 planted discrepancies.

All people, places, serial numbers and events here are fictional.

Run:  python demo/make_demo.py
Output: demo/case_shop_theft/{evidence,documents}
"""
from __future__ import annotations

import csv
import hashlib
import random
import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont
from openpyxl import Workbook

HERE = Path(__file__).resolve().parent
OUT = HERE / "case_shop_theft"
EVID = OUT / "evidence"
DOCS = OUT / "documents"

EDGE_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
]
FONT = "C:/Windows/Fonts/arial.ttf"
FONT_MONO = "C:/Windows/Fonts/consola.ttf"

DVR_SERIAL = "DVR-HX-7731A"
PHONE_MODEL = "Generic Android SM-X21"
PHONE_SERIAL = "IMEI 35-882104-551902-3"


def edge() -> str:
    for c in EDGE_CANDIDATES:
        if Path(c).exists():
            return c
    raise SystemExit("Microsoft Edge or Chrome is needed to render the demo certificates.")


def hashes(path: Path) -> dict[str, str]:
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            for x in h.values():
                x.update(chunk)
    return {k: v.hexdigest() for k, v in h.items()}


# --------------------------------------------------------------------------- video

def render_clip(out: Path, *, seed: int, label: str, clock_start: datetime,
                creation_utc: str, seconds: int = 20, fps: int = 5,
                comment: str = "", audio: bool = False, container_fmt: str | None = None):
    """Render a synthetic CCTV-style clip with a burned-in clock."""
    rng = random.Random(seed)
    w, h = 640, 360
    font = ImageFont.truetype(FONT, 22)
    small = ImageFont.truetype(FONT, 16)
    # static scene: shelves / blocks unique per camera
    base = Image.new("RGB", (w, h), (40 + seed % 30, 48, 58))
    d = ImageDraw.Draw(base)
    for _ in range(14):
        x0, y0 = rng.randint(0, w - 80), rng.randint(60, h - 60)
        col = tuple(rng.randint(60, 200) for _ in range(3))
        d.rectangle([x0, y0, x0 + rng.randint(30, 140), y0 + rng.randint(20, 90)], fill=col)
    d.rectangle([0, h - 40, w, h], fill=(70, 70, 75))
    nprng = np.random.default_rng(seed)

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        n = seconds * fps
        px, dx = rng.randint(40, 200), rng.choice([4, 5, 6])
        for i in range(n):
            img = base.copy()
            dr = ImageDraw.Draw(img)
            # moving "person"
            x = (px + dx * i) % (w - 60)
            dr.rectangle([x, 150, x + 38, 300], fill=(210, 180, 140))
            dr.ellipse([x + 6, 118, x + 32, 148], fill=(225, 195, 160))
            # sensor noise
            arr = np.asarray(img).astype(np.int16)
            arr += nprng.integers(-6, 7, size=arr.shape, dtype=np.int16)
            img = Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8))
            dr = ImageDraw.Draw(img)
            ts = clock_start + timedelta(seconds=i // fps)
            text = ts.strftime("%Y-%m-%d %H:%M:%S")
            dr.rectangle([8, 8, 268, 40], fill=(0, 0, 0))
            dr.text((14, 11), text, font=font, fill=(255, 255, 255))
            dr.text((w - 70, 12), label, font=small, fill=(255, 255, 0))
            img.save(td / f"f_{i:04d}.png")

        cmd = ["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(fps), "-i", str(td / "f_%04d.png")]
        if isinstance(audio, (str, Path)):
            cmd += ["-i", str(audio)]
        elif audio:
            cmd += ["-f", "lavfi", "-i", f"sine=frequency={300 + seed}:duration={seconds}"]
        if out.suffix == ".dav":
            cmd += ["-c:v", "mjpeg", "-q:v", "4"]
        else:
            cmd += ["-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "26"]
        if audio:
            cmd += ["-af", "apad", "-c:a", "aac", "-shortest"]
        cmd += ["-metadata", f"creation_time={creation_utc}"]
        if comment:
            cmd += ["-metadata", f"comment={comment}"]
        if container_fmt:
            cmd += ["-f", container_fmt]
        cmd += [str(out)]
        subprocess.run(cmd, check=True)


NARRATION = ("It is nine twelve at night. I am outside the Example Nagar general store. "
             "A man in a brown shirt is taking things from the shelf near the counter and putting them in a bag. "
             "He is walking towards the door now.")


def speech_wav(text: str, out: Path) -> Path | None:
    """Offline text-to-speech with the Windows speech engine (synthetic witness narration)."""
    ps = ("Add-Type -AssemblyName System.Speech; $s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
          f"$s.Rate = 0; $s.SetOutputToWaveFile('{out}'); $s.Speak('{text}'); $s.Dispose()")
    try:
        subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=True, timeout=120)
        return out if out.exists() else None
    except Exception:
        return None


def write_cdr(path: Path):
    """Synthetic cell-tower dump around the shop, 20:30-21:45 IST. All numbers are fictional."""
    rng = random.Random(4)
    towers = [("404-45-1101-2231", "Example Nagar Main Rd (fictional)", "12.9810", "77.6010"),
              ("404-45-1101-2232", "Example Nagar Market (fictional)", "12.9825", "77.6032")]
    rows = []
    base = datetime(2026, 11, 14, 20, 30, 0)
    others = [f"90000{n:05d}" for n in rng.sample(range(10000, 99999), 18)]
    for _ in range(46):
        a, b = rng.sample(others, 2)
        t = base + timedelta(seconds=rng.randint(0, 75 * 60))
        tw = rng.choice(towers)
        rows.append([a, b, t.strftime("%Y-%m-%d %H:%M:%S"), rng.randint(5, 240), rng.choice(["MO", "MT", "SMS-MO"]),
                     f"35{rng.randint(10**12, 10**13 - 1)}", *tw])
    # two numbers in repeated contact just before and during the incident
    for k, mins in enumerate([52, 58, 63, 66, 71]):
        t = base + timedelta(minutes=mins)
        a, b = ("9000011111", "9000022222") if k % 2 == 0 else ("9000022222", "9000011111")
        rows.append([a, b, t.strftime("%Y-%m-%d %H:%M:%S"), 20 + 7 * k, "MO", "352211009988776", *towers[1]])
    # the witness phone (IMEI from the seizure inventory) on the market tower at 21:12
    rows.append(["9000033333", "100", "2026-11-14 21:12:45", 64, "MO", "358821045519023", *towers[1]])
    rows.sort(key=lambda r: r[2])
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Calling number", "Called number", "Call start (IST)", "Duration (s)", "Call type", "IMEI",
                    "Cell ID", "Tower address", "Lat", "Lon"])
        w.writerows(rows)


def transcode(src: Path, dst: Path):
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(src), "-c:v", "libx264",
                    "-pix_fmt", "yuv420p", "-crf", "28", "-map_metadata", "0", str(dst)], check=True)


# ---------------------------------------------------------------------- documents

CERT_CSS = """
body{font-family:'Segoe UI','Nirmala UI',Arial,sans-serif;margin:0;padding:48px 64px;color:#111;background:#fff;font-size:17px;line-height:1.5}
h1{text-align:center;font-size:22px;margin:0 0 4px} h2{font-size:18px;margin:22px 0 6px;border-bottom:1px solid #333}
.c{text-align:center;margin:0 0 10px;font-size:15px}
table{width:100%;border-collapse:collapse} td{border:1px solid #444;padding:7px 9px;vertical-align:top}
td.k{width:38%;font-weight:600} .mono{font-family:Consolas,monospace;font-size:15px;letter-spacing:.5px}
.sig{margin-top:36px;display:flex;justify-content:space-between}
"""


def cert_html(c: dict, hindi: bool) -> str:
    def lbl(en, hi):
        return f"{hi} / {en}" if hindi else en
    rows_a = [
        (lbl("Exhibit", "प्रदर्श"), c["exhibit"]),
        (lbl("File name", "फ़ाइल का नाम"), c["file"]),
        (lbl("Device make / model", "उपकरण का निर्माता / मॉडल"), c["device"]),
        (lbl("Device serial", "उपकरण क्रमांक"), c["serial_a"]),
        (lbl("Date of extraction", "निष्कर्षण की तिथि"), c["extraction_date"]),
        (lbl("Name of person", "व्यक्ति का नाम"), c["party"]),
    ]
    rows_b = [
        (lbl("Hash algorithm", "हैश एल्गोरिथम"), c["algo"]),
        (lbl("Hash value", "हैश मान"), f'<span class="mono">{c["hash"]}</span>'),
        (lbl("Device serial", "उपकरण क्रमांक"), c["serial_b"] or "&nbsp;"),
        (lbl("Name of expert", "विशेषज्ञ का नाम"), c["expert"]),
        (lbl("Designation", "पदनाम"), c["designation"]),
    ]
    tr = lambda rows: "".join(f'<tr><td class="k">{k}</td><td>{v}</td></tr>' for k, v in rows)
    title = ("प्रमाण पत्र / CERTIFICATE" if hindi else "CERTIFICATE")
    return f"""<!doctype html><html><head><meta charset="utf-8"><style>{CERT_CSS}</style></head><body>
<h1>{title}</h1>
<p class="c">{lbl("Under Section 63(4)(c) of the Bharatiya Sakshya Adhiniyam, 2023", "भारतीय साक्ष्य अधिनियम, 2023 की धारा 63(4)(c) के अंतर्गत")}</p>
<p class="c">Case: {c["case"]}</p>
<h2>{lbl("PART A (to be filled by the party)", "भाग अ (पक्षकार द्वारा)")}</h2>
<table>{tr(rows_a)}</table>
<h2>{lbl("PART B (to be filled by the expert)", "भाग ब (विशेषज्ञ द्वारा)")}</h2>
<table>{tr(rows_b)}</table>
<div class="sig"><div>{lbl("Date of certificate", "प्रमाण पत्र की तिथि")}: {c["cert_date"]}</div><div>{lbl("Signature", "हस्ताक्षर")}: ______________</div></div>
</body></html>"""


def html_to_pdf(html: str, out: Path):
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "c.html"
        p.write_text(html, encoding="utf-8")
        subprocess.run([edge(), "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                        f"--print-to-pdf={out}", p.as_uri()], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def html_to_scan(html: str, out: Path, seed: int):
    """Render HTML, then make it look like a scanned/photocopied page."""
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "c.html"
        shot = Path(td) / "s.png"
        p.write_text(html, encoding="utf-8")
        subprocess.run([edge(), "--headless=new", "--disable-gpu", "--hide-scrollbars",
                        "--window-size=1240,1300", f"--screenshot={shot}", p.as_uri()], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        img = Image.open(shot).convert("L")
    rng = np.random.default_rng(seed)
    # paper tone + noise
    arr = np.asarray(img).astype(np.int16)
    arr = (arr * 0.92 + 14).astype(np.int16)
    arr += rng.integers(-10, 11, size=arr.shape, dtype=np.int16)
    img = Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8))
    # rubber stamp
    st = ImageDraw.Draw(img)
    cx, cy = 980, 1150
    st.ellipse([cx - 95, cy - 95, cx + 95, cy + 95], outline=110, width=5)
    st.ellipse([cx - 78, cy - 78, cx + 78, cy + 78], outline=130, width=2)
    st.text((cx - 62, cy - 12), "OFFICE SEAL", font=ImageFont.truetype(FONT, 20), fill=110)
    img = img.rotate(0.8, resample=Image.BICUBIC, expand=True, fillcolor=235)
    img = img.filter(ImageFilter.GaussianBlur(0.6))
    img.save(out, optimize=True)


# --------------------------------------------------------------------------- main

def main():
    if OUT.exists():
        shutil.rmtree(OUT)
    EVID.mkdir(parents=True)
    DOCS.mkdir(parents=True)
    case = "FIR 0417/2026, PS Example Nagar (fictional)"

    print("Rendering CCTV clips ...")
    ch01 = EVID / "CH01_20261114_2100.dav"
    ch02 = EVID / "CH02_20261114_2100.dav"
    # DVR records 21:00 IST = 15:30 UTC.  CH01 clock is right.
    render_clip(ch01, seed=11, label="CH01", clock_start=datetime(2026, 11, 14, 21, 0, 0),
                creation_utc="2026-11-14T15:30:00Z", comment=f"DVR SN {DVR_SERIAL} channel 01",
                container_fmt="matroska")
    # ERROR 4: CH02 on-screen clock runs 47 minutes behind.
    render_clip(ch02, seed=29, label="CH02", clock_start=datetime(2026, 11, 14, 20, 13, 0),
                creation_utc="2026-11-14T15:30:00Z", comment=f"DVR SN {DVR_SERIAL} channel 02",
                container_fmt="matroska")

    print("Transcoding derived exhibits ...")
    ex_a = EVID / "Exhibit_A_CH01_playable.mp4"
    ex_b = EVID / "Exhibit_B_CH02_playable.mp4"
    transcode(ch01, ex_a)
    transcode(ch02, ex_b)  # ERROR 3: no transformation record will be written for this one.

    print("Rendering witness phone video ...")
    phone = EVID / "VID_20261114_211210.mp4"
    # Phone recorded at 21:12:10 IST = 15:42:10 UTC
    render_clip(phone, seed=53, label="PHONE", clock_start=datetime(2026, 11, 14, 21, 12, 10),
                creation_utc="2026-11-14T15:42:10Z", comment=f"{PHONE_MODEL}",
                audio=speech_wav(NARRATION, (OUT / "narration.wav").resolve()) or True)
    (OUT / "narration.wav").unlink(missing_ok=True)

    H = {p.name: hashes(p) for p in [ch01, ch02, ex_a, ex_b, phone]}

    print("Writing hash report, transformation log, inventory, tower dump ...")
    write_cdr(DOCS / "tower_dump_CDR_20261114.csv")
    with open(DOCS / "FSL_hash_report.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Exhibit", "File name", "Algorithm", "Hash value", "Examiner", "Date"])
        for ex, name in [("CCTV-1", ch01.name), ("CCTV-2", ch02.name), ("A", ex_a.name),
                         ("B", ex_b.name), ("C", phone.name)]:
            w.writerow([ex, name, "SHA-256", H[name]["sha256"], "S. Rao (fictional)", "15-11-2026"])

    with open(DOCS / "transformation_log.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Source file", "Source SHA-256", "Output file", "Output SHA-256", "Tool",
                    "Parameters", "Operator", "Date time (IST)"])
        w.writerow([ch01.name, H[ch01.name]["sha256"], ex_a.name, H[ex_a.name]["sha256"],
                    "ffmpeg 7.x", "-c:v libx264 -crf 28", "S. Rao (fictional)", "2026-11-15 11:20:00"])
        # ERROR 3: the CH02 -> Exhibit B conversion was never logged.

    wb = Workbook()
    ws = wb.active
    ws.title = "Seizure inventory"
    ws.append(["Sr", "Exhibit", "File name", "Device", "Device serial", "Channel",
               "Capture start (IST)", "Seized by"])
    ws.append([1, "CCTV-1", ch01.name, "DVR", DVR_SERIAL, "01", "2026-11-14 21:00:00", "SI K. Verma (fictional)"])
    ws.append([2, "CCTV-2", ch02.name, "DVR", DVR_SERIAL, "02", "2026-11-14 21:00:00", "SI K. Verma (fictional)"])
    # ERROR 6: CH03 is listed but was never put in the package.
    ws.append([3, "CCTV-3", "CH03_20261114_2100.dav", "DVR", DVR_SERIAL, "03", "2026-11-14 21:00:00", "SI K. Verma (fictional)"])
    ws.append([4, "A", ex_a.name, "Derived copy", "", "01", "", "FSL"])
    ws.append([5, "B", ex_b.name, "Derived copy", "", "02", "", "FSL"])
    # ERROR 5: UTC value typed into an IST column (true IST is 21:12:10).
    ws.append([6, "C", phone.name, PHONE_MODEL, PHONE_SERIAL, "", "2026-11-14 15:42:10", "SI K. Verma (fictional)"])
    wb.save(DOCS / "seizure_inventory.xlsx")

    print("Rendering Section 63 certificates ...")
    common = dict(case=case, party="SI K. Verma (fictional)", expert="S. Rao (fictional)",
                  designation="Scientific Officer, Digital Forensics (fictional lab)")
    # ERROR 1: certificate names Exhibit A but its hash is Exhibit B's SHA-256.
    cert_a = dict(common, exhibit="A", file=ex_a.name, device=f"DVR, 8 channel", serial_a=DVR_SERIAL,
                  serial_b=DVR_SERIAL, extraction_date="15-11-2026", algo="SHA-256",
                  hash=H[ex_b.name]["sha256"], cert_date="16-11-2026")
    html_to_pdf(cert_html(cert_a, hindi=False), DOCS / "S63_Certificate_Exhibit_A.pdf")

    # ERROR 2: labelled SHA-256 but the value is the SHA-1 of Exhibit B.
    # ERROR 7: Part B device serial left blank.  (Bilingual scanned page.)
    cert_b = dict(common, exhibit="B", file=ex_b.name, device="DVR, 8 channel", serial_a=DVR_SERIAL,
                  serial_b="", extraction_date="15-11-2026", algo="SHA-256",
                  hash=H[ex_b.name]["sha1"], cert_date="16-11-2026")
    html_to_scan(cert_html(cert_b, hindi=True), DOCS / "S63_Certificate_Exhibit_B_scan.png", seed=7)

    # ERROR 8: certificate dated 13-11-2026, before the 15-11-2026 extraction.
    cert_c = dict(common, exhibit="C", file=phone.name, device=PHONE_MODEL, serial_a=PHONE_SERIAL,
                  serial_b=PHONE_SERIAL, extraction_date="15-11-2026", algo="SHA-256",
                  hash=H[phone.name]["sha256"], cert_date="13-11-2026")
    html_to_scan(cert_html(cert_c, hindi=False), DOCS / "S63_Certificate_Exhibit_C_scan.png", seed=19)

    (OUT / "ANSWER_KEY.md").write_text("""# Planted discrepancies (answer key)

1. S63 certificate for Exhibit A carries the SHA-256 of Exhibit B.
2. Exhibit B certificate labels its hash SHA-256 but the value is the file's SHA-1.
3. Exhibit_B_CH02_playable.mp4 has no transformation record (content matches CH02).
4. CH02 on-screen DVR clock is 47 minutes behind the recorded start time.
5. Inventory row 6 has a UTC time typed into the 'Capture start (IST)' column.
6. Inventory lists CH03_20261114_2100.dav but the package does not contain it.
7. Exhibit B certificate Part B leaves the device serial blank.
8. Exhibit C certificate is dated 13-11-2026, before the 15-11-2026 extraction.
""", encoding="utf-8")
    print("Done:", OUT)


if __name__ == "__main__":
    main()
