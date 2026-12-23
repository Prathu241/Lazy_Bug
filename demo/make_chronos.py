"""Synthetic multi-device case for Chronos (clock reconciliation + statement testing).
All people, numbers and places are fictional.

Ground truth (IST, true time):
  20:58:24.0  power flicker: every camera sees a full-frame flash
  20:58:05-20:58:20  person in RED walks past the ATM camera (CAM1)
  20:58:25-20:58:38  person in BLUE walks past the ATM camera (CAM1)
  20:58:32-20:58:46  person in RED inside the shop (CAM2, has a microphone)
  20:58:42.3  a vehicle horn: heard by CAM1's and CAM2's microphones and by the witness phone
              (four microphones: dropping any one device still leaves the clocks
               over-determined, so the solve can say WHICH recording disagrees)
  20:58:47  number 9000044444 makes a 22 s call on the Market tower
  20:58:47-20:58:53  person in RED on the street (CAM3)

Device clocks (what each device believes):
  CAM1 ATM camera      correct (has a microphone, so it hears the horn too)
  CAM2 shop DVR        47 min 03 s slow, and it writes that wrong time into the file metadata too
  CAM3 street camera   shows UTC, and is also 12 s slow (has a microphone)
  Phone                network-synchronised (correct)

Per-file checks cannot see CAM2's error (its clock and metadata agree). Only cross-source
reasoning reveals it.  Accused's statement for the demo:
  "I left the market at 8:50 pm and was nowhere near the shop after that."
Run:  python demo/make_chronos.py   ->  demo/case_market_chase/
"""
from __future__ import annotations

import csv
import random
import shutil
import subprocess
import sys
import tempfile
import wave
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
from openpyxl import Workbook
from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_demo import FONT, hashes, speech_wav  # noqa: E402

HERE = Path(__file__).resolve().parent
OUT = HERE / "case_market_chase"
OUT_DIR = [OUT]      # where tts() may write its scratch wav
EVID, DOCS = OUT / "evidence", OUT / "documents"
FPS, SR = 10, 16000
T = lambda h, m, s: datetime(2026, 11, 20, h, m, 0) + timedelta(seconds=s)  # noqa: E731
FLASH = T(20, 58, 24.0)
HORN = T(20, 58, 42.3)
RED, BLUE = (205, 35, 35), (40, 70, 205)


def render(out: Path, *, seed: int, label: str, start: datetime, seconds: int, clock_offset: float | None,
           walkers: list, creation_utc: str, audio: np.ndarray | None = None, comment: str = "", dav: bool = False,
           cut: tuple[datetime, float] | None = None):
    """clock_offset: displayed = true + offset (None = no burned-in clock).

    cut: (from_true_time, seconds) removes that stretch of picture AND sound, as a
    crude edit would.  Everything after the cut moves earlier in the file, so the
    anchors inside the file stop agreeing with each other.
    """
    c0 = (cut[0] - start).total_seconds() if cut else 0.0
    c1 = c0 + cut[1] if cut else 0.0
    rng = random.Random(seed)
    w, h = 640, 360
    font = ImageFont.truetype(FONT, 22)
    small = ImageFont.truetype(FONT, 16)
    base = Image.new("RGB", (w, h), (38 + seed % 25, 46, 56))
    d = ImageDraw.Draw(base)
    for _ in range(12):
        x0, y0 = rng.randint(0, w - 80), rng.randint(70, h - 70)
        d.rectangle([x0, y0, x0 + rng.randint(30, 120), y0 + rng.randint(20, 80)], fill=tuple(rng.randint(70, 160) for _ in range(3)))
    d.rectangle([0, h - 40, w, h], fill=(70, 70, 75))
    nprng = np.random.default_rng(seed)
    if cut and audio is not None:
        audio = np.concatenate([audio[: int(c0 * SR)], audio[int(c1 * SR):]])
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        k = 0
        for i in range(seconds * FPS):
            now = start + timedelta(seconds=i / FPS)
            if cut and c0 <= i / FPS < c1:
                continue
            img = base.copy()
            dr = ImageDraw.Draw(img)
            for color, t0, t1, ltr in walkers:
                if t0 <= now <= t1:
                    f = (now - t0).total_seconds() / max(0.1, (t1 - t0).total_seconds())
                    x = int(20 + f * (w - 90)) if ltr else int(w - 70 - f * (w - 90))
                    dr.rectangle([x, 160, x + 40, 300], fill=color)
                    dr.ellipse([x + 7, 126, x + 33, 158], fill=(225, 195, 160))
            arr = np.asarray(img).astype(np.int16)
            if abs((now - FLASH).total_seconds()) < 0.15:
                arr += 90
            arr += nprng.integers(-6, 7, size=arr.shape, dtype=np.int16)
            img = Image.fromarray(np.clip(arr, 0, 255).astype(np.uint8))
            dr = ImageDraw.Draw(img)
            if clock_offset is not None:
                shown = now + timedelta(seconds=clock_offset)
                dr.rectangle([8, 8, 268, 40], fill=(0, 0, 0))
                dr.text((14, 11), shown.strftime("%Y-%m-%d %H:%M:%S"), font=font, fill=(255, 255, 255))
            dr.text((w - 70, 12), label, font=small, fill=(255, 255, 0))
            img.save(td / f"f_{k:04d}.png")
            k += 1
        cmd = ["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS), "-i", str(td / "f_%04d.png")]
        if audio is not None:
            wav = td / "a.wav"
            with wave.open(str(wav), "wb") as wf:
                wf.setnchannels(1), wf.setsampwidth(2), wf.setframerate(SR)
                wf.writeframes((np.clip(audio, -1, 1) * 32000).astype(np.int16).tobytes())
            cmd += ["-i", str(wav)]
        cmd += ["-c:v", "mjpeg", "-q:v", "4"] if dav else ["-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "24"]
        if audio is not None:
            cmd += ["-c:a", "aac", "-b:a", "128k", "-shortest"]
        cmd += ["-metadata", f"creation_time={creation_utc}"]
        if comment:
            cmd += ["-metadata", f"comment={comment}"]
        if dav:
            cmd += ["-f", "matroska"]
        subprocess.run(cmd + [str(out)], check=True)


def horn(n: int, at: float, rng) -> np.ndarray:
    a = rng.normal(0, 0.02, n)  # ambient noise, independent per device
    s = int(at * SR)
    t = np.arange(int(0.45 * SR)) / SR
    tone = 0.5 * np.sign(np.sin(2 * np.pi * 420 * t)) + 0.3 * np.sign(np.sin(2 * np.pi * 523 * t))
    env = np.minimum(1, np.minimum(t / 0.01, (0.45 - t) / 0.05))
    a[s:s + len(t)] += tone * env * 0.6
    return a


def tts(text: str, n: int, offset_s: float) -> np.ndarray:
    out = np.zeros(n)
    tmp = (OUT_DIR[0] / "tts.wav").resolve()
    if speech_wav(text, tmp):
        with wave.open(str(tmp), "rb") as wf:
            sr, raw = wf.getframerate(), wf.readframes(wf.getnframes())
            x = np.frombuffer(raw, np.int16).astype(np.float32) / 32768
            if wf.getnchannels() == 2:
                x = x[::2]
        x = np.interp(np.arange(0, len(x) * SR / sr) * sr / SR, np.arange(len(x)), x)
        s = int(offset_s * SR)
        out[s:s + len(x)] = x[: n - s] * 0.9
        tmp.unlink()
    return out


def utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def main(out: Path = OUT, cam2_cut: tuple[datetime, float] | None = None):
    """cam2_cut removes a stretch from the shop DVR, as a crude edit would."""
    OUT_, EVID_, DOCS_ = out, out / "evidence", out / "documents"
    if OUT_.exists():
        shutil.rmtree(OUT_)
    EVID_.mkdir(parents=True), DOCS_.mkdir(parents=True)
    OUT_DIR[0] = OUT_
    rng = np.random.default_rng(3)
    ist = timedelta(hours=5, minutes=30)
    w_red1 = (RED, T(20, 58, 5), T(20, 58, 20), True)
    w_blue = (BLUE, T(20, 58, 25), T(20, 58, 38), False)
    w_red2 = (RED, T(20, 58, 32), T(20, 58, 46), True)
    w_red3 = (RED, T(20, 58, 47), T(20, 58, 53), True)

    print("CAM1 (ATM, correct clock, with microphone) ...")
    s1 = T(20, 58, 0)
    cam1 = EVID_ / "CAM1_ATM_20261120.dav"
    # CAM1 also has a microphone and also hears the horn.  With only one path to the
    # network reference (as there would be if only CAM2 had audio), an edit shifts
    # every clock together and no anchor disagrees: the error hides perfectly.
    render(cam1, seed=3, label="CAM1", start=s1, seconds=50, clock_offset=0, walkers=[w_red1, w_blue],
           creation_utc=utc(s1 - ist), audio=horn(50 * SR, (HORN - s1).total_seconds(), rng),
           comment="ATM kiosk camera with audio", dav=True)

    print("CAM2 (shop DVR, 47 min 03 s slow, with microphone) ...")
    s2, off2 = T(20, 58, 10), -2823
    cam2 = EVID_ / "CAM2_Shop_DVR_20261120.mp4"
    render(cam2, seed=17, label="CAM2", start=s2, seconds=40, clock_offset=off2, walkers=[w_red2],
           creation_utc=utc(s2 + timedelta(seconds=off2) - ist), audio=horn(40 * SR, (HORN - s2).total_seconds(), rng),
           comment="Shop DVR with audio", cut=cam2_cut)

    print("CAM3 (street camera, shows UTC, 12 s slow, with microphone) ...")
    s3, off3 = T(20, 58, 15), -19800 - 12
    cam3 = EVID_ / "CAM3_Street_20261120.dav"
    # A third microphone.  With three of them, dropping any one device still leaves
    # the clocks over-determined, which is what lets the solve say WHICH recording
    # disagrees instead of only that something does.
    render(cam3, seed=41, label="CAM3", start=s3, seconds=40, clock_offset=off3, walkers=[w_red3],
           creation_utc=utc(s3 + timedelta(seconds=off3)), audio=horn(40 * SR, (HORN - s3).total_seconds(), rng),
           comment="Street camera with audio", dav=True)

    print("Witness phone video (network time, speech + horn) ...")
    sp = T(20, 58, 30)
    n = 25 * SR
    aud = horn(n, (HORN - sp).total_seconds(), rng) + tts(
        "It is around eight fifty eight. A man in a red shirt just ran out of the shop with a bag.", n, 0.5)
    phone = EVID_ / "VID_20261120_205830.mp4"
    render(phone, seed=59, label="PHONE", start=sp, seconds=25, clock_offset=None, walkers=[w_red3],
           creation_utc=utc(sp - ist), audio=aud, comment="Generic Android SM-X21")

    print("Tower dump ...")
    r = random.Random(9)
    towers = [("404-45-1102-3301", "Market Rd (fictional)", "12.9701", "77.5950"),
              ("404-45-1102-3302", "Bus stand (fictional)", "12.9688", "77.5971")]
    rows = []
    others = [f"90000{k:05d}" for k in r.sample(range(10000, 99999), 16)]
    for _ in range(40):
        a, b = r.sample(others, 2)
        t = T(20, 30, 0) + timedelta(seconds=r.randint(0, 3600))
        rows.append([a, b, t.strftime("%Y-%m-%d %H:%M:%S"), r.randint(5, 200), "MO", f"35{r.randint(10**12, 10**13 - 1)}", *r.choice(towers)])
    rows.append(["9000044444", "9000055555", T(20, 58, 47).strftime("%Y-%m-%d %H:%M:%S"), 22, "MO", "356677001122334", *towers[0]])
    rows.append(["9000044444", "9000055555", T(20, 49, 10).strftime("%Y-%m-%d %H:%M:%S"), 40, "MO", "356677001122334", *towers[1]])
    rows.sort(key=lambda x: x[2])
    with open(DOCS_ / "tower_dump_20261120.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Calling number", "Called number", "Call start (IST)", "Duration (s)", "Call type", "IMEI",
                    "Cell ID", "Tower address", "Lat", "Lon"])
        w.writerows(rows)

    H = {p.name: hashes(p) for p in [cam1, cam2, cam3, phone]}
    with open(DOCS_ / "FSL_hash_report.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Exhibit", "File name", "Algorithm", "Hash value", "Examiner", "Date"])
        for ex, p in [("C1", cam1), ("C2", cam2), ("C3", cam3), ("P1", phone)]:
            w.writerow([ex, p.name, "SHA-256", H[p.name]["sha256"], "S. Rao (fictional)", "21-11-2026"])
    wb = Workbook()
    ws = wb.active
    ws.append(["Sr", "Exhibit", "File name", "Device", "Device serial", "Channel", "Capture start (IST)", "Seized by"])
    ws.append([1, "C1", cam1.name, "ATM camera", "ATM-CAM-0091", "01", "2026-11-20 20:58:00", "SI A. Khan (fictional)"])
    ws.append([2, "C2", cam2.name, "DVR", "DVR-SH-4410", "01", (s2 + timedelta(seconds=off2)).strftime("%Y-%m-%d %H:%M:%S"), "SI A. Khan (fictional)"])
    ws.append([3, "C3", cam3.name, "Street camera", "ST-CAM-7730", "01", (s3 + timedelta(seconds=off3) + ist).strftime("%Y-%m-%d %H:%M:%S"), "SI A. Khan (fictional)"])
    ws.append([4, "P1", phone.name, "Generic Android SM-X21", "IMEI 35-112233-445566-7", "", "2026-11-20 20:58:30", "SI A. Khan (fictional)"])
    wb.save(DOCS_ / "seizure_inventory.xlsx")
    (OUT_ / "GROUND_TRUTH.md").write_text(__doc__, encoding="utf-8")
    print("Done:", OUT_)


if __name__ == "__main__":
    main()
