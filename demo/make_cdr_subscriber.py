"""Synthetic subscriber CDR in the layout operators send (title rows above the headers, Date and Time
in separate columns, First/Last CGI with Lat/Long). All numbers, IMEIs and places are fictional.

Writes demo/case_bank/CDR_9000012345.xlsx with planted leads:
  - handset and SIM change on 2026-10-18 (rule P1), two regular contacts stop and new ones start (P3)
  - 9000077777: many calls after midnight in one night, never again (P4, P5)
  - 9000055555 also appears in the bank statement as a UPI id (B5)
  - a 9-day stay about 800 km from the usual area (P6)
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

import openpyxl

OUT = Path(__file__).parent / "case_bank"
r = random.Random(11)
TARGET = "9000012345"
HOME = [("25.8521/84.3770", "405-54-30849-235371265"), ("25.8504/84.3807", "405-54-30849-232784898")]
AWAY = [("28.4060/77.0483", "404-10-2352-234104630")]
OLD = ("356000000000011", "405540000000011")
NEW = ("862000000000022", "405540000000022")


def main():
    OUT.mkdir(exist_ok=True)
    regular = [f"90000{n:05d}" for n in (11111, 22222, 33333, 44444, 66666)]
    before_only, after_only = ["9000088888", "9000099999"], ["9000013579", "9000024680"]
    rows = []

    def call(t, b, typ="OUT", dur=None, away=False):
        dev = OLD if t < datetime(2026, 10, 18, 9) else NEW
        ll, cgi = r.choice(AWAY if away else HOME)
        rows.append([TARGET, typ, "Pre", b, "4108", "AIR-UE", t.strftime("%d/%m/%Y"), t.strftime("%H:%M:%S"),
                     dur if dur is not None else r.randint(8, 400), ll, cgi, ll, cgi, "-", "SMS" if typ.startswith("SM") else "Voice",
                     dev[0], dev[1], "-", "AIR DL" if away else "AIR UPE", "9935152202"])

    for day in range(75):
        d0 = datetime(2026, 9, 15) + timedelta(days=day)
        away = 40 <= day <= 48
        for _ in range(r.randint(4, 9)):
            t = d0 + timedelta(hours=r.randint(8, 21), minutes=r.randint(0, 59), seconds=r.randint(0, 59))
            pool = regular + (before_only if d0 < datetime(2026, 10, 18) else after_only)
            call(t, r.choice(pool), r.choice(["OUT", "OUT", "IN"]), away=away)
        if day % 3 == 0:
            call(d0 + timedelta(hours=10, minutes=r.randint(0, 59)), "AD-EXBANK", "SMT", 0, away)
        if day == 30:
            call(d0 + timedelta(hours=11), "9000055555", "OUT", 95, away)
            call(d0 + timedelta(hours=15), "9000055555", "IN", 40, away)
        if day == 55:  # one night of many short calls to a number never seen again
            for k in range(14):
                call(d0 + timedelta(hours=1, minutes=3 * k), "9000077777", "OUT", r.randint(10, 60))
    rows.sort(key=lambda x: datetime.strptime(x[6] + " " + x[7], "%d/%m/%Y %H:%M:%S"))

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "OriginalSheet"
    ws.append(["EXAMPLE TELECOM LIMITED (fictional)"])
    ws.append([])
    ws.append(["PAN India"])
    ws.append([])
    ws.append([f"Call Details of Mobile No {TARGET} from 15-Sep-2026 to 28-Nov-2026"])
    ws.append([])
    ws.append(["Target No", "Call Type", "TOC", "B Party No", "LRN No", "LRN TSP-LSA", "Date", "Time", "Durs",
               "First CGI Lat/Long", "First CGI", "Last CGI Lat/Long", "Last CGI", "SMSC No", "Service Type", "IMEI",
               "IMSI", "Call Fow No", "Roam Nw", "SW  MSC ID"])
    for row in rows:
        ws.append(row)
    p = OUT / f"CDR_{TARGET}.xlsx"
    wb.save(p)
    print("wrote", p, len(rows), "records")


if __name__ == "__main__":
    main()
