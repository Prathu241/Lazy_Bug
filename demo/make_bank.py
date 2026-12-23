"""Synthetic bank statement for the bank-analysis demo. All names, accounts and numbers are fictional.

Writes demo/case_bank/statement_SB_XXXX4521.xlsx laid out like a real bank export
(bank name, account details and blank lines above the column headers), with planted leads:
  - one row removed after export, so the balance does not carry forward
  - three cash deposits just under Rs 50,000 on consecutive days (possible structuring)
  - Rs 1,80,000 received by NEFT and sent out again by UPI within a day (pass-through)
  - a UPI id that is a mobile number also present in the demo call records
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

import openpyxl

OUT = Path(__file__).parent / "case_bank"
r = random.Random(7)


def main():
    OUT.mkdir(exist_ok=True)
    t = datetime(2026, 10, 1, 10, 0)
    bal = 42350.75
    rows = []

    def add(narr, dr=0.0, cr=0.0, ref=""):
        nonlocal bal
        bal = round(bal + cr - dr, 2)
        rows.append([t.strftime("%d/%m/%Y"), narr, ref, t.strftime("%d/%m/%Y"), dr or "", cr or "", bal])

    shops = ["UPI/DR/{n}/KIRANA STORE/YESB/kirana.store@ybl", "UPI/DR/{n}/CITY MEDICALS/HDFC/citymed@okhdfc",
             "POS 4521XXXX FUEL STATION", "UPI/DR/{n}/TEA STALL/PYTM/teastall@paytm"]
    for day in range(60):
        t = datetime(2026, 10, 1, 9) + timedelta(days=day)
        if day in (0, 30):
            add("NEFT/N{0}/EXAMPLE TRADERS PVT LTD/SALARY".format(r.randint(10**8, 10**9)), cr=38500, ref="SAL")
        for _ in range(r.randint(0, 2)):
            t += timedelta(hours=r.randint(1, 4))
            add(r.choice(shops).format(n=r.randint(10**11, 10**12)), dr=round(r.uniform(80, 1800), 2))
        if day == 12:
            t += timedelta(hours=1)
            add("ATM WDL/EXAMPLE NAGAR ATM", dr=10000)
        if day in (20, 21, 22):  # structuring
            t += timedelta(hours=2)
            add("BY CASH DEPOSIT/BRANCH EXAMPLE NAGAR", cr=[49000, 48500, 49500][day - 20])
        if day == 25:  # pass-through
            t += timedelta(hours=1)
            add("NEFT/N7781234567/R K ENTERPRISES/INV 2231", cr=180000, ref="N7781234567")
            t += timedelta(hours=5)
            add("UPI/DR/612345678901/S KUMAR/SBIN/9000055555@ybl", dr=95000)
            t += timedelta(hours=6)
            add("UPI/DR/612345678955/S KUMAR/SBIN/9000055555@ybl", dr=84000)
        if day == 40:
            t += timedelta(hours=3)
            add("IMPS/P2A/613300112233/A SHARMA/9000044444", cr=12000)
    # remove one row after the balances were computed: the next balance no longer carries forward
    del rows[len(rows) // 2 + 5]

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Statement"
    ws.append(["EXAMPLE BANK LTD (fictional)"])
    ws.append([])
    ws.append(["Account Name :", "MR SAMPLE ACCOUNT HOLDER"])
    ws.append(["Account No :", "XXXXXXXX4521", "", "Branch :", "EXAMPLE NAGAR"])
    ws.append(["Statement From :", "01/10/2026", "To :", "29/11/2026"])
    ws.append([])
    ws.append(["Txn Date", "Narration", "Chq./Ref.No.", "Value Dt", "Withdrawal Amt.", "Deposit Amt.", "Closing Balance"])
    for row in rows:
        ws.append(row)
    ws.append([])
    ws.append(["** This is a computer generated statement **"])
    p = OUT / "statement_SB_XXXX4521.xlsx"
    wb.save(p)
    print("wrote", p, len(rows), "rows")


if __name__ == "__main__":
    main()
