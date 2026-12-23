"""Bank statement analysis (Excel / CSV export from the bank).

Deterministic checks only, no AI guessing. Every item points back to its statement row.
  - balance continuity: previous balance + credit - debit must equal the printed balance.
    A break means a row was removed, inserted or edited, or the export is incomplete.
  - date order and duplicate rows
  - money in / out, by month; largest transactions
  - counterparties read from UPI / IMPS / NEFT / RTGS narrations, ranked by amount
  - cash deposits and withdrawals; cash deposits just under the Rs 50,000 PAN limit (possible structuring)
  - pass-through: money that comes in and leaves again (about the same amount) within 48 hours
  - phone numbers in narrations (UPI ids are often mobile numbers), for linking with the CDR
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

DATE_FMTS = ("%d/%m/%Y", "%d-%m-%Y", "%d/%m/%y", "%d-%m-%y", "%Y-%m-%d", "%d-%b-%Y", "%d %b %Y", "%d-%b-%y",
             "%d %b %y", "%d.%m.%Y", "%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%d-%m-%Y %H:%M:%S", "%d/%m/%Y %H:%M")


def _date(s):
    s = (s or "").strip()
    for f in DATE_FMTS:
        try:
            return datetime.strptime(s, f)
        except ValueError:
            pass
    return None


def _amt(s) -> float | None:
    s = str(s or "").strip()
    if not s or s in ("-", "--", "NA"):
        return None
    neg = s.startswith("(") or s.startswith("-")
    s = re.sub(r"(?i)(cr|dr)\.?$", "", s)
    s = re.sub(r"[^\d.]", "", s)
    if not s or s == ".":
        return None
    try:
        v = float(s)
    except ValueError:
        return None
    return -v if neg else v


def _signed_balance(s):
    v = _amt(s)
    if v is not None and re.search(r"(?i)dr\.?\s*$", str(s or "")):
        v = -abs(v)
    return v


CHANNELS = [("UPI", r"\bUPI\b"), ("IMPS", r"\bIMPS\b"), ("NEFT", r"\bNEFT\b"), ("RTGS", r"\bRTGS\b"),
            ("ATM", r"\bATM\b|\bATW\b|\bNWD\b|\bEAW\b"), ("CASH", r"\bCASH\b|\bCSH\b|\bBY CASH\b|\bSELF\b"),
            ("CHEQUE", r"\bCHQ\b|\bCHEQUE\b|\bCLG\b|\bCLEARING\b"), ("CARD", r"\bPOS\b|\bECOM\b|\bCARD\b"),
            ("INTEREST/CHARGES", r"\bINT\b|\bINTEREST\b|\bCHRG|\bCHARGE|\bGST\b|\bSMS\b")]
PHONE = re.compile(r"(?<![\dA-Za-z])(?:\+91[- ]?|91[- ])?([6-9]\d{9})(?![\d])")


def channel(narr: str) -> str:
    u = (narr or "").upper()
    for name, pat in CHANNELS:
        if re.search(pat, u):
            return name
    return "OTHER"


def counterparty(narr: str) -> str:
    """Best-effort name of the other party from common narration layouts. Shown as 'as written'."""
    u = " ".join((narr or "").upper().split())
    parts = [p.strip() for p in re.split(r"[/|\\]", u) if p.strip()]
    if parts and parts[0] in ("UPI", "IMPS", "NEFT", "RTGS", "MMT") or (parts and re.match(r"^(UPI|IMPS|NEFT|RTGS)", parts[0])):
        # UPI/DR/412345678901/RAHUL K/SBIN/rahul@okaxis  or  NEFT/N123/RAHUL KUMAR/HDFC
        cand = [p for p in parts[1:] if re.search(r"[A-Z]{3,}", p) and not re.fullmatch(r"(CR|DR|P2A|P2M|P2P|UPI|IMPS|NEFT|RTGS|MOB|PAYMENT|[A-Z]{4}0?\w{0,7})", p)
                and not re.search(r"\d{6,}", p)]
        vpa = next((p for p in parts if "@" in p), None)
        if cand:
            return cand[0][:40] + (f" ({vpa.lower()})" if vpa else "")
        if vpa:
            return vpa.lower()
    if re.search(r"\b(ATM|ATW|NWD|EAW|CASH|SELF)\b", u):
        return "CASH / SELF"
    u = re.sub(r"\d{6,}", "", u)
    return (re.sub(r"\s+", " ", re.sub(r"[^A-Z ]", " ", u)).strip()[:40]) or "(not stated)"


def analyse(rows: list[dict], cdr_numbers: set[str] | None = None) -> dict:
    tx = []
    for r in rows:
        d = r["data"]
        t = _date(d.get("date"))
        if not t:
            continue
        dr, cr = _amt(d.get("debit")), _amt(d.get("credit"))
        if dr is None and cr is None and d.get("amount"):
            a = _amt(d.get("amount"))
            side = (d.get("drcr") or "").strip().upper()
            if a is not None:
                if side.startswith("D") or a < 0:
                    dr = abs(a)
                elif side.startswith("C"):
                    cr = abs(a)
        dr, cr = abs(dr or 0.0), abs(cr or 0.0)
        narr = d.get("narration") or ""
        tx.append({"t": t, "date": t.strftime("%Y-%m-%d"), "debit": dr, "credit": cr, "balance": _signed_balance(d.get("balance")),
                   "narration": narr, "ref": d.get("ref"), "channel": channel(narr), "party": counterparty(narr),
                   "row": r["sources"].get("date", {}).get("row"), "record_id": r.get("id")})
    if not tx:
        return {"rows": 0}

    # statements are exported newest-first by some banks: put them in time order, keeping same-day order stable
    if len(tx) > 1 and tx[0]["t"] > tx[-1]["t"]:
        tx.reverse()

    # 1. balance continuity (the strongest tamper check a statement allows)
    breaks, checked = [], 0
    for p, c in zip(tx, tx[1:]):
        if p["balance"] is None or c["balance"] is None:
            continue
        checked += 1
        exp = round(p["balance"] + c["credit"] - c["debit"], 2)
        if abs(exp - c["balance"]) > 0.01:
            breaks.append({"row": c["row"], "prev_row": p["row"], "date": c["date"], "expected": exp, "printed": c["balance"],
                           "difference": round(c["balance"] - exp, 2), "narration": c["narration"][:80]})
    # 2. order and duplicates
    order = [{"row": c["row"], "date": c["date"], "after": p["date"]} for p, c in zip(tx, tx[1:]) if c["t"] < p["t"]]
    seen, dups = {}, []
    for x in tx:
        k = (x["date"], x["debit"], x["credit"], x["narration"].strip().upper(), x["balance"])
        if k in seen:
            dups.append({"row": x["row"], "same_as_row": seen[k], "date": x["date"], "amount": x["debit"] or x["credit"]})
        else:
            seen[k] = x["row"]

    tin, tout = sum(x["credit"] for x in tx), sum(x["debit"] for x in tx)
    months = defaultdict(lambda: {"in": 0.0, "out": 0.0, "count": 0})
    for x in tx:
        m = months[x["t"].strftime("%Y-%m")]
        m["in"] += x["credit"]
        m["out"] += x["debit"]
        m["count"] += 1
    by_channel = defaultdict(lambda: {"in": 0.0, "out": 0.0, "count": 0})
    for x in tx:
        b = by_channel[x["channel"]]
        b["in"] += x["credit"]
        b["out"] += x["debit"]
        b["count"] += 1

    parties = defaultdict(lambda: {"in": 0.0, "out": 0.0, "count": 0, "first": None, "last": None, "rows": []})
    for x in tx:
        if x["party"] in ("CASH / SELF", "(not stated)") or x["channel"] == "INTEREST/CHARGES":
            continue
        p = parties[x["party"]]
        p["in"] += x["credit"]
        p["out"] += x["debit"]
        p["count"] += 1
        p["first"] = p["first"] or x["date"]
        p["last"] = x["date"]
        if len(p["rows"]) < 5:
            p["rows"].append(x["row"])
    top_parties = sorted(({"party": k, **{f: round(v[f], 2) if isinstance(v[f], float) else v[f] for f in v}}
                          for k, v in parties.items()), key=lambda p: -(p["in"] + p["out"]))[:12]

    def item(x):
        return {"row": x["row"], "date": x["date"], "debit": x["debit"], "credit": x["credit"], "channel": x["channel"],
                "party": x["party"], "narration": x["narration"][:90]}

    large = sorted(tx, key=lambda x: -(x["debit"] + x["credit"]))[:10]
    cash = [x for x in tx if x["channel"] in ("CASH", "ATM")]
    near_limit = [x for x in cash if 45000 <= x["credit"] < 50000]
    # pass-through: a credit followed within 48 h by debits of 90-110 % of it
    passthru = []
    for i, x in enumerate(tx):
        if x["credit"] < 10000:
            continue
        out, j = 0.0, i + 1
        while j < len(tx) and tx[j]["t"] - x["t"] <= timedelta(hours=48):
            out += tx[j]["debit"]
            if 0.9 * x["credit"] <= out <= 1.1 * x["credit"]:
                passthru.append({"row": x["row"], "date": x["date"], "in": x["credit"], "out": round(out, 2),
                                 "out_by_row": tx[j]["row"], "out_date": tx[j]["date"], "from": x["party"]})
                break
            j += 1
    round_amts = [x for x in tx if (x["debit"] or x["credit"]) >= 10000 and (x["debit"] or x["credit"]) % 1000 == 0]

    phones = defaultdict(list)
    for x in tx:
        for ph in PHONE.findall(x["narration"]):
            phones[ph].append(x["row"])
    cdr_numbers = cdr_numbers or set()
    phone_list = [{"number": k, "rows": v[:6], "count": len(v), "in_cdr": k in cdr_numbers}
                  for k, v in sorted(phones.items(), key=lambda kv: -len(kv[1]))][:15]

    flags = []
    if breaks:
        flags.append(f"Balance does not carry forward at {len(breaks)} row(s): rows may be missing, added or edited.")
    if order:
        flags.append(f"{len(order)} row(s) out of date order.")
    if dups:
        flags.append(f"{len(dups)} exact duplicate row(s).")
    if len(near_limit) >= 2:
        flags.append(f"{len(near_limit)} cash deposits between Rs 45,000 and Rs 49,999 (just under the PAN limit).")
    if passthru:
        flags.append(f"{len(passthru)} credit(s) of Rs 10,000+ moved out again within 48 hours.")
    linked = [p for p in phone_list if p["in_cdr"]]
    if linked:
        flags.append(f"{len(linked)} phone number(s) in narrations also appear in the call records.")

    r2 = lambda v: round(v, 2)
    return {
        "rows": len(tx), "period": [tx[0]["date"], tx[-1]["date"]], "money_in": r2(tin), "money_out": r2(tout),
        "opening_balance": (tx[0]["balance"] - tx[0]["credit"] + tx[0]["debit"]) if tx[0]["balance"] is not None else None,
        "closing_balance": tx[-1]["balance"],
        "balance_check": {"checked": checked, "breaks": breaks[:30], "ok": checked > 0 and not breaks},
        "order_problems": order[:20], "duplicates": dups[:20], "flags": flags,
        "months": [{"month": k, "in": r2(v["in"]), "out": r2(v["out"]), "count": v["count"]} for k, v in sorted(months.items())],
        "channels": [{"channel": k, "in": r2(v["in"]), "out": r2(v["out"]), "count": v["count"]}
                     for k, v in sorted(by_channel.items(), key=lambda kv: -(kv[1]["in"] + kv[1]["out"]))],
        "top_parties": top_parties, "largest": [item(x) for x in large],
        "cash": {"deposits": r2(sum(x["credit"] for x in cash)), "withdrawals": r2(sum(x["debit"] for x in cash)),
                 "count": len(cash), "near_pan_limit": [item(x) for x in near_limit][:15]},
        "pass_through": passthru[:15], "round_amounts": len(round_amts), "phones": phone_list,
    }
