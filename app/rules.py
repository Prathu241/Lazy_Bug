"""Reconciliation engine: deterministic, versioned rules.

AI outputs (OCR values, clock readings, fingerprints) are inputs here, but only these rules
decide whether a link is Verified (tier 1) or Documented (tier 2). Fingerprint matches are
only ever Suggested (tier 3) and wait for a human.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta

from . import explain, media
from .extract import norm, parse_date

RULESET_VERSION = "2026.12-mvp1"
ALGOS = ("md5", "sha1", "sha256")
HLEN = {"md5": 32, "sha1": 40, "sha256": 64}
SEV_ORDER = {"Critical": 0, "Major": 1, "Minor": 2}
SEVERITY = {"H1": "Critical", "H2": "Critical", "H4": "Critical", "C0": "Critical", "D1": "Critical", "T3": "Critical",
            "H3": "Major", "I1": "Major", "I2": "Major", "T1": "Major", "T2": "Major", "C1": "Major", "C2": "Major",
            "C3": "Major", "Z1": "Major", "Z2": "Minor", "Z3": "Minor", "K1": "Major",
            "B1": "Major", "B2": "Minor", "B3": "Minor", "B4": "Minor", "B5": "Minor", "P1": "Minor",
            "P2": "Major", "P3": "Minor", "P4": "Minor", "P5": "Minor", "P6": "Minor", "P7": "Minor"}
SUGGEST_AT = 0.85
FIELD_HI = {"exhibit": "प्रदर्श", "file_name": "फ़ाइल का नाम", "device": "उपकरण", "serial_a": "उपकरण क्रमांक",
            "extraction_date": "निष्कर्षण तिथि", "party": "व्यक्ति का नाम", "algo": "हैश एल्गोरिथम",
            "hash": "हैश मान", "serial_b": "उपकरण क्रमांक", "expert": "विशेषज्ञ का नाम", "designation": "पदनाम"}
FIELD_EN = {"exhibit": "exhibit", "file_name": "file name", "device": "device make/model", "serial_a": "device serial",
            "extraction_date": "date of extraction", "party": "name of person", "algo": "hash algorithm",
            "hash": "hash value", "serial_b": "device serial", "expert": "name of expert", "designation": "designation"}
DERIVED_HINT = re.compile(r"playable|convert|export|transcod|copy", re.I)


def _id():
    return uuid.uuid4().hex[:12]


def fmt_drift(sec: float) -> str:
    s = abs(int(round(sec)))
    h, m, x = s // 3600, s % 3600 // 60, s % 60
    return " ".join(p for p in [f"{h} h" if h else "", f"{m} min" if m else "", f"{x} s" if x and not h else ""] if p) or "0 s"


class Engine:
    def __init__(self, case_id: str, files: list[dict], docs: list[dict], records: list[dict]):
        self.case_id = case_id
        self.files = files
        self.docs = {d["id"]: d for d in docs}
        self.records = records
        self.links: list[dict] = []
        self.findings: list[dict] = []
        self.by_name = {norm(f["name"]): f for f in files}
        self.index: dict[tuple, list[dict]] = {}
        for f in files:
            for a in ALGOS:
                self.index.setdefault((a, f[a]), []).append(f)
        self.media_files = [f for f in files if f["kind"] == "media"]
        self.fp_cache: dict[tuple, float] = {}

    # ---------------------------------------------------------------- helpers
    def file(self, name):
        return self.by_name.get(norm(name or "")) if name else None

    def ref_file(self, f, field=None, value=None, note=None):
        return {"type": "file", "file_id": f["id"], "label": f["name"], "field": field, "value": value, "note": note}

    def ref_rec(self, rec, field, label=None):
        s = rec["sources"].get(field) or {}
        doc = self.docs.get(rec["doc_id"], {})
        return {"type": "doc", "doc_id": rec["doc_id"], "label": label or doc.get("name"), "field": field,
                "value": rec["data"].get(field), "page": s.get("page"), "bbox": s.get("bbox"), "row": s.get("row"),
                "col": s.get("col"), "conf": s.get("conf"), "method": s.get("method", doc.get("method"))}

    def link(self, a_type, a_id, b_type, b_id, tier, rule, status, score=None, **detail):
        self.links.append({"id": _id(), "case_id": self.case_id, "a_type": a_type, "a_id": a_id, "b_type": b_type,
                           "b_id": b_id, "tier": tier, "rule": rule, "score": score, "status": status, "detail": detail})

    def find(self, rule, values, refs, exhibit=None, file_id=None):
        text = explain.render(rule, values)
        self.findings.append({"id": _id(), "case_id": self.case_id, "rule": rule, "severity": SEVERITY[rule],
                              "status": "open", "note": None,
                              "data": {**text, "values": values, "refs": refs, "exhibit": exhibit, "file_id": file_id,
                                       "ruleset": RULESET_VERSION}})

    def sim(self, a, b):
        k = tuple(sorted([a["id"], b["id"]]))
        if k not in self.fp_cache:
            self.fp_cache[k] = media.similarity((a.get("media") or {}).get("fingerprint", []),
                                                (b.get("media") or {}).get("fingerprint", []))
        return self.fp_cache[k]

    def recs(self, kind):
        return [r for r in self.records if r["kind"] == kind]

    # ------------------------------------------------------------------ rules
    def custody(self):
        """K1: impossible order in the chain of custody (a later step dated before an earlier one)."""
        from . import timeline
        d1 = {fd["data"].get("file_id") for fd in self.findings if fd["rule"] == "D1"}
        recs = {r["id"]: r for r in self.records}
        for tl in timeline.build(self.files, self.records, self.links):
            f = next(x for x in self.files if x["id"] == tl["file_id"])
            seen = set()
            for v in tl["violations"]:
                # certificate-before-extraction is already reported by D1
                if f["id"] in d1 and "certified" in (v["later"], v["earlier"]):
                    continue
                key = (v["later"], v["earlier"])
                if key in seen:
                    continue
                seen.add(key)
                refs = []
                for rk in ("ref_later", "ref_earlier"):
                    r = v.get(rk)
                    if r and r.get("record_id") in recs:
                        refs.append(self.ref_rec(recs[r["record_id"]], r["field"]))
                refs.append(self.ref_file(f))
                self.find("K1", {"file": f["name"], "text": v["text"], "later": v["source_later"],
                                 "earlier": v["source_earlier"]}, refs, exhibit=f.get("exhibit"), file_id=f["id"])

    def run(self):
        self.hash_report()
        self.inventory()
        self.lineage()
        self.certificates()
        self.clocks()
        self.custody()
        self.bank()
        self.findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["rule"]))
        return self.links, self.findings, self.exhibits()

    def bank(self):
        """B1-B5: bank statement checks. B1 is arithmetic (balance must carry forward); B2 is order and
        duplicates; B3-B5 are investigative leads, never conclusions."""
        from . import bank, cdr
        rows = self.recs("bank_row")
        if not rows:
            return
        nums = {cdr.digits(r["data"].get(k))[-10:] for r in self.recs("cdr_row") for k in ("a_party", "b_party")} - {""}
        for did in dict.fromkeys(r["doc_id"] for r in rows):
            mine = [r for r in rows if r["doc_id"] == did]
            byrow = {r["sources"].get("date", {}).get("row"): r for r in mine}
            name = self.docs.get(did, {}).get("name", "bank statement")
            a = bank.analyse(mine, nums)
            if not a.get("rows"):
                continue

            def refs(*pairs):
                out = []
                for row, field in pairs:
                    rec = byrow.get(row)
                    if rec and rec["data"].get(field) is not None:
                        out.append(self.ref_rec(rec, field, f"{name} · row {row}"))
                return out

            for b in a["balance_check"]["breaks"]:
                self.find("B1", {"doc": name, "row": b["row"], "prev_row": b["prev_row"], "date": b["date"],
                                 "expected": b["expected"], "printed": b["printed"], "difference": b["difference"]},
                          refs((b["prev_row"], "balance"), (b["row"], "balance"), (b["row"], "debit"), (b["row"], "credit")))
            if a["order_problems"] or a["duplicates"]:
                self.find("B2", {"doc": name, "order": len(a["order_problems"]), "dups": len(a["duplicates"]),
                                 "rows": [x["row"] for x in a["order_problems"]][:5] + [x["row"] for x in a["duplicates"]][:5]},
                          refs(*[(x["row"], "date") for x in (a["order_problems"] + a["duplicates"])[:6]]))
            near = a["cash"]["near_pan_limit"]
            if len(near) >= 2:
                self.find("B3", {"doc": name, "count": len(near), "total": sum(x["credit"] for x in near),
                                 "dates": ", ".join(x["date"] for x in near[:6])},
                          refs(*[(x["row"], "credit") for x in near[:6]]))
            for p in a["pass_through"][:5]:
                self.find("B4", {"doc": name, "date": p["date"], "amount": p["in"], "out": p["out"], "from": p["from"],
                                 "out_date": p["out_date"], "row": p["row"], "out_row": p["out_by_row"]},
                          refs((p["row"], "credit"), (p["row"], "narration"), (p["out_by_row"], "debit"), (p["out_by_row"], "narration")))
            for ph in [x for x in a["phones"] if x["in_cdr"]][:5]:
                self.find("B5", {"doc": name, "number": ph["number"], "count": ph["count"], "rows": ph["rows"]},
                          refs(*[(r, "narration") for r in ph["rows"][:4]]))

    def hash_report(self):
        for r in self.recs("hash_row"):
            d = r["data"]
            f = self.file(d["file_name"])
            if not f or not d.get("hash"):
                continue
            algo = d.get("algo")
            if algo in ALGOS and f[algo] == d["hash"]:
                self.link("record", r["id"], "file", f["id"], 1, "HR-MATCH", "verified", algo=algo)
            else:
                self.find("H4", {"file": f["name"], "algo": algo, "hash": d["hash"], "expected": f.get(algo or "sha256")},
                          [self.ref_rec(r, "hash", "Hash report"), self.ref_file(f, algo or "sha256", f.get(algo or "sha256"))],
                          exhibit=d.get("exhibit"), file_id=f["id"])

    def inventory(self):
        rows = self.recs("inventory_row")
        listed = {norm(r["data"]["file_name"]) for r in rows if r["data"].get("file_name")}
        present = len(self.media_files)
        for r in rows:
            d = r["data"]
            f = self.file(d["file_name"])
            if not f:
                self.find("I1", {"file": d["file_name"], "row": r["sources"]["file_name"]["row"],
                                 "listed": len(listed), "present": present},
                          [self.ref_rec(r, "file_name", "Seizure inventory")], exhibit=d.get("exhibit"))
                continue
            self.link("record", r["id"], "file", f["id"], 2, "INV-NAME", "documented")
            # timezone checks
            inv_t = parse_date(d.get("capture_time"))
            meta_ist = media.creation_ist(f.get("media"))
            if inv_t and d.get("capture_tz_label") is None:
                self.find("Z3", {"file": f["name"], "inv": d["capture_time"]}, [self.ref_rec(r, "capture_time", "Seizure inventory")],
                          exhibit=d.get("exhibit"), file_id=f["id"])
            elif inv_t and meta_ist and d.get("capture_tz_label") == "IST":
                diff = (inv_t - meta_ist).total_seconds()
                if abs(diff + 19800) <= 60:
                    utc = meta_ist - timedelta(hours=5, minutes=30)
                    self.find("Z2", {"file": f["name"], "row": r["sources"]["capture_time"]["row"], "inv": d["capture_time"],
                                     "meta_utc": utc.strftime("%Y-%m-%d %H:%M:%S"), "meta_ist": meta_ist.strftime("%Y-%m-%d %H:%M:%S")},
                              [self.ref_rec(r, "capture_time", "Seizure inventory"),
                               self.ref_file(f, "creation_time (metadata)", f["media"].get("creation_time"))],
                              exhibit=d.get("exhibit"), file_id=f["id"])
        for f in self.media_files:
            if norm(f["name"]) not in listed:
                self.find("I2", {"file": f["name"]}, [self.ref_file(f)], file_id=f["id"])

    def lineage(self):
        documented_out = set()
        for r in self.recs("transform_row"):
            d = r["data"]
            src, out = self.file(d["source_file"]), self.file(d["output_file"])
            if not (src and out):
                continue
            documented_out.add(out["id"])
            bad = False
            for f, key in [(src, "source_sha256"), (out, "output_sha256")]:
                if d.get(key) and d[key].lower() != f["sha256"]:
                    bad = True
                    self.find("T3", {"file": f["name"], "hash": d[key], "expected": f["sha256"]},
                              [self.ref_rec(r, key, "Transformation log"), self.ref_file(f, "sha256", f["sha256"])], file_id=f["id"])
            s = self.sim(src, out)
            out["role"], src["role"] = "derived", src.get("role") or "original"
            self.link("file", src["id"], "file", out["id"], 2, "TX-LOG", "documented" if not bad else "conflict",
                      score=s, record_id=r["id"], tool=d.get("tool"), params=d.get("params"))
            if s < 0.75:
                self.find("T2", {"file": out["name"], "source": src["name"], "score": s},
                          [self.ref_rec(r, "source_file", "Transformation log"), self.ref_file(src), self.ref_file(out)], file_id=out["id"])

        inv_derived = {norm(r["data"]["file_name"]) for r in self.recs("inventory_row")
                       if re.search(r"derived|copy", r["data"].get("device") or "", re.I)}
        for f in self.media_files:
            if f["id"] in documented_out:
                continue
            if norm(f["name"]) in inv_derived or DERIVED_HINT.search(f["name"]):
                f["role"] = "derived"
        originals = [f for f in self.media_files if f.get("role") != "derived"]
        for f in originals:
            f["role"] = f.get("role") or "original"
        for f in self.media_files:
            if f.get("role") != "derived" or f["id"] in documented_out:
                continue
            best, score = None, 0.0
            for o in originals:
                s = self.sim(o, f)
                if s > score:
                    best, score = o, s
            v = {"file": f["name"], "suggested": best["name"] if best and score >= SUGGEST_AT else None, "score": score}
            refs = [self.ref_file(f, "role", "derived copy")]
            if v["suggested"]:
                self.link("file", best["id"], "file", f["id"], 3, "FP-SIM", "suggested", score=score,
                          method="perceptual frame hash, 1 fps")
                refs.append(self.ref_file(best, "content similarity", f"{round(score * 100)}%", note="AI suggestion"))
            self.find("T1", v, refs, file_id=f["id"])

    def original_of(self, f):
        for l in self.links:
            if l["b_id"] == f["id"] and l["a_type"] == "file" and l["tier"] in (2, 3):
                return next((x for x in self.files if x["id"] == l["a_id"]), None)
        return None

    def inv_row_for(self, f):
        for r in self.recs("inventory_row"):
            if self.file(r["data"]["file_name"]) is f:
                return r
        return None

    def certificates(self):
        for r in self.recs("certificate"):
            d = r["data"]
            ex = d.get("exhibit") or "?"
            f = self.file(d.get("file_name"))
            if not f:
                # Only raise C0 when the certificate actually names a file.  With no file name
                # there is nothing missing from the package - the certificate itself is
                # incomplete - and firing here produced a Critical finding reading "names a
                # file that is not in the package: None", which sends a reviewer hunting for a
                # file that was never named.  An unnamed file is a Part B gap, and C2 reports it.
                if d.get("file_name"):
                    self.find("C0", {"file": d["file_name"], "exhibit": ex},
                              [self.ref_rec(r, "file_name", "§63 certificate")], exhibit=ex)
                continue
            f["exhibit"] = ex
            self.link("record", r["id"], "file", f["id"], 2, "CERT-NAME", "documented")
            self.cert_hash(r, f, ex)
            # completeness
            for rule, fields in [("C1", ["exhibit", "file_name", "device", "serial_a", "extraction_date", "party"]),
                                 ("C2", ["algo", "hash", "serial_b", "expert", "designation"])]:
                missing = [k for k in fields if not d.get(k)]
                if missing:
                    hint = None
                    if "serial_b" in missing:
                        src = self.original_of(f) or f
                        ir = self.inv_row_for(src) or self.inv_row_for(f)
                        hint = (ir or {}).get("data", {}).get("device_serial") or d.get("serial_a")
                    self.find(rule, {"exhibit": ex, "missing": [FIELD_EN[k] for k in missing],
                                     "missing_hi": [FIELD_HI[k] for k in missing], "serial_hint": hint},
                              [self.ref_rec(r, k, f"§63 certificate, Part {'A' if rule == 'C1' else 'B'}") for k in missing]
                              + [self.ref_file(f)], exhibit=ex, file_id=f["id"])
            # device serial consistency
            src = self.original_of(f) or f
            ir = self.inv_row_for(src) or self.inv_row_for(f)
            inv_serial = (ir or {}).get("data", {}).get("device_serial")
            for k in ("serial_a", "serial_b"):
                if d.get(k) and inv_serial and norm(d[k]) != norm(inv_serial):
                    self.find("C3", {"exhibit": ex, "cert": d[k], "other": inv_serial},
                              [self.ref_rec(r, k, "§63 certificate"), self.ref_rec(ir, "device_serial", "Seizure inventory")],
                              exhibit=ex, file_id=f["id"])
                    break
            # dates
            cd, xd = parse_date(d.get("cert_date")), parse_date(d.get("extraction_date"))
            if cd and xd and cd < xd:
                self.find("D1", {"exhibit": ex, "cert_date": d["cert_date"], "extraction_date": d["extraction_date"]},
                          [self.ref_rec(r, "cert_date", "§63 certificate"), self.ref_rec(r, "extraction_date", "§63 certificate, Part A")],
                          exhibit=ex, file_id=f["id"])

    def cert_hash(self, r, f, ex):
        d = r["data"]
        value, algo = (d.get("hash") or "").lower(), d.get("algo")
        if not value:
            return
        matches = [(a, x) for a in ALGOS for x in self.index.get((a, value), [])]
        ocr_note = None
        if not matches:  # tolerate up to 2 OCR character errors, but say so
            for a in ALGOS:
                for x in self.files:
                    h = x[a]
                    if len(h) == len(value) and sum(c1 != c2 for c1, c2 in zip(h, value)) <= 2:
                        matches.append((a, x))
                        ocr_note = "near match: up to 2 characters differ (likely OCR); confirm on the original"
        refs = [self.ref_rec(r, "hash", "§63 certificate, Part B"), self.ref_rec(r, "algo", "§63 certificate, Part B")]
        if algo and (algo, f) in matches:
            self.link("record", r["id"], "file", f["id"], 1, "CERT-HASH", "verified", algo=algo, note=ocr_note)
            return
        other = [x for a, x in matches if a == algo and x is not f]
        same_file_other_algo = [a for a, x in matches if x is f and a != algo]
        if other:
            o = other[0]
            self.find("H2", {"exhibit": ex, "file": f["name"], "other": o["name"], "algo": algo, "hash": value,
                             "expected": f[algo]},
                      refs[:1] + [self.ref_file(o, algo, o[algo], note="hash matches this file"),
                                  self.ref_file(f, algo, f[algo], note="file named in certificate")],
                      exhibit=ex, file_id=f["id"])
            self.link("record", r["id"], "file", o["id"], 1, "CERT-HASH", "conflict", algo=algo)
        if same_file_other_algo:
            a = same_file_other_algo[0]
            self.find("H3", {"exhibit": ex, "file": f["name"], "algo": algo, "actual": a, "hash": value, "sha256": f["sha256"]},
                      refs + [self.ref_file(f, a, f[a], note=f"value equals the file's {a.upper()}")],
                      exhibit=ex, file_id=f["id"])
            self.link("record", r["id"], "file", f["id"], 1, "CERT-HASH", "verified-with-correction", algo=a)
        elif not algo and not other:
            self.find("H3", {"exhibit": ex, "file": f["name"], "algo": None, "actual": None, "hash": value}, refs,
                      exhibit=ex, file_id=f["id"])
        if not matches:
            self.find("H1", {"exhibit": ex, "file": f["name"], "algo": algo, "hash": value},
                      refs + [self.ref_file(f, "sha256", f["sha256"])], exhibit=ex, file_id=f["id"])

    def clocks(self):
        for f in self.media_files:
            clk = (f.get("media") or {}).get("clock")
            if not clk or f.get("role") == "derived":
                continue
            ct = datetime.fromisoformat(clk["value"])
            ir = self.inv_row_for(f)
            ref, ref_source, ref_source_hi, refs = None, None, None, []
            if ir and ir["data"].get("capture_tz_label") == "IST" and parse_date(ir["data"].get("capture_time")):
                ref = parse_date(ir["data"]["capture_time"])
                ref_source, ref_source_hi = "the seizure inventory", "ज़ब्ती सूची"
                refs.append(self.ref_rec(ir, "capture_time", "Seizure inventory"))
            meta = media.creation_ist(f.get("media"))
            if meta:
                refs.append(self.ref_file(f, "creation_time (metadata, IST)", meta.strftime("%Y-%m-%d %H:%M:%S")))
                if ref is None or abs((meta - ref).total_seconds()) >= 60:
                    # records disagree: trust the machine-written, timezone-aware metadata (the
                    # inventory disagreement is reported separately by Z2)
                    ref, ref_source, ref_source_hi = meta, "the file metadata", "फ़ाइल मेटाडेटा"
                    refs = [x for x in refs if x.get("type") != "doc"]
                elif abs((meta - ref).total_seconds()) < 60:
                    ref_source, ref_source_hi = "the seizure inventory and the file metadata", "ज़ब्ती सूची और फ़ाइल मेटाडेटा"
            if ref is None:
                continue
            drift = (ct - ref).total_seconds()
            if abs(drift) > 60:
                derived = [x["name"] for x in self.media_files if self.original_of(x) is f]
                refs.insert(0, {"type": "frame", "file_id": f["id"], "label": f"{f['name']} · first frame",
                                "field": "on-screen clock (AI OCR)", "value": clk["value"], "bbox": clk["bbox"],
                                "conf": clk["conf"], "method": "ocr"})
                self.find("Z1", {"file": f["name"], "clock": clk["value"], "ref": ref.strftime("%Y-%m-%d %H:%M:%S"),
                                 "ref_source": ref_source, "ref_source_hi": ref_source_hi, "drift_s": drift,
                                 "drift_text": fmt_drift(drift), "derived": ", ".join(derived) or None},
                          refs, file_id=f["id"])

    # ---------------------------------------------------------- completeness
    def exhibits(self):
        out = []
        crit = {}
        for fd in self.findings:
            crit.setdefault(fd["data"].get("file_id"), []).append(fd)
        for f in self.media_files:
            fl = crit.get(f["id"], [])
            rules = {x["rule"] for x in fl}
            has_child = any(self.original_of(x) is f for x in self.media_files)
            checks = []
            checks.append(("In seizure inventory", "I2" not in rules))
            checks.append(("Hash report verified", any(l["b_id"] == f["id"] and l["rule"] == "HR-MATCH" for l in self.links)))
            if not has_child:  # the version actually submitted needs its own certificate
                cert = any(l["b_id"] == f["id"] and l["rule"] == "CERT-NAME" for l in self.links)
                checks.append(("§63 certificate present", cert))
                if cert:
                    checks.append(("Certificate hash verified", not rules & {"H1", "H2", "H3"}))
                    checks.append(("Part A complete", "C1" not in rules))
                    checks.append(("Part B complete", "C2" not in rules))
                    checks.append(("Certificate dates consistent", "D1" not in rules))
            if f.get("role") == "derived":
                checks.append(("Conversion documented", "T1" not in rules and "T3" not in rules))
            if (f.get("media") or {}).get("clock") and f.get("role") != "derived":
                checks.append(("Clock consistent", "Z1" not in rules))
            if "Z2" in rules or "Z3" in rules:
                checks.append(("Timezone consistent", False))
            passed = sum(1 for _, ok in checks if ok)
            out.append({"file_id": f["id"], "name": f["name"], "exhibit": f.get("exhibit"), "role": f.get("role"),
                        "score": round(100 * passed / len(checks)) if checks else 100,
                        "checks": [{"label": l, "ok": ok} for l, ok in checks],
                        "findings": len(fl)})
        return out
