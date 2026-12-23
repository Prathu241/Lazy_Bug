"""Court-Ready Seal: a digitally signed evidence passport.

The seal is a ZIP bundle:
  seal.json          {"manifest_json": <exact signed text>, "signature": b64, "public_key": b64, "alg": "Ed25519"}
  verify.html        stand-alone offline verifier (recomputes SHA-256 in the browser, checks the signature)
  seal_certificate.pdf   one-page summary with QR code
  verification_report.pdf
  public_key.pem
  README.txt

Anyone can verify without trusting TraceSure: drop seal.json and the evidence files into verify.html.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import qrcode
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer

from . import audit, db, report, vault

ROOT = Path(__file__).resolve().parent.parent
KEY_DIR = db.DATA / "keys"
ISSUER = "TraceSure prototype · demo signing key (not a government key)"

with db.conn() as _c:
    _c.execute("create table if not exists seals(id text primary key, case_id text, created text, status text, "
               "manifest_sha256 text, path text)")


def _key() -> Ed25519PrivateKey:
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    p = KEY_DIR / "seal_ed25519.pem.enc"  # signing key is encrypted at rest under the master key
    if p.exists():
        return serialization.load_pem_private_key(vault.decrypt_bytes(p), password=None)
    old = KEY_DIR / "seal_ed25519.pem"
    if old.exists():  # migrate a plaintext key from an earlier version
        k = serialization.load_pem_private_key(old.read_bytes(), password=None)
    else:
        k = Ed25519PrivateKey.generate()
    vault.encrypt_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()), p)
    if old.exists():
        old.unlink()
    return k


def public_info() -> dict:
    pub = _key().public_key()
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"public_key": base64.b64encode(raw).decode(), "fingerprint": hashlib.sha256(raw).hexdigest()[:32],
            "pem": pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
            "issuer": ISSUER}


def build_manifest(case_id: str) -> dict:
    case = db.one("cases", "id=?", (case_id,))
    files = db.select("files", "case_id=?", (case_id,))
    recs = db.select("records", "case_id=?", (case_id,))
    links = db.select("links", "case_id=?", (case_id,))
    findings = db.select("findings", "case_id=?", (case_id,))
    info = case["info"]
    exmap = {e["file_id"]: e for e in info.get("exhibits", [])}
    names = {f["id"]: f["name"] for f in files}
    signed = {}
    try:
        from . import dsc
        for r in reversed(dsc.for_case(case_id)):  # oldest first, so the latest upload per file wins
            signed[r["file_id"]] = r
    except Exception:
        pass

    exhibits = []
    for f in files:
        cert = next((r for r in recs if r["kind"] == "certificate" and any(
            l["a_id"] == r["id"] and l["b_id"] == f["id"] and l["rule"] == "CERT-NAME" for l in links)), None)
        parent = next((l for l in links if l["b_id"] == f["id"] and l["a_type"] == "file"), None)
        fl = [x for x in findings if x["data"].get("file_id") == f["id"]]
        cd = (cert or {}).get("data", {})
        ex = exmap.get(f["id"], {})
        exhibits.append({
            "evd_uuid": f["evd_uuid"], "file_name": f["name"], "size": f["size"],
            "sha256": f["sha256"], "sha1": f["sha1"], "md5": f["md5"],
            "role": f.get("role"), "exhibit": (f.get("media") or {}).get("exhibit"),
            "derived_from": ({"file_name": names.get(parent["a_id"]), "tier": parent["tier"], "link": parent["rule"],
                              "status": parent["status"], "similarity": parent.get("score")} if parent else None),
            "certificate": ({"exhibit": cd.get("exhibit"), "algorithm": cd.get("algo"), "hash": cd.get("hash"),
                             "certificate_date": cd.get("cert_date"), "extraction_date": cd.get("extraction_date"),
                             "expert": cd.get("expert"), "matches_file": not any(
                                 x["rule"] in ("H1", "H2", "H3") for x in fl)} if cert else None),
            "signed_certificate": ({"id": sc["id"], "pdf_sha256": sc["sha256"], "verdict": sc["data"]["verdict"],
                                    "hash_matches_file": sc["data"].get("hash_matches_file"),
                                    "signers": [{"part": x.get("part"), "name": x.get("signer"), "issuer": x.get("issuer"),
                                                 "serial": x.get("serial"), "signed_at": x.get("signed_at"),
                                                 "trusted": x.get("trusted")} for x in sc["data"]["signatures"]]}
                                   if (sc := signed.get(f["id"])) else None),
            "completeness": ex.get("score"),
            "issues": [{"rule": x["rule"], "severity": x["severity"], "title": x["data"]["title"],
                        "review": x["status"], "note": x.get("note")} for x in fl],
        })
    open_issues = [x for x in findings if x["status"] in ("open", "accepted")]
    status = "CLEAN" if not open_issues else "SEALED WITH OPEN ISSUES"
    chain = audit.verify(case_id)
    return {
        "type": "tracesure.court-ready-seal", "version": 1,
        "seal_id": "SEAL-" + uuid.uuid4().hex[:12].upper(),
        "sealed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "issuer": ISSUER,
        "case": {"id": case_id, "name": case["name"], "ruleset": info.get("ruleset")},
        "status": status,
        "summary": {"exhibits": len(files), "findings": len(findings), "open_or_accepted": len(open_issues),
                    "fixed_or_dismissed": len(findings) - len(open_issues), "completeness": info.get("completeness")},
        "exhibits": exhibits,
        "audit": {"events": chain["count"], "chain_intact": chain["valid"], "head": chain.get("head")},
        "disclaimer": "This seal records that the listed files and records were checked for consistency. "
                      "It does not declare evidence authentic, tampered or legally admissible.",
    }


def _seal_pdf(m: dict, manifest_sha: str, pub: dict) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm)
    qr = qrcode.make(json.dumps({"seal": m["seal_id"], "manifest_sha256": manifest_sha, "key": pub["fingerprint"]}),
                     box_size=6, border=1)
    qb = io.BytesIO()
    qr.save(qb, format="PNG")
    qb.seek(0)
    color = "#1f6f6b" if m["status"] == "CLEAN" else "#b8862b"
    el = [Paragraph("COURT-READY SEAL", report.H1),
          Paragraph(f"<b>{m['seal_id']}</b> · sealed {m['sealed_at']} UTC", report.B),
          Paragraph(f"Case: <b>{report.esc(m['case']['name'])}</b> · ruleset {m['case']['ruleset']}", report.B),
          Paragraph(f"<font color='{color}'><b>Status: {m['status']}</b></font> · {m['summary']['exhibits']} exhibits · "
                    f"{m['summary']['open_or_accepted']} open/accepted issues · completeness {m['summary']['completeness']}%", report.B),
          Spacer(1, 6), Image(qb, width=45 * mm, height=45 * mm), Spacer(1, 6)]
    rows = [["File", "Exhibit", "SHA-256", "Cert"]]
    for e in m["exhibits"]:
        c = e["certificate"]
        rows.append([Paragraph(report.esc(e["file_name"]), report.SM), report.esc(e.get("exhibit")),
                     Paragraph(f"<font face='{report.MONO}' size=6.5>{e['sha256']}</font>", report.SM),
                     "—" if not c else ("match" if c["matches_file"] else "MISMATCH")])
    el.append(report._table(rows, [52 * mm, 15 * mm, 92 * mm, 16 * mm]))
    el += [Spacer(1, 6),
           Paragraph(f"Manifest SHA-256: <font face='{report.MONO}'>{manifest_sha}</font>", report.SM),
           Paragraph(f"Signed with Ed25519 · key fingerprint <font face='{report.MONO}'>{pub['fingerprint']}</font>", report.SM),
           Paragraph(f"Issuer: {report.esc(pub['issuer'])}", report.SM),
           Spacer(1, 6),
           Paragraph("<b>How to verify:</b> open verify.html from this bundle in Chrome, Edge, Firefox or Safari (works offline), "
                     "load seal.json, then drop the evidence files. Each file's SHA-256 is recomputed on your computer and "
                     "compared with the signed manifest. Check that the key fingerprint matches the one published by the issuing lab.", report.B),
           Spacer(1, 4), Paragraph(report.esc(m["disclaimer"]), report.SM)]
    doc.build(el)
    return buf.getvalue()


def build_seal(case_id: str, base_url: str) -> dict:
    m = build_manifest(case_id)
    manifest_json = json.dumps(m, ensure_ascii=False, indent=2)
    data = manifest_json.encode("utf-8")
    manifest_sha = hashlib.sha256(data).hexdigest()
    key = _key()
    pub = public_info()
    seal_doc = {"alg": "Ed25519", "manifest_json": manifest_json,
                "signature": base64.b64encode(key.sign(data)).decode(),
                "public_key": pub["public_key"], "key_fingerprint": pub["fingerprint"]}
    rep = report.build_report(case_id, base_url)

    out = db.DATA / "cases" / case_id / f"{m['seal_id']}.zip.enc"
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("seal.json", json.dumps(seal_doc, ensure_ascii=False, indent=2))
        z.write(ROOT / "static" / "seal_verify.html", "verify.html")
        z.writestr("seal_certificate.pdf", _seal_pdf(m, manifest_sha, pub))
        z.writestr("verification_report.pdf", vault.decrypt_bytes(rep["path"]))
        z.writestr("public_key.pem", pub["pem"])
        z.writestr("README.txt", (
            f"TraceSure Court-Ready Seal {m['seal_id']}\n\n"
            "1. Open verify.html in a browser (no internet needed).\n"
            "2. Load seal.json. The signature is checked against the embedded public key.\n"
            "3. Drop the evidence files. Each SHA-256 is recomputed locally and matched to the manifest.\n"
            f"4. Confirm the key fingerprint {pub['fingerprint']} with the issuing lab.\n\n" + m["disclaimer"] + "\n"))
    vault.encrypt_bytes(zbuf.getvalue(), out)
    db.insert("seals", {"id": m["seal_id"], "case_id": case_id, "created": m["sealed_at"], "status": m["status"],
                        "manifest_sha256": manifest_sha, "path": str(out)})
    audit.log(case_id, "seal.created", {"seal_id": m["seal_id"], "status": m["status"],
                                        "manifest_sha256": manifest_sha, "key": pub["fingerprint"]})
    return {"id": m["seal_id"], "status": m["status"], "manifest_sha256": manifest_sha,
            "key_fingerprint": pub["fingerprint"], "report_id": rep["id"]}
