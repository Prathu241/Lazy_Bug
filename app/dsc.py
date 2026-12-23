"""Check a SIGNED Section 63 certificate (PDF) before it goes into the case.

After the party (Part A) and the expert (Part B) sign the TraceSure draft with their own Digital Signature
Certificate (DSC on a USB token, or Aadhaar eSign), the signed PDF is uploaded back. This module checks:

  1. Each signature is cryptographically intact: the signed bytes were not changed after signing.
  2. Nothing was changed after the last signature except allowed additions such as a second signature.
  3. The signer's certificate chains to a trusted root installed on this computer (for India: the
     Controller of Certifying Authorities (CCA) roots, placed in data/trust/), and was valid when used.
  4. The SHA-256 stated in the certificate equals the SHA-256 TraceSure computed for the evidence file.
  5. Two signatures are present (Part A and Part B).

Works offline: revocation (CRL/OCSP) cannot be checked without a network, so it is reported as
"not checked" rather than silently assumed. TraceSure verifies signatures; it never creates them."""
from __future__ import annotations

import io
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import audit, db, vault

TRUST_DIR = db.DATA / "trust"

import logging
logging.getLogger("pyhanko").setLevel(logging.CRITICAL)  # its own diff tracebacks are reported by us as plain findings

with db.conn() as _c:
    _c.execute("""create table if not exists signed_certs(id text primary key, case_id text, file_id text,
                  created text, sha256 text, path text, data text)""")


def available() -> bool:
    try:
        import pyhanko  # noqa: F401
        return True
    except Exception:
        return False


def trust_roots() -> list:
    """Root certificates the lab trusts (PEM or DER: .cer .crt .pem .der) from data/trust/."""
    from pyhanko.keys import load_cert_from_pemder
    roots = []
    TRUST_DIR.mkdir(parents=True, exist_ok=True)
    for p in sorted(TRUST_DIR.iterdir()):
        if p.suffix.lower() in (".cer", ".crt", ".pem", ".der"):
            try:
                roots.append(load_cert_from_pemder(str(p)))
            except Exception:
                pass
    return roots


def _name(n) -> str:
    try:
        d = n.native
        return ", ".join(str(d[k]) for k in ("common_name", "organizational_unit_name", "organization_name", "country_name")
                         if d.get(k)) or n.human_friendly
    except Exception:
        return str(n)


def _hashes_in(pdf: bytes) -> list[str]:
    import fitz
    text = " ".join(p.get_text() for p in fitz.open(stream=pdf, filetype="pdf"))
    return sorted({h.lower() for h in re.findall(r"\b[0-9a-fA-F]{64}\b", text)})


def verify(pdf: bytes, expected_sha256: str | None = None) -> dict:
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext

    roots = trust_roots()
    out = {"checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "trust_roots": len(roots),
           "signatures": [], "problems": [], "warnings": []}
    try:
        reader = PdfFileReader(io.BytesIO(pdf), strict=False)
        sigs = list(reader.embedded_signatures)
    except Exception as e:
        out.update(verdict="INVALID", problems=[f"Not a readable PDF: {e}"])
        return out
    if not sigs:
        out.update(verdict="NOT SIGNED", problems=["The PDF carries no digital signature. Sign Part A and Part B "
                                                   "with a DSC or eSign and upload the signed file."])
        return out

    for i, es in enumerate(sigs):
        s = {"n": i + 1, "field": es.field_name}
        try:
            vc = ValidationContext(trust_roots=roots, allow_fetching=False, revocation_mode="soft-fail")
            st = validate_pdf_signature(es, vc)
            cert = st.signing_cert
            s.update({
                "signer": _name(cert.subject), "issuer": _name(cert.issuer),
                "serial": format(cert.serial_number, "X"),
                "cert_valid_from": cert["tbs_certificate"]["validity"]["not_before"].native.isoformat(),
                "cert_valid_to": cert["tbs_certificate"]["validity"]["not_after"].native.isoformat(),
                "signed_at": st.signer_reported_dt.isoformat() if st.signer_reported_dt else None,
                "timestamped": bool(getattr(st, "timestamp_validity", None)),
                "intact": bool(st.intact), "crypto_valid": bool(st.valid), "trusted": bool(st.trusted),
                "coverage": str(getattr(st.coverage, "name", st.coverage)),
                "changes_after": str(getattr(st.modification_level, "name", st.modification_level)),
                "docmdp_ok": getattr(st, "docmdp_ok", None),
            })
        except Exception as e:
            s.update({"intact": False, "crypto_valid": False, "trusted": False, "error": str(e)})
        out["signatures"].append(s)

    # who is who: field names first (PartA / PartB), else signing order
    for k, s in enumerate(out["signatures"]):
        f = (s.get("field") or "").lower().replace(" ", "").replace("_", "")
        s["part"] = "A" if "parta" in f else "B" if "partb" in f else ("A" if k == 0 else "B" if k == 1 else "?")

    last = len(out["signatures"]) - 1
    for k, s in enumerate(out["signatures"]):
        who = f"Signature {s['n']} ({s.get('signer') or 'unknown signer'})"
        if s.get("error"):
            out["problems"].append(f"{who}: could not be checked ({s['error']}).")
            continue
        if not s["intact"] or not s["crypto_valid"]:
            out["problems"].append(f"{who}: BROKEN. The signed content was changed after signing, or the signature is forged.")
        if k == last and s["coverage"] not in ("ENTIRE_FILE",) and s["changes_after"] not in ("NONE", "LTA_UPDATES"):
            out["problems"].append(f"{who}: the document was changed after the last signature.")
        if k < last and s["changes_after"] not in ("NONE", "LTA_UPDATES", "FORM_FILLING", "ANNOTATIONS"):
            out["problems"].append(f"{who}: content was changed after this signature (beyond adding signatures).")
        if not s["trusted"] and s["intact"] and s["crypto_valid"] and roots:
            out["problems"].append(f"{who}: the signer's certificate (issued by {s.get('issuer')}) does not come from any "
                                   "trusted Certifying Authority installed in data/trust. It may be self-made.")
        elif not s["trusted"] and s["intact"] and s["crypto_valid"]:
            out["warnings"].append(
                f"{who}: signature is intact, but who issued the signer's certificate ({s.get('issuer')}) could not be "
                "confirmed: no trusted roots are installed yet. Add the CCA India root certificates to data/trust/.")
    n = len(out["signatures"])
    if n < 2:
        out["warnings"].append(f"Only {n} signature found. Section 63(4)(c) needs Part A (the party) and Part B (the expert).")

    stated = _hashes_in(pdf)
    out["stated_hashes"] = stated
    if expected_sha256:
        out["hash_matches_file"] = expected_sha256.lower() in stated
        if not out["hash_matches_file"]:
            out["problems"].append("The SHA-256 written in the signed certificate does NOT match the evidence file "
                                   f"(file SHA-256 {expected_sha256[:16]}…).")
    out["revocation"] = "not checked (offline). Check the signers' certificates against the CA's CRL before filing."

    if out["problems"]:
        out["verdict"] = "INVALID"
    elif out["warnings"]:
        out["verdict"] = "VALID WITH WARNINGS"
    else:
        out["verdict"] = "VALID"
    return out


def accept(case_id: str, file_id: str, pdf: bytes, actor: str = "?") -> dict:
    """Verify the signed certificate for one evidence file, keep an encrypted copy and log it."""
    import hashlib
    f = db.one("files", "id=? and case_id=?", (file_id, case_id))
    if not f:
        raise KeyError(file_id)
    res = verify(pdf, f["sha256"])
    sid = "SC-" + uuid.uuid4().hex[:10].upper()
    sha = hashlib.sha256(pdf).hexdigest()
    path = db.DATA / "cases" / case_id / "signed" / f"{sid}.pdf.enc"
    path.parent.mkdir(parents=True, exist_ok=True)
    vault.encrypt_bytes(pdf, path)
    row = {"id": sid, "case_id": case_id, "file_id": file_id, "created": res["checked_at"], "sha256": sha,
           "path": str(path), "data": {**res, "file_name": f["name"]}}
    db.insert("signed_certs", row)
    audit.log(case_id, "signed_certificate.checked",
              {"id": sid, "file": f["name"], "pdf_sha256": sha, "verdict": res["verdict"],
               "signers": [s.get("signer") for s in res["signatures"]]}, actor=actor)
    return {"id": sid, "sha256": sha, **res}


def for_case(case_id: str) -> list[dict]:
    rows = db.select("signed_certs", "case_id=?", (case_id,), "created desc, rowid desc")
    for r in rows:
        r.pop("path", None)
    return rows
