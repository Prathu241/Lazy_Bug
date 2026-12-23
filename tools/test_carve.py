"""End-to-end check of the carver, through the running server.

    python -m tools.test_carve [port]

Loads the deleted-data demo as a case, carves the image through the API, and
compares every recovered file against the ground truth kept outside the
evidence folder.  Prints PASS or FAIL.
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import sys
import time

import requests

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    port = sys.argv[1] if len(sys.argv) > 1 else "8080"
    B = f"http://127.0.0.1:{port}"
    S = requests.Session()
    for _ in range(40):
        try:
            S.get(B + "/api/status", timeout=2)
            break
        except Exception:
            time.sleep(1)

    pw = None
    with open(os.path.join(ROOT, "data/keys/initial_accounts.txt"), encoding="utf-8") as f:
        for line in f:
            p = line.split()
            if p and p[0] == "admin" and len(p) >= 3:
                pw = p[-1]
    r = S.post(B + "/api/login", json={"username": "admin", "password": pw})
    assert r.status_code == 200, f"login failed: {r.status_code}"

    st = S.get(B + "/api/status").json()["ai"]["carver"]
    print(f"Classifier ready={st.get('ready')} accuracy={st.get('heldout_accuracy')} "
          f"sha256={str(st.get('sha256'))[:16]}...")
    assert st.get("ready"), st

    cid = S.post(B + "/api/cases/demo-carve", timeout=900).json()["id"]
    files = S.get(B + f"/api/cases/{cid}").json()["files"]
    img = [f for f in files if f["kind"] == "image"]
    assert img, f"no raw image was registered as evidence: {[f['name'] for f in files]}"
    print(f"Case {cid}: image {img[0]['name']} registered, "
          f"sha256 {img[0]['sha256'][:16]}...")

    r = S.post(B + f"/api/cases/{cid}/files/{img[0]['id']}/carve", timeout=900)
    assert r.status_code == 200, f"carve failed {r.status_code}: {r.text[:400]}"
    d = r.json()
    print(f"Carved {len(d['carved'])} candidates, {d['recovered']} opened by a decoder")

    carved = {c["file"]: c["sha256"] for c in d["carved"]}
    for c in d["carved"]:
        print(f"  {'RECOVERED' if c['recovered'] else 'partial  '} {c['file']:<26} "
              f"{c['bytes']:>7} B  "
              f"{'fragments ' + ','.join(c['fragment_ranges']) if c['fragmented'] else 'one run'}")

    truth = {}
    for p in glob.glob(os.path.join(ROOT, "demo/unallocated/ground_truth/truth_*")):
        with open(p, "rb") as f:
            truth[os.path.basename(p)[6:]] = hashlib.sha256(f.read()).hexdigest()

    print("\nAgainst ground truth:")
    exact = 0
    for name, h in sorted(truth.items()):
        hit = [c for c, ch in carved.items() if ch == h]
        print(f"  {'BYTE-EXACT' if hit else 'MISSED    '}  {name}" + (f"  <- {hit[0]}" if hit else ""))
        exact += bool(hit)

    rep = S.post(B + f"/api/cases/{cid}/report", timeout=900)
    rj = rep.json()
    print(f"\nReport: HTTP {rep.status_code}, {rj.get('pages', rj.get('page_count', '?'))} pages, "
          f"sha256 {str(rj.get('sha256', ''))[:16]}...")

    a = S.get(B + f"/api/cases/{cid}/audit").json()
    kinds = {e.get("action") for e in a["events"]}
    chain_ok = bool(a["chain"]["valid"])
    print(f"Audit: evidence.carved logged = {'evidence.carved' in kinds}, "
          f"hash chain valid = {chain_ok}")

    ok = (exact == len(truth) and rep.status_code == 200
      and "evidence.carved" in kinds and chain_ok)
    print(f"\n{'PASS' if ok else 'FAIL'}: {exact}/{len(truth)} files recovered byte-exact")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
