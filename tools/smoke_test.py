"""End-to-end smoke test: a throwaway TraceSure server, a mixed-format evidence folder, every endpoint.

    python -m tools.smoke_test <evidence_folder> [--ai]

Runs against its own data folder (never your real cases): starts uvicorn on port 8097,
signs in with the generated first-run admin account, uploads the folder, then checks
the case, every tab's API, the report (and that the report verifies), and optionally
the local-AI explanations. Exits non-zero on any failure.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
PORT = 8097
BASE = f"http://127.0.0.1:{PORT}"
results: list[tuple[bool, str, str]] = []


def check(name, ok, info=""):
    results.append((bool(ok), name, str(info)[:200]))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{str(info)[:160]}]" if info else ""), flush=True)


def main():
    folder = Path(sys.argv[1]).resolve()
    use_ai = "--ai" in sys.argv
    data = Path(tempfile.mkdtemp(prefix="ts_smoke_"))
    env = {**os.environ, "TRACESURE_DATA": str(data), "PYTHONIOENCODING": "utf-8"}
    srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(PORT)],
                           cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(120):
            try:
                requests.get(BASE + "/api/me", timeout=1)
                break
            except Exception:
                time.sleep(0.5)
        acc = (data / "keys" / "initial_accounts.txt").read_text(encoding="utf-8")
        pw = next(l.split()[-1] for l in acc.splitlines() if l.startswith("admin"))
        s = requests.Session()
        r = s.post(BASE + "/api/login", json={"username": "admin", "password": pw})
        check("sign in", r.ok, r.status_code)

        files = [("files", (p.relative_to(folder).as_posix(), open(p, "rb"))) for p in sorted(folder.rglob("*")) if p.is_file()]
        t = time.time()
        r = s.post(BASE + "/api/cases/upload", data={"name": "Smoke test"}, files=files, timeout=1800)
        check(f"upload {len(files)} files and process", r.ok, f"{r.status_code} in {time.time() - t:.0f}s {r.text[:120]}")
        cid = r.json()["id"]

        t = time.time()
        r = s.get(f"{BASE}/api/cases/{cid}")
        D = r.json()
        check("case loads", r.ok and D["case"]["status"] == "ready", f"{time.time() - t:.2f}s status={D['case'].get('status')}")
        n_in = len(files)
        n_out = len(D["files"]) + len(D["documents"])
        check("every uploaded file is in the case", n_in == n_out, f"uploaded {n_in}, in case {n_out}")
        for path in ("overview", "ai", "timeline", "audit"):
            t = time.time()
            r = s.get(f"{BASE}/api/cases/{cid}/{path}", timeout=60)
            check(f"tab API /{path}", r.ok, f"{r.status_code} {time.time() - t:.2f}s {len(r.content) // 1024} KB")
        ov = s.get(f"{BASE}/api/cases/{cid}/overview").json()
        check("overview has facts for every item", len(ov["items"]) == n_out and all(i["facts"] for i in ov["items"]),
              f"{len(ov['items'])} items")
        au = s.get(f"{BASE}/api/cases/{cid}/audit").json()
        check("audit chain intact", au["chain"]["valid"], f"{au['chain']['count']} events")

        if use_ai:
            first = ov["items"][0]["id"]
            t = time.time()
            r = s.post(f"{BASE}/api/cases/{cid}/items/{first}/ai-explain", json={}, timeout=600)
            check("local AI explains one file", r.ok and r.json().get("text"), f"{time.time() - t:.0f}s {r.text[:120]}")
            t = time.time()
            r = s.post(f"{BASE}/api/cases/{cid}/overview/ai-explain", json={}, timeout=600)
            check("local AI explains the whole folder", r.ok and r.json().get("text"), f"{time.time() - t:.0f}s {r.text[:120]}")

        t = time.time()
        r = s.post(f"{BASE}/api/cases/{cid}/report", json={}, timeout=600)
        check("report generated", r.ok, f"{r.status_code} {time.time() - t:.0f}s {r.text[:120]}")
        rid = r.json().get("id")
        pdf = s.get(f"{BASE}/api/reports/{rid}.pdf")
        check("report PDF downloads", pdf.ok and pdf.content[:4] == b"%PDF", f"{len(pdf.content) // 1024} KB")
        v = requests.post(BASE + "/api/verify-report", files={"file": ("r.pdf", pdf.content, "application/pdf")}).json()
        check("report verifies as genuine", v.get("valid"))
        bad = bytearray(pdf.content); bad[len(bad) // 2] ^= 1
        v = requests.post(BASE + "/api/verify-report", files={"file": ("r.pdf", bytes(bad), "application/pdf")}).json()
        check("altered report is rejected", not v.get("valid"))
        r = s.post(f"{BASE}/api/cases/{cid}/reverify", json={})
        check("integrity re-check", r.ok and r.json().get("changed") == 0, r.text[:120])
    finally:
        srv.terminate()
    bad = [r for r in results if not r[0]]
    print(f"\n{len(results) - len(bad)}/{len(results)} checks passed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
