"""Carve deleted files from a raw image, from the command line.

    python -m app.carve_cli demo/unallocated/unallocated_space.img
    python -m app.carve_cli <image> --out <folder> --json
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import carve


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image")
    ap.add_argument("--out", default=None, help="where to write carved files")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    out = a.out or os.path.join(os.path.dirname(os.path.abspath(a.image)), "carved")
    if not carve.available():
        print("models/fragnet.npz is missing. Train it first:\n"
              "  python -m tools.train_carver", file=sys.stderr)
        return 2

    res = carve.carve(a.image, out)
    if a.json:
        print(json.dumps(res, indent=2))
        return 0

    m = res["model"]
    print(f"Image     {res['image']}  {res['size_bytes'] / 1024:.0f} KB, "
          f"{res['blocks']} blocks of {res['block_bytes']} bytes")
    print(f"SHA-256   {res['image_sha256']}")
    print(f"Model     fragnet {m['sha256'][:16]}...  "
          f"held-out accuracy {m.get('heldout_accuracy', '?')}")
    print("\nBlock labels (what the model thinks each block is):")
    for k, v in sorted(res["block_counts"].items(), key=lambda kv: -kv[1]):
        print(f"  {k:<8} {v:>5} blocks")

    print(f"\nCarved {len(res['carved'])} candidates, "
          f"{res['recovered']} opened by a decoder:\n")
    for r in res["carved"]:
        mark = "RECOVERED" if r["recovered"] else "partial  "
        frag = (f"{r['fragments']} fragments [{', '.join(r['fragment_ranges'])}]"
                if r["fragmented"] else "contiguous")
        print(f"  [{mark}] {r['file']}  {r['bytes']} bytes, {frag}")
        print(f"              {r['decoder_note']}")
        print(f"              sha256 {r['sha256']}")
    print(f"\nFiles written to {out}")
    print(f"\nNote: {res['limits']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
