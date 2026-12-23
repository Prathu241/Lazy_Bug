"""The same multi-device case as make_chronos.py, but the shop DVR has been edited.

Six seconds of picture and sound are cut out of CAM2 between 20:58:26 and
20:58:32 (true time) - the stretch just before the man in red walks into frame.

Why this is hard to catch any other way
  The file is internally tidy after the edit: it plays smoothly, its duration
  matches its frame count, its metadata is untouched and its SHA-256 is simply
  the hash of whatever was handed over.  Hashing proves nobody changed the file
  AFTER seizure; it says nothing about an edit made BEFORE it.

Why Chronos catches it
  CAM2 carries two independent anchors:
     the power flicker at 20:58:24, before the cut  -> still at t = 14 s
     the vehicle horn at 20:58:42.3, after the cut  -> moves 6 s earlier
  Each anchor implies a clock offset for CAM2, and after the edit the two
  disagree by six seconds.  The flash anchors are good to ~0.2 s and the audio
  anchor to ~0.05 s, so a six-second disagreement is enormous: the weighted
  least-squares solve cannot satisfy both, and the residual on the audio anchor
  goes far past the 3-sigma threshold.  Chronos reports it as an anchor that
  does not fit the rest of the evidence.

  Nothing in the solver is looking for tampering.  The conflict is a by-product
  of having more anchors than unknowns.

This is a synthetic case.  All people, numbers and places are fictional.
Run:  python demo/make_chronos_tampered.py   ->  demo/case_market_chase_edited/
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import make_chronos  # noqa: E402

OUT = HERE / "case_market_chase_edited"
CUT_FROM = make_chronos.T(20, 58, 26)   # true time the edit begins
CUT_SECONDS = 6.0


def main():
    make_chronos.main(out=OUT, cam2_cut=(CUT_FROM, CUT_SECONDS))
    (OUT / "GROUND_TRUTH.md").write_text(__doc__, encoding="utf-8")
    print(f"Edited CAM2: {CUT_SECONDS:.0f} s removed from {CUT_FROM:%H:%M:%S}")
    print("Done:", OUT)


if __name__ == "__main__":
    main()
