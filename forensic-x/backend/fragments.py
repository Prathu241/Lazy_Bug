"""Fragment analysis: what is left in unallocated space after normal carving.

Steps (all read-only on the image):
  1. Split unallocated space into blocks and label each block with TraceSure's
     FragNet classifier, used exactly as shipped (imported, never modified).
     If FragNet is unavailable a plain statistical labeller is used instead and
     the result says so.
  2. Detect headerless fragments: blocks whose content looks like a file type
     but that contain no file header. JPEG entropy data is also checked
     structurally (byte stuffing FF00, restart markers), which FragNet alone
     cannot do because JPEG, ZIP and encrypted data look alike statistically.
  3. Reconstruct fragmented JPEG and PNG files whose header survives but whose
     body was split by other data (bifragment gap carving: header fragment +
     one later fragment that holds the footer). Every candidate join is tested:
       PNG  - every chunk CRC must match and the image must decode
       JPEG - the image must decode, and the join must not leave the block
              artefacts a wrong join produces (measured, not guessed).
  4. Associate leftover fragments that probably belong together (same type,
     near each other, near-identical byte statistics). This is reported as a
     possibility with a score, never as a recovered file.
  5. Give every output a 0-100 confidence score with its breakdown.
"""
from __future__ import annotations

import hashlib
import io
import math
import mmap
import os
import struct
import sys
import uuid
import zlib
from pathlib import Path

import numpy as np
from PIL import Image, ImageFile

ImageFile.LOAD_TRUNCATED_IMAGES = False
TRACESURE_ROOT = Path(__file__).resolve().parents[2]
WINDOW = 192            # blocks searched after a header for the rest of the file
MAX_FOOTERS = 6         # candidate footers tried per header
JPEG_OK = 1.6           # blockiness ratio accepted for a JPEG join (measured, see tests)
# Types reported as headerless fragments. PNG, ZIP and video payloads are
# compressed: without a header they are statistically indistinguishable from
# encrypted or random data, so they are counted as "high entropy", never claimed.
FILE_TYPES = {"jpeg", "pdf", "sqlite", "text", "csv"}
HIGH_ENTROPY = {"png", "zip", "video", "random", "binary"}

# ------------------------------------------------------------ classification
_FRAGNET = None


def fragnet():
    """TraceSure's FragNet module, imported read-only. None if unavailable."""
    global _FRAGNET
    if _FRAGNET is None:
        try:
            if str(TRACESURE_ROOT) not in sys.path:
                sys.path.insert(0, str(TRACESURE_ROOT))
            from app import carve as fn          # noqa: the classifier, unchanged
            st = fn.status()
            _FRAGNET = (fn, st) if st.get("ready") else (None, st)
        except Exception as e:                    # missing numpy / model / pin failure
            _FRAGNET = (None, {"ready": False, "reason": str(e)})
    return _FRAGNET


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = np.bincount(np.frombuffer(b, np.uint8), minlength=256)
    p = c[c > 0] / len(b)
    return float(-(p * np.log2(p)).sum())


def jpeg_evidence(b: bytes) -> float:
    """0..1: how much this block looks like JPEG entropy-coded data.
    In JPEG scan data every FF byte is followed by 00 (stuffing), a restart
    marker D0-D7, or the end marker D9. Random or compressed data has FF
    followed by any byte."""
    n_ff = b.count(b"\xff")
    if n_ff < 4:
        return 0.0
    legal = b.count(b"\xff\x00") + sum(b.count(bytes([0xFF, x])) for x in (*range(0xD0, 0xD8), 0xD9, 0xFF))
    return min(1.0, legal / n_ff) if entropy(b) > 7.0 else 0.0


def _heuristic(b: bytes) -> tuple[str, float]:
    if b.count(b[:1]) == len(b):
        return "empty", 0.99
    printable = sum(32 <= x < 127 or x in (9, 10, 13) for x in b) / len(b)
    if printable > 0.95:
        return ("csv" if b.count(b",") > len(b) / 40 else "text"), 0.8
    if jpeg_evidence(b) > 0.95:
        return "jpeg", 0.8
    return ("random", 0.5) if entropy(b) > 7.5 else ("binary", 0.4)


def classify(blocks: list[bytes]) -> tuple[list[str], list[float], dict]:
    fn, st = fragnet()
    if fn is not None:
        m = fn.model()
        labels, conf = [], []
        for i in range(0, len(blocks), 256):
            idx, prob = m.predict(fn.feature_matrix(blocks[i:i + 256]))
            labels += [fn.CLASSES[j] for j in idx]
            conf += [float(p[j]) for p, j in zip(prob, idx)]
        info = {"classifier": "FragNet (TraceSure, unchanged)", "model_sha256": st.get("sha256")}
    else:
        pairs = [_heuristic(b) for b in blocks]
        labels, conf = [p[0] for p in pairs], [p[1] for p in pairs]
        info = {"classifier": "statistical fallback (FragNet unavailable)", "reason": st.get("reason")}
    # structural correction: FragNet cannot separate JPEG from other noise; byte stuffing can
    for i, b in enumerate(blocks):
        ev = jpeg_evidence(b)
        if ev > 0.97 and labels[i] in ("random", "zip", "video", "png", "binary", "jpeg"):
            if labels[i] != "jpeg":
                labels[i], conf[i] = "jpeg", max(conf[i], ev)
        elif labels[i] == "jpeg" and ev < 0.5:
            labels[i], conf[i] = "random", 1 - ev          # no JPEG structure: do not claim JPEG
    return labels, conf, info


# --------------------------------------------------------------- validators
def png_walk(data: bytes) -> tuple[bool, int, str]:
    """Walk PNG chunks checking every CRC. Returns (ok, end, reason)."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return False, 0, "no PNG signature"
    p = 8
    while p + 12 <= len(data):
        ln, = struct.unpack(">I", data[p:p + 4])
        typ = data[p + 4:p + 8]
        if ln > 1 << 26 or p + 12 + ln > len(data):
            return False, p, "chunk runs past data"
        crc, = struct.unpack(">I", data[p + 8 + ln:p + 12 + ln])
        if zlib.crc32(data[p + 4:p + 8 + ln]) & 0xFFFFFFFF != crc:
            return False, p, f"CRC mismatch in {typ!r} chunk"
        p += 12 + ln
        if typ == b"IEND":
            return True, p, "all chunk CRCs valid"
    return False, p, "no IEND chunk"


def jpeg_quality(data: bytes) -> tuple[bool, float, str]:
    """Decode a JPEG and measure 8x8 block artefacts. A wrong join makes the
    decoder lose sync, which shows up as strong edges on the 8-pixel grid."""
    try:
        im = Image.open(io.BytesIO(data))
        im.load()
    except Exception as e:
        return False, 99.0, f"decoder rejected: {e}"
    a = np.asarray(im.convert("L"), dtype=np.float32)
    if a.shape[0] < 16 or a.shape[1] < 16:
        return True, 1.0, "decoded (too small to measure)"
    dr = np.abs(np.diff(a, axis=0)).mean(axis=1)           # per row boundary
    dc = np.abs(np.diff(a, axis=1)).mean(axis=0)
    rb, ri = dr[7::8].mean(), np.delete(dr, np.s_[7::8]).mean() + 1.0
    cb, ci = dc[7::8].mean(), np.delete(dc, np.s_[7::8]).mean() + 1.0
    ratio = float(max(rb / ri, cb / ci))
    # a desync usually also leaves a band: a sudden jump in row-to-row change
    spike = float(dr.max() / (np.median(dr) + 1.0))
    return True, max(ratio, spike / 8), f"decoded {im.size[0]}x{im.size[1]}; block-artefact ratio {ratio:.2f}"


# ------------------------------------------------------------------ scoring
def score(parts: dict[str, float]) -> dict:
    """Confidence 0-100 as a weighted sum; the breakdown is returned with it."""
    weights = {"decoder": 40, "structure": 25, "classifier": 20, "fragmentation": 15}
    total = sum(weights[k] * max(0.0, min(1.0, parts.get(k, 0.0))) for k in weights)
    return {"score": round(total), "breakdown": {k: round(weights[k] * max(0.0, min(1.0, parts.get(k, 0.0))), 1) for k in weights}}


def type_confidence(classifier: float, ftype: str, data: bytes, ev: float | None) -> dict:
    """For a headerless fragment: how sure we are of its TYPE (not that a file was recovered)."""
    if ev is not None:
        structure = ev
    elif ftype in ("text", "csv"):
        structure = sum(32 <= x < 127 or x in (9, 10, 13) for x in data) / max(1, len(data))
    else:
        structure = 0.5
    c, st = 60 * max(0.0, min(1.0, classifier)), 40 * structure
    return {"score": round(c + st), "kind": "type confidence", "breakdown": {"classifier": round(c, 1), "structure": round(st, 1)}}


def score_carved(r: dict) -> dict:
    """Confidence for a file the header/footer carver produced."""
    st = r.get("status")
    return score({"decoder": 1.0 if st == "RECOVERED" else 0.0,
                  "structure": 1.0 if st == "RECOVERED" else 0.5 if st == "PARTIAL" else 0.2,
                  "classifier": 0.8, "fragmentation": 1.0 if st == "RECOVERED" else 0.3})


# ------------------------------------------------------------- reconstruction
def _footers(m, ftype, start, end):
    sig = b"\xff\xd9" if ftype == "jpeg" else b"IEND\xaeB`\x82"
    out, p = [], start
    while len(out) < MAX_FOOTERS:
        p = m.find(sig, p, end)
        if p < 0:
            break
        out.append(p + len(sig))
        p += 1
    return out


def _reconstruct(m, pool_idx, pool_set, B, h, ftype, labels_of):
    """Try header fragment [h, h+k) + tail fragment [s, footer]."""
    lim = h + WINDOW
    cand = [i for i in pool_idx if h < i < lim]
    tried, best = 0, None
    for fend in _footers(m, ftype, (h + 1) * B, lim * B):
        f = (fend - 1) // B                         # block holding the footer end
        if f not in pool_set:
            continue
        for k in range(1, f - h + 1):
            if any((h + j) not in pool_set for j in range(k)):
                break
            head = b"".join(m[(h + j) * B:(h + j + 1) * B] for j in range(k))
            for s in [c for c in cand if h + k < c <= f]:
                if any(j not in pool_set for j in range(s, f + 1)):
                    continue
                tail = m[s * B:fend]
                data = head + tail
                tried += 1
                if ftype == "png":
                    ok, _, why = png_walk(data)
                    if not ok:
                        continue
                    try:
                        Image.open(io.BytesIO(data)).load()
                    except Exception as e:
                        continue
                    q = 1.0
                else:
                    ok, q, why = jpeg_quality(data)
                    if not ok:
                        continue
                if best is None or q < best["q"]:
                    best = {"q": q, "k": k, "s": s, "f": f, "end": fend, "data": data, "why": why}
        if best and best["q"] <= JPEG_OK:
            break
    return best, tried


def analyse(image_path: str, ranges: list[dict] | None, claimed: list[tuple[int, int]],
            out_dir: Path, block: int = 4096) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    size = os.path.getsize(image_path)
    if size == 0:
        return {"block_bytes": block, "blocks_examined": 0, "blocks_skipped_claimed": 0, "labels": {}, "classifier": "n/a (empty image)",
                "high_entropy_blocks": 0, "high_entropy_note": "", "files": [], "fragments": [], "groups": []}
    ranges = ranges or [{"start": 0, "end": size}]
    B = block
    pool = []
    for r in ranges:
        first, last = -(-r["start"] // B), min(r["end"], size) // B
        pool += range(first, last)
    claimed_blocks = {i for o, ln in claimed for i in range(o // B, -(-(o + ln) // B))}
    pool = sorted(set(pool) - claimed_blocks)
    with open(image_path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as m:
        blocks = [m[i * B:(i + 1) * B] for i in pool]
        labels, conf, cinfo = classify(blocks)
        lab = dict(zip(pool, labels))
        cf = dict(zip(pool, conf))
        pool_set = set(pool)
        used: set[int] = set()
        files = []
        # 1. headers that did not carve cleanly -> try reconstruction
        for i in pool:
            b = m[i * B:i * B + 8]
            ftype = "jpeg" if b[:3] == b"\xff\xd8\xff" else "png" if b == b"\x89PNG\r\n\x1a\n" else None
            if not ftype or i in used:
                continue
            best, tried = _reconstruct(m, pool, pool_set - used, B, i, ftype, lab)
            rid = uuid.uuid4().hex[:10]
            if best is None or (ftype == "jpeg" and best["q"] > JPEG_OK * 2):
                files.append({"id": rid, "ftype": ftype, "status": "NOT RECONSTRUCTED", "header_offset": i * B,
                              "fragments": [], "candidates_tried": tried, "sha256": None, "path": None,
                              "reason": "no join of a later fragment produced a valid file",
                              "confidence": score({"structure": 0.2, "classifier": 0.5})})
                continue
            frags = [(i, i + best["k"]), (best["s"], best["f"] + 1)]
            contiguous = best["s"] == i + best["k"]
            ok = ftype == "png" or best["q"] <= JPEG_OK
            body = [j for a, z in frags for j in range(a, z)]
            agree = sum(cf[j] for j in body if lab[j] in (ftype, "random", "zip", "video", "png")) / len(body)
            conf_ = score({"decoder": 1.0, "structure": 1.0 if ftype == "png" else max(0.0, 1 - (best["q"] - 1) / (JPEG_OK * 2)),
                           "classifier": agree, "fragmentation": 1.0 if contiguous else 0.6})
            status = "RECONSTRUCTED" if ok else "PARTIAL"
            sub = out_dir / ("reconstructed" if ok else "unvalidated")
            sub.mkdir(exist_ok=True)
            p = sub / f"{status.lower()}_{i * B:012x}.{'jpg' if ftype == 'jpeg' else 'png'}"
            p.write_bytes(best["data"])
            if ok:
                used.update(body)
            files.append({"id": rid, "ftype": ftype, "status": status, "header_offset": i * B,
                          "length": len(best["data"]), "sha256": hashlib.sha256(best["data"]).hexdigest(), "path": str(p),
                          "fragments": [{"offset": a * B, "length": (z - a) * B if z - 1 != best["f"] else best["end"] - a * B}
                                        for a, z in frags],
                          "gap_bytes": (best["s"] - i - best["k"]) * B, "candidates_tried": tried,
                          "validation": best["why"], "confidence": conf_})
        # 2. headerless fragments: leftover blocks that look like file content
        runs, cur = [], None
        for i in pool:
            if i in used or lab[i] not in FILE_TYPES:
                cur = None
                continue
            if cur and cur["type"] == lab[i] and i == cur["end"]:
                cur["end"] = i + 1
                cur["conf"].append(cf[i])
            else:
                cur = {"type": lab[i], "start": i, "end": i + 1, "conf": [cf[i]]}
                runs.append(cur)
        fn, _ = fragnet()
        frags = []
        for r in runs:
            data = m[r["start"] * B:r["end"] * B]
            ev = jpeg_evidence(data) if r["type"] == "jpeg" else None
            feat = (fn.features(data) if fn else np.bincount(np.frombuffer(data, np.uint8), minlength=256) / len(data))
            frags.append({"id": uuid.uuid4().hex[:10], "type": r["type"], "offset": r["start"] * B,
                          "length": (r["end"] - r["start"]) * B, "blocks": r["end"] - r["start"],
                          "has_header": False, "entropy": round(entropy(data), 3),
                          "jpeg_structure": None if ev is None else round(ev, 3),
                          "confidence": type_confidence(float(np.mean(r["conf"])), r["type"], data, ev),
                          "_feat": np.asarray(feat, dtype=np.float64)})
        # 3. association: same type, within the search window, near-identical statistics
        groups, parent = [], list(range(len(frags)))

        def root(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        links = []
        for a in range(len(frags)):
            for b in range(a + 1, len(frags)):
                fa, fb = frags[a], frags[b]
                if fa["type"] != fb["type"] or abs(fb["offset"] - fa["offset"]) > WINDOW * B:
                    continue
                va, vb = fa["_feat"], fb["_feat"]
                sim = float(va @ vb / (np.linalg.norm(va) * np.linalg.norm(vb) + 1e-12))
                if sim > 0.97:
                    parent[root(b)] = root(a)
                    links.append((a, b, sim))
        bygroup: dict[int, list[int]] = {}
        for i in range(len(frags)):
            bygroup.setdefault(root(i), []).append(i)
        for members in bygroup.values():
            if len(members) < 2:
                continue
            sims = [s for a, b, s in links if a in members and b in members]
            gid = uuid.uuid4().hex[:8]
            for i in members:
                frags[i]["group"] = gid
            groups.append({"id": gid, "type": frags[members[0]]["type"], "fragments": [frags[i]["id"] for i in members],
                           "similarity": round(min(sims), 4),
                           "note": "possibly parts of one file: same type, close together, near-identical byte statistics"})
        for f in frags:
            f.pop("_feat")
    counts: dict[str, int] = {}
    for l in labels:
        counts[l] = counts.get(l, 0) + 1
    high = sum(1 for i in pool if i not in used and lab[i] in HIGH_ENTROPY)
    return {"block_bytes": B, "high_entropy_blocks": high,
            "high_entropy_note": "compressed, encrypted or random data; its type cannot be proven without a header", "blocks_examined": len(pool), "blocks_skipped_claimed": len(claimed_blocks),
            "labels": counts, **cinfo, "files": files, "fragments": frags, "groups": groups}
