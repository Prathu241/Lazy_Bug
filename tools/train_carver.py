"""Train FragNet, the block classifier used by the carver.

    python -m tools.train_carver                 (default: ~45 files per class)
    python -m tools.train_carver --per-class 60

Runs on the CPU, offline, in a few minutes.  Files are split before blocks are
cut, so no block from a test file is ever seen in training -- otherwise the
accuracy would be flattered by two halves of the same file.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.carve import BLOCK, CLASSES, MODEL_PATH, FragNet, feature_matrix  # noqa: E402
from tools import synth_blocks  # noqa: E402


def build(per_class: int, seed: int):
    """Generate files, cut them into blocks, keep the file each block came from."""
    X, y, gid = [], [], []
    with tempfile.TemporaryDirectory() as tmp:
        for fid, (name, data) in enumerate(synth_blocks.generate(per_class, tmp, seed)):
            blocks = [data[i:i + BLOCK] for i in range(0, len(data), BLOCK)]
            blocks = [b for b in blocks if len(b) == BLOCK]      # drop the tail
            if not blocks:
                continue
            if len(blocks) > 120:                     # cap so big files don't dominate
                step = len(blocks) // 120
                blocks = blocks[::step][:120]
            X.append(feature_matrix(blocks))
            y += [CLASSES.index(name)] * len(blocks)
            gid += [fid] * len(blocks)
            if fid % 50 == 0:
                print(f"  {fid} files...", flush=True)
    return np.concatenate(X), np.array(y), np.array(gid)


def train(Xtr, ytr, hidden=96, epochs=60, lr=3e-3, batch=256, seed=7):
    rng = np.random.default_rng(seed)
    n, d = Xtr.shape
    k = len(CLASSES)
    w1 = (rng.standard_normal((d, hidden)) * np.sqrt(2.0 / d)).astype(np.float32)
    b1 = np.zeros(hidden, np.float32)
    w2 = (rng.standard_normal((hidden, k)) * np.sqrt(2.0 / hidden)).astype(np.float32)
    b2 = np.zeros(k, np.float32)
    params = [w1, b1, w2, b2]
    m = [np.zeros_like(p) for p in params]
    v = [np.zeros_like(p) for p in params]
    t = 0
    Y = np.eye(k, dtype=np.float32)[ytr]

    for ep in range(epochs):
        order = rng.permutation(n)
        loss_sum = 0.0
        for s in range(0, n, batch):
            idx = order[s:s + batch]
            x, yy = Xtr[idx], Y[idx]
            h_pre = x @ w1 + b1
            h = np.maximum(h_pre, 0.0)
            z = h @ w2 + b2
            z = z - z.max(axis=1, keepdims=True)
            e = np.exp(z)
            p = e / e.sum(axis=1, keepdims=True)
            loss_sum += float(-np.log(np.clip((p * yy).sum(1), 1e-9, None)).mean()) * len(idx)

            dz = (p - yy) / len(idx)
            gw2 = h.T @ dz
            gb2 = dz.sum(0)
            dh = (dz @ w2.T) * (h_pre > 0)
            gw1 = x.T @ dh
            gb1 = dh.sum(0)

            t += 1
            for pi, (par, g) in enumerate(zip(params, [gw1, gb1, gw2, gb2])):
                m[pi] = 0.9 * m[pi] + 0.1 * g
                v[pi] = 0.999 * v[pi] + 0.001 * (g * g)
                par -= lr * (m[pi] / (1 - 0.9 ** t)) / (np.sqrt(v[pi] / (1 - 0.999 ** t)) + 1e-8)
        if ep % 10 == 0 or ep == epochs - 1:
            print(f"  epoch {ep:3d}  loss {loss_sum / n:.4f}", flush=True)
    return w1, b1, w2, b2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-class", type=int, default=45)
    ap.add_argument("--epochs", type=int, default=60)
    ap.add_argument("--seed", type=int, default=20261223)
    a = ap.parse_args()

    t0 = time.time()
    print(f"Generating synthetic files ({a.per_class} per class, {len(CLASSES)} classes)...")
    X, y, gid = build(a.per_class, a.seed)
    print(f"  {X.shape[0]} blocks of {BLOCK} bytes from {gid.max() + 1} files")

    # split by file, not by block
    rng = np.random.default_rng(a.seed)
    files = np.unique(gid)
    rng.shuffle(files)
    test_files = set(files[: max(1, len(files) // 5)].tolist())
    te = np.array([g in test_files for g in gid])
    tr = ~te
    print(f"  train {tr.sum()} blocks / test {te.sum()} blocks (held-out files)")

    # balance the training blocks: a 3 MB SQLite file yields far more blocks
    # than a 60 KB JPEG, and an unbalanced set teaches the net to guess the
    # common class.
    tr_idx = np.flatnonzero(tr)
    per = [np.flatnonzero(y[tr_idx] == c) for c in range(len(CLASSES))]
    cap = int(np.median([len(p) for p in per if len(p)]))
    keep = []
    for p in per:
        if len(p) == 0:
            continue
        keep.append(p if len(p) <= cap else rng.choice(p, cap, replace=False))
    tr = np.zeros_like(tr)
    tr[tr_idx[np.concatenate(keep)]] = True
    print(f"  balanced to {tr.sum()} training blocks (cap {cap} per class)")

    mu = X[tr].mean(0)
    sd = X[tr].std(0) + 1e-6
    Xs = ((X - mu) / sd).astype(np.float32)

    print("Training...")
    w1, b1, w2, b2 = train(Xs[tr], y[tr], epochs=a.epochs)

    net = FragNet(w1, b1, w2, b2, mu.astype(np.float32), sd.astype(np.float32))
    pred, prob = net.predict(X[te])
    acc = float((pred == y[te]).mean())
    conf = np.zeros((len(CLASSES), len(CLASSES)), int)
    for t_, p_ in zip(y[te], pred):
        conf[t_, p_] += 1

    print(f"\nHeld-out accuracy: {acc * 100:.1f}%\n")
    w = max(len(c) for c in CLASSES)
    print(" " * (w + 2) + " ".join(f"{c[:5]:>5}" for c in CLASSES))
    per_class = {}
    for i, c in enumerate(CLASSES):
        row = conf[i]
        tot = row.sum()
        per_class[c] = round(float(row[i] / tot), 3) if tot else None
        print(f"{c:>{w}}  " + " ".join(f"{v:>5}" for v in row) +
              (f"   recall {row[i] / tot * 100:5.1f}%" if tot else ""))

    net.meta = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "architecture": f"{X.shape[1]}-{w1.shape[1]}-{len(CLASSES)} MLP (ReLU), numpy, CPU",
        "parameters": int(w1.size + b1.size + w2.size + b2.size),
        "training": {
            "source": "synthetic files generated locally by tools/synth_blocks.py",
            "files": int(gid.max() + 1), "blocks": int(tr.sum()),
            "epochs": a.epochs, "seed": a.seed, "split": "by file (no block leakage)",
        },
        "heldout_accuracy": round(acc, 4),
        "heldout_recall_by_class": per_class,
    }
    digest = net.save(MODEL_PATH)
    print(f"\nSaved {MODEL_PATH}")
    print(f"SHA-256 {digest}")
    print(f"Took {time.time() - t0:.0f}s. Pin it: python -m app.modelguard pin")


if __name__ == "__main__":
    main()
