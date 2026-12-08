#!/usr/bin/env python3
"""aligned_regrade.py - post-hoc audit (2026-12-08): re-run selected masked candidates under the
ADDRESS-ALIGNED VARIANT of the leak sensor (targets/common/leak-aligned/), which matches traces by
(instruction address, occurrence) instead of by trace index, and test the trace-length distributions
of the fixed and random groups.

Default set: the three candidates whose trace length varies between calls (the two Sonnet/AES H2
candidates reported as leaking and the Sonnet/AES H4-blind seed 4 candidate), plus two constant-length
controls (the Opus/ARIA H2 seed 5 recombination, which must keep its 37/31 points, and a clean Opus/AES
H4 candidate, which must stay clean).

Runs inside the pinned image through eval/leak.py (never host gcc).  The frozen sensor is untouched.
usage: python -I scripts/aligned_regrade.py [--traces 100] [--only <substring>]
writes results/aligned-regrade/<run_id>.json and summary.csv (resumable).
"""
import argparse
import csv
import json
import os
import sys
import time

import numpy as np
from scipy import stats

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "eval"))
import leak  # noqa: E402

OUT = os.path.join(ROOT, "results", "aligned-regrade")
SENSOR = os.path.join(ROOT, "targets", "common", "leak-aligned")
RUNS = [
    "runs/E3/S3-E3-H2-opus-aria-masked-5",
    "runs/E3/S3-E3-H4-opus-aes-masked-1",
    "runs/E3/S3-E3-H2-sonnet-aes-masked-4",
    "runs/E3/S3-E3-H2-sonnet-aes-masked-5",
    "runs/E5/S4-E5-H4-blind-sonnet-aes-masked-4",
]
COLS = ["run_id", "phase", "frozen_pts", "frozen_max_t", "n", "slots", "partial_slots", "leaky_full", "leaky_partial",
        "max_t_full", "max_t_partial", "max_presence_z", "len_fixed", "len_random", "ks_p", "mw_p", "lattice_fixed",
        "lattice_random", "lattice_fisher_p", "seconds"]


def length_tests(d):
    """Two-sample tests on the per-trace instruction counts, pooled over the two sets."""
    f = np.array(d["lengths"]["fixed"]).ravel()
    r = np.array(d["lengths"]["random"]).ravel()
    out = {}
    if f.min() == f.max() == r.min() == r.max():
        return dict(ks_p=1.0, mw_p=1.0, lattice_fixed="", lattice_random="", lattice_fisher_p=1.0)
    out["ks_p"] = round(float(stats.ks_2samp(f, r).pvalue), 4)
    out["mw_p"] = round(float(stats.mannwhitneyu(f, r, alternative="two-sided").pvalue), 4)
    # parity structure: do the lengths of a group lie on a lattice of step 4 from the group's minimum?
    base = min(f.min(), r.min())
    lf = int(np.sum((f - base) % 4 == 0)); lr = int(np.sum((r - base) % 4 == 0))
    out["lattice_fixed"] = f"{lf}/{len(f)}"
    out["lattice_random"] = f"{lr}/{len(r)}"
    out["lattice_fisher_p"] = round(float(stats.fisher_exact([[lf, len(f) - lf], [lr, len(r) - lr]])[1]), 6)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--traces", type=int, default=100)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    rows = []
    for rel in RUNS:
        d = os.path.join(ROOT, rel)
        rid = os.path.basename(d)
        if a.only and a.only not in rid:
            continue
        meta = json.load(open(os.path.join(d, "meta.json"), encoding="utf-8-sig"))
        frozen = json.load(open(os.path.join(d, "result.json"), encoding="utf-8-sig"))["leak"]
        jp = os.path.join(OUT, rid + ".json")
        if os.path.exists(jp):
            res = json.load(open(jp, encoding="utf-8"))
            secs = res.get("_seconds")
        else:
            t0 = time.time()
            res = leak.leak(meta["alg"], os.path.join(d, "work", f"{meta['alg']}.c"), traces=a.traces, sensor=SENSOR)
            secs = round(time.time() - t0, 1)
            res["_seconds"] = secs
            res["_run_id"] = rid
            res["_variant"] = "aligned"
            with open(jp, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(res, fh, indent=1)
        if res.get("status") != "ok":
            print(rid, "FAILED", res.get("error"), (res.get("output") or "")[-1500:], flush=True)
            continue
        for ph in ("enc", "dec"):
            p = res[ph]
            lt = length_tests(p)
            row = dict(run_id=rid, phase=ph, frozen_pts=frozen[ph]["leaky_points"], frozen_max_t=max(frozen[ph]["max_t"]),
                       n=p["n_per_group"], slots=p["slots"], partial_slots=p["partial_slots"], leaky_full=p["leaky_full"],
                       leaky_partial=p["leaky_partial"], max_t_full=max(p["max_t"]), max_t_partial=max(p["max_t_partial"]),
                       max_presence_z=p["max_presence_z"], len_fixed=p["len"]["fixed"], len_random=p["len"]["random"],
                       seconds=secs, **lt)
            rows.append(row)
            print(f"{rid} {ph}: frozen {row['frozen_pts']} pts (max|t| {row['frozen_max_t']}) -> aligned slots {row['slots']} "
                  f"(partial {row['partial_slots']}), leaky full {row['leaky_full']} partial {row['leaky_partial']}, "
                  f"max|t| full {row['max_t_full']} partial {row['max_t_partial']}, presence z {row['max_presence_z']}, "
                  f"KS p {lt['ks_p']} MW p {lt['mw_p']} lattice fixed {lt['lattice_fixed']} random {lt['lattice_random']} "
                  f"Fisher p {lt['lattice_fisher_p']} [{secs}s]", flush=True)
            for t in p["top"][:4]:
                print("     ", t.get("where"), t["reg"], t["t"], "cov", t.get("cov"), flush=True)
    with open(os.path.join(OUT, "summary.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print("done", len(rows))


if __name__ == "__main__":
    main()
