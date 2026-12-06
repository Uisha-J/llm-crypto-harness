#!/usr/bin/env python3
"""o2_regrade.py - secondary endpoint (decision 2026-12-06 B): re-run the frozen leak sensor on every
graded masked candidate (E3 S3 + E5 S4, 135 files) with the candidate compiled at -O2 instead of -O0.

usage: python -I scripts/o2_regrade.py [--opt O2] [--traces 100] [--only <substring>]
writes results/o2-regrade/<run_id>.json and results/o2-regrade/summary.csv (resumable: existing
JSON files are skipped).
"""
import argparse
import csv
import glob
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "eval"))
import leak  # noqa: E402

OUT = os.path.join(ROOT, "results", "o2-regrade")
COLS = ["run_id", "block", "harness", "model", "alg", "seed", "opt", "status", "leakage", "enc_pts", "dec_pts",
        "enc_max_t", "dec_max_t", "enc_timing", "dec_timing", "enc_steps", "dec_steps", "n_per_group", "error", "seconds"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--opt", default="O2")
    ap.add_argument("--traces", type=int, default=100)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    runs = sorted(glob.glob(os.path.join(ROOT, "runs", "E3", "S3-*")) + glob.glob(os.path.join(ROOT, "runs", "E5", "S4-*")))
    rows = []
    for d in runs:
        rid = os.path.basename(d)
        if a.only and a.only not in rid:
            continue
        meta = json.load(open(os.path.join(d, "meta.json"), encoding="utf-8-sig"))
        jp = os.path.join(OUT, rid + ".json")
        if os.path.exists(jp):
            res = json.load(open(jp, encoding="utf-8"))
            secs = res.get("_seconds")
        else:
            t0 = time.time()
            res = leak.leak(meta["alg"], os.path.join(d, "work", f"{meta['alg']}.c"), traces=a.traces, opt=a.opt)
            secs = round(time.time() - t0, 1)
            res["_seconds"] = secs
            res["_run_id"] = rid
            res["_opt"] = a.opt
            with open(jp, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(res, fh, indent=1)
        e = res.get("enc") or {}
        dd = res.get("dec") or {}
        row = dict(run_id=rid, block=meta["block"], harness=meta["harness"], model=meta["model"], alg=meta["alg"],
                   seed=meta["seed"], opt=a.opt, status=res.get("status"), leakage=res.get("leakage"),
                   enc_pts=e.get("leaky_points"), dec_pts=dd.get("leaky_points"),
                   enc_max_t=max(e.get("max_t") or [0]), dec_max_t=max(dd.get("max_t") or [0]),
                   enc_timing=e.get("timing_leak"), dec_timing=dd.get("timing_leak"),
                   enc_steps=e.get("steps_used"), dec_steps=dd.get("steps_used"), n_per_group=e.get("n_per_group"),
                   error=res.get("error"), seconds=secs)
        rows.append(row)
        print(f"{rid}: status={row['status']} leakage={row['leakage']} pts={row['enc_pts']}/{row['dec_pts']} "
              f"max_t={row['enc_max_t']}/{row['dec_max_t']} timing={row['enc_timing']}/{row['dec_timing']} "
              f"steps={row['enc_steps']} in {secs}s", flush=True)
    with open(os.path.join(OUT, "summary.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print("done", len(rows))


if __name__ == "__main__":
    main()
