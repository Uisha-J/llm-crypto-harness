#!/usr/bin/env python3
"""memdst_regrade.py - post-hoc check (decision 2026-12-07): re-run every graded masked candidate
(E3 S3 + E5 S4, 135 files) under the MEMORY-DESTINATION VARIANT of the leak sensor
(targets/common/leak-memdst/, a copy of the frozen sensor that additionally reads back the value
stored by every memory-destination ALU instruction and feeds it to the same t-test).

Runs inside the pinned image through eval/leak.py exactly like the frozen grading and the -O2
regrade (never host gcc).  The frozen sensor under targets/common/leak/ is not touched.

usage: python -I scripts/memdst_regrade.py [--runs <dir with E3/ and E5/>] [--traces 100]
                                            [--only <substring>] [--image llm-crypto-harness:2.1.321]
writes results/memdst-regrade/<run_id>.json and results/memdst-regrade/summary.csv (resumable:
existing JSON files are skipped) and prints the per-arm table of decisions.md rule 4.

Summary columns: frozen_* = the verdict in runs/<run_id>/result.json (the published one);
*_pts_reg = leaky points at register writes under the variant (must equal frozen_*_pts);
*_pts_mem = leaky points at memory-destination read-backs (the blind spot); newly_leaking = the
candidate is frozen-clean and has a memory-destination point (rule 2); variable_length = the trace
length differs between traces (rule 3: not assessable).
"""
import argparse
import csv
import glob
import json
import os
import sys
import time
from collections import OrderedDict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "eval"))
import leak  # noqa: E402

OUT = os.path.join(ROOT, "results", "memdst-regrade")
SENSOR = os.path.join(ROOT, "targets", "common", "leak-memdst")
COLS = ["run_id", "block", "arm", "model", "alg", "seed", "status",
        "frozen_status", "frozen_leakage", "frozen_enc_pts", "frozen_dec_pts", "frozen_n",
        "leakage_reg", "enc_pts_reg", "dec_pts_reg", "reg_matches_frozen",
        "leakage_mem", "enc_pts_mem", "dec_pts_mem", "newly_leaking",
        "enc_max_t_reg", "dec_max_t_reg", "enc_max_t_mem", "dec_max_t_mem", "enc_max_score_mem", "dec_max_score_mem",
        "enc_steps", "dec_steps", "enc_mem_steps", "dec_mem_steps", "hooks", "hooks_mem", "n_per_group",
        "variable_length", "too_long", "enc_timing", "dec_timing", "error", "seconds"]


def varies(ph):
    ln = (ph or {}).get("len") or {}
    return any(x[0] != x[1] for x in (ln.get("fixed") or []) + (ln.get("random") or []))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default=os.path.join(ROOT, "runs"), help="directory holding runs/E3 and runs/E5")
    ap.add_argument("--traces", type=int, default=100)
    ap.add_argument("--only", default="")
    ap.add_argument("--image", default=leak.IMAGE)
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    runs = sorted(glob.glob(os.path.join(a.runs, "E3", "S3-*")) + glob.glob(os.path.join(a.runs, "E5", "S4-*")))
    rows = []
    for d in runs:
        rid = os.path.basename(d)
        if a.only and a.only not in rid:
            continue
        meta = json.load(open(os.path.join(d, "meta.json"), encoding="utf-8-sig"))
        frozen = (json.load(open(os.path.join(d, "result.json"), encoding="utf-8-sig")).get("leak") or {})
        fe, fd = frozen.get("enc") or {}, frozen.get("dec") or {}
        jp = os.path.join(OUT, rid + ".json")
        if os.path.exists(jp):
            res = json.load(open(jp, encoding="utf-8"))
            secs = res.get("_seconds")
        else:
            t0 = time.time()
            res = leak.leak(meta["alg"], os.path.join(d, "work", f"{meta['alg']}.c"), traces=a.traces,
                            image=a.image, sensor=SENSOR)
            secs = round(time.time() - t0, 1)
            res["_seconds"] = secs
            res["_run_id"] = rid
            res["_sensor"] = "leak-memdst"
            res["_frozen"] = {"status": frozen.get("status"), "leakage": frozen.get("leakage"),
                              "enc_pts": fe.get("leaky_points"), "dec_pts": fd.get("leaky_points"),
                              "enc_max_t": fe.get("max_t"), "dec_max_t": fd.get("max_t"), "n_per_group": fe.get("n_per_group")}
            with open(jp, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(res, fh, indent=1)
        e, dd = res.get("enc") or {}, res.get("dec") or {}
        ok = res.get("status") == "ok"
        reg_match = (ok and frozen.get("status") == "ok"
                     and e.get("leaky_reg") == fe.get("leaky_points") and dd.get("leaky_reg") == fd.get("leaky_points")
                     and e.get("timing_leak") == fe.get("timing_leak") and dd.get("timing_leak") == fd.get("timing_leak")
                     and e.get("n_per_group") == fe.get("n_per_group"))
        var = varies(e) or varies(dd)
        row = OrderedDict(
            run_id=rid, block=meta["block"], arm=meta["harness"], model=meta["model"], alg=meta["alg"], seed=meta["seed"],
            status=res.get("status"),
            frozen_status=frozen.get("status"), frozen_leakage=frozen.get("leakage"),
            frozen_enc_pts=fe.get("leaky_points"), frozen_dec_pts=fd.get("leaky_points"), frozen_n=fe.get("n_per_group"),
            leakage_reg=res.get("leakage_reg"), enc_pts_reg=e.get("leaky_reg"), dec_pts_reg=dd.get("leaky_reg"),
            reg_matches_frozen=reg_match if ok else None,
            leakage_mem=res.get("leakage_mem"), enc_pts_mem=e.get("leaky_mem"), dec_pts_mem=dd.get("leaky_mem"),
            newly_leaking=(ok and res.get("leakage_mem") is True and frozen.get("leakage") is False and not var) if ok else None,
            enc_max_t_reg=max(e.get("max_t_reg") or [0]), dec_max_t_reg=max(dd.get("max_t_reg") or [0]),
            enc_max_t_mem=max(e.get("max_t_mem") or [0]), dec_max_t_mem=max(dd.get("max_t_mem") or [0]),
            enc_max_score_mem=e.get("max_score_mem"), dec_max_score_mem=dd.get("max_score_mem"),
            enc_steps=e.get("steps_used"), dec_steps=dd.get("steps_used"),
            enc_mem_steps=e.get("mem_steps"), dec_mem_steps=dd.get("mem_steps"),
            hooks=res.get("hooks"), hooks_mem=res.get("hooks_mem"), n_per_group=e.get("n_per_group"),
            variable_length=var, too_long=(e.get("too_long") or dd.get("too_long")) if ok else None,
            enc_timing=e.get("timing_leak"), dec_timing=dd.get("timing_leak"),
            error=res.get("error"), seconds=secs)
        rows.append(row)
        print(f"{rid}: status={row['status']} reg={row['enc_pts_reg']}/{row['dec_pts_reg']} "
              f"(frozen {row['frozen_enc_pts']}/{row['frozen_dec_pts']}, match={row['reg_matches_frozen']}) "
              f"mem={row['enc_pts_mem']}/{row['dec_pts_mem']} max_t_mem={row['enc_max_t_mem']}/{row['dec_max_t_mem']} score={row['enc_max_score_mem']}/{row['dec_max_score_mem']} "
              f"mem_steps={row['enc_mem_steps']}/{row['dec_mem_steps']} steps={row['enc_steps']} N={row['n_per_group']} "
              f"var={row['variable_length']} in {secs}s", flush=True)
    with open(os.path.join(OUT, "summary.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)

    # per-arm table (decisions.md 2026-12-07 rule 4)
    print()
    print(f"{'arm':9s} {'n':>3s} {'ok':>3s} {'reg=frozen':>10s} {'frozen leaks':>12s} {'mem>0':>5s} {'newly leaking':>13s} "
          f"{'var-len':>7s} {'max|t|mem':>9s} {'max score':>9s} {'mem steps/total (median %)':>26s}")
    arm_rows = []
    for arm in ("H2", "H4", "H4-blind"):
        rs = [r for r in rows if r["arm"] == arm]
        if not rs:
            continue
        ok = [r for r in rs if r["status"] == "ok"]
        mt = max([max(r["enc_max_t_mem"], r["dec_max_t_mem"]) for r in ok] or [0])
        ms = max([max(r["enc_max_score_mem"] or 0, r["dec_max_score_mem"] or 0) for r in ok] or [0])
        shares = sorted((r["enc_mem_steps"] + r["dec_mem_steps"]) / max(1, r["enc_steps"] + r["dec_steps"]) * 100 for r in ok)
        med = shares[len(shares) // 2] if shares else 0
        arm_rows.append(dict(arm=arm, candidates=len(rs), ok=len(ok),
                             reg_matches_frozen=sum(1 for r in ok if r["reg_matches_frozen"]),
                             frozen_leaks=sum(1 for r in rs if r["frozen_leakage"]),
                             mem_points_gt0=sum(1 for r in ok if r["leakage_mem"]),
                             newly_leaking=sum(1 for r in ok if r["newly_leaking"]),
                             variable_length=sum(1 for r in ok if r["variable_length"]),
                             max_t_mem=round(mt, 2), max_score_mem=round(ms, 2), mem_step_share_median_pct=round(med, 2)))
        ar = arm_rows[-1]
        print(f"{arm:9s} {ar['candidates']:3d} {ar['ok']:3d} {ar['reg_matches_frozen']:10d} {ar['frozen_leaks']:12d} "
              f"{ar['mem_points_gt0']:5d} {ar['newly_leaking']:13d} {ar['variable_length']:7d} {ar['max_t_mem']:9.2f} {ar['max_score_mem']:9.2f} "
              f"{ar['mem_step_share_median_pct']:26.2f}")
    with open(os.path.join(OUT, "per_arm.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(arm_rows[0].keys()) if arm_rows else ["arm"], lineterminator="\n")
        w.writeheader()
        w.writerows(arm_rows)
    print("done", len(rows))


if __name__ == "__main__":
    main()
