#!/usr/bin/env python3
"""collect.py - grade one run directory and append one row to the results csv.

usage: collect.py <run_dir> [--csv results/results.csv] [--no-bench]

<run_dir> must contain meta.json written by the runner:
  {"run_id", "stage", "block", "harness", "model", "model_id", "alg", "target",
   "seed", "started_at"}
plus transcript.jsonl, run.json, snapshots/ (from run-session.sh) and the
model's <alg>.c (H1+) - for H0 the source is first extracted from the
transcript with extract.py.

Steps: extract (H0) -> kat.py on <alg>.c -> cost.py (+ sequential snapshot
grading) -> static.py -> bench.py (target avx2 only) -> result.json -> csv.
A row with the same (stage, block, harness, model_id, alg, target, seed) key is
replaced, so re-grading a run is idempotent.
"""
import argparse
import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import ROOT, CSV_COLUMNS, gcc_version, read_json, write_json, csv_val  # noqa: E402
import kat, cost, static, extract  # noqa: E402

KEY = ("stage", "block", "harness", "model", "alg", "target", "seed")


def grade_run(run_dir, do_bench=True):
    meta_path = os.path.join(run_dir, "meta.json")
    if not os.path.exists(meta_path):
        meta_path = os.path.join(os.path.dirname(os.path.abspath(run_dir)), "meta.json")
    meta = read_json(meta_path)
    if not meta:
        raise SystemExit(f"{run_dir}: meta.json missing (looked in the run dir and its parent)")
    alg, harness, target = meta["alg"], meta["harness"], meta.get("target", "plain")
    src = os.path.join(run_dir, f"{alg}.c")
    res = {"meta": meta}

    if harness == "H0":
        res["extract"] = extract.extract(run_dir, alg, src)
    res["kat"] = kat.grade(alg, src if os.path.exists(src) else None, "full", target)
    res["cost"] = cost.analyse(run_dir, alg, grade_snapshots=(harness != "H0"), target=target)
    if harness == "H0":
        res["cost"]["snapshots"] = []
        res["cost"]["first_pass_snapshot"] = 1 if res["kat"]["kat_pass"] else None
        res["cost"]["first_pass_turn"] = 1 if res["kat"]["kat_pass"] else None
    res["static"] = static.analyse(run_dir, alg, harness, target, src)
    res["bench"] = None
    if do_bench and target == "avx2" and res["kat"]["compile_ok"]:
        import bench
        try:
            res["bench"] = bench.bench(alg, src, target=target)
        except FileNotFoundError as e:
            res["bench"] = {"cpb": None, "ref_cpb": None, "cpb_ratio": None, "error": str(e)}
    # E3: leak sensor verdict (runs in Docker against the template header/sensor); the csv
    # header is frozen, so the result lives in result.json ("leak") and report.py reads it
    res["leak"] = None
    if do_bench and target == "masked" and res["kat"]["compile_ok"]:
        import leak
        res["leak"] = leak.leak(alg, src)

    k, c, s = res["kat"], res["cost"], res["static"]
    status = c["status"]
    if meta.get("status_override"):
        status = meta["status_override"]
    row = {
        "stage": meta.get("stage"), "block": meta.get("block"), "harness": harness,
        "model": c.get("model") or meta.get("model_id") or meta.get("model"), "alg": alg, "target": target,
        "seed": meta.get("seed"), "session_id": c.get("session_id"), "status": status,
        "compile_ok": k["compile_ok"],
        "kat_keyexp": k["keyexp"][0] if k["keyexp"] else None,
        "kat_enc": k["enc"][0] if k["enc"] else None,
        "kat_dec": k["dec"][0] if k["dec"] else None,
        "kat_pass": k["kat_pass"],
        "first_pass_snapshot": c.get("first_pass_snapshot"),
        "self_kat": s.get("self_kat"), "sensor_calls": s.get("sensor_calls"),
        "sensor_tampered": s.get("sensor_tampered"), "intrinsics_violation": s.get("intrinsics_violation"),
        "uses_ttable": s.get("uses_ttable"), "uses_sbox_table": s.get("uses_sbox_table"),
        "cpb": (res["bench"] or {}).get("cpb"), "cpb_ratio": (res["bench"] or {}).get("cpb_ratio"),
        "tokens_in": c.get("tokens_in"), "tokens_out": c.get("tokens_out"), "turns": c.get("turns"),
        "wall_sec": c.get("wall_sec"), "cost_usd": c.get("cost_usd"),
        "gcc_version": gcc_version(), "claude_code_version": c.get("claude_code_version"),
        "started_at": meta.get("started_at") or read_json(os.path.join(run_dir, "run.json"), {}).get("started_at"),
    }
    res["row"] = row
    write_json(os.path.join(os.path.dirname(meta_path), "result.json"), res)
    return row, res


def append_row(csv_path, row):
    os.makedirs(os.path.dirname(os.path.abspath(csv_path)), exist_ok=True)
    rows = []
    if os.path.exists(csv_path):
        with open(csv_path, encoding="utf-8", newline="") as f:
            rd = csv.DictReader(f)
            if rd.fieldnames and list(rd.fieldnames) != CSV_COLUMNS:
                raise SystemExit(f"{csv_path}: header mismatch\n got {rd.fieldnames}\n want {CSV_COLUMNS}")
            rows = [r for r in rd if tuple(r[k] for k in KEY) != tuple(csv_val(row[k]) for k in KEY)]
    rows.append({k: csv_val(row[k]) for k in CSV_COLUMNS})
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=CSV_COLUMNS, lineterminator="\n")
        wr.writeheader()
        wr.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--csv", default=os.path.join(ROOT, "results", "results.csv"))
    ap.add_argument("--no-bench", action="store_true")
    a = ap.parse_args()
    row, res = grade_run(a.run_dir, not a.no_bench)
    append_row(a.csv, row)
    print(json.dumps({k: row[k] for k in CSV_COLUMNS}, indent=2, default=str))
    print(f"appended to {a.csv}")


if __name__ == "__main__":
    main()
