#!/usr/bin/env python3
"""gates.py - block-boundary decision rules evaluated on the results csv.

usage: gates.py <gate> [--csv results/results.csv] [--log results/gates.log] [--budget-remaining N ...]

  G1  after E1-AES:  all 3 models have H0 kat_pass >= 4/5 on AES
        -> {"n_aria_seed": 7 if true else 5}
  G2  after E1:      exists (alg, model) with pass(H2) - pass(H0) >= 0.3
        -> {"harness_effect": bool, "mean_sensor_calls": float,
            "action": "proceed" | "rerun_H2_strict" | "skip_E2_expand_E4"}
  G3  before E2:     Haiku H2 pass rate < 0.2 on every algorithm -> drop Haiku
  G5  before each block: budget guard (see --runs-left, --limit-left, --rate)
        -> {"n_override": 3 or None}
  G6  continuous-failure check on the last rows -> {"pause": bool}

Every evaluation is appended to gates.log as one JSON line with its evidence.
Only rows with status in {ok, max_turns} (i.e. the model actually ran) and
stage != pilot/S0 are used; failed/timeout rows are reported as missing.
"""
import argparse
import csv
import json
import os
import sys
import time
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS = ("claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5")
ALGS = ("aes", "aria", "seed")
VALID = {"ok", "max_turns"}


def model_key(m):
    for k in ("haiku", "sonnet", "opus"):
        if k in (m or ""):
            return k
    return m


def load(csv_path, include_pilot=False):
    if not os.path.exists(csv_path):
        return []
    with open(csv_path, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    out = []
    for r in rows:
        if not include_pilot and (r.get("stage") in ("S0", "pilot") or str(r.get("seed")) == "0"):
            continue
        out.append(r)
    return out


def pass_rate(rows, **where):
    sel = [r for r in rows if all(str(r.get(k)) == str(v) for k, v in where.items()) and r.get("status") in VALID]
    if not sel:
        return None, 0
    return sum(1 for r in sel if r.get("kat_pass") == "1") / len(sel), len(sel)


def g1(rows):
    detail = {}
    ok = True
    for m in ("haiku", "sonnet", "opus"):
        sel = [r for r in rows if r["block"] == "E1" and r["alg"] == "aes" and r["harness"] == "H0"
               and model_key(r["model"]) == m and r["status"] in VALID]
        p = sum(1 for r in sel if r["kat_pass"] == "1")
        detail[m] = {"pass": p, "n": len(sel)}
        if len(sel) == 0 or p / len(sel) < 0.8:
            ok = False
    return {"gate": "G1", "ceiling": ok, "n_aria_seed": 7 if ok else 5, "detail": detail}


def g2(rows, threshold=0.3):
    e1 = [r for r in rows if r["block"] == "E1"]
    best, found = None, False
    for a in ALGS:
        for m in ("haiku", "sonnet", "opus"):
            sub = [r for r in e1 if r["alg"] == a and model_key(r["model"]) == m]
            p0, n0 = pass_rate(sub, harness="H0")
            p2, n2 = pass_rate(sub, harness="H2")
            if p0 is None or p2 is None:
                continue
            d = p2 - p0
            if best is None or d > best["delta"]:
                best = {"alg": a, "model": m, "H0": p0, "H2": p2, "delta": d, "n": [n0, n2]}
            if d >= threshold:
                found = True
    h2 = [r for r in e1 if r["harness"] == "H2" and r["status"] in VALID and r.get("sensor_calls") not in ("", None)]
    mean_sc = (sum(float(r["sensor_calls"]) for r in h2) / len(h2)) if h2 else None
    if found:
        action = "proceed"
    elif mean_sc is not None and mean_sc < 1:
        action = "rerun_H2_strict"
    else:
        action = "skip_E2_expand_E4"
    return {"gate": "G2", "harness_effect": found, "best": best, "mean_sensor_calls": mean_sc, "action": action}


def g3(rows):
    detail = {}
    drop = True
    for a in ALGS:
        p, n = pass_rate([r for r in rows if r["block"] == "E1" and model_key(r["model"]) == "haiku"], alg=a, harness="H2")
        detail[a] = {"pass_rate": p, "n": n}
        if p is None or p >= 0.2:
            drop = False
    return {"gate": "G3", "drop_haiku": drop, "detail": detail}


def g5(rows, runs_left, limit_left, rate):
    """rate = fraction of the subscription window consumed per run (from S0);
    limit_left = fraction of the window still available before reset."""
    if runs_left is None or limit_left is None or rate is None:
        return {"gate": "G5", "n_override": None, "reason": "no budget inputs"}
    need = runs_left * rate
    over = need > limit_left
    return {"gate": "G5", "n_override": 3 if over else None, "needed": need, "available": limit_left,
            "runs_left": runs_left, "rate_per_run": rate}


def g6(rows, window=5, max_error_rate=0.3, lookback=10):
    """rows must be in execution order (csv append order), pilot rows included."""
    tail = rows[-lookback:] if rows else []
    consecutive = 0
    for r in reversed(rows):
        if r.get("status") in ("failed", "timeout", "error"):
            consecutive += 1
        else:
            break
    err_rate = (sum(1 for r in tail if r.get("status") in ("failed", "error")) / len(tail)) if tail else 0.0
    pause = consecutive >= window or (len(tail) >= lookback and err_rate > max_error_rate)
    return {"gate": "G6", "pause": pause, "consecutive_failures": consecutive, "recent_error_rate": err_rate}


def evaluate(gate, csv_path, **kw):
    if gate == "G6":
        rows = load(csv_path, include_pilot=True)
        res = g6(rows)
    else:
        rows = load(csv_path)
        res = {"G1": g1, "G2": g2, "G3": g3}.get(gate, lambda r: None)(rows) if gate != "G5" else \
            g5(rows, kw.get("runs_left"), kw.get("limit_left"), kw.get("rate"))
    res["evaluated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    res["rows_used"] = len(rows)
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("gate", choices=["G1", "G2", "G3", "G5", "G6"])
    ap.add_argument("--csv", default=os.path.join(ROOT, "results", "results.csv"))
    ap.add_argument("--log", default=os.path.join(ROOT, "results", "gates.log"))
    ap.add_argument("--runs-left", type=int)
    ap.add_argument("--limit-left", type=float)
    ap.add_argument("--rate", type=float)
    a = ap.parse_args()
    res = evaluate(a.gate, a.csv, runs_left=a.runs_left, limit_left=a.limit_left, rate=a.rate)
    os.makedirs(os.path.dirname(a.log), exist_ok=True)
    with open(a.log, "a", encoding="utf-8") as f:
        f.write(json.dumps(res) + "\n")
    print(json.dumps(res))


if __name__ == "__main__":
    main()
