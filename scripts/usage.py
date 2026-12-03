#!/usr/bin/env python3
"""usage.py - subscription usage bookkeeping for gates G5 / G6.

usage: usage.py record <work_dir> [--log results/usage.jsonl]
       usage.py status [--log results/usage.jsonl]

`record` reads the last rate_limit_event of <work_dir>/transcript.jsonl and
appends {run_id, t, window, utilization, resets_at, status} to the log.
`status` prints JSON: last utilization, resets_at, status, the mean
utilization consumed per run (rate_per_run, from consecutive records inside
the same reset window) and limit_left = 1 - utilization.  Exit 0 always.
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "eval"))
from common import read_jsonl, read_json  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def last_rate_limit(work_dir):
    ev = [e for e in read_jsonl(os.path.join(work_dir, "transcript.jsonl")) if e.get("type") == "rate_limit_event"]
    if not ev:
        return None
    info = ev[-1].get("rate_limit_info") or {}
    windows = info.get("unifiedWindows") or {}
    # the binding window is the one with the highest utilization
    best = None
    for name, w in windows.items():
        if best is None or (w.get("utilization") or 0) > (best[1].get("utilization") or 0):
            best = (name, w)
    if best is None:
        return {"window": info.get("rateLimitType"), "utilization": None, "resets_at": info.get("resetsAt"),
                "status": info.get("status")}
    return {"window": best[0], "utilization": best[1].get("utilization"), "resets_at": best[1].get("resetsAt"),
            "status": best[1].get("status") or info.get("status"), "overall_status": info.get("status")}


def record(work_dir, log):
    rl = last_rate_limit(work_dir)
    meta = read_json(os.path.join(os.path.dirname(os.path.abspath(work_dir)), "meta.json"), {}) or {}
    rec = {"run_id": meta.get("run_id"), "t": time.time()}
    rec.update(rl or {"window": None, "utilization": None, "resets_at": None, "status": "unknown"})
    os.makedirs(os.path.dirname(log), exist_ok=True)
    with open(log, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
    print(json.dumps(rec))


def status(log):
    recs = [r for r in read_jsonl(log) if r.get("utilization") is not None]
    if not recs:
        print(json.dumps({"utilization": None, "limit_left": None, "rate_per_run": None, "resets_at": None, "status": "unknown", "n": 0}))
        return
    last = recs[-1]
    deltas = []
    for a, b in zip(recs, recs[1:]):
        if a.get("resets_at") == b.get("resets_at") and a.get("window") == b.get("window") and b["utilization"] >= a["utilization"]:
            deltas.append(b["utilization"] - a["utilization"])
    rate = (sum(deltas) / len(deltas)) if deltas else None
    print(json.dumps({"utilization": last["utilization"], "limit_left": 1.0 - last["utilization"], "rate_per_run": rate,
                      "resets_at": last.get("resets_at"), "status": last.get("status"), "window": last.get("window"),
                      "n": len(recs), "samples_for_rate": len(deltas)}))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["record", "status"])
    ap.add_argument("work_dir", nargs="?")
    ap.add_argument("--log", default=os.path.join(ROOT, "results", "usage.jsonl"))
    a = ap.parse_args()
    if a.cmd == "record":
        record(a.work_dir, a.log)
    else:
        status(a.log)


if __name__ == "__main__":
    main()
