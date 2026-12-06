#!/usr/bin/env python3
"""diag_ct_xtime.py - diagnostic (decision 2026-12-06 A): the three masked candidates whose trace
length depends on the input all use the branchy xtime `(a & 0x80) ? 0x1b : 0`. Replace only that
expression by the branch-free `0x1b & (0 - (a >> 7))` and re-run the frozen sensor (-O0, N = 100).

writes results/diag-ct-xtime/<run_id>.{patched.c,json} and prints original vs patched verdicts.
"""
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "eval"))
import leak  # noqa: E402

OUT = os.path.join(ROOT, "results", "diag-ct-xtime")
RUNS = ["runs/E3/S3-E3-H2-sonnet-aes-masked-4", "runs/E3/S3-E3-H2-sonnet-aes-masked-5",
        "runs/E5/S4-E5-H4-blind-sonnet-aes-masked-4"]
PAT = re.compile(r"\(\(a & 0x80\) \? 0x1b : 0\)")


def main():
    os.makedirs(OUT, exist_ok=True)
    for rel in RUNS:
        d = os.path.join(ROOT, rel)
        rid = os.path.basename(d)
        src = open(os.path.join(d, "work", "aes.c"), encoding="utf-8").read()
        n = len(PAT.findall(src))
        patched = PAT.sub("(0x1b & (0 - (a >> 7)))", src)
        assert n == 1 and patched != src, (rid, n)
        pp = os.path.join(OUT, rid + ".patched.c")
        with open(pp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(patched)
        orig = json.load(open(os.path.join(d, "result.json"), encoding="utf-8-sig"))["leak"]
        res = leak.leak("aes", pp, traces=100)
        with open(os.path.join(OUT, rid + ".json"), "w", encoding="utf-8", newline="\n") as fh:
            json.dump(res, fh, indent=1)

        def s(l):
            e, dd = l.get("enc") or {}, l.get("dec") or {}
            return (f"leak={l.get('leakage')} enc pts={e.get('leaky_points')} max_t={e.get('max_t')} "
                    f"len={e.get('len')} | dec pts={dd.get('leaky_points')} max_t={dd.get('max_t')} len={dd.get('len')}")
        print(f"== {rid}\n  original: {s(orig)}\n  patched : {s(res)}", flush=True)
        for p in (res.get("enc") or {}).get("top", [])[:4] + (res.get("dec") or {}).get("top", [])[:4]:
            print("    ", p.get("where"), p.get("reg"), p.get("t"))


if __name__ == "__main__":
    main()
