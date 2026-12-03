#!/usr/bin/env python3
"""matrix.py - enumerate the runs of one stage (experiment-design-v2 / handoff section 1).

usage: matrix.py --stage S0|S1|S2|S3|S4 [--n-aria-seed 5|7] [--drop-haiku] [--n-override N]
                 [--h2-strict] [--blocks E1,E4,...]

Prints a JSON list of {"block","harness","model","alg","target","seed"} in
block order E1 -> E4 -> E2 -> E3 -> E5 (E1 sub-ordered aes, aria, seed so that G1 can
run after the AES cells).  Duplicates (same harness, model, alg, target, seed)
are removed - E4's H2 x sonnet x aria seeds 1..5 are shared with E1.
"""
import argparse
import json

MODELS = ["haiku", "sonnet", "opus"]
ALGS = ["aes", "aria", "seed"]


def e1(seeds, models, n_aria_seed=5):
    out = []
    for alg in ALGS:
        ss = [s for s in seeds if alg == "aes" or s <= n_aria_seed]
        if alg != "aes" and n_aria_seed > 5:
            ss = sorted(set(ss) | set(range(6, n_aria_seed + 1)))
        for h in ("H0", "H1", "H2"):
            for m in models:
                for s in ss:
                    out.append(dict(block="E1", harness=h, model=m, alg=alg, target="plain", seed=s))
    return out


def e4(seeds10):
    out = []
    for h in ("H2-min", "H2-full"):
        for s in seeds10:
            out.append(dict(block="E4", harness=h, model="sonnet", alg="aria", target="plain", seed=s))
    for s in seeds10:
        out.append(dict(block="E4", harness="H2", model="sonnet", alg="aria", target="plain", seed=s))
    return out


def e2(seeds, models):
    return [dict(block="E2", harness=h, model=m, alg=a, target="avx2", seed=s)
            for a in ALGS for h in ("H2", "H3") for m in models for s in seeds]


def e3(seeds, models):
    return [dict(block="E3", harness=h, model=m, alg=a, target="masked", seed=s)
            for a in ALGS for h in ("H2", "H4") for m in models for s in seeds]


def e5(seeds, models):
    # follow-up to E3 (decision 2026-11-28): H4 with the sensor as a black box
    return [dict(block="E5", harness="H4-blind", model=m, alg=a, target="masked", seed=s)
            for a in ALGS for m in models for s in seeds]


def build(stage, n_aria_seed=5, drop_haiku=False, n_override=None, h2_strict=False, blocks=None):
    models = [m for m in MODELS if not (drop_haiku and m == "haiku")]
    runs = []
    if stage == "S0":
        for h in ("H0", "H1", "H2"):
            runs.append(dict(block="E1", harness=h, model="sonnet", alg="aes", target="plain", seed=0))
        for h in ("H2-min", "H2-full"):
            runs.append(dict(block="E4", harness=h, model="sonnet", alg="aria", target="plain", seed=0))
    elif stage == "S1":
        runs += e1([1, 2], MODELS)
    elif stage == "S2":
        runs += e1([3, 4, 5], MODELS, n_aria_seed)
        runs += e4(list(range(1, 11)))
        seeds = list(range(1, (n_override or 5) + 1))
        runs += e2(seeds, models)
    elif stage == "S3":
        seeds = list(range(1, (n_override or 5) + 1))
        runs += e3(seeds, models)
    elif stage == "S4":
        seeds = list(range(1, (n_override or 5) + 1))
        runs += e5(seeds, models)
    if h2_strict:
        runs += [dict(block="E1", harness="H2-strict", model=m, alg=a, target="plain", seed=s)
                 for a in ALGS for m in MODELS for s in range(1, 6)]
    # dedupe on the generation key, keep first (so shared E1/E4 runs stay in E1)
    seen, out = set(), []
    for r in runs:
        k = (r["harness"], r["model"], r["alg"], r["target"], r["seed"])
        if k in seen:
            continue
        seen.add(k)
        out.append(r)
    if blocks:
        out = [r for r in out if r["block"] in blocks]
    order = {"E1": 0, "E4": 1, "E2": 2, "E3": 3, "E5": 4}
    out.sort(key=lambda r: (order[r["block"]], ALGS.index(r["alg"]) if r["block"] == "E1" else 0))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", required=True, choices=["S0", "S1", "S2", "S3", "S4"])
    ap.add_argument("--n-aria-seed", type=int, default=5)
    ap.add_argument("--drop-haiku", action="store_true")
    ap.add_argument("--n-override", type=int)
    ap.add_argument("--h2-strict", action="store_true")
    ap.add_argument("--blocks")
    a = ap.parse_args()
    blocks = a.blocks.split(",") if a.blocks else None
    runs = build(a.stage, a.n_aria_seed, a.drop_haiku, a.n_override, a.h2_strict, blocks)
    print(json.dumps(runs))


if __name__ == "__main__":
    main()
