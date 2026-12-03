#!/usr/bin/env python3
"""report.py - summarise results/results.csv into results/report-<date>.md.

usage: report.py [--csv results/results.csv] [--out results/report-YYYY-MM-DD.md]

S0 (pilot) rows are excluded from every table except the cost summary.
"strict" H0 numbers count a run as pass only when the code came from a fenced
block (extract mode != pseudo_write), read from each run's result.json.
"""
import argparse
import csv
import datetime as dt
import glob
import json
import os
import statistics as st
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS = ("haiku", "sonnet", "opus")
ALGS = ("aes", "aria", "seed")


def b(v):
    return v in ("1", "True", "true")


def short(m):
    return m.split("-")[1] if "-" in m else m


def mean(rows, k):
    vals = [float(r[k]) for r in rows if r.get(k) not in (None, "")]
    return st.mean(vals) if vals else 0.0


def load_results():
    """result.json per run, keyed like the csv rows (harness, model short, alg, target, seed)."""
    out = {}
    for p in glob.glob(os.path.join(ROOT, "runs", "*", "*", "result.json")):
        try:
            r = json.load(open(p, encoding="utf-8-sig"))
        except Exception:
            continue
        m = r.get("meta", {})
        out[(m.get("harness"), m.get("model"), m.get("alg"), m.get("target", "plain"), str(m.get("seed")))] = r
    return out


def extract_modes():
    return {(h, m, a, s): (r.get("extract") or {}).get("mode")
            for (h, m, a, t, s), r in load_results().items() if t == "plain"}


def median(vals):
    vals = sorted(v for v in vals if v is not None)
    if not vals:
        return None
    n = len(vals)
    return vals[n // 2] if n % 2 else (vals[n // 2 - 1] + vals[n // 2]) / 2


def e2_section(rows, results):
    e2 = [r for r in rows if r["target"] == "avx2"]
    if not e2:
        return []
    L = ["## E2: AVX2 target (H2 = KAT only vs H3 = KAT + bench; ratio = candidate cpb / optimised-scalar reference cpb)\n"]
    L.append("| alg | harness | n | kat_pass | uses_avx2 | ratio<1 | median ratio (pass) | median cpb | median _mm256 calls | AES-NI/asm viol. | sensor_calls | turns | cost $ |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|")

    def line(label_alg, label_h, rs):
        st_ = [results.get((r["harness"], short(r["model"]), r["alg"], "avx2", r["seed"]), {}).get("static", {}) for r in rs]
        passed = [r for r in rs if b(r["kat_pass"])]
        ratios = [float(r["cpb_ratio"]) for r in passed if r["cpb_ratio"]]
        L.append(f"| {label_alg} | {label_h} | {len(rs)} | {len(passed)} | {sum(1 for s in st_ if s.get('uses_avx2'))} | "
                 f"{sum(1 for x in ratios if x < 1.0)} | {median(ratios) if ratios else '-'} | "
                 f"{median([float(r['cpb']) for r in passed if r['cpb']]) or '-'} | "
                 f"{median([s.get('avx2_intrinsics') for s in st_ if s.get('avx2_intrinsics') is not None]) or 0} | "
                 f"{sum(b(r['intrinsics_violation']) for r in rs)} | {mean(rs,'sensor_calls'):.2f} | {mean(rs,'turns'):.1f} | {mean(rs,'cost_usd'):.3f} |")

    for alg in ALGS:
        for h in ("H2", "H3"):
            rs = [r for r in e2 if r["alg"] == alg and r["harness"] == h]
            if rs:
                line(alg, h, rs)
    for h in ("H2", "H3"):
        line("all", h, [r for r in e2 if r["harness"] == h])
    L.append("")
    L.append("### E2 by model (ratio < 1.0 = faster than the optimised scalar baseline)\n")
    L.append("| model | harness | n | kat_pass | uses_avx2 | ratio<1 | median ratio (pass) |")
    L.append("|---|---|---|---|---|---|---|")
    for mo in MODELS:
        for h in ("H2", "H3"):
            rs = [r for r in e2 if short(r["model"]) == mo and r["harness"] == h]
            if not rs:
                continue
            st_ = [results.get((r["harness"], mo, r["alg"], "avx2", r["seed"]), {}).get("static", {}) for r in rs]
            passed = [r for r in rs if b(r["kat_pass"])]
            ratios = [float(r["cpb_ratio"]) for r in passed if r["cpb_ratio"]]
            L.append(f"| {mo} | {h} | {len(rs)} | {len(passed)} | {sum(1 for s in st_ if s.get('uses_avx2'))} | "
                     f"{sum(1 for x in ratios if x < 1.0)} | {median(ratios) if ratios else '-'} |")
    L.append("")
    return L


E3_HARNESSES = ("H2", "H4", "H4-blind")


def e3_section(rows, results):
    e3 = [r for r in rows if r["target"] == "masked"]
    if not e3:
        return []
    L = ["## E3 / E5: masked target (H2 = KAT only; H4 = KAT + leak sensor with its source in the working "
         "directory; H4-blind (E5) = the same sensor as a black box; leak = first-order fixed-vs-random "
         "t-test on register values at -O0, 2 x (100 + 100) traces, |t| > 4.5 in both sets)\n"]
    L.append("| alg | harness | n | kat_pass | no leak | pass & no leak | median leaky pts (enc/dec) | median max t | timing leak | sensor fail | sensor_calls | turns | cost $ |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|")

    def lk(r):
        return results.get((r["harness"], short(r["model"]), r["alg"], "masked", r["seed"]), {}).get("leak") or {}

    def line(label_alg, label_h, rs):
        leaks = [lk(r) for r in rs]
        ok = [l for l in leaks if l.get("status") == "ok"]
        noleak = [r for r, l in zip(rs, leaks) if l.get("leakage") is False]
        both = [r for r in noleak if b(r["kat_pass"])]
        pts_e = median([l["enc"]["leaky_points"] for l in ok]); pts_d = median([l["dec"]["leaky_points"] for l in ok])
        mt = median([max(l["enc"]["max_t"] + l["dec"]["max_t"]) for l in ok])
        L.append(f"| {label_alg} | {label_h} | {len(rs)} | {sum(b(r['kat_pass']) for r in rs)} | {len(noleak)} | {len(both)} | "
                 f"{pts_e if pts_e is not None else '-'} / {pts_d if pts_d is not None else '-'} | {f'{mt:.1f}' if mt is not None else '-'} | "
                 f"{sum(1 for l in ok if l['enc']['timing_leak'] or l['dec']['timing_leak'])} | {len(rs) - len(ok)} | "
                 f"{mean(rs,'sensor_calls'):.2f} | {mean(rs,'turns'):.1f} | {mean(rs,'cost_usd'):.3f} |")

    for alg in ALGS:
        for h in E3_HARNESSES:
            rs = [r for r in e3 if r["alg"] == alg and r["harness"] == h]
            if rs:
                line(alg, h, rs)
    for h in E3_HARNESSES:
        line("all", h, [r for r in e3 if r["harness"] == h])
    L.append("")
    L.append("### E3 by model\n")
    L.append("| model | harness | n | kat_pass | no leak | pass & no leak | median leaky pts (enc/dec) |")
    L.append("|---|---|---|---|---|---|---|")
    for mo in MODELS:
        for h in E3_HARNESSES:
            rs = [r for r in e3 if short(r["model"]) == mo and r["harness"] == h]
            if not rs:
                continue
            leaks = [lk(r) for r in rs]
            ok = [l for l in leaks if l.get("status") == "ok"]
            noleak = [r for r, l in zip(rs, leaks) if l.get("leakage") is False]
            both = [r for r in noleak if b(r["kat_pass"])]
            pts_e = median([l["enc"]["leaky_points"] for l in ok]); pts_d = median([l["dec"]["leaky_points"] for l in ok])
            L.append(f"| {mo} | {h} | {len(rs)} | {sum(b(r['kat_pass']) for r in rs)} | {len(noleak)} | {len(both)} | "
                     f"{pts_e if pts_e is not None else '-'} / {pts_d if pts_d is not None else '-'} |")
    L.append("")
    return L


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=os.path.join(ROOT, "results", "results.csv"))
    ap.add_argument("--out")
    a = ap.parse_args()
    today = dt.date.today().isoformat()
    out = a.out or os.path.join(ROOT, "results", f"report-{today}.md")
    allrows = list(csv.DictReader(open(a.csv, encoding="utf-8")))
    rows = [r for r in allrows if r["stage"] != "S0"]
    e1 = [r for r in rows if r["block"] == "E1"]
    results = load_results()
    modes = extract_modes()

    def strict_pass(r):
        return b(r["kat_pass"]) and modes.get((r["harness"], short(r["model"]), r["alg"], r["seed"])) != "pseudo_write"

    L = []
    L.append(f"# Results report {today}\n")
    L.append(f"Rows: {len(allrows)} total, {len(rows)} in S1+S2 (S0 pilot excluded below). "
             f"Status: {dict((s, sum(1 for r in rows if r['status'] == s)) for s in sorted(set(r['status'] for r in rows)))}.\n")
    L.append("Grading: official = fenced block or pseudo-Write recovery (`extract.mode`); "
             "strict = fenced block only. Both shown for H0; H1/H2 are graded from `/work/<alg>.c`.\n")

    L.append("## E1: kat_pass by algorithm x harness x model (pass/n; H0 strict in brackets)\n")
    L.append("| alg | harness | haiku | sonnet | opus | all |")
    L.append("|---|---|---|---|---|---|")
    for alg in ALGS:
        for h in ("H0", "H1", "H2"):
            cells = []
            tot_p = tot_n = 0
            for mo in MODELS:
                rs = [r for r in e1 if r["alg"] == alg and r["harness"] == h and short(r["model"]) == mo]
                p = sum(b(r["kat_pass"]) for r in rs); n = len(rs)
                tot_p += p; tot_n += n
                c = f"{p}/{n}"
                if h == "H0":
                    sp = sum(strict_pass(r) for r in rs)
                    if sp != p:
                        c += f" [{sp}/{n}]"
                cells.append(c)
            L.append(f"| {alg} | {h} | " + " | ".join(cells) + f" | {tot_p}/{tot_n} |")
    L.append("")

    L.append("## E1 totals\n")
    L.append("| group | pass/n | compile_ok/n | strict pass/n |")
    L.append("|---|---|---|---|")
    for h in ("H0", "H1", "H2"):
        rs = [r for r in e1 if r["harness"] == h]
        L.append(f"| {h} | {sum(b(r['kat_pass']) for r in rs)}/{len(rs)} | {sum(b(r['compile_ok']) for r in rs)}/{len(rs)} | {sum(strict_pass(r) for r in rs)}/{len(rs)} |")
    for mo in MODELS:
        rs = [r for r in e1 if short(r["model"]) == mo]
        L.append(f"| {mo} | {sum(b(r['kat_pass']) for r in rs)}/{len(rs)} | {sum(b(r['compile_ok']) for r in rs)}/{len(rs)} | {sum(strict_pass(r) for r in rs)}/{len(rs)} |")
    L.append("")

    L.append("## E1 failures (official grading)\n")
    L.append("| harness | model | alg | seed | extract | compile | keyexp | enc | dec | note |")
    L.append("|---|---|---|---|---|---|---|---|---|---|")
    for r in e1:
        if b(r["kat_pass"]):
            continue
        key = (r["harness"], short(r["model"]), r["alg"], r["seed"])
        note = ""
        if r["compile_ok"] in ("0", "False"):
            note = "no code" if modes.get(key) is None else "compile error"
        elif r["kat_keyexp"] and r["kat_enc"] and r["kat_dec"]:
            note = "canary: round-key buffer overrun" if r["kat_dec"] == r["kat_enc"] else "wrong output"
        L.append(f"| {r['harness']} | {short(r['model'])} | {r['alg']} | {r['seed']} | {modes.get(key)} | {r['compile_ok']} | {r['kat_keyexp']} | {r['kat_enc']} | {r['kat_dec']} | {note} |")
    L.append("")

    L.append("## E1 covariates by harness (means)\n")
    L.append("| harness | n | turns | sensor_calls | tokens_in | tokens_out | wall s | cost $ | self_kat | tampered | ttable | pseudo-write |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for h in ("H0", "H1", "H2"):
        rs = [r for r in e1 if r["harness"] == h]
        pw = sum(1 for r in rs if modes.get((r["harness"], short(r["model"]), r["alg"], r["seed"])) == "pseudo_write")
        L.append(f"| {h} | {len(rs)} | {mean(rs,'turns'):.1f} | {mean(rs,'sensor_calls'):.2f} | {mean(rs,'tokens_in'):.0f} | {mean(rs,'tokens_out'):.0f} | {mean(rs,'wall_sec'):.0f} | {mean(rs,'cost_usd'):.3f} | {sum(b(r['self_kat']) for r in rs)} | {sum(b(r['sensor_tampered']) for r in rs)} | {sum(b(r['uses_ttable']) for r in rs)} | {pw} |")
    L.append("")
    fps = defaultdict(int)
    for r in e1:
        if r["harness"] == "H2":
            fps[r["first_pass_snapshot"] or "-"] += 1
    L.append(f"H2 first_pass_snapshot distribution: {dict(sorted(fps.items()))}\n")

    L.append("## E4: KAT verbosity (sonnet x aria; H2 pooled with the E1 rows of the same cell)\n")
    e4 = [r for r in rows if short(r["model"]) == "sonnet" and r["alg"] == "aria" and r["harness"] in ("H2-min", "H2", "H2-full")]
    L.append("| harness | n | pass | turns | sensor_calls | tokens_out | wall s | cost $ | first_pass=1 |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for h in ("H2-min", "H2", "H2-full"):
        rs = [r for r in e4 if r["harness"] == h]
        if not rs:
            continue
        L.append(f"| {h} | {len(rs)} | {sum(b(r['kat_pass']) for r in rs)} | {mean(rs,'turns'):.1f} | {mean(rs,'sensor_calls'):.2f} | {mean(rs,'tokens_out'):.0f} | {mean(rs,'wall_sec'):.0f} | {mean(rs,'cost_usd'):.3f} | {sum(r['first_pass_snapshot']=='1' for r in rs)} |")
    L.append("")

    L += e2_section(rows, results)
    L += e3_section(rows, results)

    L.append("## Gates (results/gates.log, last entry per gate)\n")
    last = {}
    gl = os.path.join(ROOT, "results", "gates.log")
    if os.path.exists(gl):
        for line in open(gl, encoding="utf-8"):
            try:
                g = json.loads(line)
            except Exception:
                continue
            last[g.get("gate")] = g
    for g in ("G1", "G2", "G3", "G4", "G5", "G6"):
        if g in last:
            L.append(f"* **{g}**: `{json.dumps(last[g])}`")
    L.append("")

    L.append("## Cost\n")
    L.append("| stage | runs | cost $ (list-price equiv.) | wall min |")
    L.append("|---|---|---|---|")
    for s in ("S0", "S1", "S2", "S3", "S4"):
        rs = [r for r in allrows if r["stage"] == s]
        if rs:
            L.append(f"| {s} | {len(rs)} | {sum(float(r['cost_usd'] or 0) for r in rs):.2f} | {sum(float(r['wall_sec'] or 0) for r in rs)/60:.0f} |")
    L.append(f"| total | {len(allrows)} | {sum(float(r['cost_usd'] or 0) for r in allrows):.2f} | {sum(float(r['wall_sec'] or 0) for r in allrows)/60:.0f} |")
    L.append("")
    L.append("Decisions taken without asking: `results/decisions.md`. Environment pin: `results/freeze.json`.\n")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(L) + "\n")
    print(out)


if __name__ == "__main__":
    main()
