#!/usr/bin/env python3
"""test_gates.py - unit tests for gates.py on synthetic csv files (section 4.4 check)."""
import csv
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "eval"))
import gates  # noqa: E402
from common import CSV_COLUMNS  # noqa: E402

MODEL = {"haiku": "claude-haiku-5-5", "sonnet": "claude-sonnet-5-5", "opus": "claude-opus-5-5"}


def write_csv(rows):
    path = os.path.join(tempfile.mkdtemp(prefix="gates_"), "results.csv")
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLUMNS, lineterminator="\n")
        w.writeheader()
        for r in rows:
            full = {k: "" for k in CSV_COLUMNS}
            full.update(r)
            w.writerow(full)
    return path


def row(block, h, m, alg, seed, kat_pass, status="ok", sensor_calls=1, stage="S1"):
    return {"stage": stage, "block": block, "harness": h, "model": MODEL[m], "alg": alg, "target": "plain",
            "seed": seed, "status": status, "kat_pass": "1" if kat_pass else "0", "sensor_calls": sensor_calls}


def e1_rows(h0_pass, h2_pass, sensor_calls=1):
    """h0_pass/h2_pass: dict (alg, model) -> number of passes out of 5."""
    rows = []
    for alg in gates.ALGS:
        for m in MODEL:
            for s in range(1, 6):
                rows.append(row("E1", "H0", m, alg, s, s <= h0_pass.get((alg, m), 0)))
                rows.append(row("E1", "H1", m, alg, s, s <= h2_pass.get((alg, m), 0)))
                rows.append(row("E1", "H2", m, alg, s, s <= h2_pass.get((alg, m), 0), sensor_calls=sensor_calls))
    return rows


def main():
    checks = []
    # ---- G1: ceiling true / false, pilot rows ignored
    all5 = {(a, m): 5 for a in gates.ALGS for m in MODEL}
    rows = e1_rows(all5, all5) + [row("E1", "H0", "haiku", "aes", 0, False, stage="S0")]
    r = gates.evaluate("G1", write_csv(rows))
    checks.append(("G1 ceiling (all models 5/5, pilot ignored) -> n=7", r["ceiling"] is True and r["n_aria_seed"] == 7))
    low = dict(all5); low[("aes", "haiku")] = 3
    r = gates.evaluate("G1", write_csv(e1_rows(low, all5)))
    checks.append(("G1 haiku 3/5 -> no ceiling, n=5", r["ceiling"] is False and r["n_aria_seed"] == 5))
    r = gates.evaluate("G1", write_csv([]))
    checks.append(("G1 empty csv -> no ceiling", r["ceiling"] is False))

    # ---- G2: three branches
    h0 = {(a, m): 1 for a in gates.ALGS for m in MODEL}
    h2 = dict(h0); h2[("aria", "sonnet")] = 4          # delta 0.6 on one cell
    r = gates.evaluate("G2", write_csv(e1_rows(h0, h2)))
    checks.append(("G2 delta 0.6 -> proceed", r["harness_effect"] is True and r["action"] == "proceed"))
    h2b = dict(h0); h2b[("aria", "sonnet")] = 2        # delta 0.2, sensor_calls 0
    r = gates.evaluate("G2", write_csv(e1_rows(h0, h2b, sensor_calls=0)))
    checks.append(("G2 delta 0.2 + mean sensor_calls 0 -> rerun_H2_strict",
                   r["harness_effect"] is False and r["action"] == "rerun_H2_strict"))
    r = gates.evaluate("G2", write_csv(e1_rows(h0, h2b, sensor_calls=3)))
    checks.append(("G2 delta 0.2 + sensor_calls 3 -> skip_E2_expand_E4",
                   r["harness_effect"] is False and r["action"] == "skip_E2_expand_E4"))

    # ---- G3
    weak = dict(all5)
    for a in gates.ALGS:
        weak[(a, "haiku")] = 0
    r = gates.evaluate("G3", write_csv(e1_rows(all5, weak)))
    checks.append(("G3 haiku 0/5 everywhere -> drop", r["drop_haiku"] is True))
    weak[("seed", "haiku")] = 2
    r = gates.evaluate("G3", write_csv(e1_rows(all5, weak)))
    checks.append(("G3 haiku 2/5 on seed -> keep", r["drop_haiku"] is False))

    # ---- G5
    r = gates.evaluate("G5", write_csv([]), runs_left=100, limit_left=0.5, rate=0.01)
    checks.append(("G5 100 runs x 1% = 100% > 50% -> N=3", r["n_override"] == 3))
    r = gates.evaluate("G5", write_csv([]), runs_left=40, limit_left=0.5, rate=0.01)
    checks.append(("G5 40 runs x 1% = 40% <= 50% -> no override", r["n_override"] is None))

    # ---- G6
    rows = [row("E1", "H2", "sonnet", "aes", s, True) for s in range(1, 6)] + \
           [row("E1", "H2", "sonnet", "aes", s, False, status="failed") for s in range(6, 11)]
    r = gates.evaluate("G6", write_csv(rows))
    checks.append(("G6 five consecutive failures -> pause", r["pause"] is True and r["consecutive_failures"] == 5))
    rows = [row("E1", "H2", "sonnet", "aes", s, True) for s in range(1, 10)] + [row("E1", "H2", "sonnet", "aes", 10, False, status="failed")]
    r = gates.evaluate("G6", write_csv(rows))
    checks.append(("G6 one failure -> no pause", r["pause"] is False))

    bad = [c for c, ok in checks if not ok]
    for c, ok in checks:
        print(("PASS " if ok else "FAIL ") + c)
    print(f"\n{len(checks) - len(bad)}/{len(checks)} gate checks passed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
