"""figures.py - paper figures from results/results.csv and runs/*/result.json.

usage: python -I paper/figures.py      (writes paper/fig-*.pdf and .png)
"""
import csv
import glob
import json
import os
import statistics

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "paper")
MODELS = [("claude-haiku-5-5", "Haiku"), ("claude-sonnet-5-5", "Sonnet"), ("claude-opus-5-5", "Opus")]
GREY = ["#bbbbbb", "#777777", "#222222"]

plt.rcParams.update({"font.size": 9, "font.family": "serif", "axes.spines.top": False, "axes.spines.right": False})

rows = list(csv.DictReader(open(os.path.join(ROOT, "results", "results.csv"), encoding="utf-8")))
rows = [r for r in rows if r["stage"] != "S0"]


def save(fig, name):
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(OUT, f"{name}.{ext}"), bbox_inches="tight", dpi=200)
    plt.close(fig)
    print("wrote", name)


# ---------- Figure 1: E2 ticks/byte ratio by model and harness ----------
fig, ax = plt.subplots(figsize=(4.6, 2.6))
pos = 0
ticks, labels = [], []
for mi, (mid, mname) in enumerate(MODELS):
    for hi, h in enumerate(("H2", "H3")):
        xs = [float(r["cpb_ratio"]) for r in rows if r["block"] == "E2" and r["harness"] == h
              and r["model"] == mid and r["cpb_ratio"]]
        jitter = [pos + (i - len(xs) / 2) * 0.012 for i in range(len(xs))]
        ax.scatter(jitter, xs, s=12, color=GREY[mi], marker="o" if h == "H2" else "s",
                   facecolors="none" if h == "H2" else GREY[mi], linewidths=0.8, zorder=3)
        med = statistics.median(xs)
        ax.hlines(med, pos - 0.18, pos + 0.18, color="black", linewidth=1.2, zorder=4)
        ticks.append(pos)
        labels.append(f"{mname}\n{h}")
        pos += 1
    pos += 0.5
ax.axhline(1.0, color="black", linestyle=":", linewidth=0.8)
ax.set_yscale("log")
ax.set_ylabel("TSC ticks per byte\n(candidate / scalar reference)")
ax.set_xticks(ticks)
ax.set_xticklabels(labels)
ax.set_ylim(0.06, 3)
ax.text(ticks[-1] + 0.3, 1.02, "baseline", fontsize=7, va="bottom", ha="right")
save(fig, "fig-e2-ratio")

# ---------- Figure 2: E3/E5 - trace length per model and arm, and leak counts ----------
steps = {}
for blk, st in (("E3", "S3"), ("E5", "S4")):
    for d in glob.glob(os.path.join(ROOT, "runs", blk, f"{st}-*")):
        rj = os.path.join(d, "result.json")
        if not os.path.exists(rj):
            continue
        res = json.load(open(rj, encoding="utf-8"))
        m = json.load(open(os.path.join(d, "meta.json"), encoding="utf-8"))
        enc = ((res.get("leak") or {}).get("enc") or {}).get("steps_used")
        if enc:
            steps.setdefault((m["harness"], m["model"]), []).append(enc)

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(6.6, 2.7), gridspec_kw={"width_ratios": [1, 2.1], "wspace": 0.45})
arms = ["H2", "H4", "H4-blind"]
first = [4, 0, 3]   # sensor verdicts on the first draft (as reported)
final = [2, 0, 1]   # confirmed after the audit of Section 5.4.1
x = range(len(arms))
ax1.bar([i - 0.18 for i in x], first, width=0.36, color="#bbbbbb", label="sensor verdict")
ax1.bar([i + 0.18 for i in x], final, width=0.36, color="#222222", label="confirmed")
for i in x:
    ax1.text(i - 0.18, first[i] + 0.08, str(first[i]), ha="center", fontsize=7)
    ax1.text(i + 0.18, final[i] + 0.08, str(final[i]), ha="center", fontsize=7)
ax1.set_xticks(list(x))
ax1.set_xticklabels(["H2", "H4", "H4-blind"], fontsize=8)
ax1.set_ylabel("first drafts reported leaking (of 45)")
ax1.set_yticks([0, 1, 2, 3, 4])
ax1.set_ylim(0, 4.8)
ax1.legend(fontsize=7, frameon=False, loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.12))

pos = 0
ticks, labels = [], []
for mi, (mid, mname) in enumerate(MODELS):
    for h in arms:
        xs = steps.get((h, mname.lower()), [])
        if not xs:
            continue
        jitter = [pos + (i - len(xs) / 2) * 0.015 for i in range(len(xs))]
        ax2.scatter(jitter, xs, s=10, color=GREY[mi], linewidths=0.6, zorder=3,
                    marker={"H2": "o", "H4": "s", "H4-blind": "^"}[h],
                    facecolors="none" if h == "H2" else GREY[mi])
        ax2.hlines(statistics.median(xs), pos - 0.2, pos + 0.2, color="black", linewidth=1.2, zorder=4)
        ticks.append(pos)
        labels.append(h.replace("H4-blind", "H4-\nblind"))
        pos += 1
    ax2.text(pos - 2, 3.2e7, mname, ha="center", fontsize=8)
    pos += 0.6
ax2.set_yscale("log")
ax2.set_ylabel(r"instructions per encryption (-$\mathtt{O0}$)")
ax2.set_xticks(ticks)
ax2.set_xticklabels(labels, fontsize=7)
ax2.set_ylim(2e4, 6e7)
save(fig, "fig-e3-e5")

# ---------- Figure 3: E1 pass rates ----------
fig, ax = plt.subplots(figsize=(4.6, 2.2))
levels = ["H0", "H1", "H2"]
w = 0.25
for mi, (mid, mname) in enumerate(MODELS):
    vals = []
    for h in levels:
        rs = [r for r in rows if r["block"] == "E1" and r["harness"] == h and r["model"] == mid]
        vals.append(100 * sum(r["kat_pass"] == "1" for r in rs) / len(rs))
    ax.bar([i + (mi - 1) * w for i in range(3)], vals, width=w, color=GREY[mi], label=mname)
    for i, v in enumerate(vals):
        ax.text(i + (mi - 1) * w, v + 1.5, f"{v:.0f}", ha="center", fontsize=6)
ax.set_xticks(range(3))
ax.set_xticklabels(["H0: no tools", "H1: compiler", "H2: compiler + KAT"])
ax.set_ylabel("KAT pass (%)")
ax.set_ylim(0, 112)
ax.legend(fontsize=7, frameon=False, loc="upper center", ncol=3, bbox_to_anchor=(0.5, 1.14))
save(fig, "fig-e1-pass")
