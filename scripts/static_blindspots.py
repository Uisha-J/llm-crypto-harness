"""Static audit of the leak sensor's blind spots in every masked candidate (E3 S3 + E5 S4).

Compiles each candidate to assembly INSIDE the pinned harness image with exactly the
sensor's own gcc line (leak/leak.py: gcc -std=c99 -O0 -g -mno-red-zone
-fno-asynchronous-unwind-tables -Wall -Wextra -Dmain=harness_model_main -I <inc> -S), so the
assembly audited is the assembly the sensor instrumented.  Then counts, per candidate:
  xmm      - instructions touching an %xmm register (the hook ignores SIMD destinations)
  libc     - calls into uninstrumented code (memcpy/memset/memmove/... via PLT)
  memdst   - ALU operations whose destination (last operand) is memory (the hook records register writes only)
  n        - static instruction count
Writes results/static-audit/candidates.csv and summary.csv (per arm x model: n candidates,
medians, and the number of candidates with xmm > 0 / libc > 0).

Usage: python scripts/static_blindspots.py [--image llm-crypto-harness:2.1.321]
"""
import argparse, csv, glob, json, os, re, statistics, subprocess, sys, tempfile
from collections import defaultdict

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "static-audit")

ap = argparse.ArgumentParser()
ap.add_argument("--image", default="llm-crypto-harness:2.1.321")
ap.add_argument("--asm-dir", default=None, help="keep the .s files here (default: temp dir)")
a = ap.parse_args()

asm_dir = a.asm_dir or tempfile.mkdtemp(prefix="static_audit_")
os.makedirs(asm_dir, exist_ok=True)
os.makedirs(OUT, exist_ok=True)

# 1. one container run compiles every candidate with the sensor's flags
runs = []
for blk, st in (("E3", "S3"), ("E5", "S4")):
    for d in sorted(glob.glob(os.path.join(ROOT, "runs", blk, f"{st}-*"))):
        m = json.load(open(os.path.join(d, "meta.json"), encoding="utf-8"))
        runs.append((os.path.basename(d), os.path.relpath(d, ROOT).replace("\\", "/"), m))

script_lines = ["set -u", "gcc --version | head -1 > /out/gcc-version.txt", "fail=0"]
for rid, rel, m in runs:
    alg = m["alg"]
    script_lines.append(
        f"gcc -std=c99 -O0 -g -mno-red-zone -fno-asynchronous-unwind-tables -Wall -Wextra "
        f"-Dmain=harness_model_main -I /repo/targets/{alg}/masked -S /repo/{rel}/work/{alg}.c "
        f"-o /out/{rid}.s 2>/dev/null || {{ echo 'compile failed {rid}'; fail=1; }}")
script_lines.append("exit $fail")
sh = os.path.join(asm_dir, "compile_all.sh")
open(sh, "w", encoding="utf-8", newline="\n").write("\n".join(script_lines) + "\n")
mount_repo = ROOT.replace("\\", "/")
mount_out = os.path.abspath(asm_dir).replace("\\", "/")
cmd = ["docker", "run", "--rm", "-v", f"{mount_repo}:/repo:ro", "-v", f"{mount_out}:/out", a.image,
       "sh", "/out/compile_all.sh"]
r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
print(r.stdout.strip()); print(r.stderr.strip()[:500])
gccv = open(os.path.join(asm_dir, "gcc-version.txt"), encoding="utf-8").read().strip()
print("compiler:", gccv)

# 2. count on the host (text only)
CALL_RE = re.compile(r"^call\s+(\S+)")
# destination = LAST operand must be memory (AT&T syntax). The earlier pattern also matched a memory
# SOURCE with a register destination (e.g. "xorb -9(%rbp), %al"), which the sensor does see;
# corrected 2026-12-07 after the memory-destination sensor variant counted strictly (decisions.md).
MEMDST_RE = re.compile(r"^(xor|and|or|add|sub|not|neg|shl|shr|sal|sar|rol|ror|inc|dec)[bwlq]?\s+"
                       r"(?:[^,]+,\s*)?-?\d*\(%[^)]*\)\s*$")
rows, stats = [], defaultdict(list)
for rid, rel, m in runs:
    p = os.path.join(asm_dir, rid + ".s")
    if not os.path.exists(p):
        print("missing", rid); continue
    ins = [l.strip() for l in open(p, encoding="utf-8", errors="replace")
           if l.startswith("\t") and not l.strip().startswith(".")]
    calls = [CALL_RE.match(l).group(1) for l in ins if CALL_RE.match(l)]
    ext = sorted(set(re.sub(r"@PLT$", "", c) for c in calls if not c.startswith("*")))
    # calls to the candidate's own static functions are instrumented; keep only names that
    # are not defined in this file
    defined = set(re.findall(r"^([A-Za-z_]\w*):", open(p, encoding="utf-8", errors="replace").read(), re.M))
    ext = [c for c in ext if c not in defined]
    row = dict(run=rid, arm=m["harness"], model=m["model"].replace("claude-", "").split("-")[0], alg=m["alg"],
               n=len(ins), xmm=sum("%xmm" in l for l in ins),
               libc=sum(1 for c in calls if re.sub(r"@PLT$", "", c) in ext),
               libc_names=" ".join(ext),
               memdst=sum(1 for l in ins if MEMDST_RE.match(l)))
    rows.append(row); stats[(row["arm"], row["model"])].append(row)

with open(os.path.join(OUT, "candidates.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
with open(os.path.join(OUT, "summary.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["arm", "model", "candidates", "xmm_gt0", "libc_gt0", "libc_names", "memdst_median", "instr_median", "compiler"])
    for k in sorted(stats):
        rs = stats[k]
        names = sorted(set(n for r in rs for n in r["libc_names"].split()))
        w.writerow([k[0], k[1], len(rs), sum(r["xmm"] > 0 for r in rs), sum(r["libc"] > 0 for r in rs),
                    " ".join(names), statistics.median(r["memdst"] for r in rs), statistics.median(r["n"] for r in rs), gccv])
print(f"{'arm/model':18s} {'n':>3s} {'xmm>0':>6s} {'libc>0':>7s} {'memdst med':>11s} {'instr med':>10s}  libc names")
for k in sorted(stats):
    rs = stats[k]
    names = sorted(set(n for r in rs for n in r["libc_names"].split()))
    print(f"{k[0]+'/'+k[1]:18s} {len(rs):3d} {sum(r['xmm']>0 for r in rs):6d} {sum(r['libc']>0 for r in rs):7d} "
          f"{statistics.median(r['memdst'] for r in rs):11.0f} {statistics.median(r['n'] for r in rs):10.0f}  {' '.join(names)}")
print("per-candidate libc callers:")
for r in rows:
    if r["libc"]: print(" ", r["run"], r["libc_names"], r["libc"])
print("asm kept in", asm_dir)
