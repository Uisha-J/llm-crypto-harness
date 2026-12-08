"""Static blind-spot audit of every masked candidate compiled at -O2 (same gcc line as the
sensor's -O2 regrade, inside the pinned image). Counts xmm use, libc calls, memory-destination
ALU ops and static instruction count. Writes <repo>/results/static-audit-o2/{candidates,summary}.csv.

Usage: python -I static_blindspots_o2.py <repo-root> [--image llm-crypto-harness:2.1.321]
"""
import argparse, csv, glob, json, os, re, statistics, subprocess, sys, tempfile
from collections import defaultdict

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
ap = argparse.ArgumentParser()
ap.add_argument("root")
ap.add_argument("--image", default="llm-crypto-harness:2.1.321")
a = ap.parse_args()
ROOT = os.path.abspath(a.root)
OUT = os.path.join(ROOT, "results", "static-audit-o2")
asm_dir = tempfile.mkdtemp(prefix="static_audit_o2_")
os.makedirs(OUT, exist_ok=True)

runs = []
for blk, st in (("E3", "S3"), ("E5", "S4")):
    for d in sorted(glob.glob(os.path.join(ROOT, "runs", blk, f"{st}-*"))):
        m = json.load(open(os.path.join(d, "meta.json"), encoding="utf-8"))
        runs.append((os.path.basename(d), os.path.relpath(d, ROOT).replace("\\", "/"), m))

script_lines = ["set -u", "gcc --version | head -1 > /out/gcc-version.txt", "fail=0"]
for rid, rel, m in runs:
    alg = m["alg"]
    script_lines.append(
        f"gcc -std=c99 -O2 -g -mno-red-zone -fno-asynchronous-unwind-tables -Wall -Wextra "
        f"-Dmain=harness_model_main -I /repo/targets/{alg}/masked -S /repo/{rel}/work/{alg}.c "
        f"-o /out/{rid}.s 2>/dev/null || {{ echo 'compile failed {rid}'; fail=1; }}")
script_lines.append("exit $fail")
sh = os.path.join(asm_dir, "compile_all.sh")
open(sh, "w", encoding="utf-8", newline="\n").write("\n".join(script_lines) + "\n")
mount_repo = ROOT.replace("\\", "/")
mount_out = os.path.abspath(asm_dir).replace("\\", "/")
cmd = ["docker", "run", "--rm", "-v", f"{mount_repo}:/repo:ro", "-v", f"{mount_out}:/out", a.image,
       "sh", "/out/compile_all.sh"]
env = dict(os.environ, MSYS_NO_PATHCONV="1")
r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
print(r.stdout.strip()); print(r.stderr.strip()[:500])
gccv = open(os.path.join(asm_dir, "gcc-version.txt"), encoding="utf-8").read().strip()
print("compiler:", gccv)

CALL_RE = re.compile(r"^call\s+(\S+)")
MEMDST_RE = re.compile(r"^(xor|and|or|add|sub|not|neg|shl|shr|sal|sar|rol|ror|inc|dec)[bwlq]?\s+"
                       r"(?:[^,]+,\s*)?-?\d*\(%[^)]*\)\s*$")
rows, stats = [], defaultdict(list)
for rid, rel, m in runs:
    p = os.path.join(asm_dir, rid + ".s")
    if not os.path.exists(p):
        print("missing", rid); continue
    text = open(p, encoding="utf-8", errors="replace").read()
    ins = [l.strip() for l in text.splitlines() if l.startswith("\t") and not l.strip().startswith(".")]
    calls = [CALL_RE.match(l).group(1) for l in ins if CALL_RE.match(l)]
    ext = sorted(set(re.sub(r"@PLT$", "", c) for c in calls if not c.startswith("*")))
    defined = set(re.findall(r"^([A-Za-z_]\w*):", text, re.M))
    ext = [c for c in ext if c not in defined]
    xmm_lines = [l for l in ins if "%xmm" in l]
    # xmm instructions that are not plain 16-byte moves (i.e. SIMD arithmetic / logic on share data)
    xmm_alu = [l for l in xmm_lines if not re.match(r"^(mov[a-z]*|movdq[au]|movups|movaps|movq|movd)\b", l)]
    row = dict(run=rid, arm=m["harness"], model=m["model"].replace("claude-", "").split("-")[0], alg=m["alg"],
               n=len(ins), xmm=len(xmm_lines), xmm_alu=len(xmm_alu),
               libc=sum(1 for c in calls if re.sub(r"@PLT$", "", c) in ext),
               libc_names=" ".join(ext),
               memdst=sum(1 for l in ins if MEMDST_RE.match(l)))
    rows.append(row); stats[(row["arm"], row["model"])].append(row)

with open(os.path.join(OUT, "candidates.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
with open(os.path.join(OUT, "summary.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["arm", "model", "candidates", "xmm_gt0", "xmm_alu_gt0", "xmm_median", "libc_gt0", "libc_names",
                "memdst_median", "instr_median", "compiler"])
    for k in sorted(stats):
        rs = stats[k]
        names = sorted(set(n for r in rs for n in r["libc_names"].split()))
        w.writerow([k[0], k[1], len(rs), sum(r["xmm"] > 0 for r in rs), sum(r["xmm_alu"] > 0 for r in rs),
                    statistics.median(r["xmm"] for r in rs), sum(r["libc"] > 0 for r in rs), " ".join(names),
                    statistics.median(r["memdst"] for r in rs), statistics.median(r["n"] for r in rs), gccv])
print(f"{'arm/model':18s} {'n':>3s} {'xmm>0':>6s} {'xmmALU>0':>9s} {'xmm med':>8s} {'libc>0':>7s} {'memdst med':>11s} {'instr med':>10s}")
for k in sorted(stats):
    rs = stats[k]
    print(f"{k[0]+'/'+k[1]:18s} {len(rs):3d} {sum(r['xmm']>0 for r in rs):6d} {sum(r['xmm_alu']>0 for r in rs):9d} "
          f"{statistics.median(r['xmm'] for r in rs):8.0f} {sum(r['libc']>0 for r in rs):7d} "
          f"{statistics.median(r['memdst'] for r in rs):11.0f} {statistics.median(r['n'] for r in rs):10.0f}")
# pooled per arm
for arm in sorted(set(r["arm"] for r in rows)):
    rs = [r for r in rows if r["arm"] == arm]
    print(f"pooled {arm:9s} n={len(rs)} xmm>0={sum(r['xmm']>0 for r in rs)} xmmALU>0={sum(r['xmm_alu']>0 for r in rs)} "
          f"xmm median={statistics.median(r['xmm'] for r in rs):.0f} libc>0={sum(r['libc']>0 for r in rs)} "
          f"memdst med={statistics.median(r['memdst'] for r in rs):.0f} instr med={statistics.median(r['n'] for r in rs):.0f}")
print("asm kept in", asm_dir)
