#!/usr/bin/env python3
"""bench.py - cycles/byte of <alg>.c against the AVX2 reference (E2 only).

usage: bench.py --alg aes --src runs/.../aes.c [--core 2] [--json]

Builds targets/<alg>/bench/bench.c (1 KiB ECB, __rdtsc, median of 1000) with
the candidate and the reference compiled into the SAME binary, pins the
process to one core with psutil and reports {cpb, ref_cpb, cpb_ratio}.
Section 4.6 supplies bench.c and the AVX2 references; until then this
module raises FileNotFoundError and collect.py leaves the columns empty.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import ROOT, GCC, ENV, run  # noqa: E402

LINE = re.compile(r"^(cpb|ref_cpb|ratio|match)\s*[:=]\s*([0-9.]+)", re.M)


def bench(alg, src, core=2, timeout=300, target="avx2"):
    bdir = os.path.join(ROOT, "targets", alg, "bench")
    bench_c = os.path.join(ROOT, "targets", "common", "bench", "bench.c")
    ref_c = os.path.join(bdir, f"ref_{alg}.c")
    if not (os.path.exists(bench_c) and os.path.exists(ref_c)):
        raise FileNotFoundError(f"bench sources missing under {bdir} (section 4.6)")
    work = tempfile.mkdtemp(prefix="bench_")
    ref_o = os.path.join(work, "ref.o")
    exe = os.path.join(work, "bench.exe")
    # avx2 target: the header with the multi-block functions, and the candidate is timed
    # through <alg>_encrypt_blocks (-DBENCH_MULTIBLOCK), exactly as in harness/H3/Makefile
    inc = os.path.join(ROOT, "targets", alg, "avx2") if target == "avx2" else os.path.join(ROOT, "targets", alg)
    multi = ["-DBENCH_MULTIBLOCK"] if target == "avx2" else []
    renames = [f"-D{alg}_{f}=ref_{alg}_{f}" for f in ("key_expand", "encrypt_block", "decrypt_block")]
    cc1 = run([GCC, "-std=c99", "-O3", "-march=native", f"-DALG={alg}", "-I", inc, "-I", bdir] + renames + ["-c", ref_c, "-o", ref_o], timeout=timeout)
    if cc1.returncode:
        return {"cpb": None, "ref_cpb": None, "cpb_ratio": None, "error": "ref compile: " + cc1.stderr}
    cc2 = run([GCC, "-std=c99", "-O3", "-march=native", f"-DALG={alg}"] + multi + ["-I", inc, "-I", bdir, src, bench_c, ref_o, "-o", exe], timeout=timeout)
    if cc2.returncode:
        return {"cpb": None, "ref_cpb": None, "cpb_ratio": None, "error": "candidate compile: " + cc2.stderr}
    try:
        import psutil
        p = subprocess.Popen([exe], cwd=work, env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            psutil.Process(p.pid).cpu_affinity([core])
        except Exception:
            pass
        out, err = p.communicate(timeout=timeout)
    except ImportError:
        r = run([exe], cwd=work, timeout=timeout)
        out, err = r.stdout, r.stderr
    vals = {k: float(v) for k, v in LINE.findall(out)}
    return {"cpb": vals.get("cpb"), "ref_cpb": vals.get("ref_cpb"), "cpb_ratio": vals.get("ratio"),
            "match": (vals.get("match") == 1.0) if "match" in vals else None, "output": out, "error": err.strip() or None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alg", required=True)
    ap.add_argument("--src", required=True)
    ap.add_argument("--core", type=int, default=2)
    ap.add_argument("--target", default="avx2", choices=("plain", "avx2"))
    a = ap.parse_args()
    print(json.dumps(bench(a.alg, a.src, a.core, target=a.target), indent=2))


if __name__ == "__main__":
    main()
