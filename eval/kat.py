#!/usr/bin/env python3
"""kat.py - independent KAT grading of one <alg>.c with the pinned ucrt64 gcc.

usage: kat.py --alg aes --src runs/.../aes.c [--verbosity mid] [--json]

Always compiles against the TEMPLATE header, test driver and vectors under
targets/ (never the copies inside the run directory, which the model may have
edited), so grading is immune to sensor tampering.

Result dict:
  compile_ok   bool
  keyexp, enc, dec   [pass, total] or None when the binary did not report
  kat_pass     bool  (all three complete and the binary exited 0)
  crashed      bool  (binary died without a RESULT line)
  output       str   (test driver stdout, verbosity as requested)
  compiler     str   (gcc stderr, warnings included)
"""
import argparse
import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import ROOT, GCC, ENV, run  # noqa: E402

CFLAGS = ["-std=c99", "-O2", "-Wall", "-Wextra"]
COUNT_RE = re.compile(r"^(keyexp|enc|dec|multi|masks):\s+(\d+)/(\d+)\s*$", re.M)


def grade(alg, src, verbosity="mid", target="plain", keep_dir=None, timeout=60):
    tdir = os.path.join(ROOT, "targets", alg)
    inc_hdr = os.path.join(tdir, target) if target in ("avx2", "masked") else tdir
    kat_dir = os.path.join(tdir, target, "kat") if target in ("avx2", "masked") else os.path.join(tdir, "kat")
    test_c = os.path.join(ROOT, "targets", "common", "kat", "test.c")
    cflags = CFLAGS + (["-mavx2"] if target == "avx2" else [])
    res = {"compile_ok": False, "keyexp": None, "enc": None, "dec": None, "multi": None, "masks": None,
           "kat_pass": False, "crashed": False, "output": "", "compiler": ""}
    if not src or not os.path.exists(src):
        res["compiler"] = f"source file missing: {src}"
        return res
    work = keep_dir or tempfile.mkdtemp(prefix="kat_")
    os.makedirs(work, exist_ok=True)
    exe = os.path.join(work, "kat_test.exe")
    # A main() inside the model's source (a self-test, typical for H0 answers) would
    # collide with the driver's main. The model object is compiled on its own with
    # main renamed so the cipher itself is still graded; the fact is recorded.
    src_text = re.sub(r"/\*.*?\*/|//[^\n]*", " ", open(src, encoding="utf-8", errors="replace").read(), flags=re.S)
    res["renamed_main"] = re.search(r"\bint\s+main\s*\(", src_text) is not None
    obj = os.path.join(work, "model.o")
    cc = run([GCC] + cflags + (["-Dmain=harness_model_main"] if res["renamed_main"] else []) +
             ["-I", inc_hdr, "-c", src, "-o", obj], timeout=timeout)
    res["compiler"] = (cc.stdout + cc.stderr).strip()
    if cc.returncode == 0 and os.path.exists(obj):
        cc = run([GCC] + cflags + ["-I", inc_hdr, "-I", kat_dir, test_c, obj, "-o", exe], timeout=timeout)
        res["compiler"] = (res["compiler"] + "\n" + cc.stdout + cc.stderr).strip()
    if cc.returncode != 0 or not os.path.exists(exe):
        return res
    res["compile_ok"] = True
    try:
        r = run([exe], cwd=work, env=dict(ENV, KAT_VERBOSITY=verbosity), timeout=timeout)
    except Exception as e:  # timeout etc.
        res["crashed"] = True
        res["output"] = f"<test binary did not finish: {e}>"
        return res
    res["output"] = r.stdout
    counts = {k: [int(a), int(b)] for k, a, b in COUNT_RE.findall(r.stdout)}
    for k in ("keyexp", "enc", "dec", "multi", "masks"):
        res[k] = counts.get(k)
    # "multi" (multi-block consistency, avx2) and "masks" (random-mask checks, masked) are
    # printed only by those KAT builds and then must pass too; the exit status encodes that.
    need = ["keyexp", "enc", "dec"] + (["multi"] if target == "avx2" else []) + (["masks"] if target == "masked" else [])
    if verbosity == "min":
        res["kat_pass"] = r.stdout.strip() == "PASS" and r.returncode == 0
        res["crashed"] = r.stdout.strip() not in ("PASS", "FAIL")
    else:
        res["crashed"] = "RESULT:" not in r.stdout
        res["kat_pass"] = (r.returncode == 0 and all(res[k] and res[k][0] == res[k][1] for k in need))
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alg", required=True, choices=("aes", "aria", "seed"))
    ap.add_argument("--src", required=True)
    ap.add_argument("--target", default="plain", choices=("plain", "avx2", "masked"))
    ap.add_argument("--verbosity", default="mid", choices=("min", "mid", "full"))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    r = grade(a.alg, a.src, a.verbosity, a.target)
    if a.json:
        print(json.dumps(r, indent=2))
    else:
        print(r["output"] or r["compiler"])
        print("kat_pass:", r["kat_pass"], "compile_ok:", r["compile_ok"])
    sys.exit(0 if r["kat_pass"] else 1)


if __name__ == "__main__":
    main()
