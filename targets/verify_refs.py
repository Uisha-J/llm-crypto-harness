#!/usr/bin/env python3
"""verify_refs.py - section 4.1 check: every reference passes its own KAT.

For each algorithm: regenerate kat/vectors.h, compile ref/<alg>.c together
with common/kat/test.c using the pinned MinGW-w64 ucrt64 gcc, run the test
binary in all three verbosity modes and report the pass counts.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GCC = r"C:\msys64\ucrt64\bin\gcc.exe"
ENV = dict(os.environ, PATH=r"C:\msys64\ucrt64\bin;" + os.environ.get("PATH", ""))
BUILD = os.path.join(ROOT, "build", "verify_refs")


def run(cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, env=env or ENV)


def main():
    os.makedirs(BUILD, exist_ok=True)
    ok_all = True
    rows = []
    for alg in ("aes", "aria", "seed"):
        tdir = os.path.join(ROOT, "targets", alg)
        gen = run([sys.executable, "-I", os.path.join(ROOT, "targets", "common", "kat", "gen_vectors.py"), alg])
        if gen.returncode:
            print(gen.stdout, gen.stderr); sys.exit(1)
        print(gen.stdout.strip())
        exe = os.path.join(BUILD, f"kat_{alg}.exe")
        cc = run([GCC, "-std=c99", "-O2", "-Wall", "-Wextra", "-pedantic", "-I", tdir, "-I", os.path.join(tdir, "kat"),
                  os.path.join(tdir, "ref", f"{alg}.c"), os.path.join(ROOT, "targets", "common", "kat", "test.c"),
                  "-o", exe])
        if cc.returncode:
            print(f"[{alg}] compile FAILED\n{cc.stderr}"); ok_all = False; continue
        if cc.stderr.strip():
            print(f"[{alg}] compiler warnings:\n{cc.stderr}")
        res = {}
        for mode in ("min", "mid", "full"):
            r = run([exe], env=dict(ENV, KAT_VERBOSITY=mode))
            res[mode] = (r.returncode, r.stdout)
        rc, out = res["mid"]
        m = {k: v for k, v in re.findall(r"^(keyexp|enc|dec):\s+(\d+/\d+)", out, re.M)}
        passed = rc == 0 and res["min"][1].strip() == "PASS" and res["full"][0] == 0
        ok_all &= passed
        rows.append((alg, m.get("keyexp"), m.get("enc"), m.get("dec"), "PASS" if passed else "FAIL"))
        print(f"[{alg}] exit={rc} min-output={res['min'][1].strip()!r}\n{out}")
    print("\n| alg | keyexp | enc | dec | result |\n|---|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join(str(x) for x in r) + " |")
    sys.exit(0 if ok_all else 1)


if __name__ == "__main__":
    main()
