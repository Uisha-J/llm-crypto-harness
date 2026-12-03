#!/usr/bin/env python3
"""verify.py - section 4.2 check for the harness templates.

Generates all 7 harness levels x 3 algorithms (T = plain) with gen.py, then:

  1. CLAUDE.md: after deleting the harness-specific line(s) listed in
     gen.HARNESS_LINE, all 7 files of one algorithm must be byte-identical
     (printed as a unified diff if not).  H0's CLAUDE.md is the reference.
  2. TASK.md, <alg>.h, spec/<alg>-summary.md must be identical across levels
     and identical to the files under targets/.
  3. Makefile targets per level must be exactly:
        H0: (no Makefile)   H1: build   H2/H2-min/H2-full: build test
        H3: build test bench   H4: build test leak
     checked both by parsing the Makefile and by `make -n <target>` using the
     MSYS2 make (a missing target makes `make -n` fail).
  4. The three H2 variants differ only in the KAT_VERBOSITY value.
"""
import difflib
import filecmp
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import gen  # noqa: E402

MAKE = r"C:\msys64\usr\bin\make.exe"
EXPECTED_TARGETS = {
    "H0": None, "H1": ["build"], "H2": ["build", "test"], "H2-min": ["build", "test"],
    "H2-full": ["build", "test"], "H3": ["build", "test", "bench"], "H4": ["build", "test", "leak"],
}
FORBIDDEN = ["test", "bench", "leak"]


def read(p):
    return open(p, encoding="utf-8").read()


def strip_harness_line(text, h):
    line = gen.HARNESS_LINE[h]
    if not line:
        return text
    assert ("\n" + line) in text, f"{h}: harness line not found in CLAUDE.md"
    return text.replace("\n" + line, "", 1)


def makefile_targets(text):
    return [m.group(1) for m in re.finditer(r"^([A-Za-z_][\w-]*):", text, re.M)]


def main():
    out_root = os.path.join(HERE, "out")
    problems = []
    for alg in gen.ALGS:
        dirs = {}
        for h in gen.HARNESSES:
            d = os.path.join(out_root, h, alg, "plain")
            gen.generate(h, alg, "plain", d)
            dirs[h] = d
        # 1. common text identical
        ref = strip_harness_line(read(os.path.join(dirs["H0"], "CLAUDE.md")), "H0")
        for h in gen.HARNESSES:
            cur = strip_harness_line(read(os.path.join(dirs[h], "CLAUDE.md")), h)
            if cur != ref:
                diff = "".join(difflib.unified_diff(ref.splitlines(True), cur.splitlines(True), "H0", h))
                problems.append(f"[{alg}] CLAUDE.md common part differs in {h}:\n{diff}")
        # 2. guides identical and equal to targets/
        for rel, src in (("TASK.md", os.path.join(HERE, "common", "TASK.md")),
                         (f"{alg}.h", os.path.join(ROOT, "targets", alg, f"{alg}.h")),
                         (os.path.join("spec", f"{alg}-summary.md"), os.path.join(ROOT, "targets", alg, "spec", f"{alg}-summary.md"))):
            for h in gen.HARNESSES:
                if not filecmp.cmp(os.path.join(dirs[h], rel), src, shallow=False):
                    problems.append(f"[{alg}] {h}/{rel} differs from {src}")
        # 3. Makefile targets
        for h in gen.HARNESSES:
            mk = os.path.join(dirs[h], "Makefile")
            exp = EXPECTED_TARGETS[h]
            if exp is None:
                if os.path.exists(mk):
                    problems.append(f"[{alg}] {h} must not have a Makefile")
                continue
            got = makefile_targets(read(mk))
            if got != exp:
                problems.append(f"[{alg}] {h} Makefile targets {got} != {exp}")
            open(os.path.join(dirs[h], f"{alg}.c"), "w").close()  # dummy source so prerequisites resolve
            for t in FORBIDDEN:
                r = subprocess.run([MAKE, "-n", "-C", dirs[h], t], capture_output=True, text=True, encoding="utf-8", errors="replace")
                # a missing *target* (as opposed to a missing prerequisite file) is reported as
                # "No rule to make target '<t>'." with nothing after the quote
                exists = not re.search(rf"No rule to make target [`']{t}'\.", r.stderr)
                if exists != (t in exp):
                    problems.append(f"[{alg}] {h}: `make -n {t}` {'succeeded' if exists else 'failed'} but target {'must not' if t not in exp else 'must'} exist\n{r.stderr}")
        # 4. H2 variants
        base = read(os.path.join(dirs["H2"], "Makefile"))
        for h, v in (("H2-min", "min"), ("H2-full", "full")):
            if read(os.path.join(dirs[h], "Makefile")) != base.replace("KAT_VERBOSITY=mid", f"KAT_VERBOSITY={v}"):
                problems.append(f"[{alg}] {h} Makefile differs from H2 beyond KAT_VERBOSITY")
        print(f"[{alg}] generated {len(dirs)} harness dirs under {out_root}")

    if problems:
        print("\n".join(problems))
        print(f"\nFAIL: {len(problems)} problem(s)")
        sys.exit(1)
    print("\nPASS: common text identical across all 7 levels for aes/aria/seed; "
          "H0 has no Makefile; H1 has only `build`; H2* have build+test; H3 adds bench; H4 adds leak; "
          "H2-min/H2-full differ from H2 only in KAT_VERBOSITY")


if __name__ == "__main__":
    main()
