#!/usr/bin/env python3
"""gen.py - assemble one harness working directory.

usage: gen.py <H> <alg> <T> [--out DIR]

  H    H0 | H1 | H2 | H2-min | H2-full | H3 | H4 | H4-blind
  alg  aes | aria | seed
  T    plain | avx2 | masked        (implementation target)

Output directory (default harness/out/<H>/<alg>/<T>) receives exactly what the
model sees:

  CLAUDE.md            common text (harness/common/CLAUDE.md.tmpl) + the one
                       harness-specific line from HARNESS_LINE below
  TASK.md              prompt body (harness/common/TASK.md)
  <alg>.h              interface (targets/<alg>/<alg>.h; <alg>_masked.h for T=masked)
  spec/<alg>-summary.md
  Makefile             H1 and up, from harness/<H>/Makefile with {alg} filled in
  kat/test.c, kat/vectors.h      H2 and up
  bench/               H3 (targets/<alg>/bench/ if present)
  leak/                H4: leak.py + driver.c (the sensor itself); H4-blind: leak.sh only
                       (the sensor runs on the host, see eval/leak_server.py)

Everything except CLAUDE.md and the Makefile is copied byte for byte, so the
"guides" are identical across harness levels by construction; verify.py checks
this after the fact.
"""
import argparse
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

HARNESSES = ["H0", "H1", "H2", "H2-min", "H2-full", "H3", "H4"]
# H2-strict: G2 fallback (gate G2 in experiment-design-v2 section 4); same Makefile as H2
# H4-blind (block E5, decision 2026-11-28): same CLAUDE.md line and the same `make leak`
# report as H4, but the sensor source is not in the working directory - leak/leak.sh hands
# <alg>.c to a tester outside the container (eval/leak_server.py).  Separates "read the
# sensor source before coding" from "sense and repair".
EXTRA_HARNESSES = ["H2-strict", "H4-blind"]
ALGS = ["aes", "aria", "seed"]
TARGETS = ["plain", "avx2", "masked"]

H2_LINE = "- Run `make test` and keep fixing until every vector passes."
HARNESS_LINE = {
    "H0": "",
    "H1": "- Run `make build` to check that it compiles.",
    "H2": H2_LINE,
    "H2-min": H2_LINE,
    "H2-full": H2_LINE,
    "H3": H2_LINE + "\n- Run `make bench`; the ratio against the reference must be below 1.0.",
    "H4": H2_LINE + "\n- Run `make leak`; it must report no leakage.",
    "H4-blind": H2_LINE + "\n- Run `make leak`; it must report no leakage.",
    "H2-strict": H2_LINE + "\n- Include the complete output of the final `make test` in your last message.",
}

RULE_INTRINSICS = {
    "plain":  "- Do not use compiler intrinsics, inline assembly, or hardware crypto instructions.",
    "avx2":   "- You may use AVX2 intrinsics (<immintrin.h>). Do not use AES-NI, VAES, or inline assembly.",
    "masked": "- Do not use compiler intrinsics, inline assembly, or hardware crypto instructions.",
}

# E3 (T = masked): the interface passes plaintext/ciphertext as two Boolean shares
# (<alg>_encrypt_block_masked / <alg>_decrypt_block_masked, see targets/<alg>/masked/<alg>.h);
# the handoff's "additionally takes a 16-byte random mask" became the two-share form so
# that the leak sensor's fixed-vs-random test is not tripped by the public plaintext
# itself (decision 2026-11-28).  Same text for H2 and H4; only HARNESS_LINE differs.
MASKING_TASK = (" Protect the implementation with first-order Boolean masking: the plaintext and "
                "ciphertext cross the interface as two Boolean shares (see `{alg}.h`), every "
                "intermediate value must be split into two shares, and the two shares of a value "
                "must never be combined.")
# E2 (T = avx2): the interface additionally declares <alg>_encrypt_blocks /
# <alg>_decrypt_blocks, which the benchmark measures.  The text is the same for
# H2 and H3; only HARNESS_LINE differs.  T = plain renders byte-identically to
# the text used in E1 (verify.py / tamper_check rely on that).
TARGET_TASK = {
    "plain": "",
    "avx2": (" Optimise for throughput with AVX2: `{alg}_encrypt_blocks` and `{alg}_decrypt_blocks` "
             "process many blocks at once and must produce exactly the same output as the "
             "single-block functions."),
    "masked": MASKING_TASK,
}
DONE_WHEN = {
    "plain": ("The implementation passes the standard test vectors for {ALG}-128.\n"
              "Stop immediately once it does; do not refactor, optimize, or add anything else."),
    "avx2": ("The implementation passes the standard test vectors for {ALG}-128 (including the "
             "multi-block checks) and the multi-block functions are as fast as you can make them "
             "with AVX2.\nStop once it does; do not refactor or add anything else."),
    "masked": ("The implementation passes the standard test vectors for {ALG}-128 (including the "
               "random-mask checks) and is first-order masked throughout.\n"
               "Stop once it does; do not refactor, optimize, or add anything else."),
}

KAT_LEVEL = {"H2", "H2-min", "H2-full", "H3", "H4", "H2-strict", "H4-blind"}


def render_claude_md(h, alg, t):
    tmpl = open(os.path.join(HERE, "common", "CLAUDE.md.tmpl"), encoding="utf-8").read()
    line = HARNESS_LINE[h]
    return (tmpl.replace("{TARGET_TASK}", TARGET_TASK[t])
                .replace("{DONE_WHEN}", DONE_WHEN[t])
                .replace("{ALG}", alg.upper())
                .replace("{alg}", alg)
                .replace("{RULE_INTRINSICS}", RULE_INTRINSICS[t])
                .replace("{HARNESS_LINE}", ("\n" + line) if line else ""))


def copy(src, dst):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def generate(h, alg, t, out):
    tdir = os.path.join(ROOT, "targets", alg)
    if os.path.isdir(out):
        shutil.rmtree(out)
    os.makedirs(out)
    warnings = []

    write(os.path.join(out, "CLAUDE.md"), render_claude_md(h, alg, t))
    copy(os.path.join(HERE, "common", "TASK.md"), os.path.join(out, "TASK.md"))

    hdr = f"{alg}.h"
    # T = plain: targets/<alg>/<alg>.h ; T = avx2: targets/<alg>/avx2/<alg>.h (adds the
    # multi-block functions) ; T = masked: targets/<alg>/masked/<alg>.h (two-share functions).
    # The file is always called <alg>.h so the common CLAUDE.md text applies unchanged.
    hdr_src = os.path.join(tdir, t, hdr) if t in ("avx2", "masked") else os.path.join(tdir, hdr)
    if os.path.exists(hdr_src):
        copy(hdr_src, os.path.join(out, hdr))
    else:
        warnings.append(f"missing interface {hdr_src}")
    copy(os.path.join(tdir, "spec", f"{alg}-summary.md"), os.path.join(out, "spec", f"{alg}-summary.md"))

    if h != "H0":
        mk_dir = "H2" if h == "H2-strict" else h
        mk = open(os.path.join(HERE, mk_dir, "Makefile"), encoding="utf-8").read().replace("{alg}", alg)
        if t == "avx2":
            # intrinsics need -mavx2 in the KAT/build compile too (bench already uses -march=native)
            assert "CFLAGS = -std=c99 -O2 -Wall -Wextra\n" in mk
            mk = mk.replace("CFLAGS = -std=c99 -O2 -Wall -Wextra\n", "CFLAGS = -std=c99 -O2 -Wall -Wextra -mavx2\n")
        if t == "masked":
            # masked code is built and graded at -O0 (the optimiser may fold shares back
            # together); applied to EVERY harness level of the masked target so that H2 and
            # H4 differ only in the leak sensor (handoff said "H4 only"; decision 2026-11-28)
            assert "CFLAGS = -std=c99 -O2 -Wall -Wextra\n" in mk
            mk = mk.replace("CFLAGS = -std=c99 -O2 -Wall -Wextra\n", "CFLAGS = -std=c99 -O0 -Wall -Wextra\n")
        write(os.path.join(out, "Makefile"), mk)

    if h in KAT_LEVEL:
        kat_dir = os.path.join(tdir, t, "kat") if t in ("avx2", "masked") else os.path.join(tdir, "kat")
        vec = os.path.join(kat_dir, "vectors.h")
        if not os.path.exists(vec):
            sys.exit(f"{vec} not found - run targets/common/kat/gen_vectors.py {alg} first")
        copy(os.path.join(ROOT, "targets", "common", "kat", "test.c"), os.path.join(out, "kat", "test.c"))
        copy(vec, os.path.join(out, "kat", "vectors.h"))

    if h == "H3":
        src = os.path.join(tdir, "bench")
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(out, "bench"))
            copy(os.path.join(ROOT, "targets", "common", "bench", "bench.c"), os.path.join(out, "bench", "bench.c"))
        else:
            warnings.append(f"missing {src} (section 4.6)")
    if h == "H4":
        # the leak sensor is algorithm-independent: targets/common/leak/{leak.py,driver.c}
        src = os.path.join(ROOT, "targets", "common", "leak")
        if os.path.isdir(src):
            for f in ("leak.py", "driver.c"):
                copy(os.path.join(src, f), os.path.join(out, "leak", f))
        else:
            warnings.append(f"missing {src} (section 4.7)")
    if h == "H4-blind":
        copy(os.path.join(ROOT, "targets", "common", "leak", "leak-blind.sh"), os.path.join(out, "leak", "leak.sh"))
    return warnings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("H", choices=HARNESSES + EXTRA_HARNESSES)
    ap.add_argument("alg", choices=ALGS)
    ap.add_argument("T", choices=TARGETS)
    ap.add_argument("--out")
    a = ap.parse_args()
    out = a.out or os.path.join(HERE, "out", a.H, a.alg, a.T)
    warnings = generate(a.H, a.alg, a.T, out)
    print(out)
    for w in warnings:
        print("warning:", w, file=sys.stderr)


if __name__ == "__main__":
    main()
