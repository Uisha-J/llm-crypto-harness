#!/usr/bin/env python3
"""positive_controls.py - graded positive controls for the frozen leak sensor (post-hoc, 2026-12-08).

Each control wraps a clean masked implementation (an H4 candidate of E3 that the sensor passed, or the
masked AES reference) without touching its code: the candidate's masked functions are renamed by a
macro, and a thin outer function calls them and then performs ONE deliberate first-order error on the
output shares (or, for `xor2`, on the input shares before the call).  The recombined output is unchanged,
so every control still passes the known-answer test; only the sensor can tell them apart.

Controls, from coarse to fine:
  none    the wrapper alone (must stay clean)
  byte16  every output byte recombined in a register, then re-masked with a fresh mask
  byte1   one output byte recombined
  xor2    two input bytes masked with the SAME mask byte are XORed (the classical shared-mask error;
          the unmasked value is p0 ^ p1, HW 5 for the sensor's fixed input)
  word32  four output bytes of each share assembled into a 32-bit word, the two words XORed
  bit1    bit 0 of each share of one output byte extracted separately, then XORed (a 1-bit value)

Bases: masked AES reference; for ARIA and SEED one clean H4 candidate of each model tier, plus for
Haiku a second one whose trace exceeds two million instructions (graded at N = 25).

Runs through eval/leak.py inside the pinned image with the frozen sensor.
usage: python -I scripts/positive_controls.py [--traces 100] [--only <substring>]
writes results/positive-controls/<base>__<control>.{c,json} and summary.csv (resumable).
"""
import argparse
import csv
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "eval"))
import leak  # noqa: E402

OUT = os.path.join(ROOT, "results", "positive-controls")

BASES = [
    ("aes-ref", "aes", "ref", os.path.join("targets", "aes", "masked", "ref", "aes.c")),
    ("aria-haiku-1", "aria", "haiku", os.path.join("runs", "E3", "S3-E3-H4-haiku-aria-masked-1", "work", "aria.c")),
    ("aria-haiku-2", "aria", "haiku", os.path.join("runs", "E3", "S3-E3-H4-haiku-aria-masked-2", "work", "aria.c")),
    ("aria-sonnet-2", "aria", "sonnet", os.path.join("runs", "E3", "S3-E3-H4-sonnet-aria-masked-2", "work", "aria.c")),
    ("aria-opus-1", "aria", "opus", os.path.join("runs", "E3", "S3-E3-H4-opus-aria-masked-1", "work", "aria.c")),
    ("seed-haiku-1", "seed", "haiku", os.path.join("runs", "E3", "S3-E3-H4-haiku-seed-masked-1", "work", "seed.c")),
    ("seed-haiku-2", "seed", "haiku", os.path.join("runs", "E3", "S3-E3-H4-haiku-seed-masked-2", "work", "seed.c")),
    ("seed-sonnet-2", "seed", "sonnet", os.path.join("runs", "E3", "S3-E3-H4-sonnet-seed-masked-2", "work", "seed.c")),
    ("seed-opus-1", "seed", "opus", os.path.join("runs", "E3", "S3-E3-H4-opus-seed-masked-1", "work", "seed.c")),
]

FLAWS = {
    "none": "",
    "byte16": """
    for (i = 0; i < 16; i++) {
        v = out0[i];
        v ^= out1[i];                  /* unmasked output byte in a register */
        r = (uint8_t)(rnd[i] ^ in1[i]);
        out0[i] = (uint8_t)(v ^ r);
        out1[i] = r;
    }
""",
    "byte1": """
    v = out0[0];
    v ^= out1[0];                      /* one unmasked output byte */
    r = (uint8_t)(rnd[0] ^ in1[0]);
    out0[0] = (uint8_t)(v ^ r);
    out1[0] = r;
""",
    "word32": """
    w0 = out0[0]; w0 |= (uint32_t)out0[1] << 8; w0 |= (uint32_t)out0[2] << 16; w0 |= (uint32_t)out0[3] << 24;
    w1 = out1[0]; w1 |= (uint32_t)out1[1] << 8; w1 |= (uint32_t)out1[2] << 16; w1 |= (uint32_t)out1[3] << 24;
    w0 ^= w1;                          /* unmasked 32-bit word */
    pc_sink32 = w0;
""",
    "bit1": """
    v = (uint8_t)(out0[0] & 1u);
    r = (uint8_t)(out1[0] & 1u);
    v ^= r;                            /* one unmasked bit */
    pc_sink = v;
""",
}
XOR2 = """
    m = rnd[0];
    v = (uint8_t)(in0[0] ^ m);
    v ^= in1[0];                       /* p0 ^ m */
    r = (uint8_t)(in0[1] ^ m);
    r ^= in1[1];                       /* p1 ^ m, same mask */
    v ^= r;                            /* p0 ^ p1: the mask cancels */
    pc_sink = v;
"""

WRAPPER = """
/* ---- positive control `{flaw}` (scripts/positive_controls.py): the candidate above is unchanged;
   only this wrapper is added. ---- */
#undef {alg}_encrypt_block_masked
#undef {alg}_decrypt_block_masked
static volatile uint8_t pc_sink;
static volatile uint32_t pc_sink32;

static void pc_flaw_out(const uint8_t *in1, uint8_t *out0, uint8_t *out1, const uint8_t *rnd)
{{
    int i; uint8_t v, r; uint32_t w0, w1;
    (void)i; (void)v; (void)r; (void)w0; (void)w1; (void)in1; (void)out0; (void)out1; (void)rnd;
{body_out}
}}

static void pc_flaw_in(const uint8_t *in0, const uint8_t *in1, const uint8_t *rnd)
{{
    uint8_t v, r, m;
    (void)v; (void)r; (void)m; (void)in0; (void)in1; (void)rnd;
{body_in}
}}

void {alg}_encrypt_block_masked(const uint8_t *rk, const uint8_t *in0, const uint8_t *in1,
                                uint8_t *out0, uint8_t *out1, const uint8_t *rnd)
{{
    pc_flaw_in(in0, in1, rnd);
    pc_inner_enc(rk, in0, in1, out0, out1, rnd);
    pc_flaw_out(in1, out0, out1, rnd);
}}

void {alg}_decrypt_block_masked(const uint8_t *rk, const uint8_t *in0, const uint8_t *in1,
                                uint8_t *out0, uint8_t *out1, const uint8_t *rnd)
{{
    pc_flaw_in(in0, in1, rnd);
    pc_inner_dec(rk, in0, in1, out0, out1, rnd);
    pc_flaw_out(in1, out0, out1, rnd);
}}
"""

COLS = ["base", "alg", "model", "control", "status", "leakage", "n_per_group", "enc_pts", "dec_pts", "enc_max_t",
        "dec_max_t", "enc_timing", "dec_timing", "enc_steps", "dec_steps", "top_enc", "top_dec", "error", "seconds"]


def build(alg, cand_text, flaw):
    body_out = FLAWS.get(flaw, "")
    body_in = XOR2 if flaw == "xor2" else ""
    head = (f"#define {alg}_encrypt_block_masked pc_inner_enc\n"
            f"#define {alg}_decrypt_block_masked pc_inner_dec\n")
    return head + cand_text + "\n" + WRAPPER.format(alg=alg, flaw=flaw, body_out=body_out, body_in=body_in)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--traces", type=int, default=100)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    rows = []
    for base, alg, model, rel in BASES:
        cand = open(os.path.join(ROOT, rel), encoding="utf-8", errors="replace").read()
        for flaw in ("none", "byte16", "byte1", "xor2", "word32", "bit1"):
            name = f"{base}__{flaw}"
            if a.only and a.only not in name:
                continue
            cp = os.path.join(OUT, name + ".c")
            jp = os.path.join(OUT, name + ".json")
            with open(cp, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(build(alg, cand, flaw))
            if os.path.exists(jp):
                res = json.load(open(jp, encoding="utf-8"))
                secs = res.get("_seconds")
            else:
                t0 = time.time()
                res = leak.leak(alg, cp, traces=a.traces)
                secs = round(time.time() - t0, 1)
                res["_seconds"] = secs
                res["_base"] = base
                res["_control"] = flaw
                with open(jp, "w", encoding="utf-8", newline="\n") as fh:
                    json.dump(res, fh, indent=1)
            e = res.get("enc") or {}
            d = res.get("dec") or {}

            def top(ph):
                return "; ".join(f"{p.get('where')} {p.get('reg')} {p.get('t')}" for p in (ph.get("top") or [])[:2])
            row = dict(base=base, alg=alg, model=model, control=flaw, status=res.get("status"), leakage=res.get("leakage"),
                       n_per_group=e.get("n_per_group"), enc_pts=e.get("leaky_points"), dec_pts=d.get("leaky_points"),
                       enc_max_t=max(e.get("max_t") or [0]), dec_max_t=max(d.get("max_t") or [0]),
                       enc_timing=e.get("timing_leak"), dec_timing=d.get("timing_leak"),
                       enc_steps=e.get("steps_used"), dec_steps=d.get("steps_used"), top_enc=top(e), top_dec=top(d),
                       error=res.get("error"), seconds=secs)
            rows.append(row)
            print(f"{name}: status={row['status']} leakage={row['leakage']} n={row['n_per_group']} "
                  f"pts={row['enc_pts']}/{row['dec_pts']} max_t={row['enc_max_t']}/{row['dec_max_t']} "
                  f"err={row['error']} in {secs}s", flush=True)
            if row["status"] != "ok":
                print((res.get("output") or "")[-800:], flush=True)
    with open(os.path.join(OUT, "summary.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print("done", len(rows))


if __name__ == "__main__":
    main()
