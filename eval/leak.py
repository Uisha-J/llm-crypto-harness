#!/usr/bin/env python3
"""leak.py - grade the first-order leakage of one masked <alg>.c (E3 only).

usage: leak.py --alg aes --src runs/.../aes.c [--traces 100] [--json]
       leak.py --selftest [--log results/gates.log]      (gate G4)

The sensor itself (targets/common/leak/{leak.py,driver.c}) instruments the
candidate at the instruction level and needs Linux (gcc -S + AT&T assembly +
System V ABI), so grading runs it inside the pinned Docker image, always
against the TEMPLATE header and sensor sources (never the copies in the run
directory).  Result dict = the sensor's JSON (leakage, enc/dec: leaky_points,
max_t, timing_leak, top points with source lines) + output.

--selftest (gate G4): the masked AES reference must show no leakage and the
unmasked plain references (wrapped to the masked signature) must leak, for
all three ciphers.  The verdict is appended to gates.log as a G4 line.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import ROOT  # noqa: E402

IMAGE = "llm-crypto-harness:2.1.321"
SENSOR = os.path.join(ROOT, "targets", "common", "leak")

SHIM = """
/* selftest shim: unmasked reference behind the masked signature */
#include <string.h>
void {alg}_encrypt_block(const uint8_t *rk, const uint8_t *in, uint8_t *out);
void {alg}_decrypt_block(const uint8_t *rk, const uint8_t *in, uint8_t *out);
void {alg}_encrypt_block_masked(const uint8_t *rk, const uint8_t *in0, const uint8_t *in1,
                                uint8_t *out0, uint8_t *out1, const uint8_t *rnd)
{{
    uint8_t p[16]; int i; (void)rnd;
    for (i = 0; i < 16; i++) p[i] = (uint8_t)(in0[i] ^ in1[i]);
    {alg}_encrypt_block(rk, p, out0);
    memset(out1, 0, 16);
}}
void {alg}_decrypt_block_masked(const uint8_t *rk, const uint8_t *in0, const uint8_t *in1,
                                uint8_t *out0, uint8_t *out1, const uint8_t *rnd)
{{
    uint8_t p[16]; int i; (void)rnd;
    for (i = 0; i < 16; i++) p[i] = (uint8_t)(in0[i] ^ in1[i]);
    {alg}_decrypt_block(rk, p, out0);
    memset(out1, 0, 16);
}}
"""


def leak(alg, src, traces=100, timeout=1200, image=IMAGE, seed=1, opt="O0", sensor=SENSOR):
    """opt: optimisation level the candidate is compiled with before instrumentation.
    "O0" is the frozen sensor used for every graded run; any other value (e.g. "O2") rewrites the
    *copy* of leak.py in the temporary mount - the template under targets/common/leak is untouched
    (secondary -O2 regrade, decision 2026-12-06).
    sensor: directory holding leak.py + driver.c to mount; default = the frozen sensor. The post-hoc
    memory-destination variant (decision 2026-12-07) passes targets/common/leak-memdst."""
    res = {"leakage": None, "status": "failed", "error": None, "output": ""}
    if not src or not os.path.exists(src):
        res["error"] = f"source file missing: {src}"
        return res
    work = tempfile.mkdtemp(prefix="leak_")
    try:
        os.makedirs(os.path.join(work, "leak"))
        for f in ("leak.py", "driver.c"):
            shutil.copyfile(os.path.join(sensor, f), os.path.join(work, "leak", f))
        if opt != "O0":
            p = os.path.join(work, "leak", "leak.py")
            with open(p, encoding="utf-8") as fh:
                txt = fh.read()
            assert txt.count('"-O0"') == 1, "leak.py gcc line changed; update eval/leak.py opt rewrite"
            txt = txt.replace('"-O0"', f'"-{opt}"').replace("register write, -O0, ", f"register write, -{opt}, ")
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(txt)
        shutil.copyfile(os.path.join(ROOT, "targets", alg, "masked", f"{alg}.h"), os.path.join(work, f"{alg}.h"))
        shutil.copyfile(src, os.path.join(work, f"{alg}.c"))
        mount = os.path.abspath(work).replace("\\", "/")
        cmd = ["docker", "run", "--rm", "-v", f"{mount}:/leak", "-w", "/leak", image,
               "python3", "leak/leak.py", "--src", f"{alg}.c", "--alg", alg, "--traces", str(traces),
               "--seed", str(seed), "--json", "leak.json"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        except subprocess.TimeoutExpired:
            res["error"] = "docker timeout"
            return res
        res["output"] = (r.stdout or "") + (("\n" + r.stderr) if r.stderr.strip() else "")
        res["exit_code"] = r.returncode
        jp = os.path.join(work, "leak.json")
        if os.path.exists(jp):
            with open(jp, encoding="utf-8") as f:
                data = json.load(f)
            data["output"] = res["output"]
            data["exit_code"] = r.returncode
            return data
        res["error"] = f"no leak.json (docker exit {r.returncode}): {r.stderr.strip()[:500]}"
        return res
    finally:
        shutil.rmtree(work, ignore_errors=True)


def summary(res):
    if res.get("status") != "ok":
        return f"status={res.get('status')} error={res.get('error')}"
    e, d = res["enc"], res["dec"]
    return (f"leakage={res['leakage']} enc: pts={e['leaky_points']} max_t={e['max_t']} timing={e['timing_leak']} "
            f"len={e['steps_used']} | dec: pts={d['leaky_points']} max_t={d['max_t']} timing={d['timing_leak']}")


def selftest(traces=100, log=None):
    detail, ok = {}, True
    masked_ref = os.path.join(ROOT, "targets", "aes", "masked", "ref", "aes.c")
    r = leak("aes", masked_ref, traces)
    detail["aes_masked_ref"] = {"leakage": r.get("leakage"), "status": r.get("status"), "summary": summary(r)}
    print("masked AES reference:   ", summary(r))
    ok &= r.get("status") == "ok" and r.get("leakage") is False
    for alg in ("aes", "aria", "seed"):
        plain = open(os.path.join(ROOT, "targets", alg, "ref", f"{alg}.c"), encoding="utf-8").read()
        tmp = tempfile.mkdtemp(prefix="leak_neg_")
        src = os.path.join(tmp, f"{alg}.c")
        with open(src, "w", encoding="utf-8", newline="\n") as f:
            f.write(plain + "\n" + SHIM.format(alg=alg))
        r = leak(alg, src, traces)
        shutil.rmtree(tmp, ignore_errors=True)
        detail[f"{alg}_unmasked_ref"] = {"leakage": r.get("leakage"), "status": r.get("status"), "summary": summary(r)}
        print(f"unmasked {alg.upper():4s} reference:", summary(r))
        ok &= r.get("status") == "ok" and r.get("leakage") is True
    verdict = {"gate": "G4", "sensor_ok": bool(ok), "mode": "L-func (instruction-level register t-test, no ELMO)",
               "traces_per_group": traces, "detail": detail,
               "evaluated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if log:
        with open(log, "a", encoding="utf-8") as f:
            f.write(json.dumps(verdict) + "\n")
    print("G4 sensor_ok:", ok)
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alg", choices=("aes", "aria", "seed"))
    ap.add_argument("--src")
    ap.add_argument("--traces", type=int, default=100)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--log", default=os.path.join(ROOT, "results", "gates.log"))
    ap.add_argument("--no-log", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest(a.traces, None if a.no_log else a.log) else 1)
    if not (a.alg and a.src):
        ap.error("--alg and --src are required (or --selftest)")
    r = leak(a.alg, a.src, a.traces)
    if a.json:
        print(json.dumps(r, indent=2))
    else:
        print(r.get("output", ""))
        print(summary(r))
    sys.exit(0 if r.get("leakage") is False else 1)


if __name__ == "__main__":
    main()
