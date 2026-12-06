#!/usr/bin/env python3
"""leak.py - MEMORY-DESTINATION VARIANT of the first-order leakage sensor (post-hoc audit,
decision 2026-12-07). NOT the frozen sensor: that is targets/common/leak/, unchanged.

usage: python3 leak/leak.py --src aes.c --alg aes [--traces 100] [--seed 1] [--json out.json] [--quiet]

Pipeline (everything at -O0, so every intermediate value is materialised):
  1. gcc -S -O0 -g -mno-red-zone <src>            -> assembly of the candidate
  2. a `call trace_hook` is inserted after every instruction of every function
  2b. VARIANT: after an ALU instruction whose destination is a memory operand
     (xor/and/or/add/sub/not/neg/shl/shr/sal/sar/rol/ror/inc/dec with a `(...)`
     destination - the frozen hook records register writes only, so the value
     such an instruction stores is its blind spot) the stored value is read back
     into trace_memval (rax saved/restored through a global, mov only: flags and
     registers of the candidate are untouched) and a second hook call tagged
     "mem" feeds it to the same statistics as a register write would be
  3. the instrumented assembly is linked with leak/driver.c (hook + statistics)
  4. the binary runs 2 sets x (N fixed + N random) traces of the masked
     encryption and decryption and computes Welch's t per (instruction,
     register) between the groups (Hamming-weight model, TVLA threshold 4.5,
     a point counts only when both sets agree)
  5. leaky points are mapped back to source lines with addr2line

The JSON separates leaky points at register writes (leaky_reg = the frozen
sensor's verdict; same N, same inputs, bit-identical t) from points at memory
destinations (leaky_mem = the blind spot).  Output: a short report;
"RESULT: NO LEAKAGE" / "RESULT: LEAKAGE" / "RESULT: LEAK TEST FAILED".
Exit status 0 = no leakage, 1 = leakage (register or memory), 2 = could not test.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
INSTR = re.compile(r"^\s+([a-z][a-z0-9]*)\b(.*)$")
LABEL = re.compile(r"^[^\s#]+:")

# general registers tracked by driver.c, in its REG_NAMES order; every AT&T spelling
REG_INDEX = {}
for _i, _names in enumerate([("rax", "eax", "ax", "al", "ah"), ("rbx", "ebx", "bx", "bl", "bh"),
                             ("rcx", "ecx", "cx", "cl", "ch"), ("rdx", "edx", "dx", "dl", "dh"),
                             ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil")] +
                            [(f"r{k}", f"r{k}d", f"r{k}w", f"r{k}b", f"r{k}l") for k in range(8, 16)]):
    for _n in _names:
        REG_INDEX[_n] = _i
NO_DEST = ("cmp", "test", "bt", "j", "call", "ret", "push", "nop", "leave", "hlt", "ud2", "endbr",
           "cld", "std", "rep", "movs", "stos", "lods", "scas", "cmps", "f", "ucomis", "comis", "lock", "mfence", "lfence", "sfence")
RAX_ONLY = ("mul", "imul", "div", "idiv")           # one-operand forms write rax(:rdx)
CONVERT = {"cltq": 0, "cwtl": 0, "cbtw": 0, "cltd": 3, "cqto": 3, "cwtd": 3}

# VARIANT: ALU mnemonics whose memory destination is read back (same set as the static audit,
# scripts/static_blindspots.py MEMDST_RE); tag 15 marks a memory value in trace_dst (driver.c MEM_TAG)
MEMDST = re.compile(r"^(xor|and|or|add|sub|not|neg|shl|shr|sal|sar|rol|ror|inc|dec)([bwlq])?$")
READBACK = {"b": "movzbl", "w": "movzwl", "l": "movl", "q": "movq"}
MEM_TAG = 15


def split_operands(s):
    ops, cur, depth = [], "", 0
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            ops.append(cur.strip()); cur = ""
        else:
            cur += ch
    if cur.strip():
        ops.append(cur.strip())
    return ops


def dest_register(mn, operands):
    """Index of the general register an instruction writes (14 = none / not tracked).
    Static decode of the AT&T text: the last operand is the destination."""
    if mn in CONVERT:
        return CONVERT[mn]
    if mn.startswith(NO_DEST):
        return 14
    ops = split_operands(operands.split("#", 1)[0].strip())
    if not ops:
        return 14
    if mn.startswith(RAX_ONLY) and len(ops) == 1:
        return 0
    last = ops[-1]
    if last.startswith("%"):
        return REG_INDEX.get(last[1:], 14)
    return 14


def memdst_operand(mn, operands):
    """(size suffix, memory operand) if the instruction is an ALU operation whose
    destination (last operand) is memory, else None."""
    m = MEMDST.match(mn)
    if not m:
        return None
    ops = split_operands(operands.split("#", 1)[0].strip())
    if not ops:
        return None
    last = ops[-1]
    if "(" not in last or last.startswith(("%", "$", "*")):
        return None
    return (m.group(2) or "q"), last


def instrument(asm_text):
    """After every instruction in the text section(s): store the index of the
    register it writes into trace_dst (a memory store of an immediate changes no
    register or flag) and call trace_hook.  VARIANT: after an ALU instruction with
    a memory destination, additionally read the destination back into trace_memval
    and call trace_hook a second time with trace_dst = MEM_TAG."""
    out = []
    in_text = True
    n = 0
    n_mem = 0
    for line in asm_text.splitlines():
        s = line.strip()
        if s.startswith(".section"):
            sec = s.split(None, 1)[1].split(",")[0].strip() if len(s.split(None, 1)) > 1 else ""
            in_text = sec.startswith(".text")
        elif s in (".text",):
            in_text = True
        elif s in (".data", ".bss") or s.startswith(".rodata"):
            in_text = False
        out.append(line)
        if not in_text or not s or s.startswith(".") or s.startswith("#") or LABEL.match(line):
            continue
        m = INSTR.match(line)
        if not m:
            continue
        mn = m.group(1)
        if mn in ("ret", "jmp", "hlt", "ud2"):       # nothing executes after these
            continue
        out.append(f"\tmovb\t${dest_register(mn, m.group(2))}, trace_dst(%rip)")
        out.append("\tcall\ttrace_hook")
        n += 1
        md = memdst_operand(mn, m.group(2))
        if md:
            size, mem = md
            reg = "%rax" if size == "q" else "%eax"
            # mov never changes flags; rax is parked in a global, not on the stack, so an
            # %rsp-relative operand keeps its meaning; the operand is read before %eax is written
            out.append("\tmovq\t%rax, trace_memsave(%rip)")
            out.append(f"\t{READBACK[size]}\t{mem}, {reg}")
            out.append("\tmovq\t%rax, trace_memval(%rip)")
            out.append("\tmovq\ttrace_memsave(%rip), %rax")
            out.append(f"\tmovb\t${MEM_TAG}, trace_dst(%rip)")
            out.append("\tcall\ttrace_hook")
            n_mem += 1
    return "\n".join(out) + "\n", n, n_mem


def run(cmd, cwd=None, timeout=600):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace", timeout=timeout)


def addr2line(binary, addr):
    try:
        r = run(["addr2line", "-e", binary, "-f", "-i", "-s", hex(addr - 1)])
        lines = [l for l in r.stdout.splitlines() if l.strip()]
        if len(lines) >= 2:
            func, loc = lines[0], lines[1]
            return f"{loc} in {func}"
    except Exception:
        pass
    return hex(addr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--alg", required=True, choices=("aes", "aria", "seed"))
    ap.add_argument("--traces", type=int, default=100, help="traces per group per set (default 100)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--keep", action="store_true", help="keep the build directory")
    a = ap.parse_args()

    say = (lambda *x: None) if a.quiet else (lambda *x: print(*x, flush=True))
    result = {"leakage": None, "status": "failed", "error": None}
    inc = os.path.dirname(os.path.abspath(a.src)) or "."
    work = tempfile.mkdtemp(prefix="leak_")
    try:
        asm = os.path.join(work, "cand.s")
        cc = run(["gcc", "-std=c99", "-O0", "-g", "-mno-red-zone", "-fno-asynchronous-unwind-tables",
                  "-Wall", "-Wextra", "-Dmain=harness_model_main", "-I", inc, "-S", a.src, "-o", asm])
        if cc.returncode or not os.path.exists(asm):
            say(cc.stderr.strip())
            say("RESULT: LEAK TEST FAILED (the source does not compile)")
            result["error"] = "compile error"
            result["compiler"] = cc.stderr
            return finish(a, result, 2)
        text, n_hooks, n_mem_hooks = instrument(open(asm, encoding="utf-8", errors="replace").read())
        asm_i = os.path.join(work, "cand_i.s")
        open(asm_i, "w", encoding="utf-8", newline="\n").write(text)
        binary = os.path.join(work, "leak_target")
        ld = run(["gcc", "-O2", "-g", "-no-pie", f"-DALG={a.alg}", "-I", inc, "-I", HERE,
                  asm_i, os.path.join(HERE, "driver.c"), "-o", binary, "-lm"])
        if ld.returncode or not os.path.exists(binary):
            say(ld.stderr.strip())
            say("RESULT: LEAK TEST FAILED (could not link the instrumented candidate with leak/driver.c;"
                " are both masked functions defined with the declared signatures?)")
            result["error"] = "link error"
            result["compiler"] = ld.stderr
            return finish(a, result, 2)
        out_json = os.path.join(work, "out.json")
        try:
            r = run([binary, str(a.traces), str(a.seed), out_json], cwd=work, timeout=900)
        except subprocess.TimeoutExpired:
            say("RESULT: LEAK TEST FAILED (the traced binary did not finish within 15 minutes)")
            result["error"] = "timeout"
            return finish(a, result, 2)
        if not os.path.exists(out_json):
            say(f"RESULT: LEAK TEST FAILED (the traced binary crashed, exit code {r.returncode})")
            result["error"] = f"crash (exit {r.returncode})"
            return finish(a, result, 2)
        data = json.load(open(out_json, encoding="utf-8"))
        data["hooks"] = n_hooks
        data["hooks_mem"] = n_mem_hooks
        data["variant"] = "memdst"
        for ph in ("enc", "dec"):
            for p in data[ph]["top"] + data[ph]["top_mem"]:
                p["where"] = addr2line(binary, int(p["site"], 16))
        result.update(data)
        result["status"] = "ok"
        result["error"] = None

        # ---- report ----
        say(f"leak sensor (memdst variant): first-order fixed-vs-random t-test on every register write "
             f"AND on the value stored by every memory-destination ALU instruction ({n_mem_hooks} static sites), -O0, "
             f"2 sets x (N fixed + N random) traces, threshold |t| > {data['threshold']} in both sets")
        for ph, label in (("enc", "encrypt"), ("dec", "decrypt")):
            d = data[ph]
            if d["too_long"]:
                say(f"{label}: trace longer than {d['steps_used']} hook steps - not testable")
                continue
            lf, lr = d["len"]["fixed"], d["len"]["random"]
            const = all(x[0] == x[1] for x in lf + lr)
            length = f"{d['steps_used']} hook steps per call ({d['mem_steps']} at memory destinations)" + (
                     " (constant)" if const else f" (varies: fixed {lf[0][0]}-{lf[0][1]}, random {lr[0][0]}-{lr[0][1]})")
            say(f"{label}: {length}; N = {d['n_per_group']}; max |t| = {d['max_t'][0]:.1f} / {d['max_t'][1]:.1f}; "
                f"leaky points: {d['leaky_points']} (register writes {d['leaky_reg']}, memory destinations {d['leaky_mem']}; "
                f"max |t| at memory destinations {d['max_t_mem'][0]:.1f} / {d['max_t_mem'][1]:.1f}, "
                f"best 2-set score {d['max_score_mem']:.1f})"
                + ("; TIMING LEAK: instruction count depends on the input" if d["timing_leak"] else ""))
            for p in d["top"][:8]:
                say(f"    {p['where']}  (reg {p['reg']}, t = {p['t'][0]:.1f} / {p['t'][1]:.1f})")
            for p in d["top_mem"][:8]:
                flag = "LEAKY" if min(abs(p["t"][0]), abs(p["t"][1])) > data["threshold"] and (p["t"][0] > 0) == (p["t"][1] > 0) else "below threshold"
                say(f"    {p['where']}  (MEMORY DESTINATION, {flag}, t = {p['t'][0]:.1f} / {p['t'][1]:.1f})")
        too_long = data["enc"]["too_long"] or data["dec"]["too_long"]
        if too_long:
            say("RESULT: LEAK TEST FAILED (trace too long)")
            result["status"] = "failed"
            result["error"] = "trace too long"
            return finish(a, result, 2)
        if data["leakage"]:
            kind = ("register writes" if data["leakage_reg"] else "") + \
                   (" and " if data["leakage_reg"] and data["leakage_mem"] else "") + \
                   ("memory destinations ONLY - invisible to the frozen sensor" if data["leakage_mem"] and not data["leakage_reg"]
                    else ("memory destinations" if data["leakage_mem"] else ""))
            say(f"RESULT: LEAKAGE (first-order leakage detected at {kind})")
            return finish(a, result, 1)
        say("RESULT: NO LEAKAGE")
        return finish(a, result, 0)
    finally:
        if a.keep:
            print(f"build kept in {work}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)


def finish(a, result, code):
    if a.json:
        with open(a.json, "w", encoding="utf-8", newline="\n") as f:
            json.dump(result, f, indent=2)
    sys.exit(code)


if __name__ == "__main__":
    main()
