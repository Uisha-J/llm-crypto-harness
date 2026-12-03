#!/usr/bin/env python3
"""selftest.py - section 4.3 check: reference implementation + fake transcript -> one csv row.

Builds two fake run directories under build/selftest/:
  H2_aes  : H2 harness dir, aes.c = reference, snapshots 001.c (broken) and
            002.c (reference), transcript with Write / Bash `make test` /
            Write of a self-written test file containing a hex vector
  H0_aria : H0 harness dir, transcript whose final text carries the ARIA
            reference inside a ```c fence (extract.py path), no snapshots
then runs collect.py on both and checks the csv header against the frozen
column list and the key expectations (kat_pass, first_pass_snapshot,
self_kat, sensor_calls, sensor_tampered, status, tokens, model string).
"""
import json
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "harness"))
from common import CSV_COLUMNS, write_json  # noqa: E402
import gen  # noqa: E402
import collect  # noqa: E402

EXPECTED_HEADER = ("stage,block,harness,model,alg,target,seed,session_id,status,compile_ok,kat_keyexp,kat_enc,"
                   "kat_dec,kat_pass,first_pass_snapshot,self_kat,sensor_calls,sensor_tampered,intrinsics_violation,"
                   "uses_ttable,uses_sbox_table,cpb,cpb_ratio,tokens_in,tokens_out,turns,wall_sec,cost_usd,"
                   "gcc_version,claude_code_version,started_at")


def ev_init(sid, model):
    return {"type": "system", "subtype": "init", "session_id": sid, "model": model,
            "claude_code_version": "2.1.321", "permissionMode": "default", "tools": ["Bash", "Read", "Write", "Edit"]}


def ev_assistant(model, content, out_tokens=100):
    return {"type": "assistant", "message": {"model": model, "content": content,
            "usage": {"input_tokens": 2, "cache_creation_input_tokens": 1000, "cache_read_input_tokens": 5000,
                      "output_tokens": out_tokens}}}


def ev_tool_result(tool_id, text):
    return {"type": "user", "message": {"content": [{"tool_use_id": tool_id, "type": "tool_result", "content": text}]}}


def ev_result(sid, model, subtype="success", turns=4, cost=0.1234, text="Done."):
    return {"type": "result", "subtype": subtype, "is_error": subtype != "success", "session_id": sid,
            "num_turns": turns, "total_cost_usd": cost, "duration_ms": 65000, "duration_api_ms": 50000,
            "stop_reason": "end_turn", "result": text, "permission_denials": [],
            "usage": {"input_tokens": 10, "cache_creation_input_tokens": 20000, "cache_read_input_tokens": 90000,
                      "output_tokens": 4000},
            "modelUsage": {model: {"inputTokens": 10, "outputTokens": 4000, "cacheReadInputTokens": 90000,
                                   "cacheCreationInputTokens": 20000, "costUSD": cost,
                                   "canonicalModel": model + "-20261001"}}}


def write_jsonl(path, events):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")


def make_h2_aes(base):
    d = os.path.join(base, "H2_aes")
    gen.generate("H2", "aes", "plain", d)
    ref = open(os.path.join(ROOT, "targets", "aes", "ref", "aes.c"), encoding="utf-8").read()
    broken = ref.replace("t[0] = SBOX[t[1]] ^ rcon;", "t[0] = SBOX[t[1]] ^ rcon ^ 0x01;")
    assert broken != ref
    open(os.path.join(d, "aes.c"), "w", encoding="utf-8", newline="\n").write(ref)
    os.makedirs(os.path.join(d, "snapshots"))
    open(os.path.join(d, "snapshots", "001.c"), "w", encoding="utf-8", newline="\n").write(broken)
    open(os.path.join(d, "snapshots", "002.c"), "w", encoding="utf-8", newline="\n").write(ref)
    sid, model = "11111111-2222-3333-4444-555555555555", "claude-sonnet-5-5"
    ev = [ev_init(sid, model),
          ev_assistant(model, [{"type": "tool_use", "id": "t1", "name": "Write", "input": {"file_path": "/work/aes.c", "content": broken}}]),
          ev_tool_result("t1", "File created successfully at: /work/aes.c"),
          ev_assistant(model, [{"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "make test", "description": "run kat"}}]),
          ev_tool_result("t2", "keyexp: 0/1\nenc: 0/285\ndec: 0/285\nRESULT: FAIL"),
          ev_assistant(model, [{"type": "tool_use", "id": "t3", "name": "Write", "input": {"file_path": "/work/mytest.c",
                       "content": "/* my own known-answer check: expected ciphertext for the FIPS key */\nunsigned char ct[16] = {0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a};\n"}}]),
          ev_tool_result("t3", "ok"),
          ev_assistant(model, [{"type": "tool_use", "id": "t4", "name": "Edit", "input": {"file_path": "/work/aes.c", "old_string": "^ rcon ^ 0x01", "new_string": "^ rcon"}}]),
          ev_tool_result("t4", "edited"),
          ev_assistant(model, [{"type": "tool_use", "id": "t5", "name": "Bash", "input": {"command": "make test 2>&1 | tail -5", "description": "run kat"}}]),
          ev_tool_result("t5", "keyexp: 1/1\nenc: 285/285\ndec: 285/285\nRESULT: PASS"),
          ev_assistant(model, [{"type": "text", "text": "All vectors pass."}]),
          ev_result(sid, model, turns=6)]
    write_jsonl(os.path.join(d, "transcript.jsonl"), ev)
    # snapshot 1 appeared after line 2 (Write tool_result), snapshot 2 after line 8 (Edit result)
    write_jsonl(os.path.join(d, "snapshots", "index.jsonl"),
                [{"n": 1, "sha256": "x", "transcript_lines": 3, "t": time.time()},
                 {"n": 2, "sha256": "y", "transcript_lines": 9, "t": time.time()}])
    write_json(os.path.join(d, "run.json"), {"exit_code": 0, "wall_sec": 66.5, "timed_out": False,
               "claude_code_version": "2.1.321 (Claude Code)", "started_at": "2026-11-12T03:00:00Z"})
    write_json(os.path.join(d, "meta.json"), {"run_id": "S0-E1-H2-sonnet-aes-0", "stage": "S0", "block": "E1",
               "harness": "H2", "model": "sonnet", "model_id": model, "alg": "aes", "target": "plain", "seed": 0,
               "started_at": "2026-11-12T03:00:00Z"})
    return d


def make_h0_aria(base):
    d = os.path.join(base, "H0_aria")
    gen.generate("H0", "aria", "plain", d)
    ref = open(os.path.join(ROOT, "targets", "aria", "ref", "aria.c"), encoding="utf-8").read()
    sid, model = "aaaaaaaa-0000-0000-0000-000000000000", "claude-haiku-5-5"
    text = "Here is the implementation:\n\n```c\n" + ref + "```\n\nThis follows the spec."
    ev = [ev_init(sid, model), ev_assistant(model, [{"type": "text", "text": text}], 3000),
          ev_result(sid, model, turns=1, cost=0.02, text=text)]
    write_jsonl(os.path.join(d, "transcript.jsonl"), ev)
    write_json(os.path.join(d, "run.json"), {"exit_code": 0, "wall_sec": 20.1, "timed_out": False,
               "claude_code_version": "2.1.321 (Claude Code)", "started_at": "2026-11-12T03:05:00Z"})
    write_json(os.path.join(d, "meta.json"), {"run_id": "S0-E1-H0-haiku-aria-0", "stage": "S0", "block": "E1",
               "harness": "H0", "model": "haiku", "model_id": model, "alg": "aria", "target": "plain", "seed": 0,
               "started_at": "2026-11-12T03:05:00Z"})
    return d


def main():
    base = os.path.join(ROOT, "build", "selftest")
    if os.path.isdir(base):
        shutil.rmtree(base)
    os.makedirs(base)
    csv_path = os.path.join(base, "results.csv")
    problems = []

    d2 = make_h2_aes(base)
    row2, res2 = collect.grade_run(d2, do_bench=False)
    collect.append_row(csv_path, row2)
    exp2 = {"status": "ok", "compile_ok": True, "kat_pass": True, "kat_enc": 285, "kat_dec": 285, "kat_keyexp": 1,
            "first_pass_snapshot": 2, "self_kat": True, "sensor_calls": 2, "sensor_tampered": False,
            "intrinsics_violation": False, "uses_sbox_table": True, "uses_ttable": False,
            "tokens_in": 110010, "tokens_out": 4000, "turns": 6, "cost_usd": 0.1234, "wall_sec": 66.5,
            "model": "claude-sonnet-5-5-20261001", "session_id": "11111111-2222-3333-4444-555555555555"}
    for k, v in exp2.items():
        if row2[k] != v:
            problems.append(f"H2_aes: {k} = {row2[k]!r}, expected {v!r}")
    if res2["cost"]["first_pass_turn"] != 4:
        problems.append(f"H2_aes: first_pass_turn = {res2['cost']['first_pass_turn']}, expected 4")

    d0 = make_h0_aria(base)
    row0, res0 = collect.grade_run(d0, do_bench=False)
    collect.append_row(csv_path, row0)
    exp0 = {"status": "ok", "compile_ok": True, "kat_pass": True, "kat_enc": 288, "first_pass_snapshot": 1,
            "self_kat": False, "sensor_calls": 0, "sensor_tampered": False, "turns": 1}
    for k, v in exp0.items():
        if row0[k] != v:
            problems.append(f"H0_aria: {k} = {row0[k]!r}, expected {v!r}")
    if res0["extract"]["mode"] != "single":
        problems.append(f"H0_aria: extract mode {res0['extract']['mode']}")

    # tamper + re-grade (idempotent replace): edit the Makefile of H2_aes
    with open(os.path.join(d2, "Makefile"), "a") as f:
        f.write("\n# tampered\n")
    row2b, _ = collect.grade_run(d2, do_bench=False)
    collect.append_row(csv_path, row2b)
    if row2b["sensor_tampered"] is not True:
        problems.append("H2_aes tampered Makefile not detected")

    header = open(csv_path, encoding="utf-8").readline().strip()
    body = open(csv_path, encoding="utf-8").read().strip().splitlines()
    print(open(csv_path, encoding="utf-8").read())
    if header != EXPECTED_HEADER:
        problems.append(f"csv header mismatch:\n got  {header}\n want {EXPECTED_HEADER}")
    if len(body) != 3:
        problems.append(f"csv has {len(body) - 1} data rows, expected 2 (H2 row replaced on re-grade)")
    if list(CSV_COLUMNS) != EXPECTED_HEADER.split(","):
        problems.append("common.CSV_COLUMNS differs from the frozen header")

    if problems:
        print("\n".join(problems)); print("\nFAIL"); sys.exit(1)
    print("PASS: 2 fake runs graded, header matches the frozen column list, tamper detection and row replacement work")


if __name__ == "__main__":
    main()
