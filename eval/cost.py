#!/usr/bin/env python3
"""cost.py - token / turn / time / status from a Claude Code stream-json transcript.

usage: cost.py <run_dir> [--alg aes] [--grade-snapshots]

Reads <run_dir>/transcript.jsonl (and run.json written by run-session.sh).

Returns (and prints as JSON):
  session_id, model (canonical model string seen in the transcript),
  claude_code_version, status, stop_reason, turns, tokens_in, tokens_out,
  tokens_cache_read, tokens_cache_create, cost_usd, wall_sec, api_sec,
  tool_attempts, tool_uses (per tool name), permission_denials,
  rate_limit_events, and with --grade-snapshots: snapshots (list with kat
  result per snapshot), first_pass_snapshot, first_pass_turn.

tokens_in = input_tokens + cache_creation_input_tokens + cache_read_input_tokens
(everything the model read); the three parts are also reported separately.

status: ok | max_turns | error | timeout | failed
  ok        result.subtype == "success"
  max_turns result.subtype == "error_max_turns"
  error     any other result subtype / is_error
  timeout   run.json says timed_out (no result event)
  failed    no result event and no timeout (crash, auth failure, ...)
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import read_json, read_jsonl  # noqa: E402


def analyse(run_dir, alg=None, grade_snapshots=False, target="plain"):
    events = read_jsonl(os.path.join(run_dir, "transcript.jsonl"))
    run_json = read_json(os.path.join(run_dir, "run.json"), {}) or {}
    out = {"session_id": None, "model": None, "claude_code_version": run_json.get("claude_code_version"),
           "status": None, "stop_reason": None, "turns": 0, "assistant_messages": 0,
           "tokens_in": None, "tokens_out": None, "tokens_cache_read": None, "tokens_cache_create": None,
           "cost_usd": None, "wall_sec": run_json.get("wall_sec"), "api_sec": None,
           "tool_attempts": 0, "tool_uses": {}, "permission_denials": 0, "rate_limit_events": 0,
           "result_text": None, "exit_code": run_json.get("exit_code"), "timed_out": run_json.get("timed_out")}
    result = None
    for e in events:
        t = e.get("type")
        if t == "system" and e.get("subtype") == "init":
            out["session_id"] = e.get("session_id")
            out["claude_code_version"] = e.get("claude_code_version") or out["claude_code_version"]
            out["model"] = e.get("model")
        elif t == "assistant":
            msg = e.get("message", {})
            out["assistant_messages"] += 1
            if msg.get("model"):
                out["model"] = msg["model"]
            for c in msg.get("content", []) or []:
                if c.get("type") == "tool_use":
                    out["tool_attempts"] += 1
                    name = c.get("name", "?")
                    out["tool_uses"][name] = out["tool_uses"].get(name, 0) + 1
        elif t == "rate_limit_event":
            out["rate_limit_events"] += 1
        elif t == "result":
            result = e
    if result:
        out["session_id"] = result.get("session_id") or out["session_id"]
        sub = result.get("subtype")
        out["status"] = "ok" if sub == "success" else ("max_turns" if sub == "error_max_turns" else "error")
        if result.get("is_error") and sub == "success":
            out["status"] = "error"
        out["stop_reason"] = result.get("stop_reason") or result.get("terminal_reason")
        out["turns"] = result.get("num_turns", out["assistant_messages"])
        u = result.get("usage") or {}
        out["tokens_cache_read"] = u.get("cache_read_input_tokens", 0)
        out["tokens_cache_create"] = u.get("cache_creation_input_tokens", 0)
        out["tokens_in"] = (u.get("input_tokens", 0) + out["tokens_cache_read"] + out["tokens_cache_create"])
        out["tokens_out"] = u.get("output_tokens", 0)
        out["cost_usd"] = result.get("total_cost_usd")
        out["api_sec"] = (result.get("duration_api_ms") or 0) / 1000.0
        if out["wall_sec"] is None and result.get("duration_ms") is not None:
            out["wall_sec"] = result["duration_ms"] / 1000.0
        out["permission_denials"] = len(result.get("permission_denials") or [])
        mu = result.get("modelUsage") or {}
        if mu:
            # prefer the canonical model string of the (single) model that did the work
            main = max(mu.items(), key=lambda kv: kv[1].get("outputTokens", 0))
            out["model"] = main[1].get("canonicalModel") or main[0]
        rt = result.get("result")
        out["result_text"] = rt if isinstance(rt, str) else None
    else:
        out["status"] = "timeout" if run_json.get("timed_out") else "failed"
        out["turns"] = out["assistant_messages"]

    if grade_snapshots and alg:
        out.update(grade_snapshot_series(run_dir, alg, events, target))
    return out


def turn_at_line(events, n_lines):
    """Number of assistant messages among the first n_lines transcript lines."""
    return sum(1 for e in events[:n_lines] if e.get("type") == "assistant")


def grade_snapshot_series(run_dir, alg, events, target="plain"):
    from kat import grade
    idx = read_jsonl(os.path.join(run_dir, "snapshots", "index.jsonl"))
    snaps, first_n, first_turn = [], None, None
    for rec in idx:
        n = rec.get("n")
        path = os.path.join(run_dir, "snapshots", f"{n:03d}.c")
        g = grade(alg, path, "min", target)
        snaps.append({"n": n, "sha256": rec.get("sha256"), "transcript_lines": rec.get("transcript_lines"),
                      "turn": turn_at_line(events, rec.get("transcript_lines") or 0),
                      "compile_ok": g["compile_ok"], "kat_pass": g["kat_pass"]})
        if g["kat_pass"] and first_n is None:
            first_n, first_turn = n, snaps[-1]["turn"]
    return {"snapshots": snaps, "first_pass_snapshot": first_n, "first_pass_turn": first_turn}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--alg")
    ap.add_argument("--target", default="plain")
    ap.add_argument("--grade-snapshots", action="store_true")
    a = ap.parse_args()
    print(json.dumps(analyse(a.run_dir, a.alg, a.grade_snapshots, a.target), indent=2))


if __name__ == "__main__":
    main()
