#!/usr/bin/env python3
"""extract.py - pull <alg>.c out of an H0 (no-tools) transcript.

usage: extract.py <run_dir> --alg aes [--out <run_dir>/aes.c]

H0 runs with --max-turns 1 and no tools, so the implementation only exists as
fenced code blocks in the assistant's text.  Strategy:
  1. collect every fenced code block (```c, ```C, ```cpp or untagged) from all
     assistant text blocks and from the final `result` text;
  2. prefer the LAST block that defines all three interface functions;
  2b. else the LAST pseudo Write tool call (plain text) targeting <alg>.c that
     defines all three (mode "pseudo_write");
  3. otherwise concatenate, in order, the blocks that define at least one of
     them (deduplicated), which handles answers split into several blocks;
  4. if nothing matches, write the largest block (so compile failure is graded,
     not silently skipped).
Returns a dict {found, blocks, mode, path}.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import read_jsonl  # noqa: E402

FENCE = re.compile(r"```[ \t]*([A-Za-z0-9_+-]*)[^\n]*\n(.*?)```", re.S)
# Without tools the models often emit a *pseudo* Write tool call as plain text
# (<invoke name="Write"><parameter name="file_path">/work/aes.c</parameter>
# <parameter name="content">...</parameter>) instead of a fenced block. The
# content of such a call that targets <alg>.c is the model's deliverable, so it
# is taken as a candidate block too (decision 2026-11-12, results/decisions.md).
PSEUDO_WRITE = re.compile(
    r'<parameter\s+name="file_path">\s*([^<]*?)\s*</parameter>\s*'
    r'<parameter\s+name="content">(.*?)</parameter>', re.S)


def code_blocks(text):
    out = []
    for lang, body in FENCE.findall(text or ""):
        if lang.lower() in ("", "c", "cpp", "c99", "h"):
            out.append(body)
    return out


def pseudo_write_blocks(text, alg):
    out = []
    for path, body in PSEUDO_WRITE.findall(text or ""):
        if path.strip().endswith(f"{alg}.c"):
            out.append(body.lstrip("\n"))
    return out


def defines(block, fn):
    """True if the block holds a *definition* of fn (return type, name, parameter
    list, opening brace) rather than a call or a prototype."""
    return re.search(rf"\bvoid\s+{re.escape(fn)}\s*\([^;{{}}]*\)\s*\{{", block) is not None


def extract(run_dir, alg, out_path=None):
    events = read_jsonl(os.path.join(run_dir, "transcript.jsonl"))
    texts = []
    for e in events:
        if e.get("type") == "assistant":
            for c in (e.get("message", {}).get("content") or []):
                if c.get("type") == "text":
                    texts.append(c.get("text", ""))
        elif e.get("type") == "result" and isinstance(e.get("result"), str):
            texts.append(e["result"])
    blocks, pseudo = [], []
    for t in texts:
        blocks += code_blocks(t)
        pseudo += pseudo_write_blocks(t, alg)
    fns = [f"{alg}_key_expand", f"{alg}_encrypt_block", f"{alg}_decrypt_block"]
    full = [b for b in blocks if all(defines(b, f) for f in fns)]
    full_pseudo = [b for b in pseudo if all(defines(b, f) for f in fns)]
    mode, chosen = None, None
    if full:
        mode, chosen = "single", full[-1]
    elif full_pseudo:
        mode, chosen = "pseudo_write", full_pseudo[-1]
    else:
        blocks = blocks + pseudo
        partial, seen = [], set()
        for b in blocks:
            if any(defines(b, f) for f in fns) and b not in seen:
                partial.append(b); seen.add(b)
        if partial:
            mode, chosen = "concatenated", "\n\n".join(partial)
        elif blocks:
            mode, chosen = "largest", max(blocks, key=len)
    res = {"found": chosen is not None, "blocks": len(blocks), "pseudo_write_blocks": len(pseudo),
           "mode": mode, "path": None}
    if chosen is not None:
        out_path = out_path or os.path.join(run_dir, f"{alg}.c")
        with open(out_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(chosen if chosen.endswith("\n") else chosen + "\n")
        res["path"] = out_path
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--alg", required=True)
    ap.add_argument("--out")
    a = ap.parse_args()
    print(json.dumps(extract(a.run_dir, a.alg, a.out), indent=2))


if __name__ == "__main__":
    main()
