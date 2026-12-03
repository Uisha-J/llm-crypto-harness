#!/usr/bin/env python3
"""freeze.py - pin the generation environment at the start of S1 and verify it before every run.

usage: freeze.py --init [--image llm-crypto-harness:2.1.321]
       freeze.py --check [--image ...]

results/freeze.json records:
  image            tag and docker image id
  claude_code_version   CLAUDE_CODE_VERSION baked into the image
  model_ids        the three model strings used by run_one.ps1
  template_sha256  hash over every file that defines what the model sees:
                   harness/common/*, harness/*/Makefile, harness/gen.py,
                   targets/common/kat/*, targets/<alg>/<alg>.h,
                   targets/<alg>/spec/*, targets/<alg>/kat/vectors.h
--check exits 1 and prints the differing field when anything moved.
"""
import argparse
import glob
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FREEZE = os.path.join(ROOT, "results", "freeze.json")
MODEL_IDS = {"haiku": "claude-haiku-5-5", "sonnet": "claude-sonnet-5-5", "opus": "claude-opus-5-5"}


def template_files():
    pats = ["harness/common/*", "harness/*/Makefile", "harness/gen.py", "targets/common/kat/*",
            "targets/*/*.h", "targets/*/spec/*", "targets/*/kat/vectors.h", "docker/*",
            # E2 (avx2 target): interface with the multi-block functions, its vectors.h,
            # the bench driver and the scalar baselines the model is measured against
            "targets/*/avx2/*.h", "targets/*/avx2/kat/vectors.h", "targets/common/bench/*", "targets/*/bench/*",
            # E3 (masked target): two-share interface, its vectors.h, the leak sensor the model runs
            "targets/*/masked/*.h", "targets/*/masked/kat/vectors.h", "targets/common/leak/*"]
    files = []
    for p in pats:
        files += glob.glob(os.path.join(ROOT, p))
    return sorted(f for f in files if os.path.isfile(f))


def file_shas():
    """per-file sha256 (CRLF-normalised), keyed by repo-relative path"""
    out = {}
    for f in template_files():
        rel = os.path.relpath(f, ROOT).replace("\\", "/")
        with open(f, "rb") as fh:
            out[rel] = hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()
    return out


def template_sha():
    h = hashlib.sha256()
    for f in template_files():
        rel = os.path.relpath(f, ROOT).replace("\\", "/")
        h.update(rel.encode())
        with open(f, "rb") as fh:
            h.update(fh.read().replace(b"\r\n", b"\n"))
    return h.hexdigest()


def image_info(tag):
    r = subprocess.run(["docker", "image", "inspect", tag, "--format", "{{.Id}}|{{range .Config.Env}}{{.}};{{end}}"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode:
        return {"id": None, "claude_code_version": None, "error": r.stderr.strip()}
    img_id, env = r.stdout.strip().split("|", 1)
    ver = next((e.split("=", 1)[1] for e in env.split(";") if e.startswith("CLAUDE_CODE_VERSION=")), None)
    return {"id": img_id, "claude_code_version": ver}


def current(tag):
    info = image_info(tag)
    return {"image": {"tag": tag, "id": info["id"]}, "claude_code_version": info["claude_code_version"],
            "model_ids": MODEL_IDS, "template_sha256": template_sha(), "template_files": len(template_files()),
            "file_sha256": file_shas()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--init", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--image", default="llm-crypto-harness:2.1.321")
    a = ap.parse_args()
    cur = current(a.image)
    if a.init:
        os.makedirs(os.path.dirname(FREEZE), exist_ok=True)
        if os.path.exists(FREEZE):
            print(f"{FREEZE} already exists - not overwriting"); sys.exit(1)
        with open(FREEZE, "w", encoding="utf-8", newline="\n") as f:
            json.dump(cur, f, indent=2, sort_keys=True)
        print(json.dumps(cur, indent=2)); return
    if a.check:
        if not os.path.exists(FREEZE):
            print("freeze.json missing - run freeze.py --init at the start of S1"); sys.exit(1)
        frozen = json.load(open(FREEZE, encoding="utf-8"))
        diffs = [k for k in ("image", "claude_code_version", "model_ids", "template_sha256") if frozen.get(k) != cur.get(k)]
        if diffs:
            print("FREEZE MISMATCH: " + ", ".join(diffs))
            for k in diffs:
                if k == "template_sha256" and frozen.get("file_sha256"):
                    old, new = frozen["file_sha256"], cur["file_sha256"]
                    for p in sorted(set(old) | set(new)):
                        if old.get(p) != new.get(p):
                            print(f"  {p}: {'added' if p not in old else 'removed' if p not in new else 'changed'}")
                else:
                    print(f"  {k}: frozen={frozen.get(k)} current={cur.get(k)}")
            sys.exit(1)
        print("freeze ok"); return
    print(json.dumps(cur, indent=2))


if __name__ == "__main__":
    main()
