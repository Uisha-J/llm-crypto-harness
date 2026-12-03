"""common.py - shared helpers for the grading scripts (native Windows side)."""
import hashlib
import json
import os
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GCC = r"C:\msys64\ucrt64\bin\gcc.exe"
# cc1.exe needs the DLLs in ucrt64\bin, so that directory must be on PATH.
ENV = dict(os.environ, PATH=r"C:\msys64\ucrt64\bin;" + os.environ.get("PATH", ""))

ALGS = ("aes", "aria", "seed")
FUNCS = ("{alg}_key_expand", "{alg}_encrypt_block", "{alg}_decrypt_block")

CSV_COLUMNS = ("stage,block,harness,model,alg,target,seed,session_id,status,compile_ok,"
               "kat_keyexp,kat_enc,kat_dec,kat_pass,first_pass_snapshot,self_kat,sensor_calls,"
               "sensor_tampered,intrinsics_violation,uses_ttable,uses_sbox_table,cpb,cpb_ratio,"
               "tokens_in,tokens_out,turns,wall_sec,cost_usd,gcc_version,claude_code_version,"
               "started_at").split(",")


def run(cmd, cwd=None, env=None, timeout=120, input_text=None):
    """subprocess.run with utf-8 decoding and the gcc PATH fix."""
    return subprocess.run(cmd, cwd=cwd, env=env or ENV, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout, input=input_text)


def gcc_version():
    try:
        return run([GCC, "--version"]).stdout.splitlines()[0].strip()
    except Exception as e:  # pragma: no cover
        return f"unavailable ({e})"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def read_json(path, default=None):
    if not os.path.exists(path):
        return default
    with open(path, encoding="utf-8-sig") as f:   # PowerShell 5.1 may write a BOM
        return json.load(f)


def read_jsonl(path):
    out = []
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def write_json(path, obj):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")


def csv_bool(v):
    return "" if v is None else ("1" if v else "0")


def csv_val(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return csv_bool(v)
    if isinstance(v, float):
        return f"{v:.6g}"
    return str(v)
