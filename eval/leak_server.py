#!/usr/bin/env python3
"""leak_server.py - host side of the black-box leak sensor (harness level H4-blind, block E5).

usage: leak_server.py --work <run>/work --alg aes [--log <run>/leak_server.log] [--traces 100]

Inside the container `make leak` runs leak/leak.sh, which copies <alg>.c to
leak/.queue/<id>.src and waits for leak/.queue/<id>.out.  This process polls the
queue on the host, grades every request with eval/leak.py (the same sensor, in a
separate container, against the template header) and writes <id>.rc then
<id>.out (atomically, via rename).  The model therefore sees the sensor's report
but never its source.  Exits when <work>/run.json appears (session over), when
leak/.queue/.stop exists, or when killed by run_one.ps1.
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leak  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--alg", required=True, choices=("aes", "aria", "seed"))
    ap.add_argument("--traces", type=int, default=100)
    ap.add_argument("--log")
    ap.add_argument("--poll", type=float, default=0.5)
    a = ap.parse_args()
    q = os.path.join(a.work, "leak", ".queue")
    logf = open(a.log, "a", encoding="utf-8") if a.log else None

    def log(msg):
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}"
        if logf:
            logf.write(line + "\n")
            logf.flush()
        else:
            print(line, flush=True)

    log(f"leak_server start work={a.work} alg={a.alg}")
    served = 0
    try:
        while True:
            if os.path.exists(os.path.join(q, ".stop")) or os.path.exists(os.path.join(a.work, "run.json")):
                break
            reqs = sorted(f for f in os.listdir(q) if f.endswith(".src")) if os.path.isdir(q) else []
            for f in reqs:
                rid = f[:-4]
                out = os.path.join(q, rid + ".out")
                if os.path.exists(out):
                    continue
                t0 = time.time()
                res = leak.leak(a.alg, os.path.join(q, f), traces=a.traces)
                text = res.get("output") or ""
                rc = res.get("exit_code")
                if rc is None:
                    text = (text + "\n" if text else "") + "RESULT: LEAK TEST FAILED (the leakage tester is unavailable)\n"
                    rc = 2
                with open(os.path.join(q, rid + ".rc"), "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(str(rc))
                with open(out + ".tmp", "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(text if text.endswith("\n") else text + "\n")
                os.replace(out + ".tmp", out)
                served += 1
                with open(os.path.join(q, rid + ".json"), "w", encoding="utf-8", newline="\n") as fh:
                    json.dump({k: v for k, v in res.items() if k != "output"}, fh, indent=1)
                log(f"served {rid}: status={res.get('status')} leakage={res.get('leakage')} rc={rc} "
                    f"error={res.get('error')} in {time.time() - t0:.1f}s")
            time.sleep(a.poll)
    except KeyboardInterrupt:
        pass
    finally:
        log(f"leak_server stop served={served}")


if __name__ == "__main__":
    main()
