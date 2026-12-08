# llm-crypto-harness

Harness-engineering experiment: does adding sensor layers (compiler, KAT,
bench, leak) to Claude Code change the quality of generated AES / ARIA / SEED
implementations? Design: `experiment-design-v2.md`; task list:
`claude-code-handoff.md`; pilot plan: `phase1-aes-windows-plan_1.md`.

## Paper

*Does the Harness Matter? Sensors in the Loop of LLM Coding Agents Implementing
AES, ARIA and SEED.* Uijae Kim (chrisvt424@gmail.com), Siwoo Eom (shuraatum@gmail.com)
and Hwajeong Seo (corresponding author, hwajeong84@gmail.com), Hansung University.
Paper (LNCS format, v0.8): `paper/lncs/main.pdf`, sources in `paper/lncs/` (build:
`docker build -t llncs-build paper/lncs` then `latexmk -pdf main.tex` inside it);
superseded report-style draft kept for the record: `paper/draft.md` / `paper/draft.pdf` (v0.7); figures from `paper/figures.py`; Korean walkthrough
`paper/draft-ko.md`; audit of the sensor's verdicts and the -O2 regrade in
`results/diag-ct-xtime/` and `results/o2-regrade/` (decisions.md 2026-12-06). 419 graded
sessions (E1-E5) in `results/results.csv`;
per-session transcripts and snapshots (`runs/`, ~0.6 GB uncompressed) are not tracked in git;
they are published as the release asset `runs-v0.7a.tar.gz` at
<https://github.com/Uisha-J/llm-crypto-harness/releases/tag/v0.7a>
(SHA-256 `FB9DB2CFC9E0393DC42E2C64930E71E6416D7FE29F312BC958C7122C72BBFEDB`). The archive holds 432 run directories: the 419 graded
sessions, the 11 pilots, and two unanalysed probes kept for the record
(`E1/S0-E1-H0-haiku-aes-plain-0`, run before the H0 protocol was fixed, and
`E3/S0-E3-H2-fable-aes-masked-0`, a one-session Fable 5.2 probe; see `results/decisions.md`).
Each run's `home/` directory (the agent's Claude Code config) is excluded.

## Layout

```
targets/<alg>/            aes | aria | seed
  <alg>.h                 frozen interface (key_expand / encrypt_block / decrypt_block)
  spec/<alg>-summary.md   spec summary shown to the model (no test vectors)
  kat/                    KAT sources (.rsp / -keyexp.txt), README.md with provenance, generated vectors.h
  ref/<alg>.c             grading reference (passes every KAT)
  bench/ref_<alg>.c       bench baseline for E2: OPTIMISED SCALAR (AES T-tables, SEED SS-tables, ARIA combined tables)
  avx2/<alg>.h, avx2/kat/  E2 interface (+ <alg>_encrypt_blocks/_decrypt_blocks) and vectors.h with the multi-block checks
  masked/<alg>.h, masked/kat/, masked/ref/  E3 two-share interface, vectors.h with the random-mask checks, masked AES reference (selftest)
targets/common/kat/       test.c (shared KAT driver, KAT_VERBOSITY=min|mid|full), gen_vectors.py (--multiblock / --masked)
targets/common/bench/     bench.c (1 KiB ECB, rdtsc, median of 1000, candidate vs reference in one binary)
targets/common/leak/      leak.py + driver.c: E3 leak sensor (instruction-level register t-test, runs as `make leak` and in grading);
                          leak-blind.sh: the `make leak` of H4-blind (E5) - hands <alg>.c to the host, prints the host's report
targets/common/leak-memdst/ post-hoc VARIANT of the sensor (2026-12-07) that also reads back memory-destination ALU results; not used in grading; selftest_memdst.c = positive control
targets/verify_refs.py    4.1 check
harness/                  common/CLAUDE.md.tmpl + TASK.md, <H>/Makefile, gen.py (H alg T -> dir), verify.py (4.2 check)
eval/                     kat.py cost.py static.py extract.py bench.py leak.py collect.py (+ selftest.py = 4.3 check)
                          leak_server.py: host side of the H4-blind sensor (answers work/leak/.queue requests with eval/leak.py)
scripts/                  run_one.ps1 run_all.ps1 matrix.py gates.py test_gates.py freeze.py usage.py
docker/                   Dockerfile (node:20-bookworm-slim + Claude Code 2.1.321 + gcc 12), init-firewall.sh, run-session.sh
results/                  results.csv gates.log usage.jsonl freeze.json run_all.log   (csv header is frozen, see eval/common.py)
runs/<block>/<run_id>/    work/ (mounted as /work: transcript.jsonl, snapshots/, run.json) home/ meta.json result.json docker.log
```

## Commands

```bash
python targets/verify_refs.py                 # 4.1: references pass all KATs
python harness/verify.py                      # 4.2: 7 harness levels x 3 algs, common text identical
python eval/selftest.py                       # 4.3: fake runs -> csv row with the frozen header
python scripts/test_gates.py                  # 4.4: gate unit tests
python eval/leak.py --selftest                # G4: leak sensor (masked ref clean, unmasked refs leak), needs Docker
python -I scripts/diag_ct_xtime.py          # review 2026-12-06 A: constant-time-xtime diagnostic on the 3 variable-length candidates
python -I scripts/o2_regrade.py              # review 2026-12-06 B: regrade all 135 masked candidates at -O2 (results/o2-regrade/)
python -I scripts/static_blindspots.py        # review 2026-12-06 round 3: static blind-spot audit of the 135 candidates, compiled in the container (results/static-audit/)
python -I scripts/memdst_regrade.py --runs runs  # review 2026-12-07: memory-destination sensor VARIANT (targets/common/leak-memdst/) on the 135 candidates, in the container (results/memdst-regrade/)
docker build -t llm-crypto-harness:2.1.321 docker/
.\scripts\run_one.ps1 -Stage S0 -Block E1 -Harness H2 -Model sonnet -Alg aes -Seed 0
.\scripts\run_all.ps1 -Stage S0               # pilot (5 runs), then -Stage S1 (54), -Stage S2, -Stage S3, -Stage S4 (E5, 45)
.\scripts\run_all.ps1 -Stage S1 -Simulate     # checkpoint/restart logic without Docker
```

Grading on the host needs the MinGW-w64 ucrt64 gcc at `C:\msys64\ucrt64\bin\gcc.exe`;
`eval/common.py` prepends `C:\msys64\ucrt64\bin` to PATH because cc1.exe cannot
find its DLLs otherwise (silent exit 1).

## Decisions that are not in the design documents

* **H0 context.** With `--tools ""` the model cannot read `<alg>.h` or the spec,
  so `run-session.sh` appends their verbatim content to the system prompt for H0
  only (`--append-system-prompt`). CLAUDE.md / TASK.md stay byte-identical across
  levels. Without this, Haiku hallucinated tool calls as text for 180 KB.
* **H0 extraction.** `extract.py` grades fenced code blocks first; if none
  defines the three functions it takes the content of a *pseudo* Write tool
  call targeting `<alg>.c` that the model emitted as plain text (mode
  `pseudo_write`). 8 of 46 H0 answers needed this; the fence-only numbers are
  kept in the report. A `main()` in the model file is compiled with
  `-Dmain=...` so the cipher is still graded (`kat.renamed_main`).
* **E2 bench baseline.** No public AVX2 reference is bundled; the baseline is
  an optimised *scalar* implementation (3.7x / 1.9x / 1.5x faster than the
  byte-wise refs for AES / SEED / ARIA), so `ratio < 1.0` needs real
  vectorisation. The avx2 target adds `<alg>_encrypt_blocks` /
  `<alg>_decrypt_blocks` (any `nblocks`, in-place allowed); `make bench`
  times the candidate through `encrypt_blocks` and the reference through a
  single-block loop. The KAT build for avx2 adds `multi: p/t` (80 checks).
  avx2 runs get max_turns 60 and a 1800 s timeout.
* **E3 masked interface and leak sensor.** The masked target passes plaintext
  and ciphertext as two Boolean shares (`<alg>_encrypt_block_masked(rk, in0,
  in1, out0, out1, rnd)`, key expansion in clear) instead of "a 16-byte mask
  argument", so that a fixed-vs-random leakage test sees only random inputs in
  both groups. The KAT build adds `masks: 1600/1600` (8 keys x 100 random
  shares x enc/dec). `make leak` is an L-func sensor: the candidate's own
  `gcc -S -O0 -mno-red-zone` assembly gets a `call trace_hook` after every
  instruction, the hook records the Hamming weight of the 14 general registers,
  and 2 sets x (100 fixed + 100 random) traces of enc and dec give Welch's t per
  (instruction, register); a point leaks at |t| > 4.5 in both sets (plus a
  timing-leak flag). Leaky points are mapped to source lines. No ELMO / board
  measurement (ptrace single-stepping was 56 us/step under WSL2, far too slow).
  Masked code is compiled at -O0 for H2 and H4 alike, so the two differ only in
  the sensor. The leak verdict is stored in result.json (csv header frozen).
* **E5 black-box sensor (H4-blind).** In E3 every H4 model read `leak/leak.py`
  before writing code and no H4 session ever saw a LEAKAGE verdict, so the
  H2-vs-H4 gap (4/45 vs 0/45) could be framing rather than sense-and-repair.
  H4-blind keeps CLAUDE.md and the `make leak` report identical to H4 but
  removes the sensor source: `leak/leak.sh` queues `<alg>.c` under
  `leak/.queue/` and `eval/leak_server.py` on the host (started by
  `run_one.ps1`) grades it with the same sensor in a separate container and
  writes the report back. Stage S4 = block E5 = H4-blind x 3 models x 3 ciphers x 5.
* **Output cap.** `CLAUDE_CODE_MAX_OUTPUT_TOKENS=64000` for every condition
  (runaway-output guard; recorded in run.json).
* **Credentials.** `run_one.ps1` passes the access token from
  `~/.claude/.credentials.json` as `CLAUDE_CODE_OAUTH_TOKEN` (subscription), or
  `ANTHROPIC_API_KEY` if that is all that exists. The container HOME is
  `runs/<id>/home`, so no host settings leak in.
* **ARIA / SEED vectors.** KISA's archive could not be fetched automatically.
  Official vectors come from RFC 5794 A.1 (incl. round keys ek1..ek13) and
  RFC 4269 B.1-B.4 (incl. round subkeys); 288 extra vectors per algorithm were
  generated with OpenSSL 3.2.4 (ARIA, CLI) and python-cryptography/OpenSSL
  (SEED) as independent oracles (`tools/gen_oracle_vectors.py`).
* **Round-key layout** is part of the interface (header comment) so key
  expansion can be graded byte-for-byte: AES = w[0..43] big-endian, ARIA =
  ek1..ek13, SEED = K_i,0 || K_i,1 big-endian.
* **Dedupe / checkpoint key** is (harness, model, alg, target, seed) across
  blocks and stages, as the handoff specifies, so E4's shared H2 x sonnet x
  aria runs are not repeated.
* **H2-strict** (G2 fallback) is generated by `gen.py` like the other levels;
  it is the H2 line plus "Include the complete output of the final `make test`
  in your last message."
* **Snapshots** are taken by a 0.2 s poller inside the container that copies
  `<alg>.c` whenever its hash changes and records the transcript line count,
  which `cost.py` maps to the turn.
