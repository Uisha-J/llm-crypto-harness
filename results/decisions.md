# Decision log (branches taken without asking)

| when (KST) | situation | options | taken | why |
|---|---|---|---|---|
| 2026-11-12 03:20 | H0 model cannot read aes.h / spec with no tools; Haiku emitted fake tool calls for 180 KB | (a) leave as is (b) append header+spec to system prompt for H0 only (c) give H0 the Read tool | (b) | keeps CLAUDE.md/TASK.md identical; (c) changes turn structure |
| 2026-11-12 03:20 | runaway output in H0 | cap output tokens uniformly / no cap | CLAUDE_CODE_MAX_OUTPUT_TOKENS=64000 for all conditions | recorded in run.json; identical across conditions |
| 2026-11-12 02:55 | KISA ARIA/SEED vector archive not fetchable | RFC vectors only / RFC + OpenSSL-oracle vectors | RFC + 288 oracle vectors per algorithm | provenance in targets/*/kat/README.md |
| 2026-11-12 03:49 | run_all mis-passed parameters, then mis-counted successes as FAILED | - | fixed (hashtable splatting, Out-Host); S0 rows were correct either way | csv rows come from collect.py, not from the counter |
| 2026-11-12 04:00 | user asleep: "실측 다 끝나면 컴퓨터 꺼 줘" | (a) stop after S1 and shut down (b) also run S2 E1+E4 (108 runs) before shutting down (c) run full S2 incl. E2 | (b) if S1 failure rate < 20% and no freeze mismatch | E2 needs real AVX2 references (placeholders now) and a multi-block API decision; E1+E4 are pure E1-style runs already validated by S0/S1; subscription window at ~9% |
| 2026-11-12 04:31 | S1 finished 54/54 ok (0 failures, 37 min, $5.24 list-price equiv., weekly window 10%) | stop / continue to S2 E1+E4 / full S2 | continue with S2 -Blocks E1,E4 (108 runs) | failure rate 0 %, freeze ok; preliminary G1 = no ceiling (Opus H0 AES 0/2), G2 = harness effect present (proceed); preliminary gate lines moved to results/gates-preliminary-S1.log so run_all re-evaluates at N=5 |
| 2026-11-12 04:40 | 4 of 7 S1 H0 failures were link errors: the model's single code block contains its own main() (self-test) which collides with kat/test.c | (a) count as fail (deliverable not linkable) (b) compile the model source with -Dmain renamed and grade the cipher; record renamed_main | (b), applied to every harness level uniformly; all runs re-graded after S2 | the experiment measures cipher correctness; the self-test main is the self_kat phenomenon, already a covariate. H0 sonnet aria seed 2 stays FAIL: its key_expand overruns the 208-byte buffer (canary check) |
| 2026-11-12 04:37 | extract.py picked the model's *test* block (calls) instead of the implementation block for 4 H0 Opus answers; all 4 actually pass | re-grade now (csv rewrite while S2 appends) / wait until S2 ends | re-grade the 20 H0 rows now so G1 at N=5 sees correct AES H0 data; full re-grade of every run after S2 | a concurrent append could at worst drop one row, which the checkpoint would simply re-run |
| 2026-11-12 05:50 | S2 E1(seed 3-5)+E4 finished 106/108 ok (2 deduped with S0 E4), 74 min, $9.33 list-equiv., weekly window 10 %; full re-grade of every run dir changed no existing row but surfaced runs/E1/S0-E1-H0-haiku-aes-plain-0 (the 180 KB hallucination run from BEFORE the H0 context injection, never in the csv) | keep the row / drop it | dropped; directory kept | it ran under a different H0 protocol (no header/spec in the prompt); S0 is excluded from gates anyway |
| 2026-11-12 05:53 | 9 of the 11 H0 failures are "no code block": the model wrote the whole file inside a pseudo Write tool call in plain text (`<invoke name="Write"><parameter name="file_path">/work/aes.c</parameter><parameter name="content">...`) instead of a fence | (a) count as fail (no fenced deliverable) (b) also extract the content of a pseudo Write targeting <alg>.c (mode "pseudo_write"), fenced blocks still preferred | (b) = official grading; strict (fence-only) numbers kept in the report | the experiment grades cipher correctness, not tool-call syntax; pseudo tool calls are already a covariate (static.pseudo_tool_calls). 8 runs recovered, 6 of them pass; 1 run (haiku seed 4) still has no code |
| 2026-11-12 05:56 | with pseudo-Write recovery G1 flips: all 3 models AES H0 = 5/5 -> ceiling -> ARIA/SEED N=7 (strict grading: haiku 4/5, sonnet 3/5 -> N=5) | stop at N=5 / top up E1 aria+seed seeds 6-7 (34 runs, ~25 min) before shutdown | top up now (`run_all -Stage S2 -Blocks E1`, G1/G2/G3 re-evaluations appended to results/gates.log) | it is the designed protocol; budget trivial; user asked for all measurements to finish before shutdown |
| 2026-11-12 06:30 | N=7 top-up finished 34/34 ok (all pass); final gates G1 ceiling=true, G2 harness_effect=true/proceed, G3 keep haiku; 199 csv rows, $18.62 list-equiv., weekly window 10 % | shut down now / also run E2 | shut down (`shutdown /s /t 120`) | E2 still blocked on real AVX2 references and the multi-block API; report in results/report-2026-11-12.md |
| 2026-11-12 20:30 | E2 (AVX2) prerequisites: the design wants a public AVX2 implementation as bench reference; none is in the repo, and the block-only interface cannot be vectorised 8-way | (a) keep the scalar placeholder as reference (ratio < 1.0 reachable with T-tables alone) (b) write real AVX2 references (days) (c) OPTIMISED SCALAR references (AES T-tables, SEED SS-tables, ARIA combined SL+A tables) + add `<alg>_encrypt_blocks/_decrypt_blocks(rk, in, out, nblocks)` to an avx2-only header `targets/<alg>/avx2/<alg>.h` | (c); plain header, CLAUDE.md, Makefiles for T=plain stay byte-identical (checked against the E1 run dirs; verify.py PASS) | ratio < 1.0 now needs actual vectorisation; baselines are 3.7x (AES) / 1.9x (SEED) / 1.5x (ARIA) faster than the byte-wise refs and pass every KAT |
| 2026-11-12 20:30 | avx2 KAT must also check the multi-block functions | add a `multi: p/t` section to test.c under `#ifdef KAT_MULTIBLOCK` (n = 64, 13, 1, 0, in-place; enc+dec; 8 keys = 80 checks); plain output unchanged | done; kat.py requires multi to pass for target avx2 | - |
| 2026-11-12 20:30 | avx2 runs write more code and iterate on `make bench` | max_turns 30 / timeout 1200 s as in E1, or raise | avx2 only: max_turns 60, timeout 1800 s (run_one.ps1); recorded in meta.json | E1 conditions unchanged |
| 2026-11-12 20:30 | CLAUDE.md "Done when" for T=plain says "do not ... optimize" which would contradict an optimisation task | keep text / target-specific Done paragraph | target-specific: avx2 = "passes the vectors (incl. multi-block checks) and the multi-block functions are as fast as you can make them with AVX2. Stop once it does; do not refactor or add anything else."; H2 and H3 share it, only the harness line differs | plain rendering byte-identical to E1 |
| 2026-11-12 20:40 | freeze.json template hash changed (gen.py, test.c, H3 Makefile, CLAUDE.md.tmpl edited for E2) | stop / re-freeze | old file kept as results/freeze-E1.json; re-initialised with the avx2 files added to the hashed set | what E1 models saw is byte-identical; E1 is finished anyway |
| 2026-11-12 20:40 | E2 pilot failed at once: the OAuth access token in ~/.claude/.credentials.json had expired (8 h lifetime, host has no `claude` CLI to refresh it) | ask the user to log in / refresh automatically | run_one.ps1 now refreshes the token through Claude Code inside the image (one headless Haiku call on a copy of the credentials file) when it is within 15 min of expiry; the 3 failed pilot rows/dirs were deleted | user is away; E2 runs for hours |
| 2026-11-12 20:45 | E2 pilot (S0, avx2): H2 sonnet aes pass ratio 0.92; H3 sonnet aes pass ratio 0.39 (377 _mm256 calls, 197 s, $0.42); H3 haiku seed pass ratio 0.63 | start the 90-run block / adjust | started `run_all -Stage S2 -Blocks E2` (N=5, Haiku kept per G3) | pipeline verified end to end (KAT incl. multi, bench on host, static avx2 metrics) |

## 2026-11-13 03:17 - E2 finished

* `run_all -Stage S2 -Blocks E2` finished 03:17 KST: done=90 failed=0. No G6 pause, no token refresh was needed (token valid until 04:38).
* Report regenerated as results/report-2026-11-13.md (report.py names the file by date; report-2026-11-12.md is the E1-only version and is kept). An E2 "Reading the numbers" section was appended by hand.
* Interpretation recorded there: correctness at ceiling, bench sensor lowers median ratio on AES/SEED but not significantly at N=5 (MWU p=0.15/0.56); model tier dominates. No grading rule changed; no re-grade of E1 rows.
* Not done: E3 (masked + leak.py), ePrint paper, git commit. PC shut down after this entry per the user's instruction ("끝나면 컴퓨터 꺼줘").

## 2026-11-28 - E3 (masked target + leak sensor) prepared

Two weeks after E2 the user said "진행해"; the paper was explicitly set aside earlier ("논문은 일단 배제하고"),
so the next step of the frozen pipeline (E1 -> E4 -> E2 -> E3) is E3: {H2, H4} x 3 models x 3 ciphers x T=masked x N=5 = 90 runs, stage S3.

* **Interface** (`targets/<alg>/masked/<alg>.h`, same file name as the other targets so the common CLAUDE.md
  text applies): `<alg>_key_expand` unchanged (round keys in clear) + `<alg>_encrypt_block_masked` /
  `<alg>_decrypt_block_masked(rk, in_share0, in_share1, out_share0, out_share1, rnd)`. The handoff's
  "additionally takes a 16-byte random mask" became the two-share form because a fixed-vs-random leakage
  test is otherwise tripped by the (public) plaintext bytes themselves; with shared I/O both groups see only
  uniformly random inputs and any unmasked plaintext-dependent intermediate is the signal. The plain
  single-block functions are not declared for the masked target.
* **KAT** (`targets/common/kat/test.c`, `#elif defined(KAT_MASKED)`): the 285-291 vectors are driven through a
  wrapper that splits/recombines shares, plus `masks: 1600/1600` = 8 keys x 100 random share/rnd pairs x enc/dec.
  Plain and avx2 output formats unchanged; vectors.h generated with `gen_vectors.py <alg> --masked`.
* **Leak sensor = L-func only (G4 mode)**, no ELMO/Cortex-M0 (design 3.3): ptrace single-stepping measured
  56 us/step under WSL2 (a block would take >20 min per `make leak`), so the sensor instruments the
  candidate's own `gcc -S -O0 -mno-red-zone` assembly with a `call trace_hook` after every instruction
  (`targets/common/leak/leak.py` + `driver.c`). The hook records the Hamming weight of the 14 general
  registers per instruction; the driver runs 2 sets x (100 fixed + 100 random) traces of enc and of dec,
  fresh random shares/rnd in both groups, Welch t per (instruction, register), leak = |t| > 4.5 in both sets
  with the same sign (plus a timing-leak flag: fixed-group instruction count constant while the random
  group's varies). Leaky points are mapped to source lines with addr2line. ~3-8 s per call in the container.
  This is a value-based first-order leakage model (register HW), not a power measurement; stated as such.
* **Selftest / G4**: masked AES reference (`targets/aes/masked/ref/aes.c`, per-row masks + recomputed masked
  S-box, constant-time) -> no leakage (max |t| 3.6/3.4 enc, 3.9/3.2 dec over ~22k/169k instructions);
  the unmasked plain references of AES/ARIA/SEED behind a share-recombining shim -> leakage with
  max |t| 32-187 and tens of thousands of points. No masked ARIA/SEED reference was written (not needed for
  grading; the negatives cover all three ciphers). run_all runs the selftest before E3 and logs it as G4.
* **-O0 for both H2 and H4** of the masked target (gen.py patches the CFLAGS line; H4/Makefile base is the
  common -O2 line). The handoff said -O0 "H4 only", but then H2 and H4 would differ in optimisation level as
  well as in the sensor. Grading KAT stays -O2 (correctness only); grading leak is -O0 in Docker.
* max_turns 60 / timeout 1800 s for masked (as avx2). Leak verdict is stored in result.json ("leak"), the
  csv header stays frozen; report.py gets an E3 section.
* freeze.json re-initialised (previous pin kept as results/freeze-E2.json); freeze.py now records per-file
  hashes and names the changed files on a mismatch. Changed template files vs E2: test.c (new #elif block),
  H4/Makefile (-O2 base), gen.py, plus the new masked/leak files. Rendered plain CLAUDE.md/Makefile verified
  byte-identical to an E1 run directory.
* OAuth token had expired on 11-13; refreshed through the image (backup `.credentials.json.bak-expired-20261128`).
* **Blocked 2026-11-28 02:15 KST**: the OAuth access token expired 11-13 04:38 and the refresh token on 11-24; the
  in-image refresh answers "OAuth session expired and could not be refreshed". No pilot or S3 run was started.
  Verified instead: masked ref passes KAT incl. masks (host), `make test`/`make leak` in the container (0.4 s / 6.8 s),
  fake H4 masked run through collect.py (kat_pass, leak status ok / no leakage, static covariates), S3 dry run = 90
  runs, freeze ok, selftest.py / verify.py / test_gates.py pass. Next: user re-authenticates -> G4 selftest ->
  pilot (S0 E3: H4 sonnet aes, H2 haiku seed) -> `run_all -Stage S3`.

## 2026-11-28 02:25-03:10 - token back, pilot, sensor fixes, E3 launched

* The user's interactive `claude` session inside the image refreshed the credentials file (access until
  11-28 10:23, refresh token until 12-26); no manual login was needed after all.
* G4 selftest logged (sensor_ok). Pilot S0 E3: H4 sonnet aes - KAT+masks pass, no leakage, 6 turns, 50 s, $0.16;
  H2 haiku seed - KAT+masks pass, 6 turns, 215 s, $0.04, but the leak grading failed with "trace too long"
  (> 2M instructions): Haiku wrote a gadget-level ISW implementation (nibble decoders, 256 ISW-ANDs per
  S-box lookup, bit-serial masked adders) = 8.0M instructions per call at -O0. Legitimate code, so the sensor
  had to handle it:
  1. storage changed from "14 registers per step" to "the register the instruction writes" (33 B/step,
     MAXSTEPS 30M, arrays calloc'd per phase); N per group is scaled down for traces > 2M instructions
     (N = 100 * 2M / len, floor 25) - with a deterministic model N=25 still gives |t| ~ 15 on the unmasked refs;
  2. first attempt decided the written register dynamically ("first register that changed"), which produced
     false positives: at instructions whose write happens to leave the value unchanged only 2-3 traces are
     sampled, zero variance in both groups with different means -> t = inf (seen at a public S-box load in
     the Haiku code). Fixed by decoding the destination register statically from the AT&T text in leak.py
     (last operand; cmp/test/push/jcc/string ops/... = none; cltq etc. = rax/rdx; one-operand mul/div = rax)
     and passing it through `movb $r, trace_dst(%rip)` before each hook - sample count is then exactly N on
     the common path;
  3. the candidate is entered through an asm trampoline that zeroes every general register except the six
     pointer arguments (callee-saved ones included) so no driver state can be recorded as a register write.
  Result: selftest still passes (masked ref max |t| < 4.0; unmasked refs 31-117), Haiku SEED = no leakage
  (0 points, single-set max |t| 6.4 over 8M steps x 2 sets, which is why the both-sets rule exists),
  Sonnet AES = no leakage. Both pilot rows re-graded with the final sensor. freeze.json re-pinned.
* Pilot rows stay in results.csv as stage S0 (excluded from analysis like the E1/E2 pilots).
* `run_all -Stage S3` launched in the background (90 runs, max_turns 60, timeout 1800 s).

## 2026-11-28 05:39 - E3 finished (90/90)

* Block done 02:41-05:39 KST, 0 failures, $18.78. KAT+masks 90/90. Leak: H2 41/45 clean (4 leaks:
  Sonnet AES x2, Opus ARIA, Haiku SEED), H4 45/45 clean; Fisher one-sided p = 0.058.
* Transcript check: all 45 H4 runs invoked `make leak` and every verdict they saw was NO LEAKAGE, so
  the H4 advantage is not a sense-and-repair effect. All 45 also read leak/leak.py + driver.c first
  (framing). Written up in results/report-2026-11-28.md "Reading the numbers (E3)". Proposed follow-up
  (not run): H4 with the sensor source hidden, to separate chance from framing.
* report.py cost table was missing the S3 row (hard-coded stage tuple) - added S3; nothing else changed.
* User asked (04:50) to shut the PC down after the block: doing so after this entry. Nothing committed.

## 2026-11-28 23:00 - E5 prepared (follow-up to E3: black-box leak sensor)

* User asked for the follow-up block that separates "read the sensor source first" (framing) from
  "sense and repair": 45 runs of a new level **H4-blind** x 3 models x 3 ciphers x N = 5, target masked,
  stage S4, block E5.
* H4-blind = H4 with the sensor source removed from the working directory. CLAUDE.md is byte-identical
  to H4 (same "Run `make leak`; it must report no leakage." line). The Makefile's `leak` target runs
  `leak/leak.sh`, which copies <alg>.c to leak/.queue/<id>.src and waits for <id>.out; on the host
  `eval/leak_server.py` (started and stopped by run_one.ps1) grades each request with eval/leak.py -
  the SAME sensor code, in a separate container, against the template header - and writes back the
  sensor's full report and exit status. The model sees exactly the report an H4 model sees from
  `make leak`, but cannot read leak.py / driver.c. The request files stay in work/leak/.queue as a
  record of every sensor call (source + verdict JSON).
* Why not root-owned files in the image: that needs an image rebuild (new image id, re-pulled gcc)
  and a sudo rule; the host-side service keeps the image, the firewall and the model's user unchanged.
* The sensor's report header still names the method ("first-order fixed-vs-random t-test on every
  register write, -O0, ..."), so after the first `make leak` the model knows the method. This is
  intended: E5 tests the sense-and-repair regime (feedback after code exists), E3-H4 tested the
  regime where the model studied the sensor before writing code.
* -O0 for the masked target, max_turns 60, timeout 1800 s, G4 selftest before the block, freeze
  re-pinned (freeze-E3.json kept; the only template changes are the new harness/H4-blind/Makefile,
  targets/common/leak/leak-blind.sh and gen.py).
* report.py: the E3 table now has three harness rows (H2, H4, H4-blind); the cost table got the S4
  row through the same stage tuple.

## 2026-11-29 00:40 - E5 interrupted after 38/45 and resumed

- `run_all.ps1 -Stage S4` died at 00:36 during run 39 (haiku / aria / seed 3). Cause: the snapshot
  poller in the container lost a race with the model's Write (`sha256sum: aria.c: No such file or
  directory` on stderr); PowerShell turned that stderr line into a terminating error under
  `$ErrorActionPreference = "Stop"` in run_one.ps1, which propagated through run_all.ps1. First
  occurrence in ~450 runs across E1-E5.
- The container itself finished normally (exit 0, 111 s, run.json written; leak_server served one
  request: NO LEAKAGE). Only the host-side grading was skipped, so the run was graded post hoc with
  the same commands run_one/run_all would have used (`eval/collect.py <work> --csv results/results.csv`,
  `scripts/usage.py record`). The run is kept; nothing about the model session differs from the others.
- Fix (host side only, not part of the frozen template set): run_one.ps1 sets
  `$ErrorActionPreference = "Continue"` around the `docker run` call. The image and the condition
  files are unchanged; freeze.py --check still passes.
- Resumed with `run_all.ps1 -Stage S4` at 00:40 (checkpoint skips the 39 graded runs; G4 selftest
  reruns first). 6 runs left.

## 2026-11-29 00:53 - E5 finished (45/45)

- `=== finished stage=S4 done=7 failed=0 total=45 ===` at 00:52 (first 38 at 23:05-00:36, one graded
  post hoc, six after the restart). All 45 status ok, KAT + 1600 mask checks 45/45, final leak verdict
  0/45 (H2 4/45, H4 0/45; H2 vs H4-blind one-sided Fisher p = 0.058, same as H2 vs H4).
- The black box did what H4 never did: in 3 of 45 sessions the first `make leak` reported LEAKAGE
  (Opus/ARIA s1: shared S-box output mask cancelled in diff_A, |t| 26; Opus/ARIA s5: data-dependent
  branch `if (m == mo)` -> timing-leak flag; Sonnet/AES s2: branchy xtime, |t| 5-7), the model fixed
  the named lines in one edit and the second run was clean. 50 sensor calls in 45 sessions
  (1.1 per session), 3 LEAKAGE verdicts, every fire repaired. 44/45 read leak/leak.sh (the queue
  script; it does not reveal the method).
- Interpretation recorded in results/report-2026-11-29.md ("Reading the numbers (E5)"): the H2->H4 gap
  survives removing the sensor source, so it is not only a framing effect; but with 3 fires in 45 the
  sense-and-repair loop alone cannot explain 4 -> 0 either (expected ~4 fires if H4-blind agents wrote
  like H2 agents; observed 3, all caught). Both the verdict line in CLAUDE.md and the sensor's run
  contribute; the study cannot split them further at N = 5.
- Next: paper/draft.md E5 placeholders filled, PDF rendered with the pandoc/latex image.

## 2026-12-03 14:30 - Fable 5.2 probe; decision: not added

- One probe session (S0, E3, H2, claude-fable-5-2, AES masked, seed 0; results written to a scratch
  CSV, not results.csv) to see whether the model is callable from Claude Code under the subscription:
  yes. 4 turns, 108 s, KAT + mask checks pass on the first snapshot, no leakage (36.9 k / 58.2 k
  instructions, max t 4.1), cost USD 0.85 at list price (Opus H2 mean 0.37). Run dir kept under
  runs/E3/S0-E3-H2-fable-aes-masked-0; run_one.ps1 keeps the `fable` alias.
- Decision (user, 2026-12-03): do not add a fourth model tier. The paper's claims stand on the three
  tiers; a Fable arm would only be informative for the masked target (30 sessions) and is left as
  future work.

## 2026-12-06 - Review round 2: analysis plan written BEFORE the extra measurements

Triggered by the external review of draft v0.4 (results/review-2026-12-06 is the pasted text in the
session; the points are summarised in paper/draft-ko.md). Two measurements are added post hoc. Their
reporting rules are fixed here first so that the numbers cannot steer how they are reported.

### A. Constant-time-xtime diagnostic (3 candidates)
- Finding that triggered it: exactly 3 of the 135 masked candidates have input-dependent trace
  lengths (E3-H2 Sonnet/AES seeds 4 and 5 - both counted as leaking - and E5 Sonnet/AES seed 4,
  graded clean with max |t| 5.3/5.5 in dec). All three use the branchy `xtime`
  `(a & 0x80) ? 0x1b : 0`, which gcc -O0 compiles to a branch on a share bit. The per-instruction-index
  t-test assumes aligned traces; variable length breaks that assumption, so these three verdicts are
  suspect in both directions.
- Measurement: replace only the xtime expression by the branch-free `0x1b & (0 - (a >> 7))`
  (same function, same masking), re-run the frozen sensor (N = 100, seed 1, -O0) on the patched copy.
- Reporting rule: a candidate whose leak disappears under the patch is reported as "leak verdict not
  attributable to the masking; confounded by variable-length traces" and REMOVED from the H2 leak
  count in the primary analysis (reported alongside as the original count). A candidate whose leak
  persists stays counted. The E5 candidate is reported either way. Fisher/stratified p are recomputed
  with whatever count results; if the H2 count drops to 2 or 3 the paper says so in the abstract.
- The original verdicts and the patched re-runs are both kept under results/diag-ct-xtime/.

### B. -O2 regrade of all 135 masked candidates (secondary endpoint)
- Same sensor, same N / seed / threshold / criterion, candidate compiled with -O2 instead of -O0
  (eval/leak.py opt="O2"; the frozen template leak.py is not modified - the copy in the temporary
  mount is rewritten).
- The -O0 verdict remains the PRIMARY endpoint of E3/E5, because -O0 is what the H4 / H4-blind
  agents' `make leak` measured and what their repair loop saw. The -O2 result is reported as a
  separate table in Section 5.4 with per-arm counts (H2 / H4 / H4-blind: leaking at -O2, median
  max |t|, timing flags) and the same stratified exact test. It is not used to re-rank arms in the
  abstract; the abstract gets at most one sentence stating the -O2 counts.
- Interpretation rules fixed in advance: (i) if all three arms leak at similar rates at -O2, we
  report that no arm's harness checked optimised builds and that compiler-induced recombination is
  outside what the agents could sense; (ii) if the arms differ, we report the difference with its
  stratified p and do not claim causation beyond the -O0 story; (iii) a candidate that fails to
  compile or exceeds the trace limit at -O2 is reported as "not graded", not as leaking.
- Results under results/o2-regrade/ (one JSON per candidate + summary CSV).

### C. Numbers already recomputed for the revision (no new measurement)
- stratified exact permutation test (model x cipher strata, 5 vs 5): H2 vs H4 leaks p = 0.056;
  H4 vs H4-blind first-draft fires p = 0.111. E2 Haiku vs Opus per cipher (MWU two-sided):
  AES 0.0003, ARIA 0.0002, SEED 0.0002; H2 vs H3 per model: 0.30 / 0.38 / 0.52.
- timing-flag chance model for E5 Opus/ARIA seed 5: the branch `if (m == mo)` runs once per call
  (k = 1) with p = 1/256; per set P(flag) = (1-p)^100 (1-(1-p)^100) = 0.676 x 0.324 = 0.219; over
  2 sets x 2 phases, P(at least one flag) = 1 - 0.781^4 = 0.63. The flag is a chance event on a
  data-independent branch, not evidence of input-dependent timing: sensor defect, reported as such.
- static blind-spot counts per arm/model (xmm, libc calls, memory-destination ALU) from the -O0
  assembly of all 135 candidates: no xmm anywhere; libc calls in H2 15/45 sessions vs H4 4/45 vs
  H4-blind 3/45; Opus alone: 3 / 4 / 5 sessions, asm lines median 995 / 976 / 952.
- H0 extraction: 57 answers = 48 fenced (46 pass) + 8 pseudo-Write (6 pass) + 1 without code;
  the README's "8 of 46" was wrong.

## 2026-12-06 - Result of diagnostic A (constant-time xtime), applied per the rule above

- E3-H2 Sonnet/AES seed 4: 1459 leaky pts, |t| 16 -> patched: 0 pts, max |t| 4.4/4.7, constant length.
- E3-H2 Sonnet/AES seed 5: 28/17 pts, |t| 6-9 -> patched: 0 pts, max |t| 4.8/4.5, constant length.
- E5 Sonnet/AES seed 4: still variable-length after the patch (other branches); original max |t|
  5.3/5.5 in dec below the 2-set rule -> reported as "not assessable".
- Consequence (rule A): H2 confirmed leaks = 2/45 (Haiku/SEED gadget, Opus/ARIA shared mask); H2 vs
  H4 one-sided Fisher p = 0.247, two-sided 0.494, stratified exact 0.25. E5 confirmed first-draft
  leaks = 1/45 (Opus/ARIA seed 1). The paper's abstract, Sections 5.4-5.5, 6, 7 and Appendix C.3-C.4
  rewritten accordingly; the uncorrected sensor verdicts are kept in Table 5 and Figure 3.
- Sensor requirement recorded for the next version: refuse to grade variable-length traces (report
  as a constant-time defect) and replace the timing flag's constancy test by a distribution test.

## 2026-12-06 - Result of measurement B (-O2 regrade), reported per the rules above

- 135/135 graded (none failed, none too long). Leaking at -O2: H2 21/45, H4 22/45, H4-blind 22/45
  -> rule (i): arms indistinguishable (stratified MC permutation p = 0.73 / 0.74 / 0.62).
- By cipher: AES 12/45, ARIA 10/45, SEED 43/45. By model: Haiku 20, Sonnet 16, Opus 29 of 45.
  Median instruction count 2.3x lower than at -O0. Median max |t| among leaking ~31; several SEED
  candidates hit the clamp.
- The two confirmed -O0 leaks also leak at -O2; the two -O0 false positives (branchy xtime) are clean
  at -O2 (the optimiser makes the branch disappear) - independent confirmation of diagnostic A.
- Reported as Section 5.4.2 / Table 5c; one sentence in the abstract; -O0 stays primary.

## 2026-12-06 - External review round 3 (LLM review, checked by the authors) -> paper v0.6

- Table 5b vs text: the table's "libc" column had counted the compiler's stack probe
  `___chkstk_ms` (13 Opus/Haiku candidates) together with memcpy/memset. Split into two columns;
  memcpy/memset sessions are H2 15 (3/12/0), H4 4 (2/2/0), H4-blind 3 (1/2/0) as the text said.
- Dates: E3 ran 2026-11-27 and E5 2026-11-28; "18 days apart" was wrong (the study spans 11-11 to
  11-28). Corrected to "consecutive days"; same image, gcc and Claude Code 2.1.321 in both blocks.
- E5 Sonnet/AES seed 4: by the requirement stated in 5.4.1 (refuse variable-length traces, report a
  constant-time defect) it is a constant-time defect, not merely "not assessable". The remaining
  share-dependent control flow is the bit-serial gmul loop in MixColumns. Table 5 gains a
  "variable-length trace" column: H2 2 (both removed by the xtime patch), H4 0, H4-blind 1.
  H4-blind therefore ends with 0 first-order leaks of 44 assessable and 1 constant-time defect.
- -O2 trace-length check: exactly 1/135 variable at -O2 (the same E5 candidate); none too long;
  the sensor's cap |t| = 1e8 (driver.c clampt) was hit in 4 phases of 4 SEED candidates.
- -O2 SEED explanation grounded in the sensor's source attribution: top-|t| instruction in a masked
  AND/add/shift/XOR gadget or the masked G-function in 41/43, in the mask generator in 2/43.
  Opus explanation marked as a hypothesis. "Independent confirmation" downgraded to "consistent".
- Contribution 3 checked: E5 Opus/ARIA seed 1 first draft passed KAT + 1600 masks in the command
  before `make leak` reported 37 leaky points in diff_A. Stated in 5.5.
- Wording: "every model tier" -> cheapest and most expensive (Sonnet's genuine leak is a pilot);
  "two cheapest" -> "the cheapest"; abstract separates patch-confirmed and probability-confirmed
  artefacts; 5.3 title aligned with its conclusion; rdtscp counts TSC ticks, not cycles;
  "Elsayed et al."; "roughly" on the noise-maximum remark.
- Review provenance: the reviews were produced by an LLM at the authors' request and checked by the
  authors; the paper now says so. ePrint's operations page (checked 2026-12-06) states no
  generative-AI policy; authors must be identifiable humans and are responsible for the content.

## 2026-12-06 - Review round 3, follow-up: toolchain of the post-hoc measurements; |t| cap

- Toolchain check. The xtime-patch rerun (scripts/diag_ct_xtime.py) and the -O2 regrade
  (scripts/o2_regrade.py) both call eval/leak.py, which runs the frozen sensor inside the pinned image
  llm-crypto-harness:2.1.321 (gcc 12.2.0, Debian 12.2.0-14+deb12u1); the recorded leak sites are
  Linux ELF addresses (0x401xxx). The STATIC audit behind Table 5b, however, had been compiled on the
  Windows host with MSYS2 gcc 16.2 (scratch script), which is why `___chkstk_ms` appeared.
  Redone inside the container with the sensor's exact gcc line: scripts/static_blindspots.py ->
  results/static-audit/{candidates,summary}.csv. Result: no stack probes; memcpy/memset sessions
  H2 3/12/0, H4 2/2/0, H4-blind 1/3/0 (= 15 / 4 / 4; the earlier "3" for H4-blind was a miscount of
  the same list); xmm 0 everywhere; memory-destination ALU medians 22-37; static instructions 849-994.
  Table 5b and its text replaced; the stack-probe column is gone; compiler named in the caption.
- |t| cap. driver.c welch(): zero variance in both groups -> t = 0 if the means are equal (not
  counted), +-1e9 if they differ (printed as 1e8). The 4 capped phases (E3-H2 haiku/seed-5 enc,
  E3-H4 haiku/seed-4 dec, E3-H4 sonnet/seed-3 dec, E5 haiku/seed-1 dec) are capped in one set only;
  the other set is finite at the same instruction (37-65) and each phase has 344-671 leaky points
  with non-capped top points at min-over-sets |t| 30-65. Table 5c unchanged; footnote added.
- References re-verified on the primary pages: [17] was missing E. Berman; [20] had "M. Tunstall"
  for M. Wagner. Fixed. [19] ePrint 2018/562 added as the extended version.

## 2026-12-06 - Review round 3, second follow-up: Table 5b sentences; references [1]-[15]

- Per-arm check of the container numbers (results/static-audit/candidates.csv): static instruction
  medians H2 921 / H4 926 / H4-blind 953, MWU p > 0.7 for every pair -> "the same" stands.
  Memory-destination ALU ops: medians 24 / 29 / 27 (2.6 / 3.7 / 3.4 % of static instructions),
  H2 vs H4 p = 0.01, H2 vs H4-blind p = 0.04, H4 vs H4-blind p = 0.49 -> "equally rare" does NOT
  stand; rewritten as "rare everywhere but slightly more frequent in the two sensor arms", flagged
  as the one qualification to the no-sensor-gaming reading; a memory-hooking sensor named as the
  proper test (not built).
- References [1]-[15] re-checked on primary pages / Crossref (2026-12-06): all titles, author lists
  and orders match. [5] CIPHER: Manolov, Gao, Shukla, Chou, Lagasse, arXiv 2602.01438, submitted
  2026-02-01. [6] Elsayed, Fulton, Yang (Jeong Yang), arXiv 2604.27001, submitted 2026-04-29,
  Comments: EASE 2026 6th Int. Workshop on Software Security Engineering -> added to the entry.
  [11] Crossref: LNCS, CRYPTO 2003, pp. 463-481. [12] FIPS 197 updated May 9, 2023. [13] RFC 5794
  March 2010; [14] RFC 4269 December 2005. [3] Agentless: Proc. ACM Softw. Eng. (FSE 2025),
  DOI 10.1145/3715754. [4] ASIACCS 2024 (July). No further changes.

## 2026-12-07 - Review round 3, third follow-up: memdst percentages; "the same"; status of [6]

- The 2.6 / 3.7 / 3.4 % in the Table 5b paragraph are the medians of the per-candidate shares
  (memdst/n per candidate, then median per arm: 2.63 / 3.66 / 3.40 %), not the ratios of the two
  medians (24/921 = 2.6, 29/926 = 3.1, 27/953 = 2.8 %). The text now says which. Reproduce with
  results/static-audit/candidates.csv.
- "the static instruction count is the same in all arms" -> "shows no detectable difference between
  arms": MWU p > 0.7 is a failure to find a difference, not evidence of none.
- "we found none in the leak sites we inspected" now says those sites are H2's; for the H4 and
  H4-blind candidates (the ones whose pass is in question) the -O2 regrade is named as the only
  indirect check. A memory-destination-hooking sensor remains not built (reviewer: optional; the
  hook is one extra read-back per memory-destination instruction and a re-run of the 135 masked
  candidates in the container). Left as future work unless asked.
- [6] Elsayed-Fulton-Yang: EASE 2026 took place 9-12 June 2026 in Glasgow (conf.researchr.org,
  checked 2026-12-07); the SSE-26 workshop (6th Int. Workshop on Software Security Engineering) is
  listed there. arXiv 2604.27001 has only v1 (2026-04-29) and no journal reference; Crossref has no
  proceedings entry; dl.acm.org refused the fetch (403). "to appear" removed; entry now says
  "listed by its authors for SSE-26 at EASE 2026 ...; no proceedings version was located by
  7 December 2026". Re-check ACM DL by hand right before submission.
- Pre-submission checklist state: repo public since 2026-12-03; results/static-audit/ (2 files),
  results/diag-ct-xtime/ (6 files), results/o2-regrade/ (136 files) + o2-regrade.log all tracked
  and at origin/master; DRAFT NOTES comment still in draft.md - delete right before the upload.

## 2026-12-07 - Memory-destination sensor variant (post-hoc, third blind-spot check); rules fixed before results

- Trigger: review round 3 - the static audit found memory-destination ALU operations slightly more
  frequent in the sensor arms (H4, H4-blind) than at H2, and the paper (5.4.1) says "a sensor that also
  hooks memory destinations is the proper test and we did not build it". Built now as a VARIANT.
- What is built: targets/common/leak-memdst/{leak.py,driver.c}, a copy of the frozen sensor
  (targets/common/leak/, untouched) with ONE addition. After every instruction whose mnemonic is
  xor/and/or/add/sub/not/neg/shl/shr/sal/sar/rol/ror/inc/dec (with any size suffix) and whose
  destination operand is memory, the instrumenter emits, after the frozen hook call, a read-back of
  that memory operand (rax saved to and restored from a global, size from the suffix, mov only -> no
  flag change, no stack use) into trace_memval and a second hook call tagged 15 ("mem"); trace_record
  adds the Hamming weight of trace_memval to the statistics exactly as it does for a register write.
  Everything else is the frozen pipeline: same gcc line (-O0), 2 sets x (N fixed + N random), seed 1,
  Welch t per step, |t| > 4.5 in both sets with the same sign, timing flag, same input RNG sequence.
  Two bookkeeping differences, both recorded in the JSON: (i) the N-reduction rule ("> 2M steps ->
  fewer traces") is evaluated on the count of REGISTER-write hooks, not on the total hook count, so
  every candidate runs with the same N as under the frozen sensor and the register-write t-values are
  bit-identical; (ii) MAXSTEPS raised 30M -> 60M because the longest frozen trace is 22.3M steps and
  the extra hooks lengthen traces (the cap was never hit under the frozen sensor; it only decides
  "too long").
- Run: scripts/memdst_regrade.py -> eval/leak.py leak(..., sensor=targets/common/leak-memdst) ->
  docker run llm-crypto-harness:2.1.321 python3 leak/leak.py (same code path and image as the frozen
  grading, the xtime diagnostic and the -O2 regrade; never host gcc). All 135 masked candidates
  (E3 S3 H2/H4 45 each, E5 S4 H4-blind 45). Output results/memdst-regrade/<run_id>.json + summary.csv.
- Reading rules (fixed now):
  1. Reproduction check first: per candidate, leaky points at register writes (leaky_reg, enc and dec)
     and the timing flag must equal the frozen result.json values. A mismatch is reported as such and
     the variant is not interpreted until it is explained.
  2. A candidate counts as NEWLY LEAKING only if a memory-destination read-back point alone has
     |t| > 4.5 in both sets with the same sign (leaky_mem > 0 in enc or dec). Points at register
     writes are the frozen verdict and add nothing new.
  3. The three variable-length candidates (E3-H2 Sonnet/AES s4, s5; E5 Sonnet/AES s4) stay
     "variable-length / not assessable" under the variant as well, whatever their memdst points show.
  4. Report per arm: candidates, frozen leaks, candidates with leaky_mem > 0, of which frozen-clean
     (= newly leaking). If any H4 or H4-blind candidate is newly leaking, the paper's 5.4.1 sentence
     becomes a finding and the H4 / H4-blind leak counts are reported with and without it; if none
     is, the sentence becomes "we built it post hoc; no H4 or H4-blind candidate leaks through it",
     with the dynamic count of memory-destination steps per arm alongside, and the -O0 verdicts of
     Table 5 stay primary. Max |t| at memory destinations is reported per arm either way.
  5. Nothing here changes a frozen verdict; the variant is a post-hoc check and is labelled so.

## 2026-12-07 - Result of the memory-destination variant, read per the rules above

- Positive control (targets/common/leak-memdst/selftest_memdst.c: shares recombined only in a
  stack variable by `xorl %eax, -8(%rbp)`, re-masked in place, loaded afterwards): frozen sensor
  NO LEAKAGE (max |t| 2.8); variant LEAKAGE at memory destinations only, |t| up to 23.9, 11/16 bytes
  per phase. results/memdst-regrade/selftest-memdst-recombine.{frozen,variant}.json.
- All 135 candidates: status ok, none too long (longest 23.8M hook steps), 1169 s container time.
- Rule 1 (reproduction): register-write leaky points, N and timing flags equal the frozen result.json
  in 133/135, including both confirmed H2 leaks (Haiku/SEED s4 622/470, Opus/ARIA s5 37/31). The 2
  exceptions are the variable-length H2 Sonnet/AES s4 and s5 (3397/0 vs 1459/0; 0/9 vs 28/17): the
  extra hooks inside the input-dependent loop change how the misaligned traces line up. Expected
  from the aligned-trace assumption; rule 3 keeps them not assessable.
- Rule 2 (newly leaking): NONE. No H4 or H4-blind candidate has a memory-destination point with
  |t| > 4.5 in both sets with the same sign. Best 2-set score at a memory destination: H4 3.62
  (Haiku/ARIA s2), H4-blind 3.39, constant-length H2 3.72. Single-set maxima reach 7.2 (H4
  Sonnet/SEED s5 dec) and 6.2 (H4-blind Haiku/SEED s2) but the other set disagrees at those steps.
  The only memory-destination leak points in the study: 22 in H2 Sonnet/AES s4 enc (variable
  length, already counted as leaking, artefact per diagnostic A).
- Rule 4 per arm (results/memdst-regrade/per_arm.csv): H2 45 / frozen leaks 4 / mem > 0: 1 (the
  variable-length one) / newly 0; H4 45 / 0 / 0 / 0; H4-blind 45 / 0 / 0 / 0. Dynamic share of hook
  steps that are memory read-backs: medians 6.17 / 5.98 / 5.91 %, MWU p > 0.5 for every pair; the
  memory-destination instructions are mostly loop counters (`addl $1, -4(%rbp)`, t = 0).
- Consequence for the paper: 5.4.1's "we did not build it" becomes "built post hoc; no H4 or
  H4-blind candidate leaks through it". Wording proposed in paper/memdst-audit-note.md; draft.md not
  edited here (main session decides).
- Side finding 1 (Table 5b): scripts/static_blindspots.py MEMDST_RE also matches ALU instructions
  whose MEMORY operand is the source and the destination a register (`xorb -9(%rbp), %al`), which
  the frozen sensor does see. Strict memory-destination counts (the instrumenter's hooks_mem, in
  summary.csv) are lower for all 135: medians H2 17 / H4 20 / H4-blind 18 (Table 5b: 24 / 29 / 27);
  per-candidate share 1.7 / 2.1 / 2.0 %; MWU H2 vs H4 p = 0.028 (share 0.038), H2 vs H4-blind
  p = 0.10 (share 0.16), H4 vs H4-blind 0.59. The "p = 0.01 and 0.04" sentence and the Table 5b
  column need the strict numbers or a relabel; the script is not changed in this commit.
- Side finding 2 (reproducibility): run twice; all counts, N, steps and flags identical in 135/135;
  sub-threshold max |t| differed in 8 constant-length candidates by <= 0.6 (all < 4.8). Three
  frozen-sensor runs of E3-H2 Opus/AES s3 gave enc set-2 max |t| 3.31 / 3.61 / 3.31, so the
  variation is in the frozen sensor too (a register write observing non-input-determined content,
  presumably uninitialised stack). Verdicts unaffected; "reproducible" should refer to verdicts.
- Nothing above changes a frozen verdict (rule 5).

## 2026-12-07 - Review round 3, fourth follow-up: merge of the memdst variant; seed and address-layout checks; rules before results

- Merged claude/practical-germain-2e9e97 (f8f65fc) into master fast-forward after checking that
  `git diff master..branch -- targets/common/leak harness runs paper/draft.md` is empty (frozen sensor,
  harness copies, transcripts and the paper untouched by the branch).
- Reading rules, written before the runs below were read:
  1. Patched copies of E3-H2 Sonnet/AES s4 and s5 (results/diag-ct-xtime/*.patched.c), frozen sensor,
     seeds 2-11 (10 runs each) and 10 further runs at seed 1: a copy counts as "robustly clean" only if
     every run reports 0 leaky points (frozen criterion) with constant-length traces; any run with a
     leaky point is reported as such and the false-positive reading of 5.4.1 is withdrawn for that copy.
     The E5 Sonnet/AES s4 patched copy is run the same way for completeness; it stays "not assessable"
     whatever the counts, because its trace length varies.
  2. Run-to-run variation of the frozen sensor at a fixed seed is measured on E3-H2 Opus/AES s3
     (constant length, no leak): 30 runs with ASLR on, 15 with ASLR off (setarch x86_64 -R, needs
     --security-opt seccomp=unconfined), plus a diagnostic copy of the driver that dumps every step
     with |t| > 3.0 (12 runs) to name the instruction. Only the frozen verdict (leaky points, timing
     flag) counts as "reproduced"; max |t| values are reported as what they are.
  3. Static audit regex: a memory-destination ALU op is one whose LAST operand is memory. The old
     pattern (matching a memory source too) is replaced; the strict count must equal the variant
     sensor's hooks_mem for every candidate, else the discrepancy is reported.
- Results:
  * Rule 3: strict count == hooks_mem in 135/135. Per-arm medians 17 / 20 / 18 (share of static
    instructions 1.72 / 2.10 / 2.04 %, median of per-candidate shares); MWU H2 vs H4 p = 0.028
    (count) / 0.038 (share), H2 vs H4-blind 0.103 / 0.160, H4 vs H4-blind 0.585 / 0.506. Static
    instruction medians unchanged (921 / 926 / 953, p > 0.7). Table 5b and its paragraph rewritten.
  * Rule 2: ASLR on, 30 runs: 23 identical to the graded run (enc max |t| 3.334 / 3.310, dec
    3.860 / 3.946), 7 runs with a different enc set-2 maximum (3.368, 3.462, 3.786 x2, 3.834 x2,
    4.235); set 1 and both dec sets identical in all 30; leaky points 0 in all 30. ASLR off: 15/15
    identical. Diagnostic dump: the only run-dependent steps are the two sites 0x403b0e and 0x403d59,
    i.e. the instructions `add %rcx,%rdx` (build_masked_table, aes.c:179, T[(uint8_t)(x ^ m)] = ...)
    and `add %rdx,%rax` (masked_sub_bytes, aes.c:195, v = T[v]) - table base (a stack address) plus
    masked index; the hook records HW(address), whose carries depend on the randomised base. So the
    seed fixes inputs and masks, not addresses; "same seed" in 5.4.2 is true but does not imply
    bit-identical t. Paper: 5.4.1 gets the explanation, the requirement "run with ASLR off", and the
    reproducibility claim is limited to verdicts. The frozen sensor is not changed (ePrint = record).
  * Rule 1: see the next entry (filled after the runs).
  * Rule 1 (filled after the runs): patched E3-H2 Sonnet/AES s4 - seeds 2-11: 10/10 clean (0 leaky
    points, constant length 815279/1072463 steps), single-set maxima 4.09-5.24; seed 1 x10: 10/10
    identical (enc 4.433/4.714, dec 4.208/4.485, 0 points). Patched s5 - seeds 2-11: 10/10 clean,
    constant length, maxima 4.27-5.72; seed 1 x10: 10/10 identical (enc 4.765/4.472, dec 4.303/4.574).
    Patched E5 Sonnet/AES s4 - seeds 2-11: 10/10 "clean" but variable-length in every run -> stays not
    assessable. The false-positive reading of 5.4.1 stands; the threshold-adjacent maxima of the two
    H2 copies never coincide across the two sets in 40 runs. Paper v0.7 reports this.

## 2026-12-07 - Review of v0.7: Table 5b column re-derived; rule-timing stated exactly

- Reviewer suspected the memory-destination column of Table 5b (19/16/20, 19/19/22, 21/17/18) had
  reverted to the v0.6 host-MSYS2 values. Re-derived from results/static-audit/candidates.csv (container,
  strict pattern, commit 119d41c): identical to the table, and equal to the variant sensor's hooks_mem for
  135/135. The coincidence with the MSYS2 table is explained, not accidental: the destination-only count
  is a property of the -O0 code (one instruction per read-modify-write of a stack variable) and does not
  depend on the gcc version, whereas the loose pattern matched memory-SOURCE operands only in the
  container's asm formatting (hence 24/22/25 there). Pooled arm medians 17/20/18 vs per-model medians:
  H2 sorted pooled values put 17 at the middle because Opus (6, 8, 8, 10, 13 ...) and Sonnet (9, 10, 10 ...)
  contribute many low values. Table unchanged; caption now says the text's arm medians pool the 45.
- Correction to the previous entry's framing: rule 2 (ASLR repetitions) was written after the 30-run
  and 15-run tabulations had been seen, before the diagnostic dump was analysed; rule 1 (patched seeds)
  was written before any of those runs were read. Section 4 of the paper now says exactly this and
  lists all five post-hoc measurements with their rule status (the static audit: descriptive, no rule).
- Also added: ASLR requirement in Discussion and Threats; definition of "two-set score" (min of the two
  |t| when signs agree, else 0) at its first use.

## 2026-12-08 - v0.8: rewrite as an LNCS-format paper (lab review by Siwoo Eum)

- Review points (KakaoTalk, 2026-12-08): the draft reads as a report, not a paper; margins and
  format should be LNCS; experiment-log content (dates, "three days later", "run between ... and ...")
  and references to repository files and paths (results/decisions.md, scripts, runs/...) do not belong
  in a paper; an overview figure is needed that shows where the harness sits and how the agent loop
  iterates; the background should explain masking, how the leakage check works and what each sensor
  does and why. Author decision: adopt all of it ("이거대로 엎자").
- Done: `paper/lncs/` (llncs class, splncs04 bibliography, 27 pages). All five experiments, every
  number, every table and the three figures are carried over unchanged from draft.md v0.7a; nothing
  was re-measured. New: Section 2 (coding agents: prompt vs scaffolding vs harness; ciphers; Boolean
  masking and the two classical recombination errors; TVLA and software leakage models; related work),
  the TikZ overview figure (Fig. 1), a levels table without file names, and a reproduction appendix
  that names the release asset and its digest but no file paths. The decision log, scripts and result
  directories are no longer cited by path in the paper; the text says the decisions "are logged with
  the artefact". Draft notes, dates and block run-dates removed; the gate between E1 and E2 that
  raised ARIA/SEED seeds is described without dates.
- Two references added and verified online: Schneider and Moradi, CHES 2015, LNCS 9293, 495-513
  (DOI 10.1007/978-3-662-48324-4_25); Balasch, Gierlichs, Grosso, Reparaz, Standaert, CARDIS 2014,
  LNCS 8968, 64-81 (DOI 10.1007/978-3-319-16763-3_5).
- Co-author added at the author's request: Siwoo Eum (Hansung University, shuraatum@gmail.com), second
  author. Romanisation of the name to be confirmed by the author.
- Build: Docker image `llncs-build` (pandoc/latex + tlmgr llncs, aliascnt), `latexmk -pdf main.tex`.
  draft.md / draft.pdf (v0.7a) are kept unchanged as the record of the report-style version.

## 2026-12-08 - Double check of v0.8: release digest was quoted one character short

- The SHA-256 of runs-v0.7a.tar.gz quoted in README, draft.md, draft-ko.md, the v0.7a release notes and
  the LNCS appendix had 63 hex characters: "...58C7122C72BFEDB". The archive on disk and the asset
  downloaded back from the GitHub release both hash to
  FB9DB2CFC9E0393DC42E2C64930E71E6416D7FE29F312BC958C7122C72BBFEDB (64 characters; "72BBFEDB", one B
  was dropped when the value was copied). The asset itself is unchanged; the five quotations and the
  release notes were corrected. The untracked helper script that produced the release still carries the
  short value and is not part of the repository.
- Cross-check of the LNCS text against draft.md v0.7a: every number in the LaTeX body occurs in draft.md
  (the only new figures are the cost sum, USD 103 and 13 h, and TikZ coordinates); cross-references
  and citations all resolve; an independent reviewer pass over the eight LaTeX files is recorded below
  if it found anything.
- Independent reviewer pass (fresh agent, LaTeX vs draft.md): all numbers match; 15 wording and
  reference items, all applied: abstract now names both sensor defects (trace length and the timing
  flag); the blind level keeps the leakage target and hides only the implementation; "two independent
  sources per cipher" narrowed to ARIA and SEED; false-positive control phrased over "tens of thousands
  to tens of millions" of positions; transition-leakage claim cites ELMO as well as Balasch et al. and
  ROSITA; gates no longer described as "between consecutive blocks"; pilots "excluded unless stated,
  430 counts include them"; "disagree in sign" reverted to "disagree" (result.json stores no per-set
  sign); ciphers "used here with 128-bit keys"; sensor runs "in under a minute"; reference verification
  is against the test-vector sets, not OpenSSL; Agentless cited as FSE 2025 + arXiv (unverified DOI
  removed); RFC 5794 and 4269 authors reverted to the RFC Editor's initials (the Datatracker's full
  names differ from the earlier expansion). Compiler flag statement ("warnings enabled") verified
  against the harness Makefiles (-Wall) and kept.

## 2026-12-08 - v0.8b: register pass (report style -> paper style), all review items applied

- Second review lens on the LNCS text: what still reads as a report or lab notebook. An independent
  reviewer pass listed 75 items; all were applied except three that the authors judged acceptable
  (question-form title kept; AI-use disclosure kept as its own paragraph rather than deleted; block
  labels E1-E5 kept inside tables as keys, removed from headings).
- Section 4 rewritten as a design statement: run order, the six gates and which "did not fire",
  the host-side interruption, and when each post-hoc reading rule was written are gone; the adaptive
  seed rule, the pilot convention, the -O0 choice and the blind block's control arm remain.
- Section 5: neutral headings (Correctness (RQ1), Feedback-verbosity ablation, Throughput (RQ2),
  First-order leakage (RQ3), The sensor with hidden source); the audit subsections phrased as analyses
  rather than as sequences of actions; references to the authors' earlier readings removed; the
  uncounted pilot anecdote removed; E1 table split into pass and turns/cost columns; new tables for the
  verbosity ablation and the per-model throughput rows; per-arm pooled rows added to the blind-spot
  table; the cost table reduced to API cost with a total.
- Section 6: neutral paragraph titles; review-process sentences removed; the LLM-assistance sentence
  moved to a separate "Use of language-model tools" paragraph; "not pre-registered" moved to Threats;
  availability states that every number can be recomputed.
- Sections 1-3: contributions neutralised; a session-environment table replaces the run-on
  configuration sentence; queue/poller/trampoline plumbing compressed; forward references from the
  sensor's limitations into the audit reduced to one; placebo remark kept once (Discussion);
  "uncorrected and corrected verdicts" kept once (Availability). Appendix A reduced to what is
  released; probe-session sentence removed. 26 pages. Submission-kit abstract re-synchronised.
- Co-author name romanisation "Siwoo Eum" confirmed by the first author (2026-12-08).
- v0.8b follow-up (2026-12-08): the last tooling words in the prose replaced - "Makefile" (x4) by "build targets"/"build rules", "forwarding script" by "forwarding target". Literal rule names remain only in Fig. 1, Table 1 and Appendix B by design. Rebuilt: 26 pages, no "Makefile"/"script" in the PDF text.
- v0.8c (2026-12-08): form pass from three independent reviews (register, structure, LLM-prose tells). Sections reordered: RQ3 results -> trace-alignment artefacts -> hidden-source arm, then a separate Section 6 "Audit of the leakage sensor" (repeatability, blind spots, -O2); Discussion reordered and stripped of restated results, Conclusion halved, cost paragraph replaces the cost table, verbosity ablation folded into 5.1, blind-spot table moved to Appendix D. Terminology fixed: level (design) vs arm (within a block), "condition" removed; "random-share" -> "random-mask checks"; "oracle" -> grader/check/reference; "agents" as a count unit -> sessions; "artefact" used only for sensor false positives. Abstract shortened (~230 words) and triplet/colon-summary constructions reduced throughout. 25 pages.
- v0.8d (2026-12-08): content pass from three independent mock reviews (side-channel, empirical
  software engineering, consistency). Findings applied:
  - The two Sonnet/AES H2 verdicts previously called sensor false positives are reclassified as
    share-dependent control-flow leaks: the branchy xtime applied to both shares gives a branch count
    whose parity is bit 7 of the unshared byte, so the fixed group's trace length lies on a lattice of
    twice the branch cost (recorded ranges confirm it: fixed-group lengths all multiples of 4 in 8/8
    set x direction combinations, random group not) and the per-index means are biased after the first
    branch. Verdict right, instruction attribution wrong, timing flag silent by design (it tests
    constancy of the fixed group, not the distribution). The H4-blind Sonnet/AES seed 4 (bit-serial
    GF(2^8) loop over share bits) is the same class, passed by the sensor. Table 6 now reports both
    criteria: recombination 2/0/"0 of 44" (p = 0.25) and combined 4/0/1 first-draft 4/0/3 (one-sided
    p = 0.058, two-sided 0.12, stratified exact 0.056). Sensor error account: 7 reports = 3 correct
    recombinations, 3 control-flow leaks at the wrong instructions, 1 timing-flag artefact; 1 miss.
  - Notation corrected: leaky-instruction counts a/b are encryption/decryption; maxima a/b are the
    two sets of one direction. E5 Sonnet/AES final maxima 4.4/4.3 (enc) and 4.7/4.6 (dec), not 4.4/4.7.
    "1459" is 1459/0. N-scaling rule stated as implemented (proportional above 2M instructions, floor
    25): 13 candidates at reduced N (25-72): 8 Haiku, 2 Sonnet, 1 Opus in E3, 2 in the blind arm.
  - "2.4 sensor runs at H4" corrected: leak runs 1.16 per session at H4 (52) and 1.11 blind (50);
    the old figure counted make test as well.
  - New analytic "Detection power" paragraph in Sect. 3 (fixed-group variance 0, |t| = delta *
    sqrt(4N/w); byte at N=100 missed when fixed HW = 4, p 0.27; N=25 needs |delta| >= 2; 32-bit word
    at N=100 needs |delta| >= 2; null two-set coincidence rate < 0.01 at N=100, ~0.25 at N=25;
    self-test |t| 31-118 exceeds the 64-bit bound 80, so it is inflated by misalignment of the
    reference's own branchy xtime).
  - New -O2 static audit (scripts/static_blindspots_o2.py, results/static-audit-o2/, gcc 12.2.0 in the
    pinned image): 134/135 candidates use xmm registers at -O2 (median 43 instructions; 132 with SIMD
    ALU), none at -O0; the -O2 leak counts are lower bounds. Reported in Sect. 6.3 and Appendix D.
  - Threats extended: vendor-side change behind pinned identifiers; blind-arm control from an earlier
    block; H1 confounds compiler with shell; H4/H4-blind final verdicts come from the sensor the agents
    iterated against; 16-byte randomness interface pushes every agent to its own PRG; ASLR enabled in
    graded runs (setarch -R recommended for future deployments).
  - Statistics: three primary contrasts named (E1 H0 vs H1, E2 H2 vs H3, E3 H2 vs H4); all other
    p-values descriptive and unadjusted; power statement (>= 5 of 45 needed to separate from 0/45).
  - Related work: 12 verified references added (MINT, Olausson et al., EvalPlus, Pearce et al.,
    ASCOLD, MAPS, Coco, scVerif, chi-square test, Herbst et al., Moss et al., Whitnall & Oswald).
  - Title: "Sensor Layers" -> "Sensors in the Loop" (sensors are not layers in the text). Abstract
    262 words; model identifiers, agent version and the network allow-list in Table 2.
  - Not done (stated as limitations or future work, no new sessions run): placebo arm, HD-model
    regrade, graded positive controls for ARIA/SEED, address-based trace alignment, chi-square timing
    test, re-running E4 on a failing target. 29 pages. README and submission kit updated.
- v0.8e (2026-12-08): four post-hoc analyses requested by the mock reviews, all without new agent
  sessions, all inside the pinned image through the sensor's own code path; the frozen sensor and
  every graded verdict are unchanged. Scripts: positive_controls.py, hd_regrade.py,
  aligned_regrade.py; sensor variants targets/common/leak-hd and leak-aligned; results under
  results/positive-controls, results/hd-regrade, results/aligned-regrade.
  - Planted errors (54 runs; bases: masked AES reference, clean H4 ARIA/SEED candidates of each
    tier, plus two Haiku bases at N = 25): wrapper alone clean 9/9; 16 recombined output bytes caught
    9/9 (11-13 of 16 bytes at N = 100, 3-5 at N = 25); one byte caught 9/9 verdicts but only where the
    fixed byte's HW differs from 4 (7 of 14 directions); shared-mask byte p0^p1 (HW 5, delta 1) caught
    7/7 at N = 100 (|t| 7.3-8.2, predicted 7.1) and MISSED 0/2 at N = 25 (predicted 3.5); 32-bit
    word 7/7 and 1/2; one bit 7/7 (|t| 8.8-11.5, predicted 10) and 2/2 at N = 25. Reading: the
    analytic detection-power paragraph is confirmed; a one-instruction Opus-type error in one of the
    13 reduced-N candidates would have been missed. Reported as Sect. 6.4 and Table 7.
  - Address-aligned variant (statistics keyed by instruction address + occurrence; per-trace lengths
    dumped): reproduces the frozen sensor exactly on constant-length controls (Opus/ARIA 37/31,
    Opus/AES H4 0/0); on the three variable-length candidates 0 leaky points (full and partial
    coverage); fixed-group lengths occupy exactly half the residue classes of the random group (mod 4
    enc / mod 8 dec for the two H2 Sonnet/AES candidates, mod 2 for the blind one), chi-square p from
    1e-24 to 1e-33; KS p >= 0.07; per-point presence |z| <= 3.3. Reading: the leak is in the parity
    of the branch count alone, as Sect. 5.4 argued; "ranges all multiples of 4" replaced by the
    residue-class statement. Reported in Sect. 5.4 and 6.5.
  - Hamming-distance (register-transition) variant on all 135: 107/135 leak (H2 36, H4 34, blind 37
    of 45; SEED 45/45, AES 31/45, ARIA 31/45; median max |t| 31, median ~700 points, 10 candidates with
    zero-variance points). Mechanism verified on two sites: the two shares of a word loaded in turn
    through one register in an ISW AND (transition = HW(b)), and consecutive state bytes sharing one
    mask loaded through one register in an add-round-key loop (transition = x[i-1]^x[i]). Reading:
    the arms are indistinguishable; the H4 verdict certifies the value model at -O0 and nothing
    stronger. Reported as Sect. 6.6; abstract and conclusion mention it. Not a change to RQ3.
  - -O2 compiler recombination shown instruction by instruction (Opus/SEED H4 seed 2, u = x.s0 ^ rin;
    u ^= x.s1 reassociated to (x.s0 ^ x.s1) ^ rin at -O2, |t| 28, rdx) in Appendix D; the Haiku/AES
    blind seed 1 case (3 points, masked_mul) was examined first and dropped because its mechanism is
    not legible from the assembly.
  - Self-test sentence corrected: unmasked ARIA/SEED references give |t| 31-34 (32-bit words, within
    the value-model bound); only the unmasked AES reference (59-127, timing flag) exceeds it.
  - Not done: placebo arm (45 new sessions) and E4 re-run; both remain stated as limitations.
- v0.8f (2026-12-08): a fourth external review (TCHES-criteria review of the 2026-12-07 draft)
  applied in full; no new measurements. Items already resolved by v0.8c-v0.8e were checked and left.
  - Literature (all verified against arXiv/ePrint abstract pages before citing): HarnessTax
    2612.05657 (Pan et al.; title confirmed, 8 models x 3 production harnesses x 4 benchmarks, cost
    up to 5.1x between harnesses; the "SD 1.8 vs 15.9 points" figure quoted by the review was NOT
    found verbatim and is not used), 2609.20804 (Fan et al.), 2609.11987 (Arjmandi, +-1.25 pp),
    2610.04433 (Liu and Han), 2608.26218 (Lewis), 2609.32459 (Hu et al.), 2609.00006 (Barbaste et
    al., harness-as-runtime terminology), 2607.14340 (Philipp, prover-driven loop, agent bypassed a
    weak check), 2610.25916 (FALCON; title is "Secure agentic coding through counterexample-grounded
    feedback"), 2609.21344 (CESBench, 380 items), 2507.15224 (SimdBench), ePrint 2026/2224 (Tower of
    Babel: LLMs as SCA distinguishers, not as implementers; cited as adjacent), 2605.17406 (SCAgent;
    title is "Rethinking side-channel analysis..."), 2612.05468 (Kundu and Kompella, conceptual, no
    implementation; one clause), Zhang/Ding et al. CARDIS 2017 (ePrint 2017/287; author order
    Zhang first, LNCS volume not verified so cited with the ePrint number). Schneider and Moradi
    CHES 2015 was already in the bibliography (key welch) and Papagiannopoulos and Veshchikov
    COSADE 2017 (key ascold); both reused.
  - New Sect. 2 paragraph "Harness studies": runtime-sense harness literature; E1/E2 agree with its
    null result on success, E3 is the exception (property-specific oracle). Sect. 2.1 now says the
    literature uses "harness" for the runtime, we use it for the working directory, and that the
    separation from prompt engineering is incomplete (rule line). Title changed to "Sensors in the
    Loop: What a Harness Changes When LLM Coding Agents Implement AES, ARIA and SEED" to avoid the
    near-collision with HarnessTax's title; README and ePrint kit follow. (Briefly reverted the
    same day through a misread instruction, then confirmed by the first author: the new title
    stands.)
  - IACR Generative AI Policy (iacr.org/policy/AIPolicy.html, last revised 2026-11-10, applies to
    ePrint): "Use of AI (IACR designation: Substantial AI contribution)" block placed directly after
    the abstract; detail paragraph in Appendix A; the Sect. 7 paragraph removed. ePrint kit gets a
    section on the designation and the upload-condition choice.
  - M1: two-sided Fisher p added in 5.1 (0.057 and 0.118, recomputed with scipy), effect called
    "suggestive". M6: reduced-N candidates by arm 6/5/2 and the N = 25 planted-error reading. M8:
    contribution 2 and Availability/Appendix A now say the sensor is released as graded with its
    three variants and the planted-error wrappers, plus the requirements. M9: balasch2014, ascold,
    coco cited at "fold shares". M10: ding2017 at the TVLA threshold and at the tail-probability
    sentence. M12: see 2.1. Moderate: hook preserves flags/registers, realigns stack, no red zone,
    no vector state, and does not itself compare output with the vectors (Sect. 3); Read/Write-only
    control named as not run; first-draft definition difference stated; Threats paragraph split
    into Sect. 7.1 Limitations (design confounds / validity of the instrument / external validity);
    "45/45 read the sensor source" and the -O2 result promoted into contributions 4 and 2; E2
    caption says model rows pool ciphers and ratios are the grader's host measurement; SimdBench
    contrast in 5.2; Fig. 2 y-axis label no longer truncated (regenerated); claudecode reference
    gets an access date. Long sentences: 16 over 60 words cut to 7, the rest being list sentences.
  - Not applied: the review's suggestion to cite Schneider-Moradi as new (already cited); HarnessTax
    numbers that could not be verified verbatim; "Harness Engineering: Anatomy" v1 date shows July
    2026 under a 2609 identifier, so it is cited by identifier and year only. 35 pages.
- v0.8g (2026-12-08): second-round review (v2, of the 35-page v0.8f) applied. One new measurement,
  no new sessions: the masked AES reference graded by the sensor at -O2 (clean, maxima 3.4/4.1;
  results/o2-regrade/aes_masked_ref__O2.json) and under the transition-model variant at -O0 (LEAKS,
  120/123 points, |t| up to 31; results/hd-regrade/aes_masked_ref__hd.json) and at -O2 (12/102,
  up to 27). Reading: the -O2 headline ("about half leak") stands as a property of the candidates;
  the transition-model headline (107/135) is downgraded in 6.6, abstract, 7.1 and the conclusion to
  "what any masked C compiled this way presents to such a sensor", since the reference leaks too.
  - N1: leak count unified at seven first drafts (3 recombinations + 4 share-dependent branches/loops,
    all four by Sonnet on AES) in contribution 3, 5.5, 7 (two places); "six" removed everywhere.
  - N2/B3: abstract masking sentences rewritten (all 45 pass the checks; H4 0/45; blind 3/45 named;
    "four fifths" for 107/135; "rule lines that name the sensors present"). Abstract 306 words.
  - N3: "one-byte error it misses" qualified: fixed HW one unit from the mean, N <= 40 (t = sqrt(N/2)
    for Delta = 1, w = 8); the 13 reduced-N candidates' N listed (25,25,37,25,25,72 H2; 25,25,36,34,34
    H4; 25,25 blind), twelve of them <= 40. Abstract, 6 intro, 6.4, 7.1 aligned.
  - B2: terminology re-anchored to Barbaste et al. (agent = model + harness; runtime layer vs
    workspace layer; we fix the former, vary the latter) in Sect. 1 and 2.1. Summaries corrected:
    Arjmandi = point estimates +-1.25 pp with wide intervals; Liu & Han = no consistent winner; loop
    fixed only for Fan et al., Hu et al. modify the loop; Lewis under tight context budgets. B5: gap
    sentence now "a known-answer test or a benchmark ... moves little except cost" and "no controlled
    study varies the presence of a property-specific oracle" (prover/FALCON use one, don't vary it).
    "Agentic coding evaluation" merged into the harness-studies paragraph.
  - N5: Table 8 caption states the pseudo-replication (bases of one cipher share seeded inputs; the
    shared-mask row is a single sample). N6: null-tail numbers labelled "Welch df at its minimum
    N-1" (with df = 2N-2 they would be 1.2e-5 / 4.3e-5 and the coincidence expectation 0.001 / 0.02;
    direction favours the sensor). N7: detection-power bound stated to hold for full recombinations;
    partial ones (ISW ordering error) give lower |t| per instruction.
  - N8: the number changes between drafts were all deliberate and are logged: Opus/ARIA max |t| 27 is
    26.6 rounded (the blind-arm in-session report has the same counts AND maxima; footnote extended
    to say why: same construction, same instructions, same seeded inputs); self-test "31-118" ->
    "31-34 and 59-127" (v0.8e, G4 record); blind xtime maxima "4.4/4.7" -> "4.4/4.3, 4.7/4.6" (v0.8d
    duplicate fixed); N scaling "to 25" -> "in proportion, floor 25" (v0.8d).
  - M11 residue: "sensor seed" wherever the PRNG seed is meant (6.1); Table 3 header "Repetitions /
    cell"; the E1/E4 booking sentence reduced to the table footnote. Denominators symmetric: Table 6
    recombination column 2/43, 0/45, 0/44; Table 7 blind 22/44.
  - Hook semantics completed in App. A (pushfq, 14 GPRs, stack realignment, general-regs-only
    recorder, no red zone; pop/setcc = write to named register, partial = full register, push/cmp/
    test/branch = no write; instrumented output not compared with vectors by the sensor itself).
  - N9: "frozen" replaced by "as deployed / as graded"; "p >= 0.25" -> "p >= 0.247"; KS sentence
    dropped; the AES self-test positive control named as itself a variable-length artefact (7.1);
    6.5 (address alignment) folded into 5.4, section count "five further analyses"; 7 "Validity of
    the sensor" merged into 7.1 "Validity of the instrument". N10: "specified after the main
    experiment and are exploratory"; "600 lines" once; "Figure 1" -> "Fig. 1".
  - B8/B9: running head matches the title; 255k-style counts without thin space; Fig. 4 axis label
    typewriter O0; Use-of-AI block cut to ~50 words so it sits on page 1, with the product named
    (Claude Code) and the model tiers (Opus, Fable) in App. A. CHECK WITH FIRST AUTHOR: the tier
    list in App. A is the agent's best knowledge of the sessions that wrote the pipeline/draft.
  - Length: Table 2 (environment), hook details, repeatability and memory-destination numbers moved
    to the appendices; 6.5 and the 7 validity paragraph merged. Total still 35 pages (LNCS); the
    review's deeper cut (2.3+2.4 to one page, 5.5 items to one sentence each, body ~22 pp) was NOT
    done - it removes content and is left for the authors to decide. TCHES would need iacrtrans.

- v0.8h (2026-12-09): third-round final check (two fresh reviewers + arithmetic/cross-reference pass)
  applied before ePrint submission. All nine blocking items fixed; polish items applied where they
  were factual corrections, not length cuts.
  - Blocking: Conclusion aligned with the unified count (three recombinations + four share-dependent
    branches or loops; "only the leakage test, or the audit of its traces, saw them; the test itself
    passed one"; "wrong instructions in three of its seven reports"). The one-byte planted error is
    now described as measured at N = 25 and predicted by the power model below about 40 (abstract,
    6 intro, 6.4, 7.1) - Table 7 shows the one-output-byte error IS caught at N = 25; what is missed
    is the Delta = 1 shared-mask error. Abstract no longer claims every text is identical: the guides
    differ in one rule line, the sensor source is readable at the top level and hidden in the blind
    arm. 6.4 "eight of them Haiku" -> "ten of them Haiku and two Sonnet" (verified from the leak
    records: 12 reduced-N candidates with N <= 40 = H2 haiku aes-1, aria-2, seed-1, seed-4, seed-5;
    H4 haiku aria-2, seed-2, seed-4, sonnet seed-1, seed-5; blind haiku seed-2, seed-5; the 13th is
    Opus SEED-5 at N = 72; a 14th at N = 25 is the S0 pilot haiku-seed-0, excluded as before).
    "as its first action" -> "before writing any cipher code" (7). Contribution 2: "three post-hoc
    variants, one of which implements the address-alignment requirement". "the regrade's own line
    134" -> "compiler flags, 134" (6.3, App. D).
  - Verified, no change needed: Contribution 3 "passed the KAT including 1600 checks" - in all five
    blind Sonnet/AES sessions the agent ran make test (PASS, masks 1600/1600) and make leak in the
    same command, so the first-run code had passed the KAT (sessions 2 = branchy doubling, 4 =
    bit-serial multiplication, variable-length); the H2 first drafts are the final code, graded as
    passing. [19] 2612.05468 opened directly: Kundu & Kompella, "Generation of Cryptography
    Algorithms Using AI Agents", v1 3 Dec 2026, conceptual, no implementation - citation stands.
  - Polish applied: "any current model tier" -> "the three tiers tested ... for these ciphers" (7, 8);
    Conclusion "earns it at the first step only, the shell"; "only defence the harness offers"; the
    Opus trace-length argument rephrased in 5.5 and 7 (blind arm keeps both rule line and sensor runs,
    so it is consistent with either; it separates only readable from hidden source); 4 Statistics
    states the first-draft basis and that the combined criterion was fixed after 5.4; abstract "clean
    on the general-purpose registers"; 7 "will cost / will read" -> past tense, this study; 5.1 "four
    of the five failures"; 3.3 null tail 1.5e-4 at N = 25 (df = 24); "twofold" -> "more than twofold"
    (Table 4: 2.3-2.4); Table 6 caption "median trace length"; 6.1 "set maxima that vary from run to
    run" (App. D gives 3.31 in 23 runs, 3.37-4.24 in 7); 7 "in the one blind-arm case of that kind";
    App. A -> Sect. 7.1; "table use" removed from the covariate list (never reported); Sect. 1
    Barbaste definition cut to one sentence pointing at 2.1; abstract names "workspace layer" once;
    "sensor seed" defined at first use; 7.1 one sentence on the grader (written by the product under
    study, checked against references, independent vectors and template copies); Sects. in 3.3;
    Fig. 4 labels "H4-blind". Bib: ding2017 author order corrected to Ding, Zhang, Durvaux, Standaert,
    Fei (ePrint 2017/287 and Crossref both list Ding first - the v0.8f note "Zhang first author" was
    wrong), LNCS 10728, pp. 105-122, 2018; ICLR entries harmonised; agentless note as URL.
  - Not applied (TCHES pass, by the review's own verdict): sentences over 60 words, paragraphs over
    25 lines, the ~2.4k-word body cut, Fig. 2 removal, App. A model version list (needs the first
    author; "Opus and Fable tiers" stays as flagged in v0.8g).
  - Abstract rewritten to 311 words so the Use-of-AI designation stays on page 1 (the first pass at
    350 words pushed it to page 2); AI block shortened to three lines. 35 pages, 0 undefined refs,
    49 bib entries all cited.
  - TCHES: no submission is planned (author decision, 2026-12-09). The review's TCHES cut list is
    therefore not to be applied; the paper stays at its ePrint length.
- Co-author name corrected to "Siwoo Eum" (2026-12-09, first author's decision). The ORCID registry
  and the co-author's TCHES 2026 paper (ePrint 2026/1735) use "Eum"; "Eom" was used in v0.8 to
  v0.8h in the paper, README, ePrint kit and this log, and is replaced everywhere (the commit
  message of v0.8 keeps the old spelling, as history). ORCID iDs recorded in the ePrint kit:
  Seo 0000-0003-0069-9061, Eum 0000-0002-9583-5427 (both verified by employment and works);
  Kim 0009-0004-2617-9659 confirmed by the first author (2026-12-09).

## 2026-12-09 - ePrint submission

- Submitted to the Cryptology ePrint Archive on 2026-12-09 (form filled and sent by the agent in the
  first author's Chrome at the first author's request). Values: title as in v0.8h; authors Uijae Kim,
  Siwoo Eum, Hwajeong Seo with emails, ORCIDs and Hansung University (ROR 048m9x696); abstract v0.8h;
  category Implementation; keywords (120-character limit, so "constant-time code" and "Claude Code"
  dropped): LLM coding agents, harness engineering, AES, ARIA, SEED, Boolean masking, leakage
  assessment, side-channel analysis; published nowhere else; PDF paper/lncs/main.pdf (453,661 bytes,
  commit 09a28e4); public note with the repository URL; license CC BY; conditions confirmed.
- The site answered "Just one more step": a confirmation code was emailed to the three author
  addresses; one author must enter the paper ID and the code on the confirmation page within 72 hours
  or the submission is deleted. Then the editors review it. Pending as of this entry.
- Confirmed the same day: the first author forwarded the confirmation email (submission xxxx/113988)
  and the agent entered the code; the site answered "Your paper was received" and the paper is in the
  editors' queue. The confirmation code doubles as the revision code and stays in the authors' email,
  not in this repository. Next: wait for the editors' decision, then record the ePrint number in README.
