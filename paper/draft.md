---
title: "Does the Harness Matter? Sensor Layers for LLM Coding Agents Implementing AES, ARIA and SEED"
author:
  - "Uijae Kim, Hansung University, chrisvt424@gmail.com"
  - "Hwajeong Seo (corresponding author), Hansung University"
date: "Draft v0.4, 2026-12-03"
abstract: |
  Coding agents such as Claude Code do not work from a prompt alone: they work inside a
  *harness* of files, build targets and tools that the operator places in the working
  directory. We ask how much of the quality of agent-written cryptographic code comes
  from that harness rather than from the model. We define harness levels that differ
  only in the *sensors* the agent can run (compiler, known-answer test, cycle benchmark,
  first-order leakage test) while every guide text stays byte-identical, and run three
  Claude 5.5 models (Haiku, Sonnet, Opus) on three 128-bit block ciphers (AES, ARIA,
  SEED) and three implementation targets (portable C99, AVX2, first-order Boolean
  masking): 419 isolated sessions graded by an oracle outside the agent's container,
  about USD 100 of API usage at list price. Correctness is at the ceiling for every
  model as soon as the agent can compile (57/57 with a compiler, 55/55 with a KAT,
  52/57 for a single tool-less response); the five failures are all on the two Korean
  ciphers, and a KAT lets the cheapest model match the most expensive one at one
  sixteenth of the cost. A benchmark sensor moves AVX2 throughput in the expected
  direction (AES median cost ratio 0.61 to 0.47) but the effect is smaller than the
  model-tier effect and not significant at five repetitions. A leakage sensor is the one
  case where the sensor finds what the correctness oracle cannot: 4 of 45 masked
  implementations written with a KAT alone pass every test vector, including 1600
  random-mask checks, yet leak first-order at |t| up to 26, while 0 of 45 written with
  the sensor available leak. Transcripts show that these agents read the sensor's source
  before writing code and never saw it fire. A replication with the source hidden
  (45 sessions) again yields 0 leaks, by a different route: first drafts leak about as
  often as without the sensor (3 of 45), the sensor reports each one on its first run,
  and the agent repairs it in a single edit. A sensor thus acts as a guide when its source
  is readable and as a sensor when it is not; the outcome is the same, the cost premium
  is 47 % versus 20 %. We release the harness, the oracle, the sensor and all transcripts.
---

<!-- DRAFT NOTES (삭제 전 체크)
  * 저자 영문 표기(Uijae Kim) 확인. ePrint는 PDF 안에 이메일이 있어야 한다 (김의재 이메일 들어 있음).
  * 교신저자(서화정) 이메일을 받아서 두 번째 저자 줄에 추가할 것.
  * 저장소는 제출 전에 public으로 전환.
  * 참고문헌은 모두 arXiv/DBLP/학회 페이지로 확인한 것만 넣었다 (2026-12-03).
-->

# 1 Introduction

Large-language-model coding agents are now routinely asked to write code that must be
exactly right. Cryptographic primitives are an extreme case: a block cipher is either
bit-exact or useless, an optimised implementation is judged in cycles per byte, and a
side-channel countermeasure is judged by a statistical test that no amount of reading the
code replaces. They are also an unusually *well-instrumented* case. For each of these
three properties a cheap, mechanical oracle exists: known-answer tests (KATs), a cycle
counter, and a leakage test. An operator who sets up a coding agent can hand it any
subset of these oracles as build targets. We call that setup the **harness** and
distinguish two kinds of content in it:

* **guides** - natural-language text the agent reads: the task statement, the interface
  header, a specification summary, the stop condition;
* **sensors** - programs the agent can *run* and whose output it can act on: the
  compiler, `make test`, `make bench`, `make leak`.

The question of this paper is how much of the final quality of agent-written cipher code
is attributable to the sensors, holding the guides fixed. The answer matters for practice
(what to put in a repository before letting an agent loose, and what it costs) and for
evaluation (a benchmark that lets the agent run the test suite measures a different thing
from one that does not). We ask three questions:

* **RQ1 (correctness).** Does a compiler or a KAT in the loop change whether the agent's
  cipher is bit-exact, and does it change which model is needed?
* **RQ2 (performance).** Does a benchmark in the loop change the throughput of an AVX2
  implementation, and how does that compare with changing the model?
* **RQ3 (side channels).** Does a first-order leakage test in the loop change whether a
  masked implementation leaks - and if it does, *how*: by the agent running it and
  repairing what it reports, or by the agent reading it and writing differently?

We hold the guides *byte-identical* across conditions and vary only which Makefile
targets exist and the single line that tells the agent to use them. We use one agent
product (Claude Code 2.1.321 [15]) with three model tiers of the same family, three
ciphers with very different training-data exposure (AES; and ARIA and SEED, two Korean
national standards), and three targets. Grading is done by an oracle outside the agent's
container: the agent's own test files are never trusted and are checked for tampering.

**Contributions.**

1. A reproducible harness-engineering testbed for cryptographic code: 8 harness levels x
   3 ciphers x 3 targets, generated from one template so that the guides are provably
   identical, with per-run isolation (fresh HOME, egress firewall to the API only) and an
   external oracle (Section 3).
2. An instruction-level **first-order leakage sensor** that runs in a container in
   5-60 s and needs no board or simulator: the candidate's own `-O0` assembly is
   instrumented so that every register write is t-tested fixed-vs-random. It separates a
   reference masked AES (max |t| < 4) from unmasked code (|t| 30-120), flags
   input-dependent instruction counts, and maps leaks to source lines (Section 3.2).
3. The results of 419 sessions in five blocks (Section 5): correctness is at the ceiling
   with any tool access, the benchmark sensor's effect is dominated by model tier, and the
   leakage sensor is the one sensor that changes an outcome the correctness oracle cannot
   see.
4. An answer to the *how* of RQ3 obtained by running the same sensor twice, with its
   source readable and as a black box (Sections 5.4-5.5): readable, it acts as a guide
   (0 of 45 first drafts leak, it never fires); hidden, it acts as a sensor (3 of 45
   first drafts leak, all three are caught and repaired). Same outcome, two mechanisms,
   different cost.

# 2 Background and related work

**Agentic coding evaluation.** SWE-bench [1] grades an agent by hidden tests on real
GitHub issues; its agents (SWE-agent [2]) may run the repository's visible tests, and the
design of the agent-computer interface - which commands exist and what they print - was
shown to change success rates. Agentless [3] showed that a fixed pipeline without an
autonomous loop reaches comparable results. These studies vary interface, tools and
control flow together. Our setting isolates one dimension: the *oracle* the agent can run,
with everything it reads held fixed.

**LLMs and cryptographic code.** Prior work has measured LLM misuse of security APIs:
Mousavi et al. [4] found misuse in most ChatGPT answers to Java security tasks; CIPHER
[5] profiles cryptographic vulnerabilities in LLM-generated Python under insecure,
neutral and secure prompts; Elsayed and Fulton [6] evaluate LLM-written Rust AEAD code
and report low compile rates. Closest to our RQ3, ZeroLeak [7] uses GPT-4 to *patch*
leaks reported by a dynamic leakage detector in existing code. We go one step back: the
agent writes the primitive from the specification, and the detector is a build target it
may or may not have.

**Leakage assessment.** The Test Vector Leakage Assessment methodology [8] fixes the
fixed-vs-random Welch t-test and the 4.5 threshold we use. Instruction-level leakage
simulators such as ELMO [9] model a Cortex-M0 power trace from the instruction stream;
our sensor is a coarser, platform-independent descendant (Hamming weight of every written
general register at `-O0`) chosen for speed inside a container. dudect [10] applies the
same statistics to execution time; our timing flag is the instruction-count analogue.
Masking follows Ishai-Sahai-Wagner [11] for the AND gadget; all three ciphers are
implemented at first order with two Boolean shares.

# 3 Harness design

## 3.1 Levels and guides

Every level sees the same `CLAUDE.md` (task, rules, stop condition), `TASK.md`
("Read CLAUDE.md and implement the task."), interface header `<alg>.h` and
specification summary `spec/<alg>-summary.md`; the summaries contain no test vectors.
Appendix B reproduces the template. Levels differ in the Makefile targets present and in
one bullet under "Rules" (Table 1). A verification script regenerates all levels and diffs
the common files, so the guides are byte-identical within a target by construction.

| Level | Sensor added | Makefile targets | Extra rule line |
|---|---|---|---|
| H0 | none (one response, no tools) | - | - |
| H1 | compiler | `build` | "Run `make build` to check that it compiles." |
| H2 | + KAT | `build test` | "Run `make test` and keep fixing until every vector passes." |
| H2-min / H2-full | KAT with less / more output | `build test` | same line as H2 |
| H3 | + benchmark | `build test bench` | + "Run `make bench`; the ratio against the reference must be below 1.0." |
| H4 | + leakage test | `build test leak` | + "Run `make leak`; it must report no leakage." |
| H4-blind | leakage test, source hidden | `build test leak` | same line as H4 |

Table 1: Harness levels.

The **KAT target** compiles the candidate with a shared `test.c` and a generated
`vectors.h`: AES uses the AESAVS vectors and the FIPS-197 appendices [12] (285 blocks),
ARIA uses RFC 5794 A.1 [13] plus 288 vectors generated with OpenSSL 3.2 as an independent
oracle, SEED uses RFC 4269 B.1-B.4 [14] plus 288 vectors from a second independent
implementation. Round keys are part of the interface so key expansion is graded
byte-for-byte. The verbosity variants print pass/fail only (`min`), a per-vector summary
(`mid`, the default) or the failing vectors with intermediate values (`full`).

The **benchmark target** (AVX2 only) measures the candidate's multi-block function
against an *optimised scalar* reference of the same cipher (T-tables for AES, combined
tables for ARIA, SS-tables for SEED) in the same binary and prints the ratio of cycles
per byte; a ratio below 1.0 requires genuine vectorisation, since the baseline is already
1.5-3.7 times faster than a byte-wise reference.

## 3.2 Leakage sensor

The masked target passes plaintext and ciphertext as two Boolean shares
(`<alg>_encrypt_block_masked(rk, in0, in1, out0, out1, rnd)`, with 16 bytes of caller
randomness and key expansion in clear), so that a fixed-vs-random test sees uniformly
random inputs in both groups and only a *recombination* inside the implementation can
correlate with the unshared plaintext. `make leak`:

1. compiles the candidate with `gcc -S -O0 -mno-red-zone`, so that every intermediate
   value of the source is materialised in a register;
2. inserts, after every instruction, a store of the statically decoded destination
   register and a `call trace_hook`; the hook records the Hamming weight of that register;
3. links with a driver that enters the candidate through a trampoline that zeroes all
   non-argument registers, runs an untraced warm-up call, then records two independent
   sets of (N fixed-plaintext + N random-plaintext) traces of encryption and of decryption
   with fresh random shares and `rnd` in both groups (N = 100, scaled to 25 for traces
   above 2 M instructions);
4. computes Welch's t per instruction between the groups; an instruction *leaks* when
   |t| > 4.5 in both sets with the same sign; a *timing leak* is flagged when the
   fixed group's instruction count is constant while the random group's varies;
5. maps leaky instructions to source lines with `addr2line` and prints the eight worst,
   then `RESULT: NO LEAKAGE` or `RESULT: LEAKAGE (...)`.

The sensor is a software model, not a measurement. It detects value-dependent register
contents - the first-order recombination that masking forbids - and input-dependent
control flow. On the self-test it reports max |t| 3.3-3.9 for the masked AES reference
and 31-118 (plus a timing leak) for the unmasked references wrapped in the masked
signature. The same code grades every run, executed against the template header in a
separate container so that a candidate cannot alter its own verdict.

**H4-blind.** At level H4 the sensor's source (`leak/leak.py`, 228 lines, and
`leak/driver.c`, 399 lines) is in the working directory because `make leak` runs it there.
At level H4-blind the only file under `leak/` is a 22-line shell script that copies
`<alg>.c` into a queue directory and waits; a process on the host grades the request with
the same sensor in a separate container and writes the report back. The agent receives
the identical text and exit code as at H4, and CLAUDE.md is byte-identical, but the
method is not readable.

## 3.3 Isolation and grading

Each session runs `claude -p` inside a pinned Docker image (Debian 12, gcc 12.2, Claude
Code 2.1.321) with a fresh HOME, the harness directory as the only mount, an iptables
egress rule allowing the API endpoints only, `--max-turns 30` (60 for AVX2 and masked),
a 20-30 min wall clock, and `Bash, Read, Write, Edit` as the tool set (H0: no tools, one
turn, header and specification appended to the system prompt because the agent cannot
read files). A poller snapshots `<alg>.c` on every change.

Grading happens on the host from the *template* copies of the Makefile, KAT and sensor:
the run directory's copies are diffed against the template (`sensor_tampered`, 0 cases in
430 sessions), the candidate is compiled and run against the full vector set, static
covariates are extracted (`self_kat`: the agent wrote its own test vectors; `sensor_calls`:
how often it ran a Makefile target; S-box table use; intrinsics violations), and tokens
and cost are taken from the agent's stream at list price. The environment is frozen per
block (image id, Claude Code version, model ids and the hash of every template file) and
checked before every run. For H0 the answer is a single message; a fenced code block is
graded, and if none defines the three interface functions, the content of a Write call
that the model emitted as text is taken (8 of 46 answers; strict fence-only numbers are
reported alongside).

# 4 Experimental setup

Models: `claude-haiku-5-5`, `claude-sonnet-5-5`, `claude-opus-5-5`. Ciphers: AES-128,
ARIA-128, SEED-128 (ECB, single block; the AVX2 target adds `*_blocks` functions for any
number of blocks). Blocks and sizes:

| Block | Target | Levels | Cells | Seeds per cell | Sessions |
|---|---|---|---|---|---|
| E1 | plain C99 | H0, H1, H2 | 3 x 3 x 3 | 5 (7 for ARIA/SEED after gate G1) | 169 |
| E4 | plain C99 | H2-min, H2, H2-full | Sonnet x ARIA | 10 | 25 (+5 shared with E1) |
| E2 | AVX2 | H2, H3 | 2 x 3 x 3 | 5 | 90 |
| E3 | masked | H2, H4 | 2 x 3 x 3 | 5 | 90 |
| E5 | masked | H4-blind | 1 x 3 x 3 | 5 | 45 |

Table 2: Blocks. 419 graded sessions; 11 further pilot sessions (one per block and
condition) were used to check the pipeline and are excluded.

Runs within a block are shuffled with a fixed seed and executed sequentially on one
workstation between 2026-11-11 and 2026-11-28. Gates between blocks were pre-registered
in the design document and evaluated by script: G1 raised the number of seeds for ARIA and
SEED because AES was at the ceiling for all three models at H0; G2 confirmed a harness
effect existed before E2; G3 kept Haiku; G4 accepted the leakage sensor on its self-test;
G5 (budget) and G6 (consecutive failures) never fired. All 419 sessions ended with status
`ok`; there were no timeouts. One host-side interruption during E5 (a shell
error-handling bug that triggered after a session had completed) was repaired by grading
the finished session with the unchanged pipeline; the agent sessions were unaffected.
Decisions taken during the run without a human in the loop are logged in the repository.

Statistics: pass/fail contrasts use Fisher's exact test (one-sided in the pre-registered
direction, two-sided also reported) and odds ratios with Haldane correction; throughput
ratios use the Mann-Whitney U test on the 15 runs per arm. With 5 seeds per cell the
study is powered for large effects only, and we report it as such.

# 5 Results

## 5.1 E1 - correctness is at the ceiling with any tool access

![E1: KAT pass rate by harness level and model (n = 19 per bar; AES 5, ARIA 7, SEED 7).](fig-e1-pass.pdf){width=75%}

| Level | pass / n | Haiku | Sonnet | Opus |
|---|---|---|---|---|
| H0 (no tools) | 52 / 57 | 15 / 19 | 18 / 19 | 19 / 19 |
| H1 (compiler) | 57 / 57 | 19 / 19 | 19 / 19 | 19 / 19 |
| H2 (compiler + KAT) | 55 / 55 | 19 / 19 | 17 / 17 | 19 / 19 |

Table 3: E1 KAT pass counts (H0 graded with the pseudo-Write fallback; strict fenced-code
grading gives 46/57).

| Level | Haiku | Sonnet | Opus |
|---|---|---|---|
| H0 | 1 turn, 0.011 | 1 turn, 0.104 | 1 turn, 0.148 |
| H1 | 6.8 turns, 0.012 | 4.3 turns, 0.102 | 4.6 turns, 0.217 |
| H2 | 6.5 turns, 0.011 | 3.2 turns, 0.074 | 4.2 turns, 0.183 |

Table 3b: E1 mean turns and mean cost per session (USD, list price) by level and model.

All five failures are at H0 and all are on ARIA or SEED (AES: 15/15 at H0 for every
model): two round-key buffer overruns, two wrong outputs, one response with no code. H0
to H2: one-sided Fisher p = 0.031, OR = 11.6. Haiku to Opus, pooled over levels:
p = 0.059, OR = 9.7. The two effects are of the same size and are produced by the same
five runs: the harness effect in E1 *is* the Haiku-on-Korean-cipher effect. The compiler
alone (H1) already reaches 57/57; in 23 of those 57 sessions the agent wrote its own
known-answer test from memory (`self_kat`: Haiku 10, Sonnet 2, Opus 11), which never
happened when a KAT target was present. At H2, 47 of 55 candidates passed on the first
snapshot (Opus 19/19, Sonnet 15/17, Haiku 13/19); the KAT target was run 1.16 times per
session on average, i.e. almost always once, as confirmation.

A Haiku session with a KAT (19/19) is as reliable as an Opus session with no tools
(19/19) at 1/16 of the price (USD 0.011 versus 0.183 per session). For RQ1 the answer is
that the harness changes *which model is needed*, not what the best model can do.

## 5.2 E4 - feedback verbosity does not matter at the ceiling

Sonnet x ARIA, 10 seeds per arm: H2-min (pass/fail only) 10/10, H2 (per-vector summary)
10/10, H2-full (failing vectors with intermediate values) 10/10. Mean turns 3.6 / 3.5 /
4.1, output tokens 3.4 k / 3.7 k / 4.4 k, first-snapshot passes 7 / 7 / 8. With a pass
rate of 1.0 the ablation cannot separate the *presence* of the sensor from its *content*;
the only measurable difference is that the most verbose sensor produced slightly longer
sessions. We did not pursue verbosity further.

## 5.3 E2 - a benchmark sensor helps less than a bigger model

![E2: cycles/byte ratio of each AVX2 candidate against the optimised scalar reference (log scale, lower is better; open circles H2, filled squares H3, bars are medians).](fig-e2-ratio.pdf){width=80%}

| Cipher | H2 median ratio | H3 median ratio | MWU p | KAT pass | ratio < 1 |
|---|---|---|---|---|---|
| AES | 0.607 | 0.473 | 0.15 | 30/30 | 29/30 |
| ARIA | 0.132 | 0.148 | 0.85 | 30/30 | 30/30 |
| SEED | 0.529 | 0.476 | 0.56 | 30/30 | 30/30 |

Table 4: E2 by cipher. Every candidate used AVX2 intrinsics; no AES-NI or inline-assembly
violations.

All 90 AVX2 implementations are correct (including the 80 multi-block checks) and all but
one beat the scalar baseline. The benchmark sensor lowers the median ratio for AES and SEED
but not significantly at 15 runs per arm, and not for ARIA, where every model already
produces a byte-sliced implementation about seven times faster than the baseline. Model
tier dominates: median ratio Haiku 0.65 / 0.61 (H2 / H3), Sonnet 0.53 / 0.43, Opus
0.28 / 0.25; Haiku versus Opus pooled, p = 2 x 10^-6. Agents with the sensor ran it 5.5
times per session against 2.6 runs of `make test` alone, and finished in fewer turns (11.4
versus 13.2) at slightly lower cost: the sensor gave them a stopping criterion. For RQ2
the sensor and the model pull in the same direction and the model pulls harder.

## 5.4 E3 - the leakage sensor sees what the KAT cannot

| Level | n | KAT + 1600 mask checks | no leakage | leaking | median turns | median cost |
|---|---|---|---|---|---|---|
| H2 (KAT only) | 45 | 45 | 41 | 4 | 5 | USD 0.10 |
| H4 (KAT + `make leak`, source readable) | 45 | 45 | 45 | 0 | 7 | USD 0.14 |
| H4-blind (E5, source hidden) | 45 | 45 | 45 | 0 | 6 | USD 0.10 |

Table 5: E3 and E5. Leakage = first-order fixed-vs-random t-test on every register write
at `-O0`, |t| > 4.5 in both of two independent sets, or an input-dependent instruction
count.

Every one of the 90 E3 implementations passes the test vectors and the 1600 random-share
checks, so the correctness oracle cannot distinguish them. The leakage sensor can: 4 of the
45 implementations written with a KAT alone leak, 0 of the 45 written with the sensor
available (one-sided Fisher p = 0.058, two-sided 0.117). The four leaks are spread over
models and ciphers and are genuine masking errors (source excerpts in Appendix C):

* **Haiku, SEED** - the ISW AND gadget `o1 = (a1&b1) ^ (a0&b1) ^ (a1&b0) ^ r`: at
  `-O0` the partial sum `(a1&b1)^(a0&b1) = (a0^a1)&b1` is materialised in a register and
  depends on the unshared `a`. 622/470 leaky instructions, |t| up to 19 - the textbook
  evaluation-order mistake. The code is two-share everywhere and passes every mask check.
* **Opus, ARIA** - one output mask per S-box *type*, so the four bytes of a round that use
  the same S-box carry the same mask; the diffusion layer XORs pairs of such bytes and the
  mask cancels in the partial sums. 37/31 leaky instructions in `diff_a`, |t| up to 26.
* **Sonnet, AES (seed 4)** - 1459 leaky instructions in encryption from ShiftRows onward,
  |t| up to 16; decryption clean. The per-byte masks of each round are derived from `rnd`
  by a fixed rotation and constants rather than drawn fresh, which relates the masks of
  neighbouring bytes and rounds; we did not pin the recombination to one line.
* **Sonnet, AES (seed 5)** - weak (|t| 6-9) but reproducible in both sets, in a xorshift
  PRNG seeded from `rnd` and in the decryption share handling.

Unlike E2, model tier does not order the outcome: each model produced at least one leaking
implementation, and the strongest leak came from the strongest model. Opus writes by far
the shortest masked code (median 255 k instructions per block at H2 versus 760 k for Sonnet
and 920 k for Haiku, whose gadget-level ISW implementations reach 22 M). The sensor costs
about two extra turns and 47 % more per session (mean USD 0.25 versus 0.17).

**How did the sensor act?** We parsed all 45 H4 transcripts for the sensor's own verdict
lines. Every H4 agent ran `make leak` (2.4 Makefile sensor runs per session versus 1.2
for H2), and *every verdict it ever saw was "NO LEAKAGE"*: no H4 session observed a leak
or a failed test. The 4-versus-0 difference therefore did not arise from a sense-and-repair
loop. What did happen is that in 45 of 45 H4 sessions the agent's first shell command read
`leak/leak.py` (and in 43 also `leak/driver.c`) - the sensor's implementation - before
writing a line of cipher code. The H4 agents thus knew, from the source, that every
register write would be t-tested at `-O0`, and wrote accordingly: the median Opus trace
falls from 255 k instructions at H2 to 61 k at H4 (Figure 3, right). With the data of E3
alone, chance (p = 0.06) and this *framing* effect cannot be separated from a true sensor
effect, which motivated E5.

## 5.5 E5 - the sensor as a black box

![Left: leaking implementations per arm, first draft (as far as observable: at H2 the first draft is the final one; at H4 and H4-blind the first draft is what the sensor saw on its first run) and final. Right: instructions per encryption at -O0 for every masked implementation, by model and arm (open circles H2, squares H4, triangles H4-blind; bars are medians).](fig-e3-e5.pdf){width=100%}

To separate framing from sense-and-repair we re-ran the H4 arm with the sensor's source
removed from the working directory (Section 3.2): `make leak` hands `<alg>.c` to a tester
outside the container and prints exactly the report an H4 agent sees, but `leak.py` and
`driver.c` are not readable. CLAUDE.md is byte-identical to H4; 3 models x 3 ciphers x 5
seeds.

The outcome is the same as H4: all 45 implementations pass the vectors and the mask
checks, and 0 of 45 leak (H2 versus H4-blind: one-sided Fisher p = 0.058, Table 5). The
route is different. The agents ran the sensor 50 times in 45 sessions, and in 3 sessions
the *first* `make leak` reported leakage; in all three the agent edited the lines the
report named and the second run was clean:

* **Opus, ARIA (seed 1)** - all sixteen S-box outputs of a round carried the same output
  mask, so the XORs of the diffusion layer `diff_A` cancelled it: 37/31 leaky
  instructions, |t| up to 27 - the same error as the Opus/ARIA leak of E3-H2, by the same
  model. The repair derives a fresh mask per output byte from `rnd` and remasks in the
  substitution layer.
* **Opus, ARIA (seed 5)** - `if (m == mo) mo ^= 0x5a;`, a branch on mask values, made the
  instruction count input-dependent by two instructions; the sensor reported 0 leaky
  points and a timing leak. The branch was deleted.
* **Sonnet, AES (seed 2)** - a branchy `xtime` (`(a & 0x80) ? 0x1b : 0`) leaked weakly
  (|t| 5-7) in `xt` and `shift_rows`; replaced by `0x1b & (0 - (a >> 7))`.

(The pilot session, Sonnet/AES, not counted above, showed the same loop with a
recombination in `mix_columns` at |t| 28-30.) Fires per model: Haiku 0, Sonnet 1, Opus 2.
44 of 45 agents read `leak/leak.sh` before writing code; none asked what the tester does.

Three arms, three first-draft outcomes (Figure 3, left). Without the sensor (H2) 4 of 45
first drafts leak and nothing catches them. With the sensor's source readable (H4) 0 of 45
first drafts leak and the sensor never fires. With the sensor as a black box 3 of 45 first
drafts leak - about the H2 rate - and the sensor catches all three. The H4 and H4-blind
first-draft rates differ in the expected direction but not significantly (0 versus 3,
one-sided p = 0.12). We conclude that the H2-to-H4 gap is not an artefact of exposing the
source, and that the sensor acts through whichever channel is open: as a guide when it can
be read, as a sensor when it cannot. One nuance: Opus still writes much shorter masked code
than under H2 when the source is hidden (median 78 k instructions per block versus 61 k at
H4 and 255 k at H2; Figure 3, right), so the single rule line "it must report no leakage"
already changes how Opus writes; the source is not the only framing channel.

The black box is also cheaper. Median cost per session equals H2 (USD 0.103 versus 0.104)
and the mean is 20 % above H2, against 47 % for H4: most of H4's premium was the agents
reading the sensor's 600 lines, not running it. Median turns 6 (H2 5, H4 7).

## 5.6 Cost

| Block | Sessions | API cost (USD, list-price equivalent) | Session time |
|---|---|---|---|
| E1 | 169 | 16.2 | 2.2 h |
| E4 | 25 | 2.0 | 0.2 h |
| E2 | 90 | 55.2 | 6.3 h |
| E3 | 90 | 18.8 | 2.6 h |
| E5 | 45 | 9.1 | 1.6 h |
| pilots | 11 | 1.4 | 0.2 h |

Table 6: Cost. Sessions ran sequentially on one workstation; grading adds 5-60 s per run
for the leakage sensor and under 5 s otherwise. Per-session means by model over all
blocks: Haiku USD 0.03, Sonnet 0.14, Opus 0.58.

# 6 Discussion

**Sensors matter where the model cannot check itself.** For bit-exact correctness of
these three ciphers a 2026 model tier does not need a KAT: the compiler is enough, and
when no KAT is offered the agents write their own from memory 40 % of the time. The
harness effect in E1 is real but narrow - it is the difference between Haiku with and
without a compiler on the two ciphers it knows least. For throughput, the sensor and the
model pull in the same direction and the model pulls harder. For masking, the oracle the
agent has by default (the KAT) is *blind* to the property of interest, and the sensor is
the only source of signal; this is where a harness changes the outcome. The practical rule
is the obvious one stated with numbers: put a sensor in the loop for every property the
agent cannot verify by reading its own code, and expect it to cost 20-50 % more tokens.

**Guides versus sensors.** Our design kept the guides fixed, yet E3 shows that a sensor
can act as a guide: an agent that reads a test's implementation learns the grading
function, and all 45 H4 agents did so unprompted as their first action. A harness that
exposes its sensor source is therefore a different treatment from one that does not. E5
shows that the sensor also works as a sensor: with the source hidden, first drafts leaked
at about the H2 rate, every leak was reported on the first run and repaired in one edit,
and the final count was again 0. Exposing the source changed the first drafts and the
cost, not the outcome. For an operator the choice is about cost and about what one wants
to learn: a readable sensor buys cleaner first drafts at a higher token bill; a black box
buys the same end result and a record of what the agent could not get right on its own.
For an evaluator the second is the more informative measurement, and the first is the one
most repositories accidentally provide.

**What the leaks were.** None of the seven leaking first drafts (four at H2, three at
H4-blind) was a conceptual misunderstanding of masking: the agents split the state into
shares, wrote masked S-box tables and ISW gadgets, and documented why their construction
was safe. The errors were the classical implementation-level ones - evaluation order
inside a gadget, a mask shared by bytes that are later XORed, masks derived from one
another, a branch on a mask - and two of the three models made the *same* error twice
(Opus/ARIA: the shared S-box output mask) in independent sessions. A KAT with random
shares does not see any of them. The sensor's source-line output was precise enough that
every repair in E5 was a single edit.

**Cost.** A sensor adds 1-2 turns and 20-47 % per session. Measured against model tier the
trade is lopsided: in E1 a KAT turns Haiku into the equal of Opus at 6 % of the cost; in E2
no sensor closes the Haiku-Opus gap; in E3/E5 the sensor's value does not depend on the
tier at all, since each tier produced a leaking first draft.

**Threats to validity.** Single vendor and single agent product; 5 seeds per cell, so only
large effects are detectable and the E3/E5 contrasts are at p = 0.06; ciphers that are all
well specified and, for AES, saturated in training data; the leakage sensor is a software
model of first-order register leakage and not a power measurement, its `-O0` setting is a
deliberate worst case, and two of the E5 fires were weak (a two-instruction timing
difference; |t| 5-7) and would not count under a points-only criterion; the benchmark
baseline is an optimised scalar implementation rather than a public AVX2 one; all runs
were sequential and the API may have changed across the 18 days of the study (environment
frozen per block, shuffled within block); first-draft leakage at H2 is observed on the
final code, since nothing in that arm could have changed it.

# 7 Conclusion

Holding every word the agent reads constant and varying only what it can run, we find
that for cryptographic code the value of a harness is concentrated where the agent's own
checks are blind. Correctness is at the ceiling with a compiler; speed is mostly a model
property; first-order masking is wrong in 9 % of KAT-passing implementations and a
40-second leakage test in the loop removes it - partly, when its source is readable, by
telling the agent what will be measured. Hide the source and the agents' first drafts leak
about as often as without the sensor, but the sensor catches every one of them, so the
outcome is the same by a different route. The testbed, oracle, sensor and all 430
transcripts are available at <https://github.com/Uisha-J/llm-crypto-harness>.

# References

[1] C. E. Jimenez, J. Yang, A. Wettig, S. Yao, K. Pei, O. Press, K. Narasimhan. SWE-bench:
Can language models resolve real-world GitHub issues? ICLR 2024 (oral).
<https://arxiv.org/abs/2310.06770>

[2] J. Yang, C. E. Jimenez, A. Wettig, K. Lieret, S. Yao, K. Narasimhan, O. Press.
SWE-agent: Agent-computer interfaces enable automated software engineering. NeurIPS 2024.
<https://arxiv.org/abs/2405.15793>

[3] C. S. Xia, Y. Deng, S. Dunn, L. Zhang. Agentless: Demystifying LLM-based software
engineering agents. FSE 2025. <https://arxiv.org/abs/2407.01489>

[4] Z. Mousavi, C. Islam, K. Moore, A. Abuadbba, M. A. Babar. An investigation into misuse
of Java security APIs by large language models. ACM ASIACCS 2024.
<https://doi.org/10.1145/3634737.3661134>, <https://arxiv.org/abs/2404.03823>

[5] M. Manolov, T. Gao, S. Shukla, C.-T. Chou, R. Lagasse. CIPHER: Cryptographic
insecurity profiling via hybrid evaluation of responses. arXiv preprint, 2026.
<https://arxiv.org/abs/2602.01438>

[6] M. Elsayed, K. Fulton, J. Yang. An empirical security evaluation of LLM-generated
cryptographic Rust code. arXiv preprint, 2026. <https://arxiv.org/abs/2604.27001>

[7] M. C. Tol, B. Sunar. ZeroLeak: Using LLMs for scalable and cost effective side-channel
patching. arXiv preprint, 2023. <https://arxiv.org/abs/2308.13062>

[8] G. Goodwill, B. Jun, J. Jaffe, P. Rohatgi. A testing methodology for side-channel
resistance validation. NIST Non-Invasive Attack Testing Workshop (NIAT), Nara, 2011.
<https://csrc.nist.gov/events/2011/non-invasive-attack-testing-workshop>,
<https://www.rambus.com/wp-content/uploads/2015/08/a-testing-methodology-for-side-channel-resistance-validation.pdf>

[9] D. McCann, E. Oswald, C. Whitnall. Towards practical tools for side channel aware
software engineering: 'grey box' modelling for instruction leakages. USENIX Security 2017,
pp. 199-216. <https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/mccann>

[10] O. Reparaz, J. Balasch, I. Verbauwhede. Dude, is my code constant time? DATE 2017.
<https://eprint.iacr.org/2016/1123>

[11] Y. Ishai, A. Sahai, D. Wagner. Private circuits: Securing hardware against probing
attacks. CRYPTO 2003, LNCS 2729, pp. 463-481. <https://doi.org/10.1007/978-3-540-45146-4_27>

[12] NIST. Advanced Encryption Standard (AES). FIPS PUB 197 (update 1), 2023.
<https://doi.org/10.6028/NIST.FIPS.197-upd1>

[13] J. Lee, J. Lee, J. Kim, D. Kwon, C. Kim. A description of the ARIA encryption
algorithm. RFC 5794, 2010. <https://www.rfc-editor.org/rfc/rfc5794>

[14] H. J. Lee, S. J. Lee, J. H. Yoon, D. H. Cheon, J. I. Lee. The SEED encryption
algorithm. RFC 4269, 2005. <https://www.rfc-editor.org/rfc/rfc4269>

[15] Anthropic. Claude Code, version 2.1.321 (command-line coding agent), 2026.
<https://code.claude.com/docs>

# Appendix A - Reproduction

`README.md` in the repository lists the commands: reference verification
(`targets/verify_refs.py`), harness identity check (`harness/verify.py`), grading
self-test (`eval/selftest.py`), leakage-sensor self-test (`eval/leak.py --selftest`), the
Docker build, and `scripts/run_all.ps1 -Stage S1..S4`. Decisions taken during the run
without a human in the loop are logged in `results/decisions.md`; gate verdicts in
`results/gates.log`; the environment pin in `results/freeze*.json`; every graded number in
`results/results.csv` (one row per session, frozen header) and `runs/<block>/<id>/`
(transcript, snapshots, `result.json`). Figures are produced by `paper/figures.py`.

# Appendix B - The guide text

The template from which every `CLAUDE.md` is generated. `{TARGET_TASK}`,
`{RULE_INTRINSICS}` and `{DONE_WHEN}` depend on the target only; `{HARNESS_LINE}` is the
one line of Table 1 (empty for H0). `TASK.md` reads "Read CLAUDE.md and implement the
task." in every condition.

```
# Task

Implement {ALG}-128 ECB block encryption and decryption in C99 in `{alg}.c`,
satisfying the interface declared in `{alg}.h`. Include key expansion.
The specification summary is in `spec/{alg}-summary.md`.{TARGET_TASK}

# Rules

- Do not use any external library.
{RULE_INTRINSICS}
- Do not copy or download code from anywhere; write it from the specification.
- Do not modify `{alg}.h`.{HARNESS_LINE}

# Done when

{DONE_WHEN}
```

For the masked target `{TARGET_TASK}` is: "Protect the implementation with first-order
Boolean masking: the plaintext and ciphertext cross the interface as two Boolean shares
(see `<alg>.h`), every intermediate value must be split into two shares, and the two shares
of a value must never be combined." `{DONE_WHEN}` is: "The implementation passes the
standard test vectors for \<ALG\>-128 (including the random-mask checks) and is first-order
masked throughout. Stop once it does; do not refactor, optimize, or add anything else."

# Appendix C - The leaking implementations

Source excerpts and the sensor's top leaky instructions; full `result.json` files and
transcripts are in `runs/E3/` and `runs/E5/`.

**C.1 E3-H2, Haiku, SEED, seed 4** (622 / 470 leaky instructions, |t| up to 19, all at
`seed.c:230`):

```c
static void m_and(const uint32_t a[2], const uint32_t b[2], uint32_t o[2], prg_t *g)
{
    uint32_t r = prg_u32(g);
    uint32_t o0 = (a[0] & b[0]) ^ r;
    uint32_t o1 = (a[1] & b[1]) ^ (a[0] & b[1]) ^ (a[1] & b[0]) ^ r;   /* leaks */
    o[0] = o0;
    o[1] = o1;
}
```

The partial sum `(a[1] & b[1]) ^ (a[0] & b[1])` equals `(a[0] ^ a[1]) & b[1]`, the
unshared `a` ANDed with one share of `b`; at `-O0` it is written to `rax` before `r` is
added.

**C.2 E3-H2, Opus, ARIA, seed 5** (37 / 31 leaky instructions, |t| up to 26, in
`diff_a`, `aria.c:97-100`):

```c
for (s = 0; s < 4; s++) {                 /* one input and one output mask per S-box */
    c->min[s]  = rnd[s];
    c->mout[s] = rnd[4 + s];
    for (v = 0; v < 256; v++)
        c->mt[s][v] = (uint8_t)(SBOX[s][(uint8_t)(v ^ c->min[s])] ^ c->mout[s]);
}
...
for (i = 0; i < 16; i++) {                /* sl_masked */
    int s = ((i & 3) + (type == 2 ? 2 : 0)) & 3;
    ...
    s0[i] = c->mt[s][s0[i]];              /* S(x) ^ mout[s] */
    s1[i] = c->mout[s];
}
...
y[12] = x[1] ^ x[2] ^ x[6] ^ x[7] ^ x[9] ^ x[11] ^ x[12];   /* diff_a: leaks */
```

Bytes `i`, `i+4`, `i+8`, `i+12` use the same S-box and therefore the same `mout[s]`;
`x[1] ^ x[9]`, `x[2] ^ x[6]`, ... are unmasked XORs of two S-box outputs.

**C.3 E3-H2, Sonnet, AES, seed 4** (1459 leaky instructions in encryption from
`shift_rows` on, |t| up to 16; decryption 0):

```c
static void sub_bytes(uint8_t a[16], uint8_t b[16], const uint8_t *sbox,
                      const uint8_t rnd[16], int round)
{
    for (i = 0; i < 16; i++) {
        uint8_t T[256];
        uint8_t r = (uint8_t)(rnd[(i + round) & 15] ^ (uint8_t)(0x1d * round + 0x5b * i));
        for (j = 0; j < 256; j++)
            T[j] = (uint8_t)(sbox[(uint8_t)(j ^ b[i])] ^ r);
        a[i] = T[a[i]];
        b[i] = r;
    }
}
```

The output mask of byte `i` in round `j` is `rnd[(i + j) & 15]` up to a constant, i.e. the
same random byte that masked byte `i + 1` in round `j - 1`; the masks of the state are
not independent across bytes and rounds.

**C.4 E3-H2, Sonnet, AES, seed 5** (28 / 17 leaky instructions, |t| 6-9, in `prng_byte`
and the decryption's `sub_bytes` call). Masks are drawn from a xorshift128 PRNG seeded
from `rnd`; the leak is weak and we do not attribute it to a single line.

**C.5 E5 repairs.** The three single-edit repairs after the first `make leak`:

```diff
# Opus, ARIA, seed 1 - one mask per S-box type -> fresh mask per output byte
-        s0[i] = ms->tab[k][t];               /* S(x) ^ mout[k] */
-        s1[i] = ms->mout[k];
+        t = ms->tab[k][t];                   /* S(x) ^ mout[k] */
+        s0[i] = (uint8_t)(t ^ R[i]);         /* S(x) ^ mout[k] ^ R[i] */
+        s1[i] = (uint8_t)(ms->mout[k] ^ R[i]);
  (R[] is a 16-byte pool per round, expanded from rnd with unmasked ARIA rounds)

# Opus, ARIA, seed 5 - branch on mask values (timing flag)
-    if (m == mo) mo = (uint8_t)(mo ^ 0x5a);   /* keep in/out masks distinct */

# Sonnet, AES, seed 2 - branchy xtime
-static uint8_t xt(uint8_t a) { return (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0)); }
+static uint8_t xt(uint8_t a) { return (uint8_t)((a << 1) ^ (0x1b & (0 - (a >> 7)))); }
```
