---
title: "Does the Harness Matter? Sensor Layers for LLM Coding Agents Implementing AES, ARIA and SEED"
author:
  - "[Author name], [affiliation], [e-mail]  <!-- ePrint requires the e-mail inside the PDF -->"
date: "Draft v0.2, 2026-11-29"
abstract: |
  Coding agents such as Claude Code do not work from a prompt alone: they work inside a
  *harness* of files, build targets and tools that the operator places in the working
  directory. We ask how much of the quality of agent-written cryptographic code comes
  from that harness rather than from the model. We define harness levels that differ
  only in the *sensors* the agent can run (compiler, known-answer test, cycle benchmark,
  first-order leakage test) while every guide text stays byte-identical, and we run
  three Claude 5.5 models (Haiku, Sonnet, Opus) on three 128-bit block ciphers
  (AES, ARIA, SEED) and three implementation targets (portable C99, AVX2, first-order
  Boolean masking): 419 independent, isolated sessions (plus 11 pilots) graded by an
  external oracle, about USD 100 of API usage at list price. Correctness is at the ceiling for every model as soon as
  the agent can compile (H1: 57/57; H2 with KAT: 55/55 vs. 52/57 for a single
  tool-less response), and the five failures without tools are all on the two Korean
  ciphers. A KAT sensor lets the cheapest model match the most expensive model at one
  sixteenth of the cost. A benchmark sensor moves AVX2 throughput in the expected
  direction (AES median cost ratio 0.61 -> 0.47) but the effect is smaller than the
  model-tier effect and not significant at five repetitions. A leakage sensor is the
  one case where the sensor finds what the correctness oracle cannot: 4 of 45 masked
  implementations written with a KAT alone pass every test vector, including 1600
  random-mask checks, yet leak first-order at |t| up to 26, while 0 of 45 written with
  the sensor available leak. Transcripts show that the agents read the sensor's source
  before writing code and never saw it fire. A black-box replication with the source
  hidden (45 sessions) again yields 0 leaks, but by a different route: first drafts
  leak about as often as without the sensor (3 of 45), the sensor reports each one on
  its first run, and the agent repairs it in a single edit. The sensor therefore works
  both as a guide, when its source is readable, and as a sensor, when it is not. We
  release the harness, the oracle and all transcripts.
---

<!-- DRAFT NOTES (삭제 전 체크)
  * [cite] 표시는 실제 참고문헌으로 바꿔야 한다. 지어낸 인용 없음.
  * 저자/소속/이메일 채우기. ePrint는 PDF 안에 이메일이 있어야 한다.
-->

# 1 Introduction

Large-language-model coding agents are now routinely asked to write code that must be
exactly right. Cryptographic primitives are an extreme case: a block cipher is either
bit-exact or useless, an optimised implementation is judged in cycles per byte, and a
side-channel countermeasure is judged by a statistical test that no amount of reading the
code replaces. They are also an unusually *well-instrumented* case. For every one of
these three properties a cheap, mechanical oracle exists: known-answer tests (KATs), a
cycle counter, and a leakage test. An operator who sets up a coding agent can hand it
any subset of these oracles as build targets. We call that setup the **harness**, and we
distinguish two kinds of content in it:

* **guides** – natural-language text the agent reads: the task statement, the interface
  header, a specification summary, the stop condition;
* **sensors** – programs the agent can *run* and whose output it can act on: the
  compiler, `make test`, `make bench`, `make leak`.

The question of this paper is how much of the final quality of agent-written cipher code
is attributable to the sensors, holding the guides fixed. The answer matters for
practice (what to put in a repository before letting an agent loose) and for evaluation
(a benchmark that lets the agent run the test suite measures a different thing from one
that does not).

We hold the guides *byte-identical* across conditions and vary only which Makefile
targets exist and the single line that tells the agent to use them. We use one agent
product (Claude Code 2.1.321) with three model tiers of the same family, three ciphers
with very different training-data exposure (AES; and ARIA and SEED, two Korean national
standards), and three targets. Grading is done by an oracle outside the agent's
container: the agent's own test files are never trusted and are checked for tampering.

**Contributions.**

1. A reproducible harness-engineering testbed for cryptographic code: 7 harness levels
   x 3 ciphers x 3 targets, generated from one template so that the guides are provably
   identical, with per-run isolation (fresh HOME, egress firewall to the API only).
2. An instruction-level **first-order leakage sensor** that runs in a container in
   5-40 s and needs no board or simulator: the candidate's own `-O0` assembly is
   instrumented so that every register write is t-tested fixed-vs-random. It separates
   a reference masked AES (max |t| < 4) from unmasked code (|t| 30-120) and locates
   leaks to source lines.
3. The results of 419 sessions (E1-E5): correctness is at the ceiling with any tool
   access, the benchmark sensor's effect is dominated by model tier, and the leakage
   sensor is the one sensor that changes an outcome the correctness oracle cannot see.
4. An analysis of *how* a sensor acts, by running the same sensor with its source
   readable and as a black box: with the source readable the agents read it before
   writing code and it never fired (0 of 45 first drafts leaked); as a black box it
   fired on 3 of 45 first drafts and every one was repaired. Same outcome, two
   mechanisms, and a 20 % versus 47 % cost premium.

# 2 Related work

*Agentic coding evaluation.* SWE-bench [cite] and its descendants grade an agent by
hidden tests; the agent may or may not be allowed to run the visible test suite, and the
effect of that choice is rarely isolated. Our setting makes the visible oracle the
treatment. *Harness / scaffolding studies* for coding agents [cite] vary prompts, tools
and retries jointly; we vary one build target at a time with the text fixed.

*LLMs and cryptographic code.* Prior work reports that LLMs misuse cryptographic APIs and
produce vulnerable code [cite], and evaluates LLM-written primitives for correctness
[cite]. We add performance and side-channel targets and treat the oracle as the
independent variable.

*Leakage assessment.* TVLA [Goodwill et al. 2011] fixes the fixed-vs-random Welch
t-test with threshold 4.5. Software leakage simulators such as ELMO [McCann, Oswald,
Whitnall 2017] model a Cortex-M0 power trace from the instruction stream; our sensor is a
coarser, platform-independent descendant (Hamming weight of every written general
register at `-O0`) chosen for speed inside a container. Masking follows
Ishai-Sahai-Wagner [ISW 2003] for the AND gadget; all three ciphers are implemented
at first order with two Boolean shares.

# 3 Harness design

## 3.1 Levels

Table 1 lists the levels. Every level sees the same `CLAUDE.md` (task, rules, stop
condition), `TASK.md`, interface header `<alg>.h` and specification summary
`spec/<alg>-summary.md`; the summaries contain no test vectors. Levels differ in the
Makefile targets present and in one bullet under "Rules".

| Level | Sensor added | Makefile targets | Extra rule line |
|---|---|---|---|
| H0 | none (one response, no tools) | – | – |
| H1 | compiler | `build` | "Run `make build` to check that it compiles." |
| H2 | + KAT | `build test` | "Run `make test` and keep fixing until every vector passes." |
| H2-min / H2-full | KAT with less / more output | `build test` | same line as H2 |
| H3 | + benchmark | `build test bench` | + "Run `make bench`; the ratio against the reference must be below 1.0." |
| H4 | + leakage | `build test leak` | + "Run `make leak`; it must report no leakage." |
| H4-blind | leakage, source hidden | `build test leak` | same line as H4 |

Table 1: Harness levels. The guides are byte-identical within a target; a verification
script regenerates all levels and diffs the common files.

The KAT target compiles the candidate with a shared `test.c` and a generated
`vectors.h`: AES uses the AESAVS vectors and FIPS-197 appendices (285 blocks), ARIA uses
RFC 5794 A.1 plus 288 vectors generated with OpenSSL 3.2 as an independent oracle, SEED
uses RFC 4269 B.1-B.4 plus 288 vectors from a second independent implementation. Round
keys are part of the interface so key expansion is graded byte-for-byte.

The benchmark target (E2) measures the candidate's multi-block function against an
*optimised scalar* reference of the same cipher (T-tables for AES, combined tables for
ARIA, SS-tables for SEED) in the same binary and prints the ratio; a ratio below 1.0
needs genuine vectorisation.

## 3.2 Leakage sensor

The masked target passes plaintext and ciphertext as two Boolean shares
(`<alg>_encrypt_block_masked(rk, in0, in1, out0, out1, rnd)`), so that a fixed-vs-random
test sees uniformly random inputs in both groups and only a *recombination* inside the
implementation can correlate with the unshared plaintext. `make leak`:

1. compiles the candidate with `gcc -S -O0 -mno-red-zone` so every intermediate value is
   materialised;
2. inserts, after every instruction, a store of the statically decoded destination
   register and a `call trace_hook`; the hook records the Hamming weight of that
   register;
3. links with a driver that enters the candidate through a trampoline that zeroes all
   non-argument registers, runs an untraced warm-up call, then records 2 independent
   sets of (N fixed-plaintext + N random-plaintext) traces of encryption and of
   decryption with fresh random shares and `rnd` in both groups (N = 100, scaled down to
   25 for traces above 2 M instructions);
4. computes Welch's t per instruction between the groups; an instruction *leaks* when
   |t| > 4.5 in both sets with the same sign; a *timing leak* is flagged when the
   fixed group's instruction count is constant while the random group's varies;
5. maps leaky instructions to source lines with `addr2line`.

The sensor is a software model, not a measurement; it detects value-dependent register
contents, i.e. the first-order recombination that masking forbids. On the self-test it
reports max |t| 3.3-3.9 for the masked AES reference and 31-118 (plus a timing leak) for
the unmasked references wrapped in the masked signature. The same code grades every run,
executed against the template header in a separate container so that a candidate cannot
alter its own verdict.

## 3.3 Isolation and grading

Each session runs `claude -p` inside a pinned Docker image (Debian 12, gcc 12.2, Claude
Code 2.1.321) with a fresh HOME, the harness directory as the only mount, an iptables
egress rule allowing the API endpoints only, `--max-turns 30` (60 for AVX2/masked), a
20-30 min wall clock, and `Bash, Read, Write, Edit` as the tool set (H0: no tools, one
turn). A poller snapshots `<alg>.c` on every change. Grading happens on the host from
the *template* copies of the Makefile, KAT and sensor: the run directory's copies are
diffed against the template (`sensor_tampered`, 0 cases in 430), the candidate is
compiled and run against the full vector set, static covariates are extracted
(`self_kat`: the agent wrote its own test vectors; `sensor_calls`: how often it ran a
Makefile sensor; table use; intrinsics violations), and cost is taken from the stream.
The environment is frozen per block (image id, Claude Code version, model ids and the
hash of every template file) and checked before every run.

# 4 Experimental setup

Models: `claude-haiku-5-5`, `claude-sonnet-5-5`, `claude-opus-5-5`. Ciphers: AES-128,
ARIA-128, SEED-128 (ECB, single block; AVX2 target adds `*_blocks`). Blocks:

| Block | Target | Levels | Cells | N | Runs |
|---|---|---|---|---|---|
| E1 | plain C99 | H0, H1, H2 | 3 x 3 x 3 | 5 (7 for ARIA/SEED after gate G1) | 169 |
| E4 | plain C99 | H2-min, H2, H2-full | Sonnet x ARIA | 10 | 25 (+5 shared with E1) |
| E2 | AVX2 | H2, H3 | 2 x 3 x 3 | 5 | 90 |
| E3 | masked | H2, H4 | 2 x 3 x 3 | 5 | 90 |
| E5 | masked | H4-blind | 1 x 3 x 3 | 5 | 45 |

Runs within a block are shuffled; gates between blocks were pre-registered in the design
document (G1 raised N for ARIA/SEED because AES was at the ceiling for all three models
at H0; G3 kept Haiku; G4 accepted the leakage sensor; G5/G6 budget and failure guards
never fired). Status `ok` for all 419 sessions; no timeouts. One host-side interruption
during E5 (a PowerShell error-handling bug after a completed session) was repaired by
grading the finished session with the unchanged pipeline; the agent sessions themselves
were unaffected.

Statistics: pass/fail contrasts use Fisher's exact test and odds ratios (Haldane
correction); throughput ratios use Mann-Whitney U on the 15 runs per cell. With N = 5
per cell the study is powered for large effects only, and we report it as such.

# 5 Results

## 5.1 E1 – correctness is at the ceiling with any tool access

| Level | pass / n | Haiku | Sonnet | Opus |
|---|---|---|---|---|
| H0 (no tools) | 52 / 57 | 15 / 19 | 18 / 19 | 19 / 19 |
| H1 (compiler) | 57 / 57 | 19 / 19 | 19 / 19 | 19 / 19 |
| H2 (compiler + KAT) | 55 / 55 | 19 / 19 | 17 / 17 | 19 / 19 |

Table 3: E1 KAT pass counts (strict H0 grading, fenced code only: 46/57).

All five failures are at H0 and all are on ARIA or SEED (AES: 15/15 at H0 for every
model): two round-key buffer overruns, two wrong outputs, one response with no code.
H0 -> H2: one-sided Fisher p = 0.031, OR = 11.6. Haiku -> Opus (pooled over levels):
p = 0.059, OR = 9.7. The two effects are of the same size, and both are produced by the
same five runs: the harness effect *is* the Haiku-on-Korean-cipher effect. The
compiler alone (H1) already reaches 57/57; in 23 of those 57 sessions the agent wrote its
own known-answer test from memory (`self_kat`), which never happened when a KAT target
was present. At H2, 47 of 55 candidates passed on the first snapshot (Opus 19/19,
Sonnet 15/17, Haiku 13/19); the KAT sensor was called 1.16 times per session on average.

Cost per E1 session: Haiku USD 0.011, Sonnet 0.094, Opus 0.182. A Haiku session with a
KAT (19/19) is therefore as reliable as an Opus session with no tools (19/19) at 1/16 of
the price (claim C7).

## 5.2 E4 – feedback verbosity does not matter at the ceiling

Sonnet x ARIA, 10 seeds each: H2-min (pass/fail only) 10/10, H2 (per-vector summary)
20/20 pooled, H2-full (failing vectors with intermediate values) 10/10. Mean turns
3.6 / 4.6 / 4.1 and output tokens 3.4 k / 9.7 k / 4.4 k; first-snapshot passes 7 / 13 of
20 / 8. With a pass rate of 1.0 the ablation cannot separate the *presence* of the
sensor from its *content*; the only measurable difference is that the least verbose
sensor finished fastest.

## 5.3 E2 – a benchmark sensor helps less than a bigger model

| Cipher | H2 median ratio | H3 median ratio | MWU p | KAT pass | ratio < 1 |
|---|---|---|---|---|---|
| AES | 0.607 | 0.473 | 0.15 | 30/30 | 29/30 |
| ARIA | 0.132 | 0.148 | 0.85 | 30/30 | 30/30 |
| SEED | 0.529 | 0.476 | 0.56 | 30/30 | 30/30 |

Table 4: E2. Ratio = candidate cycles/byte over the optimised scalar reference (lower is
better). Every candidate used AVX2 intrinsics; no AES-NI or inline-assembly violations.

All 90 AVX2 implementations are correct (including the 80 multi-block checks) and all but
one beat the scalar baseline. The benchmark sensor lowers the median ratio for AES and
SEED but not significantly at 15 runs per arm, and not for ARIA, where every model
already produces a byte-sliced implementation seven times faster than the baseline. Model
tier dominates: median ratio Haiku 0.63, Sonnet 0.47, Opus 0.26 (Haiku vs Opus
p = 2 x 10^-6). Agents with the sensor called it 5.5 times per session against 2.6 for
`make test` alone, and finished in fewer turns (11.4 vs 13.2) at slightly lower cost.

## 5.4 E3 – the leakage sensor sees what the KAT cannot

| Level | n | KAT + 1600 mask checks | no leakage | leaking | median turns | median cost |
|---|---|---|---|---|---|---|
| H2 (KAT only) | 45 | 45 | 41 | 4 | 5 | USD 0.10 |
| H4 (KAT + `make leak`) | 45 | 45 | 45 | 0 | 7 | USD 0.14 |
| H4-blind (E5, source hidden) | 45 | 45 | 45 | 0 | 6 | USD 0.10 |

Table 5: E3/E5. Leakage = first-order fixed-vs-random t-test on every register write at
`-O0`, |t| > 4.5 in both of two independent sets.

Every one of the 90 masked implementations passes the test vectors and the 1600
random-share checks, so the correctness oracle cannot distinguish them. The leakage
sensor can: 4 of the 45 implementations written with a KAT alone leak, 0 of the 45
written with the sensor available (one-sided Fisher p = 0.058, two-sided 0.117). The four
leaks are spread over models and ciphers and are all genuine masking errors:

* **Haiku, SEED** – ISW AND gadget `o1 = (a1&b1) ^ (a0&b1) ^ (a1&b0) ^ r`: at `-O0` the
  partial sum `(a1&b1)^(a0&b1) = (a0^a1)&b1` is materialised in a register and depends on
  the unshared `a`. 622/470 leaky instructions, |t| up to 19. The textbook
  evaluation-order mistake; the code is two-share everywhere and passes every mask check.
* **Opus, ARIA** – shares recombined before the linear diffusion layer; |t| up to 26.
* **Sonnet, AES (seed 4)** – encryption works on the recombined state after SubBytes
  (1459 leaky instructions, |t| 16); decryption is clean.
* **Sonnet, AES (seed 5)** – a xorshift PRNG seeded from `rnd` and the decrypt share
  handling leak weakly (|t| 6-9) but reproducibly in both sets.

Unlike E2, model tier does not order the outcome: each model produced at least one leaking
implementation, and the strongest leak came from the strongest model. Opus writes by far
the shortest masked code (40-60 k instructions per block versus 0.6-1.2 M for Sonnet and
0.6-22 M for Haiku, whose gadget-level ISW implementations are two orders of magnitude
longer). The sensor costs about two extra turns and 40 % more per session.

**How did the sensor act?** We parsed all 45 H4 transcripts for the sensor's own verdict
lines. Every H4 agent ran `make leak` (2.4 sensor calls per session versus 1.2 for H2),
and *every verdict it ever saw was "NO LEAKAGE"*: no H4 session observed a leak or a
failed test. The 4-vs-0 difference therefore did not arise from a sense-and-repair loop.
What did happen is that in 45 of 45 H4 sessions the agent's first shell command read
`leak/leak.py` and `leak/driver.c` – the sensor's implementation – before writing a line
of cipher code. The H4 agents thus knew, from the source, that every register write would
be t-tested at `-O0`, and wrote accordingly (H4 Opus AES traces are 38-215 k instructions
versus 40-700 k for H2 Opus). With the data of E3 alone, chance (p = 0.06) and this
*framing* effect cannot be separated.

## 5.5 E5 – the sensor as a black box

To separate framing from sense-and-repair we re-ran the H4 arm with the sensor's source
removed from the working directory: `make leak` hands `<alg>.c` to a tester outside the
container and prints exactly the report an H4 agent sees, but `leak.py` and `driver.c`
are not readable (the only file under `leak/` is a 15-line queue script that names the
tester and not the method). CLAUDE.md is byte-identical to H4; 3 models x 3 ciphers x 5
seeds.

The outcome is the same as H4: all 45 implementations pass the vectors and the mask
checks, 0 of 45 leak (H2 vs H4-blind: one-sided Fisher p = 0.058, Table 5). The route is
different. The agents ran the sensor 50 times in 45 sessions, and in 3 sessions the
*first* `make leak` reported leakage; in all three the agent edited the lines the report
named and the second run was clean:

* **Opus, ARIA (seed 1)** – all sixteen S-box outputs of a round carried the same output
  mask, so the XORs of the diffusion layer `diff_A` cancelled it: 37/31 leaky
  instructions, |t| up to 27 – the same class of error as the Opus/ARIA leak of E3-H2.
  The repair derives a fresh mask per output byte from `rnd` and remasks in the
  substitution layer.
* **Opus, ARIA (seed 5)** – `if (m == mo) mo ^= 0x5a;`, a branch on mask values, made the
  instruction count input-dependent by two instructions; the sensor reported 0 leaky
  points and a timing leak. The branch was deleted.
* **Sonnet, AES (seed 2)** – a branchy `xtime` (`(a & 0x80) ? 0x1b : 0`) leaked weakly
  (|t| 5-7) in `xt` and `shift_rows`; replaced by `0x1b & (0 - (a >> 7))`.

(The pilot session, Sonnet/AES, not counted above, showed the same loop with a
recombination in `mix_columns` at |t| 28-30.) Fires per model: Haiku 0, Sonnet 1, Opus 2.
44 of 45 agents read `leak/leak.sh` before writing code; none asked what the tester does.

Three arms, three first-draft outcomes. Without the sensor (H2) 4 of 45 first drafts
leak and nothing catches them. With the sensor's source readable (H4) 0 of 45 first drafts
leak and the sensor never fires. With the sensor as a black box 3 of 45 first drafts leak
– about the H2 rate – and the sensor catches all three. The H4 and H4-blind first-draft
rates differ in the expected direction but not significantly (0 vs 3, one-sided p = 0.12).
We conclude that the H2 -> H4 gap is not an artefact of exposing the source, and that the
sensor acts through whichever channel is open: as a guide when it can be read, as a
sensor when it cannot. One nuance: Opus still writes much shorter masked code than under
H2 when the source is hidden (median 78 k instructions per block versus 61 k at H4 and
255 k at H2), so the single rule line "it must report no leakage" already changes how
Opus writes; the source is not the only framing channel.

The black box is also cheaper. Median cost per session equals H2 (USD 0.103 vs 0.104) and
the mean is 20 % above H2, against 47 % for H4: most of H4's premium was the agents
reading the sensor's 600 lines, not running it. Median turns 6 (H2 5, H4 7).

## 5.6 Cost

| Block | Runs | API cost (USD, list-price equivalent) | Wall time |
|---|---|---|---|
| E1 | 169 | 16.2 | 2.2 h |
| E4 | 25 | 2.0 | 0.2 h |
| E2 | 90 | 55.2 | 6.3 h |
| E3 | 90 | 18.8 | 2.6 h |
| E5 | 45 | 9.1 | 1.6 h |

Table 6: Cost. Sessions ran sequentially on one workstation; grading adds 5-60 s per run
(leakage) and under 5 s otherwise.

# 6 Discussion

**Sensors matter where the model cannot check itself.** For bit-exact correctness of
these three ciphers, a 2026 model tier does not need a KAT: the compiler is enough, and
when no KAT is offered the agents write their own from memory 40 % of the time. The
harness effect in E1 is real but narrow: it is the difference between Haiku with and
without a compiler on the two ciphers it knows least. For throughput, the sensor and the
model pull in the same direction and the model pulls harder. For masking, the oracle the
agent has by default (the KAT) is *blind* to the property of interest, and the sensor is
the only source of signal; this is where a harness changes the outcome.

**Guides versus sensors.** Our design kept the guides fixed, yet E3 shows that a sensor
can act as a guide: an agent that reads a test's implementation learns the grading
function. A harness that exposes its sensor source is a different treatment from one that
does not. The black-box arm shows that the sensor also works as a sensor: with the source
hidden, first drafts leaked at about the H2 rate, every leak was reported on the first
`make leak` and repaired in one edit, and the final count was again 0. Exposing the
source changed the first drafts and the cost, not the outcome. For an operator this
means the choice is about cost and about what one wants to measure: a readable sensor
buys cleaner first drafts at a higher token bill, a black box buys the same end result
and a record of what the agent could not get right on its own.

**Cost.** A sensor adds 1-2 turns and 20-47 % per session (the leakage sensor: 47 % with
its source readable, 20 % as a black box). Measured against model tier,
the trade is lopsided: in E1 a KAT turns Haiku into the equal of Opus at 6 % of the
cost; in E2 no sensor closes the Haiku-Opus gap.

**Threats to validity.** Single vendor and single agent product; N = 5 per cell;
ciphers that are all well specified and, for AES, saturated in training data; the leakage
sensor is a software model of first-order register leakage and not a power measurement,
and its `-O0` setting is a deliberate worst case; the benchmark baseline is an optimised
scalar implementation rather than a public AVX2 one; all runs were sequential and the API
may have changed across the 17 days of the study (environment frozen per block, shuffled
within block).

# 7 Conclusion

Holding every word the agent reads constant and varying only what it can run, we find
that for cryptographic code the value of a harness is concentrated where the agent's own
checks are blind. Correctness is at the ceiling with a compiler; speed is mostly a model
property; first-order masking is wrong in 9 % of KAT-passing implementations and a
40-second leakage test in the loop removes it – partly, as E3 shows, by telling the agent
what will be measured. Hide the sensor's source and the agents' first drafts leak about
as often as without it, but the sensor catches every one of them, so the outcome is the
same by a different route. The testbed, oracle, sensor and all 430 transcripts are
available at [repository URL].

# References

[Goodwill et al. 2011] G. Goodwill, B. Jun, J. Jaffe, P. Rohatgi. A testing methodology
for side-channel resistance validation. NIST NIAT workshop, 2011.

[ISW 2003] Y. Ishai, A. Sahai, D. Wagner. Private circuits: securing hardware against
probing attacks. CRYPTO 2003.

[McCann, Oswald, Whitnall 2017] D. McCann, E. Oswald, C. Whitnall. Towards practical
tools for side channel aware software engineering: 'grey box' modelling for instruction
leakages. USENIX Security 2017.

[FIPS-197] NIST. Advanced Encryption Standard (AES). FIPS PUB 197, 2001 (updated 2023).

[RFC 5794] J. Lee, J. Lee, J. Kim, D. Kwon, C. Kim. A description of the ARIA encryption
algorithm. RFC 5794, 2010.

[RFC 4269] H. J. Lee, S. J. Lee, J. H. Yoon, D. H. Cheon, J. I. Lee. The SEED encryption
algorithm. RFC 4269, 2005.

[cite] SWE-bench; agent scaffolding studies; LLM cryptographic-code studies – to be
filled with verified references.

# Appendix A – Reproduction

`README.md` in the repository lists the commands: reference verification
(`targets/verify_refs.py`), harness identity check (`harness/verify.py`), grading
self-test (`eval/selftest.py`), leakage-sensor self-test (`eval/leak.py --selftest`),
the Docker build, and `scripts/run_all.ps1 -Stage S1..S4`. Decisions taken during the
run without a human in the loop are logged in `results/decisions.md`; gate verdicts in
`results/gates.log`; the environment pin in `results/freeze*.json`.

# Appendix B – The four leaking implementations (E3-H2)

Source excerpts and the sensor's top leaky instructions for the four runs listed in
Section 5.4; the full `result.json` files are in `runs/E3/`.
