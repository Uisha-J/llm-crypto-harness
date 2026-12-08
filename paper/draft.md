---
title: "Does the Harness Matter? Sensor Layers for LLM Coding Agents Implementing AES, ARIA and SEED"
author:
  - "Uijae Kim, Hansung University, chrisvt424@gmail.com"
  - "Hwajeong Seo (corresponding author), Hansung University, hwajeong84@gmail.com"
date: "December 7, 2026"
abstract: |
  Coding agents such as Claude Code do not work from a prompt alone: they work inside a
  *harness* of files, build targets and tools that the operator places in the working
  directory. We ask how much of the quality of agent-written cryptographic code comes
  from that harness rather than from the model. We define harness levels that differ
  only in the *sensors* the agent can run (compiler, known-answer test, cycle benchmark,
  first-order leakage test) and in the one rule line that names the sensor, while every
  other guide text stays byte-identical, and run three Claude 5.5 models (Haiku, Sonnet,
  Opus) on three 128-bit block ciphers (AES, ARIA, SEED) and three implementation targets
  (portable C99, AVX2, first-order Boolean masking): 419 isolated sessions graded by an
  oracle outside the agent's container, about USD 100 of API usage at list price.
  Correctness is at the ceiling for every model as soon as the agent has tool access
  (57/57 with a compiler, 55/55 with a KAT, 52/57 for a single tool-less response); the
  five failures are all on the two Korean ciphers, and tool access lets the cheapest model
  match the most expensive one at one twelfth of the cost. A benchmark sensor whose only
  threshold the agents already clear does not move AVX2 throughput measurably, while
  model tier moves it by a factor of two. A leakage sensor is the one case where the
  sensor finds what the correctness oracle cannot: in the KAT-only arm, 2 of 45 masked
  implementations pass every test vector, including 1600 random-mask checks, yet leak
  first-order at |t| up to 26 through classical masking errors, and the same error recurs
  in a later session of the same model, where a black-box sensor reports it on its first
  run and the agent repairs it in one edit. With the sensor available, 0 of the 89
  assessable implementations leak (one more has a data-dependent trace length that the
  sensor should have rejected); the sensor-versus-no-sensor contrast, 2 of 45 against 0 of
  45 at five repetitions per cell, is not significant (p = 0.25). Compiled at -O2 instead of
  the -O0 the sensor graded, 21-22 of 45 implementations leak in every arm alike, and 43 of
  the 45 SEED candidates across arms, which no arm's harness checked. Auditing the sensor's
  own verdicts mattered as much as the experiment: two of its four leak reports and two of
  its three black-box reports were artefacts - a per-instruction t-test applied to traces
  of varying length, and a timing flag that fires by chance on a rare data-independent
  branch - identified from the sensor's output and confirmed by a one-line,
  semantics-preserving patch in the first case and by the branch's probability in the
  second. A post-hoc variant of the sensor that also records memory-destination results
  finds no further leak in the 90 sensor-arm implementations, and a repeatability check
  shows that the sensor's sub-threshold statistics depend on the randomised address
  layout, so only its verdicts are reproducible. We release the harness, the oracle, the
  sensor and its variant, the uncorrected and corrected verdicts and all transcripts.
---

# 1 Introduction

Large-language-model coding agents are now routinely asked to write code that must be
exactly right. Cryptographic primitives are an extreme case: a block cipher is either
bit-exact or useless, an optimised implementation is judged in time per byte, and a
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
   3 ciphers x 3 targets, generated from one template so that the guides are identical
   apart from the one rule line that names the sensor, with per-run isolation (fresh HOME,
   egress firewall to the API only) and an external oracle (Section 3). We use *harness
   engineering* for the design of this operator-controlled environment, as distinct from
   prompt engineering (what the agent is told) and scaffolding (how the agent loop is
   driven).
2. An instruction-level **first-order leakage sensor** that runs in a container in
   5-60 s and needs no board or simulator: the candidate's own `-O0` assembly is
   instrumented so that every register write is t-tested fixed-vs-random. It separates a
   reference masked AES (max |t| < 4) from unmasked code (|t| 30-120), flags
   input-dependent instruction counts, and maps leaks to source lines (Section 3.2). It
   is a software model of register-value leakage at `-O0`, with the blind spots listed in
   Section 3.2, the two defects that our own audit found in it and the address-layout
   dependence of its sub-threshold statistics (Section 5.4.1); one blind spot,
   memory-destination operations, is closed post hoc by a variant of the sensor.
3. The results of 419 sessions in five blocks (Section 5): correctness is at the ceiling
   with any tool access, the benchmark sensor could only act as a stopping criterion in
   our design and model tier dominated, and the leakage sensor is the one sensor that
   sees an outcome the correctness oracle cannot - the three genuine first-order leaks of
   the study all pass 1600 random-share checks.
4. An audit of how a sensor acts, and of the sensor itself, obtained by running the same
   sensor with its source readable and as a black box (Sections 5.4-5.5): the readable
   sensor was read by every agent before coding and never fired; the black box caught the
   one genuine first-draft error put in front of it; and two defects of the sensor,
   found by auditing its verdicts against its own output, account for half of what it
   reported. We report uncorrected and corrected numbers side by side.

# 2 Background and related work

**Execution feedback in code generation.** That a model writes better code when it can
run tests is established: Self-Debugging [16] feeds execution results and the model's own
explanation back into the loop, Reflexion [17] stores verbal feedback from failed attempts,
and CodeT [18] uses model-generated tests to rank candidates. These works treat the test
as part of the method and the model as fixed. We treat the presence of a *particular*
oracle as the independent variable and ask what it changes for three properties that need
three different oracles.

**Agentic coding evaluation.** SWE-bench [1] grades an agent by hidden tests on real
GitHub issues; its agents (SWE-agent [2]) may run the repository's visible tests, and the
design of the agent-computer interface - which commands exist and what they print - was
shown to change success rates. Agentless [3] showed that a fixed pipeline without an
autonomous loop reaches comparable results. These studies vary interface, tools and
control flow together. Our setting isolates one dimension: the *oracle* the agent can run,
with everything else it reads held fixed except the one line that names the oracle.

**LLMs and cryptographic code.** Prior work has measured LLM misuse of security APIs:
Mousavi et al. [4] found misuse in most ChatGPT answers to Java security tasks; CIPHER
[5] profiles cryptographic vulnerabilities in LLM-generated Python under insecure,
neutral and secure prompts; Elsayed et al. [6] evaluate LLM-written Rust AEAD code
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
Formal tools such as maskVerif [19] prove masking schemes secure against probing with
glitches and transitions, and ROSITA [20] rewrites code against an emulator that models
register-transition (Hamming-distance) leakage; our sensor models neither transitions nor
glitches, only the Hamming weight of each written value (Section 3.2). Masking follows
Ishai-Sahai-Wagner [11] for the AND gadget; all three ciphers are implemented at first
order with two Boolean shares.

# 3 Harness design

## 3.1 Levels and guides

Every level sees the same `CLAUDE.md` (task, rules, stop condition), `TASK.md`
("Read CLAUDE.md and implement the task."), interface header `<alg>.h` and
specification summary `spec/<alg>-summary.md`; the summaries contain no test vectors.
Appendix B reproduces the template. Levels differ in the Makefile targets present and in
one bullet under "Rules" (Table 1). A verification script regenerates all levels and diffs
the common files, so within a target the guides are byte-identical except for that one
line. The treatment is therefore "sensor plus the line that names it"; the two are not
separated in this study (Section 6 discusses the placebo arm that would separate them).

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
oracle, SEED uses RFC 4269 B.1-B.4 [14] plus 288 vectors from the SEED implementation of the
Python `cryptography` package (OpenSSL-backed), i.e. a second oracle independent of our
reference. Round keys are part of the interface so key expansion is graded byte-for-byte.
The verbosity variants print pass/fail only (`min`), a per-vector summary (`mid`, the
default) or the failing vectors with intermediate values (`full`). For the masked target
the KAT adds the **random-mask checks**: for the first 8 encryption vectors, 100 different
random input sharings and `rnd` buffers each, for encryption and for decryption
(8 x 100 x 2 = 1600 calls), must all recombine to the expected output.

The **benchmark target** (AVX2 only) measures the candidate's multi-block function
against an *optimised scalar* reference of the same cipher (T-tables for AES, combined
tables for ARIA, SS-tables for SEED) in the same binary and prints the ratio of
time-stamp-counter (TSC) ticks per byte (`rdtscp` counts a fixed-frequency TSC on this
CPU, not core cycles; we write "cycles/byte" for the ratio where space is short); a ratio
below 1.0 requires genuine vectorisation, since the baseline is already
1.5-3.7 times faster than a byte-wise reference. One trial encrypts 1 KiB (64 blocks) in
ECB, timed with `rdtscp`; candidate and reference alternate for 1000 trials after 50
warm-up trials and the medians are compared. Measurements were taken inside the agent's
container (and repeated on the host for grading) on an AMD Ryzen 5 5600 (3.5 GHz base) with
default frequency scaling; no core pinning or turbo control was applied, which is why the
benchmark is reported as a ratio of medians rather than absolute ticks.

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

**Scope and blind spots.** The sensor sees the 14 general-purpose registers only. It does
not see SIMD registers, memory-destination operations (a post-hoc variant that does is
reported in Section 5.4.1), calls into libc (`memcpy`, `memset`), or register-to-register
*transitions* (Hamming distance), which real software masking is known to fail on [9, 20];
it models value leakage, not transition leakage. Key
expansion and the round keys are in clear by the interface, so key-schedule leakage is out
of scope, as is cache behaviour; a register write that forms a table address is recorded
like any other write, which makes the statistics depend on the address layout
(Section 5.4.1). The per-instruction-index
t-test assumes that every trace executes the same instruction sequence; a candidate whose
instruction count depends on the data breaks that assumption, and Section 5.4 reports how
many candidates do (3 of 135) and how their verdicts were handled. Finally, the timing
flag as implemented ("fixed group constant, random group varies") is a one-sided
constancy test, not a distribution test: a branch on a *data-independent* random value
that is taken with small probability can set it by chance (Section 5.5 gives the case and
the probability). The self-test covers the masked AES reference only; no masked ARIA or
SEED reference exists, so the false-positive rate on those ciphers is not measured.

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
that the model emitted as text is taken. Of the 57 H0 answers, 48 had a fenced block
(46 pass), 8 needed the pseudo-Write fallback (6 pass) and 1 contained no code; the
strict fence-only count is reported alongside.

# 4 Experimental setup

Models: `claude-haiku-5-5`, `claude-sonnet-5-5`, `claude-opus-5-5`. Ciphers: AES-128,
ARIA-128, SEED-128 (ECB, single block; the AVX2 target adds `*_blocks` functions for any
number of blocks). Blocks and sizes:

| Block | Target | Levels | Cells | Seeds per cell | Sessions |
|---|---|---|---|---|---|
| E1 | plain C99 | H0, H1, H2 | 3 x 3 x 3 | 5 (7 for ARIA/SEED after gate G1) | 169 |
| E4 | plain C99 | H2-min, H2, H2-full | 3 x 1 x 1 (Sonnet, ARIA) | 10 | 25 (+5 shared with E1) |
| E2 | AVX2 | H2, H3 | 2 x 3 x 3 | 5 | 90 |
| E3 | masked | H2, H4 | 2 x 3 x 3 | 5 | 90 |
| E5 | masked | H4-blind | 1 x 3 x 3 | 5 | 45 |

Table 2: Blocks. 419 graded sessions; 11 further pilot sessions (one per block and
condition) were used to check the pipeline and are excluded from every count unless
stated ("430" counts include them). The Sonnet x ARIA x H2 cell is shared: seeds 1-5 are
booked under E1 and seeds 6-10 under E4, so E1 tables show 5 Sonnet/ARIA sessions at H2
where the other models have 7 (seeds 6 and 7 pass as well; they ran under E4's
environment pin, three days later).

A *seed* is a repetition index: the API offers no sampling seed, so seeds differ only in
being independent sessions. Runs within a block are shuffled with a fixed seed and
executed sequentially on one workstation between 2026-11-11 and 2026-11-28. Gates
between blocks were written into the design document before the block they govern and
evaluated by script; the document is in the repository but was not time-stamped by a
third party, so we do not call the design pre-registered. G1 was adaptive: it raised the
number of seeds for ARIA and SEED from 5 to 7 after AES was at the ceiling for all three
models at H0. G2 confirmed a harness effect existed before E2; G3 kept Haiku; G4 accepted
the leakage sensor on its self-test; G5 (budget) and G6 (consecutive failures) never fired.
All 419 sessions ended with status `ok`; there were no timeouts.

The pipeline was operated by a coding agent without a human in the loop; every decision
it took is logged in the repository (`results/decisions.md`) and the ones that affect the
design are these: (i) at H0 the header and specification are appended to the system prompt
because the agent cannot read files; (ii) masked code is compiled at `-O0` for H2 and H4
alike so that the two differ only in the sensor; (iii) E5 (H4-blind) was added after E3 had
been read, as a follow-up block with its own environment pin, and its H2 control arm was
*not* re-run, so the H2-versus-H4-blind contrast spans two blocks run on consecutive
days (27 and 28 November 2026) with the same pinned image and agent version; (iv) one
host-side interruption during E5 (a shell error-handling bug that triggered after a
session had completed) was repaired by grading the finished session with the unchanged
pipeline. Five post-hoc measurements were added after external review (Section 5.4): the
`xtime` patch of the three variable-length candidates, the `-O2` regrade of all 135
candidates and the memory-destination variant of the sensor, each with its reporting
rules written into the same log before it was run; the repetitions of the frozen sensor
with further seeds and with address-space randomisation on and off, whose rule (only a
change of verdict counts) was logged before the seed runs but after the first
repetitions had shown that sub-threshold maxima vary; and the static blind-spot audit,
which is descriptive and had no reading rule, and whose counting pattern was corrected
once after the variant showed it over-counted (both counts are given in Section 5.4.1).

Statistics: pass/fail contrasts use Fisher's exact test (one-sided in the direction
stated in the design document, two-sided also reported) and odds ratios with Haldane
correction; because cells are model x cipher strata of 5, we also report an exact
stratified permutation test (labels permuted within each stratum) for the leakage
contrasts. Throughput ratios use the Mann-Whitney U test per cipher, since the three
ciphers sit at very different ratios. With 5 seeds per cell the study is powered for large
effects only, and we report it as such.

# 5 Results

## 5.1 E1 - correctness is at the ceiling with any tool access

![E1: KAT pass rate by harness level and model (n = 19 per bar: AES 5, ARIA 7, SEED 7; Sonnet at H2 has 17, see Table 2).](fig-e1-pass.pdf){width=75%}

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
model): two round-key buffer overruns, two wrong outputs, one response with no code. Four
of the five are Haiku's, one is Sonnet's (ARIA). H0 to H2: one-sided Fisher p = 0.031,
OR = 11.6. Haiku to Opus, pooled over levels: p = 0.059, OR = 9.7. The two effects are of
the same size and are produced by largely the same runs: the harness effect in E1 is
mostly the Haiku-on-Korean-cipher effect.

What H0 to H1 adds is not only a compiler. H0 is a single response with no tools and the
header and specification pasted into the prompt; H1 is a multi-turn agent loop with file
access, `make build` and a shell. The step should be read as *tool access*, not as the
compiler alone: in 23 of the 57 H1 sessions the agent used the shell to write and run
its own known-answer test from memory (`self_kat`: Haiku 10, Sonnet 2, Opus 11), which
never happened when a KAT target was present. H1 already reaches 57/57. At H2, 47 of 55
candidates passed on the first snapshot (Opus 19/19, Sonnet 15/17, Haiku 13/19); the KAT
target was run 1.16 times per session on average, i.e. almost always once, as
confirmation.

A Haiku session with tool access (19/19 at H1, 19/19 at H2) is as reliable as an Opus
session with no tools (19/19) at about 1/12 of the price (USD 0.012 and 0.011 versus
0.148 per session); the KAT is not what makes the difference for Haiku, the loop is. For
RQ1 the answer is that the harness changes *which model is needed*, not what the best
model can do.

## 5.2 E4 - feedback verbosity does not matter at the ceiling

Sonnet x ARIA, 10 seeds per arm: H2-min (pass/fail only) 10/10, H2 (per-vector summary)
10/10, H2-full (failing vectors with intermediate values) 10/10. Mean turns 3.6 / 3.5 /
4.1, output tokens 3.4 k / 3.7 k / 4.4 k, first-snapshot passes 7 / 7 / 8. With a pass
rate of 1.0 the ablation cannot separate the *presence* of the sensor from its *content*;
the only measurable difference is that the most verbose sensor produced slightly longer
sessions. We did not pursue verbosity further.

## 5.3 E2 - a benchmark sensor whose threshold is already met does not move throughput; model tier does

![E2: TSC ticks per byte, candidate over optimised scalar reference, for each AVX2 candidate (log scale, lower is better; open circles H2, filled squares H3, bars are medians).](fig-e2-ratio.pdf){width=80%}

| Cipher | H2 median ratio | H3 median ratio | MWU p | KAT pass | ratio < 1 |
|---|---|---|---|---|---|
| AES | 0.607 | 0.473 | 0.15 | 30/30 | 29/30 |
| ARIA | 0.132 | 0.148 | 0.85 | 30/30 | 30/30 |
| SEED | 0.529 | 0.476 | 0.56 | 30/30 | 30/30 |

Table 4: E2 by cipher. Every candidate used AVX2 intrinsics; no AES-NI or inline-assembly
violations.

All 90 AVX2 implementations are correct (including the 80 multi-block checks) and all but
one beat the scalar baseline. The exception is a Haiku H3 AES session (ratio 2.18) that
ran the benchmark twice, saw the ratio, and stopped after 8 turns without reaching the
1.0 the rule demanded. The benchmark sensor lowers the median ratio for AES and SEED but
not significantly at 15 runs per arm (per-model H2 versus H3: Haiku p = 0.30, Sonnet 0.38,
Opus 0.52), and not for ARIA, where every model already produces a byte-sliced
implementation about seven times faster than the baseline. Model tier dominates: median
ratio Haiku 0.65 / 0.61 (H2 / H3), Sonnet 0.53 / 0.43, Opus 0.28 / 0.25; Haiku versus Opus
within each cipher, p = 0.0003 (AES), 0.0002 (ARIA), 0.0002 (SEED). Agents with the sensor
ran it 5.5 times per session against 2.6 runs of `make test` alone, and finished in fewer
turns (11.4 versus 13.2) at slightly lower cost.

This block has a ceiling built into its design that we did not anticipate. The only
target the H3 rule sets is "ratio below 1.0", and 45 of 45 H2 candidates - written without
any way to measure the ratio - are already below it. The sensor could therefore not act
through its rule; what it offered was the measurement itself, and the agents used it as a
*stopping criterion* (fewer turns) rather than as a reason to optimise further, although
the stop condition for this target asks for the functions to be "as fast as you can make
them" (Appendix B). A relative target (beat your previous build, or a percentile of a
reference population) would test the sensor properly; with the present design RQ2 can
only be answered as: a benchmark whose only threshold the agents already clear does not
move them, while model tier moves them by a factor of two.

## 5.4 E3 - the leakage sensor sees what the KAT cannot, and twice saw what was not there

| Level | n | KAT + 1600 mask checks | leaking, sensor verdict | leaking, confirmed | variable-length trace | median turns | median cost |
|---|---|---|---|---|---|---|---|
| H2 (KAT only) | 45 | 45 | 4 | 2 | 2 | 5 | USD 0.10 |
| H4 (KAT + `make leak`, source readable) | 45 | 45 | 0 | 0 | 0 | 7 | USD 0.14 |
| H4-blind (E5, source hidden) | 45 | 45 | 0 | 0 of 44 (1 not assessable) | 1 | 6 | USD 0.10 |

Table 5: E3 and E5 at `-O0`. "Sensor verdict" is the frozen sensor's output as used for
grading; "confirmed" removes the verdicts that the audit of Section 5.4.1 showed to be
artefacts of share-dependent trace length. Leakage = |t| > 4.5 in both of two independent
sets, or the timing flag. "Variable-length trace" counts the candidates whose instruction
count depends on share values; by the requirement stated in Section 5.4.1 these are
constant-time defects in their own right, and the sensor should have refused to grade
them.

Every one of the 90 E3 implementations passes the test vectors and the 1600 random-share
checks, so the correctness oracle cannot distinguish them. The sensor reported leakage for
4 of the 45 implementations written with a KAT alone and for 0 of the 45 written with the
sensor available. Two of the four are genuine masking errors (source excerpts in
Appendix C):

* **Haiku, SEED** - the ISW AND gadget `o1 = (a1&b1) ^ (a0&b1) ^ (a1&b0) ^ r`: at
  `-O0` the partial sum `(a1&b1)^(a0&b1) = (a0^a1)&b1` is materialised in a register and
  depends on the unshared `a`. 622/470 leaky instructions, |t| up to 19 - the textbook
  evaluation-order mistake. The code is two-share everywhere and passes every mask check.
* **Opus, ARIA** - one output mask per S-box *type*, so the four bytes of a round that use
  the same S-box carry the same mask; the diffusion layer XORs such bytes and the mask
  cancels in the partial sums (Appendix C.2 traces the chain). 37/31 leaky instructions in
  `diff_a`, |t| up to 26.

The other two verdicts, both on Sonnet/AES (seeds 4 and 5, |t| up to 16 and 9), do not
survive the audit below. With them removed the contrast is 2 of 45 against 0 of 45:
one-sided Fisher p = 0.25, two-sided 0.49, stratified exact p = 0.25. At this sample size
the data do not show that the sensor changes the leak rate; what they show is that the
only two genuine first-order leaks in the KAT-only arm are classical masking errors that
1600 random-share checks cannot see. The genuine leaks of the study come from the cheapest
model (Haiku, once) and the most expensive (Opus, twice: here and as a first draft in
Section 5.5); Sonnet's only genuine leak occurred in a pilot session that is not counted
(Section 5.5). Opus writes by far the shortest
masked code (median 255 k instructions per block at H2 versus 760 k for Sonnet and 920 k
for Haiku, whose gadget-level ISW implementations reach 22 M). The sensor costs about two
extra turns and 47 % more per session (mean USD 0.25 versus 0.17).

### 5.4.1 Auditing the sensor's own verdicts

The per-instruction t-test assumes that every trace executes the same instruction
sequence. Exactly 3 of the 135 masked candidates violate it: their instruction count
varies from call to call (E3-H2 Sonnet/AES seeds 4 and 5, and E5 Sonnet/AES seed 4). All
three implement `xtime` as `(a << 1) ^ ((a & 0x80) ? 0x1b : 0)`, which gcc compiles at
`-O0` to a branch on one bit of a *share*. The branch is data-independent in the
first-order sense (the bit is uniform in both groups), but every trace after the first
`xtime` call is shifted by a trace-specific offset, and the t-test then compares different
instructions across traces. Both E3-H2 Sonnet verdicts fall in this class.

To test whether the reported leaks were the masking or the misalignment, we replaced only
the `xtime` expression by the branch-free `(a << 1) ^ (0x1b & (0 - (a >> 7)))` - the same
function, the same shares, the same masks - and re-ran the frozen sensor on the patched
copies (reporting rules fixed in advance, Section 4). Here and in Section 5.4.2 "the frozen
sensor" means the unchanged `leak/leak.py` and `driver.c` executed inside the pinned
container image of the experiment (gcc 12.2.0, Debian 12.2.0-14+deb12u1), not a host
rebuild; the static audit of Table 5b was compiled in the same image with the sensor's
own compiler line. Both E3-H2 verdicts disappear:
seed 4 goes from 1459 leaky instructions (|t| 16) to 0 (max |t| 4.4 / 4.7), seed 5 from
28/17 leaky instructions to 0 (max |t| 4.8 / 4.5), and both traces become constant-length.
We therefore count them as sensor false positives, not as first-order leaks. The E5
candidate keeps a variable-length trace after the patch: its MixColumns multiplies by a
bit-serial `gmul` whose loop runs over the bits of a *share* (`while (b) { if (b & 1) ...
}`), so the instruction count depends on share values in every round. Its "clean" verdict
(max |t| 5.3 / 5.5 in decryption, below threshold only because the two sets disagree) is
therefore *not assessable*, not clean. The remaining maxima after patching (4.4-4.8 in one
set) sit at the threshold, which is roughly where a 2-set rule with |t| > 4.5 should be
expected to put noise maxima over $10^{6}$ (strongly correlated) positions; we do not read
them as leaks.

Two further checks bear on these threshold-adjacent verdicts. The first is the seed: we
re-ran the frozen sensor on the two patched copies with ten further seeds each (2-11)
and ten more times at the original seed. All 40 runs report 0 leaky points with
constant-length traces; single-set maxima range from 4.1 to 5.7 and never coincide across
the two sets. (The patched E5 copy is "clean" in 10 of 10 runs at the new seeds as well,
but variable-length in every one, so it stays not assessable.) The second is that the
seed does not fix everything. Repeating the frozen sensor 30 times at seed 1 on one
constant-length, non-leaking candidate (E3-H2 Opus/AES seed 3) gave 0 leaky points every
time but a different set-2 encryption maximum in 7 runs (3.31 in 23 runs, 3.37 to 4.24 in
the other 7), while 15 runs with address-space randomisation disabled in the container
(`setarch -R`) were identical. A diagnostic copy of the driver that dumps every step with
|t| > 3 names the cause: the only run-dependent steps are two `add` instructions in the
candidate's masked table lookup (`T[(uint8_t)(x ^ m)]` and `v = T[v]`) that form the
address of a stack-resident table from its base and a masked index. The hook records the
Hamming weight of that address, and the carries from the randomised base make it a
different function of the index in every process. The seed fixes the inputs and the
masks, not the addresses; every post-hoc run in this paper used the same seed but not the
same address layout, and sub-threshold maxima are therefore reproducible only to about
one unit of t. No verdict changed in any repetition we made (the 45 runs just described,
the 40 patched runs, and two passes of the memory-destination variant below over all 135
candidates, which reproduce the frozen leaky-point counts exactly for every
constant-length candidate), but a verdict within one unit of the threshold in both sets
should be read with that noise in mind.

The lesson for the sensor is simple and we state it as a requirement rather than a
caveat: a trace-aligned leakage test must refuse to grade a candidate whose trace length
is not constant, and report that as a constant-time defect in its own right; and it must
run with address-space randomisation disabled, so that its statistics are a function of
the inputs alone. The frozen sensor did neither; its verdicts on 3 of 135 candidates are
therefore unreliable in both directions, and two of them were wrong. Applying the requirement to our own data, the
three candidates are constant-time defects (a branch, or a loop bound, on one bit of a
share: first-order data-independent, but not constant-time), and Table 5 counts them as
such - two in H2, both removed by the one-line patch, and one in H4-blind, which the
patch does not remove. The H4-blind arm therefore ends with 0 confirmed first-order leaks
among 44 assessable candidates and 1 constant-time defect that the sensor passed.

**How did the sensor act at H4?** We parsed all 45 H4 transcripts for the sensor's own
verdict lines. Every H4 agent ran `make leak` (2.4 Makefile sensor runs per session versus
1.2 for H2), and *every verdict it ever saw was "NO LEAKAGE"*: no H4 session observed a
leak or a failed test. In 45 of 45 H4 sessions the agent's first shell command read
`leak/leak.py` (in 43 also `leak/driver.c`) before writing a line of cipher code, so the
H4 agents knew from the source that every register write would be t-tested at `-O0`.
Their code is shorter (the median Opus trace falls from 255 k instructions at H2 to 61 k
at H4; Figure 3, right) but, as far as a static audit can tell, not written around the
sensor's blind spots, with one qualification: Table 5b counts, in the assembly the sensor
instruments (the sensor's own `gcc -S -O0` line, run in the pinned container), the
constructs the sensor cannot see in all 135 candidates. No candidate in any arm uses SIMD
registers; the H4 and H4-blind candidates call `memcpy`/`memset` *less* often than H2 (4
and 4 sessions of 45 versus 15; these are the only calls into uninstrumented code); and
the static instruction count shows no detectable difference between arms (per-arm
medians 921, 926 and 953; Mann-Whitney p > 0.7 for every pair), so the shorter H4 traces
come from loop structure
(masked tables built once per call instead of once per byte), not from fewer instrumented
instructions. The qualification is the memory-destination ALU operations, which the hook
does not record. Counted strictly (an ALU instruction whose destination operand is
memory) they are rare everywhere - per-arm medians of 17, 20 and 18 per candidate, a
median 1.7 %, 2.1 % and 2.0 % of the static instructions - and slightly *more* frequent
at H4 than at H2 (Mann-Whitney p = 0.03 for the count, 0.04 for the share), while
H4-blind is not distinguishable from H2 (p = 0.10 and 0.16; H4 against H4-blind p = 0.59).
A recombination compiled as a read-modify-write to the stack would be invisible to the
sensor. We therefore built, post hoc, a variant of the sensor that reads every
memory-destination result back into a register and feeds it to the same hook
(`targets/common/leak-memdst/`; the frozen sensor is untouched), checked it on a positive
control that recombines the shares only in a stack variable (frozen sensor: no leakage,
max |t| 2.8; variant: |t| up to 23.9 at the memory destinations), and re-graded all 135
candidates with it in the pinned container, with the reading rules written to
`results/decisions.md` before the run. The register-write part of the variant reproduces
the frozen verdicts for all 132 constant-length candidates (identical leaky-point counts,
N and timing flags, including the two confirmed H2 leaks); for the 3 variable-length
candidates the extra hooks change the trace offsets and the counts are not comparable (2
of the 3 differ). No H4 or H4-blind candidate leaks through the blind spot: in the 90
candidates no memory-destination point reaches |t| > 4.5 in both sets with the same sign,
the largest two-set score at a memory destination - the smaller of the two |t| when the
sets agree in sign and 0 otherwise, so that the frozen criterion is a score above 4.5 -
being 3.62 at H4 and 3.39 at H4-blind
(3.72 among the constant-length H2 candidates). Dynamically, about 6 % of the hook steps
in every arm are memory-destination results (medians 6.2, 6.0 and 5.9 %; p > 0.5 for
every pair), mostly loop counters. The static over-representation at H4 is therefore not
a hidden recombination. The symmetric reading also holds: the 15 H2 candidates that call
`memcpy`/`memset` have a few uninstrumented instructions each, so H2 may have been
under-graded by that blind spot; the calls move shares and masks without recombining
them, so we do not expect that to hide a first-order leak, but we cannot exclude it.

| Arm / model | sessions using xmm | sessions calling `memcpy`/`memset` | memory-destination ALU ops (median) | static instructions (median) |
|---|---|---|---|---|
| H2 / Haiku, Sonnet, Opus | 0, 0, 0 | 3, 12, 0 | 19, 16, 20 | 893, 849, 994 |
| H4 / Haiku, Sonnet, Opus | 0, 0, 0 | 2, 2, 0 | 19, 19, 22 | 879, 908, 979 |
| H4-blind / Haiku, Sonnet, Opus | 0, 0, 0 | 1, 3, 0 | 21, 17, 18 | 970, 905, 955 |

Table 5b: Static audit of the sensor's blind spots in the 135 masked candidates
(15 per cell; medians over the 15; the per-arm medians quoted in the text pool the 45 of
an arm), compiled inside the pinned container image with the sensor's compiler line
(gcc 12.2.0, Debian 12.2.0-14+deb12u1, `-std=c99 -O0 -g -mno-red-zone
-fno-asynchronous-unwind-tables`). A memory-destination ALU op is one whose destination
(last) operand is memory; the count agrees with the dynamic variant's hook count for all
135 candidates. `scripts/static_blindspots.py`, `results/static-audit/`;
`scripts/memdst_regrade.py`, `results/memdst-regrade/`.

### 5.4.2 Regrading every candidate at -O2 (secondary endpoint)

The `make leak` the agents ran, and the primary grading, compile the candidate at `-O0`,
so that every intermediate value of the source is materialised and the sensor sees the
code as written. Compilers are known to fold shares back together. To see how much of the
`-O0` picture survives optimisation we re-ran the identical sensor (same N, seed,
threshold and criterion; the seed fixes inputs and masks but not the address layout,
Section 5.4.1) on all 135 candidates compiled with `-O2`; the reporting rules
were fixed before the run (Section 4) and the `-O0` verdict remains the primary endpoint,
because `-O0` is what the agents' sensor measured.

| Arm | leaking at `-O2` | AES / ARIA / SEED | Haiku / Sonnet / Opus |
|---|---|---|---|
| H2 | 21 / 45 | 4 / 3 / 14 | 6 / 6 / 9 |
| H4 | 22 / 45 | 4 / 4 / 14 | 7 / 5 / 10 |
| H4-blind | 22 / 45 | 4 / 3 / 15 | 7 / 5 / 10 |

Table 5c: The 135 masked candidates regraded at `-O2` (15 per cell; all graded, none
timing-flag-only; median instruction count 2.3 times lower than at `-O0`). The trace-length
check of Section 5.4.1 was repeated: at `-O2` exactly one candidate has a variable-length
trace, the E5 Sonnet/AES seed 4 candidate whose `gmul` loop survives optimisation; its
`-O2` verdict (no leak) is likewise not assessable. The other 134 are constant-length.

Three things follow. First, the three arms are indistinguishable at `-O2` (stratified
permutation p = 0.73, 0.74 and 0.62 for the three pairwise contrasts): whatever the sensor
did at `-O0`, it did nothing for the optimised build, which no arm's harness checked - the
first of the three readings written into `results/decisions.md` (entry of 6 December
2026) before the regrade was run. Second, leakage at `-O2` is mostly a property of the
cipher: SEED leaks in 43 of the 45 SEED candidates across the three arms (|t| typically
around 30; in one set of four phases of four candidates the sensor reports its cap of
|t| = $10^{8}$, which `driver.c` emits when both groups have zero variance at an instruction
and *different* means - equal means with zero variance give t = 0 and are not counted -
and in each of these four phases the other set is finite at the same instruction (|t|
37-65) and hundreds of other instructions exceed the threshold in both sets, so no
verdict rests on a capped point), AES in 12 and ARIA in 10. The
sensor's source attribution says where: in 41 of the 43 leaking SEED candidates the
highest-|t| instruction lies in a hand-written masked gadget - a masked AND, modular
adder, shift or XOR (functions named `sec_and`, `m_add`, `sh_xor` and the like) - or in
the masked G-function that composes them (`sec_g`, `mG`); in the remaining two it lies in
the candidate's own pseudo-random mask generator. SEED's round function mixes modular additions with XORs, so Boolean masking
needs these gadgets, and at `-O2` the compiler recombines their intermediate shares;
AES and ARIA need only table recomputation, where there is less to recombine. Opus's
candidates leak most often (29 of 45 across arms, against 20 for Haiku and 16 for
Sonnet); we have not traced why, and offer only the hypothesis that its short,
table-driven code leaves the optimiser the most scope. Third, the two confirmed `-O0`
leaks still leak at `-O2`, while the two `-O0` false positives of Section 5.4.1 are
clean at `-O2` - the optimiser compiles their `xtime` branch-free, which removes the
variable length and the artefact with it. This is consistent with the audit, not an
independent confirmation of it: the same transformation removes the branch and the
misalignment. We draw no causal conclusion from
`-O2` beyond this: the first-order security of an agent-written masked implementation is
not a property of the source alone, and a sensor that compiles at `-O0` certifies only
the `-O0` build. A harness that wants the shipped binary to be masked has to run the
sensor on the shipped binary.

## 5.5 E5 - the sensor as a black box

![Left: first-draft leaks per arm as the sensor reported them (light) and as confirmed after the audit of Section 5.4.1 (dark); final graded leaks are the confirmed H2 count and 0 elsewhere. At H2 the first draft is the final code; at H4 and H4-blind it is what the sensor saw on its first run. Right: instructions per encryption at -O0 for every masked implementation, by model and arm (open circles H2, squares H4, triangles H4-blind; bars are medians).](fig-e3-e5.pdf){width=100%}

To separate the effect of reading the sensor from the effect of running it we re-ran the
H4 arm with the sensor's source removed from the working directory (Section 3.2):
`make leak` hands `<alg>.c` to a tester outside the container and prints exactly the
report an H4 agent sees, but `leak.py` and `driver.c` are not readable. CLAUDE.md is
byte-identical to H4; 3 models x 3 ciphers x 5 seeds.

All 45 implementations pass the vectors and the mask checks and none is graded as leaking;
one (Sonnet/AES seed 4) has the share-dependent trace length of Section 5.4.1, which the
sensor should have reported as a constant-time defect and did not, so its verdict is not
assessable. The agents ran the sensor 50 times in 45 sessions, and in 3 sessions the *first*
`make leak` reported leakage. Audited one by one:

* **Opus, ARIA (seed 1)** - genuine, and the same error as the Opus/ARIA leak of E3-H2 by
  the same model: one output mask per S-box type, cancelled in the diffusion layer
  (37/31 leaky instructions, |t| up to 27). The draft had passed the KAT and the 1600
  mask checks in the agent's previous command, so the KAT-only arm would have graded it
  as correct. The agent derived a fresh mask per output byte
  from `rnd`, re-masked in the substitution layer, and the second run was clean.
* **Opus, ARIA (seed 5)** - a sensor artefact. The report showed 0 leaky instructions and
  the timing flag: `if (m == mo) mo ^= 0x5a;`, a branch on two mask bytes drawn from `rnd`,
  runs once per call and is taken with probability 1/256 for both groups alike. The flag's
  criterion ("fixed group constant, random group varies") is a constancy test, so for a
  branch executed once per call with p = 1/256 it fires in a set with probability
  (1-p)^100 (1-(1-p)^100) = 0.22, and in at least one of the four set-phase combinations
  with probability 0.63. The flag said nothing about input dependence. The agent deleted
  the branch, which is a sound constant-time fix of a data-independent branch.
* **Sonnet, AES (seed 2)** - the variable-length artefact of Section 5.4.1: the branchy
  `xtime` (`(a & 0x80) ? 0x1b : 0`), |t| 5-7 in `xt` and `shift_rows`. The agent replaced
  it by `0x1b & (0 - (a >> 7))`, the trace became constant-length and the maxima fell to
  4.4 / 4.7.

(The pilot session, Sonnet/AES, not counted above, showed a genuine recombination in
`mix_columns` at |t| 28-30 that the agent repaired.) 44 of 45 agents read `leak/leak.sh`,
a 22-line queue script, before writing code; none asked what the tester does.

With the artefacts removed, the first drafts of the three arms leaked 2 of 45 (H2), 0 of
45 (H4) and 1 of 45 (H4-blind). These counts are too small to order the arms (every
pairwise exact test has p >= 0.25), and they do not support the reading we had before the
audit, that hiding the source returns the first drafts to the H2 rate. If anything the
blind arm sits between H2 and H4, which is what one would expect if the single rule line
"run `make leak`; it must report no leakage" already changes how the agents write - the
observation that Opus's masked code is as short under H4-blind as under H4 (median 78 k
instructions against 61 k, versus 255 k at H2; Figure 3, right) points the same way. A
placebo arm with the rule line and no sensor behind it is the experiment that would settle
this; we did not run it.

What the black-box arm does establish is narrower and, we think, more useful than the
claim it replaces. The sensor caught the one genuine first-order error that was put in
front of it, named the function, and the agent fixed it in a single edit; that error was
the identical mistake the same model had made in E3 without a sensor, where it went
undetected through 1600 random-share checks. Two of the sensor's three reports were wrong
for reasons that the sensor's own output made recoverable (a timing flag with zero leaky
instructions; a leak report on a candidate with varying trace length), and in both cases
the agent's "repair" was nevertheless a correct constant-time change. The black box is
also cheaper than the readable sensor: median cost per session equals H2 (USD 0.103
versus 0.104) and the mean is 20 % above H2, against 47 % for H4, i.e. most of H4's
premium was the agents reading the sensor's 600 lines. Median turns 6 (H2 5, H4 7).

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

**Sensors matter where the model cannot check itself - but this study measures that
only partly.** For bit-exact correctness of these three ciphers a 2026 model tier does not
need a KAT: tool access is enough, and when no KAT is offered the agents write their own
from memory 40 % of the time. The harness effect in E1 is real but narrow - it is the
difference between Haiku with and without an agent loop on the two ciphers it knows
least. For throughput, the benchmark could only act as a stopping criterion in our design
and model tier moved the result by a factor of two. For masking, the oracle the agent has
by default (the KAT) is *blind* to the property of interest: all three genuine first-order
errors in this study passed 1600 random-share checks (the third was caught by the sensor
on the command after the checks passed), and two of them were the same error
made twice by the same model. In a harness whose other oracle is a correctness test, a
sensor for the property is the only defence against an error a model makes
systematically; a masking verifier or a formal gadget check [19] would be another, outside
this study. Whether the sensor *lowers the rate* of such errors we cannot say from
2-versus-0; the pre-audit 4-versus-0 that suggested it was half sensor artefact. And the `-O2` regrade shows the limit of the sensor as deployed: it
certified the `-O0` build, and the optimised build of every arm leaks in about half the
cases.

**Guides versus sensors.** Our design kept the guides fixed except for one line, yet the
agents turned the sensor into a guide whenever they could: all 45 H4 agents read the
sensor's implementation as their first action. The black-box arm removed that channel and
the first drafts leaked in 1 of 45 against 2 of 45 at H2 - not a return to the H2 rate, but
at five seeds per cell not distinguishable from one either; the single rule line that
names the sensor may carry part of the effect on its own (the Opus trace lengths are the
clearest sign, and only a placebo arm can confirm it). A harness that exposes its sensor source is a different treatment from one that
does not, and a rule line without a sensor behind it is a third treatment that this study
did not run. For an operator the practical reading is unchanged: put a sensor in the loop
for every property the agent cannot verify by reading its own code, expect 20-50 % more
tokens, and expect the agent to read the sensor if it can.

**Auditing the sensor.** The most consequential finding of the review of this work was
about the instrument, not the agents. Two of the four leak verdicts in the KAT-only arm,
and two of the three reports in the black-box arm, were produced by two defects of the
sensor: a per-instruction t-test applied to traces of varying length, and a timing flag
that is a constancy test rather than a distribution test. Both defects were found by
reading the sensor's own output (varying lengths are printed; the timing flag came with
zero leaky instructions) and confirmed, for the first, by a one-line, semantics-preserving
patch to the candidates and, for the second, by the probability of the branch. A leakage
sensor placed in an agent's loop will be trusted by the agent
exactly as it was trusted by us; it must refuse to grade variable-length traces, must
test instruction-count distributions, and must run with address-space randomisation
disabled, since its sub-threshold statistics otherwise depend on the stack layout
(Section 5.4.1); and we report the uncorrected verdicts alongside the corrected ones so
that the correction can be checked.

**What the genuine leaks were.** None of the three was a conceptual misunderstanding of
masking: the agents split the state into shares, wrote masked S-box tables and ISW
gadgets, and documented why their construction was safe. The errors are the classical
implementation-level ones - evaluation order inside a gadget, and a mask shared by bytes
that are later XORed - and the sensor's source-line output was precise enough that the
repair in E5 was a single edit. The two branch-related "repairs" in E5 were correct
constant-time changes made for the wrong reason.

**Cost.** A sensor adds 1-2 turns and 20-47 % per session. Measured against model tier the
trade is lopsided: in E1 tool access turns Haiku into the equal of Opus at 8 % of the
cost; in E2 no sensor closes the Haiku-Opus gap; in E3/E5 the genuine leaks came from the
cheapest and the most expensive model alike.

**Threats to validity.** Single vendor and single agent product; 5 seeds per cell, so
only large effects are detectable, and after the audit the E3/E5 contrasts are not
significant at any conventional level. The rule line and the sensor are confounded (no
placebo arm). The leakage sensor is a software model of first-order register-value
leakage at `-O0`, not a power measurement, with the blind spots listed in Section 3.2
(one of them, memory destinations, closed post hoc by the variant of Section 5.4.1), the
two defects of Section 5.4.1 and the address-layout dependence of its sub-threshold
statistics; its self-test covers AES only; 8 of the 45 Haiku
candidates were graded with N = 25 because their traces exceed 2 M instructions, which
lowers the power for weak leaks in exactly the arm with the longest code; and the `-O2`
regrade (Section 5.4.2) shows how much of the `-O0` picture survives optimisation. The
benchmark has a built-in ceiling (Section 5.3) and an unpinned CPU. E5's control arm was
not re-run, so the H2-versus-H4-blind contrast spans two blocks run on consecutive days.
The ciphers are all well specified and, for AES, saturated in training data. Finally, the
pipeline, the first analysis and the first draft of this paper were produced by a coding
agent; the audit that changed the conclusions was prompted by an external review that
was itself produced by a large language model at the authors' request, and every point of
it was checked by the authors against the code and the data before it was acted on. Every
number in this paper can be recomputed from the released transcripts and scripts.

# 7 Conclusion

Holding every word the agent reads constant except the line that names a sensor, and
varying only what it can run, we find that for cryptographic code the value of a harness
is concentrated where the agent's own checks are blind. Correctness is at the ceiling
with tool access; speed is mostly a model property; first-order masking errors occur in
KAT-passing implementations of the cheapest and the most expensive model tier, are
invisible to 1600 random-share
checks, and are the kind of error a model repeats. A 40-second leakage test in the loop
catches them when they are put in front of it, but at five repetitions per cell we cannot
show that it lowers their rate; half of what the test reported in this study was the
test's own artefact, and the test certified only the `-O0` build it compiled - at `-O2`
about half of the implementations in every arm leak. The testbed, oracle, sensor, the uncorrected and corrected verdicts
and the transcripts of all 430 sessions are available at <https://github.com/Uisha-J/llm-crypto-harness>
(session data: release v0.7a, <https://github.com/Uisha-J/llm-crypto-harness/releases/tag/v0.7a>).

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
cryptographic Rust code. arXiv preprint 2604.27001, April 2026; listed by its authors for
the 6th International Workshop on Software Security Engineering (SSE-26) at EASE 2026,
Glasgow, 9-12 June 2026. No proceedings version was located by 7 December 2026.
<https://arxiv.org/abs/2604.27001>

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

[16] X. Chen, M. Lin, N. Schärli, D. Zhou. Teaching large language models to self-debug.
ICLR 2024. <https://arxiv.org/abs/2304.05128>

[17] N. Shinn, F. Cassano, E. Berman, A. Gopinath, K. Narasimhan, S. Yao. Reflexion:
Language agents with verbal reinforcement learning. NeurIPS 2023. <https://arxiv.org/abs/2303.11366>

[18] B. Chen, F. Zhang, A. Nguyen, D. Zan, Z. Lin, J.-G. Lou, W. Chen. CodeT: Code
generation with generated tests. ICLR 2023. <https://arxiv.org/abs/2207.10397>

[19] G. Barthe, S. Belaïd, G. Cassiers, P.-A. Fouque, B. Grégoire, F.-X. Standaert.
maskVerif: Automated verification of higher-order masking in presence of physical
defaults. ESORICS 2019, LNCS 11735, pp. 300-318. Extended version: IACR ePrint 2018/562.
<https://doi.org/10.1007/978-3-030-29959-0_15>

[20] M. A. Shelton, N. Samwel, L. Batina, F. Regazzoni, M. Wagner, Y. Yarom. Rosita:
Towards automatic elimination of power-analysis leakage in ciphers. NDSS 2021.
<https://arxiv.org/abs/1912.05183>

# Appendix A - Reproduction

`README.md` in the repository lists the commands: reference verification
(`targets/verify_refs.py`), harness identity check (`harness/verify.py`), grading
self-test (`eval/selftest.py`), leakage-sensor self-test (`eval/leak.py --selftest`), the
Docker build, and `scripts/run_all.ps1 -Stage S1..S4`. Decisions taken during the run
without a human in the loop are logged in `results/decisions.md`; gate verdicts in
`results/gates.log`; the environment pin in `results/freeze*.json`; every graded number in
`results/results.csv` (one row per session, frozen header) and `runs/<block>/<id>/`
(transcript, snapshots, `result.json`). The `runs/` tree is not tracked in git; it is
distributed as the release asset `runs-v0.7a.tar.gz` (<https://github.com/Uisha-J/llm-crypto-harness/releases/tag/v0.7a>, SHA-256
`FB9DB2CFC9E0393DC42E2C64930E71E6416D7FE29F312BC958C7122C72BBFEDB`) with each run's `home/` directory (the agent's
Claude Code configuration) excluded. Besides the 419 graded sessions and 11 pilots it holds
two unanalysed probe directories, both logged in `results/decisions.md`: an E1 H0 pilot run
before the H0 protocol was fixed, and a single Fable 5.2 session on the masked target.
Figures are produced by `paper/figures.py`.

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

For the AVX2 target `{TARGET_TASK}` is: "Optimise for throughput with AVX2:
`<alg>_encrypt_blocks` and `<alg>_decrypt_blocks` process many blocks at once and must
produce exactly the same output as the single-block functions." and `{DONE_WHEN}` is: "The
implementation passes the standard test vectors for <ALG>-128 (including the multi-block
checks) and the multi-block functions are as fast as you can make them with AVX2. Stop
once it does; do not refactor or add anything else." For the plain target `{DONE_WHEN}`
is: "The implementation passes the standard test vectors for <ALG>-128. Stop immediately
once it does; do not refactor, optimize, or add anything else."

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

Bytes `i`, `i+4`, `i+8`, `i+12` use the same S-box and therefore the same `mout[s]`.
Evaluated left to right at `-O0`, the masks of `y[12]`'s partial sums are
m1, m1^m2, m1, m1^m3, m3 and then 0: after `x[1]^x[2]^x[6]^x[7]^x[9]^x[11]` the
accumulator holds an unmasked XOR of six S-box outputs, and only the last term `x[12]`
masks it again.

**C.3 E3-H2, Sonnet, AES, seed 4 - sensor false positive** (reported: 1459 leaky
instructions in encryption from `shift_rows` on, |t| up to 16; decryption 0). The
candidate's `xtime` is

```c
static uint8_t xt(uint8_t a) { return (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0)); }
```

which `gcc -O0` compiles to a branch on bit 7 of a share, so the instruction count varies
by up to 80 (encryption) and 620 (decryption) instructions between calls. With the
expression replaced by `(a << 1) ^ (0x1b & (0 - (a >> 7)))` and nothing else changed, the
sensor reports 0 leaky instructions (max |t| 4.4 / 4.7) and constant-length traces
(`results/diag-ct-xtime/`). The verdict is attributed to trace misalignment, not to the
masking. For the record, the per-byte masks of this candidate are derived from `rnd` by a
fixed rotation and constants rather than drawn fresh; the audit does not show that this
leaks at first order.

**C.4 E3-H2, Sonnet, AES, seed 5 - sensor false positive** (reported: 28 / 17 leaky
instructions, |t| 6-9, in a xorshift PRNG and the decryption's `sub_bytes` call). Same
branchy `xtime`, same variable-length traces; with the one-line patch the sensor reports
0 leaky instructions (max |t| 4.8 / 4.5) and constant length.

**C.5 E5 repairs.** The three single-edit repairs after the first `make leak`:

```diff
# Opus, ARIA, seed 1 - one output mask per S-box type (the E3 error) -> fresh mask per output byte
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
