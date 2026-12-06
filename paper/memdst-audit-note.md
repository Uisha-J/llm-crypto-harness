# Memory-destination sensor variant: what Section 5.4.1 should say (note, 2026-12-07)

Post-hoc check requested by review round 3. Not a change to the paper; the main session
decides the text. Rules fixed before the numbers were read: `results/decisions.md`,
entry "2026-12-07 - Memory-destination sensor variant". Data: `results/memdst-regrade/`
(135 JSON + `summary.csv` + `per_arm.csv`), log `results/memdst-regrade.log`, code
`targets/common/leak-memdst/` (the frozen sensor in `targets/common/leak/` is untouched),
runner `scripts/memdst_regrade.py`.

## What was built

A copy of the frozen sensor with one addition: after every ALU instruction whose
destination is a memory operand (`xor/and/or/add/sub/not/neg/shl/shr/sal/sar/rol/ror/inc/dec`
with a `(...)` destination), the instrumenter reads the stored value back (rax parked in a
global, `mov` only, no flag or stack change) and passes it to the same hook, tagged "mem",
so it enters the Welch t-test exactly like a register write. Everything else is the frozen
pipeline: same gcc line in the pinned image (gcc 12.2.0), 2 sets x (N fixed + N random),
seed 1, |t| > 4.5 in both sets with the same sign, timing flag. N is chosen from the
register-write hook count, so every candidate runs with the frozen N and the register-write
t-values are bit-identical. MAXSTEPS 30M -> 60M (never reached; longest trace 23.8M steps).

Positive control (`targets/common/leak-memdst/selftest_memdst.c`): a fake "masked AES" that
recombines the shares in a stack variable (`t ^= share1` -> `xorl %eax, -8(%rbp)`), re-masks
it in place and only then loads it. Frozen sensor: NO LEAKAGE (max |t| 2.8). Variant:
LEAKAGE at memory destinations only, |t| up to 23.9 / 23.4, 11 of 16 bytes in each phase
(`results/memdst-regrade/selftest-memdst-recombine.{frozen,variant}.json`).

## Result on the 135 masked candidates

| Arm | candidates | register-write verdict = frozen | frozen leaks | candidates with a memory-destination leak point | of which frozen-clean (newly leaking) | largest 2-set score at a memory destination (constant-length candidates) | largest single-set abs t at a memory destination | median share of hook steps that are memory read-backs |
|---|---|---|---|---|---|---|---|---|
| H2 | 45 | 43 (the 2 exceptions are the variable-length Sonnet/AES s4, s5) | 4 (2 confirmed) | 1 (Sonnet/AES s4, variable-length, already counted as leaking) | 0 | 3.72 (Haiku/SEED s1) | 21.5 (Sonnet/AES s4, variable-length) | 6.2 % |
| H4 | 45 | 45 | 0 | 0 | 0 | 3.62 (Haiku/ARIA s2) | 7.2 (Sonnet/SEED s5 dec, one set only; the same step has 3.1 / 4.0 at best) | 6.0 % |
| H4-blind | 45 | 45 | 0 | 0 | 0 | 3.39 (Sonnet/SEED s3, s5) | 6.2 (Haiku/SEED s2 enc, one set only) | 5.9 % |

The 2-set score of a point is min(|t_set1|, |t_set2|) when the two sets agree in sign, else
0; the frozen criterion is score > 4.5. It is reported per candidate as `max_score_mem` in
`summary.csv` and the ten best memory points per phase are in each JSON (`top_mem`, with
source lines).

- All 135 ran (status ok, none too long); container time 1169 s (1.2-52 s per candidate).
- The frozen verdicts are reproduced as the register-write subset in 133/135: identical
  leaky-point counts, N and timing flags, including the two confirmed H2 leaks (Haiku/SEED s4
  622/470 points, Opus/ARIA s5 37/31). The two exceptions are the two variable-length H2
  candidates: inserting hooks inside an input-dependent loop changes how the misaligned
  traces line up, so their register-write counts change (3397/0 vs 1459/0; 0/9 vs 28/17).
  This is the aligned-trace assumption failing again, and rule 3 keeps them "not assessable".
- No H4 or H4-blind candidate leaks through the blind spot: in the 90 candidates no
  memory-destination point reaches |t| > 4.5 in both sets with the same sign; the best 2-set
  score is 3.62 (H4) and 3.39 (H4-blind), against 3.72 for the constant-length H2
  candidates. The only memory-destination leak points anywhere are 22 in the encryption of
  H2 Sonnet/AES s4, the variable-length candidate already counted as leaking (and shown in
  5.4.1 to be a trace-alignment artefact).
- Reproducibility remark. The whole set was run twice (the second run added the score
  field). Leaky-point counts, N, steps and timing flags were identical in all 135; the
  sub-threshold max |t| differed between the two runs in 8 constant-length candidates (by at
  most 0.6, all values below 4.8). The frozen sensor has the same property: three frozen
  runs of E3-H2 Opus/AES s3 gave set-2 max |t| 3.31 / 3.61 / 3.31 in encryption, so one
  register write in these candidates observes something that is not a function of the
  inputs (most likely uninitialised stack content). It does not touch any verdict, but the
  paper's claim should be "verdicts are reproducible", not "t-values are bit-identical".
- Dynamically, about 6 % of all hook steps are memory read-backs in every arm (medians 6.2 /
  6.0 / 5.9 %, Mann-Whitney p > 0.5 for every pair): the memory-destination instructions are
  mostly loop counters (`addl $1, -4(%rbp)`), which is also why their t is 0 in many
  candidates (constant across traces).

## A correction the check turned up: Table 5b over-counts "memory-destination ALU ops"

The static audit's regex (`scripts/static_blindspots.py`, `MEMDST_RE`) also matches ALU
instructions whose memory operand is the SOURCE and whose destination is a register
(`xorb -9(%rbp), %al`, `subl -8(%rbp), %eax`), which the frozen sensor does see. The
instrumenter's strict count (last operand is memory; `hooks_mem` in `summary.csv`) is lower
for all 135 candidates:

| | H2 | H4 | H4-blind |
|---|---|---|---|
| Table 5b now (regex): median per candidate | 24 | 29 | 27 |
| strict memory-destination count: median | 17 | 20 | 18 |
| strict, per model Haiku / Sonnet / Opus | 19 / 16 / 20 | 19 / 19 / 22 | 21 / 17 / 18 |
| strict share of static instructions, median | 1.7 % | 2.1 % | 2.0 % |
| Mann-Whitney vs H2 (strict count) | - | p = 0.028 | p = 0.10 |
| Mann-Whitney vs H2 (strict share) | - | p = 0.038 | p = 0.16 |
| H4 vs H4-blind (strict) | | p = 0.59 | |

So "slightly more frequent in the two sensor arms (p = 0.01 and 0.04)" becomes "slightly
more frequent at H4 (p = 0.03); H4-blind is not distinguishable from H2 (p = 0.10)". The
dynamic share shows no difference at all. Table 5b's column and its caption should either
be recomputed with the strict definition (numbers above; the per-candidate values are
`hooks_mem` in `results/memdst-regrade/summary.csv`) or relabelled "ALU ops with a memory
operand". The fix to `static_blindspots.py` (require the memory operand to be the last one)
is a one-line change the main session may apply; this note does not touch the script.

## Suggested replacement for the 5.4.1 sentences

Current (v0.6d): "A recombination compiled as a read-modify-write to the stack would be
invisible to the sensor. We found none in the leak sites we inspected, but those sites are
H2's; the candidates in question are the H4 and H4-blind ones the sensor passed, and for
them the `-O2` regrade of Section 5.4.2, where the sensor sees a different instruction
stream, is the only indirect check we have (it does not separate the arms). A sensor that
also hooks memory destinations is the proper test and we did not build it."

Proposed: "A recombination compiled as a read-modify-write to the stack would be
invisible to the sensor. We therefore built, post hoc, a variant of the sensor that reads
every memory-destination result back and feeds it to the same t-test (a positive control
that recombines the shares only in a stack variable passes the frozen sensor and fails the
variant with |t| = 23), and re-graded all 135 candidates with it in the same container.
The register-write subset reproduces the frozen verdicts (133/135; the two exceptions are
the variable-length H2 candidates, whose traces cannot be aligned), and no H4 or H4-blind
candidate leaks through the blind spot: in 90 candidates no memory-destination point
reaches |t| > 4.5 in both sets with the same sign, the largest two-set score being 3.6
(H4) and 3.4 (H4-blind) against 3.7 for the constant-length H2 candidates.
About 6 % of the hook steps in every arm are memory-destination results, mostly loop
counters. The static over-representation of such instructions in the sensor arms is
therefore not a hidden recombination; it is also smaller than Table 5b reports, because
the audit's pattern counted memory-source operands as well (strict medians 17, 20 and 18;
Mann-Whitney H2 vs H4 p = 0.03, H2 vs H4-blind p = 0.10)."

Also to update if the main session agrees: the sentence in 5.4.1 that introduces the
qualification ("per-arm medians of 24, 29 and 27 ... Mann-Whitney p = 0.01 and 0.04"),
Table 5b's column, and the "future work" phrasing in Section 7 if it repeats "not built".
Section 2 / scope ("does not see ... memory-destination operations") stays true of the
frozen sensor and should keep saying so, with a pointer to this post-hoc check.
