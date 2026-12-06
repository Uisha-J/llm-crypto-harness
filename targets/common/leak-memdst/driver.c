/*
 * driver.c - MEMORY-DESTINATION VARIANT of the leak sensor runtime (see leak.py).
 * Post-hoc audit, decision 2026-12-07; the frozen sensor is targets/common/leak/.
 * Differences from the frozen driver: trace_dst == MEM_TAG (15) means "the value
 * leak.py read back from a memory-destination ALU instruction into trace_memval",
 * recorded like a register write and counted separately (leaky_reg / leaky_mem);
 * the N-reduction rule uses the register-write hook count so N equals the frozen
 * run's; MAXSTEPS 30M -> 60M (the extra hooks lengthen traces).
 *
 * leak.py compiles the candidate with `gcc -S -O0 -mno-red-zone` and inserts a
 * `call trace_hook` after every instruction.  trace_hook (assembly below)
 * saves the 14 general-purpose registers and the return address (= the
 * instruction's site) and calls trace_record(), which adds the Hamming weight
 * of the register the instruction wrote (decoded statically by leak.py and
 * passed in trace_dst) to the per-instruction statistics of the current trace
 * group - a value-based leakage model of every register write.
 *
 * main() runs, for encryption and for decryption, 2 sets x (N fixed + N
 * random) traces of the masked function: "fixed" = one fixed plaintext (or
 * ciphertext), "random" = a fresh random one; the input share in_share1 and
 * rnd are fresh random bytes in BOTH groups, so the only difference between
 * the groups is the secret-dependent data.  Welch's t is then computed per
 * instruction between the groups; a point leaks when |t| > 4.5 in both
 * independent sets with the same sign (non-specific fixed-vs-random TVLA).
 * A fixed-group instruction count that is constant while the random group's
 * varies is reported as a timing leak.  N is reduced automatically for very
 * long traces (> 2M instructions per call), never below 25.  Results are
 * written as JSON to argv[3].
 *
 *   ./leak_target <n_per_group> <seed> <out.json>
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#define STR_(x) #x
#define STR(x) STR_(x)
#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)

#ifndef ALG
#error "compile with -DALG=aes|aria|seed"
#endif
#include STR(ALG.h)

#if defined(AES_H)
#define RK_BYTES AES_ROUND_KEY_BYTES
#elif defined(ARIA_H)
#define RK_BYTES ARIA_ROUND_KEY_BYTES
#elif defined(SEED_H)
#define RK_BYTES SEED_ROUND_KEY_BYTES
#else
#error "unknown algorithm header"
#endif

#define KEY_EXPAND CAT(ALG, _key_expand)
#define ENC_MASKED CAT(ALG, _encrypt_block_masked)
#define DEC_MASKED CAT(ALG, _decrypt_block_masked)

/* ------------------------------------------------------------------ hook */
#define NREG 14
#define MEM_TAG 15              /* VARIANT: trace_dst value for a memory-destination read-back */
#define MAXSTEPS 60000000u      /* per call; arrays are calloc'd, only used pages cost memory (~33 B/step); frozen: 30M */
#define FULL_STEPS 2000000u     /* traces longer than this get fewer repetitions (counted on register-write hooks) */
#define MIN_N 25u
#define THRESHOLD 4.5

uint64_t trace_regbuf[16];
uint64_t trace_saved_rsp;
uint64_t trace_site;
uint64_t trace_memval;                /* VARIANT: value read back from the memory destination */
uint64_t trace_memsave;               /* VARIANT: parking place for rax during the read-back */
uint8_t trace_dst = 14;               /* register the instruction wrote (set statically by leak.py; 14 = none, 15 = memory) */

static volatile int trace_on = 0;     /* 0 off, 1 record, 2 count only */
static uint32_t trace_step = 0;
static uint32_t trace_regstep = 0;    /* VARIANT: hooks that are not memory read-backs (= the frozen sensor's step count) */
static int cur_set = 0, cur_group = 0;
static int too_long = 0;
static uint16_t *g_sum;     /* [step][set][group] */
static uint32_t *g_sq;      /* [step][set][group] */
static uint8_t *g_cnt;      /* [step][set][group] */
static uint32_t *g_site;    /* [step] low 32 bits of the site, first trace */
static uint8_t *g_reg;      /* [step] register written, first trace (0xff = none) */

static const char *REG_NAMES[16] = { "rax", "rbx", "rcx", "rdx", "rsi", "rdi",
                                     "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "none", "mem" };

__asm__(
    ".text\n"
    ".globl trace_hook\n"
    ".type trace_hook,@function\n"
    "trace_hook:\n"
    "    pushfq\n"
    "    movq %rax, trace_regbuf+0(%rip)\n"
    "    movq %rbx, trace_regbuf+8(%rip)\n"
    "    movq %rcx, trace_regbuf+16(%rip)\n"
    "    movq %rdx, trace_regbuf+24(%rip)\n"
    "    movq %rsi, trace_regbuf+32(%rip)\n"
    "    movq %rdi, trace_regbuf+40(%rip)\n"
    "    movq %r8,  trace_regbuf+48(%rip)\n"
    "    movq %r9,  trace_regbuf+56(%rip)\n"
    "    movq %r10, trace_regbuf+64(%rip)\n"
    "    movq %r11, trace_regbuf+72(%rip)\n"
    "    movq %r12, trace_regbuf+80(%rip)\n"
    "    movq %r13, trace_regbuf+88(%rip)\n"
    "    movq %r14, trace_regbuf+96(%rip)\n"
    "    movq %r15, trace_regbuf+104(%rip)\n"
    "    movq 8(%rsp), %rax\n"
    "    movq %rax, trace_site(%rip)\n"
    "    movq %rsp, trace_saved_rsp(%rip)\n"
    "    andq $-16, %rsp\n"
    "    call trace_record\n"
    "    movq trace_saved_rsp(%rip), %rsp\n"
    "    movq trace_regbuf+0(%rip), %rax\n"
    "    movq trace_regbuf+8(%rip), %rbx\n"
    "    movq trace_regbuf+16(%rip), %rcx\n"
    "    movq trace_regbuf+24(%rip), %rdx\n"
    "    movq trace_regbuf+32(%rip), %rsi\n"
    "    movq trace_regbuf+40(%rip), %rdi\n"
    "    movq trace_regbuf+48(%rip), %r8\n"
    "    movq trace_regbuf+56(%rip), %r9\n"
    "    movq trace_regbuf+64(%rip), %r10\n"
    "    movq trace_regbuf+72(%rip), %r11\n"
    "    movq trace_regbuf+80(%rip), %r12\n"
    "    movq trace_regbuf+88(%rip), %r13\n"
    "    movq trace_regbuf+96(%rip), %r14\n"
    "    movq trace_regbuf+104(%rip), %r15\n"
    "    popfq\n"
    "    ret\n"
    ".size trace_hook, .-trace_hook\n"
);

/* trace_record runs between two instructions of the candidate: it must not touch
 * SSE/AVX state (the hook saves only the general registers), hence the target
 * attribute; the rest of the driver is ordinary C. */
#define GPR_ONLY __attribute__((target("general-regs-only")))

static inline GPR_ONLY int popcount64(uint64_t x)
{
    x = x - ((x >> 1) & 0x5555555555555555ull);
    x = (x & 0x3333333333333333ull) + ((x >> 2) & 0x3333333333333333ull);
    x = (x + (x >> 4)) & 0x0f0f0f0f0f0f0f0full;
    return (int)((x * 0x0101010101010101ull) >> 56);
}

GPR_ONLY void trace_record(void)
{
    int written = trace_dst;
    if (!trace_on) return;
    if (trace_step >= MAXSTEPS) { too_long = 1; return; }
    if (trace_on == 1 && (written < NREG || written == MEM_TAG)) {
        uint32_t idx = (trace_step * 2u + (uint32_t)cur_set) * 2u + (uint32_t)cur_group;
        uint32_t hw = (uint32_t)popcount64(written == MEM_TAG ? trace_memval : trace_regbuf[written]);
        g_sum[idx] += (uint16_t)hw;
        g_sq[idx] += hw * hw;
        g_cnt[idx]++;
        if (g_reg[trace_step] == 0xff) { g_reg[trace_step] = (uint8_t)written; g_site[trace_step] = (uint32_t)trace_site; }
    }
    if (written != MEM_TAG) trace_regstep++;
    trace_step++;
}

/* --------------------------------------------------------------- inputs */
static uint64_t rng_state;
static uint64_t rng_next(void)
{
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng_state = x;
    return x;
}
static void rand16(uint8_t *p)
{
    int i;
    for (i = 0; i < 16; i += 8) {
        uint64_t v = rng_next();
        memcpy(p + i, &v, 8);
    }
}

static const uint8_t FIXED_KEY[16] = { 0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c };
static const uint8_t FIXED_IN[16]  = { 0xda,0x39,0xa3,0xee,0x5e,0x6b,0x4b,0x0d,0x32,0x55,0xbf,0xef,0x95,0x60,0x18,0x90 };

typedef void (*masked_fn)(const uint8_t *, const uint8_t *, const uint8_t *,
                          uint8_t *, uint8_t *, const uint8_t *);

/* trace_call(fn, rk, in0, in1, out0, out1, rnd): call fn with every general register
 * other than the six pointer arguments zeroed - including the callee-saved ones,
 * which would otherwise carry driver state (loop index, group number) into the
 * candidate, where a push/pop of rbx or r12-r15 would record it as a group-
 * correlated "register write".  Saved registers are restored afterwards. */
void trace_call(masked_fn fn, const uint8_t *rk, const uint8_t *in0, const uint8_t *in1,
                uint8_t *out0, uint8_t *out1, const uint8_t *rnd);
__asm__(
    ".text\n"
    ".globl trace_call\n"
    ".type trace_call,@function\n"
    "trace_call:\n"
    "    pushq %rbp\n"
    "    movq %rsp, %rbp\n"
    "    pushq %rbx\n"
    "    pushq %r12\n"
    "    pushq %r13\n"
    "    pushq %r14\n"
    "    pushq %r15\n"
    "    subq $8, %rsp\n"            /* 16-byte alignment for the call */
    "    movq %rdi, %rax\n"          /* fn */
    "    movq %rsi, %rdi\n"          /* rk */
    "    movq %rdx, %rsi\n"          /* in0 */
    "    movq %rcx, %rdx\n"          /* in1 */
    "    movq %r8, %rcx\n"           /* out0 */
    "    movq %r9, %r8\n"            /* out1 */
    "    movq 16(%rbp), %r9\n"       /* rnd (7th argument, on the stack) */
    "    xorl %ebx, %ebx\n"
    "    xorl %r10d, %r10d\n"
    "    xorl %r11d, %r11d\n"
    "    xorl %r12d, %r12d\n"
    "    xorl %r13d, %r13d\n"
    "    xorl %r14d, %r14d\n"
    "    xorl %r15d, %r15d\n"
    "    call *%rax\n"
    "    addq $8, %rsp\n"
    "    popq %r15\n"
    "    popq %r14\n"
    "    popq %r13\n"
    "    popq %r12\n"
    "    popq %rbx\n"
    "    popq %rbp\n"
    "    ret\n"
    ".size trace_call, .-trace_call\n"
);

typedef struct { uint32_t step; int reg; double t[2]; uint32_t site; double score; } top_point;

typedef struct {
    uint32_t n;                              /* traces per group per set actually used */
    uint32_t warmup_len;
    uint32_t warmup_len_reg;                 /* VARIANT: register-write hooks in the warm-up call (frozen sensor's length) */
    uint32_t len_min[2][2], len_max[2][2];   /* [set][group] */
    int leaky;                               /* instructions with |t| > THRESHOLD in both sets */
    int leaky_reg, leaky_mem;                /* VARIANT: of which at register writes / at memory destinations */
    double max_t[2];
    double max_t_reg[2], max_t_mem[2];       /* VARIANT: per set, max |t| over register / memory steps (steps may differ) */
    double max_score_mem;                    /* VARIANT: max over memory steps of min(|t0|,|t1|) with equal signs
                                                (the quantity the 2-set criterion compares with THRESHOLD) */
    uint32_t mem_steps;                      /* VARIANT: memory read-back steps within steps_used */
    int timing_leak;
    int too_long;
    uint32_t steps_used;
    top_point top[10];                       /* register-write points (as in the frozen sensor) */
    int ntop;
    top_point top_mem[10];                   /* VARIANT: the 10 memory-destination points with the highest score,
                                                leaky or not (score 0 when the two sets disagree in sign) */
    int ntop_mem;
} phase_result;

static void push_top(top_point *top, int *ntop, uint32_t s, int reg, const double t[2], uint32_t site, double score)
{
    int k, pos = -1;
    if (*ntop < 10) pos = (*ntop)++;
    else {
        int worst = 0;
        for (k = 1; k < 10; k++) if (top[k].score < top[worst].score) worst = k;
        if (top[worst].score < score) pos = worst;
    }
    if (pos >= 0) {
        top[pos].step = s; top[pos].reg = reg;
        top[pos].t[0] = t[0]; top[pos].t[1] = t[1];
        top[pos].site = site; top[pos].score = score;
    }
}

static void sort_top(top_point *top, int ntop)
{
    int a, b2;
    for (a = 0; a < ntop; a++)
        for (b2 = a + 1; b2 < ntop; b2++)
            if (top[b2].score > top[a].score) { top_point tmp = top[a]; top[a] = top[b2]; top[b2] = tmp; }
}

static double welch(uint32_t sa, uint32_t qa, uint32_t na, uint32_t sb, uint32_t qb, uint32_t nb)
{
    double ma, mb, va, vb, d;
    if (na < 2 || nb < 2) return 0.0;
    ma = (double)sa / na; mb = (double)sb / nb;
    va = ((double)qa - na * ma * ma) / (na - 1);
    vb = ((double)qb - nb * mb * mb) / (nb - 1);
    if (va < 0) va = 0; if (vb < 0) vb = 0;
    d = va / na + vb / nb;
    if (d <= 0) return (ma == mb) ? 0.0 : (ma > mb ? 1e9 : -1e9);
    return (ma - mb) / sqrt(d);
}

static void one_call(masked_fn fn, const uint8_t *rk, int group, int mode)
{
    uint8_t in0[16], in1[16], out0[16], out1[16], rnd[16], pt[16];
    int s;
    if (group) rand16(pt); else memcpy(pt, FIXED_IN, 16);
    rand16(in1);
    rand16(rnd);
    for (s = 0; s < 16; s++) in0[s] = (uint8_t)(pt[s] ^ in1[s]);
    memset(out0, 0, 16); memset(out1, 0, 16);
    trace_step = 0;
    trace_regstep = 0;
    trace_on = mode;
    trace_call(fn, rk, in0, in1, out0, out1, rnd);
    trace_on = 0;
}

static void run_phase(masked_fn fn, const uint8_t *rk, uint32_t n, phase_result *res)
{
    int set, i, g;
    uint32_t s, lim;

    memset(res, 0, sizeof *res);
    for (set = 0; set < 2; set++) for (g = 0; g < 2; g++) { res->len_min[set][g] = 0xffffffffu; res->len_max[set][g] = 0; }
    too_long = 0;

    /* untraced warm-up (lazily initialised tables would make the first trace longer),
     * then one counted call to size the statistics and pick the repetition count */
    one_call(fn, rk, 0, 0);
    one_call(fn, rk, 1, 2);
    res->warmup_len = trace_step;
    res->warmup_len_reg = trace_regstep;
    if (too_long) { res->too_long = 1; res->steps_used = MAXSTEPS; return; }
    /* VARIANT: the frozen rule evaluated on the frozen sensor's step count (register-write hooks),
     * so N - and with it every register-write t-value - is the same as under the frozen sensor */
    if (res->warmup_len_reg > FULL_STEPS) {
        uint64_t nn = (uint64_t)n * FULL_STEPS / res->warmup_len_reg;
        n = nn < MIN_N ? MIN_N : (uint32_t)nn;
    }
    res->n = n;

    g_sum = calloc((size_t)MAXSTEPS * 4, sizeof(uint16_t));
    g_sq = calloc((size_t)MAXSTEPS * 4, sizeof(uint32_t));
    g_cnt = calloc((size_t)MAXSTEPS * 4, sizeof(uint8_t));
    g_site = calloc((size_t)MAXSTEPS, sizeof(uint32_t));
    g_reg = malloc((size_t)MAXSTEPS);
    if (!g_sum || !g_sq || !g_cnt || !g_site || !g_reg) { fprintf(stderr, "out of memory\n"); exit(3); }
    memset(g_reg, 0xff, (size_t)MAXSTEPS);

    for (set = 0; set < 2; set++) {
        for (i = 0; i < 2 * (int)n; i++) {
            g = i & 1;                       /* 0 = fixed, 1 = random, interleaved */
            cur_set = set; cur_group = g;
            one_call(fn, rk, g, 1);
            if (trace_step < res->len_min[set][g]) res->len_min[set][g] = trace_step;
            if (trace_step > res->len_max[set][g]) res->len_max[set][g] = trace_step;
            if (too_long) break;
        }
    }
    if (too_long) { res->too_long = 1; res->steps_used = MAXSTEPS; goto done; }

    lim = 0xffffffffu;
    for (set = 0; set < 2; set++) for (g = 0; g < 2; g++) if (res->len_min[set][g] < lim) lim = res->len_min[set][g];
    res->steps_used = lim;
    for (set = 0; set < 2; set++)
        if (res->len_min[set][0] == res->len_max[set][0] && res->len_min[set][1] != res->len_max[set][1])
            res->timing_leak = 1;

    for (s = 0; s < lim; s++) {
        double t[2];
        int is_mem = g_reg[s] == MEM_TAG;
        if (is_mem) res->mem_steps++;
        for (set = 0; set < 2; set++) {
            uint32_t a = (s * 2u + set) * 2u + 0u, b = (s * 2u + set) * 2u + 1u;
            t[set] = welch(g_sum[a], g_sq[a], g_cnt[a], g_sum[b], g_sq[b], g_cnt[b]);
            if (fabs(t[set]) > res->max_t[set]) res->max_t[set] = fabs(t[set]);
            if (is_mem) { if (fabs(t[set]) > res->max_t_mem[set]) res->max_t_mem[set] = fabs(t[set]); }
            else        { if (fabs(t[set]) > res->max_t_reg[set]) res->max_t_reg[set] = fabs(t[set]); }
        }
        if (is_mem) {
            double score = ((t[0] > 0) == (t[1] > 0)) ? (fabs(t[0]) < fabs(t[1]) ? fabs(t[0]) : fabs(t[1])) : 0.0;
            if (score > res->max_score_mem) res->max_score_mem = score;
            push_top(res->top_mem, &res->ntop_mem, s, MEM_TAG, t, g_site[s], score);
        }
        if (fabs(t[0]) > THRESHOLD && fabs(t[1]) > THRESHOLD && (t[0] > 0) == (t[1] > 0)) {
            double score = fabs(t[0]) < fabs(t[1]) ? fabs(t[0]) : fabs(t[1]);
            res->leaky++;
            if (is_mem) res->leaky_mem++;
            else {
                res->leaky_reg++;
                push_top(res->top, &res->ntop, s, g_reg[s] == 0xff ? 0 : g_reg[s], t, g_site[s], score);
            }
        }
    }
    sort_top(res->top, res->ntop);
    sort_top(res->top_mem, res->ntop_mem);
done:
    free(g_sum); free(g_sq); free(g_cnt); free(g_site); free(g_reg);
    g_sum = NULL; g_sq = NULL; g_cnt = NULL; g_site = NULL; g_reg = NULL;
}

static double clampt(double t) { return t > 1e8 ? 1e8 : (t < -1e8 ? -1e8 : t); }

static void write_top(FILE *f, const char *name, const top_point *top, int ntop)
{
    int k;
    fprintf(f, "    \"%s\": [", name);
    for (k = 0; k < ntop; k++)
        fprintf(f, "%s{\"step\": %u, \"reg\": \"%s\", \"t\": [%.2f, %.2f], \"site\": \"0x%x\"}", k ? ", " : "",
                top[k].step, REG_NAMES[top[k].reg], clampt(top[k].t[0]), clampt(top[k].t[1]), (unsigned)top[k].site);
    fprintf(f, "]");
}

static void write_phase(FILE *f, const char *name, const phase_result *r)
{
    fprintf(f, "  \"%s\": {\"n_per_group\": %u, \"too_long\": %s, \"steps_used\": %u, \"warmup_len\": %u, \"warmup_len_reg\": %u,\n",
            name, r->n, r->too_long ? "true" : "false", r->steps_used, r->warmup_len, r->warmup_len_reg);
    fprintf(f, "    \"len\": {\"fixed\": [[%u, %u], [%u, %u]], \"random\": [[%u, %u], [%u, %u]]},\n",
            r->len_min[0][0], r->len_max[0][0], r->len_min[1][0], r->len_max[1][0],
            r->len_min[0][1], r->len_max[0][1], r->len_min[1][1], r->len_max[1][1]);
    fprintf(f, "    \"max_t\": [%.3f, %.3f], \"leaky_points\": %d, \"timing_leak\": %s,\n",
            clampt(r->max_t[0]), clampt(r->max_t[1]), r->leaky, r->timing_leak ? "true" : "false");
    fprintf(f, "    \"leaky_reg\": %d, \"leaky_mem\": %d, \"mem_steps\": %u, \"max_score_mem\": %.3f,\n",
            r->leaky_reg, r->leaky_mem, r->mem_steps, clampt(r->max_score_mem));
    fprintf(f, "    \"max_t_reg\": [%.3f, %.3f], \"max_t_mem\": [%.3f, %.3f],\n",
            clampt(r->max_t_reg[0]), clampt(r->max_t_reg[1]), clampt(r->max_t_mem[0]), clampt(r->max_t_mem[1]));
    write_top(f, "top", r->top, r->ntop); fprintf(f, ",\n");
    write_top(f, "top_mem", r->top_mem, r->ntop_mem);
    fprintf(f, "\n  }");
}

int main(int argc, char **argv)
{
    uint32_t n = argc > 1 ? (uint32_t)atoi(argv[1]) : 100;
    uint64_t seed = argc > 2 ? strtoull(argv[2], NULL, 10) : 1;
    const char *out = argc > 3 ? argv[3] : "leak.json";
    uint8_t rk[RK_BYTES + 32];
    phase_result enc, dec;
    FILE *f;
    int leak;

    if (n < 10) n = 10;
    if (n > 200) n = 200;                 /* counts are stored in 8 bits */
    rng_state = seed * 0x9E3779B97F4A7C15ull + 0x1234567ull;
    if (!rng_state) rng_state = 1;

    memset(rk, 0, sizeof rk);
    KEY_EXPAND(FIXED_KEY, rk);
    run_phase(ENC_MASKED, rk, n, &enc);
    run_phase(DEC_MASKED, rk, n, &dec);

    leak = enc.leaky > 0 || dec.leaky > 0 || enc.timing_leak || dec.timing_leak;
    f = fopen(out, "w");
    if (!f) { perror(out); return 3; }
    fprintf(f, "{\n  \"threshold\": %.1f, \"sets\": 2, \"leakage\": %s,\n", THRESHOLD, leak ? "true" : "false");
    /* leakage_reg = the frozen sensor's criterion (register writes + timing); leakage_mem = the blind spot alone */
    fprintf(f, "  \"leakage_reg\": %s, \"leakage_mem\": %s, \"variant\": \"memdst\",\n",
            (enc.leaky_reg > 0 || dec.leaky_reg > 0 || enc.timing_leak || dec.timing_leak) ? "true" : "false",
            (enc.leaky_mem > 0 || dec.leaky_mem > 0) ? "true" : "false");
    write_phase(f, "enc", &enc); fprintf(f, ",\n");
    write_phase(f, "dec", &dec); fprintf(f, "\n}\n");
    fclose(f);
    return leak ? 1 : 0;
}
