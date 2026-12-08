/*
 * driver.c - ADDRESS-ALIGNED VARIANT of the leak sensor runtime (post-hoc audit, 2026-12-08).
 *
 * Identical inputs, instrumentation, N rule, leakage model (Hamming weight of the register
 * an instruction writes) and decision rule as the frozen targets/common/leak/driver.c.  The
 * one difference is how the statistics of different traces are matched: the frozen sensor
 * matches by trace INDEX (the k-th hooked instruction of every trace), which misaligns every
 * trace after the first input-dependent branch; this variant matches by (instruction
 * ADDRESS, occurrence of that address within the trace), so a loop iteration or a skipped
 * branch arm is compared with the same instruction in the other traces.
 *
 * Extra output per phase: the number of aligned points ("slots"), how many of them are not
 * executed by every trace ("partial"), the leaky points split into full-coverage and
 * partial-coverage, the largest two-proportion z of the presence of a point in the fixed
 * versus the random group (a direct test of input-dependent control flow), and the full
 * per-trace instruction counts of both groups for a distribution test.  Not used in any
 * graded session; the verdict field keeps the frozen rule applied to the aligned points.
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
#define MAXSTEPS 30000000u
#define FULL_STEPS 2000000u
#define MIN_N 25u
#define THRESHOLD 4.5
#define SITE_TAB (1u << 24)          /* per-trace occurrence counters, indexed by the low 24 address bits */
#define MAX_TRACES 200

uint64_t trace_regbuf[16];
uint64_t trace_saved_rsp;
uint64_t trace_site;
uint8_t trace_dst = 14;

static volatile int trace_on = 0;
static uint32_t trace_step = 0;
static int cur_set = 0, cur_group = 0;
static int too_long = 0;

/* alignment tables */
static uint32_t *site_occ;          /* [SITE_TAB] occurrences of each site in the current trace */
static uint32_t *touched;           /* sites touched in the current trace (for the reset) */
static uint32_t n_touched = 0;
static uint64_t *h_key;             /* open-addressing map (site, occurrence) -> slot */
static uint32_t *h_val;
static uint32_t h_mask = 0;
static uint32_t n_slots = 0, cap = 0;

/* per-slot statistics */
static uint16_t *g_sum;     /* [slot][set][group] */
static uint32_t *g_sq;
static uint8_t *g_cnt;
static uint32_t *g_site;    /* [slot] */
static uint8_t *g_reg;
static uint32_t *g_step;    /* [slot] first trace index at which the slot was seen */

static const char *REG_NAMES[NREG] = { "rax", "rbx", "rcx", "rdx", "rsi", "rdi",
                                       "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };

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
    if (trace_on == 1 && written < NREG) {
        uint32_t si = (uint32_t)trace_site & (SITE_TAB - 1u);
        uint32_t occ = site_occ[si]++;
        uint64_t key, h;
        uint32_t pos, slot, idx, hw;
        if (occ == 0) touched[n_touched++] = si;
        key = (((uint64_t)si << 32) | occ) + 1u;
        h = key * 0x9E3779B97F4A7C15ull;
        pos = (uint32_t)(h >> 32) & h_mask;
        while (h_key[pos] && h_key[pos] != key) pos = (pos + 1u) & h_mask;
        if (!h_key[pos]) {
            if (n_slots >= cap) { too_long = 1; return; }
            h_key[pos] = key; h_val[pos] = n_slots;
            slot = n_slots++;
            g_reg[slot] = (uint8_t)written; g_site[slot] = (uint32_t)trace_site; g_step[slot] = trace_step;
        } else {
            slot = h_val[pos];
        }
        idx = (slot * 2u + (uint32_t)cur_set) * 2u + (uint32_t)cur_group;
        hw = (uint32_t)popcount64(trace_regbuf[written]);
        g_sum[idx] += (uint16_t)hw;
        g_sq[idx] += hw * hw;
        g_cnt[idx]++;
    }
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
    "    subq $8, %rsp\n"
    "    movq %rdi, %rax\n"
    "    movq %rsi, %rdi\n"
    "    movq %rdx, %rsi\n"
    "    movq %rcx, %rdx\n"
    "    movq %r8, %rcx\n"
    "    movq %r9, %r8\n"
    "    movq 16(%rbp), %r9\n"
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

typedef struct {
    uint32_t n;
    uint32_t warmup_len;
    uint32_t len_min[2][2], len_max[2][2];
    uint32_t lens[2][2][MAX_TRACES];         /* every trace length [set][group][i] */
    int leaky;                               /* frozen rule over all aligned points */
    int leaky_full, leaky_partial;           /* split by coverage */
    uint32_t slots, partial_slots;
    double max_t[2];                         /* over full-coverage points */
    double max_t_partial[2];
    double max_presence_z[2];                /* largest |z| of the presence proportion, fixed vs random */
    uint32_t presence_slot;
    int timing_leak;
    int too_long;
    uint32_t steps_used;
    struct { uint32_t step; int reg; double t[2]; uint32_t site; double score; uint32_t cov[4]; } top[10];
    int ntop;
} phase_result;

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
    uint32_t k;
    if (group) rand16(pt); else memcpy(pt, FIXED_IN, 16);
    rand16(in1);
    rand16(rnd);
    for (s = 0; s < 16; s++) in0[s] = (uint8_t)(pt[s] ^ in1[s]);
    memset(out0, 0, 16); memset(out1, 0, 16);
    if (site_occ) {
        for (k = 0; k < n_touched; k++) site_occ[touched[k]] = 0;
        n_touched = 0;
    }
    trace_step = 0;
    trace_on = mode;
    trace_call(fn, rk, in0, in1, out0, out1, rnd);
    trace_on = 0;
}

static uint32_t pow2_at_least(uint64_t v)
{
    uint32_t p = 1u << 16;
    while ((uint64_t)p < v && p < (1u << 30)) p <<= 1;
    return p;
}

static void run_phase(masked_fn fn, const uint8_t *rk, uint32_t n, phase_result *res)
{
    int set, i, g;
    uint32_t s, lim, hsize;

    memset(res, 0, sizeof *res);
    for (set = 0; set < 2; set++) for (g = 0; g < 2; g++) { res->len_min[set][g] = 0xffffffffu; res->len_max[set][g] = 0; }
    too_long = 0;

    one_call(fn, rk, 0, 0);
    one_call(fn, rk, 1, 2);
    res->warmup_len = trace_step;
    if (too_long) { res->too_long = 1; res->steps_used = MAXSTEPS; return; }
    if (res->warmup_len > FULL_STEPS) {
        uint64_t nn = (uint64_t)n * FULL_STEPS / res->warmup_len;
        n = nn < MIN_N ? MIN_N : (uint32_t)nn;
    }
    res->n = n;

    cap = pow2_at_least((uint64_t)res->warmup_len * 2u + 65536u);
    hsize = cap * 2u;
    h_mask = hsize - 1u;
    site_occ = calloc(SITE_TAB, sizeof(uint32_t));
    touched = malloc((size_t)(1u << 22) * sizeof(uint32_t));
    h_key = calloc(hsize, sizeof(uint64_t));
    h_val = calloc(hsize, sizeof(uint32_t));
    g_sum = calloc((size_t)cap * 4, sizeof(uint16_t));
    g_sq = calloc((size_t)cap * 4, sizeof(uint32_t));
    g_cnt = calloc((size_t)cap * 4, sizeof(uint8_t));
    g_site = calloc((size_t)cap, sizeof(uint32_t));
    g_reg = malloc((size_t)cap);
    g_step = calloc((size_t)cap, sizeof(uint32_t));
    if (!site_occ || !touched || !h_key || !h_val || !g_sum || !g_sq || !g_cnt || !g_site || !g_reg || !g_step) {
        fprintf(stderr, "out of memory\n"); exit(3);
    }
    memset(g_reg, 0xff, (size_t)cap);
    n_slots = 0; n_touched = 0;

    for (set = 0; set < 2; set++) {
        for (i = 0; i < 2 * (int)n; i++) {
            g = i & 1;
            cur_set = set; cur_group = g;
            one_call(fn, rk, g, 1);
            if (trace_step < res->len_min[set][g]) res->len_min[set][g] = trace_step;
            if (trace_step > res->len_max[set][g]) res->len_max[set][g] = trace_step;
            res->lens[set][g][i >> 1] = trace_step;
            if (too_long) break;
        }
    }
    if (too_long) { res->too_long = 1; res->steps_used = MAXSTEPS; goto done; }

    lim = 0xffffffffu;
    for (set = 0; set < 2; set++) for (g = 0; g < 2; g++) if (res->len_min[set][g] < lim) lim = res->len_min[set][g];
    res->steps_used = lim;
    res->slots = n_slots;
    for (set = 0; set < 2; set++)
        if (res->len_min[set][0] == res->len_max[set][0] && res->len_min[set][1] != res->len_max[set][1])
            res->timing_leak = 1;

    for (s = 0; s < n_slots; s++) {
        double t[2], z[2];
        uint32_t cnt[4];
        int full = 1, k;
        for (set = 0; set < 2; set++) {
            uint32_t a = (s * 2u + set) * 2u + 0u, b = (s * 2u + set) * 2u + 1u;
            cnt[set * 2] = g_cnt[a]; cnt[set * 2 + 1] = g_cnt[b];
            if (g_cnt[a] != n || g_cnt[b] != n) full = 0;
            t[set] = welch(g_sum[a], g_sq[a], g_cnt[a], g_sum[b], g_sq[b], g_cnt[b]);
            {
                double pf = (double)g_cnt[a] / n, pr = (double)g_cnt[b] / n, pp = (pf + pr) / 2, den;
                den = sqrt(pp * (1 - pp) * 2.0 / n);
                z[set] = den > 0 ? (pf - pr) / den : 0.0;
            }
        }
        if (!full) res->partial_slots++;
        for (set = 0; set < 2; set++) {
            if (full) { if (fabs(t[set]) > res->max_t[set]) res->max_t[set] = fabs(t[set]); }
            else      { if (fabs(t[set]) > res->max_t_partial[set]) res->max_t_partial[set] = fabs(t[set]); }
        }
        if ((z[0] > 0) == (z[1] > 0)) {
            double zm = fabs(z[0]) < fabs(z[1]) ? fabs(z[0]) : fabs(z[1]);
            double cur = fabs(res->max_presence_z[0]) < fabs(res->max_presence_z[1]) ? fabs(res->max_presence_z[0]) : fabs(res->max_presence_z[1]);
            if (zm > cur) { res->max_presence_z[0] = z[0]; res->max_presence_z[1] = z[1]; res->presence_slot = s; }
        }
        if (fabs(t[0]) > THRESHOLD && fabs(t[1]) > THRESHOLD && (t[0] > 0) == (t[1] > 0)) {
            double score = fabs(t[0]) < fabs(t[1]) ? fabs(t[0]) : fabs(t[1]);
            int pos = -1;
            res->leaky++;
            if (full) res->leaky_full++; else res->leaky_partial++;
            if (res->ntop < 10) pos = res->ntop++;
            else {
                int worst = 0;
                for (k = 1; k < 10; k++) if (res->top[k].score < res->top[worst].score) worst = k;
                if (res->top[worst].score < score) pos = worst;
            }
            if (pos >= 0) {
                res->top[pos].step = g_step[s]; res->top[pos].reg = g_reg[s] == 0xff ? 0 : g_reg[s];
                res->top[pos].t[0] = t[0]; res->top[pos].t[1] = t[1];
                res->top[pos].site = g_site[s]; res->top[pos].score = score;
                for (k = 0; k < 4; k++) res->top[pos].cov[k] = cnt[k];
            }
        }
    }
    {
        int a, b2;
        for (a = 0; a < res->ntop; a++)
            for (b2 = a + 1; b2 < res->ntop; b2++)
                if (res->top[b2].score > res->top[a].score) {
                    phase_result tmp; tmp.top[0] = res->top[a]; res->top[a] = res->top[b2]; res->top[b2] = tmp.top[0];
                }
    }
done:
    free(site_occ); free(touched); free(h_key); free(h_val);
    free(g_sum); free(g_sq); free(g_cnt); free(g_site); free(g_reg); free(g_step);
    site_occ = NULL; touched = NULL; h_key = NULL; h_val = NULL;
    g_sum = NULL; g_sq = NULL; g_cnt = NULL; g_site = NULL; g_reg = NULL; g_step = NULL;
}

static double clampt(double t) { return t > 1e8 ? 1e8 : (t < -1e8 ? -1e8 : t); }

static void write_lens(FILE *f, const phase_result *r, int g)
{
    int set; uint32_t i;
    fprintf(f, "[");
    for (set = 0; set < 2; set++) {
        fprintf(f, "%s[", set ? ", " : "");
        for (i = 0; i < r->n; i++) fprintf(f, "%s%u", i ? "," : "", r->lens[set][g][i]);
        fprintf(f, "]");
    }
    fprintf(f, "]");
}

static void write_phase(FILE *f, const char *name, const phase_result *r)
{
    int k;
    fprintf(f, "  \"%s\": {\"n_per_group\": %u, \"too_long\": %s, \"steps_used\": %u, \"warmup_len\": %u,\n", name, r->n,
            r->too_long ? "true" : "false", r->steps_used, r->warmup_len);
    fprintf(f, "    \"len\": {\"fixed\": [[%u, %u], [%u, %u]], \"random\": [[%u, %u], [%u, %u]]},\n",
            r->len_min[0][0], r->len_max[0][0], r->len_min[1][0], r->len_max[1][0],
            r->len_min[0][1], r->len_max[0][1], r->len_min[1][1], r->len_max[1][1]);
    fprintf(f, "    \"max_t\": [%.3f, %.3f], \"leaky_points\": %d, \"timing_leak\": %s,\n",
            clampt(r->max_t[0]), clampt(r->max_t[1]), r->leaky, r->timing_leak ? "true" : "false");
    fprintf(f, "    \"aligned\": true, \"slots\": %u, \"partial_slots\": %u, \"leaky_full\": %d, \"leaky_partial\": %d,\n",
            r->slots, r->partial_slots, r->leaky_full, r->leaky_partial);
    fprintf(f, "    \"max_t_partial\": [%.3f, %.3f], \"max_presence_z\": [%.3f, %.3f], \"presence_slot\": %u,\n",
            clampt(r->max_t_partial[0]), clampt(r->max_t_partial[1]), r->max_presence_z[0], r->max_presence_z[1],
            r->presence_slot);
    fprintf(f, "    \"lengths\": {\"fixed\": "); write_lens(f, r, 0);
    fprintf(f, ", \"random\": "); write_lens(f, r, 1); fprintf(f, "},\n");
    fprintf(f, "    \"top\": [");
    for (k = 0; k < r->ntop; k++)
        fprintf(f, "%s{\"step\": %u, \"reg\": \"%s\", \"t\": [%.2f, %.2f], \"site\": \"0x%x\", \"cov\": [%u, %u, %u, %u]}",
                k ? ", " : "", r->top[k].step, REG_NAMES[r->top[k].reg], clampt(r->top[k].t[0]), clampt(r->top[k].t[1]),
                (unsigned)r->top[k].site, r->top[k].cov[0], r->top[k].cov[1], r->top[k].cov[2], r->top[k].cov[3]);
    fprintf(f, "]\n  }");
}

int main(int argc, char **argv)
{
    uint32_t n = argc > 1 ? (uint32_t)atoi(argv[1]) : 100;
    uint64_t seed = argc > 2 ? strtoull(argv[2], NULL, 10) : 1;
    const char *out = argc > 3 ? argv[3] : "leak.json";
    uint8_t rk[RK_BYTES + 32];
    phase_result *enc, *dec;
    FILE *f;
    int leak;

    if (n < 10) n = 10;
    if (n > MAX_TRACES) n = MAX_TRACES;
    rng_state = seed * 0x9E3779B97F4A7C15ull + 0x1234567ull;
    if (!rng_state) rng_state = 1;

    enc = calloc(1, sizeof *enc); dec = calloc(1, sizeof *dec);
    if (!enc || !dec) { fprintf(stderr, "out of memory\n"); return 3; }
    memset(rk, 0, sizeof rk);
    KEY_EXPAND(FIXED_KEY, rk);
    run_phase(ENC_MASKED, rk, n, enc);
    run_phase(DEC_MASKED, rk, n, dec);

    leak = enc->leaky > 0 || dec->leaky > 0 || enc->timing_leak || dec->timing_leak;
    f = fopen(out, "w");
    if (!f) { perror(out); return 3; }
    fprintf(f, "{\n  \"threshold\": %.1f, \"sets\": 2, \"leakage\": %s,\n", THRESHOLD, leak ? "true" : "false");
    write_phase(f, "enc", enc); fprintf(f, ",\n");
    write_phase(f, "dec", dec); fprintf(f, "\n}\n");
    fclose(f);
    return leak ? 1 : 0;
}
