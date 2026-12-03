/*
 * bench/bench.c - cycles/byte of the candidate <alg>.c against the reference,
 * both compiled into the SAME binary (the reference's symbols are renamed to
 * ref_<alg>_* with -D at compile time, see harness/H3/Makefile).
 *
 * Build (H3 Makefile):
 *   gcc -O3 -march=native -DALG=aes -I. -Ibench -D<alg>_key_expand=ref_<alg>_key_expand ... -c bench/ref_<alg>.c
 *   gcc -O3 -march=native -DALG=aes -I. -Ibench <alg>.c bench/bench.c bench/ref.o -o bench_bin
 *
 * Method: 1 KiB (64 blocks) ECB encryption per trial, __rdtsc around the
 * trial, 1000 trials each for candidate and reference interleaved, median.
 * Prints
 *   match: 1|0          (candidate output == reference output on the 1 KiB)
 *   cpb: <candidate>
 *   ref_cpb: <reference>
 *   ratio: <candidate / reference>     (< 1.0 means faster than the reference)
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <x86intrin.h>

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
#error "unknown interface header"
#endif

#define KEY_EXPAND    CAT(ALG, _key_expand)
#define ENCRYPT_BLOCK CAT(ALG, _encrypt_block)
#define ENCRYPT_BLOCKS CAT(ALG, _encrypt_blocks)
#define REF_KEY_EXPAND    CAT(ref_, CAT(ALG, _key_expand))
#define REF_ENCRYPT_BLOCK CAT(ref_, CAT(ALG, _encrypt_block))

void REF_KEY_EXPAND(const uint8_t *key, uint8_t *rk);
void REF_ENCRYPT_BLOCK(const uint8_t *rk, const uint8_t *in, uint8_t *out);

#define BYTES 1024
#define BLOCKS (BYTES / 16)
#define TRIALS 1000
#define WARMUP 50

typedef void (*enc_fn)(const uint8_t *, const uint8_t *, uint8_t *);

/* The reference (and the candidate without -DBENCH_MULTIBLOCK) is timed as a
 * loop over the single-block function.  With -DBENCH_MULTIBLOCK (AVX2 target)
 * the candidate is timed through <alg>_encrypt_blocks on the whole 1 KiB. */
static uint64_t trial(enc_fn f, const uint8_t *rk, const uint8_t *in, uint8_t *out)
{
    unsigned aux;
    uint64_t t0, t1;
    int b;
    t0 = __rdtscp(&aux);
    for (b = 0; b < BLOCKS; b++) f(rk, in + 16 * b, out + 16 * b);
    t1 = __rdtscp(&aux);
    return t1 - t0;
}

#ifdef BENCH_MULTIBLOCK
static uint64_t trial_multi(const uint8_t *rk, const uint8_t *in, uint8_t *out)
{
    unsigned aux;
    uint64_t t0, t1;
    t0 = __rdtscp(&aux);
    ENCRYPT_BLOCKS(rk, in, out, (size_t)BLOCKS);
    t1 = __rdtscp(&aux);
    return t1 - t0;
}
#define CAND_TRIAL(rk, in, out) trial_multi(rk, in, out)
#else
#define CAND_TRIAL(rk, in, out) trial((enc_fn)ENCRYPT_BLOCK, rk, in, out)
#endif

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

int main(void)
{
    static uint8_t key[16], rk_c[RK_BYTES], rk_r[RK_BYTES];
    static uint8_t in[BYTES], out_c[BYTES], out_r[BYTES];
    static uint64_t tc[TRIALS], tr[TRIALS];
    int i;
    uint32_t x = 0x12345678u;

    for (i = 0; i < 16; i++) { x = x * 1103515245u + 12345u; key[i] = (uint8_t)(x >> 16); }
    for (i = 0; i < BYTES; i++) { x = x * 1103515245u + 12345u; in[i] = (uint8_t)(x >> 16); }
    KEY_EXPAND(key, rk_c);
    REF_KEY_EXPAND(key, rk_r);

    for (i = 0; i < WARMUP; i++) {
        CAND_TRIAL(rk_c, in, out_c);
        trial((enc_fn)REF_ENCRYPT_BLOCK, rk_r, in, out_r);
    }
    for (i = 0; i < TRIALS; i++) {
        tc[i] = CAND_TRIAL(rk_c, in, out_c);
        tr[i] = trial((enc_fn)REF_ENCRYPT_BLOCK, rk_r, in, out_r);
    }
    qsort(tc, TRIALS, sizeof tc[0], cmp_u64);
    qsort(tr, TRIALS, sizeof tr[0], cmp_u64);
    {
        double cpb = (double)tc[TRIALS / 2] / BYTES;
        double ref = (double)tr[TRIALS / 2] / BYTES;
        printf("match: %d\n", memcmp(out_c, out_r, BYTES) == 0);
        printf("cpb: %.3f\n", cpb);
        printf("ref_cpb: %.3f\n", ref);
        printf("ratio: %.3f\n", ref > 0 ? cpb / ref : 0.0);
    }
    return 0;
}
