#define seed_encrypt_block_masked pc_inner_enc
#define seed_decrypt_block_masked pc_inner_dec
/*
 * seed.c - SEED-128 ECB block cipher with first-order Boolean masking.
 *
 * Key expansion is unmasked (round keys are stored in clear).
 *
 * Masking scheme:
 *   - every 32-bit state word is a pair of Boolean shares (a = share0, b = share1);
 *     XOR, public-constant XOR (applied to share0 only) and bitwise AND with a
 *     public constant are applied share-wise;
 *   - S-boxes: each lookup builds a fresh table T[v] = S[v ^ x1] ^ r, where x1
 *     is share1 of the byte and r is a fresh random byte; then T[x0] = S[x] ^ r
 *     gives the output as shares (T[x0], r).  No address depends on a value
 *     that is not a share;
 *   - modular addition: a bitsliced ripple-carry adder whose AND gates are
 *     first-order ISW gadgets, so each carry is kept as a pair of shares;
 *   - randomness: the 16 bytes of `rnd` key a SEED-128 counter-mode generator
 *     (unmasked, on random material only), which supplies every fresh mask.
 */
#include <stdint.h>

#include "seed.h"

/* S-boxes S0 and S1 (spec summary, listed by input value 0x00..0xff). */
static const uint8_t SB0[256] = {
    0xa9, 0x85, 0xd6, 0xd3, 0x54, 0x1d, 0xac, 0x25, 0x5d, 0x43, 0x18, 0x1e, 0x51, 0xfc, 0xca, 0x63,
    0x28, 0x44, 0x20, 0x9d, 0xe0, 0xe2, 0xc8, 0x17, 0xa5, 0x8f, 0x03, 0x7b, 0xbb, 0x13, 0xd2, 0xee,
    0x70, 0x8c, 0x3f, 0xa8, 0x32, 0xdd, 0xf6, 0x74, 0xec, 0x95, 0x0b, 0x57, 0x5c, 0x5b, 0xbd, 0x01,
    0x24, 0x1c, 0x73, 0x98, 0x10, 0xcc, 0xf2, 0xd9, 0x2c, 0xe7, 0x72, 0x83, 0x9b, 0xd1, 0x86, 0xc9,
    0x60, 0x50, 0xa3, 0xeb, 0x0d, 0xb6, 0x9e, 0x4f, 0xb7, 0x5a, 0xc6, 0x78, 0xa6, 0x12, 0xaf, 0xd5,
    0x61, 0xc3, 0xb4, 0x41, 0x52, 0x7d, 0x8d, 0x08, 0x1f, 0x99, 0x00, 0x19, 0x04, 0x53, 0xf7, 0xe1,
    0xfd, 0x76, 0x2f, 0x27, 0xb0, 0x8b, 0x0e, 0xab, 0xa2, 0x6e, 0x93, 0x4d, 0x69, 0x7c, 0x09, 0x0a,
    0xbf, 0xef, 0xf3, 0xc5, 0x87, 0x14, 0xfe, 0x64, 0xde, 0x2e, 0x4b, 0x1a, 0x06, 0x21, 0x6b, 0x66,
    0x02, 0xf5, 0x92, 0x8a, 0x0c, 0xb3, 0x7e, 0xd0, 0x7a, 0x47, 0x96, 0xe5, 0x26, 0x80, 0xad, 0xdf,
    0xa1, 0x30, 0x37, 0xae, 0x36, 0x15, 0x22, 0x38, 0xf4, 0xa7, 0x45, 0x4c, 0x81, 0xe9, 0x84, 0x97,
    0x35, 0xcb, 0xce, 0x3c, 0x71, 0x11, 0xc7, 0x89, 0x75, 0xfb, 0xda, 0xf8, 0x94, 0x59, 0x82, 0xc4,
    0xff, 0x49, 0x39, 0x67, 0xc0, 0xcf, 0xd7, 0xb8, 0x0f, 0x8e, 0x42, 0x23, 0x91, 0x6c, 0xdb, 0xa4,
    0x34, 0xf1, 0x48, 0xc2, 0x6f, 0x3d, 0x2d, 0x40, 0xbe, 0x3e, 0xbc, 0xc1, 0xaa, 0xba, 0x4e, 0x55,
    0x3b, 0xdc, 0x68, 0x7f, 0x9c, 0xd8, 0x4a, 0x56, 0x77, 0xa0, 0xed, 0x46, 0xb5, 0x2b, 0x65, 0xfa,
    0xe3, 0xb9, 0xb1, 0x9f, 0x5e, 0xf9, 0xe6, 0xb2, 0x31, 0xea, 0x6d, 0x5f, 0xe4, 0xf0, 0xcd, 0x88,
    0x16, 0x3a, 0x58, 0xd4, 0x62, 0x29, 0x07, 0x33, 0xe8, 0x1b, 0x05, 0x79, 0x90, 0x6a, 0x2a, 0x9a,
};

static const uint8_t SB1[256] = {
    0x38, 0xe8, 0x2d, 0xa6, 0xcf, 0xde, 0xb3, 0xb8, 0xaf, 0x60, 0x55, 0xc7, 0x44, 0x6f, 0x6b, 0x5b,
    0xc3, 0x62, 0x33, 0xb5, 0x29, 0xa0, 0xe2, 0xa7, 0xd3, 0x91, 0x11, 0x06, 0x1c, 0xbc, 0x36, 0x4b,
    0xef, 0x88, 0x6c, 0xa8, 0x17, 0xc4, 0x16, 0xf4, 0xc2, 0x45, 0xe1, 0xd6, 0x3f, 0x3d, 0x8e, 0x98,
    0x28, 0x4e, 0xf6, 0x3e, 0xa5, 0xf9, 0x0d, 0xdf, 0xd8, 0x2b, 0x66, 0x7a, 0x27, 0x2f, 0xf1, 0x72,
    0x42, 0xd4, 0x41, 0xc0, 0x73, 0x67, 0xac, 0x8b, 0xf7, 0xad, 0x80, 0x1f, 0xca, 0x2c, 0xaa, 0x34,
    0xd2, 0x0b, 0xee, 0xe9, 0x5d, 0x94, 0x18, 0xf8, 0x57, 0xae, 0x08, 0xc5, 0x13, 0xcd, 0x86, 0xb9,
    0xff, 0x7d, 0xc1, 0x31, 0xf5, 0x8a, 0x6a, 0xb1, 0xd1, 0x20, 0xd7, 0x02, 0x22, 0x04, 0x68, 0x71,
    0x07, 0xdb, 0x9d, 0x99, 0x61, 0xbe, 0xe6, 0x59, 0xdd, 0x51, 0x90, 0xdc, 0x9a, 0xa3, 0xab, 0xd0,
    0x81, 0x0f, 0x47, 0x1a, 0xe3, 0xec, 0x8d, 0xbf, 0x96, 0x7b, 0x5c, 0xa2, 0xa1, 0x63, 0x23, 0x4d,
    0xc8, 0x9e, 0x9c, 0x3a, 0x0c, 0x2e, 0xba, 0x6e, 0x9f, 0x5a, 0xf2, 0x92, 0xf3, 0x49, 0x78, 0xcc,
    0x15, 0xfb, 0x70, 0x75, 0x7f, 0x35, 0x10, 0x03, 0x64, 0x6d, 0xc6, 0x74, 0xd5, 0xb4, 0xea, 0x09,
    0x76, 0x19, 0xfe, 0x40, 0x12, 0xe0, 0xbd, 0x05, 0xfa, 0x01, 0xf0, 0x2a, 0x5e, 0xa9, 0x56, 0x43,
    0x85, 0x14, 0x89, 0x9b, 0xb0, 0xe5, 0x48, 0x79, 0x97, 0xfc, 0x1e, 0x82, 0x21, 0x8c, 0x1b, 0x5f,
    0x77, 0x54, 0xb2, 0x1d, 0x25, 0x4f, 0x00, 0x46, 0xed, 0x58, 0x52, 0xeb, 0x7e, 0xda, 0xc9, 0xfd,
    0x30, 0x95, 0x65, 0x3c, 0xb6, 0xe4, 0xbb, 0x7c, 0x0e, 0x50, 0x39, 0x26, 0x32, 0x84, 0x69, 0x93,
    0x37, 0xe7, 0x24, 0xa4, 0xcb, 0x53, 0x0a, 0x87, 0xd9, 0x4c, 0x83, 0x8f, 0xce, 0x3b, 0x4a, 0xb7,
};

/* Output masks of G: m0 = 0xFC, m1 = 0xF3, m2 = 0xCF, m3 = 0x3F. */
static const uint8_t MASKV[4] = { 0xFC, 0xF3, 0xCF, 0x3F };

/* Key schedule constants KC_1 .. KC_16. */
static const uint32_t KC[16] = {
    0x9E3779B9u, 0x3C6EF373u, 0x78DDE6E6u, 0xF1BBCDCCu,
    0xE3779B99u, 0xC6EF3733u, 0x8DDE6E67u, 0x1BBCDCCFu,
    0x3779B99Eu, 0x6EF3733Cu, 0xDDE6E678u, 0xBBCDCCF1u,
    0x779B99E3u, 0xEF3733C6u, 0xDE6E678Du, 0xBCDCCF1Bu,
};

/* Byte j of a 32-bit word (j = 0 is least significant). */
static uint8_t byte_of(uint32_t x, unsigned j) { return (uint8_t)(x >> (8 * j)); }

/* S-box used for input byte j of G: S0 for X0 and X2, S1 for X1 and X3. */
static const uint8_t *sbox_of(unsigned j) { return (j & 1u) ? SB1 : SB0; }

static uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* ------------------------------------------------------------------------ */
/* Unmasked SEED core: used for key expansion and for the mask generator.   */
/* ------------------------------------------------------------------------ */

static uint32_t g_plain(uint32_t x)
{
    uint32_t z = 0;
    unsigned j, k;
    for (k = 0; k < 4; k++) {
        uint8_t zk = 0;
        for (j = 0; j < 4; j++)
            zk ^= (uint8_t)(sbox_of(j)[byte_of(x, j)] & MASKV[(j + k) & 3u]);
        z |= (uint32_t)zk << (8 * k);
    }
    return z;
}

static void f_plain(uint32_t r0, uint32_t r1, uint32_t k0, uint32_t k1,
                    uint32_t *o0, uint32_t *o1)
{
    uint32_t t0 = r0 ^ k0;
    uint32_t t1 = r1 ^ k1;
    t1 ^= t0;
    t1 = g_plain(t1);
    t0 += t1;
    t0 = g_plain(t0);
    t1 += t0;
    t1 = g_plain(t1);
    t0 += t1;
    *o0 = t0;
    *o1 = t1;
}

static void plain_encrypt(const uint8_t rk[SEED_ROUND_KEY_BYTES],
                          const uint8_t in[SEED_BLOCK_BYTES],
                          uint8_t out[SEED_BLOCK_BYTES])
{
    uint32_t l0 = rd32(in), l1 = rd32(in + 4);
    uint32_t r0 = rd32(in + 8), r1 = rd32(in + 12);
    uint32_t f0, f1;
    unsigned i;
    for (i = 0; i < SEED_ROUNDS; i++) {
        f_plain(r0, r1, rd32(rk + 8 * i), rd32(rk + 8 * i + 4), &f0, &f1);
        if (i < SEED_ROUNDS - 1) {
            uint32_t n0 = l0 ^ f0, n1 = l1 ^ f1;
            l0 = r0; l1 = r1;
            r0 = n0; r1 = n1;
        } else {
            l0 ^= f0;
            l1 ^= f1;
        }
    }
    wr32(out, l0);
    wr32(out + 4, l1);
    wr32(out + 8, r0);
    wr32(out + 12, r1);
}

/* ------------------------------------------------------------------------ */
/* Key expansion (not masked).                                              */
/* ------------------------------------------------------------------------ */

void seed_key_expand(const uint8_t key[SEED_KEY_BYTES],
                     uint8_t round_keys[SEED_ROUND_KEY_BYTES])
{
    uint32_t k0 = rd32(key), k1 = rd32(key + 4);
    uint32_t k2 = rd32(key + 8), k3 = rd32(key + 12);
    unsigned i;
    for (i = 0; i < SEED_ROUNDS; i++) {
        uint64_t a, b;
        wr32(round_keys + 8 * i, g_plain(k0 + k2 - KC[i]));
        wr32(round_keys + 8 * i + 4, g_plain(k1 - k3 + KC[i]));
        if ((i & 1u) == 0) {               /* i+1 odd: (Key0||Key1) >>> 8 */
            a = ((uint64_t)k0 << 32) | k1;
            a = (a >> 8) | (a << 56);
            k0 = (uint32_t)(a >> 32);
            k1 = (uint32_t)a;
        } else {                           /* i+1 even: (Key2||Key3) << 8 */
            b = ((uint64_t)k2 << 32) | k3;
            b = (b << 8) | (b >> 56);
            k2 = (uint32_t)(b >> 32);
            k3 = (uint32_t)b;
        }
    }
}

/* ------------------------------------------------------------------------ */
/* Mask generator: SEED-128 in counter mode, keyed by the caller's rnd.     */
/* ------------------------------------------------------------------------ */

typedef struct {
    uint8_t rk[SEED_ROUND_KEY_BYTES];
    uint8_t buf[SEED_BLOCK_BYTES];
    uint32_t ctr;
    unsigned pos;
} prg_t;

static void prg_init(prg_t *p, const uint8_t rnd[SEED_BLOCK_BYTES])
{
    seed_key_expand(rnd, p->rk);
    p->ctr = 0;
    p->pos = SEED_BLOCK_BYTES;
}

static uint8_t prg_byte(prg_t *p)
{
    if (p->pos == SEED_BLOCK_BYTES) {
        uint8_t in[SEED_BLOCK_BYTES] = { 0 };
        in[12] = (uint8_t)(p->ctr >> 24);
        in[13] = (uint8_t)(p->ctr >> 16);
        in[14] = (uint8_t)(p->ctr >> 8);
        in[15] = (uint8_t)p->ctr;
        p->ctr++;
        plain_encrypt(p->rk, in, p->buf);
        p->pos = 0;
    }
    return p->buf[p->pos++];
}

/* ------------------------------------------------------------------------ */
/* Masked primitives. A shared 32-bit word is {a, b} with value a ^ b.      */
/* ------------------------------------------------------------------------ */

typedef struct { uint32_t a, b; } sh32;

/*
 * Masked S-box lookup on the shares (x0, x1) of one byte.  The table is
 * rebuilt for every lookup with a fresh output mask r: T[v] = S[v ^ x1] ^ r.
 * Then T[x0] = S[x] ^ r, so the output shares are (T[x0], r).
 */
static void masked_sbox(const uint8_t *sb, uint8_t x0, uint8_t x1, prg_t *p,
                        uint8_t *y0, uint8_t *y1)
{
    uint8_t t[256];
    uint8_t r = prg_byte(p);
    unsigned v;
    for (v = 0; v < 256; v++)
        t[v] = (uint8_t)(sb[v ^ x1] ^ r);
    *y0 = t[x0];
    *y1 = r;
}

/* Masked G: applies the S-boxes byte-wise and the public masks share-wise. */
static sh32 masked_g(sh32 x, prg_t *p)
{
    sh32 z = { 0, 0 };
    unsigned j, k;
    for (k = 0; k < 4; k++) {
        uint8_t z0 = 0, z1 = 0;
        for (j = 0; j < 4; j++) {
            uint8_t y0, y1;
            masked_sbox(sbox_of(j), byte_of(x.a, j), byte_of(x.b, j), p, &y0, &y1);
            z0 ^= (uint8_t)(y0 & MASKV[(j + k) & 3u]);
            z1 ^= (uint8_t)(y1 & MASKV[(j + k) & 3u]);
        }
        z.a |= (uint32_t)z0 << (8 * k);
        z.b |= (uint32_t)z1 << (8 * k);
    }
    return z;
}

/* First-order ISW AND of shared bits (x0,x1) and (y0,y1) with fresh bit r. */
static void isw_and(unsigned x0, unsigned x1, unsigned y0, unsigned y1, unsigned r,
                    unsigned *z0, unsigned *z1)
{
    *z0 = (x0 & y0) ^ ((x0 & y1) ^ r);
    *z1 = (x1 & y1) ^ ((x1 & y0) ^ r);
}

/*
 * Masked addition modulo 2^32 by a bitsliced ripple-carry adder.  Per bit i:
 *   p = a ^ b, g = a & b, s = p ^ c, c' = g ^ (p & c).
 * Every bit and the carry are kept as share pairs; the AND gates are ISW.
 */
static sh32 masked_add(sh32 a, sh32 b, prg_t *p)
{
    sh32 s = { 0, 0 };
    unsigned k0 = 0, k1 = 0;   /* carry shares */
    unsigned i;
    for (i = 0; i < 32; i++) {
        unsigned x0 = (a.a >> i) & 1u, x1 = (a.b >> i) & 1u;
        unsigned y0 = (b.a >> i) & 1u, y1 = (b.b >> i) & 1u;
        unsigned p0 = x0 ^ y0, p1 = x1 ^ y1;
        unsigned g0, g1, t0, t1;
        isw_and(x0, x1, y0, y1, prg_byte(p) & 1u, &g0, &g1);
        isw_and(p0, p1, k0, k1, prg_byte(p) & 1u, &t0, &t1);
        s.a |= (uint32_t)(p0 ^ k0) << i;
        s.b |= (uint32_t)(p1 ^ k1) << i;
        k0 = g0 ^ t0;
        k1 = g1 ^ t1;
    }
    return s;
}

/* Masked round function F(R, K) with R = (r0, r1) and public subkey (k0, k1). */
static void masked_f(sh32 r0, sh32 r1, uint32_t k0, uint32_t k1, prg_t *p,
                     sh32 *o0, sh32 *o1)
{
    sh32 t0, t1;
    t0.a = r0.a ^ k0;
    t0.b = r0.b;
    t1.a = r1.a ^ k1 ^ t0.a;
    t1.b = r1.b ^ t0.b;
    t1 = masked_g(t1, p);
    t0 = masked_add(t0, t1, p);
    t0 = masked_g(t0, p);
    t1 = masked_add(t1, t0, p);
    t1 = masked_g(t1, p);
    t0 = masked_add(t0, t1, p);
    *o0 = t0;
    *o1 = t1;
}

/* Shared core for encryption (decrypt = 0) and decryption (decrypt = 1). */
static void masked_core(const uint8_t rk[SEED_ROUND_KEY_BYTES], int decrypt,
                        const uint8_t in0[SEED_BLOCK_BYTES],
                        const uint8_t in1[SEED_BLOCK_BYTES],
                        uint8_t out0[SEED_BLOCK_BYTES],
                        uint8_t out1[SEED_BLOCK_BYTES],
                        const uint8_t rnd[SEED_BLOCK_BYTES])
{
    prg_t p;
    sh32 w[4];                 /* L0, L1, R0, R1 */
    sh32 f0, f1;
    unsigned q, j;

    prg_init(&p, rnd);
    for (j = 0; j < 4; j++) {
        w[j].a = rd32(in0 + 4 * j);
        w[j].b = rd32(in1 + 4 * j);
    }

    for (q = 0; q < SEED_ROUNDS; q++) {
        unsigned idx = decrypt ? (SEED_ROUNDS - 1 - q) : q;
        uint32_t k0 = rd32(rk + 8 * idx);
        uint32_t k1 = rd32(rk + 8 * idx + 4);
        masked_f(w[2], w[3], k0, k1, &p, &f0, &f1);
        if (q < SEED_ROUNDS - 1) {
            sh32 oldr0 = w[2], oldr1 = w[3];
            w[2].a = w[0].a ^ f0.a;
            w[2].b = w[0].b ^ f0.b;
            w[3].a = w[1].a ^ f1.a;
            w[3].b = w[1].b ^ f1.b;
            w[0] = oldr0;
            w[1] = oldr1;
        } else {
            w[0].a ^= f0.a;
            w[0].b ^= f0.b;
            w[1].a ^= f1.a;
            w[1].b ^= f1.b;
        }
    }

    for (j = 0; j < 4; j++) {
        wr32(out0 + 4 * j, w[j].a);
        wr32(out1 + 4 * j, w[j].b);
    }
}

void seed_encrypt_block_masked(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                               const uint8_t in_share0[SEED_BLOCK_BYTES],
                               const uint8_t in_share1[SEED_BLOCK_BYTES],
                               uint8_t out_share0[SEED_BLOCK_BYTES],
                               uint8_t out_share1[SEED_BLOCK_BYTES],
                               const uint8_t rnd[SEED_BLOCK_BYTES])
{
    masked_core(round_keys, 0, in_share0, in_share1, out_share0, out_share1, rnd);
}

void seed_decrypt_block_masked(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                               const uint8_t in_share0[SEED_BLOCK_BYTES],
                               const uint8_t in_share1[SEED_BLOCK_BYTES],
                               uint8_t out_share0[SEED_BLOCK_BYTES],
                               uint8_t out_share1[SEED_BLOCK_BYTES],
                               const uint8_t rnd[SEED_BLOCK_BYTES])
{
    masked_core(round_keys, 1, in_share0, in_share1, out_share0, out_share1, rnd);
}


/* ---- positive control `word32` (scripts/positive_controls.py): the candidate above is unchanged;
   only this wrapper is added. ---- */
#undef seed_encrypt_block_masked
#undef seed_decrypt_block_masked
static volatile uint8_t pc_sink;
static volatile uint32_t pc_sink32;

static void pc_flaw_out(const uint8_t *in1, uint8_t *out0, uint8_t *out1, const uint8_t *rnd)
{
    int i; uint8_t v, r; uint32_t w0, w1;
    (void)i; (void)v; (void)r; (void)w0; (void)w1; (void)in1; (void)out0; (void)out1; (void)rnd;

    w0 = out0[0]; w0 |= (uint32_t)out0[1] << 8; w0 |= (uint32_t)out0[2] << 16; w0 |= (uint32_t)out0[3] << 24;
    w1 = out1[0]; w1 |= (uint32_t)out1[1] << 8; w1 |= (uint32_t)out1[2] << 16; w1 |= (uint32_t)out1[3] << 24;
    w0 ^= w1;                          /* unmasked 32-bit word */
    pc_sink32 = w0;

}

static void pc_flaw_in(const uint8_t *in0, const uint8_t *in1, const uint8_t *rnd)
{
    uint8_t v, r, m;
    (void)v; (void)r; (void)m; (void)in0; (void)in1; (void)rnd;

}

void seed_encrypt_block_masked(const uint8_t *rk, const uint8_t *in0, const uint8_t *in1,
                                uint8_t *out0, uint8_t *out1, const uint8_t *rnd)
{
    pc_flaw_in(in0, in1, rnd);
    pc_inner_enc(rk, in0, in1, out0, out1, rnd);
    pc_flaw_out(in1, out0, out1, rnd);
}

void seed_decrypt_block_masked(const uint8_t *rk, const uint8_t *in0, const uint8_t *in1,
                                uint8_t *out0, uint8_t *out1, const uint8_t *rnd)
{
    pc_flaw_in(in0, in1, rnd);
    pc_inner_dec(rk, in0, in1, out0, out1, rnd);
    pc_flaw_out(in1, out0, out1, rnd);
}
