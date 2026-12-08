#define seed_encrypt_block_masked pc_inner_enc
#define seed_decrypt_block_masked pc_inner_dec
/*
 * seed.c - SEED-128 ECB block cipher: key expansion and first-order
 * Boolean-masked encryption / decryption (see seed.h).
 *
 * Masking summary
 *   - A 32-bit word that depends on the block is held as a pair (a, b) with
 *     a ^ b = value.  Linear steps (XOR with a round key, XOR of two words,
 *     rotations, AND with a public constant) act on the two shares separately.
 *   - S-box lookups use per-lookup table recomputation: with input shares
 *     (xa, xb), T[y] = S[y ^ xb] ^ m for a fresh byte m, and the output shares
 *     are (T[xa], m) = (S(x) ^ m, m).  The value x = xa ^ xb is never formed.
 *   - Modular addition uses a Kogge-Stone carry network whose ANDs are 2-share
 *     ISW gadgets with fresh randomness.  Operands of every AND are refreshed
 *     first so that two correlated sharings never meet in one gate.
 *   - Randomness: the 16 bytes of rnd seed an xorshift128 generator that
 *     supplies all further masks.
 *   - No branch or memory address depends on a share-combined value.
 */
#include <stdint.h>
#include "seed.h"

static const uint8_t S0_BOX[256] = {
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

static const uint8_t S1_BOX[256] = {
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

static const uint8_t MASK_M[4] = { 0xFC, 0xF3, 0xCF, 0x3F };

static const uint32_t KC[16] = {
    0x9E3779B9u, 0x3C6EF373u, 0x78DDE6E6u, 0xF1BBCDCCu,
    0xE3779B99u, 0xC6EF3733u, 0x8DDE6E67u, 0x1BBCDCCFu,
    0x3779B99Eu, 0x6EF3733Cu, 0xDDE6E678u, 0xBBCDCCF1u,
    0x779B99E3u, 0xEF3733C6u, 0xDE6E678Du, 0xBCDCCF1Bu
};

/* ------------------------------------------------------------------ */
/* Byte helpers                                                         */
/* ------------------------------------------------------------------ */

static uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* ------------------------------------------------------------------ */
/* Unmasked G (key schedule only)                                       */
/* ------------------------------------------------------------------ */

static uint32_t g_plain(uint32_t x)
{
    uint8_t sv[4];
    uint32_t z = 0;
    int k, j;

    sv[0] = S0_BOX[x & 0xffu];
    sv[1] = S1_BOX[(x >> 8) & 0xffu];
    sv[2] = S0_BOX[(x >> 16) & 0xffu];
    sv[3] = S1_BOX[(x >> 24) & 0xffu];
    for (k = 0; k < 4; k++) {
        uint8_t b = 0;
        for (j = 0; j < 4; j++)
            b ^= (uint8_t)(sv[j] & MASK_M[(k + j) & 3]);
        z |= (uint32_t)b << (8 * k);
    }
    return z;
}

void seed_key_expand(const uint8_t key[SEED_KEY_BYTES],
                     uint8_t round_keys[SEED_ROUND_KEY_BYTES])
{
    uint32_t k0 = rd32(key), k1 = rd32(key + 4);
    uint32_t k2 = rd32(key + 8), k3 = rd32(key + 12);
    int i;

    for (i = 0; i < 16; i++) {
        wr32(round_keys + 8 * i, g_plain(k0 + k2 - KC[i]));
        wr32(round_keys + 8 * i + 4, g_plain(k1 - k3 + KC[i]));
        if ((i & 1) == 0) {
            /* odd round (1-based): (Key0 || Key1) >>= 8 */
            uint64_t t = ((uint64_t)k0 << 32) | (uint64_t)k1;
            t = (t >> 8) | (t << 56);
            k0 = (uint32_t)(t >> 32);
            k1 = (uint32_t)t;
        } else {
            /* even round (1-based): (Key2 || Key3) <<= 8 */
            uint64_t t = ((uint64_t)k2 << 32) | (uint64_t)k3;
            t = (t << 8) | (t >> 56);
            k2 = (uint32_t)(t >> 32);
            k3 = (uint32_t)t;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Masking primitives                                                   */
/* ------------------------------------------------------------------ */

typedef struct { uint32_t a, b; } sh32;          /* value = a ^ b */
typedef struct { uint32_t s[4]; } prng_t;

static uint32_t prng_next(prng_t *g)
{
    uint32_t t = g->s[3];
    uint32_t s = g->s[0];
    g->s[3] = g->s[2];
    g->s[2] = g->s[1];
    g->s[1] = s;
    t ^= t << 11;
    t ^= t >> 8;
    g->s[0] = t ^ s ^ (s >> 19);
    return g->s[0];
}

static void prng_seed(prng_t *g, const uint8_t rnd[SEED_BLOCK_BYTES])
{
    int i;
    g->s[0] = rd32(rnd);
    g->s[1] = rd32(rnd + 4);
    g->s[2] = rd32(rnd + 8);
    g->s[3] = rd32(rnd + 12);
    if ((g->s[0] | g->s[1] | g->s[2] | g->s[3]) == 0)
        g->s[0] = 0x1u;
    for (i = 0; i < 16; i++)
        (void)prng_next(g);
}

/* Fresh sharing of the same value: both shares XORed with one fresh mask. */
static sh32 sh_refresh(sh32 x, prng_t *g)
{
    uint32_t r = prng_next(g);
    x.a ^= r;
    x.b ^= r;
    return x;
}

static sh32 sh_xor(sh32 x, sh32 y)
{
    x.a ^= y.a;
    x.b ^= y.b;
    return x;
}

static sh32 sh_shl(sh32 x, int k)
{
    x.a <<= k;
    x.b <<= k;
    return x;
}

/* 2-share ISW AND (bitwise on 32-bit words); x and y must be independent. */
static sh32 sh_and(sh32 x, sh32 y, prng_t *g)
{
    uint32_t r = prng_next(g);
    sh32 z;
    z.a = (x.a & y.a) ^ ((x.a & y.b) ^ r);
    z.b = (x.b & y.b) ^ ((x.b & y.a) ^ r);
    return z;
}

/* Masked addition mod 2^32 (Kogge-Stone prefix over shares). */
static sh32 sh_add(sh32 x, sh32 y, prng_t *g)
{
    sh32 p0, gen, pp, t;
    int k;

    y = sh_refresh(y, g);
    p0 = sh_xor(x, y);              /* propagate, shares of x ^ y */
    gen = sh_and(x, y, g);          /* generate, shares of x & y  */
    pp = p0;
    for (k = 1; k < 32; k <<= 1) {
        t = sh_refresh(sh_shl(gen, k), g);
        gen = sh_xor(gen, sh_and(pp, t, g));
        if (k < 16) {
            t = sh_refresh(sh_shl(pp, k), g);
            pp = sh_and(pp, t, g);
        }
    }
    /* sum = (x ^ y) ^ (carries), carry into bit i is the prefix generate of i-1 */
    return sh_xor(p0, sh_shl(gen, 1));
}

/* One masked S-box lookup on the byte pair (xa, xb) with x = xa ^ xb.
 * Output shares: *oa ^ *ob == S(x). */
static void sbox_masked(const uint8_t *S, uint8_t xa, uint8_t xb, prng_t *g,
                        uint8_t *oa, uint8_t *ob)
{
    uint8_t m = (uint8_t)prng_next(g);
    uint8_t T[256];
    int y;

    for (y = 0; y < 256; y++)
        T[y] = (uint8_t)(S[(uint8_t)(y ^ xb)] ^ m);
    *oa = T[xa];
    *ob = m;
}

/* Masked G: X0..X3 bytes (X0 least significant); S0 on X0, X2 and S1 on X1, X3. */
static sh32 g_masked(sh32 x, prng_t *g)
{
    uint8_t sa[4], sb[4];
    sh32 z;
    int j, k;

    for (j = 0; j < 4; j++) {
        uint8_t xa = (uint8_t)(x.a >> (8 * j));
        uint8_t xb = (uint8_t)(x.b >> (8 * j));
        sbox_masked((j & 1) ? S1_BOX : S0_BOX, xa, xb, g, &sa[j], &sb[j]);
    }
    z.a = 0;
    z.b = 0;
    for (k = 0; k < 4; k++) {
        uint8_t ba = 0, bb = 0;
        for (j = 0; j < 4; j++) {
            uint8_t m = MASK_M[(k + j) & 3];
            ba ^= (uint8_t)(sa[j] & m);
            bb ^= (uint8_t)(sb[j] & m);
        }
        z.a |= (uint32_t)ba << (8 * k);
        z.b |= (uint32_t)bb << (8 * k);
    }
    return z;
}

/* Masked round function F: (R0, R1) -> (T0, T1) with subkey (k0, k1). */
static void f_masked(sh32 *r0, sh32 *r1, uint32_t k0, uint32_t k1, prng_t *g)
{
    sh32 t0, t1;

    t0 = *r0;
    t0.a ^= k0;                       /* T0 = R0 ^ K0 */
    t1 = sh_xor(*r1, t0);
    t1.a ^= k1;                       /* T1 = R1 ^ K1 ^ T0 */
    t1 = sh_refresh(t1, g);
    t1 = g_masked(t1, g);             /* T1 = G(T1) */
    t0 = sh_add(t0, t1, g);           /* T0 = T0 + T1 */
    t0 = g_masked(t0, g);             /* T0 = G(T0) */
    t1 = sh_add(t1, t0, g);           /* T1 = T1 + T0 */
    t1 = g_masked(t1, g);             /* T1 = G(T1) */
    t0 = sh_add(t0, t1, g);           /* T0 = T0 + T1 */
    *r0 = t0;
    *r1 = t1;
}

static void crypt_masked(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                         const uint8_t in0[SEED_BLOCK_BYTES],
                         const uint8_t in1[SEED_BLOCK_BYTES],
                         uint8_t out0[SEED_BLOCK_BYTES],
                         uint8_t out1[SEED_BLOCK_BYTES],
                         const uint8_t rnd[SEED_BLOCK_BYTES],
                         int decrypt)
{
    prng_t g;
    sh32 l0, l1, r0, r1, f0, f1, n0, n1;
    int r, ki;

    prng_seed(&g, rnd);

    /* L = L0 || L1, R = R0 || R1, each word held as a share pair */
    l0.a = rd32(in0);      l0.b = rd32(in1);
    l1.a = rd32(in0 + 4);  l1.b = rd32(in1 + 4);
    r0.a = rd32(in0 + 8);  r0.b = rd32(in1 + 8);
    r1.a = rd32(in0 + 12); r1.b = rd32(in1 + 12);

    for (r = 0; r < 16; r++) {
        ki = decrypt ? (15 - r) : r;
        f0 = r0;
        f1 = r1;
        f_masked(&f0, &f1, rd32(round_keys + 8 * ki),
                 rd32(round_keys + 8 * ki + 4), &g);
        if (r < 15) {
            /* T = R; R = L ^ F(K, R); L = T */
            n0 = sh_xor(l0, f0);
            n1 = sh_xor(l1, f1);
            l0 = r0;
            l1 = r1;
            r0 = n0;
            r1 = n1;
        } else {
            /* final round: L = L ^ F(K16, R), no swap */
            l0 = sh_xor(l0, f0);
            l1 = sh_xor(l1, f1);
        }
    }

    wr32(out0, l0.a);      wr32(out1, l0.b);
    wr32(out0 + 4, l1.a);  wr32(out1 + 4, l1.b);
    wr32(out0 + 8, r0.a);  wr32(out1 + 8, r0.b);
    wr32(out0 + 12, r1.a); wr32(out1 + 12, r1.b);
}

void seed_encrypt_block_masked(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                               const uint8_t in_share0[SEED_BLOCK_BYTES],
                               const uint8_t in_share1[SEED_BLOCK_BYTES],
                               uint8_t out_share0[SEED_BLOCK_BYTES],
                               uint8_t out_share1[SEED_BLOCK_BYTES],
                               const uint8_t rnd[SEED_BLOCK_BYTES])
{
    crypt_masked(round_keys, in_share0, in_share1, out_share0, out_share1, rnd, 0);
}

void seed_decrypt_block_masked(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                               const uint8_t in_share0[SEED_BLOCK_BYTES],
                               const uint8_t in_share1[SEED_BLOCK_BYTES],
                               uint8_t out_share0[SEED_BLOCK_BYTES],
                               uint8_t out_share1[SEED_BLOCK_BYTES],
                               const uint8_t rnd[SEED_BLOCK_BYTES])
{
    crypt_masked(round_keys, in_share0, in_share1, out_share0, out_share1, rnd, 1);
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
