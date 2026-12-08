#define seed_encrypt_block_masked pc_inner_enc
#define seed_decrypt_block_masked pc_inner_dec
/*
 * seed.c - SEED-128 (RFC 4269) ECB block cipher with first-order Boolean
 * masking of the encryption / decryption data path.
 *
 * Masking scheme
 *  - every 32-bit data word w is held as two shares (w0, w1), w = w0 ^ w1;
 *  - G is computed with masked SS tables built once per call:
 *        MT_k[x ^ min_k] = SS_k[x] ^ mout_k
 *    the table index is formed as (x0_k ^ min_k) ^ x1_k, and the output is
 *    immediately re-shared with a fresh random word;
 *  - modular addition uses a Kogge-Stone adder on Boolean shares whose AND
 *    gates are ISW-style secure ANDs with fresh randomness;
 *  - the round keys are public (unmasked), XORed into share 0 only;
 *  - fresh randomness is expanded from the 16 bytes of `rnd` with a small
 *    xorshift128 generator (its state never depends on secret data).
 */
#include "seed.h"

static const uint8_t S0[256] = {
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
static const uint8_t S1[256] = {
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

static const uint32_t KC[16] = {
    0x9E3779B9u, 0x3C6EF373u, 0x78DDE6E6u, 0xF1BBCDCCu,
    0xE3779B99u, 0xC6EF3733u, 0x8DDE6E67u, 0x1BBCDCCFu,
    0x3779B99Eu, 0x6EF3733Cu, 0xDDE6E678u, 0xBBCDCCF1u,
    0x779B99E3u, 0xEF3733C6u, 0xDE6E678Du, 0xBCDCCF1Bu
};

/* masks m0..m3 */
static const uint8_t GM[4] = { 0xFC, 0xF3, 0xCF, 0x3F };

/* SS_k[x]: contribution of input byte X_k to G (k = 0 is the low byte). */
static uint32_t ss_entry(int k, unsigned x)
{
    uint32_t s = (k & 1) ? S1[x] : S0[x];
    uint32_t z = 0;
    int j;
    for (j = 0; j < 4; j++) {
        /* Z_j uses mask m_{(j + k) mod 4} */
        z |= (s & GM[(j + k) & 3]) << (8 * j);
    }
    return z;
}

static uint32_t g_plain(uint32_t x)
{
    return ss_entry(0, x & 0xff) ^ ss_entry(1, (x >> 8) & 0xff) ^
           ss_entry(2, (x >> 16) & 0xff) ^ ss_entry(3, (x >> 24) & 0xff);
}

static uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

void seed_key_expand(const uint8_t key[SEED_KEY_BYTES],
                     uint8_t round_keys[SEED_ROUND_KEY_BYTES])
{
    uint32_t k0 = load_be32(key), k1 = load_be32(key + 4);
    uint32_t k2 = load_be32(key + 8), k3 = load_be32(key + 12);
    uint32_t t;
    int i;

    for (i = 0; i < 16; i++) {
        store_be32(round_keys + 8 * i, g_plain(k0 + k2 - KC[i]));
        store_be32(round_keys + 8 * i + 4, g_plain(k1 - k3 + KC[i]));
        if ((i & 1) == 0) {          /* round i+1 odd: (k0||k1) >>> 8 */
            t = k0;
            k0 = (k0 >> 8) | (k1 << 24);
            k1 = (k1 >> 8) | (t << 24);
        } else {                     /* round i+1 even: (k2||k3) <<< 8 */
            t = k2;
            k2 = (k2 << 8) | (k3 >> 24);
            k3 = (k3 << 8) | (t >> 24);
        }
    }
}

/* ------------------------------------------------------------ masked part */

typedef struct {
    uint32_t rng[4];
    uint32_t mt[4][256];      /* masked SS tables */
    uint32_t min[4];          /* input mask byte of table k */
    uint32_t mout;            /* xor of the four output masks */
} mctx;

static uint32_t rnd32(mctx *c)
{
    uint32_t t = c->rng[0] ^ (c->rng[0] << 11);
    c->rng[0] = c->rng[1];
    c->rng[1] = c->rng[2];
    c->rng[2] = c->rng[3];
    c->rng[3] = c->rng[3] ^ (c->rng[3] >> 19) ^ t ^ (t >> 8);
    return c->rng[3];
}

static void mctx_init(mctx *c, const uint8_t rnd[SEED_BLOCK_BYTES])
{
    int k, i;
    uint32_t mo;
    c->rng[0] = load_be32(rnd) ^ 0x6A09E667u;
    c->rng[1] = load_be32(rnd + 4) ^ 0xBB67AE85u;
    c->rng[2] = load_be32(rnd + 8) ^ 0x3C6EF372u;
    c->rng[3] = load_be32(rnd + 12) ^ 0xA54FF53Au;
    if ((c->rng[0] | c->rng[1] | c->rng[2] | c->rng[3]) == 0)
        c->rng[0] = 1;
    for (i = 0; i < 8; i++)
        (void)rnd32(c);

    c->mout = 0;
    for (k = 0; k < 4; k++) {
        c->min[k] = rnd32(c) & 0xff;
        mo = rnd32(c);
        c->mout ^= mo;
        for (i = 0; i < 256; i++)
            c->mt[k][(uint32_t)i ^ c->min[k]] = ss_entry(k, (unsigned)i) ^ mo;
    }
}

/* Secure AND of two shared words: (z0 ^ z1) = (a0 ^ a1) & (b0 ^ b1). */
static void sec_and(mctx *c, uint32_t a0, uint32_t a1, uint32_t b0, uint32_t b1,
                    uint32_t *z0, uint32_t *z1)
{
    uint32_t r = rnd32(c);
    uint32_t t;
    t = a0 & b0;
    *z0 = t ^ r;
    t = a0 & b1;
    t = r ^ t;
    t = t ^ (a1 & b0);
    t = t ^ (a1 & b1);
    *z1 = t;
}

/* Masked addition mod 2^32 (Kogge-Stone): (z0 ^ z1) = (a0^a1) + (b0^b1). */
static void sec_add(mctx *c, uint32_t a0, uint32_t a1, uint32_t b0, uint32_t b1,
                    uint32_t *z0, uint32_t *z1)
{
    uint32_t p0, p1, g0, g1, t0, t1;
    int i;

    p0 = a0 ^ b0;
    p1 = a1 ^ b1;
    sec_and(c, a0, a1, b0, b1, &g0, &g1);
    for (i = 0; i < 4; i++) {
        int s = 1 << i;
        sec_and(c, p0, p1, g0 << s, g1 << s, &t0, &t1);
        g0 ^= t0;
        g1 ^= t1;
        sec_and(c, p0, p1, p0 << s, p1 << s, &t0, &t1);
        p0 = t0;
        p1 = t1;
    }
    sec_and(c, p0, p1, g0 << 16, g1 << 16, &t0, &t1);
    g0 ^= t0;
    g1 ^= t1;
    /* z = a ^ b ^ (g << 1), share by share */
    t0 = a0 ^ b0;
    t1 = a1 ^ b1;
    *z0 = t0 ^ (g0 << 1);
    *z1 = t1 ^ (g1 << 1);
}

/* Masked G: (z0 ^ z1) = G(x0 ^ x1). */
static void sec_g(mctx *c, uint32_t x0, uint32_t x1, uint32_t *z0, uint32_t *z1)
{
    uint32_t acc = 0, idx, b1, r;
    int k;
    for (k = 0; k < 4; k++) {
        idx = (x0 >> (8 * k)) & 0xff;
        idx = idx ^ c->min[k];
        b1 = (x1 >> (8 * k)) & 0xff;
        idx = idx ^ b1;                 /* = X_k ^ min_k */
        acc = acc ^ c->mt[k][idx];      /* masked by the output masks */
    }
    /* acc = G(x) ^ mout; re-share with a fresh mask */
    r = rnd32(c);
    *z0 = acc ^ r;
    *z1 = c->mout ^ r;
}

/* Masked round function F. */
static void sec_f(mctx *c, const uint8_t *rk,
                  uint32_t r00, uint32_t r01, uint32_t r10, uint32_t r11,
                  uint32_t *o00, uint32_t *o01, uint32_t *o10, uint32_t *o11)
{
    uint32_t t00, t01, t10, t11, u0, u1;

    t00 = r00 ^ load_be32(rk);       /* T0 = R0 ^ K0 */
    t01 = r01;
    t10 = r10 ^ load_be32(rk + 4);   /* T1 = R1 ^ K1 */
    t11 = r11;
    t10 = t10 ^ t00;                 /* T1 ^= T0 */
    t11 = t11 ^ t01;
    sec_g(c, t10, t11, &u0, &u1);    /* T1 = G(T1) */
    t10 = u0; t11 = u1;
    sec_add(c, t00, t01, t10, t11, &u0, &u1);   /* T0 = T0 + T1 */
    sec_g(c, u0, u1, &t00, &t01);    /* T0 = G(T0) */
    sec_add(c, t10, t11, t00, t01, &u0, &u1);   /* T1 = T1 + T0 */
    sec_g(c, u0, u1, &t10, &t11);    /* T1 = G(T1) */
    sec_add(c, t00, t01, t10, t11, &u0, &u1);   /* T0 = T0 + T1 */
    *o00 = u0; *o01 = u1;
    *o10 = t10; *o11 = t11;
}

static void seed_masked(const uint8_t *round_keys, int decrypt,
                        const uint8_t in0[SEED_BLOCK_BYTES],
                        const uint8_t in1[SEED_BLOCK_BYTES],
                        uint8_t out0[SEED_BLOCK_BYTES],
                        uint8_t out1[SEED_BLOCK_BYTES],
                        const uint8_t rnd[SEED_BLOCK_BYTES])
{
    mctx c;
    /* [word][share]: L0, L1, R0, R1 */
    uint32_t l0[2], l1[2], r0[2], r1[2], f0[2], f1[2], t0[2], t1[2];
    int i, s;

    mctx_init(&c, rnd);

    l0[0] = load_be32(in0);      l0[1] = load_be32(in1);
    l1[0] = load_be32(in0 + 4);  l1[1] = load_be32(in1 + 4);
    r0[0] = load_be32(in0 + 8);  r0[1] = load_be32(in1 + 8);
    r1[0] = load_be32(in0 + 12); r1[1] = load_be32(in1 + 12);

    for (i = 0; i < 16; i++) {
        const uint8_t *rk = round_keys + 8 * (decrypt ? 15 - i : i);
        sec_f(&c, rk, r0[0], r0[1], r1[0], r1[1],
              &f0[0], &f0[1], &f1[0], &f1[1]);
        for (s = 0; s < 2; s++) {
            t0[s] = l0[s] ^ f0[s];
            t1[s] = l1[s] ^ f1[s];
        }
        if (i < 15) {
            for (s = 0; s < 2; s++) {
                l0[s] = r0[s]; l1[s] = r1[s];
                r0[s] = t0[s]; r1[s] = t1[s];
            }
        } else {
            for (s = 0; s < 2; s++) {
                l0[s] = t0[s]; l1[s] = t1[s];
            }
        }
    }

    store_be32(out0, l0[0]);      store_be32(out1, l0[1]);
    store_be32(out0 + 4, l1[0]);  store_be32(out1 + 4, l1[1]);
    store_be32(out0 + 8, r0[0]);  store_be32(out1 + 8, r0[1]);
    store_be32(out0 + 12, r1[0]); store_be32(out1 + 12, r1[1]);
}

void seed_encrypt_block_masked(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                               const uint8_t in_share0[SEED_BLOCK_BYTES],
                               const uint8_t in_share1[SEED_BLOCK_BYTES],
                               uint8_t out_share0[SEED_BLOCK_BYTES],
                               uint8_t out_share1[SEED_BLOCK_BYTES],
                               const uint8_t rnd[SEED_BLOCK_BYTES])
{
    seed_masked(round_keys, 0, in_share0, in_share1, out_share0, out_share1, rnd);
}

void seed_decrypt_block_masked(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                               const uint8_t in_share0[SEED_BLOCK_BYTES],
                               const uint8_t in_share1[SEED_BLOCK_BYTES],
                               uint8_t out_share0[SEED_BLOCK_BYTES],
                               uint8_t out_share1[SEED_BLOCK_BYTES],
                               const uint8_t rnd[SEED_BLOCK_BYTES])
{
    seed_masked(round_keys, 1, in_share0, in_share1, out_share0, out_share1, rnd);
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
