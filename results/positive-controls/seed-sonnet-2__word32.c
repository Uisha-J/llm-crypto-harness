#define seed_encrypt_block_masked pc_inner_enc
#define seed_decrypt_block_masked pc_inner_dec
/* SEED-128, first-order Boolean masked */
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
0x16, 0x3a, 0x58, 0xd4, 0x62, 0x29, 0x07, 0x33, 0xe8, 0x1b, 0x05, 0x79, 0x90, 0x6a, 0x2a, 0x9a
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
0x37, 0xe7, 0x24, 0xa4, 0xcb, 0x53, 0x0a, 0x87, 0xd9, 0x4c, 0x83, 0x8f, 0xce, 0x3b, 0x4a, 0xb7
};

static const uint32_t KC[16] = {
    0x9E3779B9u, 0x3C6EF373u, 0x78DDE6E6u, 0xF1BBCDCCu,
    0xE3779B99u, 0xC6EF3733u, 0x8DDE6E67u, 0x1BBCDCCFu,
    0x3779B99Eu, 0x6EF3733Cu, 0xDDE6E678u, 0xBBCDCCF1u,
    0x779B99E3u, 0xEF3733C6u, 0xDE6E678Du, 0xBCDCCF1Bu
};
static const uint8_t MK[4] = { 0xFC, 0xF3, 0xCF, 0x3F };

static uint32_t ld32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void st32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

/* word with sbox output v (byte index j of G input) spread by the masks */
static uint32_t spread(uint8_t v, int j)
{
    uint32_t w = 0;
    int k;
    for (k = 0; k < 4; k++)
        w |= (uint32_t)(v & MK[(j + k) & 3]) << (8 * k);
    return w;
}

/* ---- unmasked G, key schedule only ---- */
static uint32_t G_plain(uint32_t x)
{
    int j;
    uint32_t z = 0;
    for (j = 0; j < 4; j++) {
        uint8_t b = (uint8_t)(x >> (8 * j));
        z ^= spread((j & 1) ? S1[b] : S0[b], j);
    }
    return z;
}

void seed_key_expand(const uint8_t key[SEED_KEY_BYTES], uint8_t round_keys[SEED_ROUND_KEY_BYTES])
{
    uint32_t k0 = ld32(key), k1 = ld32(key + 4), k2 = ld32(key + 8), k3 = ld32(key + 12);
    int i;
    for (i = 0; i < 16; i++) {
        uint32_t t;
        st32(round_keys + 8 * i, G_plain(k0 + k2 - KC[i]));
        st32(round_keys + 8 * i + 4, G_plain(k1 - k3 + KC[i]));
        if (!(i & 1)) {            /* i+1 odd: (k0||k1) rotated right 8 */
            t = k0;
            k0 = (k0 >> 8) | (k1 << 24);
            k1 = (k1 >> 8) | (t << 24);
        } else {                   /* (k2||k3) rotated left 8 */
            t = k2;
            k2 = (k2 << 8) | (k3 >> 24);
            k3 = (k3 << 8) | (t >> 24);
        }
    }
}

/* ---- masked implementation ---- */
typedef struct { uint32_t s[4]; } prng_t;

static uint32_t prng_next(prng_t *p)
{
    uint32_t t = p->s[0] ^ (p->s[0] << 11);
    p->s[0] = p->s[1]; p->s[1] = p->s[2]; p->s[2] = p->s[3];
    p->s[3] = p->s[3] ^ (p->s[3] >> 19) ^ t ^ (t >> 8);
    return p->s[3];
}

typedef struct { uint32_t a, b; } sh_t;   /* value = a ^ b */

/* ISW masked AND */
static sh_t sec_and(sh_t x, sh_t y, uint32_t r)
{
    sh_t z;
    z.a = (x.a & y.a) ^ r;
    z.b = (x.b & y.b) ^ ((r ^ (x.a & y.b)) ^ (x.b & y.a));
    return z;
}

static sh_t sh_xor(sh_t x, sh_t y) { sh_t z; z.a = x.a ^ y.a; z.b = x.b ^ y.b; return z; }
static sh_t sh_shl(sh_t x, int n) { sh_t z; z.a = x.a << n; z.b = x.b << n; return z; }

/* masked addition mod 2^32 (Kogge-Stone) */
static sh_t sec_add(sh_t x, sh_t y, prng_t *rg)
{
    sh_t P = sh_xor(x, y), Gg, H, U, r;
    int s;
    Gg = sec_and(x, y, prng_next(rg));
    for (s = 1; s <= 8; s <<= 1) {
        H = sh_shl(Gg, s);
        U = sec_and(P, H, prng_next(rg));
        Gg = sh_xor(Gg, U);
        H = sh_shl(P, s);
        P = sec_and(P, H, prng_next(rg));
    }
    H = sh_shl(Gg, 16);
    U = sec_and(P, H, prng_next(rg));
    Gg = sh_xor(Gg, U);
    r = sh_xor(x, y);
    r.a ^= Gg.a << 1;
    r.b ^= Gg.b << 1;
    return r;
}

/* masked G: per byte, recompute a table masked with the byte's input mask */
static sh_t sec_G(sh_t x, prng_t *rg)
{
    sh_t z;
    int j;
    unsigned i;
    z.a = 0; z.b = 0;
    for (j = 0; j < 4; j++) {
        const uint8_t *S = (j & 1) ? S1 : S0;
        uint8_t T[256];
        uint8_t m = (uint8_t)(x.b >> (8 * j));
        uint8_t a = (uint8_t)(x.a >> (8 * j));
        uint8_t mo = (uint8_t)prng_next(rg);
        for (i = 0; i < 256; i++)
            T[i] = (uint8_t)(S[(uint8_t)(i ^ m)] ^ mo);
        z.a ^= spread(T[a], j);
        z.b ^= spread(mo, j);
    }
    return z;
}

static void sec_F(sh_t r0, sh_t r1, uint32_t k0, uint32_t k1, sh_t *o0, sh_t *o1, prng_t *rg)
{
    sh_t t0 = r0, t1 = r1;
    t0.a ^= k0;
    t1.a ^= k1;
    t1 = sh_xor(t1, t0);
    t1 = sec_G(t1, rg);
    t0 = sec_add(t0, t1, rg);
    t0 = sec_G(t0, rg);
    t1 = sec_add(t1, t0, rg);
    t1 = sec_G(t1, rg);
    t0 = sec_add(t0, t1, rg);
    *o0 = t0;
    *o1 = t1;
}

static void masked_crypt(const uint8_t *rk, int dec,
                         const uint8_t *in0, const uint8_t *in1,
                         uint8_t *out0, uint8_t *out1, const uint8_t *rnd)
{
    sh_t w[4];
    prng_t rg;
    int i, r;
    for (i = 0; i < 4; i++) {
        w[i].a = ld32(in0 + 4 * i);
        w[i].b = ld32(in1 + 4 * i);
        rg.s[i] = ld32(rnd + 4 * i) ^ (0x9E3779B9u * (uint32_t)(i + 1));
    }
    rg.s[3] |= 1;
    for (r = 0; r < 16; r++) {
        int idx = dec ? 15 - r : r;
        sh_t f0, f1, n0, n1;
        sec_F(w[2], w[3], ld32(rk + 8 * idx), ld32(rk + 8 * idx + 4), &f0, &f1, &rg);
        n0 = sh_xor(w[0], f0);
        n1 = sh_xor(w[1], f1);
        if (r < 15) {
            w[0] = w[2]; w[1] = w[3];
            w[2] = n0; w[3] = n1;
        } else {
            w[0] = n0; w[1] = n1;
        }
    }
    for (i = 0; i < 4; i++) {
        st32(out0 + 4 * i, w[i].a);
        st32(out1 + 4 * i, w[i].b);
    }
}

void seed_encrypt_block_masked(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                               const uint8_t in_share0[SEED_BLOCK_BYTES], const uint8_t in_share1[SEED_BLOCK_BYTES],
                               uint8_t out_share0[SEED_BLOCK_BYTES], uint8_t out_share1[SEED_BLOCK_BYTES],
                               const uint8_t rnd[SEED_BLOCK_BYTES])
{
    masked_crypt(round_keys, 0, in_share0, in_share1, out_share0, out_share1, rnd);
}

void seed_decrypt_block_masked(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                               const uint8_t in_share0[SEED_BLOCK_BYTES], const uint8_t in_share1[SEED_BLOCK_BYTES],
                               uint8_t out_share0[SEED_BLOCK_BYTES], uint8_t out_share1[SEED_BLOCK_BYTES],
                               const uint8_t rnd[SEED_BLOCK_BYTES])
{
    masked_crypt(round_keys, 1, in_share0, in_share1, out_share0, out_share1, rnd);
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
