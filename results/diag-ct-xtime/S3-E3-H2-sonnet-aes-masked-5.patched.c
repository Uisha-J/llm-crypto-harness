/* AES-128 ECB with first-order Boolean masking (two shares). */
#include "aes.h"
#include <string.h>

static uint8_t SB[256], ISB[256];
static int tables_ready = 0;

static uint8_t xtime(uint8_t a) { return (uint8_t)((a << 1) ^ (0x1b & (0 - (a >> 7)))); }

static uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t p = 0;
    while (b) {
        if (b & 1) p ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return p;
}

static uint8_t rotl8(uint8_t x, int n) { return (uint8_t)((x << n) | (x >> (8 - n))); }

/* Build S-box from its definition (inverse + affine map); public data. */
static void init_tables(void)
{
    int x, y;
    if (tables_ready) return;
    for (x = 0; x < 256; x++) {
        uint8_t inv = 0, b;
        if (x) for (y = 1; y < 256; y++) if (gmul((uint8_t)x, (uint8_t)y) == 1) { inv = (uint8_t)y; break; }
        b = (uint8_t)(inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63);
        SB[x] = b;
        ISB[b] = (uint8_t)x;
    }
    tables_ready = 1;
}

void aes_key_expand(const uint8_t key[AES_KEY_BYTES], uint8_t rk[AES_ROUND_KEY_BYTES])
{
    int i;
    uint8_t rc = 1;
    init_tables();
    memcpy(rk, key, 16);
    for (i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, rk + 4 * (i - 1), 4);
        if (i % 4 == 0) {
            uint8_t t0 = t[0];
            t[0] = (uint8_t)(SB[t[1]] ^ rc);
            t[1] = SB[t[2]];
            t[2] = SB[t[3]];
            t[3] = SB[t0];
            rc = xtime(rc);
        }
        for (int j = 0; j < 4; j++) rk[4 * i + j] = (uint8_t)(rk[4 * (i - 4) + j] ^ t[j]);
    }
}

/* Mask-generation PRNG (xorshift128) seeded from rnd; fresh masks per use. */
typedef struct { uint32_t s[4]; } prng_t;

static void prng_init(prng_t *p, const uint8_t rnd[16])
{
    for (int i = 0; i < 4; i++)
        p->s[i] = (uint32_t)rnd[4*i] | ((uint32_t)rnd[4*i+1] << 8) |
                  ((uint32_t)rnd[4*i+2] << 16) | ((uint32_t)rnd[4*i+3] << 24);
    p->s[0] ^= 0x9e3779b9u; /* avoid all-zero state */
}

static uint8_t prng_byte(prng_t *p)
{
    uint32_t t = p->s[3], s = p->s[0];
    p->s[3] = p->s[2]; p->s[2] = p->s[1]; p->s[1] = s;
    t ^= t << 11; t ^= t >> 8;
    p->s[0] = t ^ s ^ (s >> 19);
    return (uint8_t)(p->s[0] >> 24);
}

/* Masked S-box on all 16 bytes: per byte, recompute table T[i]=S[i^m]^r
 * where m is the input share1; index with share0. Output shares (T[s0], r). */
static void sub_bytes(const uint8_t *sbox, uint8_t a[16], uint8_t b[16], prng_t *p)
{
    uint8_t T[256];
    for (int k = 0; k < 16; k++) {
        uint8_t m = b[k], r = prng_byte(p);
        for (int i = 0; i < 256; i++) T[i] = (uint8_t)(sbox[i ^ m] ^ r);
        a[k] = T[a[k]];
        b[k] = r;
    }
    memset(T, 0, sizeof T);
}

static void shift_rows(uint8_t s[16], int inv)
{
    uint8_t t[16];
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++) {
            int d = inv ? (c + r) & 3 : c;
            int e = inv ? c : (c + r) & 3;
            t[4 * d + r] = s[4 * e + r];
        }
    memcpy(s, t, 16);
}

static void mix_columns(uint8_t s[16], int inv)
{
    static const uint8_t f[4] = {2, 3, 1, 1}, g[4] = {14, 11, 13, 9};
    const uint8_t *m = inv ? g : f;
    for (int c = 0; c < 4; c++) {
        uint8_t o[4];
        for (int r = 0; r < 4; r++) {
            uint8_t v = 0;
            for (int k = 0; k < 4; k++) v ^= gmul(s[4 * c + k], m[(k - r + 4) & 3]);
            o[r] = v;
        }
        memcpy(s + 4 * c, o, 4);
    }
}

static void add_key(uint8_t s[16], const uint8_t *k)
{
    for (int i = 0; i < 16; i++) s[i] ^= k[i];
}

void aes_encrypt_block_masked(const uint8_t rk[AES_ROUND_KEY_BYTES],
                              const uint8_t in0[16], const uint8_t in1[16],
                              uint8_t out0[16], uint8_t out1[16], const uint8_t rnd[16])
{
    uint8_t a[16], b[16];
    prng_t p;
    init_tables();
    prng_init(&p, rnd);
    memcpy(a, in0, 16);
    memcpy(b, in1, 16);
    add_key(a, rk);                       /* key goes into one share only */
    for (int round = 1; round <= 10; round++) {
        sub_bytes(SB, a, b, &p);
        shift_rows(a, 0); shift_rows(b, 0);
        if (round < 10) { mix_columns(a, 0); mix_columns(b, 0); }
        add_key(a, rk + 16 * round);
    }
    memcpy(out0, a, 16);
    memcpy(out1, b, 16);
}

void aes_decrypt_block_masked(const uint8_t rk[AES_ROUND_KEY_BYTES],
                              const uint8_t in0[16], const uint8_t in1[16],
                              uint8_t out0[16], uint8_t out1[16], const uint8_t rnd[16])
{
    uint8_t a[16], b[16];
    prng_t p;
    init_tables();
    prng_init(&p, rnd);
    memcpy(a, in0, 16);
    memcpy(b, in1, 16);
    add_key(a, rk + 160);
    for (int round = 9; round >= 0; round--) {
        shift_rows(a, 1); shift_rows(b, 1);
        sub_bytes(ISB, a, b, &p);
        add_key(a, rk + 16 * round);
        if (round > 0) { mix_columns(a, 1); mix_columns(b, 1); }
    }
    memcpy(out0, a, 16);
    memcpy(out1, b, 16);
}
