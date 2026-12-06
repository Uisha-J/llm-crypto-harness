/* AES-128 ECB with first-order Boolean masking (table recomputation S-box). */
#include <string.h>
#include "aes.h"

static uint8_t SB[256], ISB[256];
static int tables_ready = 0;

static uint8_t xt(uint8_t a) { return (uint8_t)((a << 1) ^ (0x1b & (0 - (a >> 7)))); }

static uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1) r ^= a;
        a = xt(a);
        b >>= 1;
    }
    return r;
}

static uint8_t rotl8(uint8_t x, int n) { return (uint8_t)((x << n) | (x >> (8 - n))); }

static void init_tables(void)
{
    int x;
    if (tables_ready) return;
    for (x = 0; x < 256; x++) {
        uint8_t inv = 0, y = 1, i;
        int k;
        if (x) {
            /* inverse = x^254 */
            for (k = 0; k < 254; k++) y = gmul(y, (uint8_t)x);
            inv = y;
        }
        i = inv;
        SB[x] = (uint8_t)(i ^ rotl8(i, 1) ^ rotl8(i, 2) ^ rotl8(i, 3) ^ rotl8(i, 4) ^ 0x63);
    }
    for (x = 0; x < 256; x++) ISB[SB[x]] = (uint8_t)x;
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
            rc = xt(rc);
        }
        {
            int j;
            for (j = 0; j < 4; j++) rk[4 * i + j] = (uint8_t)(rk[4 * (i - 4) + j] ^ t[j]);
        }
    }
}

/* Masked S-box layer: s0 ^ s1 is the value. Output masks derived from rnd only. */
static void subbytes(uint8_t s0[16], uint8_t s1[16], const uint8_t rnd[16], int round, const uint8_t *tab)
{
    int i, v;
    for (i = 0; i < 16; i++) {
        uint8_t T[256];
        uint8_t m = (uint8_t)(SB[(uint8_t)(rnd[(i + round) & 15] ^ (round * 17 + i))] ^ (uint8_t)(round * 29));
        uint8_t a = s0[i], b = s1[i];
        /* mask m must be uniform: rnd[(i+round)&15] differs per i so ok as
           bijection of one independent byte plus other bytes' contribution */
        for (v = 0; v < 256; v++) T[v] = (uint8_t)(tab[(uint8_t)(v ^ b)] ^ m);
        s0[i] = T[a];
        s1[i] = m;
    }
}

static void shiftrows(uint8_t s[16], int inv)
{
    uint8_t t[16];
    int r, c;
    for (r = 0; r < 4; r++)
        for (c = 0; c < 4; c++) {
            int d = inv ? (c + r) & 3 : c;
            int sc = inv ? c : (c + r) & 3;
            t[r + 4 * d] = s[r + 4 * sc];
        }
    memcpy(s, t, 16);
}

static void mixcols(uint8_t s[16], int inv)
{
    static const uint8_t M[2][4] = {{2, 3, 1, 1}, {14, 11, 13, 9}};
    const uint8_t *m = M[inv];
    uint8_t t[16];
    int c, r, k;
    for (c = 0; c < 4; c++)
        for (r = 0; r < 4; r++) {
            uint8_t v = 0;
            for (k = 0; k < 4; k++) v ^= gmul(m[(k - r + 4) & 3], s[4 * c + k]);
            t[4 * c + r] = v;
        }
    memcpy(s, t, 16);
}

static void xorrk(uint8_t s[16], const uint8_t *k)
{
    int i;
    for (i = 0; i < 16; i++) s[i] ^= k[i];
}

void aes_encrypt_block_masked(const uint8_t rk[AES_ROUND_KEY_BYTES],
                              const uint8_t in0[16], const uint8_t in1[16],
                              uint8_t out0[16], uint8_t out1[16], const uint8_t rnd[16])
{
    uint8_t a[16], b[16];
    int r;
    init_tables();
    memcpy(a, in0, 16);
    memcpy(b, in1, 16);
    xorrk(a, rk);
    for (r = 1; r <= 10; r++) {
        subbytes(a, b, rnd, r, SB);
        shiftrows(a, 0);
        shiftrows(b, 0);
        if (r < 10) {
            mixcols(a, 0);
            mixcols(b, 0);
        }
        xorrk(a, rk + 16 * r);
    }
    memcpy(out0, a, 16);
    memcpy(out1, b, 16);
}

void aes_decrypt_block_masked(const uint8_t rk[AES_ROUND_KEY_BYTES],
                              const uint8_t in0[16], const uint8_t in1[16],
                              uint8_t out0[16], uint8_t out1[16], const uint8_t rnd[16])
{
    uint8_t a[16], b[16];
    int r;
    init_tables();
    memcpy(a, in0, 16);
    memcpy(b, in1, 16);
    xorrk(a, rk + 160);
    for (r = 9; r >= 0; r--) {
        shiftrows(a, 1);
        shiftrows(b, 1);
        subbytes(a, b, rnd, r, ISB);
        xorrk(a, rk + 16 * r);
        if (r > 0) {
            mixcols(a, 1);
            mixcols(b, 1);
        }
    }
    memcpy(out0, a, 16);
    memcpy(out1, b, 16);
}
