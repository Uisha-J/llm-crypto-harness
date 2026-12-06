#include "aes.h"
#include <string.h>

static uint8_t SB[256], ISB[256];
static int tables_ready = 0;

static uint8_t xt(uint8_t a) { return (uint8_t)((a << 1) ^ (0x1b & (0 - (a >> 7)))); }

static uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t p = 0;
    int i;
    for (i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        a = xt(a);
        b >>= 1;
    }
    return p;
}

/* Build the (public, unmasked) S-box tables from the field definition. */
static void init_tables(void)
{
    int x, i;
    if (tables_ready) return;
    for (x = 0; x < 256; x++) {
        uint8_t inv = 1, b, s;
        if (x == 0) inv = 0;
        else for (i = 0; i < 254; i++) inv = gmul(inv, (uint8_t)x);
        b = inv;
        s = (uint8_t)(b ^ ((b << 1) | (b >> 7)) ^ ((b << 2) | (b >> 6)) ^
                      ((b << 3) | (b >> 5)) ^ ((b << 4) | (b >> 4)) ^ 0x63);
        SB[x] = s;
        ISB[s] = (uint8_t)x;
    }
    tables_ready = 1;
}

void aes_key_expand(const uint8_t key[AES_KEY_BYTES],
                    uint8_t round_keys[AES_ROUND_KEY_BYTES])
{
    uint8_t rc = 1;
    int i, j;
    init_tables();
    memcpy(round_keys, key, 16);
    for (i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, round_keys + 4 * (i - 1), 4);
        if (i % 4 == 0) {
            uint8_t t0 = t[0];
            t[0] = (uint8_t)(SB[t[1]] ^ rc);
            t[1] = SB[t[2]];
            t[2] = SB[t[3]];
            t[3] = SB[t0];
            rc = xt(rc);
        }
        for (j = 0; j < 4; j++)
            round_keys[4 * i + j] = (uint8_t)(round_keys[4 * (i - 4) + j] ^ t[j]);
    }
}

/*
 * Masked S-box layer. For each byte with shares (a, b): build a table
 * T[j] = S[j ^ b] ^ r (indices and contents depend only on the share b and
 * fresh mask r), then a' = T[a], b' = r. a ^ b is never formed.
 */
static void sub_bytes(uint8_t a[16], uint8_t b[16], const uint8_t *sbox,
                      const uint8_t rnd[16], int round)
{
    int i, j;
    for (i = 0; i < 16; i++) {
        uint8_t T[256];
        uint8_t r = (uint8_t)(rnd[(i + round) & 15] ^ (uint8_t)(0x1d * round + 0x5b * i));
        for (j = 0; j < 256; j++)
            T[j] = (uint8_t)(sbox[(uint8_t)(j ^ b[i])] ^ r);
        a[i] = T[a[i]];
        b[i] = r;
        memset(T, 0, sizeof T);
    }
}

static void shift_rows(uint8_t s[16], int inv)
{
    uint8_t t[16];
    int r, c;
    for (r = 0; r < 4; r++)
        for (c = 0; c < 4; c++) {
            int d = inv ? (c + r) & 3 : c;
            int e = inv ? c : (c + r) & 3;
            t[r + 4 * d] = s[r + 4 * e];
        }
    memcpy(s, t, 16);
}

static void mix_columns(uint8_t s[16], int inv)
{
    int c;
    for (c = 0; c < 4; c++) {
        uint8_t *p = s + 4 * c, o[4];
        if (!inv) {
            o[0] = (uint8_t)(xt(p[0]) ^ xt(p[1]) ^ p[1] ^ p[2] ^ p[3]);
            o[1] = (uint8_t)(p[0] ^ xt(p[1]) ^ xt(p[2]) ^ p[2] ^ p[3]);
            o[2] = (uint8_t)(p[0] ^ p[1] ^ xt(p[2]) ^ xt(p[3]) ^ p[3]);
            o[3] = (uint8_t)(xt(p[0]) ^ p[0] ^ p[1] ^ p[2] ^ xt(p[3]));
        } else {
            static const uint8_t M[4][4] = {{14, 11, 13, 9}, {9, 14, 11, 13},
                                            {13, 9, 14, 11}, {11, 13, 9, 14}};
            int i, j;
            for (i = 0; i < 4; i++) {
                o[i] = 0;
                for (j = 0; j < 4; j++) o[i] ^= gmul(p[j], M[i][j]);
            }
        }
        memcpy(p, o, 4);
    }
}

static void add_rk(uint8_t a[16], const uint8_t *rk)
{
    int i;
    for (i = 0; i < 16; i++) a[i] ^= rk[i];   /* key goes into share 0 only */
}

static void cipher(const uint8_t *rk, const uint8_t *i0, const uint8_t *i1,
                   uint8_t *o0, uint8_t *o1, const uint8_t *rnd, int dec)
{
    uint8_t a[16], b[16];
    int round;
    init_tables();
    memcpy(a, i0, 16);
    memcpy(b, i1, 16);
    if (!dec) {
        add_rk(a, rk);
        for (round = 1; round <= 10; round++) {
            sub_bytes(a, b, SB, rnd, round);
            shift_rows(a, 0); shift_rows(b, 0);
            if (round < 10) { mix_columns(a, 0); mix_columns(b, 0); }
            add_rk(a, rk + 16 * round);
        }
    } else {
        add_rk(a, rk + 160);
        for (round = 9; round >= 0; round--) {
            shift_rows(a, 1); shift_rows(b, 1);
            sub_bytes(a, b, ISB, rnd, round);
            add_rk(a, rk + 16 * round);
            if (round > 0) { mix_columns(a, 1); mix_columns(b, 1); }
        }
    }
    memcpy(o0, a, 16);
    memcpy(o1, b, 16);
}

void aes_encrypt_block_masked(const uint8_t round_keys[AES_ROUND_KEY_BYTES],
                              const uint8_t in_share0[AES_BLOCK_BYTES],
                              const uint8_t in_share1[AES_BLOCK_BYTES],
                              uint8_t out_share0[AES_BLOCK_BYTES],
                              uint8_t out_share1[AES_BLOCK_BYTES],
                              const uint8_t rnd[AES_BLOCK_BYTES])
{
    cipher(round_keys, in_share0, in_share1, out_share0, out_share1, rnd, 0);
}

void aes_decrypt_block_masked(const uint8_t round_keys[AES_ROUND_KEY_BYTES],
                              const uint8_t in_share0[AES_BLOCK_BYTES],
                              const uint8_t in_share1[AES_BLOCK_BYTES],
                              uint8_t out_share0[AES_BLOCK_BYTES],
                              uint8_t out_share1[AES_BLOCK_BYTES],
                              const uint8_t rnd[AES_BLOCK_BYTES])
{
    cipher(round_keys, in_share0, in_share1, out_share0, out_share1, rnd, 1);
}
