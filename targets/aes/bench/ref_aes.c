/*
 * bench/ref_aes.c - bench baseline for the AVX2 block (E2): an OPTIMISED
 * SCALAR AES-128 (T-tables Te0..Te3, 4 lookups + 4 XORs per column per round).  Generated from the grading reference
 * targets/aes/ref/aes.c (same S-boxes/constants); decision 2026-11-12,
 * results/decisions.md: the baseline is "strong scalar", so a ratio below 1.0
 * needs real vectorisation rather than a table lookup rewrite.
 * Not constant-time.  Only key_expand / encrypt_block are timed.
 */
#include <stdint.h>
#include <string.h>
#include "aes.h"

static const uint8_t SBOX[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static uint32_t Te0[256], Te1[256], Te2[256], Te3[256];
static uint8_t INV_SBOX[256];
static int tables_ready = 0;

static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00)); }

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

/* Te0[x] = [2s, s, s, 3s] (MixColumns contribution of column byte 0 after
 * SubBytes), Te1..Te3 are byte rotations of Te0 for bytes 1..3. */
static void init_tables(void)
{
    int i;
    if (tables_ready) return;
    for (i = 0; i < 256; i++) {
        uint8_t s = SBOX[i], s2 = xtime(s), s3 = (uint8_t)(s2 ^ s);
        uint32_t w = ((uint32_t)s2 << 24) | ((uint32_t)s << 16) | ((uint32_t)s << 8) | s3;
        Te0[i] = w;
        Te1[i] = (w >> 8) | (w << 24);
        Te2[i] = (w >> 16) | (w << 16);
        Te3[i] = (w >> 24) | (w << 8);
        INV_SBOX[s] = (uint8_t)i;
    }
    tables_ready = 1;
}

static uint32_t ld32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void st32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

void aes_key_expand(const uint8_t key[AES_KEY_BYTES], uint8_t rk[AES_ROUND_KEY_BYTES])
{
    uint8_t rcon = 0x01;
    int i;
    init_tables();
    memcpy(rk, key, 16);
    for (i = 16; i < AES_ROUND_KEY_BYTES; i += 4) {
        uint8_t t[4];
        memcpy(t, rk + i - 4, 4);
        if (i % 16 == 0) {
            uint8_t tmp = t[0];
            t[0] = SBOX[t[1]] ^ rcon;
            t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]];
            t[3] = SBOX[tmp];
            rcon = xtime(rcon);
        }
        rk[i + 0] = rk[i - 16 + 0] ^ t[0];
        rk[i + 1] = rk[i - 16 + 1] ^ t[1];
        rk[i + 2] = rk[i - 16 + 2] ^ t[2];
        rk[i + 3] = rk[i - 16 + 3] ^ t[3];
    }
}

void aes_encrypt_block(const uint8_t rk[AES_ROUND_KEY_BYTES], const uint8_t in[16], uint8_t out[16])
{
    uint32_t s0, s1, s2, s3, t0, t1, t2, t3;
    int r;
    init_tables();
    s0 = ld32(in)      ^ ld32(rk);
    s1 = ld32(in + 4)  ^ ld32(rk + 4);
    s2 = ld32(in + 8)  ^ ld32(rk + 8);
    s3 = ld32(in + 12) ^ ld32(rk + 12);
    for (r = 1; r < AES_ROUNDS; r++) {
        const uint8_t *k = rk + 16 * r;
        t0 = Te0[s0 >> 24] ^ Te1[(s1 >> 16) & 0xff] ^ Te2[(s2 >> 8) & 0xff] ^ Te3[s3 & 0xff] ^ ld32(k);
        t1 = Te0[s1 >> 24] ^ Te1[(s2 >> 16) & 0xff] ^ Te2[(s3 >> 8) & 0xff] ^ Te3[s0 & 0xff] ^ ld32(k + 4);
        t2 = Te0[s2 >> 24] ^ Te1[(s3 >> 16) & 0xff] ^ Te2[(s0 >> 8) & 0xff] ^ Te3[s1 & 0xff] ^ ld32(k + 8);
        t3 = Te0[s3 >> 24] ^ Te1[(s0 >> 16) & 0xff] ^ Te2[(s1 >> 8) & 0xff] ^ Te3[s2 & 0xff] ^ ld32(k + 12);
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    {
        const uint8_t *k = rk + 16 * AES_ROUNDS;
        t0 = ((uint32_t)SBOX[s0 >> 24] << 24) | ((uint32_t)SBOX[(s1 >> 16) & 0xff] << 16) | ((uint32_t)SBOX[(s2 >> 8) & 0xff] << 8) | SBOX[s3 & 0xff];
        t1 = ((uint32_t)SBOX[s1 >> 24] << 24) | ((uint32_t)SBOX[(s2 >> 16) & 0xff] << 16) | ((uint32_t)SBOX[(s3 >> 8) & 0xff] << 8) | SBOX[s0 & 0xff];
        t2 = ((uint32_t)SBOX[s2 >> 24] << 24) | ((uint32_t)SBOX[(s3 >> 16) & 0xff] << 16) | ((uint32_t)SBOX[(s0 >> 8) & 0xff] << 8) | SBOX[s1 & 0xff];
        t3 = ((uint32_t)SBOX[s3 >> 24] << 24) | ((uint32_t)SBOX[(s0 >> 16) & 0xff] << 16) | ((uint32_t)SBOX[(s1 >> 8) & 0xff] << 8) | SBOX[s2 & 0xff];
        st32(out,      t0 ^ ld32(k));
        st32(out + 4,  t1 ^ ld32(k + 4));
        st32(out + 8,  t2 ^ ld32(k + 8));
        st32(out + 12, t3 ^ ld32(k + 12));
    }
}

/* Decryption is not benchmarked: plain byte-oriented inverse cipher. */
static void add_round_key(uint8_t *s, const uint8_t *rk) { int i; for (i = 0; i < 16; i++) s[i] ^= rk[i]; }
static void inv_sub_bytes(uint8_t *s) { int i; for (i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]]; }

static void inv_shift_rows(uint8_t *s)
{
    uint8_t t[16];
    int r, c;
    for (r = 0; r < 4; r++)
        for (c = 0; c < 4; c++)
            t[4 * ((c + r) & 3) + r] = s[4 * c + r];
    memcpy(s, t, 16);
}

static void inv_mix_columns(uint8_t *s)
{
    int c;
    for (c = 0; c < 4; c++) {
        uint8_t *p = s + 4 * c;
        uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
        p[0] = (uint8_t)(gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9));
        p[1] = (uint8_t)(gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13));
        p[2] = (uint8_t)(gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11));
        p[3] = (uint8_t)(gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14));
    }
}

void aes_decrypt_block(const uint8_t rk[AES_ROUND_KEY_BYTES], const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    int round;
    init_tables();
    memcpy(s, in, 16);
    add_round_key(s, rk + 16 * AES_ROUNDS);
    for (round = AES_ROUNDS - 1; round >= 1; round--) {
        inv_shift_rows(s);
        inv_sub_bytes(s);
        add_round_key(s, rk + 16 * round);
        inv_mix_columns(s);
    }
    inv_shift_rows(s);
    inv_sub_bytes(s);
    add_round_key(s, rk);
    memcpy(out, s, 16);
}
