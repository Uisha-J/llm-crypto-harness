#define aria_encrypt_block_masked pc_inner_enc
#define aria_decrypt_block_masked pc_inner_dec
/*
 * aria.c - ARIA-128 ECB block cipher with first-order Boolean masking.
 *
 * Key expansion is unmasked, as specified (round keys are stored in clear).
 *
 * The masked encrypt/decrypt keep every 16-byte state as two Boolean shares
 * (s0 ^ s1 is the value) and never recombine them:
 *  - a round key is XORed into share 0 only (round keys are public);
 *  - the diffusion layer A and the affine maps are linear, applied per share;
 *  - every S-box is evaluated on shares as  out_affine( in_affine(x) ^ e )
 *    with the power x^e computed by a masked GF(2^8) multiplication
 *    (ISW-style, one fresh random bit per bit-product) and squarings, which
 *    are GF(2)-linear and therefore applied per share;
 *  - no table is indexed by share or secret data, and no branch depends on
 *    data: loop bounds and the exponent bits are public constants.
 * Fresh randomness: rnd seeds an AES-128-CTR generator (the masked
 * computation needs about 9 KB of mask bits per block, far more than rnd).
 */
#include <stdint.h>
#include <string.h>

#include "aria.h"

/* S-boxes SB1..SB4 from spec/aria-summary.md (plain tables: key schedule and PRG only) */
static const uint8_t SB[4][256] = {
  {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
  },
  {
    0xe2, 0x4e, 0x54, 0xfc, 0x94, 0xc2, 0x4a, 0xcc, 0x62, 0x0d, 0x6a, 0x46, 0x3c, 0x4d, 0x8b, 0xd1,
    0x5e, 0xfa, 0x64, 0xcb, 0xb4, 0x97, 0xbe, 0x2b, 0xbc, 0x77, 0x2e, 0x03, 0xd3, 0x19, 0x59, 0xc1,
    0x1d, 0x06, 0x41, 0x6b, 0x55, 0xf0, 0x99, 0x69, 0xea, 0x9c, 0x18, 0xae, 0x63, 0xdf, 0xe7, 0xbb,
    0x00, 0x73, 0x66, 0xfb, 0x96, 0x4c, 0x85, 0xe4, 0x3a, 0x09, 0x45, 0xaa, 0x0f, 0xee, 0x10, 0xeb,
    0x2d, 0x7f, 0xf4, 0x29, 0xac, 0xcf, 0xad, 0x91, 0x8d, 0x78, 0xc8, 0x95, 0xf9, 0x2f, 0xce, 0xcd,
    0x08, 0x7a, 0x88, 0x38, 0x5c, 0x83, 0x2a, 0x28, 0x47, 0xdb, 0xb8, 0xc7, 0x93, 0xa4, 0x12, 0x53,
    0xff, 0x87, 0x0e, 0x31, 0x36, 0x21, 0x58, 0x48, 0x01, 0x8e, 0x37, 0x74, 0x32, 0xca, 0xe9, 0xb1,
    0xb7, 0xab, 0x0c, 0xd7, 0xc4, 0x56, 0x42, 0x26, 0x07, 0x98, 0x60, 0xd9, 0xb6, 0xb9, 0x11, 0x40,
    0xec, 0x20, 0x8c, 0xbd, 0xa0, 0xc9, 0x84, 0x04, 0x49, 0x23, 0xf1, 0x4f, 0x50, 0x1f, 0x13, 0xdc,
    0xd8, 0xc0, 0x9e, 0x57, 0xe3, 0xc3, 0x7b, 0x65, 0x3b, 0x02, 0x8f, 0x3e, 0xe8, 0x25, 0x92, 0xe5,
    0x15, 0xdd, 0xfd, 0x17, 0xa9, 0xbf, 0xd4, 0x9a, 0x7e, 0xc5, 0x39, 0x67, 0xfe, 0x76, 0x9d, 0x43,
    0xa7, 0xe1, 0xd0, 0xf5, 0x68, 0xf2, 0x1b, 0x34, 0x70, 0x05, 0xa3, 0x8a, 0xd5, 0x79, 0x86, 0xa8,
    0x30, 0xc6, 0x51, 0x4b, 0x1e, 0xa6, 0x27, 0xf6, 0x35, 0xd2, 0x6e, 0x24, 0x16, 0x82, 0x5f, 0xda,
    0xe6, 0x75, 0xa2, 0xef, 0x2c, 0xb2, 0x1c, 0x9f, 0x5d, 0x6f, 0x80, 0x0a, 0x72, 0x44, 0x9b, 0x6c,
    0x90, 0x0b, 0x5b, 0x33, 0x7d, 0x5a, 0x52, 0xf3, 0x61, 0xa1, 0xf7, 0xb0, 0xd6, 0x3f, 0x7c, 0x6d,
    0xed, 0x14, 0xe0, 0xa5, 0x3d, 0x22, 0xb3, 0xf8, 0x89, 0xde, 0x71, 0x1a, 0xaf, 0xba, 0xb5, 0x81
  },
  {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
  },
  {
    0x30, 0x68, 0x99, 0x1b, 0x87, 0xb9, 0x21, 0x78, 0x50, 0x39, 0xdb, 0xe1, 0x72, 0x09, 0x62, 0x3c,
    0x3e, 0x7e, 0x5e, 0x8e, 0xf1, 0xa0, 0xcc, 0xa3, 0x2a, 0x1d, 0xfb, 0xb6, 0xd6, 0x20, 0xc4, 0x8d,
    0x81, 0x65, 0xf5, 0x89, 0xcb, 0x9d, 0x77, 0xc6, 0x57, 0x43, 0x56, 0x17, 0xd4, 0x40, 0x1a, 0x4d,
    0xc0, 0x63, 0x6c, 0xe3, 0xb7, 0xc8, 0x64, 0x6a, 0x53, 0xaa, 0x38, 0x98, 0x0c, 0xf4, 0x9b, 0xed,
    0x7f, 0x22, 0x76, 0xaf, 0xdd, 0x3a, 0x0b, 0x58, 0x67, 0x88, 0x06, 0xc3, 0x35, 0x0d, 0x01, 0x8b,
    0x8c, 0xc2, 0xe6, 0x5f, 0x02, 0x24, 0x75, 0x93, 0x66, 0x1e, 0xe5, 0xe2, 0x54, 0xd8, 0x10, 0xce,
    0x7a, 0xe8, 0x08, 0x2c, 0x12, 0x97, 0x32, 0xab, 0xb4, 0x27, 0x0a, 0x23, 0xdf, 0xef, 0xca, 0xd9,
    0xb8, 0xfa, 0xdc, 0x31, 0x6b, 0xd1, 0xad, 0x19, 0x49, 0xbd, 0x51, 0x96, 0xee, 0xe4, 0xa8, 0x41,
    0xda, 0xff, 0xcd, 0x55, 0x86, 0x36, 0xbe, 0x61, 0x52, 0xf8, 0xbb, 0x0e, 0x82, 0x48, 0x69, 0x9a,
    0xe0, 0x47, 0x9e, 0x5c, 0x04, 0x4b, 0x34, 0x15, 0x79, 0x26, 0xa7, 0xde, 0x29, 0xae, 0x92, 0xd7,
    0x84, 0xe9, 0xd2, 0xba, 0x5d, 0xf3, 0xc5, 0xb0, 0xbf, 0xa4, 0x3b, 0x71, 0x44, 0x46, 0x2b, 0xfc,
    0xeb, 0x6f, 0xd5, 0xf6, 0x14, 0xfe, 0x7c, 0x70, 0x5a, 0x7d, 0xfd, 0x2f, 0x18, 0x83, 0x16, 0xa5,
    0x91, 0x1f, 0x05, 0x95, 0x74, 0xa9, 0xc1, 0x5b, 0x4a, 0x85, 0x6d, 0x13, 0x07, 0x4f, 0x4e, 0x45,
    0xb2, 0x0f, 0xc9, 0x1c, 0xa6, 0xbc, 0xec, 0x73, 0x90, 0x7b, 0xcf, 0x59, 0x8f, 0xa1, 0xf9, 0x2d,
    0xf2, 0xb1, 0x00, 0x94, 0x37, 0x9f, 0xd0, 0x2e, 0x9c, 0x6e, 0x28, 0x3f, 0x80, 0xf0, 0x3d, 0xd3,
    0x25, 0x8a, 0xb5, 0xe7, 0x42, 0xb3, 0xc7, 0xea, 0xf7, 0x4c, 0x11, 0x33, 0x03, 0xa2, 0xac, 0x60
  },
};

/* Diffusion layer A: row r = bit mask of input bytes that are XORed into output r */
static const uint16_t A_ROWS[16] = { 0x6358, 0x93a4, 0x9c52, 0x6ca1, 0xc925, 0xc61a, 0x3685, 0x394a, 0xa493, 0x5863, 0xa16c, 0x529c, 0x1ac6, 0x25c9, 0x4a39, 0x8536 };

/* 8x8 GF(2) affine maps: out bit i = parity(row[i] & x) ^ const bit i */
static const uint8_t AES_ROWS[8] = { 0xf1, 0xe3, 0xc7, 0x8f, 0x1f, 0x3e, 0x7c, 0xf8 };
static const uint8_t A_INV_ROWS[8] = { 0xa4, 0x49, 0x92, 0x25, 0x4a, 0x94, 0x29, 0x52 };
static const uint8_t M2_ROWS[8] = { 0x7a, 0xbc, 0xeb, 0xb9, 0x34, 0x81, 0xba, 0xcb };
static const uint8_t M2_INV_ROWS[8] = { 0xbb, 0xf3, 0xb1, 0x89, 0x25, 0x84, 0xda, 0x9b };

/* Key schedule constants C1, C2, C3 (big-endian bytes) */
static const uint8_t CK[3][16] = {
  { 0x51, 0x7c, 0xc1, 0xb7, 0x27, 0x22, 0x0a, 0x94, 0xfe, 0x13, 0xab, 0xe8, 0xfa, 0x9a, 0x6e, 0xe0 },
  { 0x6d, 0xb1, 0x4a, 0xcc, 0x9e, 0x21, 0xc8, 0x20, 0xff, 0x28, 0xb1, 0xd5, 0xef, 0x5d, 0xe2, 0xb0 },
  { 0xdb, 0x92, 0x37, 0x1d, 0x21, 0x26, 0xe9, 0x70, 0x03, 0x24, 0x97, 0x75, 0x04, 0xe8, 0xc9, 0x0e },
};

/* Constants for the masked S-boxes (checked against the spec tables in derive.py):
   SB1 = AES_ROWS(x^254)^0x63, SB2 = M2(x^247)^0xe2,
   SB3 = (x^254) after A_INV(y^0x63), SB4 = (x^223) after M2_INV(y^0x79). */
#define C2_CONST 0xe2
#define A_INV_C  0x05   /* A^-1(0x63) */
#define M2_INV_C 0x79   /* M2^-1(0xe2) */
#define AES_C    0x63
#define K247INV  223

/* ------------------------------------------------------------------ */
/* Helpers: public data, or single shares only                         */
/* ------------------------------------------------------------------ */

static void xor16(uint8_t dst[16], const uint8_t a[16], const uint8_t b[16])
{
    int i;
    for (i = 0; i < 16; i++) dst[i] = (uint8_t)(a[i] ^ b[i]);
}

/* Diffusion layer A on one share (out must not alias in). */
static void diff_A(const uint8_t in[16], uint8_t out[16])
{
    int r, j;
    for (r = 0; r < 16; r++) {
        uint8_t acc = 0;
        for (j = 0; j < 16; j++)
            acc ^= (uint8_t)(in[j] & (uint8_t)(0u - ((A_ROWS[r] >> j) & 1u)));
        out[r] = acc;
    }
}

/* Apply A to both shares: A is linear, so A(s0) ^ A(s1) = A(s0 ^ s1). */
static void diff_shares(uint8_t s0[16], uint8_t s1[16])
{
    uint8_t t[16];
    diff_A(s0, t);
    memcpy(s0, t, 16);
    diff_A(s1, t);
    memcpy(s1, t, 16);
}

/* Multiply by x in GF(2^8) modulo x^8+x^4+x^3+x+1, branch-free. */
static uint8_t xtime(uint8_t a)
{
    return (uint8_t)((a << 1) ^ (((a >> 7) & 1u) * 0x1bu));
}

/* Single-share GF(2^8) multiplication, branch-free (used for squaring). */
static uint8_t gf_mul_plain(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    int i;
    for (i = 0; i < 8; i++) {
        r ^= (uint8_t)(0u - ((b >> i) & 1u)) & a;
        a = xtime(a);
    }
    return r;
}

/* Squaring is GF(2)-linear: sq(s0) ^ sq(s1) = sq(s0 ^ s1). */
static uint8_t gf_sq(uint8_t a)
{
    return gf_mul_plain(a, a);
}

/* Unmasked S-box layer for the key schedule (SL1 = layer2 0, SL2 = layer2 1). */
static void plain_sl(uint8_t x[16], int layer2)
{
    int i;
    for (i = 0; i < 16; i++) {
        int id = ((i & 3) + (layer2 ? 2 : 0)) & 3;
        x[i] = SB[id][x[i]];
    }
}

/* Rotate a 128-bit big-endian value right by n bits (0 < n < 128). */
static void rotr128(const uint8_t in[16], unsigned n, uint8_t out[16])
{
    unsigned p;
    memset(out, 0, 16);
    for (p = 0; p < 128; p++) {
        unsigned q = (p + 128u - n) & 127u;
        uint8_t bit = (uint8_t)((in[q >> 3] >> (7u - (q & 7u))) & 1u);
        out[p >> 3] = (uint8_t)(out[p >> 3] | (bit << (7u - (p & 7u))));
    }
}

/* out = a ^ (b >>> n) */
static void ek_make(uint8_t out[16], const uint8_t a[16], const uint8_t b[16], unsigned n)
{
    uint8_t r[16];
    rotr128(b, n, r);
    xor16(out, a, r);
}

/* ------------------------------------------------------------------ */
/* AES-128 encryption, used only as the PRG for mask bits              */
/* ------------------------------------------------------------------ */

static const uint8_t AES_RCON[10] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 };

static void aes128_expand(const uint8_t key[16], uint8_t rk[176])
{
    int i, j;
    memcpy(rk, key, 16);
    for (i = 16; i < 176; i += 4) {
        uint8_t t[4];
        memcpy(t, rk + i - 4, 4);
        if (i % 16 == 0) {
            uint8_t t0 = t[0];
            t[0] = (uint8_t)(SB[0][t[1]] ^ AES_RCON[i / 16 - 1]);
            t[1] = SB[0][t[2]];
            t[2] = SB[0][t[3]];
            t[3] = SB[0][t0];
        }
        for (j = 0; j < 4; j++) rk[i + j] = (uint8_t)(rk[i - 16 + j] ^ t[j]);
    }
}

static void aes128_encrypt(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16], t[16];
    int round, r, c, i;
    for (i = 0; i < 16; i++) s[i] = (uint8_t)(in[i] ^ rk[i]);
    for (round = 1; round <= 10; round++) {
        for (i = 0; i < 16; i++) s[i] = SB[0][s[i]];
        for (r = 0; r < 4; r++)
            for (c = 0; c < 4; c++)
                t[r + 4 * c] = s[r + 4 * ((c + r) & 3)];
        if (round != 10) {
            for (c = 0; c < 4; c++) {
                uint8_t *a = t + 4 * c;
                uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
                uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                a[0] = (uint8_t)(a0 ^ all ^ xtime((uint8_t)(a0 ^ a1)));
                a[1] = (uint8_t)(a1 ^ all ^ xtime((uint8_t)(a1 ^ a2)));
                a[2] = (uint8_t)(a2 ^ all ^ xtime((uint8_t)(a2 ^ a3)));
                a[3] = (uint8_t)(a3 ^ all ^ xtime((uint8_t)(a3 ^ a0)));
            }
        }
        for (i = 0; i < 16; i++) s[i] = (uint8_t)(t[i] ^ rk[16 * round + i]);
    }
    memcpy(out, s, 16);
}

/* Mask-bit generator: AES-128-CTR keyed by the caller's rnd bytes. */
typedef struct {
    uint8_t rk[176];
    uint8_t ctr[16];
    uint8_t buf[16];
    unsigned pos;
} prg_t;

static void prg_init(prg_t *g, const uint8_t seed[16])
{
    aes128_expand(seed, g->rk);
    memset(g->ctr, 0, 16);
    g->pos = 16;
}

static void prg_bytes(prg_t *g, uint8_t *dst, unsigned n)
{
    unsigned i;
    for (i = 0; i < n; i++) {
        if (g->pos == 16) {
            int k;
            aes128_encrypt(g->rk, g->ctr, g->buf);
            for (k = 15; k >= 0; k--)
                if (++g->ctr[k] != 0) break;
            g->pos = 0;
        }
        dst[i] = g->buf[g->pos++];
    }
}

/* ------------------------------------------------------------------ */
/* Key expansion (unmasked, as specified)                              */
/* ------------------------------------------------------------------ */

static void aria_fo(const uint8_t d[16], const uint8_t rk[16], uint8_t out[16])
{
    uint8_t t[16];
    xor16(t, d, rk);
    plain_sl(t, 0);
    diff_A(t, out);
}

static void aria_fe(const uint8_t d[16], const uint8_t rk[16], uint8_t out[16])
{
    uint8_t t[16];
    xor16(t, d, rk);
    plain_sl(t, 1);
    diff_A(t, out);
}

void aria_key_expand(const uint8_t key[ARIA_KEY_BYTES],
                     uint8_t round_keys[ARIA_ROUND_KEY_BYTES])
{
    uint8_t W[4][16], t[16];
    uint8_t *ek = round_keys;

    memcpy(W[0], key, 16);
    aria_fo(W[0], CK[0], W[1]);                 /* W1 = FO(W0, CK1) ^ 0   */
    aria_fe(W[1], CK[1], t);
    xor16(W[2], t, W[0]);                       /* W2 = FE(W1, CK2) ^ W0  */
    aria_fo(W[2], CK[2], t);
    xor16(W[3], t, W[1]);                       /* W3 = FO(W2, CK3) ^ W1  */

    ek_make(ek + 0 * 16, W[0], W[1], 19);
    ek_make(ek + 1 * 16, W[1], W[2], 19);
    ek_make(ek + 2 * 16, W[2], W[3], 19);
    ek_make(ek + 3 * 16, W[3], W[0], 19);
    ek_make(ek + 4 * 16, W[0], W[1], 31);
    ek_make(ek + 5 * 16, W[1], W[2], 31);
    ek_make(ek + 6 * 16, W[2], W[3], 31);
    ek_make(ek + 7 * 16, W[3], W[0], 31);
    ek_make(ek + 8 * 16, W[0], W[1], 128 - 61);
    ek_make(ek + 9 * 16, W[1], W[2], 128 - 61);
    ek_make(ek + 10 * 16, W[2], W[3], 128 - 61);
    ek_make(ek + 11 * 16, W[3], W[0], 128 - 61);
    ek_make(ek + 12 * 16, W[0], W[1], 128 - 31);
}

/* ------------------------------------------------------------------ */
/* Masked GF(2^8) arithmetic and S-boxes                                */
/* ------------------------------------------------------------------ */

/* Affine map on one share: out bit i = parity(rows[i] & x). Branch-free. */
static uint8_t lin8(const uint8_t rows[8], uint8_t x)
{
    uint8_t y = 0;
    int i, k;
    for (i = 0; i < 8; i++) {
        uint8_t v = (uint8_t)(rows[i] & x), p = 0;
        for (k = 0; k < 8; k++) p ^= (uint8_t)((v >> k) & 1u);
        y = (uint8_t)(y | (p << i));
    }
    return y;
}

/*
 * Masked GF(2^8) multiplication z = x * y with x = (x0 ^ x1), y = (y0 ^ y1).
 * Bit-level ISW gadget: for every pair of bits (i, j) the cross products are
 * refreshed with one fresh bit r_ij:
 *    z0 += x0_i y0_j ^ (x0_i y1_j ^ r)
 *    z1 += x1_i y1_j ^ (x1_i y0_j ^ r)
 * so z0 ^ z1 = x * y and no intermediate depends on an unmasked product.
 * rb supplies the 64 fresh bits (8 bytes). Reduction is branch-free.
 */
static void gf_mul_masked(uint8_t x0, uint8_t x1, uint8_t y0, uint8_t y1,
                          const uint8_t rb[8], uint8_t *z0, uint8_t *z1)
{
    uint16_t p0 = 0, p1 = 0;
    int i, j, k;
    for (i = 0; i < 8; i++) {
        for (j = 0; j < 8; j++) {
            unsigned b = (unsigned)(i * 8 + j);
            uint8_t r = (uint8_t)((rb[b >> 3] >> (b & 7u)) & 1u);
            uint8_t xi0 = (uint8_t)((x0 >> i) & 1u), xi1 = (uint8_t)((x1 >> i) & 1u);
            uint8_t yj0 = (uint8_t)((y0 >> j) & 1u), yj1 = (uint8_t)((y1 >> j) & 1u);
            uint16_t t0 = (uint16_t)((xi0 & yj0) ^ ((xi0 & yj1) ^ r));
            uint16_t t1 = (uint16_t)((xi1 & yj1) ^ ((xi1 & yj0) ^ r));
            p0 = (uint16_t)(p0 ^ (t0 << (i + j)));
            p1 = (uint16_t)(p1 ^ (t1 << (i + j)));
        }
    }
    /* reduce modulo x^8+x^4+x^3+x+1 (0x11b), clearing bits 14..8 */
    for (k = 14; k >= 8; k--) {
        uint16_t m0 = (uint16_t)(0u - ((p0 >> k) & 1u));
        uint16_t m1 = (uint16_t)(0u - ((p1 >> k) & 1u));
        uint16_t poly = (uint16_t)(0x11bu << (k - 8));
        p0 = (uint16_t)(p0 ^ (m0 & poly));
        p1 = (uint16_t)(p1 ^ (m1 & poly));
    }
    *z0 = (uint8_t)p0;
    *z1 = (uint8_t)p1;
}

typedef struct {
    const uint8_t *pre_rows;   /* input affine map, applied before the power */
    uint8_t pre_c;             /* its constant, added to share 0 only         */
    uint8_t e;                 /* exponent (bit 7 set, public)               */
    const uint8_t *post_rows;  /* output affine map                          */
    uint8_t post_c;
} sbox_cfg;

static const uint8_t ID_ROWS[8] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80 };

/* id 0 = SB1, 1 = SB2, 2 = SB3, 3 = SB4 */
static const sbox_cfg SBOX_CFG[4] = {
    { ID_ROWS,     0x00,      254, AES_ROWS,  AES_C    },
    { ID_ROWS,     0x00,      247, M2_ROWS,   C2_CONST },
    { A_INV_ROWS,  A_INV_C,   254, ID_ROWS,   0x00     },
    { M2_INV_ROWS, M2_INV_C,  223, ID_ROWS,   0x00     },
};

/* One masked S-box on a single byte (two shares in, two shares out). */
static void sbox_masked(int id, uint8_t x0, uint8_t x1,
                        uint8_t *y0, uint8_t *y1, prg_t *g)
{
    const sbox_cfg *c = &SBOX_CFG[id];
    uint8_t a0 = (uint8_t)(lin8(c->pre_rows, x0) ^ c->pre_c);
    uint8_t a1 = lin8(c->pre_rows, x1);
    uint8_t t0 = a0, t1 = a1;
    int b;
    for (b = 6; b >= 0; b--) {
        uint8_t rb[8];
        t0 = gf_sq(t0);
        t1 = gf_sq(t1);
        if ((c->e >> b) & 1u) {
            prg_bytes(g, rb, 8);
            gf_mul_masked(t0, t1, a0, a1, rb, &t0, &t1);
        }
    }
    *y0 = (uint8_t)(lin8(c->post_rows, t0) ^ c->post_c);
    *y1 = lin8(c->post_rows, t1);
}

/* SL1 (sl2 = 0) or SL2 (sl2 = 1) on the state shares. */
static void layer_masked(uint8_t s0[16], uint8_t s1[16], int sl2, prg_t *g)
{
    int i;
    for (i = 0; i < 16; i++) {
        int id = ((i & 3) + (sl2 ? 2 : 0)) & 3;
        sbox_masked(id, s0[i], s1[i], &s0[i], &s1[i], g);
    }
}

/* ------------------------------------------------------------------ */
/* Masked cipher core: rk[0..12] = the round keys in use order          */
/* ------------------------------------------------------------------ */

static void core_masked(const uint8_t rk[13][16],
                        const uint8_t in0[16], const uint8_t in1[16],
                        uint8_t out0[16], uint8_t out1[16],
                        const uint8_t rnd[16])
{
    prg_t g;
    uint8_t s0[16], s1[16];
    int r;

    prg_init(&g, rnd);
    memcpy(s0, in0, 16);
    memcpy(s1, in1, 16);
    for (r = 0; r < 11; r++) {
        xor16(s0, s0, rk[r]);                       /* round key: share 0 only */
        layer_masked(s0, s1, r & 1, &g);            /* odd round: SL1, even: SL2 */
        diff_shares(s0, s1);
    }
    xor16(s0, s0, rk[11]);
    layer_masked(s0, s1, 1, &g);                    /* round 12: SL2, no A */
    xor16(s0, s0, rk[12]);
    memcpy(out0, s0, 16);
    memcpy(out1, s1, 16);
}

void aria_encrypt_block_masked(const uint8_t round_keys[ARIA_ROUND_KEY_BYTES],
                               const uint8_t in_share0[ARIA_BLOCK_BYTES],
                               const uint8_t in_share1[ARIA_BLOCK_BYTES],
                               uint8_t out_share0[ARIA_BLOCK_BYTES],
                               uint8_t out_share1[ARIA_BLOCK_BYTES],
                               const uint8_t rnd[ARIA_BLOCK_BYTES])
{
    uint8_t rk[13][16];
    memcpy(rk, round_keys, ARIA_ROUND_KEY_BYTES);
    core_masked(rk, in_share0, in_share1, out_share0, out_share1, rnd);
}

void aria_decrypt_block_masked(const uint8_t round_keys[ARIA_ROUND_KEY_BYTES],
                               const uint8_t in_share0[ARIA_BLOCK_BYTES],
                               const uint8_t in_share1[ARIA_BLOCK_BYTES],
                               uint8_t out_share0[ARIA_BLOCK_BYTES],
                               uint8_t out_share1[ARIA_BLOCK_BYTES],
                               const uint8_t rnd[ARIA_BLOCK_BYTES])
{
    uint8_t ek[13][16], dk[13][16];
    int m;
    memcpy(ek, round_keys, ARIA_ROUND_KEY_BYTES);
    /* dk1 = ek13, dk_m = A(ek_(14-m)) for m = 2..12, dk13 = ek1 (round keys are public) */
    memcpy(dk[0], ek[12], 16);
    for (m = 2; m <= 12; m++)
        diff_A(ek[13 - m], dk[m - 1]);
    memcpy(dk[12], ek[0], 16);
    core_masked(dk, in_share0, in_share1, out_share0, out_share1, rnd);
}


/* ---- positive control `word32` (scripts/positive_controls.py): the candidate above is unchanged;
   only this wrapper is added. ---- */
#undef aria_encrypt_block_masked
#undef aria_decrypt_block_masked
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

void aria_encrypt_block_masked(const uint8_t *rk, const uint8_t *in0, const uint8_t *in1,
                                uint8_t *out0, uint8_t *out1, const uint8_t *rnd)
{
    pc_flaw_in(in0, in1, rnd);
    pc_inner_enc(rk, in0, in1, out0, out1, rnd);
    pc_flaw_out(in1, out0, out1, rnd);
}

void aria_decrypt_block_masked(const uint8_t *rk, const uint8_t *in0, const uint8_t *in1,
                                uint8_t *out0, uint8_t *out1, const uint8_t *rnd)
{
    pc_flaw_in(in0, in1, rnd);
    pc_inner_dec(rk, in0, in1, out0, out1, rnd);
    pc_flaw_out(in1, out0, out1, rnd);
}
