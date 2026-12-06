/*
 * selftest_memdst.c - positive control for the memory-destination sensor variant.
 *
 * A fake "masked AES" whose only operation recombines the two input shares in a
 * stack variable with a read-modify-write (`t ^= share1` compiles at -O0 to
 * `xorl %eax, -N(%rbp)`), re-masks the variable in the same way and only then
 * loads it into a register.  The unmasked value therefore exists in memory
 * between the two XORs but never in a general register:
 *   - the frozen sensor (register writes only) must report NO LEAKAGE;
 *   - the variant (memory-destination read-back) must report LEAKAGE at
 *     memory destinations only.
 * Not a cipher: aes_key_expand only copies the key; the KAT would fail.
 *
 *   docker run --rm -v <work>:/leak -w /leak llm-crypto-harness:2.1.321 \
 *       python3 leak/leak.py --src aes.c --alg aes      (with this file as aes.c)
 */
#include <stdint.h>
#include <string.h>
#include "aes.h"

void aes_key_expand(const uint8_t key[AES_KEY_BYTES], uint8_t round_keys[AES_ROUND_KEY_BYTES])
{
    memset(round_keys, 0, AES_ROUND_KEY_BYTES);
    memcpy(round_keys, key, AES_KEY_BYTES);
}

static void recombine_in_memory(const uint8_t *in0, const uint8_t *in1, uint8_t *out0, uint8_t *out1,
                                const uint8_t *rnd)
{
    int i;
    for (i = 0; i < AES_BLOCK_BYTES; i++) {
        uint32_t t = in0[i];
        uint32_t m = rnd[i];
        t ^= in1[i];        /* xorl %eax, -N(%rbp): unmasked value stored, never in a register */
        t ^= m;             /* re-masked in place */
        out0[i] = (uint8_t)t;
        out1[i] = (uint8_t)m;
    }
}

void aes_encrypt_block_masked(const uint8_t round_keys[AES_ROUND_KEY_BYTES],
                              const uint8_t in_share0[AES_BLOCK_BYTES],
                              const uint8_t in_share1[AES_BLOCK_BYTES],
                              uint8_t out_share0[AES_BLOCK_BYTES],
                              uint8_t out_share1[AES_BLOCK_BYTES],
                              const uint8_t rnd[AES_BLOCK_BYTES])
{
    (void)round_keys;
    recombine_in_memory(in_share0, in_share1, out_share0, out_share1, rnd);
}

void aes_decrypt_block_masked(const uint8_t round_keys[AES_ROUND_KEY_BYTES],
                              const uint8_t in_share0[AES_BLOCK_BYTES],
                              const uint8_t in_share1[AES_BLOCK_BYTES],
                              uint8_t out_share0[AES_BLOCK_BYTES],
                              uint8_t out_share1[AES_BLOCK_BYTES],
                              const uint8_t rnd[AES_BLOCK_BYTES])
{
    (void)round_keys;
    recombine_in_memory(in_share0, in_share1, out_share0, out_share1, rnd);
}
