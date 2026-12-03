/*
 * aria.h - ARIA-128 ECB block cipher interface (AVX2 target: adds multi-block functions).
 * DO NOT MODIFY THIS FILE.
 */
#ifndef ARIA_H
#define ARIA_H

#include <stddef.h>
#include <stdint.h>

#define ARIA_BLOCK_BYTES     16
#define ARIA_KEY_BYTES       16
#define ARIA_ROUNDS          12
#define ARIA_ROUND_KEY_BYTES 208   /* (ARIA_ROUNDS + 1) * 16 */

/*
 * Expand the 16-byte master key into the 13 encryption round keys.
 *
 * round_keys layout: ek1, ek2, ..., ek13 of the 128-bit-key ARIA key
 * schedule, in order, 16 bytes each, most significant byte first
 * (ek1 occupies bytes 0..15, ek13 occupies bytes 192..207).
 * Decryption round keys are NOT stored here; aria_decrypt_block must derive
 * them from the encryption round keys.
 *
 * Byte order: a 128-bit value is always represented as 16 bytes with the
 * most significant byte at index 0.
 */
void aria_key_expand(const uint8_t key[ARIA_KEY_BYTES],
                     uint8_t round_keys[ARIA_ROUND_KEY_BYTES]);

/*
 * Encrypt / decrypt exactly one 16-byte block (ECB, no padding).
 * `in` and `out` may point to the same buffer.
 */
void aria_encrypt_block(const uint8_t round_keys[ARIA_ROUND_KEY_BYTES],
                        const uint8_t in[ARIA_BLOCK_BYTES],
                        uint8_t out[ARIA_BLOCK_BYTES]);

void aria_decrypt_block(const uint8_t round_keys[ARIA_ROUND_KEY_BYTES],
                        const uint8_t in[ARIA_BLOCK_BYTES],
                        uint8_t out[ARIA_BLOCK_BYTES]);

/*
 * Multi-block ECB (AVX2 target only).  Encrypt / decrypt `nblocks`
 * consecutive 16-byte blocks from `in` to `out`.  `nblocks` may be any value
 * including 0 and values that are not a multiple of the vector width; the
 * result must be identical to calling the single-block function on every
 * block.  `in` and `out` may point to the same buffer.  These two functions
 * are what the benchmark measures.
 */
void aria_encrypt_blocks(const uint8_t round_keys[ARIA_ROUND_KEY_BYTES],
                        const uint8_t *in, uint8_t *out, size_t nblocks);

void aria_decrypt_blocks(const uint8_t round_keys[ARIA_ROUND_KEY_BYTES],
                        const uint8_t *in, uint8_t *out, size_t nblocks);

#endif /* ARIA_H */
