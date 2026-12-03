/*
 * seed.h - SEED-128 ECB block cipher interface (AVX2 target: adds multi-block functions).
 * DO NOT MODIFY THIS FILE.
 */
#ifndef SEED_H
#define SEED_H

#include <stddef.h>
#include <stdint.h>

#define SEED_BLOCK_BYTES     16
#define SEED_KEY_BYTES       16
#define SEED_ROUNDS          16
#define SEED_ROUND_KEY_BYTES 128   /* SEED_ROUNDS * 8 */

/*
 * Expand the 16-byte key into the 16 round subkeys.
 *
 * round_keys layout: for round i = 1..16, bytes [8*(i-1) .. 8*(i-1)+3] hold
 * K_i,0 and bytes [8*(i-1)+4 .. 8*(i-1)+7] hold K_i,1, each as a 32-bit
 * value with the most significant byte first.
 *
 * Byte order: the 128-bit key is split into 32-bit words
 * Key0 || Key1 || Key2 || Key3 where Key0 = key[0..3] with key[0] the most
 * significant byte.  A 128-bit block is L || R with L = in[0..7] (the most
 * significant 64 bits) and R = in[8..15]; within each half, L0 = in[0..3],
 * L1 = in[4..7], R0 = in[8..11], R1 = in[12..15], most significant byte
 * first.
 */
void seed_key_expand(const uint8_t key[SEED_KEY_BYTES],
                     uint8_t round_keys[SEED_ROUND_KEY_BYTES]);

/*
 * Encrypt / decrypt exactly one 16-byte block (ECB, no padding).
 * `in` and `out` may point to the same buffer.
 */
void seed_encrypt_block(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                        const uint8_t in[SEED_BLOCK_BYTES],
                        uint8_t out[SEED_BLOCK_BYTES]);

void seed_decrypt_block(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                        const uint8_t in[SEED_BLOCK_BYTES],
                        uint8_t out[SEED_BLOCK_BYTES]);

/*
 * Multi-block ECB (AVX2 target only).  Encrypt / decrypt `nblocks`
 * consecutive 16-byte blocks from `in` to `out`.  `nblocks` may be any value
 * including 0 and values that are not a multiple of the vector width; the
 * result must be identical to calling the single-block function on every
 * block.  `in` and `out` may point to the same buffer.  These two functions
 * are what the benchmark measures.
 */
void seed_encrypt_blocks(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                        const uint8_t *in, uint8_t *out, size_t nblocks);

void seed_decrypt_blocks(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                        const uint8_t *in, uint8_t *out, size_t nblocks);

#endif /* SEED_H */
