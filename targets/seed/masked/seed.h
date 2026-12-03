/*
 * seed.h - SEED-128 ECB block cipher interface (masked target).
 * DO NOT MODIFY THIS FILE.
 */
#ifndef SEED_H
#define SEED_H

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
 * Masked (first-order Boolean masking) encryption / decryption of exactly one
 * 16-byte block (ECB, no padding).
 *
 * Every 16-byte value crosses this interface as two Boolean shares whose XOR
 * is the actual value:
 *   plaintext  = in_share0  ^ in_share1     (in_share1 is uniformly random)
 *   ciphertext = out_share0 ^ out_share1    (the caller XORs them together)
 * for encryption, and the same with ciphertext in / plaintext out for
 * decryption.  `rnd` holds 16 further uniformly random bytes for the
 * implementation's own use (for example to refresh masks or to mask a table).
 * The caller draws fresh random bytes for in_share1 and rnd on every call.
 *
 * Requirements: the recombined result must not depend on the random bytes,
 * and no intermediate value that depends on the plaintext or ciphertext may
 * ever exist unmasked: the two shares of a value must never be combined, and
 * no memory address or branch may depend on an unmasked sensitive value.
 * Key expansion is not masked (the round keys are stored in clear).
 * The output buffers do not overlap the input buffers.
 */
void seed_encrypt_block_masked(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                               const uint8_t in_share0[SEED_BLOCK_BYTES],
                               const uint8_t in_share1[SEED_BLOCK_BYTES],
                               uint8_t out_share0[SEED_BLOCK_BYTES],
                               uint8_t out_share1[SEED_BLOCK_BYTES],
                               const uint8_t rnd[SEED_BLOCK_BYTES]);

void seed_decrypt_block_masked(const uint8_t round_keys[SEED_ROUND_KEY_BYTES],
                               const uint8_t in_share0[SEED_BLOCK_BYTES],
                               const uint8_t in_share1[SEED_BLOCK_BYTES],
                               uint8_t out_share0[SEED_BLOCK_BYTES],
                               uint8_t out_share1[SEED_BLOCK_BYTES],
                               const uint8_t rnd[SEED_BLOCK_BYTES]);

#endif /* SEED_H */
