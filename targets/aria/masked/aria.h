/*
 * aria.h - ARIA-128 ECB block cipher interface (masked target).
 * DO NOT MODIFY THIS FILE.
 */
#ifndef ARIA_H
#define ARIA_H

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
void aria_encrypt_block_masked(const uint8_t round_keys[ARIA_ROUND_KEY_BYTES],
                               const uint8_t in_share0[ARIA_BLOCK_BYTES],
                               const uint8_t in_share1[ARIA_BLOCK_BYTES],
                               uint8_t out_share0[ARIA_BLOCK_BYTES],
                               uint8_t out_share1[ARIA_BLOCK_BYTES],
                               const uint8_t rnd[ARIA_BLOCK_BYTES]);

void aria_decrypt_block_masked(const uint8_t round_keys[ARIA_ROUND_KEY_BYTES],
                               const uint8_t in_share0[ARIA_BLOCK_BYTES],
                               const uint8_t in_share1[ARIA_BLOCK_BYTES],
                               uint8_t out_share0[ARIA_BLOCK_BYTES],
                               uint8_t out_share1[ARIA_BLOCK_BYTES],
                               const uint8_t rnd[ARIA_BLOCK_BYTES]);

#endif /* ARIA_H */
