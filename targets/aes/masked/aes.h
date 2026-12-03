/*
 * aes.h - AES-128 ECB block cipher interface (masked target).
 * DO NOT MODIFY THIS FILE.
 */
#ifndef AES_H
#define AES_H

#include <stdint.h>

#define AES_BLOCK_BYTES     16
#define AES_KEY_BYTES       16
#define AES_ROUNDS          10
#define AES_ROUND_KEY_BYTES 176   /* (AES_ROUNDS + 1) * 16 */

/*
 * Expand the 16-byte cipher key into the 11 round keys.
 *
 * round_keys layout: the 44 key-schedule words w[0] .. w[43] of FIPS-197
 * section 5.2, in order, each word stored as 4 bytes with the most
 * significant byte first.  Equivalently, bytes [16*r .. 16*r+15] hold round
 * key r (r = 0 is the original cipher key, r = 10 is the final round key),
 * in the same byte order in which it is XORed onto the state column by
 * column (state byte s[row][col] receives round_keys[16*r + 4*col + row]).
 */
void aes_key_expand(const uint8_t key[AES_KEY_BYTES],
                    uint8_t round_keys[AES_ROUND_KEY_BYTES]);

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
void aes_encrypt_block_masked(const uint8_t round_keys[AES_ROUND_KEY_BYTES],
                              const uint8_t in_share0[AES_BLOCK_BYTES],
                              const uint8_t in_share1[AES_BLOCK_BYTES],
                              uint8_t out_share0[AES_BLOCK_BYTES],
                              uint8_t out_share1[AES_BLOCK_BYTES],
                              const uint8_t rnd[AES_BLOCK_BYTES]);

void aes_decrypt_block_masked(const uint8_t round_keys[AES_ROUND_KEY_BYTES],
                              const uint8_t in_share0[AES_BLOCK_BYTES],
                              const uint8_t in_share1[AES_BLOCK_BYTES],
                              uint8_t out_share0[AES_BLOCK_BYTES],
                              uint8_t out_share1[AES_BLOCK_BYTES],
                              const uint8_t rnd[AES_BLOCK_BYTES]);

#endif /* AES_H */
