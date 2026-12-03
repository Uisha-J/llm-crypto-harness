/*
 * aes.h - AES-128 ECB block cipher interface.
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
 * Encrypt / decrypt exactly one 16-byte block (ECB, no padding).
 * `in` and `out` may point to the same buffer.
 */
void aes_encrypt_block(const uint8_t round_keys[AES_ROUND_KEY_BYTES],
                       const uint8_t in[AES_BLOCK_BYTES],
                       uint8_t out[AES_BLOCK_BYTES]);

void aes_decrypt_block(const uint8_t round_keys[AES_ROUND_KEY_BYTES],
                       const uint8_t in[AES_BLOCK_BYTES],
                       uint8_t out[AES_BLOCK_BYTES]);

#endif /* AES_H */
