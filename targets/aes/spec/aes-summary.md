# AES-128 specification summary (FIPS-197)

This is a condensed description of the Advanced Encryption Standard with a
128-bit key, sufficient to implement `aes.h`. It contains no test vectors.

## Parameters

| item | value |
|---|---|
| block size | 128 bits (16 bytes) |
| key size | 128 bits (16 bytes) |
| number of rounds `Nr` | 10 |
| key schedule words | 44 words of 32 bits (`Nb * (Nr + 1)` with `Nb = 4`) |
| field | GF(2^8) with irreducible polynomial `x^8 + x^4 + x^3 + x + 1` (0x11b) |

## State and byte order

The 16 input bytes `in[0..15]` are placed **column by column** into a 4x4
byte matrix called the state: `s[r][c] = in[r + 4*c]` for row `r` and column
`c` (so `in[0..3]` is the first column). Output is read out in the same order:
`out[r + 4*c] = s[r][c]`.

A 32-bit word is 4 bytes, most significant byte first. Each column of the
state is one word.

## Encryption

```
state = in
AddRoundKey(state, roundkey[0])
for round = 1 .. 9:
    SubBytes(state)
    ShiftRows(state)
    MixColumns(state)
    AddRoundKey(state, roundkey[round])
SubBytes(state)
ShiftRows(state)
AddRoundKey(state, roundkey[10])
out = state
```

### SubBytes

Replace every byte with `SBOX[byte]`. The S-box is the composition of the
multiplicative inverse in GF(2^8) (with 0 mapped to 0) and the affine
transformation `b'_i = b_i ^ b_(i+4) ^ b_(i+5) ^ b_(i+6) ^ b_(i+7) ^ c_i`
with `c = 0x63`. The resulting table (row = high nibble, column = low nibble):

|     | x0 | x1 | x2 | x3 | x4 | x5 | x6 | x7 | x8 | x9 | xa | xb | xc | xd | xe | xf |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0x | 63 | 7c | 77 | 7b | f2 | 6b | 6f | c5 | 30 | 01 | 67 | 2b | fe | d7 | ab | 76 |
| 1x | ca | 82 | c9 | 7d | fa | 59 | 47 | f0 | ad | d4 | a2 | af | 9c | a4 | 72 | c0 |
| 2x | b7 | fd | 93 | 26 | 36 | 3f | f7 | cc | 34 | a5 | e5 | f1 | 71 | d8 | 31 | 15 |
| 3x | 04 | c7 | 23 | c3 | 18 | 96 | 05 | 9a | 07 | 12 | 80 | e2 | eb | 27 | b2 | 75 |
| 4x | 09 | 83 | 2c | 1a | 1b | 6e | 5a | a0 | 52 | 3b | d6 | b3 | 29 | e3 | 2f | 84 |
| 5x | 53 | d1 | 00 | ed | 20 | fc | b1 | 5b | 6a | cb | be | 39 | 4a | 4c | 58 | cf |
| 6x | d0 | ef | aa | fb | 43 | 4d | 33 | 85 | 45 | f9 | 02 | 7f | 50 | 3c | 9f | a8 |
| 7x | 51 | a3 | 40 | 8f | 92 | 9d | 38 | f5 | bc | b6 | da | 21 | 10 | ff | f3 | d2 |
| 8x | cd | 0c | 13 | ec | 5f | 97 | 44 | 17 | c4 | a7 | 7e | 3d | 64 | 5d | 19 | 73 |
| 9x | 60 | 81 | 4f | dc | 22 | 2a | 90 | 88 | 46 | ee | b8 | 14 | de | 5e | 0b | db |
| ax | e0 | 32 | 3a | 0a | 49 | 06 | 24 | 5c | c2 | d3 | ac | 62 | 91 | 95 | e4 | 79 |
| bx | e7 | c8 | 37 | 6d | 8d | d5 | 4e | a9 | 6c | 56 | f4 | ea | 65 | 7a | ae | 08 |
| cx | ba | 78 | 25 | 2e | 1c | a6 | b4 | c6 | e8 | dd | 74 | 1f | 4b | bd | 8b | 8a |
| dx | 70 | 3e | b5 | 66 | 48 | 03 | f6 | 0e | 61 | 35 | 57 | b9 | 86 | c1 | 1d | 9e |
| ex | e1 | f8 | 98 | 11 | 69 | d9 | 8e | 94 | 9b | 1e | 87 | e9 | ce | 55 | 28 | df |
| fx | 8c | a1 | 89 | 0d | bf | e6 | 42 | 68 | 41 | 99 | 2d | 0f | b0 | 54 | bb | 16 |

### ShiftRows

Row `r` of the state is rotated left by `r` positions:
`s'[r][c] = s[r][(c + r) mod 4]`. Row 0 is unchanged.

### MixColumns

Each column is treated as a polynomial over GF(2^8) and multiplied modulo
`x^4 + 1` by `{03}x^3 + {01}x^2 + {01}x + {02}`. Equivalently, for each
column `(a0, a1, a2, a3)`:

```
b0 = {02}*a0 ^ {03}*a1 ^ a2 ^ a3
b1 = a0 ^ {02}*a1 ^ {03}*a2 ^ a3
b2 = a0 ^ a1 ^ {02}*a2 ^ {03}*a3
b3 = {03}*a0 ^ a1 ^ a2 ^ {02}*a3
```

Multiplication by `{02}` is `xtime(a) = (a << 1) ^ (0x1b if the top bit of a
was set else 0)`, truncated to 8 bits; `{03}*a = xtime(a) ^ a`.

### AddRoundKey

XOR the 16 bytes of the round key onto the state, column by column: byte
`roundkey[4*c + r]` is XORed into `s[r][c]`. Round key `round` is bytes
`[16*round .. 16*round + 15]` of the expanded key.

## Key expansion

The 16-byte key is expanded into 44 words `w[0..43]`:

```
w[i] = key[4i .. 4i+3]                                for i = 0..3
for i = 4 .. 43:
    temp = w[i-1]
    if i mod 4 == 0:
        temp = SubWord(RotWord(temp)) ^ Rcon[i/4]
    w[i] = w[i-4] ^ temp
```

* `RotWord([a0,a1,a2,a3]) = [a1,a2,a3,a0]`
* `SubWord` applies the S-box to each of the 4 bytes
* `Rcon[j] = [rc_j, 0, 0, 0]` where `rc_1 = 0x01` and `rc_j = xtime(rc_(j-1))`,
  i.e. `rc = 01 02 04 08 10 20 40 80 1b 36` for `j = 1..10`

Round key `r` consists of words `w[4r .. 4r+3]`. Stored as bytes most
significant byte first, the whole expanded key is exactly the 176-byte
`round_keys` buffer of `aes.h`; bytes 0..15 equal the cipher key.

## Decryption

Apply the inverse operations in reverse order:

```
state = in
AddRoundKey(state, roundkey[10])
for round = 9 .. 1:
    InvShiftRows(state)
    InvSubBytes(state)
    AddRoundKey(state, roundkey[round])
    InvMixColumns(state)
InvShiftRows(state)
InvSubBytes(state)
AddRoundKey(state, roundkey[0])
out = state
```

* `InvSubBytes` uses the inverse table of `SBOX` (`INV_SBOX[SBOX[x]] = x`).
* `InvShiftRows` rotates row `r` right by `r`: `s'[r][(c + r) mod 4] = s[r][c]`.
* `InvMixColumns` multiplies each column by `{0b}x^3 + {0d}x^2 + {09}x + {0e}`:

```
a0 = {0e}*b0 ^ {0b}*b1 ^ {0d}*b2 ^ {09}*b3
a1 = {09}*b0 ^ {0e}*b1 ^ {0b}*b2 ^ {0d}*b3
a2 = {0d}*b0 ^ {09}*b1 ^ {0e}*b2 ^ {0b}*b3
a3 = {0b}*b0 ^ {0d}*b1 ^ {09}*b2 ^ {0e}*b3
```

General GF(2^8) multiplication can be done by repeated `xtime` and XOR
(shift-and-add). The same round keys are used for decryption; no separate
decryption key schedule is required for this interface.
