# SEED-128 specification summary (TTAS.KO-12.0004 / RFC 4269)

This is a condensed description of the SEED block cipher, sufficient to
implement `seed.h`. It contains no test vectors.

## Parameters

| item | value |
|---|---|
| block size | 128 bits (16 bytes) |
| key size | 128 bits (16 bytes) |
| number of rounds | 16 |
| round subkeys | 16 subkeys `K_i = (K_i,0, K_i,1)`, two 32-bit words each |
| structure | Feistel network with 64-bit halves |

## Notation and byte order

* `&` AND, `^` XOR, `+` / `-` addition / subtraction modulo 2^32,
  `||` concatenation, `<< n` / `>> n` **circular** rotation by `n` bits.
* All multi-byte values are big-endian: a 32-bit word is 4 bytes with the most
  significant byte first.
* A 128-bit block is `L || R` where `L` is the most significant 64 bits
  (`in[0..7]`) and `R` the least significant 64 bits (`in[8..15]`).
  `L = L0 || L1`, `R = R0 || R1` with `L0 = in[0..3]`, `L1 = in[4..7]`,
  `R0 = in[8..11]`, `R1 = in[12..15]`.
* The 128-bit key is `Key0 || Key1 || Key2 || Key3` (`Key0 = key[0..3]`).
* The `round_keys` buffer of `seed.h` stores `K_1,0 K_1,1 K_2,0 K_2,1 ... K_16,1`
  as 32 big-endian words (128 bytes).

## S-boxes

Two 8x8 S-boxes `S0` and `S1`, listed by input value 0x00 .. 0xff
(row = high nibble, column = low nibble):

**S0**

|     | x0 | x1 | x2 | x3 | x4 | x5 | x6 | x7 | x8 | x9 | xa | xb | xc | xd | xe | xf |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0x | a9 | 85 | d6 | d3 | 54 | 1d | ac | 25 | 5d | 43 | 18 | 1e | 51 | fc | ca | 63 |
| 1x | 28 | 44 | 20 | 9d | e0 | e2 | c8 | 17 | a5 | 8f | 03 | 7b | bb | 13 | d2 | ee |
| 2x | 70 | 8c | 3f | a8 | 32 | dd | f6 | 74 | ec | 95 | 0b | 57 | 5c | 5b | bd | 01 |
| 3x | 24 | 1c | 73 | 98 | 10 | cc | f2 | d9 | 2c | e7 | 72 | 83 | 9b | d1 | 86 | c9 |
| 4x | 60 | 50 | a3 | eb | 0d | b6 | 9e | 4f | b7 | 5a | c6 | 78 | a6 | 12 | af | d5 |
| 5x | 61 | c3 | b4 | 41 | 52 | 7d | 8d | 08 | 1f | 99 | 00 | 19 | 04 | 53 | f7 | e1 |
| 6x | fd | 76 | 2f | 27 | b0 | 8b | 0e | ab | a2 | 6e | 93 | 4d | 69 | 7c | 09 | 0a |
| 7x | bf | ef | f3 | c5 | 87 | 14 | fe | 64 | de | 2e | 4b | 1a | 06 | 21 | 6b | 66 |
| 8x | 02 | f5 | 92 | 8a | 0c | b3 | 7e | d0 | 7a | 47 | 96 | e5 | 26 | 80 | ad | df |
| 9x | a1 | 30 | 37 | ae | 36 | 15 | 22 | 38 | f4 | a7 | 45 | 4c | 81 | e9 | 84 | 97 |
| ax | 35 | cb | ce | 3c | 71 | 11 | c7 | 89 | 75 | fb | da | f8 | 94 | 59 | 82 | c4 |
| bx | ff | 49 | 39 | 67 | c0 | cf | d7 | b8 | 0f | 8e | 42 | 23 | 91 | 6c | db | a4 |
| cx | 34 | f1 | 48 | c2 | 6f | 3d | 2d | 40 | be | 3e | bc | c1 | aa | ba | 4e | 55 |
| dx | 3b | dc | 68 | 7f | 9c | d8 | 4a | 56 | 77 | a0 | ed | 46 | b5 | 2b | 65 | fa |
| ex | e3 | b9 | b1 | 9f | 5e | f9 | e6 | b2 | 31 | ea | 6d | 5f | e4 | f0 | cd | 88 |
| fx | 16 | 3a | 58 | d4 | 62 | 29 | 07 | 33 | e8 | 1b | 05 | 79 | 90 | 6a | 2a | 9a |

**S1**

|     | x0 | x1 | x2 | x3 | x4 | x5 | x6 | x7 | x8 | x9 | xa | xb | xc | xd | xe | xf |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0x | 38 | e8 | 2d | a6 | cf | de | b3 | b8 | af | 60 | 55 | c7 | 44 | 6f | 6b | 5b |
| 1x | c3 | 62 | 33 | b5 | 29 | a0 | e2 | a7 | d3 | 91 | 11 | 06 | 1c | bc | 36 | 4b |
| 2x | ef | 88 | 6c | a8 | 17 | c4 | 16 | f4 | c2 | 45 | e1 | d6 | 3f | 3d | 8e | 98 |
| 3x | 28 | 4e | f6 | 3e | a5 | f9 | 0d | df | d8 | 2b | 66 | 7a | 27 | 2f | f1 | 72 |
| 4x | 42 | d4 | 41 | c0 | 73 | 67 | ac | 8b | f7 | ad | 80 | 1f | ca | 2c | aa | 34 |
| 5x | d2 | 0b | ee | e9 | 5d | 94 | 18 | f8 | 57 | ae | 08 | c5 | 13 | cd | 86 | b9 |
| 6x | ff | 7d | c1 | 31 | f5 | 8a | 6a | b1 | d1 | 20 | d7 | 02 | 22 | 04 | 68 | 71 |
| 7x | 07 | db | 9d | 99 | 61 | be | e6 | 59 | dd | 51 | 90 | dc | 9a | a3 | ab | d0 |
| 8x | 81 | 0f | 47 | 1a | e3 | ec | 8d | bf | 96 | 7b | 5c | a2 | a1 | 63 | 23 | 4d |
| 9x | c8 | 9e | 9c | 3a | 0c | 2e | ba | 6e | 9f | 5a | f2 | 92 | f3 | 49 | 78 | cc |
| ax | 15 | fb | 70 | 75 | 7f | 35 | 10 | 03 | 64 | 6d | c6 | 74 | d5 | b4 | ea | 09 |
| bx | 76 | 19 | fe | 40 | 12 | e0 | bd | 05 | fa | 01 | f0 | 2a | 5e | a9 | 56 | 43 |
| cx | 85 | 14 | 89 | 9b | b0 | e5 | 48 | 79 | 97 | fc | 1e | 82 | 21 | 8c | 1b | 5f |
| dx | 77 | 54 | b2 | 1d | 25 | 4f | 00 | 46 | ed | 58 | 52 | eb | 7e | da | c9 | fd |
| ex | 30 | 95 | 65 | 3c | b6 | e4 | bb | 7c | 0e | 50 | 39 | 26 | 32 | 84 | 69 | 93 |
| fx | 37 | e7 | 24 | a4 | cb | 53 | 0a | 87 | d9 | 4c | 83 | 8f | ce | 3b | 4a | b7 |

## Function G

Input `X = X3 || X2 || X1 || X0` (32 bits, `X0` least significant byte),
output `Z = Z3 || Z2 || Z1 || Z0`:

```
Z0 = {S0(X0) & m0} ^ {S1(X1) & m1} ^ {S0(X2) & m2} ^ {S1(X3) & m3}
Z1 = {S0(X0) & m1} ^ {S1(X1) & m2} ^ {S0(X2) & m3} ^ {S1(X3) & m0}
Z2 = {S0(X0) & m2} ^ {S1(X1) & m3} ^ {S0(X2) & m0} ^ {S1(X3) & m1}
Z3 = {S0(X0) & m3} ^ {S1(X1) & m0} ^ {S0(X2) & m1} ^ {S1(X3) & m2}
with m0 = 0xFC, m1 = 0xF3, m2 = 0xCF, m3 = 0x3F
```

(Implementations may precompute four 32-bit "SS" tables from `S0`, `S1` and
the masks so that `G(X) = SS0[X0] ^ SS1[X1] ^ SS2[X2] ^ SS3[X3]`.)

## Round function F

Input: 64-bit `R = R0 || R1` and subkey `K_i = (K_i,0, K_i,1)`.
Output `R0' || R1'`:

```
T0 = R0 ^ K_i,0
T1 = R1 ^ K_i,1
T1 = T1 ^ T0
T1 = G(T1)
T0 = T0 + T1
T0 = G(T0)
T1 = T1 + T0
T1 = G(T1)
T0 = T0 + T1
R0' = T0
R1' = T1
```

(This is the same as the closed form in the standard:
`R1' = G[G[G[(R0^K0)^(R1^K1)] + (R0^K0)] + G[(R0^K0)^(R1^K1)]]` and
`R0' = R1' + G[G[(R0^K0)^(R1^K1)] + (R0^K0)]`.)

## Key schedule

Constants `KC_i`:

```
KC1  = 0x9E3779B9   KC2  = 0x3C6EF373   KC3  = 0x78DDE6E6   KC4  = 0xF1BBCDCC
KC5  = 0xE3779B99   KC6  = 0xC6EF3733   KC7  = 0x8DDE6E67   KC8  = 0x1BBCDCCF
KC9  = 0x3779B99E   KC10 = 0x6EF3733C   KC11 = 0xDDE6E678   KC12 = 0xBBCDCCF1
KC13 = 0x779B99E3   KC14 = 0xEF3733C6   KC15 = 0xDE6E678D   KC16 = 0xBCDCCF1B
```

```
Input: Key0, Key1, Key2, Key3
for i = 1 .. 16:
    K_i,0 = G(Key0 + Key2 - KC_i)
    K_i,1 = G(Key1 - Key3 + KC_i)
    if i is odd:
        Key0 || Key1 = (Key0 || Key1) >> 8     // 64-bit right rotation by 8
    else:
        Key2 || Key3 = (Key2 || Key3) << 8     // 64-bit left rotation by 8
```

The rotations act on the 64-bit concatenation (bits leaving one 32-bit word
enter the other).

## Encryption

```
Input: (L, R) = (L0 || L1, R0 || R1)
for i = 1 .. 15:
    T = R
    R = L ^ F(K_i, R)        // 64-bit XOR, componentwise on (R0, R1)
    L = T
L = L ^ F(K_16, R)           // final round: no swap
Output: L || R
```

## Decryption

Run the same procedure with the subkeys in reverse order
(`K_16` first, `K_1` last).
