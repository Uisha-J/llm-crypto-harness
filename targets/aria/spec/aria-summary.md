# ARIA-128 specification summary (KS X 1213-1 / RFC 5794)

This is a condensed description of the ARIA block cipher with a 128-bit key,
sufficient to implement `aria.h`. It contains no test vectors.

## Parameters

| item | value |
|---|---|
| block size | 128 bits (16 bytes) |
| key size | 128 bits (16 bytes) |
| number of rounds | 12 |
| round keys | 13 encryption round keys `ek1 .. ek13`, 128 bits each |
| structure | involutional substitution-permutation network |

## Notation and byte order

* `^` bitwise XOR, `>>> n` / `<<< n` right / left circular rotation of a
  128-bit value by `n` bits, `||` concatenation.
* A 128-bit value is 16 bytes `x0 || x1 || ... || x15` with `x0` the most
  significant byte (index 0 in memory). Rotations treat the 16 bytes as one
  128-bit big-endian integer.
* The plaintext, ciphertext and all round keys use this same convention. The
  `round_keys` buffer of `aria.h` is `ek1 || ek2 || ... || ek13` (208 bytes).

## Components

### Substitution layers

Four 8-bit S-boxes `SB1, SB2, SB3, SB4` are used. `SB3` is the inverse of
`SB1` and `SB4` is the inverse of `SB2` (so each table can also be derived from
its partner). `SB1` is the AES S-box; `SB2` is built from `x^247` in GF(2^8)
followed by an affine map. Tables (row = high nibble, column = low nibble):

**SB1**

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

**SB2**

|     | x0 | x1 | x2 | x3 | x4 | x5 | x6 | x7 | x8 | x9 | xa | xb | xc | xd | xe | xf |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0x | e2 | 4e | 54 | fc | 94 | c2 | 4a | cc | 62 | 0d | 6a | 46 | 3c | 4d | 8b | d1 |
| 1x | 5e | fa | 64 | cb | b4 | 97 | be | 2b | bc | 77 | 2e | 03 | d3 | 19 | 59 | c1 |
| 2x | 1d | 06 | 41 | 6b | 55 | f0 | 99 | 69 | ea | 9c | 18 | ae | 63 | df | e7 | bb |
| 3x | 00 | 73 | 66 | fb | 96 | 4c | 85 | e4 | 3a | 09 | 45 | aa | 0f | ee | 10 | eb |
| 4x | 2d | 7f | f4 | 29 | ac | cf | ad | 91 | 8d | 78 | c8 | 95 | f9 | 2f | ce | cd |
| 5x | 08 | 7a | 88 | 38 | 5c | 83 | 2a | 28 | 47 | db | b8 | c7 | 93 | a4 | 12 | 53 |
| 6x | ff | 87 | 0e | 31 | 36 | 21 | 58 | 48 | 01 | 8e | 37 | 74 | 32 | ca | e9 | b1 |
| 7x | b7 | ab | 0c | d7 | c4 | 56 | 42 | 26 | 07 | 98 | 60 | d9 | b6 | b9 | 11 | 40 |
| 8x | ec | 20 | 8c | bd | a0 | c9 | 84 | 04 | 49 | 23 | f1 | 4f | 50 | 1f | 13 | dc |
| 9x | d8 | c0 | 9e | 57 | e3 | c3 | 7b | 65 | 3b | 02 | 8f | 3e | e8 | 25 | 92 | e5 |
| ax | 15 | dd | fd | 17 | a9 | bf | d4 | 9a | 7e | c5 | 39 | 67 | fe | 76 | 9d | 43 |
| bx | a7 | e1 | d0 | f5 | 68 | f2 | 1b | 34 | 70 | 05 | a3 | 8a | d5 | 79 | 86 | a8 |
| cx | 30 | c6 | 51 | 4b | 1e | a6 | 27 | f6 | 35 | d2 | 6e | 24 | 16 | 82 | 5f | da |
| dx | e6 | 75 | a2 | ef | 2c | b2 | 1c | 9f | 5d | 6f | 80 | 0a | 72 | 44 | 9b | 6c |
| ex | 90 | 0b | 5b | 33 | 7d | 5a | 52 | f3 | 61 | a1 | f7 | b0 | d6 | 3f | 7c | 6d |
| fx | ed | 14 | e0 | a5 | 3d | 22 | b3 | f8 | 89 | de | 71 | 1a | af | ba | b5 | 81 |

**SB3** (= SB1^-1)

|     | x0 | x1 | x2 | x3 | x4 | x5 | x6 | x7 | x8 | x9 | xa | xb | xc | xd | xe | xf |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0x | 52 | 09 | 6a | d5 | 30 | 36 | a5 | 38 | bf | 40 | a3 | 9e | 81 | f3 | d7 | fb |
| 1x | 7c | e3 | 39 | 82 | 9b | 2f | ff | 87 | 34 | 8e | 43 | 44 | c4 | de | e9 | cb |
| 2x | 54 | 7b | 94 | 32 | a6 | c2 | 23 | 3d | ee | 4c | 95 | 0b | 42 | fa | c3 | 4e |
| 3x | 08 | 2e | a1 | 66 | 28 | d9 | 24 | b2 | 76 | 5b | a2 | 49 | 6d | 8b | d1 | 25 |
| 4x | 72 | f8 | f6 | 64 | 86 | 68 | 98 | 16 | d4 | a4 | 5c | cc | 5d | 65 | b6 | 92 |
| 5x | 6c | 70 | 48 | 50 | fd | ed | b9 | da | 5e | 15 | 46 | 57 | a7 | 8d | 9d | 84 |
| 6x | 90 | d8 | ab | 00 | 8c | bc | d3 | 0a | f7 | e4 | 58 | 05 | b8 | b3 | 45 | 06 |
| 7x | d0 | 2c | 1e | 8f | ca | 3f | 0f | 02 | c1 | af | bd | 03 | 01 | 13 | 8a | 6b |
| 8x | 3a | 91 | 11 | 41 | 4f | 67 | dc | ea | 97 | f2 | cf | ce | f0 | b4 | e6 | 73 |
| 9x | 96 | ac | 74 | 22 | e7 | ad | 35 | 85 | e2 | f9 | 37 | e8 | 1c | 75 | df | 6e |
| ax | 47 | f1 | 1a | 71 | 1d | 29 | c5 | 89 | 6f | b7 | 62 | 0e | aa | 18 | be | 1b |
| bx | fc | 56 | 3e | 4b | c6 | d2 | 79 | 20 | 9a | db | c0 | fe | 78 | cd | 5a | f4 |
| cx | 1f | dd | a8 | 33 | 88 | 07 | c7 | 31 | b1 | 12 | 10 | 59 | 27 | 80 | ec | 5f |
| dx | 60 | 51 | 7f | a9 | 19 | b5 | 4a | 0d | 2d | e5 | 7a | 9f | 93 | c9 | 9c | ef |
| ex | a0 | e0 | 3b | 4d | ae | 2a | f5 | b0 | c8 | eb | bb | 3c | 83 | 53 | 99 | 61 |
| fx | 17 | 2b | 04 | 7e | ba | 77 | d6 | 26 | e1 | 69 | 14 | 63 | 55 | 21 | 0c | 7d |

**SB4** (= SB2^-1)

|     | x0 | x1 | x2 | x3 | x4 | x5 | x6 | x7 | x8 | x9 | xa | xb | xc | xd | xe | xf |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0x | 30 | 68 | 99 | 1b | 87 | b9 | 21 | 78 | 50 | 39 | db | e1 | 72 | 09 | 62 | 3c |
| 1x | 3e | 7e | 5e | 8e | f1 | a0 | cc | a3 | 2a | 1d | fb | b6 | d6 | 20 | c4 | 8d |
| 2x | 81 | 65 | f5 | 89 | cb | 9d | 77 | c6 | 57 | 43 | 56 | 17 | d4 | 40 | 1a | 4d |
| 3x | c0 | 63 | 6c | e3 | b7 | c8 | 64 | 6a | 53 | aa | 38 | 98 | 0c | f4 | 9b | ed |
| 4x | 7f | 22 | 76 | af | dd | 3a | 0b | 58 | 67 | 88 | 06 | c3 | 35 | 0d | 01 | 8b |
| 5x | 8c | c2 | e6 | 5f | 02 | 24 | 75 | 93 | 66 | 1e | e5 | e2 | 54 | d8 | 10 | ce |
| 6x | 7a | e8 | 08 | 2c | 12 | 97 | 32 | ab | b4 | 27 | 0a | 23 | df | ef | ca | d9 |
| 7x | b8 | fa | dc | 31 | 6b | d1 | ad | 19 | 49 | bd | 51 | 96 | ee | e4 | a8 | 41 |
| 8x | da | ff | cd | 55 | 86 | 36 | be | 61 | 52 | f8 | bb | 0e | 82 | 48 | 69 | 9a |
| 9x | e0 | 47 | 9e | 5c | 04 | 4b | 34 | 15 | 79 | 26 | a7 | de | 29 | ae | 92 | d7 |
| ax | 84 | e9 | d2 | ba | 5d | f3 | c5 | b0 | bf | a4 | 3b | 71 | 44 | 46 | 2b | fc |
| bx | eb | 6f | d5 | f6 | 14 | fe | 7c | 70 | 5a | 7d | fd | 2f | 18 | 83 | 16 | a5 |
| cx | 91 | 1f | 05 | 95 | 74 | a9 | c1 | 5b | 4a | 85 | 6d | 13 | 07 | 4f | 4e | 45 |
| dx | b2 | 0f | c9 | 1c | a6 | bc | ec | 73 | 90 | 7b | cf | 59 | 8f | a1 | f9 | 2d |
| ex | f2 | b1 | 00 | 94 | 37 | 9f | d0 | 2e | 9c | 6e | 28 | 3f | 80 | f0 | 3d | d3 |
| fx | 25 | 8a | b5 | e7 | 42 | b3 | c7 | ea | f7 | 4c | 11 | 33 | 03 | a2 | ac | 60 |

Type 1 substitution layer `SL1` (odd rounds) maps `x0..x15` to:

```
y0 = SB1(x0)  y1 = SB2(x1)  y2 = SB3(x2)  y3 = SB4(x3)
y4 = SB1(x4)  y5 = SB2(x5)  y6 = SB3(x6)  y7 = SB4(x7)
y8 = SB1(x8)  y9 = SB2(x9)  y10= SB3(x10) y11= SB4(x11)
y12= SB1(x12) y13= SB2(x13) y14= SB3(x14) y15= SB4(x15)
```

Type 2 substitution layer `SL2` (even rounds and the final layer):

```
y0 = SB3(x0)  y1 = SB4(x1)  y2 = SB1(x2)  y3 = SB2(x3)
y4 = SB3(x4)  y5 = SB4(x5)  y6 = SB1(x6)  y7 = SB2(x7)
y8 = SB3(x8)  y9 = SB4(x9)  y10= SB1(x10) y11= SB2(x11)
y12= SB3(x12) y13= SB4(x13) y14= SB1(x14) y15= SB2(x15)
```

`SL2` is the inverse of `SL1`.

### Diffusion layer A

A 16x16 binary matrix multiplication; `A` is an involution (`A(A(x)) = x`):

```
y0  = x3 ^ x4 ^ x6 ^ x8  ^ x9  ^ x13 ^ x14
y1  = x2 ^ x5 ^ x7 ^ x8  ^ x9  ^ x12 ^ x15
y2  = x1 ^ x4 ^ x6 ^ x10 ^ x11 ^ x12 ^ x15
y3  = x0 ^ x5 ^ x7 ^ x10 ^ x11 ^ x13 ^ x14
y4  = x0 ^ x2 ^ x5 ^ x8  ^ x11 ^ x14 ^ x15
y5  = x1 ^ x3 ^ x4 ^ x9  ^ x10 ^ x14 ^ x15
y6  = x0 ^ x2 ^ x7 ^ x9  ^ x10 ^ x12 ^ x13
y7  = x1 ^ x3 ^ x6 ^ x8  ^ x11 ^ x12 ^ x13
y8  = x0 ^ x1 ^ x4 ^ x7  ^ x10 ^ x13 ^ x15
y9  = x0 ^ x1 ^ x5 ^ x6  ^ x11 ^ x12 ^ x14
y10 = x2 ^ x3 ^ x5 ^ x6  ^ x8  ^ x13 ^ x15
y11 = x2 ^ x3 ^ x4 ^ x7  ^ x9  ^ x12 ^ x14
y12 = x1 ^ x2 ^ x6 ^ x7  ^ x9  ^ x11 ^ x12
y13 = x0 ^ x3 ^ x6 ^ x7  ^ x8  ^ x10 ^ x13
y14 = x0 ^ x3 ^ x4 ^ x5  ^ x9  ^ x11 ^ x14
y15 = x1 ^ x2 ^ x4 ^ x5  ^ x8  ^ x10 ^ x15
```

### Round functions

* Odd round function: `FO(D, RK) = A(SL1(D ^ RK))`
* Even round function: `FE(D, RK) = A(SL2(D ^ RK))`

## Key schedule (128-bit key)

Constants (first 384 bits of the fractional part of 1/pi):

```
C1 = 0x517cc1b727220a94fe13abe8fa9a6ee0
C2 = 0x6db14acc9e21c820ff28b1d5ef5de2b0
C3 = 0xdb92371d2126e9700324977504e8c90e
```

For a 128-bit master key `K`: `KL = K`, `KR = 0` (128 zero bits), and
`CK1 = C1, CK2 = C2, CK3 = C3`. Compute

```
W0 = KL
W1 = FO(W0, CK1) ^ KR
W2 = FE(W1, CK2) ^ W0
W3 = FO(W2, CK3) ^ W1
```

then the 13 encryption round keys:

```
ek1  = W0 ^ (W1 >>> 19)
ek2  = W1 ^ (W2 >>> 19)
ek3  = W2 ^ (W3 >>> 19)
ek4  = (W0 >>> 19) ^ W3
ek5  = W0 ^ (W1 >>> 31)
ek6  = W1 ^ (W2 >>> 31)
ek7  = W2 ^ (W3 >>> 31)
ek8  = (W0 >>> 31) ^ W3
ek9  = W0 ^ (W1 <<< 61)
ek10 = W1 ^ (W2 <<< 61)
ek11 = W2 ^ (W3 <<< 61)
ek12 = (W0 <<< 61) ^ W3
ek13 = W0 ^ (W1 <<< 31)
```

(`x <<< n` equals `x >>> (128 - n)`.)

Decryption round keys are derived from the encryption round keys:

```
dk1  = ek13
dk2  = A(ek12)
dk3  = A(ek11)
...
dk12 = A(ek2)
dk13 = ek1
```

## Encryption

With plaintext `P` and round keys `ek1..ek13`:

```
P1  = FO(P,   ek1)        // round 1
P2  = FE(P1,  ek2)        // round 2
P3  = FO(P2,  ek3)
P4  = FE(P3,  ek4)
P5  = FO(P4,  ek5)
P6  = FE(P5,  ek6)
P7  = FO(P6,  ek7)
P8  = FE(P7,  ek8)
P9  = FO(P8,  ek9)
P10 = FE(P9,  ek10)
P11 = FO(P10, ek11)       // round 11
C   = SL2(P11 ^ ek12) ^ ek13   // round 12: no diffusion layer
```

## Decryption

Identical to encryption with `ek1..ek13` replaced by `dk1..dk13`.
