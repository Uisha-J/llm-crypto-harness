# AES-128 known-answer test sources

| file | origin | vectors |
|---|---|---|
| `ECBGFSbox128.rsp`, `ECBKeySbox128.rsp`, `ECBVarKey128.rsp`, `ECBVarTxt128.rsp` | NIST AESAVS `KAT_AES.zip` (csrc.nist.gov, CAVP), copied verbatim | 7 + 21 + 128 + 128 = 284 (ENCRYPT and DECRYPT sections hold the same pairs; deduplicated) |
| `fips197-c1.rsp` | FIPS-197 Appendix C.1 | 1 |
| `aes-keyexp.txt` | FIPS-197 Appendix A.1 key expansion (round keys 0..10) | 1 key schedule |

`vectors.h` is generated from these files by `targets/common/kat/gen_vectors.py aes`
and consumed by `targets/common/kat/test.c`.
