# Test vectors

| File | Source | Used by |
| --- | --- | --- |
| `x-wing-draft-11.txt` | three test vectors of [`draft-connolly-cfrg-xwing-kem-11`](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11), from [`spec/test-vectors.json`](https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem/blob/984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd/spec/test-vectors.json) at commit `984c2f7a` | KeyGen, EncapsulateDerand, Decapsulate |
| `ml-kem-768-keygen.txt` | NIST ACVP-Server, [`ML-KEM-keyGen-FIPS203/internalProjection.json`](https://github.com/usnistgov/ACVP-Server/blob/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json) at commit `975de31e`, ML-KEM-768 cases (`tcId` in the file) | KeyGen |
| `ml-kem-768-encap.txt` | NIST ACVP-Server, [`ML-KEM-encapDecap-FIPS203/internalProjection.json`](https://github.com/usnistgov/ACVP-Server/blob/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json) at commit `975de31e`, ML-KEM-768 cases (`tcId` in the file) | Encapsulation, then Decapsulation of the same ciphertext |
| `pedx-protocol.txt` | written by [`scripts/verify-spec.py`](../../scripts/verify-spec.py) (`--write`), which derives every value but one from [SPEC.md](../../SPEC.md) in Python; `proof_u64_sha256` was written by the Rust vector test, and the script carries it over | full PedKEM regression: the Rust test must reproduce the file byte for byte |

The first three files are values copied from the sources above, reformatted as `name hex` lines; their terms are those of the sources. The test code is in [`pedx-core/src/crypto/vectors.rs`](../src/crypto/vectors.rs).

## Inputs of `pedx-protocol.txt`

| Input | Value |
| --- | --- |
| `IKM` | bytes `00 01 … 3f` |
| `mint`, `src`, `dst` | 32 bytes of `11`, `22`, `33` |
| `ek_version` | 7 |
| `rho`, `nonce` | 64 bytes of `44`, 16 bytes of `55` |
| amount `x`, `out_counter` | 67, 5 |
| `available_src` | `101·G + 1001·H` |
| owner record | written for account `dst` with the incarnation of the log and `expected_seq = 8`, for the credit's own opening |
| log | `incarnation = 0x1020304050607080` for `dst` and for the source of the Transfer, `bucket_seq = 42`; records: Deposit of 13, the Transfer, its Return |
| parked log | the Return record |
| range proof | one U64 range, 64 bits, for the commitment `42·G + 7·H`; `rho_pr` is 64 bytes of `0x63` |

The prover fields are `k_pr`, the digest `d_pr`, the derived scalars `s_0`, `s_1` and `s_131` (the first, the second and the last of the 132 of a U64 proof), and `proof_u64_sha256`, the SHA-256 of the proof bytes.

The receiver's key pair is derived from the same `IKM`.
