# Test vectors

| File | Source | Used by |
| --- | --- | --- |
| `x-wing-draft-11.txt` | three test vectors of [`draft-connolly-cfrg-xwing-kem-11`](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11), from [`spec/test-vectors.json`](https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem/blob/984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd/spec/test-vectors.json) at commit `984c2f7a` | KeyGen, EncapsulateDerand, Decapsulate |
| `ml-kem-768-keygen.txt` | NIST ACVP-Server, [`ML-KEM-keyGen-FIPS203/internalProjection.json`](https://github.com/usnistgov/ACVP-Server/blob/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json) at commit `975de31e`, ML-KEM-768 cases (`tcId` in the file) | KeyGen |
| `ml-kem-768-encap.txt` | NIST ACVP-Server, [`ML-KEM-encapDecap-FIPS203/internalProjection.json`](https://github.com/usnistgov/ACVP-Server/blob/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json) at commit `975de31e`, ML-KEM-768 cases (`tcId` in the file) | Encapsulation, then Decapsulation of the same ciphertext |
| `pedx-protocol.txt` | [`scripts/verify-spec.py`](../../scripts/verify-spec.py) (`--write`) derives all 43 fields from the inputs below in Python without reading the expected file | the Rust test reproduces the file byte for byte |
| `proof-u64.txt` | Rust proof hash preserved from the v0.3.1 vector | separate byte regression checked only in Rust |

The first three files are values copied from the sources above, reformatted as `name hex` lines; their terms are those of the sources. The test code is in [`pedx-core/src/crypto/vectors.rs`](../src/crypto/vectors.rs).

## Inputs of `pedx-protocol.txt`

| Input | Value |
| --- | --- |
| `IKM` | bytes `00 01 … 3f` |
| `mint`, `src`, `dst` | 32 bytes of `11`, `22`, `33` |
| `ek_version` | 7 |
| transfer `rho`, `nonce`, `rho_pr` | 64 bytes of `44`, 16 bytes of `55`, 64 bytes of `66` |
| amount `x`, `out_counter` | 67, 5 |
| `available_src` | `101·G + 1001·H` |
| owner records | `A0` for the initial opening (0,0) at `dst`, then a separate example with `expected_seq = 8` for the credit's own opening |
| log | `incarnation = 0x1020304050607080` for `dst` and for the source of the Transfer, `bucket_seq = 42`; records: Deposit of 13, the Transfer, its Return |
| parked and overflow logs | the Return appended to separate example logs at `dst` and `src`, respectively, with bucket sequence zero |
| range proof | one U64 range, 64 bits, for the commitment `42·G + 7·H`; `rho_pr` is 64 bytes of `0x63` |

The protocol vector includes the blinding mask `r_mask`, the prover key `k_pr` and the first, second and last scalars of each proof. For U64 these are `s_0`, `s_1`, `s_131`. For the U128 transfer the two entries are the remainder (34, 1001−r mod ℓ) and the credit (67, r), with 64 bits each. The scalars are `transfer_s_0`, `transfer_s_1`, `transfer_s_259`. Transfer uses the same `rho_pr` in the credit and proof.

The receiver's key pair is derived from the same `IKM`. The Rust vector test passes a separate initialized snapshot to the checked credit path, using this mint, destination, version 7 and public-key digest. The original 43 fields remain byte-for-byte unchanged. The Python verifier independently derives the key, digest, version-bound seed and channel input. The Rust tests for mismatched registration and malformed key bytes exercise refusal before entropy. The vectors alone do not authenticate account data.

The Transfer record binds the historical source incarnation encoded in the instruction. This vector happens to use the same eight bytes for both accounts. For an offline decoder regression with different source and destination incarnations, see the Rust test `historical_source_incarnation_selects_transfer_metadata`.

The optional [randomized client experiment](../../RANDOMIZED.md) exercises the three recorded X-Wing encapsulations through `Encapsulate::encapsulate_with_rng` with the exact 64 test bytes for each case. A separate direct ML-KEM-768 test does the same with the 32 test bytes of each ACVP encapsulation case. The vector reader is internal to the tests. Neither operation changes these vector files or exposes a caller-supplied randomness option in the public client.
