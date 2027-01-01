# Measurements

This record covers the v0.3.2 control and earlier runs. To measure the 0.4.0 profiles, follow [PROFILES.md](PROFILES.md). The replay writes observations to `target/profile-logs/`. [The table generator](scripts/analyze-profiles.py) reduces the traces, and [the accounting checks](scripts/account-profiles.py) verify the totals. Version-specific timings and test counts below remain historical.

Local measurements for v0.3.2 use LiteSVM 0.18.2, Agave 4.3.2 and v1 messages. The [PedKEM regression files](pedx-tests/baselines) pin CU and byte counts for the listed cases. The separate Token-2022 comparison reports its figures without pinning them. Normal PedKEM transfers carry one Ed25519 signature. Some setup transactions in the comparison carry two.

**Historical data.** H3 on the v0.3.1 format used commit `b60d4b1`. Its tag-specific client is required to read those accounts. H3 on v0.1.0, H4, mainnet observations, and the WASM log are archived with their original versions. No H3, H4 or mainnet measurement was repeated for v0.3.2. The earlier H5 profile remains an illustration of a different binary.

**Build.** The [release build](scripts/elf.sh) starts from `ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391` (linux/amd64). It checks the rustup bootstrap, Agave archive and platform-tools archive by SHA-256. Host Rust 1.97.1, cargo-build-sbf 4.4.0, platform-tools v1.57, SBPF v3. The Cargo registry and Rust toolchains live at fixed container paths. The driver's default cwd remapping stays enabled, incremental compilation is off, the build epoch is zero and every pass starts with fresh sources and a fresh target directory. Host path names do not enter the source archive. The two passes have deliberately different path lengths. Ubuntu host utilities are installed from the distribution, so verify the binary checksums as well as the base image.

Run `bash scripts/elf.sh` on a clean committed checkout with Docker and Git. For the control check `target/elf/SHA256SUMS` and the two programs named `pedx_program-ordinary.so` and `pedx_program-devnet-bootstrap.so`. Only the latter accepts the two test-network bootstrap instructions. The build performs no deployment. Running `bash scripts/check.sh cu` on a host with a different registry path may give a different file digest.

The two v0.3.2 ordinary builds produced 50,080 bytes each. Both bootstrap builds produced 52,488 bytes. The [SHA-256 file](pedx-tests/baselines/elf.sha256) is checked in CI.

## Source size

For these historical counts run cloc 1.98 from a v0.3.2 checkout on Linux. `cloc pedx-program/src` gives 2,781 Rust code lines including local tests. `cloc pedx-core/src/*.rs` gives 872. Exclude exactly the last eight test module declarations and attributes of `crypto.rs` (four pairs) to get 864 production lines. `cloc pedx-core/src/prover` gives 868 including tests. `cloc scripts/verify-spec.py` gives 273 Python lines. All counts use the code column.

## Summary

The historical summary uses the recorded thresholds. Method changes made after data began to arrive are dated in [devnet/PROTOCOL.md](devnet/PROTOCOL.md).

| | Hypothesis | Refuted if | Measured | Status |
| --- | --- | --- | --- | --- |
| H0 | Syscall prices | deviation > 10% | 0% | Confirmed (source comparison) |
| H1 | TransferPq in one v1 | > 4,096 B | 2,685 B | Confirmed |
| H2 | Proofs over bare commitments | a proof type fails | all work; identity not representable | Confirmed with limit (S16) |
| H3 | Recovery from RPC history | any of 200 credits missing or a check fails | v0.1.0: 200 of 200 on both RPCs at 61 h; v0.3.1: 200 of 200 on the public RPC at 91 h | Confirmed on devnet (v0.1.0 and v0.3.1) |
| H4 | Send → finalized | median of lower bounds > 1 s; confirmed if median of upper bounds ≤ 1 s | public 615–929 ms; Helius 682–1,057 ms | Confirmed on public; undetermined on Helius |
| H5 | Exclusions per chunk and cost | < 26 sources; > 1,646 / 3,200 CU per record | 27 sources; 880 / 2,618 CU | Confirmed |
| H6 | X-Wing encaps + decaps | > 5 ms | 0.514 ms p50, 0.781 ms max native; 0.829 ms p50 WASM | Confirmed natively; WASM measured |
| H7 | `ae` mask under `seq` reuse | any XOR match | 0 of 128 | Confirmed by regression test |

## H0: syscall prices

The estimates were compared by hand with [Agave `a2033000`](https://github.com/anza-xyz/agave/blob/a203300045b405f86c9c84308b2eae76af69ac3b/program-runtime/src/execution_budget.rs#L208-L233) (`SVMTransactionExecutionCost::default()`). No test in this repository checks these constants directly. The SHA-256 and Ristretto add and subtract prices also enter [`scripts/profile-chunk.py`](scripts/profile-chunk.py), whose total matches the traced build (see H5).

| Operation | Estimate | Agave 4.3.2 |
| --- | ---: | ---: |
| Ristretto validate / add / sub / mul | 169 / 521 / 519 / 2,208 CU | same |
| Ristretto MSM, `n ≥ 1` | `2303 + 788·(n−1)` | same |
| SHA-256 | `85 + Σ max(10, ⌊len/2⌋)` per slice | same |

## H1: TransferPq size

| | Estimate | Measured |
| --- | ---: | ---: |
| TransferPq data | ≈1,327 B | 1,333 B |
| v1 transaction: U128 proof + TransferPq, Ed25519 | ≈2,690 B | 2,685 B |
| same with a 666 B signature (Falcon-512 substitution) | ≈3,292 B | 3,287 B |

The signature substitution is computed, not executed. With it, 809 B of the 4,096 B limit remain. It replaces the 64-byte signature only. A Falcon-512 public key is 897 B; if a future transaction format had to carry it next to the signature, the total would exceed the limit. Solana plans to register post-quantum recovery keys in advance, in a native program ([Solana Foundation, 3 December 2026](https://solana.com/news/solana-is-going-post-quantum)), so the key need not travel with the transaction.

Other candidate schemes fit less well. With an ML-DSA-44 signature (2,420 B) the same transaction would take 2,685 − 64 + 2,420 = 5,041 B, over the limit. Moving the 1,001 B range proof to a context-state account written by a separate transaction, as Token-2022 does, would bring it to about 4,070 B, just under the limit. An SLH-DSA-128s signature (7,856 B) exceeds the limit on its own. Neither case was measured.

The native U128 proof is 1,001 B of data and 200,000 CU; the whole transfer costs 204,307 CU.

The estimates were made for v0.1.0, which had no `src_inc` field; v0.2.0 adds its 8 bytes. v0.1.0 measured 1,325 B of data, 2,677 B and 3,279 B for the two transactions, and 204,273 CU. v0.2.0 measured 204,323 CU with the sizes of this section; v0.3.0 does not change the format of TransferPq, and the six units come from the changed program binary.

## H2: native proofs over bare Pedersen commitments

"Bare" means a commitment with no ElGamal ciphertext attached. Each two-instruction transaction runs the native proof, then a PedKEM probe instruction ([SPEC.md](SPEC.md#probe-and-smoke-instructions)) that reads the proof context through the Instructions sysvar (`verify_and_extract_context` from Token-2022 proof-extraction 0.6.1) and compares the whole typed context with commitments and lengths stored in a PedKEM account. A valid proof for a different credit is rejected.

| Proof | Native CU | Probe CU | Proof data, B | Context, B | v1 proof only, B | v1 proof + probe, B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| U128 `[64, 64]` | 200,000 | 1,075 | 1,001 | 264 | 1,183 | 1,286 |
| U64 `[64]` | 111,000 | 1,077 | 937 | 264 | 1,119 | 1,222 |
| PercentageWithCap | 6,500 | 1,013 | 361 | 104 | 543 | 646 |
| U256 `[64,16,32,16,16,16,32,64]` | 368,000 | 1,077 | 1,065 | 264 | 1,247 | 1,350 |

**Limit.** In `solana-zk-sdk` 7.0.1 the identity (32 zero bytes) terminates the commitment list. The generator returns `InvalidCommitment`; the verifier returns `IllegalCommitmentLength` before checking the proof (the native program reports `InvalidInstructionData` after spending 111,000 CU). This blocked a valid state: after `DepositPq{200}` and `ApplyPendingPq`, `available = 200·G` with `r = 0`, and `WithdrawPq{200}` needed a proof over the identity. Rule S16 in [SPEC.md](SPEC.md#s16-the-identity-point-in-a-range-proof-context) resolves it.

| S16 path | CU |
| --- | ---: |
| full withdrawal, identity remainder, no proof | 3,865 |
| partial withdrawal with U64 | 115,479 (111,000 native) |

Tests check the specific error code for each rejection: a full withdrawal with a non-zero opening and no proof, and a partial withdrawal without a proof (both `RangeProofUnavailable`); a zero withdrawal (`ZeroWithdraw`); a transfer with identity `C` (`IdentityCredit`). A client test forces `x = b`, `r = r_b` on the first attempt and checks that a fresh nonce yields an openable credit. The program-side rejection of an identity remainder in TransferPq (`IdentityRemainder`) is tested with a credit equal to the whole balance.

## H3 and H4: devnet

Release v0.1.0, program `E2ETKJYqgYHvftkVSjTc9z1M4nA1Rci6s5r7c4YuxUoK` on devnet; accounts and setup signatures are in [`devnet/deployment.json`](devnet/deployment.json). Method and thresholds: [devnet/PROTOCOL.md](devnet/PROTOCOL.md). The runs were GitHub Actions jobs in the private working repository; their raw outputs are in [`data`](data). The 200 credits were sent on 1 December 2026 (UTC) in manual bursts; the first credit is at 02:44 UTC.

### H3: recovery from RPC history

The receiver had 200 pending credits, all of them transfers from one sender, and had never applied or sealed. The client read the receiver's history with `getSignaturesForAddress` and `getTransaction`, ordered the records by slot, rebuilt the log and opened every credit with the receiver key. Send logs were not used as input. The incarnation of the source was read from its current account. No two credits shared a slot, so ordering inside a block was not needed. Both providers returned TransferPq instructions as JSON with `commitment: finalized` and `maxSupportedTransactionVersion: 1`.

Deciding run, 3 December:

| RPC | First credit age, h | Found / opened | Missing / unfetched | Digest / aggregate | Wall / clean time, s | Calls / retries | H3 |
| --- | ---: | ---: | ---: | --- | ---: | ---: | --- |
| public | 61.12 | 200 / 200 | 0 / 0 | match | 201.1 / 14.7 | 204 / 0 | Confirmed |
| Helius | 61.08 | 200 / 200 | 0 / 0 | match | 67.2 / 8.6 | 204 / 0 | Confirmed |

Clean time excludes the client's own pacing and back-off; both are within the 30 s target. A repeat on 6 December, 127 h after the first credit, again found and opened 200 of 200 on both providers (clean time 57.3 s public, which is above the target, and 2.0 s Helius); it is not part of the verdict. Before the deciding run, a first preliminary run got 199 of 200 on public after 128 retries and 200 of 200 on Helius. After the pacing change in the protocol, a second preliminary run got 200 of 200 on both.

What this run did not exercise: Deposit and Return records, credits that share a slot, a receiver with earlier buckets, a source account that was closed or recreated, and a history padded with unrelated transactions that mention the receiver's address.

### H3 repeated on v0.3.1

The repeat uses the v0.3.1 formats and the public devnet RPC only. Program `93pJXtjGKa6GHPybRjkBFppRSQCyMCFMKQcKuDGFQDdt`; the program and the client were built from main at `b60d4b1`. Accounts and setup signatures are in [`data/devnet-v0.3.1/deployment.json`](data/devnet-v0.3.1/deployment.json), the summary of the sending half in [`measurement.json`](data/devnet-v0.3.1/measurement.json), the send logs in [`sends`](data/devnet-v0.3.1/sends) and the outputs of the recovery half in [`recovery`](data/devnet-v0.3.1/recovery).

- **Binary.** The deployed build has the `devnet-bootstrap` feature: 49,632 B, SHA-256 `db9c2d3683ffd318191e2b1a6f15a62a39c2bce79b2a70e293e89de9c863dc62`. The feature adds BootstrapAccount (`0xE0`) and BootstrapMint (`0xE1`) and leaves instructions `0x00`–`0x07` and `0xF0`–`0xF3` untouched. The ordinary build of the same commit has 47,216 B and SHA-256 `e54e5b083ca327bc4fc4218bb588f599f42eeef880b482bccf2901cbe3618999`, which is the binary of v0.3.0.
- **Credits.** 200 transfer credits from one sender to one receiver, sent on 9 December 2026. All 200 transactions are finalized and none failed on chain ([`statuses.json`](data/devnet-v0.3.1/recovery/statuses.json)). The first credit is at 15:29:58 UTC (slot 531228907), the last at 16:24:14 UTC (slot 531242448). Because the public RPC answers quick consecutive sends with 429, the credits were sent mostly in pairs, with pauses between them.
- **Keys.** The payer, which is also the upgrade authority, and the sender are disposable keys, destroyed after the data were pushed. Only the receiver's root key is published, in [`receiver-ikm.hex`](data/devnet-v0.3.1/receiver-ikm.hex).
- **Recovery.** `pedx-devnet recover public`, started on 13 December 2026 at 10:45:15 UTC, 91.255 h after the first credit; the protocol asks for at least 48 h. Inputs, as in the protocol: the receiver's root key, the address of its account, the program id and the RPC endpoint. The send logs were not used. The receiver had never applied or sealed. The client found 200 credits, which is the on-chain `pending.count`; the fold equals `pending.log.digest`; all 200 opened (decapsulation, `C`, credit anchor); the sum of commitments equals `pending.log.aggregate`. The lists of unopened, missing and unfetched transactions are empty, and no two credits shared a slot. Output: [`recover-public.json`](data/devnet-v0.3.1/recovery/recover-public.json).
- **Calls and time.** 203 calls during recovery. The breakdown by method is reconstructed: `getAccountInfo` 1, `getSignaturesForAddress` 1, `getTransaction` 201 (the 200 credits and the transaction that set up the account), `getBlock` 0. No call was answered with 429, none was retried and none failed. This is one call fewer than on v0.1.0, whose client read the source's account for its incarnation; since v0.2.0 the incarnation is in the TransferPq data. The client reports the total; the split by method is reconstructed from the receiver's history and the recovery output ([`summary.json`](data/devnet-v0.3.1/recovery/summary.json)). The run took 201.647 s, and 109.586 s without the client's own pauses. The second figure is above the 30 s target; by the protocol, time is reported and does not enter the verdict.
- **After the recovery.** The original run reports that the receiver's history, read again, held the 200 signatures of the send logs and no other credit, and the send logs hold no signature that the history lacks; the transaction that set up the account is left out of the comparison. `getSignatureStatuses` with `searchTransactionHistory` over the 200 signatures, in 4 batches of 50, returned `finalized` for all 200, none with an error and none not found ([`statuses.json`](data/devnet-v0.3.1/recovery/statuses.json)). The send logs alone had recorded `finalized` for 189 credits and `unobserved` for 11, whose status polls were answered with 429.

| RPC | First credit age, h | Found / opened | Missing / unfetched | Digest / aggregate | Wall / clean time, s | Calls / retries | H3 |
| --- | ---: | ---: | ---: | --- | ---: | ---: | --- |
| public | 91.31 | 200 / 200 | 0 / 0 | match | 201.6 / 109.6 | 203 / 0 | Confirmed |

The age in the table is the client's own field, taken after it fetched the history, as in the table for v0.1.0.

What the repeat did not exercise: a second RPC provider, more than one sender, Deposit and Return records, credits that share a slot, a receiver with earlier buckets, a source account that was closed or recreated, and a history padded with unrelated transactions that mention the receiver's address.

### H4: send → finalized

Devnet has run the Alpenglow consensus protocol since 25 September 2026 ([Solana Foundation](https://solana.com/upgrades/alpenglow)). Under the previous protocol `finalized` took about 13 s, so H4 is a statement about the cluster as it was in December 2026.

`pedx-devnet h4` over the eight send logs, with signatures deduplicated per provider. One more burst was cancelled before sending and left no log.

| RPC | Samples / unobserved | Median, lower / upper, ms | p99, lower / upper, ms | Median window, ms / windows > 600 ms | Failed polls / 429 | H4 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| public | 31 / 13 | 615 / 929 | 925 / 13,391 | 314 / 3 | 2,571 / 2,571 | Confirmed |
| Helius | 156 / 0 | 682 / 1,057 | 2,839 / 3,206 | 377 / 0 | 0 / 0 | Undetermined |

No sample timed out, failed to send or failed to execute.

- **public.** The median of upper bounds is below 1 s. The 13 unobserved sends are excluded, so the verdict covers the observed sample. With 31 samples, the p99 is the largest sample.
- **Helius.** The median lies between 682 and 1,057 ms, which spans 1 s at a 300 ms polling interval. The lower bound is stable across bursts (680–715 ms); the upper bound follows the window width (308–378 ms), which depends on the round trip between the runner and the provider. In all 156 samples `processed`, `confirmed` and `finalized` were first seen on the same poll.
- The p99 target (< 2 s on upper bounds) was not met on either provider. On public the tail comes from the 2 s back-off of the first manual run, changed on 1 December; those samples stay in the data.

### Mainnet, read only

Deciding run, 3 December: 600 one-second samples per provider, each a JSON-RPC batch of three `getSlot` calls (`processed`, `confirmed`, `finalized`). History probes use slots estimated from the mean slot time; for each available block the client fetched the transaction of its first signature.

| Age | public: block / transaction | Helius: block / transaction |
| --- | --- | --- |
| 1 h, 1 d, 2 d, 7 d, 30 d, 90 d | yes / yes | yes / yes |
| 180 d | 429 / not requested | yes / yes |
| 1 y | 429 / not requested | yes / yes |

| RPC | Mean slot, ms | processed − confirmed, p50 / p99 | processed − finalized, p50 / p99 | Calls / retries / failures |
| --- | ---: | --- | --- | ---: |
| public | 214.8 | 1 / 2 slots | 1 / 2 slots | 1,822 / 6 / 8 |
| Helius | 214.9 | 1 / 2 slots | 1 / 2 slots | 1,818 / 0 / 0 |

On 1 December public served 7 of 8 probes, including 1 year, and returned 429 at 180 days; Helius served 8 of 8. The repeat on 6 December matched the 3 December pattern (mean slot 213.4 ms). A 429 leaves the depth at that age undetermined. Mainnet slot lag and devnet send latency measure different things.

The probes fetch blocks and transactions by slot. They do not test `getSignaturesForAddress`, the per-address index that recovery uses.

### Limits

- Devnet is not mainnet. Every TransferPq in these runs used the ZK ElGamal Proof Program on devnet. On mainnet-beta the program was disabled on 19 June 2025 and re-enabled in June 2026.
- Scheduled GitHub runs never fired, so the series was sent in manual bursts and H4 samples cluster around burst times.
- The public devnet RPC blocks an IP for about 60 s after three quick sends; public H4 therefore rests on 31 observed samples.
- The receiver's root key is published for both H3 runs, so anyone can recompute H3 ([instructions](data/README.md#recompute-h3)), but only for as long as devnet keeps the receiver's history and the receiver does not apply its pending credits. The recovery outputs are in [`data`](data).
- The repeat of H3 on v0.3.1 used the public RPC only. H4 and the mainnet probes were not repeated.

## H5: chunk capacity and cost

| | Estimate | Measured |
| --- | ---: | ---: |
| sources per ProcessSealedChunk | 26–34 | 27 (4,013 B); 28 take 4,151 B |
| sources per Seal + Process | ≥ 25 | 27 (4,021 B); 28 take 4,159 B |
| 26 excluded records and one accepted | — | 4,059 B; 4,067 B with Seal |
| marginal cost, accepted record | 823 CU | 880.1 CU |
| marginal cost, excluded record with return | ≈1,600 CU | 2,618.1 CU |
| sender transactions per receiver transaction | ≥ 25:1 | 27:1, with or without Seal |

Capacity is measured with a different source account for every record, the worst case for transaction size. The test asserts 27 sources with and without Seal, that 28 exceed the limit in both cases, that the chunk of 26 excluded records and one accepted record fits, and the cost bounds of the summary. The sizes for 27 sources are pinned by the baseline file; the sizes for 28 and for the mixed chunk are printed and asserted by the test.

A chunk that only excludes carries no owner record ([SPEC.md](SPEC.md#encoding)), which makes it 80 B shorter than in v0.2.0. That is why Seal and Process now hold 27 sources together; v0.2.0 held 26.

Marginal cost is `(CU(27) − CU(1)) / 26`: accepts 2,930 → 25,812 CU, returns 3,993 → 72,063 CU. The averages over the chunk of 27 are 956 and 2,669 CU. Two TransferPq with their U128 proofs need 4,668 B of instruction data, so each credit is one sender transaction.

**Why exclusion costs more than estimated.** SBF trace difference between 27 and 1 excluded records with separate live sources. The breakdown was taken on an earlier build (ELF SHA-256 `23811d9434a37deeb0ae107385c09248b52295b2ee1aa0fb6519aee3afebd677`), on which the two transactions cost 3,892 and 70,272 CU. The current baselines are 3,993 and 72,063 CU, about 65 CU per excluded record more; the breakdown was not repeated, so the table shows where the cost goes and its total is not the current figure. [`scripts/profile-chunk.py`](scripts/profile-chunk.py) is tied to that build: it hard-codes its program counters and totals, and the traces are not in the repository.

| Category | CU per extra record |
| --- | ---: |
| Ristretto: two point additions | 1,042 |
| SHA-256 | 727 |
| SBF entry, account deserialization, dispatch | 162 |
| source account checks and borrow | 73 |
| writes to account data | 10 |
| other SBF instructions and copies | 539 |
| **Total** | **2,553** |

The estimate covered the cryptography (1,769 CU); the remaining ≈780 CU is the cost of one more account in the transaction. 147 CU of SHA recompute exclusion metadata during routing; caching it is a possible optimization.

## H6: X-Wing timing

The three native runs and the WASM runs in this section are historical. For the v0.3.2 timings see the rerun below.

AMD EPYC 7763, 4 vCPU, `release`. Each run warms up with 256 pairs, then times 10,000 EncapsulateDerand + Decapsulate pairs (including key expansion inside Decapsulate). `bash scripts/check.sh bench`.

| Run | p50, ms | p99, ms | mean, ms | max, ms |
| --- | ---: | ---: | ---: | ---: |
| 1 | 0.510 | 0.612 | 0.510 | 0.740 |
| 2 | 0.514 | 0.670 | 0.516 | 0.781 |
| 3 | 0.509 | 0.679 | 0.510 | 0.749 |

**WASM.** The same benchmark binary built with `--release --target wasm32-wasip1` and run under Node.js 24.11.1 (WASI Preview 1) on GitHub Actions: AMD EPYC 9V74, 2 vCPU, Ubuntu 24.04, Rust 1.97.1. Same warm-up and pair count. Workflow [`xwing-wasm.yml`](.github/workflows/xwing-wasm.yml); raw output [`data/bench/xwing-wasm.txt`](data/bench/xwing-wasm.txt).

| Run | p50, ms | p99, ms | mean, ms | max, ms |
| --- | ---: | ---: | ---: | ---: |
| 1 | 0.823 | 1.204 | 0.862 | 2.492 |
| 2 | 0.826 | 1.232 | 0.922 | 4.161 |
| 3 | 0.829 | 1.090 | 0.839 | 1.665 |

The summary quotes the slowest of the three runs. The 5 ms threshold applies to native code; no WASM threshold was set. Not measured in a browser.

## H7 and negative variants

`ae` is 40 B (68 B with AES-GCM-SIV). The mask is a PRF output over the sequence number and the new commitment ([SPEC.md](SPEC.md#owner-balance-record)), so two different balances written under the same `seq` get unrelated masks. That is a property of the format. The regression test writes 128 pairs of different balances under one `seq`: in 0 of 128 pairs does the XOR of the two records equal the XOR of the amounts, and both records in each pair open. The test is meaningful through its negative control below, which fails when the commitment is left out of the mask.

Each weakened variant exists only under a test feature; `bash scripts/check.sh negative` requires its test to fail.

| Scenario | Weakened variant | Specified format |
| --- | --- | --- |
| repeated `rho` | `vuln-reused-r`: blindings cancel in the commitment difference | hedged `r` keeps a non-zero difference |
| repeated nonce | `vuln-nonce-only`: `eseed` and `ct` repeat | a different payment gives a different `ct` |
| repeated `seq` | `vuln-ae-no-commitment`: mask XOR reveals amount XOR | 0 matches in 128 pairs |
| changed `kind` / `src` | `vuln-meta-fields`: digest unchanged | either change alters the log link |

Additional checks reject a credit after replacing the commitment, the receiver, or flipping one bit of `ct`, `enc`, nonce or anchor.

Three tests are new in v0.3.0 and have no weakened variant. The blindings for `rho` and its bitwise complement do not sum to `(2^512 − 1) mod ℓ`; with `rho` used only as a mask they would, so the test would fail on the v0.2.0 derivation; it was not run there. A wrong `exp_available` is rejected with `AvailableMismatch` (6029) in ApplyPendingPq, ProcessSealedChunk and WithdrawPq, with the account unchanged byte for byte; one case is an Apply built for the wrong one of two withdrawals with the same sequence number, another a full withdrawal sent with a proof for another balance.

## v0.3.2 rerun

[Three runs](data/bench/v0.3.2.txt) of `bash scripts/check.sh bench` on Linux in local Docker on an Intel Core i5-8300H, Rust 1.97.1 release profile. The first run overlapped other jobs, so timings are descriptive. Each series measures 10,000 pairs for X-Wing and 200 adjacent pairs for each standalone proof type. These are library timings, not an end-to-end transfer. The last column is the median of matched ratios, not a ratio of medians.

| Run | Proof | PedKEM median, µs | SDK median, µs | Paired ratio |
| --- | --- | ---: | ---: | ---: |
| 1 | U64 | 22420.655 | 21663.530 | 1.0397 |
| 1 | U128 | 33111.086 | 34813.391 | 1.0935 |
| 2 | U64 | 11051.504 | 10771.312 | 1.0171 |
| 2 | U128 | 21414.090 | 21064.720 | 1.0160 |
| 3 | U64 | 10916.647 | 10656.222 | 1.0276 |
| 3 | U128 | 22589.103 | 20433.633 | 1.1011 |

## Hedged range prover

The client builds range proofs with its own prover, a port of the prover of `solana-zk-sdk` 7.0.1 in which every blinding scalar comes from a PRF ([SPEC.md](SPEC.md#range-proof-prover)). The program binary does not contain it: the compute-unit baselines and the binary (47,216 B) are the same before and after the port.

- A U128 proof of the port verifies with the SDK verifier, and the LiteSVM tests run with proofs of the port, which the native program accepts.
- A U64 proof is the same byte for byte for the same statement, witness, key and `rho_pr`, and differs when any of them changes.
- Standalone proofs and withdrawals use a fresh 64-byte `rho_pr`. In v0.3.2 Transfer uses the last 64 bytes of the 144-byte credit draw. For each proof, the number of derived scalars, `2N + 4`, is checked in the code.

**Time to build a proof.** Three runs of `bash scripts/check.sh bench` at `b60d4b1` (main, v0.3.1 formats) in GitHub Codespaces (AMD EPYC 7763, release build, `solana-zk-sdk` 7.0.1). Each run used 10 warm-up proofs per prover and proof type, then 200 adjacent pairs per proof type, alternating which prover ran first. U64 uses one 64-bit range; U128 uses two 64-bit ranges. The last column is the median of the 200 per-pair PedKEM/SDK ratios.

| Run | Proof | PedKEM median (ms) | SDK median (ms) | Median paired PedKEM/SDK |
| --- | --- | ---: | ---: | ---: |
| 1 | U64 | 13.766 | 13.183 | 1.0442× (+4.42%) |
| 1 | U128 | 26.157 | 25.158 | 1.0393× (+3.93%) |
| 2 | U64 | 14.152 | 13.864 | 1.0206× (+2.06%) |
| 2 | U128 | 27.083 | 25.522 | 1.0608× (+6.08%) |
| 3 | U64 | 12.680 | 12.229 | 1.0371× (+3.71%) |
| 3 | U128 | 24.238 | 23.833 | 1.0166× (+1.66%) |

PedKEM's prover was slower than the SDK's in all six comparisons, by 2–6% in the median paired ratio. The size of the gap varied between runs on the shared host, and three runs do not narrow it further.

**Earlier runs, v0.3.0.** The same three runs at `11a483d`, with the v0.3.0 formats:

| Run | Proof | PedKEM median (ms) | SDK median (ms) | Median paired PedKEM/SDK |
| --- | --- | ---: | ---: | ---: |
| 1 | U64 | 12.562 | 12.157 | 1.0337× (+3.37%) |
| 1 | U128 | 24.669 | 23.784 | 1.0370× (+3.70%) |
| 2 | U64 | 12.376 | 12.217 | 1.0135× (+1.35%) |
| 2 | U128 | 24.567 | 23.762 | 1.0333× (+3.33%) |
| 3 | U64 | 12.265 | 13.613 | 0.9005× (−9.95%) |
| 3 | U128 | 23.941 | 26.289 | 0.9101× (−8.99%) |

In run 3 the SDK was the slower prover for both proof sizes, and the paired ratios fell below 1.0.

## Discrete-log disclosure model

`bash scripts/check.sh quantum`. The model replaces `H` by `19·G`, so that an oracle can return the discrete logarithm of every commitment in a transcript. A transcript holds two credits and the two owner records that follow them, for one of the two amount sequences `[11, 29]` and `[17, 23]`.

The test checks one thing exactly: for both candidate sequences there are blindings that match every disclosed logarithm. This is the perfect hiding of the commitments, checked on 10,000 transcripts.

The test also runs one fixed distinguisher: a bit of a SHA-256 hash over all PedKEM credit and owner fields, the disclosed logarithms and the static and ephemeral X25519 secrets. Over 10,000 trials it guessed right 5,024 times (50.24%), within ±1.5 pp of chance (4,982 on v0.1.0). A hash bit is at chance whatever the transcript contains, so this number guards the test harness only. It is not evidence that `ct`, `enc`, `ae` and the anchors hide the amounts; that rests on the assumptions listed in [SPEC.md](SPEC.md#security-considerations). Native range-proof bytes are not modelled.

A separate test reproduces both sides of the X25519 exchange and builds a candidate with the same X25519 half and an independent ML-KEM secret; it does not open the original credit.

## Mask-reuse bound (Lemma 2 of the design document)

This test supports [Lemma 2 of DESIGN.md](DESIGN.md#58-owner-record-and-mask-reuse). It concerns polynomial masks, which the implemented formats do not use.

A mask is the evaluation of a secret random polynomial of degree `d` over a prime field at a public point. [`pedx-core/tests/lemma2.rs`](pedx-core/tests/lemma2.rs) enumerates all 27 configurations `(p, d, n)` with `p ∈ {11, 13, 17}`, `d ∈ {0, 1, 2}`, `1 ≤ n ≤ d + 2` exactly. For `n ≤ d + 1` the distribution is uniform for any openings; for `n = d + 2` a distinguishing public tuple exists for every `(p, d)`. The bound is tight.

## Vectors

- **X-Wing:** `x-wing` 0.1.1 matches all three draft-11 KATs (KeyGen, EncapsulateDerand, Decapsulate) on full `ek`, `ct`, `ss`.
- **ML-KEM:** `ml-kem` 0.3.4 (final FIPS 203) passes three NIST ACVP KeyGen and three Encapsulation vectors, each with Decapsulation of the same ciphertext.
- **PedKEM regression.** The Python generator recomputes the 43 fields of [pedx-protocol.txt](pedx-core/vectors/pedx-protocol.txt) from protocol inputs. The [independent check](scripts/verify-spec.py) also checks the three X-Wing KATs and decapsulation of the protocol ciphertext, for 47 checks. The Rust tests consume the same field values. The [U64 proof digest](pedx-core/vectors/proof-u64.txt) is a separate Rust regression check. Python does not generate proof bytes or validate this digest.

[Sources of the vector files](pedx-core/vectors/README.md).

## CU and size baselines

Whole signed transaction, including the native proof or Seal where present. Data size is the last PedKEM instruction. Source of truth: [`stage3a.tsv`](pedx-tests/baselines/stage3a.tsv).

| Path | CU | Data, B | v1, B |
| --- | ---: | ---: | ---: |
| InitAccount | 2,001 | 45 | 294 |
| DepositPq | 4,257 | 9 | 258 |
| TransferPq + U128 | 204,307 | 1,333 | 2,685 |
| ApplyPendingPq | 1,773 | 161 | 410 |
| SealPending | 1,102 | 1 | 250 |
| Process, 1 accept | 2,930 | 219 | 468 |
| Process, 27 accepts | 25,812 | 1,886 | 2,135 |
| Process, mixed chunk | 5,426 | 324 | 606 |
| Process, 1 return to live source | 3,993 | 140 | 422 |
| Process, 27 returns to live sources | 72,063 | 2,873 | 4,013 |
| Seal + Process, 27 returns | 73,165 | 2,873 | 4,021 |
| Process, parked: source closed | 3,710 | 140 | 422 |
| Process, parked: source recreated | 3,782 | 140 | 422 |
| Process, parked: Return excluded | 3,445 | 140 | 389 |
| Process, Deposit exclusion rejected | 2,632 | 140 | 389 |
| WithdrawPq + U64 | 115,479 | 129 | 1,384 |
| WithdrawPq, identity remainder | 3,865 | 129 | 378 |
| SetMode | 589 | 2 | 218 |
| Process, 1 return into overflow | 3,967 | 140 | 422 |
| RequeueReturn | 2,741 | 105 | 354 |

The label `process_accept_max` denotes the 27-entry comparison batch, not an upper bound for acceptance. The two overflow paths measure a single return and its later requeue separately.

## Token-2022 confidential transfers

For comparison, `bash scripts/check.sh token-2022-baseline` runs the released Token-2022 program in the same environment (test [`token_2022_baseline.rs`](pedx-tests/tests/token_2022_baseline.rs)). CI runs it on every push to main and on every pull request.

- **Versions.** `spl-token-2022` 11.1.0, the release binary `spl_token_2022-11.1.0.so`, which the script downloads and the test checks against SHA-256 `3dde54d202caa2d10514fd58a154df5f26f07643f9f5fd0402ff08084f0cb954`. Client: `spl-token-2022-interface` 3.1.0, `spl-token-confidential-transfer-proof-generation` and `spl-token-confidential-transfer-proof-extraction` 0.6.1, `solana-zk-sdk` 7.0.1. LiteSVM 0.18.2 with the Agave 4.3.2 runtime.
- **Setup.** v1 transactions with one signature each. The mint has no auditor and no transfer fees.
- **What the test checks.** That the public balance and the decrypted available balance are right after each apply, the transfer and the withdrawal; that every transaction fits 4,096 B; and that in a transaction with inline proofs the parts of the compute units sum exactly to its total. It prints the figures below and compares them with no baseline file: a change in them does not fail the test.

Whole signed transaction or transactions. Data is the instruction data of all instructions; a row with several transactions gives sums. With proofs inline, every proof is an instruction of the same transaction. With context-state accounts, as in the helpers of the Rust client, each proof context is created and verified in one transaction and closed in another; these transactions are included.

| Path | Transactions | CU | Data, B | v1, B |
| --- | ---: | ---: | ---: | ---: |
| Deposit | 1 | 10,281 | 11 | 260 |
| ApplyPendingBalance | 1 | 7,954 | 46 | 262 |
| Transfer, proofs inline | 1 | 238,220 | 2,036 | 2,395 |
| Withdraw, proofs inline | 1 | 123,821 | 1,307 | 1,629 |
| Transfer, context-state accounts | 7 | 247,976 | 2,195 | 4,181 |
| Withdraw, context-state accounts | 5 | 130,263 | 1,413 | 2,798 |

The native verifier does not log the compute units of a proof, so the test also runs each proof instruction in a simulation of its own; the Token-2022 instruction's figure is taken from the runtime log.

| Path | Token-2022 instruction | Equality proof | Ciphertext-validity proof | Range proof |
| --- | ---: | ---: | ---: | ---: |
| Transfer, proofs inline | 15,420 | 6,400 | 16,400 | 200,000 (U128) |
| Withdraw, proofs inline | 6,421 | 6,400 | n/a | 111,000 (U64) |

A token account with the confidential-transfer extension has 465 B; the value of its `ConfidentialTransferAccount` extension has 295 B.

## Test strength

**v0.3.2 local runs.** The native workspace has 68 passing tests. The separate program build with bootstrap has 41 (overlap with the first set). The CU target ran 39 tests (1 + 6 + 6 + 26), with 20 stage 3a rows. The Token-2022 comparison and state machine each ran one test, the latter with four generated cases. The isolated devnet client ran eight offline summary tests. No transaction was submitted to a cluster.

**v0.3.2 mutation run.** With cargo-mutants 27.1.0, run `bash scripts/mutations.sh program`, then `owner` and `wire`, using one default 0/1 shard each and the same filters as before. For the local test profile, package overrides set opt-level = 3 for curve25519-dalek and sha2. Program: 136 tested, 132 caught, 4 unviable. Owner: 2 tested and caught. Wire: 46 tested, 42 caught, 4 unviable. In total: 184 tested, 176 caught, 8 unviable, none missed or timed out. The initial wire run missed replacement of the Init anchor by zero. A fixed digest test now covers that case.

The earlier 10,000-sequence run uses v0.3.1 formats. The reported 301-second parser run uses v0.1.0. Short CI parser runs target 20 seconds on pushes to main, pull requests and manual runs. The weekly job targets 300 seconds.

- **Exact failure causes.** The instruction-rejection cases in the SBF suite check the instruction index and the specific `PedxError` code. For example, a chunk that does not fold to the cursor gives `ChunkDigest` (6016); an excluded Transfer whose source is missing or read-only gives `MissingReturnSource` (6018) or `ReturnSourceReadOnly` (6019). Codes 6000–6034 are checked for stability and uniqueness.
- **Mutation testing** (`cargo-mutants` 27.1.0, weekly). Three suites: the wire parser and error codes, the host-tested program functions, and `transfer_pq` and `withdraw_pq` replaced as whole functions. On main at `31dfc1e` (9 December 2026, v0.3.1 formats), all 11 shards: 176 mutants, 168 caught, 8 unviable, 0 survived, 0 timeouts. By suite: wire parser and error codes (`pedx-core`) 44 mutants, 40 caught, 4 unviable; program functions (`pedx-program`) 130, 126, 4; `transfer_pq` and `withdraw_pq` 2, 2, 0. The wire suite builds `pedx-core` without default features; it could not build since v0.3.0, which added the `prover_timing` example, and `33fcff0` (PR #4) fixed this by making the `prover_timing` example and the `domain_separation` test require the `client` feature. Earlier: on v0.2.0 173 mutants, 165 caught, 8 unviable, 0 survived ([run](https://github.com/beriktassuly/pq-confidential-amounts-for-solana/actions/runs/47690915973)); on v0.1.0 171, 163, 8, 0. Unviable mutants do not compile (e.g. `RefMut` constructors, `Default` on parser outputs, `std` in a `no_std` crate).
- **State machine** (proptest, SBF in LiteSVM, three owners): 10,000 sequences of 19–48 steps in 10 weekly shards of 1,000; on v0.3.1 on main at `0f677d6` (8 December 2026), on v0.2.0 in [this run](https://github.com/beriktassuly/pq-confidential-amounts-for-solana/actions/runs/47690919585). Inputs include garbage `ct`/`enc`, changed records, reordered records and prefixes, and replays of signed transactions (`AlreadyProcessed`). After every step: transition status, public balances, openings of all aggregates, sums, cursor, digests, counters, owner `ae` and anchors.
- **Host tests:** 400 random buckets peeled by random chunks from the end; value leaving sealed appears exactly once in `available`, parked, or the sender's pending.
- **Fuzzing** (`cargo-fuzz` 0.13.2, real `Instruction::parse`): 72,868,094 inputs in 301 s without a failure on v0.1.0; CI runs 20 s per PR and 300 s weekly.

**Not covered.**

- The branch of ProcessSealedChunk that returns an excluded Transfer into the processing account's own pending log has host tests only. Since v0.2.0 no record can reach it, because TransferPq rejects a transfer to the source account.
- Mutation testing covers the wire parser, the error codes and the program functions that run without the SBF runtime. It does not mutate the hash log (`journal.rs`), the client cryptography (`crypto.rs`), `initialize`, or the new `requeue_return` and `append_return` helpers. It includes `write_initial_state`. It also excludes the inside of `transfer_pq` and `withdraw_pq`, which get whole-function mutants only.
- Fuzzing covers the instruction parser, not the program.
- The devnet client and its unit tests are a separate workspace that CI does not build.
