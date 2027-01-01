# pq-confidential-amounts-for-solana

**PedKEM** is a research prototype for confidential transfers on Solana. It aims to keep amounts private against an adversary who records the ledger today and obtains a quantum computer later ("harvest now, decrypt later", HNDL). The crates use the name `pedx`.

The program performs amount arithmetic on Pedersen commitments. The ledger also carries the encapsulation, masked openings and hash anchors. The opening of each commitment travels to the receiver through a key encapsulation mechanism; this repository instantiates it with [X-Wing](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11) (ML-KEM-768 + X25519). It holds a working Solana program, the client cryptography, tests and measurements.

PedKEM protects the *confidentiality of amounts* only. It does not make Solana post-quantum: signatures, range-proof soundness and the binding of commitments still rest on discrete logarithms. See [Limitations](#limitations).

> [!WARNING]
> Unaudited research software. Never use real assets. The default program uses mock token accounts. The separate [Token-2022 adapter](BRIDGE.md) runs in LiteSVM and requires a trusted configuration.

PedKEM verifies range proofs with the native ZK ElGamal Proof Program. That program was disabled on mainnet-beta on 19 June 2025 (epoch 805) after a vulnerability report ([post-mortem](https://solana.com/news/post-mortem-june-25-2025)) and re-enabled in June 2026. Program costs and transaction sizes come from local LiteSVM. The older network experiments used devnet for transfers and read-only mainnet queries for history availability.

## Credit recovery and optional profiles

The [0.4.0 changes](CHANGELOG.md) preserve the default v0.3.2 wire format. A sender can now check a proposed registration against a separately authenticated receiver snapshot before requesting randomness. Wallets that match on `CreditError` must handle two new cases.

| Question | Local test or profile |
| --- | --- |
| Can a receiver still spend while one transfer is unreadable? | [Three payments](pedx-tests/tests/stage3a/novelty.rs) exercises two senders, a failed opening, partial acceptance and a separate payer Apply. |
| Can a transfer be excluded without retrieving the original transaction? | [Retained records](RETAINED.md) keep two banks of exclusion metadata. Missing openings and overflow witnesses still matter. |
| What does a frozen snapshot establish? | [Claim verification](CLAIM.md) checks one public opening of the available balance. It does not authorize payment or prevent replay. |
| Can the client use a fresh encapsulation draw? | [Randomized encapsulation](RANDOMIZED.md) takes a separate draw and has different assumptions about randomness failure. |
| Can the mock balances be backed by tokens? | [Bridge](BRIDGE.md) locks and releases tokens for one configured mint through the unmodified Token-2022 program. |
| What can a third party inspect or charge? | [Audit](AUDIT.md) and [public fees](POLICY.md) share a policy profile. A malformed envelope can prevent audit, and a percentage fee reveals the opening. |

See [PROFILES.md](PROFILES.md) for the toolchain, control checkout and replay. Build one program profile at a time. The bridge and policy tests run separately.

## Problem

Token-2022 Confidential Transfers encrypt amounts with twisted ElGamal over Ristretto255. Its security rests on the hardness of discrete logarithms, which Shor's algorithm computes on a large quantum computer.

The ledger is public and permanent. Every ciphertext written today can be copied today and decrypted once such a computer exists, and nothing done later protects amounts that are already on chain.

Copies are easy to get. The complete ledger from genesis is published as a public archive ([Old Faithful](https://docs.old-faithful.net/)). In our read-only RPC probes in December 2026, one provider served a block and a transaction at every tested age up to one year in all three runs. The public endpoint served every probe up to 90 days in all three runs and the one-year probe in one of them; it answered the other deep probes with HTTP 429 ([details](MEASUREMENTS.md#mainnet-read-only)).

## Idea

Future amount privacy is conditional on the key-generation, KEM, PRF and proof assumptions in [DESIGN.md](DESIGN.md). Use an independent 64-byte master secret per wallet for this security profile.

- **Amount on chain.** A Pedersen commitment `C = x·G + r·H`. For a uniformly random `r` it is perfectly hiding. The native range proofs already work on such commitments.
- **Opening for the receiver.** The sender encapsulates to the receiver's X-Wing key and masks `(x, r)` with a key derived from the shared secret and from the payment context (mint, source, receiver, `C`, key version, nonce). A SHA-256 anchor `a` commits to the opening.
- **No proof that the ciphertext is well formed.** Such a proof would be the expensive part of a post-quantum design. PedKEM replaces it with a rule: a credit does not enter the receiver's balance until the receiver has checked it.
- **Receiver protection.** Credits enter a hash-chained *pending* log. The receiver reads them from transaction history, opens them off chain, then either applies the whole log or seals it and processes it in chunks. A credit the receiver cannot open is excluded: it goes back to its sender, or is parked if the sender's account is gone, and does not enter the receiver's balance.
- **Owner balance.** The opening of `available` is stored on chain masked in 40 bytes (`ae`), with a SHA-256 anchor `A`, bound to the mint, account, incarnation, next sequence and commitment. At sequence zero the authorized Init fixes the public opening (0,0) and its canonical anchor. Recovery checks the authenticated account snapshot, including that special case.

A transfer debits the sender at execution. Without receiver action the credit stays pending. An exclusion returns a transfer to the original live source incarnation. If its pending bucket is full, the return enters the source's authenticated overflow log. Its owner can requeue it after making room. An excluded Return and a transfer whose source is no longer live go to the processing account's parked log. Deposits cannot be excluded.

```mermaid
sequenceDiagram
    autonumber
    participant S as Sender
    participant Chain as Solana (PedKEM + ZK ElGamal Proof Program)
    participant R as Receiver
    S->>S: C = x·G + r·H
    S->>S: X-Wing encapsulate to receiver key → ct, shared secret
    S->>S: enc = (x, r) ⊕ KDF(secret, C, …), anchor a
    S->>Chain: U128 range proof over [available − C, C] + TransferPq
    Chain->>Chain: verify proof, append (C, meta) to receiver's pending log
    R->>Chain: read history over RPC
    R->>R: decapsulate ct → open (x, r) → check C and a
    R->>Chain: ApplyPendingPq, or SealPending + ProcessSealedChunk
```

```mermaid
flowchart LR
    T[TransferPq] --> P[(pending log)]
    P -- "ApplyPendingPq: all credits open" --> AV[available]
    P -- SealPending --> SE[(sealed bucket)]
    SE -- "ProcessSealedChunk, chunks from the end" --> D{opens?}
    D -- yes --> AV
    D -- "no, source live" --> RET[return to sender]
    D -- "no, source gone" --> PK[(parked)]
```

### What a harvest-now adversary learns

This table covers the default protocol under the assumptions in [DESIGN.md](DESIGN.md). The adversary holds the whole ledger and, later, a quantum computer.

| On chain | Protected by | Learns `x`? |
| --- | --- | --- |
| `C` and every sum of commitments | Pedersen hiding: perfect for uniform `r`, no assumption | No |
| range proofs | zero knowledge of Bulletproofs (statistical, random-oracle model) | No |
| `ct` | IND-CCA security of ML-KEM-768; the X25519 half of X-Wing does not count against a quantum adversary | No |
| `enc`, `ae` | HKDF-SHA-512 output under a secret the adversary cannot derive | No |
| anchors `a`, `A` | SHA-256 over an input that includes a secret 256-bit value (random-oracle model) | No |

Not hidden, by design: sender and receiver addresses, timing, deposit and withdrawal amounts, and which credits a receiver accepted or returned. A balance that consists only of the owner's own deposits has a zero blinding and is public too.

A discrete-log break does not reveal amounts. It does let an attacker open a commitment to a different amount and forge range proofs, that is, create tokens, and it breaks Ed25519 signatures. PedKEM does not address that. What the formats prepare for a migration is described in [DESIGN.md](DESIGN.md#7-migration-and-q-day); the migration itself is not implemented.

## Results

[MEASUREMENTS.md](MEASUREMENTS.md) records the v0.3.2 control and earlier experiments. The table below summarizes those runs. Use [the profile replay](PROFILES.md) to measure the optional programs. [devnet/PROTOCOL.md](devnet/PROTOCOL.md) documents the historical network experiments.

The original H3, H4 and mainnet probes used v0.1.0. H3 was [repeated on v0.3.1](MEASUREMENTS.md#h3-repeated-on-v031). Consult [the format history](SPEC.md#versions) before decoding an archive. Neither series measured network recovery for the v0.3.2 format.

Environment: LiteSVM 0.18.2 with the Agave 4.3.2 runtime, SBPF v3, v1 transactions ([SIMD-0385](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0385-transaction-v1.md), active on mainnet-beta since 15 September 2026). Details: [MEASUREMENTS.md](MEASUREMENTS.md).

| | Hypothesis | Result | Status |
| --- | --- | --- | --- |
| H0 | Syscall prices match Agave | 0% deviation (source comparison) | ✅ |
| H1 | TransferPq fits one v1 transaction | 2,685 B of 4,096 | ✅ |
| H2 | Native proofs work on bare commitments | yes, except the identity point → rule S16 | ✅ with limit |
| H3 | Receiver recovers all credits from RPC history | devnet, v0.1.0: 200 of 200 on both RPCs, 61 h after the first credit; again at 127 h. v0.3.1: 200 of 200 on the public RPC, 91 h after the first credit | ✅ on devnet (v0.1.0 and v0.3.1) |
| H4 | Median send → finalized ≤ 1 s | devnet: public RPC 0.62–0.93 s (31 observed sends of 44); Helius 0.68–1.06 s | ✅ public, undetermined Helius |
| H5 | ≥ 26 exclusions per chunk, cost within limits | 27, with or without Seal; 880 / 2,618 CU per record | ✅ |
| H6 | X-Wing encaps + decaps under 5 ms | 0.514 ms p50 native; 0.829 ms p50 WASM (Node.js) | ✅ native |
| H7 | `ae` mask safe under `seq` reuse | holds by construction; regression test: 0 of 128 pairs leak | ✅ test |

For the ordinary control, TransferPq carries 1,333 bytes of instruction data. A transfer uses 204,307 CU, including 200,000 for the native U128 check. The confidential state takes 528 bytes of a 600-byte mock account. A Token-2022 confidential transfer in the same environment uses 238,220 CU, including 222,800 for native proofs ([comparison](MEASUREMENTS.md#token-2022-confidential-transfers)).

The v0.3.2 local run passed 68 workspace tests, 41 overlapping bootstrap program tests and 39 CU tests. Of 184 mutations, 176 were caught and eight did not compile. The 10,000-sequence state-machine run used the v0.3.1 format and the 72.9 M parser inputs are from v0.1.0. See [scope and gaps](MEASUREMENTS.md#test-strength).

## Limitations

- **Mock accounts.** The ordinary program keeps the owner, mint and public balance in the test account. The bridge is a separate adapter. There is no native Token-2022 extension.
- **Audit and fees.** The ordinary program has neither. In the policy profile, acceptance does not guarantee delivery to the auditor. The percentage tariff discloses both amount and blinding.
- **Soundness is not post-quantum.** After a discrete-log break, commitments stop binding and range proofs stop being sound.
- **History.** A missing record can block reconstruction in the ordinary profile. A receiver can still process an authenticated suffix with its starting digest. Retained metadata can support exclusion but cannot supply a missing opening. In both cases the wallet must authenticate the snapshot and its freshness.
- **The sender needs history too.** Keep the signed outgoing opening and anchor material until settlement. The transaction and a wallet key alone need not reconstruct the original random inputs. A migration claim may also require the original receiver key, its version and the link from the Return to the original transaction.
- **Key distribution is not specified.** The account stores only a hash of the receiver's 1,216-byte encapsulation key. In the devnet runs the sender derived that key from the receiver's secret, which is a test shortcut.
- **No key rotation.** `ek_version` is set once, at InitAccount.
- **Griefing.** Anyone can fill a pending log with unreadable credits. Honest senders then see `PendingFull` until the receiver frees space. The H5 result concerns returns to distinct live sources. It gives no general cleanup rate.
- **Parked credits have no exit** in the prototype.
- **H3 is a devnet result**, on v0.1.0 and again on v0.3.1, each time for 200 transfer credits from one sender to a receiver that had not applied before. The v0.3.1 run used one RPC provider, the public one. The mainnet probes test block and transaction availability by slot, not the per-address index that recovery uses.
- **H4 is undetermined on Helius**, and the public verdict rests on the 31 observed sends of 44.
- **WASM timing** was measured under Node.js, not in a browser.
- **Encapsulation.** The default client uses the derandomized `hazmat` interface ([rationale](DESIGN.md#56-hedged-encapsulation-and-fips-203)). The [randomized client](RANDOMIZED.md) relies on a fresh independent draw. No independent audit of these specific builds or certification is claimed.
- **Proof sketches only.** The security argument in [DESIGN.md](DESIGN.md) consists of proof sketches under stated assumptions. It has not been peer reviewed.

## Repository

| Path | Contents |
| --- | --- |
| [`pedx-core`](pedx-core) | wire formats, hash log, client cryptography (`client` feature; `no_std` without it), test vectors |
| [`pedx-program`](pedx-program) | the Solana SBF program |
| [`pedx-tests`](pedx-tests) | LiteSVM tests, CU and size baselines, state-machine properties, Token-2022 comparison |
| [`pedx-bench`](pedx-bench) | X-Wing timing |
| [`fuzz`](fuzz) | wire-parser fuzz target |
| [`devnet`](devnet) | devnet and read-only mainnet RPC client, a separate workspace ([protocol](devnet/PROTOCOL.md)) |
| [`data`](data) | raw outputs of the devnet, mainnet and WASM runs |
| [`scripts`](scripts) | entry points, mutation suites, CU profiling, an independent Python re-derivation of the test vectors from SPEC |

## Reproduce

For the ordinary, bootstrap and four optional program binaries, run `bash scripts/elf.sh` on a clean Linux checkout with Git and Docker. It builds each variant twice from committed sources and verifies the checksums. The test commands below use Linux x86-64. You need `bash`, `curl`, `git`, a C toolchain, `python3`, and network access: `setup` installs `rustup` if it is missing, and `cu` downloads the pinned Agave release and the SBF platform tools on first run. Toolchain versions are pinned in [`Cargo.toml`](Cargo.toml) under `[workspace.metadata.pedx]` and `[workspace.metadata.solana]`.

```bash
bash scripts/check.sh setup        # pinned Rust with rustfmt and clippy
bash scripts/check.sh native       # fmt, clippy, host tests
bash scripts/elf.sh                # two clean Docker builds per variant, compare SHA-256
bash scripts/check.sh cu           # SBF build, LiteSVM tests, CU and size baselines
bash scripts/check.sh properties   # state-machine properties (PROPTEST_CASES, default 4)
bash scripts/check.sh negative     # each weakened variant must fail its test
bash scripts/check.sh quantum      # discrete-log disclosure model
bash scripts/check.sh bench        # X-Wing and range-prover timing
bash scripts/check.sh token-2022-baseline  # Token-2022 confidential transfers, same environment
bash scripts/check.sh fuzz-setup && bash scripts/check.sh fuzz
```

Run `cu` before `properties`: the property tests load the SBF binary that `cu` builds. `fuzz` runs for 20 s unless `PEDX_FUZZ_SECONDS` says otherwise.

A step passes when it exits with status 0. `cu` checks the listed PedKEM regression rows exactly against [`pedx-tests/baselines`](pedx-tests/baselines). The Token-2022 comparison prints its measurements. Timings depend on the host. ELF hashes require the fixed toolchain, registry path and clean directories.

### Optional program profiles

Follow [PROFILES.md](PROFILES.md) to prepare the pinned control and toolchains. Run these commands from the repository root.

```bash
bash scripts/reproduce-profiles.sh
bash scripts/clean-profiles.sh
```

The replay places observations and tables under `target/profile-logs/`. The second command compares two builds per program profile and saves the binaries under `target/double/`. Keep generated keypair files and other local build products private.

### Additional checks

```bash
# devnet client: build and unit tests (separate workspace, not run by check.sh)
cargo +1.97.1 test --locked --manifest-path devnet/client/Cargo.toml

# recompute H4 from the raw send logs
cargo +1.97.1 run --locked --release --manifest-path devnet/client/Cargo.toml -- h4 h4.json data/devnet/sends/*.json

# re-derive every test-vector value from SPEC.md alone, in Python
pip install cryptography==50.0.1
python3 -I scripts/verify-spec.py .
python3 -I scripts/verify-audit.py

# mutation suites (slow)
bash scripts/mutations.sh setup
bash scripts/mutations.sh wire && bash scripts/mutations.sh program && bash scripts/mutations.sh owner
```

The WASM benchmark commands are in [`xwing-wasm.yml`](.github/workflows/xwing-wasm.yml); they need Node.js 24. H3 can be recomputed with the published devnet receiver key: see [data/README.md](data/README.md#recompute-h3). The devnet deployment steps are in [devnet/PROTOCOL.md](devnet/PROTOCOL.md).

## Documents

- [SPEC.md](SPEC.md): key derivation, credit and balance formats, hash log, instructions, account layout, error codes.
- [MEASUREMENTS.md](MEASUREMENTS.md) records the control and historical measurements.
- [PROFILES.md](PROFILES.md) covers the local experiments and their assumptions.
- [devnet/PROTOCOL.md](devnet/PROTOCOL.md): method for H3 and H4 on devnet and for the read-only mainnet probes.
- [data/README.md](data/README.md): raw run outputs.
- [pedx-core/vectors/README.md](pedx-core/vectors/README.md): test vectors and their sources.
- [DESIGN.md](DESIGN.md): design rationale, threat model and security argument; code changes made and proposed.

## Related work

PedKEM builds on, and should be read against, the following.

- **Token-2022 Confidential Transfers** ([docs](https://solana.com/docs/tokens/extensions/confidential-transfer)) and the account-based line of work it belongs to, for example [Zether](https://eprint.iacr.org/2019/191): balances are ElGamal ciphertexts on chain, which is what HNDL targets.
- **Zcash.** Shielded value commitments are perfectly hiding; the note ciphertext is the part a quantum adversary who knows the address can read. A hybrid of Diffie–Hellman and Kyber-768 for note encryption was proposed in 2022 ([zcash#6121](https://github.com/zcash/zcash/issues/6121)); see also [Bowe, 2025](https://seanbowe.com/blog/zcash-and-quantum-computers/) and [ZIP 2005](https://github.com/zcash/zips/blob/main/zips/zip-2005.md).
- **Monero.** [Carrot](https://github.com/jeffro256/carrot/blob/master/carrot.md) gives forward secrecy while addresses stay secret; [Jamtis](https://gist.github.com/tevador/639d083c994c1ef9401832c08e2b7832) aims at known addresses.
- **Switch commitments.** [Ruffing and Malavolta, 2017](https://eprint.iacr.org/2017/237) address the loss of binding; [Hrubiian, Redko and Ruffing, 2026](https://eprint.iacr.org/2026/2173) show that in Liquid and Monero the Pedersen commitment together with the on-chain ciphertext that conveys the amount to the receiver already forms one. PedKEM's credit has the same shape; whether their theorems carry over is not shown here.
- **Fully post-quantum confidential transactions** from lattices, for example [MatRiCT](https://eprint.iacr.org/2019/1287) and [MatRiCT+](https://eprint.iacr.org/2021/545): post-quantum soundness as well, at a much larger proof size.
- **HNDL on public ledgers:** [Mascelli and Rodden, Federal Reserve FEDS 2025-093](https://www.federalreserve.gov/econres/feds/harvest-now-decrypt-later-examining-post-quantum-cryptography-and-the-data-privacy-risks-for-distributed-ledger-networks.htm).
- **Building blocks:** [X-Wing](https://eprint.iacr.org/2024/039), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [Bulletproofs](https://eprint.iacr.org/2017/1066).

[Exonum](https://bitfury.com/content/downloads/building-a-private-currency-service-using-exonum-002.pdf) already required receiver acceptance and provided timed returns. PedKEM studies a fixed-size account representation with history-backed batches, explicit exclusion, and a separate log for returns to a full source. It has no automatic timeout.

## Security

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## License and citation

[Apache-2.0](LICENSE). To cite, use [CITATION.cff](CITATION.cff).

© 2026 Mukhammedali Beriktassuly
