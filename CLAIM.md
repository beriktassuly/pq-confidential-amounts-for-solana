# Verifying an available balance after freeze

`claim` is an opt-in feature of `pedx-program`. It verifies the public predicate of Appendix E.1 for one available record in the fixed-size mock format. Successful verification returns `Ok(())`. The instruction performs no transfer and writes no state. **The amount, its blinding, and the salt are public.** Anyone who sees a claim can submit it again.

## Source of the frozen record

The test provisions the mock mint and mock balances in a local LiteSVM bank. The normal authority signs `SetMode(Frozen)` after ordinary signed balance updates. The experiment trusts this authority, the bank, the original provisioning of the mint and account, the selected program code, the program's one-way mode check, and the absence of administrative replacement or rollback. It does not implement a freeze decision, finality service, snapshot exporter or consensus proof.

The verifier loads two distinct read-only, live, non-executable accounts owned by the invoked program. The first is the 33-byte `MintConfig` with mode Frozen. The second is the 600-byte `MockAccount` with its mint set to the first address and `flags = 1`. Exact lengths are required. The fixed record includes 528 bytes of `AccountState`. Retained-bank account tails are outside this experiment. Statement selectors are compared to these authenticated accounts. The instruction accepts no ledger slice in its payload.

`Snapshot::from_records` and `Snapshot::prepare` provide the client path. The caller must authenticate the program, account addresses, mint, owner, contents and freshness together before preparing a disclosure. The fixture reads the same local bank as the verifier. A view hash alone cannot establish authenticity. The expected mint and account must be checked by any consumer of the verification result. A new claim about another valid record is a different statement.

The 32-byte selector is SHA-256 of the concatenation

```text
tag("pedx1/claim-snapshot") || mint_address || bytes(MintConfig) ||
account_address || bytes(MockAccount)
```

Here `tag` prefixes its ASCII label with its one-byte length. The selector fixes the exact two records, including fields outside available, even if a change leaves the anchor context intact. The verifier recomputes it from the current frozen bank. This is a local snapshot choice. It does not identify a particular historical slot or establish global freshness across banks.

## Public instruction

Opcode 11 precedes a 184-byte fixed-width payload. Integers are unsigned little-endian. Offsets include the opcode. Trailing or missing bytes fail.

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 1 | 11 |
| 1 | 32 | Mint |
| 33 | 32 | Account |
| 65 | 8 | Incarnation |
| 73 | 8 | Stored anchor sequence |
| 81 | 32 | Snapshot selector |
| 113 | 8 | Public amount `b` |
| 121 | 32 | Canonical scalar `r` |
| 153 | 32 | Salt |

The client recovers the available opening from the owner record and derives its balance salt. Sequence zero uses the public triple of all zeros. Later zero balances still use the ordinary salt derivation.

After checking the selectors, verification requires the stored compressed point to equal `bG + rH`. The SBF path uses the Ristretto operations of `solana-curve25519`. The host checks `H` against `solana-zk-sdk` 7.0.1. Sequence zero requires the identity point and the all-zero triple explicitly. Both branches require the stored anchor to equal SHA-256 of

```text
tag("pedx1/anchor") || mint_address || account_address ||
u64(incarnation) || u64(anchor_seq) || u64(b) || r || salt
```

Neither the selector nor the opcode enters this preimage. The verifier does not need owner secrets or the masking key. A broken owner record can prevent client preparation. A positive result says nothing about an owner's ability to recover that record.

| Code | Meaning |
| ---: | --- |
| 6300 | Account list, runtime ownership, mutability or liveness |
| 6301 | Payload length |
| 6302 | Mint outside Frozen |
| 6303 | Record shape, aliasing, flags or mint linkage |
| 6304 | Mint, account, incarnation or sequence selector |
| 6305 | Snapshot selector |
| 6306 | Initial public zero rule |
| 6307 | Blinding scalar rejected |
| 6308 | Available point mismatch |
| 6309 | Anchor mismatch |
| 6310 | Client recovery failed before submission |

## Local reproduction

Use a clean host target and a separate clean SBF target for this source tree with the toolchain pinned in `Cargo.toml`. Run from the workspace root.

```bash
export CARGO_TARGET_DIR="$PWD/target/claim-host"
cargo +1.97.1 test --locked -p pedx-core --lib claim:: -- --nocapture --test-threads=1
CARGO_TARGET_DIR="$PWD/target/claim-build" cargo +1.97.1 build-sbf \
  --manifest-path pedx-program/Cargo.toml --arch v3 --tools-version v1.57 \
  --sbf-out-dir "$PWD/target/claim" --features claim -- --locked
cargo +1.97.1 test --locked -p pedx-tests --test claim -- \
  --ignored --nocapture --test-threads=1
```

Expect one host test and three SBF tests. Each `S3` row contains a case label, CU, instruction data bytes, signed v1 bytes and the observed custom code, with zero denoting success. Each row corresponds to one transaction, including rejected cases. The setup, freeze and duplicate-transaction control are outside these costs.

The tests distinguish a copied public proof reissued with a different fee payer from a repeated signed transaction rejected by the VM. They check attempted writes after freeze, a stale account slice, a noncanonical scalar, domain framing, the public initial record and a later zero balance. Changes made directly to a frozen record in negative tests are harness fault injections. Ordinary writes are separately tested through the program.

Only the available component is verified. No rule here authenticates a beneficiary after a change of security model, establishes entitlement, prevents a second payment, settles pending, sealed, parked or overflow records, or migrates assets. No theorem about those operations is inferred.
