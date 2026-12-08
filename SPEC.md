# PedKEM protocol specification

Prototype, protocol label `pedx1`, release v0.3.1. PedKEM is the construction; `pedx` is its code name in crates, labels and identifiers, and the KEM is X-Wing throughout.

Releases are told apart by their git tags, not by the label. The instructions and accounts of v0.3.1 are those of v0.3.0, which are not compatible with those of earlier releases; [Versions](#versions) lists the differences.

This document specifies what the code in this repository does: key derivation, the credit sent with a transfer, the owner's balance record, the range-proof prover, the hash log, the instructions and the account layout. Where this text and the code disagree, one of them has a bug; please report it.

The security argument is not here. It is in [DESIGN.md](DESIGN.md). [Security considerations](#security-considerations) lists what the formats rely on and what they do not provide.

## Conventions

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in capitals.

The formats cover PedKEM instruction data only. They do not cover the transaction header, account indices, or the data of the neighbouring ZK ElGamal Proof Program instruction. Network measurements use v1 transactions.

Parts that exist only for the prototype and its tests are collected in [Prototype-only parts](#prototype-only-parts). They are not part of the protocol.

## Notation and primitives

- `‖` is concatenation. `x[n]` says that `x` is `n` bytes long.
- `u8`, `u32`, `u64` are unsigned little-endian integers.
- Addresses, SHA-256 hashes, compressed Ristretto255 points and scalars are 32 bytes. A scalar is the canonical little-endian encoding of an integer below the group order `ℓ`.
- `tag(s)` is `u8(len(s)) ‖ ASCII(s)`.
- `SHA256` is SHA-256. `HKDF-Extract` and `HKDF-Expand` are [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) with SHA-512. `HKDF-SHA512(salt, IKM, info)[n]` is `HKDF-Expand(HKDF-Extract(salt, IKM), info, n)`. An HKDF salt is plain ASCII without a length prefix.
- `PRF(k, label, data, n)` is `HKDF-Expand-SHA512(k, tag(label) ‖ data, n)` for a 64-byte key `k`.
- `G` is the Ristretto255 base point. `H` is the Ristretto255 element derived ([RFC 9496](https://www.rfc-editor.org/rfc/rfc9496), Section 4.3.4) from the SHA3-512 digest of the 32-byte encoding of `G`. These are the Pedersen generators of `solana-zk-sdk`.
- The identity point is encoded as 32 zero bytes.
- `reduce64(b)` reads 64 bytes as a little-endian integer and reduces it modulo `ℓ` (`Scalar::from_bytes_mod_order_wide`).

Every field that enters a hash or a KDF has a fixed width, so the inputs parse in one way only. Every SHA-256 input starts with a tag, except three plain digests of fixed-width inputs: `ek_hash = SHA256(ek)`, `SHA256(ct)` in the channel key, and the incarnation. HKDF-Expand does not bind the output length: two outputs for the same key and `info` share a prefix. No two derivations in this document share both.

## Keys

`IKM` is 64 secret bytes. How a wallet produces it is outside this document. `IKM` MUST have at least 250 bits of min-entropy, given all public data and the discrete logarithm of every public key of the wallet.

The bound is 250 and not 256 so that a deterministic Ed25519 signature can serve as `IKM` ([DESIGN.md](DESIGN.md#82-where-ikm-comes-from)): such a signature is determined by its nonce, a scalar modulo `ℓ ≈ 2^252`. A source that can give 256 bits or more SHOULD do so.

```text
PRK    = HKDF-Extract-SHA512(salt = "pedx1/root", IKM)
k_es   = PRF(PRK, "pedx1/eseed",       empty, 64)
k_r    = PRF(PRK, "pedx1/rhedge",      empty, 64)
k_ae   = PRF(PRK, "pedx1/ae",          empty, 64)
k_salt = PRF(PRK, "pedx1/anchor-salt", empty, 64)
k_pr   = PRF(PRK, "pedx1/prover",      empty, 64)
seed_X = PRF(PRK, "pedx1/xwing", u32(ek_version), 32)
```

`seed_X` is the X-Wing decapsulation key. `ek[1216]` is the encapsulation key it expands to, and `ek_hash = SHA256(ek)`.

`seed_X` depends on `IKM` and `ek_version` only. Accounts that share both share the X-Wing key pair and the same `ek_hash`.

The account stores `ek_hash` and `ek_version`. `ek_version` is set by InitAccount and never changes: key rotation is not implemented. How a sender obtains `ek` is not specified. A sender MUST check `SHA256(ek) = ek_hash` against the receiver's account before use. The client library makes this check itself: it computes `SHA256(ek_dst)`, compares it with the `ek_hash` that the caller read from the receiver's account, and returns an error before it draws any randomness or encapsulates if the two differ.

## Credit

A credit carries the opening of one commitment from the source account `src` to the receiver account `dst` of the same `mint`.

### Sender

Inputs: `mint`, `src`, `dst`; the amount `x` as `u64`; `out_counter` and `available_src` of the source account before the transfer; the receiver's `ek_dst` and `ek_version_dst`. `ek_hash_dst` is `SHA256(ek_dst)`.

```text
nonce = random[16]
rho   = random[64]
r     = reduce64(rho XOR PRF(k_r, "pedx1/r", mint ‖ src ‖ u64(out_counter) ‖ dst ‖ u64(x) ‖ nonce ‖ rho, 64))
C     = x*G + r*H
eseed = PRF(k_es, "pedx1/eseed", nonce ‖ mint ‖ src ‖ dst ‖ u64(x) ‖ r ‖ ek_hash_dst ‖ u32(ek_version_dst), 64)
(ss[32], ct[1120]) = XWing.EncapsulateDerand(ek_dst, eseed)
K[72] = HKDF-SHA512(salt = "pedx1/chan", IKM = ss,
            info = mint ‖ src ‖ dst ‖ C ‖ u32(ek_version_dst) ‖ nonce ‖
                   ek_hash_dst ‖ SHA256(ct))
K     = pad_x[8] ‖ pad_r[32] ‖ s_c[32]
enc[40] = (u64(x) XOR pad_x) ‖ (r XOR pad_r)
a     = SHA256(tag("pedx1/credit-anchor") ‖ dst ‖ C ‖ u64(x) ‖ r ‖ s_c)
```

The credit is `(C, ct, enc, nonce, a)`.

- The sender MUST draw `nonce` and `rho` from a cryptographically secure generator, fresh for every attempt.
- If `C` or `available_src − C` is the identity, the sender MUST discard the attempt and draw again before it computes `ct` ([S16](#s16-the-identity-point-in-a-range-proof-context)).
- The sender MUST NOT use `eseed`, `ss` or `K` for anything else and SHOULD erase them, `rho` and `r` after use.

`r` is hedged, and `rho` enters it twice: under the XOR and in the PRF input. With a working generator `r` is a PRF output on a fresh input, masked with fresh randomness. With a failed generator, including one whose output an adversary chooses, `r` is a PRF output on an input that covers the counter, the receiver, the amount, `nonce` and `rho`. These enter the PRF directly as fixed-width fields, so two attempts that differ in any of them evaluate the PRF on different inputs and get unrelated values of `r`. If all of them repeat, the credit repeats as a whole. Up to v0.2.0 the PRF input did not cover `rho`, and two attempts that differed only in `rho` had blindings with a known relation; up to v0.3.0 the receiver, the amount and `nonce` entered through an inner SHA-256 digest ([Versions](#versions)).

`eseed` is hedged in the same way: it is a PRF output under `k_es` over `nonce`, the payment, `r` and the receiver's key, all as fixed-width fields. A repeated `nonce` with a different payment gives a different `ct`, and the same coins are never used under two encapsulation keys.

### Receiver

The receiver takes `mint`, `src`, `dst`, `ek_version` and the credit from the TransferPq transaction.

1. `ss = XWing.Decapsulate(seed_X, ct)`.
2. Derive `K` as the sender does, with the hash of its own `ek` and the `ct` of the credit, and compute `u64(x) ‖ r = enc XOR (pad_x ‖ pad_r)`.
3. The credit *opens* if `r` is a canonical scalar, `x*G + r*H = C`, and the recomputed anchor equals `a`. The receiver SHOULD compare in constant time.

A credit that fails any check does not open. What the receiver does with it is specified in [Client requirements](#client-requirements).

### X-Wing profile

The X-Wing byte format is fixed to [`draft-connolly-cfrg-xwing-kem-11`](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11) (23 September 2026): encapsulation key 1,216 bytes, ciphertext 1,120 bytes, shared secret 32 bytes, decapsulation key a 32-byte seed. The `x-wing` 0.1.1 crate declares revision 06 and matches all three [revision 11 vectors](https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem/blob/984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd/spec/test-vectors.json) byte for byte (key generation, EncapsulateDerand, Decapsulate).

PedKEM calls `EncapsulateDerand` with the derived `eseed` instead of `Encapsulate`. The draft introduces `EncapsulateDerand` for testing, and FIPS 203, Section 6, says the derandomized ML-KEM functions should not be made available to applications. The use here is deliberate; see [Security considerations](#security-considerations).

## Owner balance record

Every instruction that changes `available` also writes the opening of the new balance, masked, and an anchor. `account` is the address of the token account, `incarnation` its incarnation ([Hash log](#hash-log)), `b` the new balance as `u64`, `r_b` its blinding, and `C_new = b*G + r_b*H` the new `available`.

```text
new_seq = anchor_seq + 1
ctx     = mint ‖ account ‖ u64(incarnation) ‖ u64(new_seq)
ae[40]  = (u64(b) ‖ r_b) XOR PRF(k_ae, "pedx1/ae", ctx ‖ C_new, 40)
salt    = PRF(k_salt, "pedx1/anchor-salt", ctx, 32)
A       = SHA256(tag("pedx1/anchor") ‖ ctx ‖ u64(b) ‖ r_b ‖ salt)
```

The program requires `expected_seq = anchor_seq`, then stores `ae`, `A` and `new_seq`. It does not check `ae` or `A`.

It does check that the record was computed for the balance it stores. In TransferPq, `C_new` is the commitment `P` of the range-proof context, which the owner proved. ApplyPendingPq, WithdrawPq and every ProcessSealedChunk that accepts a record carry `exp_available`, the `C_new` for which the owner computed the record, and the program requires the new `available` to equal it (`AvailableMismatch`). A ProcessSealedChunk that only excludes writes no owner record and carries none of these fields. A sequence number does not identify a balance: a transaction that failed and its replacement carry the same `expected_seq`.

To recover the balance, the owner reads `mint`, `account`, `incarnation`, `anchor_seq`, `available` and `ae` from the account, removes the mask, and MUST check that `r_b` is canonical and that the opening matches `available`. The owner SHOULD also check `A`.

The mask depends on `C_new`. Two different balances written under the same `new_seq`, for example in a transaction that failed and its replacement, have different commitments and therefore unrelated masks. The context contains the incarnation, so an account created again at the same address under the same `IKM` does not repeat the masks and salts of its predecessor.

## Range-proof prover

TransferPq, and WithdrawPq unless its remainder is the identity ([S16](#s16-the-identity-point-in-a-range-proof-context)), are preceded by a batched range proof that the native ZK ElGamal Proof Program verifies. Proof format, transcript and verifier are those of `solana-zk-sdk`. The prover is PedKEM's own. It follows the same protocol, but it takes its blinding scalars from a PRF and not from the system generator.

`context[264]` is the context of the proof instruction: eight commitment slots and eight bit lengths, unused slots zero. Before the prover's first message the transcript absorbs this context, as the commitments (256 bytes) and the bit lengths (8 bytes), and then the range-proof domain separator and `n`, the sum of the bit lengths, as a little-endian `u64`. Both are determined by the context, so the PRF input below covers everything the transcript holds at that point. The proof is about the commitments `V_1 … V_m` in the first `m` slots, with openings `(v_j, γ_j)`.

```text
rho_pr = random[64]
s_i  = reduce64(PRF(k_pr, "pedx1/prover-scalar", context ‖ u64(v_1) ‖ γ_1 ‖ … ‖ u64(v_m) ‖ γ_m ‖ rho_pr ‖ u32(i), 64))
```

The prover uses `s_0, s_1, …` in this order: `a_blinding`; `s_L[0] … s_L[N−1]`; `s_R[0] … s_R[N−1]`; `s_blinding`; the blinding of `T_1`; the blinding of `T_2`. `N` is the sum of the bit lengths. That is `2N + 4` scalars: 260 for a transfer (`N = 128`) and 132 for a withdrawal (`N = 64`).

- The prover MUST NOT take a blinding scalar from any other source.
- The sender MUST draw `rho_pr` from a cryptographically secure generator, fresh for every proof, and SHOULD erase `rho_pr` and the scalars after use.
- If a proof type absorbs more into its transcript before the prover's first message than `context`, the PRF input MUST cover that as well.

With a working generator the scalars are PRF outputs on a fresh input. With a failed generator they are PRF outputs on an input that covers the statement, the witness and `rho_pr`, as fixed-width fields with no digest in between: the same scalars are never used for two statements or two witnesses, and a repeated input gives the same proof again.

## Hash log

Incoming credits are appended to a hash log. The account keeps only the running digest, the sum of commitments and counters; the records themselves are in transaction history.

```text
kind: Deposit = 1, Transfer = 2, Return = 3
rest_Deposit  = SHA256(tag("pedx1/deposit") ‖ u64(d))
rest_Transfer = SHA256(tag("pedx1/transfer") ‖
                  SHA256(tag("pedx1/transfer-body") ‖ u32(ek_version) ‖ ct ‖ enc ‖ nonce) ‖ a)
rest_Return   = meta_orig
meta    = SHA256(tag("pedx1/meta") ‖ u8(kind) ‖ src ‖ u64(src_inc) ‖ rest)
genesis = SHA256(tag("pedx1/pend-genesis") ‖ account ‖ u64(incarnation) ‖ u64(bucket_seq))
next    = SHA256(tag("pedx1/pend") ‖ digest ‖ C ‖ meta)
```

A record is `(C, meta)`.

- **Deposit.** `C = d*G`; `src` is the account itself and `src_inc` its incarnation.
- **Transfer.** `src` is the source account and `src_inc` its incarnation at the time of the transfer. `ek_version` is the receiver's key version that the instruction names.
- **Return.** `C` is the commitment of the returned credit; `src` and `src_inc` are those of the account that returned it; `meta_orig` is the `meta` of the original Transfer record.

`incarnation` is the first 8 bytes of `SHA256(account ‖ u64(slot))`, where `slot` is the slot in which InitAccount ran. TransferPq carries `src_inc`, and the program checks it against the source account, so a receiver rebuilds `meta` from the transaction alone.

Appending a record sets `digest = next`, adds `C` to `agg` and 1 to `count`. A Return also adds 1 to `return_count`. A Deposit or Transfer is rejected with `PendingFull` when `pending.count − pending.return_count ≥ max_pending`; Returns are not limited.

The parked log uses the labels `pedx1/park-genesis` and `pedx1/park` and the fixed bucket number 0, because it is never reset.

### Sealing and chunks

```mermaid
flowchart LR
    S0["sealed r1 … r10<br/>cursor = (digest10, 10)"] -- "chunk r8 … r10<br/>fold(prefix7, r8 … r10) = digest10" --> S1["cursor = (prefix7, 7)"]
    S1 -- "chunk r4 … r7" --> S2["cursor = (prefix3, 3)"]
    S2 -- "chunk r1 … r3<br/>prefix = genesis" --> S3["sealed empty<br/>agg = identity"]
```

Chunks peel the sealed bucket from the end. Each chunk proves its records against the current cursor before any balance changes, and the last chunk must reach the genesis.

`fold(prefix, records)` applies `next` to the records in log order, starting from `prefix`.

### Exclusions

The owner marks each record of a chunk as accepted or excluded.

- An accepted record is added to `available`.
- An excluded Transfer is returned: the program appends a Return record to the pending log of the account at `src`, if that account is a live account of the same mint with incarnation `src_inc`. Otherwise the credit is parked.
- An excluded Return is parked.
- A Deposit cannot be excluded.

Parking appends the record to the owner's parked log. The prototype has no instruction that moves a parked credit.

## Instructions

### Encoding

The first byte is the discriminator; fields follow in table order. `C`, `a`, `A`, `ek_hash`, `exp_digest`, `exp_available`, `prefix` are 32 bytes; `nonce` 16; `ae` and `enc` 40; `ct` 1120. `ek_version` is `u32`; amounts, counters and `src_inc` are `u64`.

| Byte | Instruction | Fields |
| --- | --- | --- |
| 0 | InitAccount | `ek_hash ‖ ek_version ‖ max_pending` |
| 1 | DepositPq | `d` |
| 2 | TransferPq | `C ‖ ek_version ‖ src_inc ‖ ct ‖ enc ‖ nonce ‖ a ‖ ae ‖ A ‖ expected_seq` |
| 3 | ApplyPendingPq | `exp_count ‖ exp_digest ‖ exp_available ‖ ae ‖ A ‖ expected_seq` |
| 4 | SealPending | empty |
| 5 | ProcessSealedChunk | `prefix ‖ u8(m) ‖ bitmap ‖ entries ‖ [exp_available ‖ ae ‖ A ‖ expected_seq]` |
| 6 | WithdrawPq | `w ‖ exp_available ‖ ae ‖ A ‖ expected_seq` |
| 7 | SetMode | `u8(mode)` |

TransferPq fields take 1,332 bytes; with the discriminator, 1,333.

In ProcessSealedChunk, `m` is between 1 and 255. The bitmap takes `ceil(m/8)` bytes. Record `i` uses bit `i % 8` of byte `i / 8`, least significant bit first: 0 means accept, 1 means exclude. Unused bits MUST be 0. An accepted entry is `C ‖ meta` (64 bytes); an excluded entry is `C ‖ u8(kind) ‖ src ‖ u64(src_inc) ‖ rest` (105 bytes). Entries appear in log order.

The bracketed tail of ProcessSealedChunk, 112 bytes, is present if and only if the chunk accepts at least one record. A chunk that only excludes ends with its entries. Any other length is rejected (`InvalidWire`).

Instruction data that does not match these layouts exactly, including trailing bytes, is rejected with `InvalidWire`.

### Processing

Every instruction except SetMode acts on a token account and requires the signature of its owner. InitAccount additionally requires an account that is not yet initialized; the others require an initialized one. The mint mode gates each instruction ([Modes](#modes)).

**InitAccount** requires `1 ≤ max_pending ≤ 256` (`MaxPendingRange`). It stores `ek_hash`, `ek_version` and `max_pending`, sets `incarnation`, and starts empty pending and parked logs with bucket number 0. `available` is the identity and `anchor_seq` is 0.

**DepositPq** moves `d` from the public balance into the account's own pending log as a Deposit record. It rejects `d = 0` (`ZeroDeposit`) and fails with `PublicFunds` if the public balance is smaller than `d`.

**TransferPq** moves a credit from the source account to the receiver's pending log. The program:

1. requires `expected_seq = anchor_seq` of the source;
2. rejects `C` equal to the identity (`IdentityCredit`) and a `C` that is not a valid point (`InvalidTransferPoint`);
3. computes `P = available_src − C` and rejects the identity (`IdentityRemainder`);
4. requires the instruction immediately before it to be a native `VerifyBatchedRangeProofU128` whose context starts with the commitments `[P, C]` and the bit lengths `[64, 64]`;
5. requires `src_inc` to equal the incarnation of the source (`SourceIncarnation`);
6. rejects a receiver that is the source account itself (`SelfTransfer`);
7. requires the receiver to be initialized, and to have the same mint and the instruction's `ek_version` (`RecipientMismatch`);
8. appends the Transfer record to the receiver's pending log (`PendingFull` applies);
9. sets the source's `available` to `P`, writes its owner record and adds 1 to its `out_counter`.

The program does not look at `ct`, `enc`, `nonce` or `a` beyond hashing them into the record.

**ApplyPendingPq** requires `exp_count` and `exp_digest` to equal the pending log's `count` and `digest` (`PendingSnapshot`) and `expected_seq = anchor_seq`. It adds `pending.agg` to `available`, requires the result to equal `exp_available` (`AvailableMismatch`), writes the owner record, and starts the next pending bucket with `bucket_seq + 1` and the matching genesis.

**SealPending** requires the sealed bucket to be empty (`SealedOccupied`). It moves the pending log into the sealed bucket, sets `cursor = (sealed.digest, sealed.count)`, and starts the next pending bucket with `bucket_seq + 1`.

**ProcessSealedChunk** processes the last `m` records of the sealed bucket. Before it changes any state, the program requires:

1. `m ≤ cursor.remaining` (`ChunkCount`);
2. `fold(prefix, entries) = cursor.target` (`ChunkDigest`);
3. if `m = cursor.remaining`, `prefix` equals the genesis of the sealed bucket (`ChunkGenesis`).

It then routes every excluded record as described under [Exclusions](#exclusions), subtracts all processed commitments from `sealed.agg`, and sets the cursor to `(prefix, remaining − m)`. If the chunk accepts at least one record, the program requires `expected_seq = anchor_seq`, adds the accepted commitments to `available`, requires the result to equal `exp_available` (`AvailableMismatch`) and writes the owner record. A chunk with only exclusions has no tail and leaves `available`, `ae`, `A` and `anchor_seq` unchanged. When `remaining` reaches 0, `sealed.agg` must be the identity (`SealedAggregate`), and the sealed bucket and cursor are cleared.

For an excluded Transfer, the account at `src` MUST be passed as a writable account (`MissingReturnSource`, `ReturnSourceReadOnly`). Excluding a Deposit fails with `DepositExclusion`, an unknown kind with `UnknownExclusionKind`.

A Transfer record whose `src` is the processing account itself cannot be created, because TransferPq rejects it. The program still has the branch that would return such a record into the account's own pending log; nothing reaches it.

**WithdrawPq** moves `w` from `available` to the public balance; see S16.

**SetMode** is signed by the mint configuration authority and sets the mode to the same or a higher value (`ModeRollback` otherwise).

One behaviour of the prototype is worth knowing. On an empty pending log, SealPending and ApplyPendingPq still succeed and advance `bucket_seq`; ApplyPendingPq also rewrites the owner record, with `exp_available` equal to the unchanged `available`.

### S16: the identity point in a range-proof context

In a batched range-proof context of `solana-zk-sdk`, 32 zero bytes end the commitment list, so a proof about the identity commitment cannot be expressed. PedKEM works around this in two places.

**WithdrawPq** rejects `w = 0` (`ZeroWithdraw`), requires `expected_seq = anchor_seq`, and computes `P = available − w*G` from state.

- If `P` is the identity, the withdrawal needs no proof instruction. This is sound under the discrete-log assumption: for any opening `available = b*G + r_b*H` that the owner can produce, `P` being the identity means `(b − w)*G + r_b*H = 0`, so either `b = w` and `r_b = 0`, or the opening reveals `log_G H`.
- Otherwise the instruction immediately before WithdrawPq MUST be a native `VerifyBatchedRangeProofU64` whose context starts with the commitment `P` and the bit length `64`.

Both branches require `P = exp_available` (`AvailableMismatch`), store `P` as `available`, add `w` to the public balance and write the owner record. The field matters in the first branch: without it, a withdrawal that the owner built with a proof for another balance would pass when the stored balance happens to be `w*G`, and the record would describe the wrong balance.

**TransferPq** rejects `C` and `available_src − C` equal to the identity. Before a client builds any batched range proof it MUST check every context commitment for the identity and, if it finds one, start again with fresh randomness before it computes `ct`. For a transfer of the whole balance (`x = b`), `available_src − C` is the identity exactly when `r = r_b`, which happens with probability about `2^-252` for a uniform `r`.

The no-proof branch reveals nothing new. `available = w*G` can be tested by anyone for any guessed `w`: a balance with zero blinding is public.

### Modes

The mint configuration holds a mode.

| Mode | Allowed |
| --- | --- |
| Active (`0`) | everything |
| Grace (`1`) | ApplyPendingPq, SealPending, ProcessSealedChunk including returns, WithdrawPq |
| Frozen (`2`) | SetMode only |

An instruction that the mode does not allow fails with `ModeBlocked`.

## Account state

Fields are contiguous.

| Offset | Bytes | Fields |
| --- | ---: | --- |
| 0 | 4 | `flags: u32` (1 once initialized) |
| 4 | 32 | `ek_hash` |
| 36 | 4 | `ek_version: u32` |
| 40 | 32 | `available` |
| 72 | 40 | `ae` |
| 112 | 32 | `anchor` (`A`) |
| 144 | 8 | `anchor_seq: u64` |
| 152 | 88 | `pending {agg, digest, count, return_count, bucket_seq}` |
| 240 | 8 | `max_pending: u64` |
| 248 | 80 | `sealed {agg, digest, count, bucket_seq}` |
| 328 | 40 | `cursor {target, remaining}` |
| 368 | 72 | `parked {agg, digest, count}` |
| 440 | 8 | `out_counter: u64` |
| 448 | 8 | `incarnation: u64` |
| **Total** | **456** | log and cursor counters are `u64` |

`ae` takes 40 bytes. An AEAD such as AES-GCM-SIV would take 68, with its nonce and tag; PedKEM gets integrity from the commitment check instead.

The owner address, mint address and public balance belong to the prototype's mock wrapper and are not counted.

## Client requirements

The program checks range proofs, the hash log, sequence numbers and the commitment of the new balance. Everything about openings is checked by clients. A conforming client follows these rules.

**Sender**

- MUST verify `SHA256(ek) = ek_hash` and use the receiver's current `ek_version`.
- MUST set `src_inc` to the incarnation of the source account.
- MUST follow the randomness and identity rules of [Credit](#sender).
- MUST build its range proofs with the prover of [Range-proof prover](#range-proof-prover).
- MUST be able to reopen every credit it has sent until the receiver has accepted it, because a returned credit comes back as `C` and `meta` only. It can keep `(x, r)`, or recompute them as the difference between the balance openings in its own owner records before and after the transfer.

**Receiver**

- MUST rebuild the pending or sealed log from transaction history in execution order (by slot, then by position in the block) and MUST check that the fold equals the on-chain digest and that the number of records equals the on-chain count before it relies on any record.
- MUST NOT send ApplyPendingPq unless every record covered by `exp_count` and `exp_digest` opens. ApplyPendingPq adds the whole pending sum to `available`; with an unopened record in it, the owner no longer knows the opening of its balance and can build neither owner records nor range proofs.
- If a record does not open, MUST use SealPending and ProcessSealedChunk and exclude that record.

**Owner**

- MUST compute `ae` and `A` for the balance that the instruction will produce, with `expected_seq` and `incarnation` read from the account, and MUST set `exp_available` to the commitment of that balance. A ProcessSealedChunk that accepts no record produces no balance and MUST end with its entries.
- MUST build the range proof of a withdrawal with the prover of [Range-proof prover](#range-proof-prover).
- SHOULD verify the stored record after each write.

A transfer is final for the sender only when the receiver has accepted the record. Until then the receiver can return it.

## Error codes

Protocol rejections return `InstructionError::Custom` with a [`PedxError`](pedx-core/src/error.rs) code. The numbers are stable.

| Code | Name | Raised when |
| ---: | --- | --- |
| 6000 | `InvalidWire` | instruction data does not match a layout |
| 6001 | `ModeBlocked` | the mint mode does not allow the instruction |
| 6002 | `ModeRollback` | SetMode to a lower mode |
| 6003 | `WrongAuthority` | SetMode not signed by the mint authority |
| 6004 | `PendingFull` | the pending log holds `max_pending` Deposit and Transfer records |
| 6005 | `OwnerSeq` | `expected_seq ≠ anchor_seq` |
| 6006 | `PendingSnapshot` | `exp_count` or `exp_digest` differs from the pending log |
| 6007 | `ZeroWithdraw` | `w = 0` |
| 6008 | `RangeProofUnavailable` | the required proof instruction or Instructions sysvar is missing or of another type |
| 6009 | `RangeContextMismatch` | the proof context has other commitments or bit lengths |
| 6010 | `IdentityCredit` | `C` is the identity |
| 6011 | `IdentityRemainder` | `available_src − C` is the identity |
| 6012 | `InvalidTransferPoint` | `C` is not a valid point |
| 6013 | `RecipientMismatch` | the receiver has another mint or another `ek_version` |
| 6014 | `SealedOccupied` | SealPending while a sealed bucket is unprocessed |
| 6015 | `ChunkCount` | `m > cursor.remaining` |
| 6016 | `ChunkDigest` | the chunk does not fold to `cursor.target` |
| 6017 | `ChunkGenesis` | the last chunk's `prefix` is not the sealed genesis |
| 6018 | `MissingReturnSource` | the source of an excluded Transfer is not among the accounts |
| 6019 | `ReturnSourceReadOnly` | that source is not writable |
| 6020 | `DepositExclusion` | a Deposit is marked excluded |
| 6021 | `UnknownExclusionKind` | an excluded entry has an unknown `kind` |
| 6022 | `SealedAggregate` | `sealed.agg` is not the identity after the last chunk |
| 6023 | `ProofProbeMismatch` | a probe instruction found another proof context |
| 6024 | `PublicFunds` | DepositPq exceeds the public balance |
| 6025 | `SourceIncarnation` | `src_inc` of TransferPq differs from the incarnation of the source |
| 6026 | `SelfTransfer` | the receiver of TransferPq is the source account |
| 6027 | `MaxPendingRange` | `max_pending` of InitAccount is 0 or greater than 256 |
| 6028 | `ZeroDeposit` | `d = 0` |
| 6029 | `AvailableMismatch` | the new `available` differs from `exp_available` |

Account and signer checks return runtime errors: `MissingRequiredSignature` (owner), `IncorrectProgramId` (account or mint not owned by the program, or wrong mint), `InvalidArgument` (account not writable), `InvalidAccountData` (wrong size or mode), `UninitializedAccount`, `AccountAlreadyInitialized`, `NotEnoughAccountKeys`. Native proof errors keep their own codes and instruction index.

## Prototype-only parts

### Mock wrapper and accounts

The mock wrapper appends `mint[32] ‖ owner[32] ‖ u64(public_balance)` to the account state, 528 bytes in total. The mint configuration is `u8(mode) ‖ authority[32]`. In LiteSVM the test bench writes these fields directly.

| Instruction | Accounts, in order |
| --- | --- |
| InitAccount, DepositPq, ApplyPendingPq, SealPending | writable account, owner signer, mint configuration |
| WithdrawPq | same; with a proof, then the Instructions sysvar |
| TransferPq | writable source, writable receiver, source owner signer, mint configuration, Instructions sysvar |
| ProcessSealedChunk | same as ApplyPendingPq, then writable sources of excluded Transfers |
| SetMode | writable mint configuration, authority signer |

For ProcessSealedChunk, a repeated source is passed once and in any order.

### Probe and smoke instructions

The default build, on which the CU baselines are measured, also accepts instructions that exist for tests only. They MUST NOT be part of a deployment.

| Data | Purpose | Accounts |
| --- | --- | --- |
| empty, no accounts | logs `PedX hello`; used for the smoke-test CU baseline | none |
| `0xF0`, `0xF1`, `0xF2`, `0xF3` | H2 probes: compare the context of the preceding native proof (U128, U64, PercentageWithCap, U256) with expected bytes | program-owned account holding the expected context, Instructions sysvar |

A probe fails with `ProofProbeMismatch` if the contexts differ.

### Fee experiment

The fee proofs are measured through the probes only; no instruction uses them. PercentageWithCap checks `C_f`, `10000*C_f − bps*C_x`, `C_claimed` and `max_fee`. The U256 context order is `available − C_x, C_x_lo, C_x_hi, C_claimed, C_compl, C_f_lo, C_f_hi, C_net` with bit lengths `[64, 16, 32, 16, 16, 16, 32, 64]`.

### Devnet-only instructions

Built only with the `devnet-bootstrap` feature (`bash scripts/check.sh devnet-build`, output in `target/devnet`). CU baselines use the build without it. On a cluster a program-owned account starts zeroed and only the program can write it, so the mock fields need instructions.

| Byte | Instruction | Data | Accounts |
| --- | --- | --- | --- |
| `0xE1` | BootstrapMint | empty | writable mint configuration (program-owned, 33 zero bytes), authority signer |
| `0xE0` | BootstrapAccount | `u64(public_balance)` | writable account (program-owned, 528 zero bytes), owner signer, mint configuration with a non-zero authority |

BootstrapMint writes `mode = Active` and `authority = signer`. BootstrapAccount writes `mint = configuration key`, `owner = signer` and `public_balance`; the PedKEM state stays zero until InitAccount. Repeating either on non-zero data fails with `AccountAlreadyInitialized`. The client creates each account with System Program `CreateAccount` (owner: the PedKEM program) and calls the instruction in the same transaction.

## Security considerations

This section states what the formats rely on. It is not a proof.

**Goal.** An adversary who holds the whole ledger and later breaks discrete logarithms and X25519 does not learn transferred amounts or balances.

**What hides the amount.** `C` and all sums of commitments are perfectly hiding for uniform `r`, and `r` is uniform if HKDF-SHA-512 is a PRF. `ct` relies on the IND-CCA security of ML-KEM-768; the X25519 half of X-Wing adds security against classical adversaries only. `enc` and `ae` rely on HKDF-SHA-512 as a PRF. The anchors rely on SHA-256 with a secret 256-bit input (`s_c`, `salt`), modelled as a random oracle. Deposit records have `r = 0` and are public, as are deposit and withdrawal amounts.

**Chosen ciphertexts.** A receiver's decision to accept or return a credit is public, so the channel must withstand chosen ciphertexts. X-Wing is IND-CCA. `K` covers `mint`, `src`, `dst`, `C`, `ek_version`, `nonce`, `SHA256(ek)` and `SHA256(ct)`, and only the owner of `src` can submit a TransferPq from `src`; a third party that copies someone's `ct` into its own transfer derives a different `K`.

**Binding to the key and the ciphertext.** `ek` and `ct` enter the KDF through their digests, so the link from `K` to them does not rest on binding properties of the KEM; the X-Wing draft (Section 6.1) states MAL-BIND-K-PK and MAL-BIND-K-CT in addition. `eseed` covers `SHA256(ek)` and `ek_version`.

**Derandomized encapsulation.** PedKEM feeds X-Wing with coins from a PRF instead of the system generator. This follows the hedging idea of [RFC 8937](https://www.rfc-editor.org/rfc/rfc8937): the coins depend on a long-term secret and on fresh randomness, so they are sound if either holds. It departs from the guidance of FIPS 203, Section 6, and a module validated to FIPS 203 may not offer the interface. The `x-wing` and `ml-kem` crates expose it under a `hazmat` feature and have no independent audit.

**Failed generator.** `r`, `eseed` and the prover's scalars are PRF outputs over the payment or the statement and over everything the generator returned, taken directly as fixed-width fields. If the generator repeats itself, or an adversary chooses its output, two attempts are unrelated unless all their inputs repeat. Then the attempt repeats bit for bit, which shows that the two amounts are equal; a sender without randomness cannot avoid that. `IKM` needs its entropy in every case. The prover is a port of the prover in `solana-zk-sdk` 7.0.1 that is maintained with the client; it has no independent audit. Its origin: the range-proof code of the SDK is based on the dalek-cryptography `bulletproofs` implementation (header of the module: "Copyright (c) 2018 Chain, Inc.", MIT licence); the SDK is under Apache-2.0. `NOTICE` points to both licence texts: Apache-2.0 in `LICENSE`, MIT in `LICENSES/MIT-bulletproofs.txt`.

**Owner record.** The mask is a PRF output over `(mint, account, incarnation, new_seq, C_new)`. It repeats only for the same commitment, hence the same opening. There is no authentication tag: only the owner can write the record, the program checks that it was computed for the stored `available`, and the reader checks the opening against `available`.

**After a discrete-log break.** Commitments stop binding and range proofs stop being sound, so amounts stay hidden but tokens can be forged. The anchors `a` and `A` do not depend on discrete log; what a migration can build on them is discussed in [DESIGN.md](DESIGN.md#7-migration-and-q-day).

**Not provided.** Post-quantum soundness; auditor access; availability of transaction history, on which receivers and senders depend; protection of a receiver against a flood of credits beyond the `max_pending` limit and the exclusion mechanism; distribution and rotation of encapsulation keys.

## Versions

The protocol label `pedx1` is the same in every release. A release is identified by its git tag.

| Tag | Formats |
| --- | --- |
| `v0.1.0` | the formats on which the devnet and mainnet measurements in [MEASUREMENTS.md](MEASUREMENTS.md) and the files in [`data`](data) were made |
| `v0.2.0` | the formats of that release |
| `v0.3.0` | the formats of that release |
| `v0.3.1` | this document |

v0.3.1 differs from v0.3.0 only in the client. The program is the same, and so are the instructions, the accounts and every value that the program or a receiver checks: credits and owner records built by either release open with the other, and proofs from either verify. What changes is what a sender derives from given inputs, so the two releases give different test vectors.

- `r`, `eseed` and the prover's scalars: the PRFs take their inputs directly. Before, `r` covered `SHA256(tag("pedx1/r-digest") ‖ dst ‖ u64(x) ‖ nonce)` in place of `dst ‖ u64(x) ‖ nonce`, `eseed` covered `SHA256(tag("pedx1/eseed-digest") ‖ mint ‖ src ‖ dst ‖ u64(x) ‖ r ‖ ek_hash_dst ‖ u32(ek_version_dst))` in place of these fields, and the prover's scalars covered `d_pr = SHA256(tag("pedx1/prover-digest") ‖ context ‖ u64(v_1) ‖ γ_1 ‖ … ‖ u64(v_m) ‖ γ_m)` in place of the statement and the witness. With a digest, an adversary that chooses the generator's output could search for a collision of the digest with its own queries and get the same `r` for two different amounts.
- The tags `pedx1/r-digest`, `pedx1/eseed-digest` and `pedx1/prover-digest` are no longer used.
- The client library checks `SHA256(ek_dst) = ek_hash` before it encapsulates ([Keys](#keys)).
- Test vectors: `r`, `C`, `eseed`, `ct`, `ss`, `K`, `enc`, `credit_anchor`, `rest_transfer`, `meta_transfer`, `meta_return`, `append_2`, `append_3`, `pending_agg`, `park_append`, `owner_pad`, `ae`, `A`, `s_0`, `s_1`, `s_131` and `proof_u64_sha256` change; `d_pr` is removed. The keys and every value that does not depend on `r` or on the prover's scalars are unchanged.

v0.3.0 differs from v0.2.0 in these places. All but the second change bytes that clients and the program exchange or derive, so the two releases do not interoperate.

- `r`: the PRF input also covers `rho`. Before, `r = reduce64(rho XOR m)` with an `m` that did not depend on `rho`. For two attempts with the same counter, receiver, amount and `nonce`, and with `rho` and its bitwise complement, `r₁ + r₂` was the constant `(2^512 − 1) mod ℓ`, so `C₁ + C₂` revealed `2x*G`.
- Range proofs are built by the prover of [Range-proof prover](#range-proof-prover), with the new subkey `k_pr`. The proofs verify as before, and nothing on chain changes. Before, the blinding scalars came from the system generator of `solana-zk-sdk`.
- ApplyPendingPq, WithdrawPq and a ProcessSealedChunk that accepts a record: the new field `exp_available`, checked by the program (`AvailableMismatch`).
- A ProcessSealedChunk that only excludes ends with its entries. Before, it carried `ae ‖ A ‖ expected_seq`, 80 bytes that the program did not read.

v0.2.0 differs from v0.1.0 in these places. The first five change bytes that clients and the program exchange or derive, so the two releases do not interoperate.

- `r` and `eseed`: the inner digests carry the tags `pedx1/r-digest` and `pedx1/eseed-digest`; the `eseed` digest also covers `ek_hash_dst` and `ek_version_dst`.
- `K`: the `info` also covers `ek_hash_dst` and `SHA256(ct)`.
- `rest_Transfer`: both hashes carry a tag, and the inner one covers `ek_version`.
- TransferPq: the new field `src_inc`, checked by the program (`SourceIncarnation`); a transfer to the source account itself is rejected (`SelfTransfer`).
- Owner record: the context of `ae`, `salt` and `A` contains the incarnation.
- InitAccount requires `1 ≤ max_pending ≤ 256` (`MaxPendingRange`); DepositPq rejects `d = 0` (`ZeroDeposit`).
- `IKM`: the entropy requirement is stated as min-entropy.

## Test vectors

[`pedx-core/vectors/pedx-protocol.txt`](pedx-core/vectors/pedx-protocol.txt) fixes every value derived in this document for one set of inputs. The inputs and the sources of the X-Wing and ML-KEM vectors are in [`pedx-core/vectors/README.md`](pedx-core/vectors/README.md).

## References

- [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174): requirement key words.
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869): HKDF.
- [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496): Ristretto255.
- [RFC 8937](https://www.rfc-editor.org/rfc/rfc8937): randomness improvements for security protocols.
- [draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11): X-Wing.
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final): ML-KEM.
- [Bulletproofs](https://eprint.iacr.org/2017/1066): the range proofs verified by the ZK ElGamal Proof Program.
