# PedKEM protocol specification

PedKEM uses the protocol label `pedx1` and X-Wing for encapsulation. The crates use the code name `pedx`. This document specifies the ordinary program. The 0.4.0 client retains the v0.3.2 base wire format.

[PROFILES.md](PROFILES.md) describes separate builds for [retained records](RETAINED.md), [read-only claims](CLAIM.md), the [Token-2022 adapter](BRIDGE.md) and [audit](AUDIT.md) with [public fees](POLICY.md). Each has its own account or instruction requirements. The [randomized client](RANDOMIZED.md) can use the ordinary program.

Releases are told apart by their git tags, not by the label. The account layout and some instructions changed in v0.3.2. See [Versions](#versions) before decoding archived records.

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

`IKM` is a 64-byte wallet secret. Each new wallet MUST sample it independently from a cryptographically secure generator before preparing any transfers. The security game models these bytes as uniform and independent of the signing keys, other wallets and all later draws. The randomness-failure guarantee covers transaction attempts only. The owner MUST back up this secret securely and use the same secret when restoring the wallet.

`RootKeys::sample_ikm` samples these bytes from the system generator. `RootKeys::derive` accepts an existing secret and checks its length by type. The caller is responsible for the source of the secret. A deterministic signature or an arbitrary high-entropy string needs a separate extraction assumption and falls outside this profile ([DESIGN.md](DESIGN.md#82-where-ikm-comes-from)).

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

Inputs are `mint`, `src`, `dst`, the amount `x` as `u64`, the source's `out_counter` and `available_src` before the transfer, and the receiver's `ek_dst`, registered `ek_hash_dst` and `ek_version_dst`. Before requesting payment entropy, the wallet MUST authenticate a current receiver snapshot including address, program ownership, initialization, mint, key hash and version. An untrusted directory can supply the public key and proposed version. It cannot supply its own trusted registration. A self-consistent RPC reply alone does not establish origin or freshness.

The client method `RootKeys::encrypt_registered_credit(payment, address, receiver)` takes the proposed fields and a separate authenticated address and `MockAccount`. It checks `dst`, mint, initialized flags, `ek_version` and `ek_hash` against that snapshot. A mismatch returns `CreditError::RegistrationMismatch`. The client then compares SHA-256 of the supplied 1,216 bytes with the registered digest and parses those bytes as an X-Wing key. Either failure returns `CreditError::InvalidReceiverKey`. Only then may it request the draw below. A failed draw returns `CreditError::Entropy` without encapsulation or retry.

The lower-level v0.3.2 call `RootKeys::encrypt_credit` takes one version, `Payment.channel.version`. A caller using it MUST first perform the snapshot checks above and either copy the authenticated version or reject a different proposed version. The call checks digest and key encoding. It cannot independently detect a stale version. Neither method obtains or authenticates a snapshot. Both use the same credit and proof formats.

At execution `TransferPq` separately compares the mint and key version with current receiver state. It can still return program error 6013 after a successful preflight. It receives neither the supplied key nor a proposed key digest. A matching version alone does not authenticate key material or guarantee that a credit will open.

```text
rho[64] ‖ nonce[16] ‖ rho_pr[64] = random[144]
r_mask = PRF(k_r, "pedx1/r", mint ‖ src ‖ u64(out_counter) ‖ dst ‖ u64(x) ‖ nonce ‖ rho ‖ rho_pr, 64)
r     = reduce64(rho XOR r_mask)
C     = x*G + r*H
abort this attempt if C or available_src − C is the identity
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

- The sender MUST take one fresh 144-byte draw from a cryptographically secure generator per attempt. The last 64 bytes MUST also supply `rho_pr` to the [transfer prover](#range-proof-prover). The client retains these bytes privately in `PreparedCredit` for `RootKeys::prove_transfer`.
- If `C` or `available_src − C` is the identity, the client returns `CreditError::IdentityCommitment` without encapsulating or constructing a proof. Each retry is a new attempt with a new draw ([S16](#s16-the-identity-point-in-a-range-proof-context)).
- The sender MUST NOT use `eseed`, `ss` or `K` for anything else and SHOULD erase them and both secret parts of the draw after use. The sender MUST retain the opening needed to process any subsequent Return.

`rho` enters both the XOR and the mask derivation. Within one wallet the 256 bytes after the PRF tag encode exactly the credit key (mint, source, counter, receiver, amount, full draw). Each component has a fixed width. A change to any component, including only `rho_pr`, changes the PRF input. For the same registered receiver key and version, repeated inputs give identical credits on successful preparation. Distinct inputs may still have accidental output collisions.

`eseed` is derived under `k_es` over the fixed-width nonce, payment fields, blinding, receiver key hash and version. This binds its derivation to the registered key subject to the hash and PRF assumptions.

#### Randomized client experiment

Everything above about `eseed` and byte-identical repeated credits applies to the default mode D. [Mode R](RANDOMIZED.md) uses the separate entry point `RootKeys::encrypt_registered_credit_randomized`. After the same preflight, tuple draw and identity tests, R requests another 64 bytes from the OS for X-Wing. It requires separate fresh private randomness, including on a retry. Failure MUST return `CreditError::EncapsulationEntropy` without a credit. R replaces the `eseed` computation and the sender encapsulation line with randomized X-Wing encapsulation. R has the same channel derivation, receiver, proof and instruction formats as D. No on-chain field selects or attests to a mode.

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

InitAccount establishes a public zero balance. The owner authorizes the deterministic initial record by signing InitAccount for this mint and account. The execution slot fixes the incarnation. At sequence zero the opening is `(0,0)`, `available` is the identity, `ae` is 40 zero bytes, and the salt is 32 zero bytes. With `zero[n]` denoting n zero bytes the program sets

```text
ctx0 = mint ‖ account ‖ u64(incarnation) ‖ u64(0)
A0   = SHA256(tag("pedx1/anchor") ‖ ctx0 ‖ zero[40] ‖ zero[32])
```

This public special case uses no mask or secret PRF output. It applies only to sequence zero, including after a wallet restore. Subsequent owner writes use the following formulas even for a zero balance. `account` is the address of the token account, `incarnation` its incarnation ([Hash log](#hash-log)), `b` the new balance as `u64`, `r_b` its blinding, and `C_new = b*G + r_b*H` the new `available`.

```text
new_seq = anchor_seq + 1
ctx     = mint ‖ account ‖ u64(incarnation) ‖ u64(new_seq)
ae[40]  = (u64(b) ‖ r_b) XOR PRF(k_ae, "pedx1/ae", ctx ‖ C_new, 40)
salt    = PRF(k_salt, "pedx1/anchor-salt", ctx, 32)
A       = SHA256(tag("pedx1/anchor") ‖ ctx ‖ u64(b) ‖ r_b ‖ salt)
```

Every subsequent owner write signs the mint and account addresses, current incarnation, current sequence and new commitment. The program compares `src_inc` in TransferPq (error `SourceIncarnation`) or `expected_incarnation` in ApplyPendingPq, WithdrawPq and accepting ProcessSealedChunk (`OwnerIncarnation`) with the account incarnation. It requires `expected_seq = anchor_seq`, checks the commitment and stores `ae`, `A` and `new_seq`. It cannot verify the contents of the owner's masked opening or anchor.

The commitment check depends on the instruction. In TransferPq, `C_new` is the commitment `P` of the range-proof context, which the owner proved. ApplyPendingPq, WithdrawPq and every ProcessSealedChunk that accepts a record carry `exp_available`, the `C_new` for which the owner computed the record, and the program requires the new `available` to equal it (`AvailableMismatch`). A ProcessSealedChunk that only excludes writes no owner record and carries none of these fields. A sequence number does not identify a balance: a transaction that failed and its replacement carry the same `expected_seq`.

On recovery the owner MUST use an authenticated, current, initialized account snapshot for the expected mint, address and owner. At sequence zero verify the identity, zero `ae` and `A0`. At a positive sequence, remove the mask and verify that `r_b` is canonical, that the opening matches `available` and that `A` matches the opening and context. On any failure stop. `RootKeys::recover_balance` performs the record and flag checks. The caller authenticates the snapshot, including account identity, ownership and freshness. A consistent old snapshot can pass the record checks.

The mask depends on `C_new`. Two different balances written under the same `new_seq`, for example in a transaction that failed and its replacement, have different commitments and therefore unrelated masks. A different incarnation separates the contexts even at a reused address. The prototype has no close or recreate instruction. The slot-derived identifier is only 64 bits and repeats for same-slot recreation. A system that permits reuse must enforce distinct incarnations across lifetimes.

## Range-proof prover

TransferPq, and WithdrawPq unless its remainder is the identity ([S16](#s16-the-identity-point-in-a-range-proof-context)), are preceded by a batched range proof that the native ZK ElGamal Proof Program verifies. Proof format, transcript and verifier are those of `solana-zk-sdk`. The prover is PedKEM's own. It follows the same protocol, but it takes its blinding scalars from a PRF and not from the system generator.

`context[264]` is the context of the proof instruction: eight commitment slots and eight bit lengths, unused slots zero. Before the prover's first message the transcript absorbs this context, as the commitments (256 bytes) and the bit lengths (8 bytes), and then the range-proof domain separator and `n`, the sum of the bit lengths, as a little-endian `u64`. Both are determined by the context, so the PRF input below covers everything the transcript holds at that point. The proof is about the commitments `V_1 … V_m` in the first `m` slots, with openings `(v_j, γ_j)`.

```text
rho_pr = last 64 bytes of the credit draw for TransferPq, fresh random[64] for WithdrawPq
s_i  = reduce64(PRF(k_pr, "pedx1/prover-scalar", context ‖ u64(v_1) ‖ γ_1 ‖ … ‖ u64(v_m) ‖ γ_m ‖ rho_pr ‖ u32(i), 64))
```

The prover uses `s_0, s_1, …` in this order: `a_blinding`; `s_L[0] … s_L[N−1]`; `s_R[0] … s_R[N−1]`; `s_blinding`; the blinding of `T_1`; the blinding of `T_2`. `N` is the sum of the bit lengths. That is `2N + 4` scalars: 260 for a transfer (`N = 128`) and 132 for a withdrawal (`N = 64`).

- The prover MUST NOT take a blinding scalar from any other source.
- For TransferPq the prover MUST use the `rho_pr` of that attempt and MUST NOT draw a replacement. For a withdrawal that needs a proof, the prover MUST draw a fresh `rho_pr` from a cryptographically secure generator. The sender SHOULD erase `rho_pr` and the scalars after use.
- If a proof type absorbs more into its transcript before the prover's first message than `context`, the PRF input MUST cover that as well.

The prover keys each scalar by the wallet, statement, witness, `rho_pr` and index. Distinct encodings select distinct PRF inputs. Within a wallet an identical statement, witness and `rho_pr` reproduce the proof.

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

Appending a record sets `digest = next`, adds `C` to `agg` and 1 to `count`. All three kinds count toward `pending.count ≤ max_pending`. A Return entering pending also increments `pending.return_count`, a statistic reset to zero at each new bucket. DepositPq, TransferPq and RequeueReturn fail with `PendingFull` if pending is full.

Two additional logs use the same genesis and append formulas with fixed bucket 0 and distinct labels. The parked log uses `pedx1/park-genesis` and `pedx1/park`. The return overflow stack uses `pedx1/overflow-genesis` and `pedx1/overflow`. Both store an aggregate, digest and checked `u64` count. Neither contributes to the pending limit. Counter exhaustion aborts the transaction. The limit bounds one pending or sealed bucket, not the amount of history or the number of outstanding refunds.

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
- An excluded Transfer requires its named source account to be supplied writable. A live source has positive lamports, is program-owned, has the correct layout with `flags = 1`, and matches the mint and `src_inc`. If live, the program creates a Return record and appends it to that source's pending log when there is room. If full, it pushes the same Return record onto that source's overflow stack. This requires no action by the source and leaves the recipient able to clear the suffix. If the supplied account is no longer live, the original record is parked at the recipient.
- An excluded Return is parked.
- A Deposit cannot be excluded.

Parking appends the original `(C, meta)` to the excluding owner's parked log. Parked value stays in the supply invariant and cannot be spent, reclaimed or forwarded in this prototype. Omitting a required source account or passing it read-only aborts the instruction, so neither case can select parking.

## Instructions

### Encoding

The first byte is the discriminator; fields follow in table order. `C`, `a`, `A`, `ek_hash`, `exp_digest`, `exp_available`, `prefix`, `meta` are 32 bytes; `nonce` 16; `ae` and `enc` 40; `ct` 1120. `ek_version` is `u32`; amounts, counters, `src_inc` and `expected_incarnation` are `u64`.

| Byte | Instruction | Fields |
| --- | --- | --- |
| 0 | InitAccount | `ek_hash ‖ ek_version ‖ max_pending` |
| 1 | DepositPq | `d` |
| 2 | TransferPq | `C ‖ ek_version ‖ src_inc ‖ ct ‖ enc ‖ nonce ‖ a ‖ ae ‖ A ‖ expected_seq` |
| 3 | ApplyPendingPq | `exp_count ‖ exp_digest ‖ exp_available ‖ ae ‖ A ‖ expected_seq ‖ expected_incarnation` |
| 4 | SealPending | empty |
| 5 | ProcessSealedChunk | `prefix ‖ u8(m) ‖ bitmap ‖ entries ‖ [exp_available ‖ ae ‖ A ‖ expected_seq ‖ expected_incarnation]` |
| 6 | WithdrawPq | `w ‖ exp_available ‖ ae ‖ A ‖ expected_seq ‖ expected_incarnation` |
| 7 | SetMode | `u8(mode)` |
| 8 | RequeueReturn | `expected_incarnation ‖ prefix ‖ C ‖ meta` |

TransferPq fields take 1,332 bytes; with the discriminator, 1,333.

In ProcessSealedChunk, `m` is between 1 and 255. The bitmap takes `ceil(m/8)` bytes. Record `i` uses bit `i % 8` of byte `i / 8`, least significant bit first: 0 means accept, 1 means exclude. Unused bits MUST be 0. An accepted entry is `C ‖ meta` (64 bytes); an excluded entry is `C ‖ u8(kind) ‖ src ‖ u64(src_inc) ‖ rest` (105 bytes). Entries appear in log order.

The bracketed tail of ProcessSealedChunk, 120 bytes, is present if and only if the chunk accepts at least one record. A chunk that only excludes ends with its entries. Any other length is rejected (`InvalidWire`).

Instruction data that does not match these layouts exactly, including trailing bytes, is rejected with `InvalidWire`.

### Processing

Every instruction except SetMode acts on a token account and requires the signature of its owner. InitAccount additionally requires an account that is not yet initialized; the others require an initialized one. The mint mode gates each instruction ([Modes](#modes)).

**InitAccount** requires `1 ≤ max_pending ≤ 256` (`MaxPendingRange`). It stores `ek_hash`, `ek_version` and `max_pending`, sets `flags = 1` and `incarnation`, and starts empty pending, parked and overflow logs with bucket number 0. The [initial owner record](#owner-balance-record) binds the identity and `anchor_seq = 0`. All remaining fields, including sealed and cursor, are zero.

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

**ApplyPendingPq** requires `expected_incarnation = incarnation` and `exp_count` and `exp_digest` to equal the pending log's `count` and `digest` (`PendingSnapshot`) and `expected_seq = anchor_seq`. It adds `pending.agg` to `available`, requires the result to equal `exp_available` (`AvailableMismatch`), writes the owner record, and starts the next pending bucket with `bucket_seq + 1` and the matching genesis.

**SealPending** requires the sealed bucket to be empty (`SealedOccupied`). It moves the pending log into the sealed bucket, sets `cursor = (sealed.digest, sealed.count)`, and starts the next pending bucket with `bucket_seq + 1`.

**ProcessSealedChunk** processes the last `m` records of the sealed bucket. Before it changes any state, the program requires:

1. `m ≤ cursor.remaining` (`ChunkCount`);
2. `fold(prefix, entries) = cursor.target` (`ChunkDigest`);
3. if `m = cursor.remaining`, `prefix` equals the genesis of the sealed bucket (`ChunkGenesis`).

It then routes every excluded record as described under [Exclusions](#exclusions), subtracts all processed commitments from `sealed.agg`, and sets the cursor to `(prefix, remaining − m)`. If the chunk accepts at least one record, the program requires `expected_incarnation = incarnation` and `expected_seq = anchor_seq`, adds the accepted commitments to `available`, requires the result to equal `exp_available` (`AvailableMismatch`) and writes the owner record. A chunk with only exclusions has no tail and leaves `available`, `ae`, `A` and `anchor_seq` unchanged. When `remaining` reaches 0, `sealed.agg` must be the identity (`SealedAggregate`), and the sealed bucket and cursor are cleared.

For an excluded Transfer, the account at `src` MUST be passed as a writable account (`MissingReturnSource`, `ReturnSourceReadOnly`). Excluding a Deposit fails with `DepositExclusion`, an unknown kind with `UnknownExclusionKind`.

A Transfer record whose `src` is the processing account itself cannot be created, because TransferPq rejects it. The program still has the branch that would return such a record to the same account under the ordinary return rules.

**RequeueReturn** is signed by the owner of the original source. It requires the current incarnation, a nonempty overflow stack, and `SHA256(tag("pedx1/overflow") ‖ prefix ‖ C ‖ meta)` equal to the stack digest. It subtracts `C` from the stack aggregate and decrements its count. On the last pop, `prefix` must be the overflow genesis and the resulting aggregate the identity. The program sets the stack digest to `prefix` and appends the unchanged `(C, meta)` to pending as a Return. Failure, including a full pending bucket, leaves both logs intact. The owner may first apply a fully opened bucket or seal it, processing any occupied sealed bucket first. RequeueReturn never changes `available` or the owner record. The stack is last-in, first-out. Progress depends on history and owner action, and continuous arrivals can delay a particular pop.

**WithdrawPq** moves `w` from `available` to the public balance; see S16.

**SetMode** is signed by the mint configuration authority and sets the mode to the same or a higher value (`ModeRollback` otherwise).

One behaviour of the prototype is worth knowing. On an empty pending log, SealPending and ApplyPendingPq still succeed and advance `bucket_seq`; ApplyPendingPq also rewrites the owner record, with `exp_available` equal to the unchanged `available`.

### S16: the identity point in a range-proof context

In a batched range-proof context of `solana-zk-sdk`, 32 zero bytes end the commitment list, so a proof about the identity commitment cannot be expressed. PedKEM works around this in two places.

**WithdrawPq** rejects `w = 0` (`ZeroWithdraw`), requires `expected_incarnation = incarnation` and `expected_seq = anchor_seq`, and computes `P = available − w*G` from state.

- If `P` is the identity, the withdrawal needs no proof instruction. This is sound under the discrete-log assumption: for any opening `available = b*G + r_b*H` that the owner can produce, `P` being the identity means `(b − w)*G + r_b*H = 0`, so either `b = w` and `r_b = 0`, or the opening reveals `log_G H`.
- Otherwise the instruction immediately before WithdrawPq MUST be a native `VerifyBatchedRangeProofU64` whose context starts with the commitment `P` and the bit length `64`.

Both branches require `P = exp_available` (`AvailableMismatch`), store `P` as `available`, add `w` to the public balance and write the owner record. The field matters in the first branch: without it, a withdrawal that the owner built with a proof for another balance would pass when the stored balance happens to be `w*G`, and the record would describe the wrong balance.

**TransferPq** rejects either identity, `C` or `available_src − C`. The sender MUST end that attempt before encapsulation. For a transfer of the whole balance (`x = b`), the second event occurs exactly when `r = r_b`, with probability `1/ℓ` for uniform `r`. The union of the two events has probability at most `2/ℓ`.

The no-proof branch reveals nothing new. `available = w*G` can be tested by anyone for any guessed `w`: a balance with zero blinding is public.

### Modes

The mint configuration holds a mode.

| Mode | Allowed |
| --- | --- |
| Active (`0`) | everything |
| Grace (`1`) | ApplyPendingPq, SealPending, ProcessSealedChunk including returns, RequeueReturn, WithdrawPq, SetMode |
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
| 456 | 72 | `return_overflow {agg, digest, count}` |
| **Total** | **528** | log and cursor counters are `u64` |

`ae` takes 40 bytes. An AEAD such as AES-GCM-SIV would take 68, with its nonce and tag; PedKEM gets integrity from the commitment check instead.

The owner address, mint address and public balance belong to the prototype's mock wrapper and are not counted.

## Client requirements

The program checks range proofs, the hash log, sequence numbers and the commitment of the new balance. Everything about openings is checked by clients. A conforming client follows these rules.

**Sender**

- MUST check the address, mint, authenticated registration and key encoding before the payment draw as specified in [Sender](#sender). A sender MUST NOT rely on a later instruction rejection for this check.
- MUST set `src_inc` to the incarnation of the source account.
- MUST follow the randomness and identity rules of [Credit](#sender).
- MUST build its range proofs with the prover of [Range-proof prover](#range-proof-prover).
- MUST be able to reopen every credit it has sent until the receiver has accepted it, because a returned credit comes back as `C` and `meta` only. It can keep `(x, r)`, or recompute them as the difference between the balance openings in its own owner records before and after the transfer.

**Receiver**

- MUST rebuild logs from successful transactions in execution order (slot, transaction, instruction and entry order). Include automatic Returns and overflow pushes and replay signed pops. Resolve each returner's incarnation at the exclusion, even when the excluding chunk has no owner trailer. Verify against an authenticated snapshot before relying on records. For pending and overflow compare genesis-based fold, count and aggregate. For sealed compare the unprocessed prefix to `cursor.target`, `cursor.remaining` and `sealed.agg`. The stored `sealed.digest` and `sealed.count` describe the original whole bucket until the last chunk clears it. The check authenticates records relative to that snapshot and does not establish its origin or freshness.
- MUST NOT send ApplyPendingPq unless every record covered by `exp_count` and `exp_digest` opens. ApplyPendingPq adds the whole pending sum to `available`; with an unopened record in it, the owner no longer knows the opening of its balance and can build neither owner records nor range proofs.
- MUST verify an opening for every accepted ProcessSealedChunk entry before signing. For an unopened credit use SealPending and exclude it. If the owner cannot verify a public Deposit, stop and reconstruct its history. Deposit exclusion is forbidden.

**Owner**

- MUST check the public initial record at account creation and read the complete [owner balance record](#owner-balance-record) on recovery. For later writes compute `ae` and `A` locally for the new balance with the mint, address, current incarnation and next sequence. Sign the current incarnation and `expected_seq` together with the new commitment (TransferPq proof context or `exp_available`). A ProcessSealedChunk that accepts no record produces no balance and MUST end with its entries.
- MUST check the overflow history before signing RequeueReturn. The original sender needs the opening to accept a returned credit even after it moves into pending.
- MUST build the range proof of a withdrawal with the prover of [Range-proof prover](#range-proof-prover).
- MUST sign the complete ordered transaction including the direct program calls, account list, all data and any linked proof instruction. The client rules assume no delegated calls or untrusted intermediaries with signer privileges.
- MUST durably record each candidate transition before releasing its signature, including the signed message, every component opening and the resulting opening indexed by mint, account, incarnation, next sequence, commitment, `ae` and `A`. Retain competing candidates while execution is uncertain, even across restarts. Select the executed record using authenticated current state. The initial record is derived directly from InitAccount. Until the snapshot is available the wallet MUST treat the current choice as unknown.
- SHOULD verify the stored record after each write. Persistence and snapshot authentication are wallet requirements. The prototype provides record construction and checking, without a durable wallet or a finality client.

A transfer is final for the sender only when the receiver has accepted the record. Until then the receiver can return it.

## Error codes

Protocol rejections return `InstructionError::Custom` with a [`PedxError`](pedx-core/src/error.rs) code. The numbers are stable.

| Code | Name | Raised when |
| ---: | --- | --- |
| 6000 | `InvalidWire` | instruction data does not match a layout |
| 6001 | `ModeBlocked` | the mint mode does not allow the instruction |
| 6002 | `ModeRollback` | SetMode to a lower mode |
| 6003 | `WrongAuthority` | SetMode not signed by the mint authority |
| 6004 | `PendingFull` | DepositPq, TransferPq or RequeueReturn targets a full pending log, including Returns |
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
| 6030 | `OwnerIncarnation` | `expected_incarnation` differs from the current account incarnation |
| 6031 | `OverflowEmpty` | RequeueReturn on an empty stack |
| 6032 | `OverflowDigest` | the supplied prefix and Return do not fold to the current overflow digest |
| 6033 | `OverflowGenesis` | the last pop does not reach the overflow genesis |
| 6034 | `OverflowAggregate` | subtracting the last Return leaves a nonidentity overflow aggregate |

Account and signer checks return runtime errors: `MissingRequiredSignature` (owner), `IncorrectProgramId` (account or mint not owned by the program, or wrong mint), `InvalidArgument` (account not writable), `InvalidAccountData` (wrong size or mode), `UninitializedAccount`, `AccountAlreadyInitialized`, `NotEnoughAccountKeys`. Native proof errors keep their own codes and instruction index.

## Prototype-only parts

### Mock wrapper and accounts

The mock wrapper appends `mint[32] ‖ owner[32] ‖ u64(public_balance)` to the account state, 600 bytes in total. The mint configuration is `u8(mode) ‖ authority[32]`. In LiteSVM the test bench writes these fields directly.

| Instruction | Accounts, in order |
| --- | --- |
| InitAccount, DepositPq, ApplyPendingPq, SealPending, RequeueReturn | writable account, owner signer, mint configuration |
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
| `0xE0` | BootstrapAccount | `u64(public_balance)` | writable account (program-owned, 600 zero bytes), owner signer, mint configuration with a non-zero authority |

BootstrapMint writes `mode = Active` and `authority = signer`. BootstrapAccount writes `mint = configuration key`, `owner = signer` and `public_balance`; the PedKEM state stays zero until InitAccount. Repeating either on non-zero data fails with `AccountAlreadyInitialized`. The client creates each account with System Program `CreateAccount` (owner: the PedKEM program) and calls the instruction in the same transaction.

## Security considerations

This section states what the formats rely on. It is not a proof.

**Goal.** An adversary who holds the whole ledger and later breaks discrete logarithms and X25519 does not learn transferred amounts or balances.

**What hides the amount.** A commitment with a uniform blinding is perfectly hiding. The client approximates this distribution under the PRF assumption and a small reduction error. Balances and sums also reflect public operations and correlations between repeated credits. Confidentiality of `ct` and `enc` requires the X-Wing and channel KDF assumptions in [DESIGN.md](DESIGN.md#34-assumptions). The owner mask uses HKDF-Expand-SHA512. For noninitial records the anchors use SHA-256 with a secret 256-bit suffix (`s_c` or `salt`), modelled as a random oracle. Deposit and withdrawal amounts are public.

**Chosen ciphertexts.** The receiver's decision to accept or return is public. The confidentiality argument assumes chosen-ciphertext security of X-Wing. `K` covers `mint`, `src`, `dst`, `C`, `ek_version`, `nonce`, `SHA256(ek)` and `SHA256(ct)`. Only the owner of `src` can submit a TransferPq from it. Copying a ciphertext into a transfer from a different source changes the KDF input.

**Binding to the key and the ciphertext.** `ek` and `ct` enter the KDF through their digests, so the link from `K` to them does not rest on binding properties of the KEM; the X-Wing draft (Section 6.1) states MAL-BIND-K-PK and MAL-BIND-K-CT in addition. `eseed` covers `SHA256(ek)` and `ek_version`.

**Derandomized encapsulation.** The encapsulation coins come from a PRF under `k_es`. This use of wallet key material and fresh randomness shares the hedging goal of [RFC 8937](https://www.rfc-editor.org/rfc/rfc8937). The randomness-failure argument assumes the wallet secret is still secure. The derandomized interface departs from the guidance of FIPS 203, Section 6. A validated module may omit it. The `x-wing` and `ml-kem` crates expose this interface under a `hazmat` feature.

**Failed generator.** The blinding mask covers the full transfer draw. The coin derivation covers the resulting blinding, the payment, the nonce and the receiver key registration. Prover scalars depend on the proof statement, witness, `rho_pr`, wallet and index. All these inputs have fixed widths. Repeating a credit key under one receiver registration repeats the credit, exposing equality. The rest of the transaction may change, for example if the sender's available balance changed. See [DESIGN.md](DESIGN.md#57-randomness-failure) for the schedule condition.

**Prover.** The client maintains a port of the `solana-zk-sdk` 7.0.1 range prover. The SDK code derives from the dalek-cryptography `bulletproofs` implementation (Copyright (c) 2018 Chain, Inc., MIT licence). The SDK is under Apache-2.0. `NOTICE` points to Apache-2.0 in `LICENSE` and MIT in `LICENSES/MIT-bulletproofs.txt`.

**Owner record.** For positive sequences the mask is a PRF output over `(mint, account, incarnation, new_seq, C_new)`. Reusing the input requires reusing the commitment, hence the opening under classical binding. The program enforces the signed context and commitment. The owner checks the opening and anchor on recovery from an authenticated snapshot.

**After a discrete-log break.** Commitments stop binding and range proofs stop being sound, so amounts stay hidden but tokens can be forged. The anchors `a` and `A` do not depend on discrete log; what a migration can build on them is discussed in [DESIGN.md](DESIGN.md#7-migration-and-q-day).

**Outside the ordinary profile.** Post-quantum soundness; auditor access; availability of transaction history, on which receivers and senders depend; protection of a receiver against a flood of credits beyond the `max_pending` limit and the exclusion mechanism; distribution and rotation of encapsulation keys.

## Versions

The protocol label `pedx1` is the same in every release. A release is identified by its git tag.

| Version | Formats |
| --- | --- |
| `v0.1.0` | historical H4 mainnet data and original devnet run |
| `v0.2.0` | the formats of that release |
| `v0.3.0` | the formats of that release |
| `v0.3.1` | archived [devnet H3](data/devnet-v0.3.1) format |
| `v0.3.2` | base formats used by this document |
| 0.4.0 (unreleased) | same base credit bytes and account layout, checked client preparation and separate opt-in profiles |

The registered client methods compare receiver state before requesting entropy. The randomized method `RootKeys::encrypt_registered_credit_randomized` also requests a separate encapsulation draw. Downstream exhaustive matches on `CreditError` must account for `RegistrationMismatch` and `EncapsulationEntropy`. The first indicates a failed snapshot comparison and the second a failed encapsulation draw.

v0.3.2 changes the client, program and account layout. Use the tag that produced a dataset to decode it. No in-place account upgrade or historical-data conversion is supplied.

- The credit randomness now binds `rho_pr` alongside `rho` and `nonce`. The TransferPq encoding stays the same.
- InitAccount establishes the canonical public sequence-zero record. ApplyPendingPq, WithdrawPq and the accepting ProcessSealedChunk trailer gain an eight-byte incarnation. TransferPq already carried it.
- All Returns entering pending count toward `max_pending`. The new 72-byte overflow stack retains excess Returns at the live source. RequeueReturn moves a verified stack entry to pending. The extension is 528 bytes and a wrapped account is 600 bytes. Error codes 6030–6034 are new.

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
