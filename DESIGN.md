# PedKEM: design and security argument

Mukhammedali Beriktassuly, December 2026.

This draft covers the ordinary protocol and its v0.3.2 wire format. See [the profile guide](PROFILES.md) for the separate experiments in 0.4.0. The statements below come with proof sketches under stated assumptions; Theorem 1 is stated with a concrete bound. Full proofs of Theorems 1 to 4 are written up in a paper in preparation, and until it is public the sketches here are all a reader can check. Nothing has been peer reviewed or machine checked.

This document explains why the construction specified in [SPEC.md](SPEC.md) is built the way it is and what can be said about its security. SPEC.md and the code define the bytes; where this document and SPEC.md disagree about a format, SPEC.md is right. Measured numbers come from [MEASUREMENTS.md](MEASUREMENTS.md) and are not re-derived here.

The security arguments here concern the default derived encapsulation input. The client also offers an [explicit randomized experiment](RANDOMIZED.md). Its separate encapsulation draw changes the generator-failure model and the behavior of repeated attempts. No assertion about deterministic credit repetition or protection under complete generator failure in this document extends to that experiment.

Two markers are used throughout.

- **[implemented]** — present in this repository and covered by its tests.
- **[proposed]** — not implemented. A recommendation of this document, given with an alternative. Nothing marked [proposed] is covered by the tests or the measurements.

Text without a marker describes the implemented construction. Each claim is labelled *Theorem*, *Lemma* (with a proof sketch and its assumptions), *Assumption* or *Conjecture*.

## Contents

1. [Introduction](#1-introduction)
2. [Setting](#2-setting)
3. [Threat model and properties](#3-threat-model-and-properties)
4. [Construction](#4-construction)
5. [Security analysis](#5-security-analysis)
6. [Liveness and denial of service](#6-liveness-and-denial-of-service)
7. [Migration and Q-day](#7-migration-and-q-day)
8. [Integration into Token-2022](#8-integration-into-token-2022)
9. [Costs](#9-costs)
10. [Related work and novelty](#10-related-work-and-novelty)
11. [Limitations and open problems](#11-limitations-and-open-problems)
- [Appendix A. Code changes](#appendix-a-code-changes)
- [References](#references)

## 1. Introduction

### 1.1 Problem

Token-2022 confidential transfers keep balances and transfer amounts on chain as ElGamal ciphertexts over the group Ristretto255, next to the commitments that the range proofs use [[SOL-CT]](#ref-sol-ct). A ledger is public and permanent. An adversary can copy it today and decrypt every amount once it can compute discrete logarithms in that group: "harvest now, decrypt later" (HNDL). A recent resource estimate puts Shor's algorithm for the discrete logarithm on 256-bit elliptic curves below 1,200 logical qubits [[BZG+26]](#ref-bzg26); the order of Ristretto255 is about `2^252` [[RFC9496]](#ref-rfc9496). Whatever the date turns out to be, amounts written today are exposed on that date, and nothing done afterwards can hide them again.

Solana has published a plan for post-quantum signatures and consensus [[SOL-PQ]](#ref-sol-pq). That plan addresses authentication. It does not address the confidentiality of amounts already on the ledger.

### 1.2 Approach

A Pedersen commitment `C = x·G + r·H` with uniform `r` hides `x` from an unbounded adversary. The amounts leak through the ciphertexts that let the owner and the receiver *decrypt*, not through the commitments. PedKEM therefore keeps commitments for amount arithmetic, posts masked openings, anchors and ciphertexts, and sends the opening `(x, r)` of each transferred commitment to the receiver through a key encapsulation mechanism (KEM) that is believed to resist quantum attacks.

Pedersen commitments plus a KEM is not new as an idea (Section 10). What makes it hard in Solana's account model is this. The chain adds incoming commitments to the receiver's balance. If the receiver cannot open one of them, it no longer knows the opening of its own balance and can neither prove ranges nor spend. Token-2022 prevents this today with a proof that the ciphertext and the commitment agree. The same proof for a lattice KEM ciphertext is the expensive part of every post-quantum design we know of.

PedKEM does not prove that the ciphertext is well formed. It makes a bad ciphertext harmless instead:

- incoming credits are appended to a *pending hash log* and do not enter the balance;
- the receiver opens each credit off chain and then either *applies* the whole log, or *seals* it and processes it in chunks, *excluding* the credits that do not open;
- an excluded credit goes back to its sender.

### 1.3 Contribution

1. A mechanism for the account model that replaces the ciphertext-validity proof by receiver-side acceptance: pending log, sealing, chunked exclusion with return to sender (Section 4).
2. A security argument for it: a definition of HNDL confidentiality (IND-HNDL) with a proof sketch, classical supply soundness, receiver protection and history integrity, and an analysis of what the public accept-or-return decision gives an adversary (Section 5).
3. A working Solana program with client cryptography, and measurements of its cost (Section 9, [MEASUREMENTS.md](MEASUREMENTS.md)).

### 1.4 Non-goals

- **Post-quantum soundness.** Binding of the commitments, soundness of the range proofs and Ed25519 signatures rest on discrete logarithms. After a discrete-log break amounts stay hidden, but tokens can be forged. Section 7 describes what the formats prepare for that day; the migration itself is not implemented.
- **Anonymity.** Sender and receiver addresses, the transaction graph, timing, and the amounts of deposits and withdrawals are public, as in Token-2022 today.
- **Auditors and fees.** The ordinary program has neither. Section 8.9 describes the separate policy experiments. The account key version is fixed at initialization.
- **Availability of transaction history.** The construction depends on it and does not provide it (Section 6).

## 2. Setting

### 2.1 Accounts and programs

A Solana account is a byte array owned by a program. A transaction names the accounts it touches, carries one or more instructions and is limited to 4,096 bytes in the v1 format used here ([MEASUREMENTS.md](MEASUREMENTS.md#h1-transferpq-size)). The ledger keeps account state; transactions are kept by RPC providers and archives, not by consensus state. A program can read the other instructions of its transaction, which is how PedKEM consumes proofs verified by the native ZK ElGamal Proof Program.

In Token-2022, a token account belongs to one mint and one owner. With the confidential-transfer extension it holds a *pending* and an *available* encrypted balance; incoming transfers credit pending, and the owner moves pending into available with a separate instruction that needs no proof [[SOL-CT]](#ref-sol-ct). PedKEM keeps this split and changes what the two balances are.

The prototype is a stand-alone program with mock token accounts, not a Token-2022 extension. Section 8 lists what an integration has to decide.

### 2.2 Parties

- **Owner.** Holds a 64-byte secret `IKM` and an Ed25519 key that signs transactions. Acts as *sender* when it transfers and as *receiver* when it processes incoming credits.
- **Program.** Deterministic and public. It checks range proofs, hash-log arithmetic, sequence numbers and the mint mode. It never checks an opening, a ciphertext or an anchor.
- **Mint authority.** Sets the mint mode (Active, Grace, Frozen), and only upwards.
- **Validators.** Execute the program correctly and order transactions as they like. We assume the ledger is safe and live; consensus is outside this document.
- **RPC provider.** Serves account state and transaction history to clients. Not trusted for integrity (Section 5.4); relied upon for availability (Section 6).

### 2.3 What is public

Every transaction that reaches a block is public, including those whose execution failed, and so is every account state. In particular the adversary sees: all commitments; `ct`, `enc`, `nonce`, the anchors `a` and `A`, and `ae`; range proofs; which records a receiver accepted and which it returned; counters and digests; deposit and withdrawal amounts.

## 3. Threat model and properties

### 3.1 Adversaries

**Classical active adversary 𝒜_cl.** Probabilistic polynomial time. Controls any number of wallets and accounts, submits arbitrary transactions, and influences ordering. It cannot break discrete logarithms or forge Ed25519 signatures.

**HNDL adversary 𝒜_HNDL = (𝒜₁, 𝒜₂).** 𝒜₁ is an 𝒜_cl that also records everything public. 𝒜₂ is a quantum polynomial-time algorithm that later receives 𝒜₁'s state and the recorded ledger. 𝒜₂ interacts with nobody: once a discrete-log break is practical, soundness is gone and the system must already be frozen (Section 7). An adversary that is quantum while the mint is still Active is outside every statement in this document.

**Dishonest RPC provider.** May withhold, delay, reorder or fabricate responses. It does not hold user keys and does not control consensus.

**Randomness failure.** The system generator of an honest sender returns values that the adversary knows or has chosen, or repeats earlier values (reset, cloned virtual machine). The long-term secret `IKM` stays secret.

The model excludes side channels, adaptive corruption, compromise of `IKM` and a malicious mint authority. There is no forward secrecy. With account and transaction history, `IKM` recovers valid incoming credits and balance records, including records needed to reconstruct sent openings (Section 6.6).

### 3.2 Properties

| | Property | Adversary | Statement | Status |
| --- | --- | --- | --- | --- |
| P1 | Amount confidentiality against HNDL | 𝒜_HNDL | [Theorem 1](#52-ind-hndl) | proof sketch, with a bound |
| P2 | The same when the sender's generator fails | 𝒜_HNDL + randomness failure | [Theorem 2](#57-randomness-failure) | proof sketch |
| P3 | Supply soundness until the mint is frozen | 𝒜_cl | [Theorem 3](#53-supply-soundness) | proof sketch |
| P4 | Receiver protection | 𝒜_cl with the RPC provider | [Theorem 4](#54-receiver-protection-and-history-integrity) | proof sketch |
| P5 | History integrity | dishonest RPC | [Lemma 4](#54-receiver-protection-and-history-integrity) | proof sketch |
| P6 | Liveness for the receiver | 𝒜_cl, honest RPC | [Section 6](#6-liveness-and-denial-of-service) | argued, with open problems |
| P7 | Post-quantum binding of the anchors | two-phase | [Theorem 5](#73-what-the-anchors-give) | proof sketch for a [proposed] mechanism |

### 3.3 Definitions

**Definition 1 (publicly equivalent schedules).** A schedule is a sequence of operations of honest accounts: `Deposit(acct, d)`, `Transfer(src, dst, x)`, `Withdraw(acct, w)`. Two schedules `S₀`, `S₁` of equal length are *publicly equivalent* if, position by position,

1. the operation type and the accounts are the same;
2. deposit and withdrawal amounts are the same;
3. if `dst` is controlled by the adversary, `x₀ = x₁`;
4. the operation is valid in both: the balance of the account before the operation covers the amount in `S₀` and in `S₁`.

Transfers between honest accounts may carry different amounts in the two schedules. This is the secret the definition protects.

**Definition 2 (IND-HNDL).** The game is played between a challenger and 𝒜 = (𝒜₁, 𝒜₂) for a bit `b`.

```text
Setup.    Each honest wallet draws IKM uniformly and derives its keys (Section 4.2).
          The ledger is empty.

Phase 1.  𝒜₁ (classical, polynomial time) may, adaptively and in any order:
            - submit any transaction signed with keys it holds;
            - Init(wallet, acct, max_pending): an honest wallet creates an account;
            - Act(op₀, op₁): the honest account builds the transaction of op_b;
            - Sync(acct): the honest owner of acct builds the next transaction of a
              conforming receiver (Section 4.5): it opens every record, then applies
              the pending log if all records open, and otherwise seals it and
              processes it in chunks, excluding the records that do not open.
          The sequences (op₀) and (op₁) must be publicly equivalent.
          𝒜₁ receives every honest transaction when it is built and decides whether
          and when it is executed, at most once. It sees every execution, including
          failed ones, and every account state.

Phase 2.  𝒜₂ (quantum, polynomial time) receives the state of 𝒜₁ and the ledger.
          It has no oracle. It outputs b′.
```

The advantage is `|Pr[b′ = 1 | b = 1] − Pr[b′ = 1 | b = 0]|`. PedKEM is IND-HNDL secure if the advantage is negligible for every such 𝒜.

`Sync` is the important oracle. Its result — which records the honest receiver accepts and which it returns — is public, so the game gives the adversary a ciphertext-validity oracle for every credit it sends to an honest account.

Honest transactions are not atomic in this game. An honest client reads the state and builds a transaction; the adversary schedules it. A transaction that is never executed, or that fails, is public all the same, and the next attempt of the account reuses its sequence numbers. All counts in Theorem 1 are per attempt.

Earlier drafts of this design also gave the adversary key-exposure, reset and clone oracles. They are not carried over, because they were not re-analysed for the implemented formats. Randomness failure is treated separately in Section 5.7.

**Definition 3 (value).** A classical adversary that makes the program accept a range proof for a commitment can be made to output an opening of that commitment (Assumption A5 below). The *value* of a commitment on the ledger is the amount in that opening; by binding it is unique unless the discrete logarithm of `H` is found. The value of a balance is the sum of the values of the commitments that were added to it minus those subtracted.

**Definition 4 (supply soundness).** 𝒜_cl wins if, at some point while the mint is not Frozen, the sum of all withdrawn amounts exceeds the sum of all deposited amounts, or an account withdraws or transfers more than its value.

**Definition 5 (receiver protection).** The adversary is an 𝒜_cl that also answers the honest owner's queries about transaction history and account state. It wins if an honest owner that follows the client rules of [SPEC.md](SPEC.md#client-requirements) reaches a state in which (a) `available` is not the sum of commitments of which the owner held an opening when it signed the instruction that added or subtracted them, or (b) the value in that opening differs from the value of `available`, or (c) the stored owner record is not the one the owner computed for the stored `available`.

**Definition 6 (history integrity).** A dishonest RPC provider wins if an honest receiver that performed the checks of [SPEC.md](SPEC.md#client-requirements) accepts, as the content of a pending or sealed bucket, a sequence of records different from the one the program hashed.

### 3.4 Assumptions

| | Assumption | Used for |
| --- | --- | --- |
| A1 | HKDF-SHA-512 Extract with a fixed salt maps a uniform 64-byte input to a pseudorandom key, and HKDF-SHA-512 Expand is a pseudorandom function under a uniform 64-byte key, both against quantum distinguishers that query them classically | P1, P2 |
| A2 | The KEM is IND-CCA secure against an adversary that makes classical decapsulation queries and is quantum afterwards. It is δ-correct, and no string is the ciphertext of an honest encapsulation with probability above γ. Its key generation expands a seed with a pseudorandom generator | P1, P2 |
| A3 | `HKDF-SHA512(salt, ss, info)` is a secure key-derivation function for a uniform 32-byte `ss`: outputs for distinct `info` are jointly pseudorandom. This holds in the random-oracle model, or if HMAC-SHA-512 is a PRF when keyed through its message input | P1, P2 |
| A4 | SHA-256 with a secret uniform 256-bit input block behaves as a quantum random oracle (anchors); SHA-256 is collision resistant (hash log); finding a preimage or second preimage of a fixed SHA-256 output is infeasible for a quantum adversary (anchors after a break) | P1, P3, P4, P5, P7 |
| A5 | The batched range proof verified by the ZK ElGamal Proof Program is perfect special honest-verifier zero-knowledge, and its Fiat–Shamir form is simulation-extractable against classical adversaries | P1, P2 (first part); P3, P4 (second part) |
| A6 | Discrete logarithms in Ristretto255 are hard for classical adversaries; Ed25519 is unforgeable for classical adversaries | P1, P2, P3 (first part); P4 (both parts) |
| A7 | An honest sender's generator returns uniform, independent values | P1 only |

On A1: each wallet samples an independent uniform 64-byte `IKM`. The pseudorandomness of `PRK = Extract("pedx1/root", IKM)` is a separate assumption [[K10]](#ref-k10). The Expand assumption is for `HKDF-Expand-SHA512(k, tag(label) ‖ data, n)` on the exact byte strings of [SPEC.md](SPEC.md#notation-and-primitives), with one fixed output length per label under each key. For example, the input to Expand for `r_mask` is 264 bytes including the tag. The queries are classical and the distinguisher can process the answers on a quantum computer later.

On A2: use IND-CCA for X-Wing with independent component key coins. Expand the draft's 32-byte secret seed into component key coins under a separate SHAKE256 PRG assumption [[XW-D]](#ref-xwd). To instantiate the CCA term, specialize Barbosa et al. [[XW]](#ref-xw), Section 6.2, Theorem 2 (QSF, Definition 6), to `F_k(u,v,z) = SHA3-256(k ‖ u ‖ v ‖ z ‖ L)` where `k = ss_M`, `(u,v,z) = (ss_X,ct_X,pk_X)` are 32-byte blocks and `L` is hex `5c2e2f2f5e5c`. Figure 4 puts the fixed label first. Instantiate its public function by parsing the four blocks and evaluating `F` with the draft-11 suffix, preserving the raw ciphertext bytes `ct_X`. Assume PRF security for this exact format. With classical queries followed by quantum computation, charge two ML-KEM-768 CCA advantages, two `F` PRF advantages and twice the component correctness error in place of the combined CCA advantage.

The `2^-164.8` ML-KEM-768 failure estimate [[FIPS203]](#ref-fips203), Section 3.2, Table 1, averages over key and encapsulation coins and uses a heuristic about the internal hashes and XOFs. Substituting it for δ with fixed functions is an assumption. Theorem 1 therefore uses the averaged parameter in `n_k·q_e·δ`. For X-Wing, `γ ≤ 2^-250`: the ciphertext includes the X25519 output for 32 uniform bytes of coins, clamping leaves `2^251` scalars, and at most two of them, `k` and `−k` modulo the group order, give the same output.

On A5: Bulletproofs are stated to rely only on the discrete-logarithm assumption [[BP]](#ref-bp). The Fiat–Shamir transform of the Bulletproofs range proof for one commitment is shown simulation-extractable in the algebraic group model [[GOPTT]](#ref-goptt), [[FKL]](#ref-fkl). The proof used here aggregates two commitments in one proof; for the aggregate we did not find the second part of A5 proved, and it is an assumption in the full sense. We did not check that the transcript of the deployed verifier matches the analysed protocol. The assumption is not a formality: in June 2025 a missing transcript component in this very program allowed forged proofs, and the program was disabled on mainnet-beta [[SOL-PM]](#ref-sol-pm). It has since been re-enabled ([README.md](README.md)).

## 4. Construction

This section describes the construction for any KEM and then names the instantiation. Byte layouts, labels and error codes are in [SPEC.md](SPEC.md) and are not repeated.

### 4.1 Building blocks

- **Group and commitment.** A group 𝔾 of prime order ℓ with generators `G`, `H` whose mutual discrete logarithm is unknown. `Com(x; r) = x·G + r·H`. Amounts are integers in `[0, 2^64)`.
- **Range proof.** A non-interactive proof that given commitments open to values of given bit lengths. The verifier is the native program; PedKEM only compares the commitments in the verified proof context with the ones it computes from state.
- **KEM.** `KeyGen(seed) → (ek, dk)`, `Encaps(ek; coins) → (ss, ct)`, `Decaps(dk, ct) → ss`. `Encaps` is written with explicit coins because PedKEM supplies them (Section 5.6).
- **PRF, KDF, hash.** `PRF(k, label, data)`, `KDF(salt, ss, info)` and a hash `Hash`.

| Abstract | Instantiation [implemented] |
| --- | --- |
| 𝔾, `G`, `H` | Ristretto255 with the generators of `solana-zk-sdk` |
| Range proof | batched Bulletproofs of the ZK ElGamal Proof Program, 64 bits per commitment |
| KEM | X-Wing (ML-KEM-768 + X25519), draft 11 [[XW-D]](#ref-xwd) |
| PRF, KDF | HKDF-SHA-512 [[RFC5869]](#ref-rfc5869) |
| `Hash` | SHA-256 |

The rest of the construction uses the KEM through this interface only, and asks nothing of it beyond IND-CCA. Release v0.1.0 leaned on X-Wing in two places: the channel key did not cover the encapsulation key and the ciphertext, and the coins did not cover the encapsulation key. Sections 5.5 and 5.6 describe both and how v0.2.0 closed them.

### 4.2 Keys

Each wallet derives five subkeys and a versioned KEM seed from `IKM`. Under A1 these are jointly pseudorandom for distinct derivation inputs ([SPEC.md](SPEC.md#keys)):

- `k_r`, `k_es` — hedge the commitment blinding and the encapsulation coins of outgoing credits;
- `k_pr` — yields the blinding scalars of the range-proof prover;
- `k_ae`, `k_salt` — mask and anchor the owner's own balance record;
- `seed_X` — the KEM decapsulation key for incoming credits, per `ek_version`.

The account stores `Hash(ek)` and `ek_version`. The sender authenticates a fresh snapshot of the intended account, including address, program ownership and mint. A directory may supply a key and version. Its own digest cannot serve as the authenticated reference. For the original v0.3.2 `RootKeys::encrypt_credit`, the caller must supply the authenticated digest and copy or independently compare the authenticated version before the call. The function sees only one version.

**Checked client.** [Checked preparation](SPEC.md#sender) compares the proposed destination, mint, initialization, version and digest against a separate receiver snapshot. It then checks the supplied key bytes against the digest and parses the key. These checks precede every request for the 144-byte draw on this path and therefore encapsulation. The caller still authenticates the snapshot and its freshness. A local refusal consumes the attempt budget. The program separately checks mint and version at execution (6013) and never sees `ek`. State can change after preflight. The transaction does not bind a destination incarnation, so replacing a receiver registration while retaining its version can defeat delivery. These checks provide no guarantee against that change.

### 4.3 Credit

To send `x` from `src` to `dst`, the sender builds a credit `(C, ct, enc, nonce, a)` ([SPEC.md](SPEC.md#credit)):

```text
rho[64] ‖ nonce[16] ‖ rho_pr[64] = one draw per attempt
r    = reduce64(rho XOR PRF(k_r, mint ‖ src ‖ u64(out_counter) ‖ dst ‖
                            u64(x) ‖ nonce ‖ rho ‖ rho_pr))           (Section 5.7)
C    = Com(x; r)
coins  PRF output over the nonce, the payment, r, Hash(ek_dst)
       and ek_version                                                  (Section 5.6)
(ss, ct) = Encaps(ek_dst; coins)
K    = KDF(ss, context)       context = mint, src, dst, C, ek_version, nonce,
                                        Hash(ek_dst), Hash(ct)
K    = pad ‖ s_c
enc  = (x ‖ r) XOR pad
a    = Hash(dst ‖ C ‖ x ‖ r ‖ s_c)
```

Why each part is there:

- `C` is what the chain adds and subtracts. With uniform `r` it carries no information about `x`.
- `ct` and `enc` carry the opening. The mask is computationally pseudorandom under A2 and A3 for fresh encapsulations to honest receivers. Repeating a credit repeats the same masked opening.
- The context binds the KDF input to the payment, receiver key and ciphertext. Copying a ciphertext to a different source changes the input. Credit acceptance also requires a canonical opening, the commitment check and the anchor check.
- `a`, the *credit anchor*, does two jobs. It is a second check of the opening under the secret `s_c`, independent of the check against `C` (Section 5.5). And it is a hash commitment to the opening that does not depend on discrete logarithms (Section 7).

The range proof covers the remainder `available_src − C` first and `C` second. The prover derives its scalars under `k_pr` from the statement, witness, `rho_pr` of this same attempt and a scalar index (Section 5.7). The program checks the proof, subtracts `C` from the sender and appends the credit to the receiver's pending log. It does not look inside `ct`, `enc` or `a`.

The receiver decapsulates, removes the pad and checks three things: `r` is canonical, `Com(x; r) = C`, and the recomputed anchor equals `a`. If all hold, the credit *opens*.

### 4.4 Owner record

The owner signs InitAccount for the mint and account. The program binds the public opening `(0,0)` to that account's execution-time incarnation, with zero sequence, zero `ae` and zero salt. The resulting anchor is public. Later owner writes store `ae`, the new opening masked with a PRF over the mint, account, incarnation, next sequence and new commitment, and a salted anchor `A` ([SPEC.md](SPEC.md#owner-balance-record)). The program checks the signed account context, sequence and new commitment, leaving `ae` and `A` verification to the owner. The owner can restore the opening from `IKM` and an authenticated current snapshot.

### 4.5 Pending log, sealing and exclusion

The account keeps three *buckets*, each a running hash, a sum of commitments and a count ([SPEC.md](SPEC.md#hash-log)).

```mermaid
flowchart LR
    T["TransferPq / DepositPq"] --> P["pending<br/>(digest, agg, count)"]
    P -- "ApplyPendingPq<br/>all records open" --> A["available"]
    P -- "SealPending" --> S["sealed"]
    S -- "ProcessSealedChunk<br/>accepted" --> A
    S -- "excluded Transfer,<br/>live source with room" --> R["sender's pending<br/>(Return record)"]
    S -- "live source full" --> O["sender's return overflow"]
    O -- "RequeueReturn" --> R
    S -- "excluded, source gone;<br/>excluded Return" --> K["parked"]
```

- **Pending.** Deposits, transfers and returns with room enter this log as records `(C, meta)`. The nested hashes cover the record kind, source, source incarnation and kind-specific fields, including the key version and ciphertext for a transfer. Only the digest, sum and counters are stored. The records themselves live in transaction history.
- **Apply.** If every record opens, the owner adds the whole sum to `available` in one instruction. The instruction names the digest and count the owner has checked, so a credit that arrives in between makes it fail instead of slipping in. It also names the balance commitment that the owner expects as the result.
- **Seal.** Otherwise the owner freezes the pending log into the sealed bucket. New credits go to a fresh pending log.
- **Process.** The owner submits the sealed records in chunks, from the end of the log towards its start, marking each record accepted or excluded. The program checks that each chunk folds to the stored digest *before* it moves anything, so only commitments that were logged, and hence range-proved, can move.
- **Exclusion.** A live source of the same mint and incarnation receives a *Return* in pending or, if full, on its overflow stack. The receiver supplies the writable source. If the supplied account is no longer live, the original transfer is *parked* at the receiver. An excluded Return is parked as well, so a credit travels back at most once. Excluding a deposit fails.

Design choices, briefly:

- *A hash log instead of stored records.* Account state stays constant in size; the price is the dependence on history (Section 6).
- *Peeling from the end.* The digest of the first `k` records is exactly the state of the hash chain after `k` appends, so a chunk needs one 32-byte `prefix` and no Merkle path.
- *Return instead of burn.* A sender's mistake, or a receiver's refusal, does not destroy value.
- *Returns consume pending slots.* A full source cannot block a recipient's exclusion. The separate authenticated overflow stack holds the same Return, under a different hash domain. The original sender can apply or seal to free space and sign RequeueReturn to pop one authenticated entry into pending. The pop preserves its commitment and metadata. History, owner action and a free slot are needed, with no unconditional time bound.
- *Deposits cannot be excluded.* A deposit record is `d·G` with a public `d`; it always opens.

The receiver's rule is the heart of the construction: **never apply a log that contains a record you cannot open.** The program cannot enforce it. A client that breaks it loses the opening of its own balance (Section 5.4).

### 4.6 Withdrawal, identity commitments, modes

`WithdrawPq` moves a public amount `w` out of `available` with a range proof for the remainder. The batched proof context of `solana-zk-sdk` cannot express the identity commitment. A withdrawal with identity remainder needs no proof. If `C` or the transfer remainder is the identity, preparation stops before encapsulation. A retry is a new attempt with a new draw (rule S16, [SPEC.md](SPEC.md#s16-the-identity-point-in-a-range-proof-context), Lemma 3).

The mint has a mode that only moves forward: Active (everything), Grace (no new deposits or transfers; cleaning and withdrawing allowed, including returns), Frozen (nothing). Section 7 explains what the modes are for.

## 5. Security analysis

### 5.1 The part of the view that does not depend on the KEM

**Lemma 1.** Assume A7 and the first part of A5, and let the PRFs under `k_r` and `k_pr` be random functions, which A1 justifies. Take two publicly equivalent schedules. Consider the part of the ledger that consists of all Pedersen commitments and all range proofs made by honest provers. Up to a negligible statistical distance, its distribution is the same under both schedules, even given the openings of the credits sent to adversary accounts.

*Proof sketch.* (a) *Commitments.* Each transfer attempt between honest accounts has its own blinding `r_j = reduce(rho_j ⊕ m_j)`, where `m_j` is the value of the random function at an input that contains `rho_j`. By A7 that input is new, so `m_j` is uniform, and `r_j` is the reduction of a uniform 512-bit value: within statistical distance `2^-259` of uniform modulo ℓ, and independent of the others. Then `C_j = x_j·G + r_j·H` is a (near-)uniform group element independent of `x_j`. Every other commitment on the ledger — balances, pending sums, remainders — is a public affine function of the `C_j`, of public deposit and withdrawal amounts, and of credits whose openings the adversary knows; by conditions 1–3 of Definition 1 the function is the same under both schedules.

(b) *Proofs.* Fix the commitments. By perfect hiding, for either schedule there are blindings that open them to that schedule's amounts, and by condition 4 both sets of openings are valid range witnesses. It remains to see that an honest Fiat–Shamir proof is distributed identically for any two witnesses of one statement. Take a public-coin protocol that is perfect special honest-verifier zero-knowledge. For uniformly random challenges, the whole transcript has a witness-independent distribution; therefore so has each prover message conditioned on any prefix of messages and challenges. The Fiat–Shamir prover samples each message from exactly that conditional distribution, with the challenges fixed by hashing the prefix. The probability of a proof is the product of these conditionals and does not depend on the witness. This holds for every fixed hash function: no random oracle is programmed, and the adversary may be unbounded. The prover's scalars are values of the random function at inputs that contain fresh randomness, so they are uniform, as the honest prover of the protocol needs. ∎

Remarks. The lemma is what stays true whatever happens to the KEM: commitments and proofs alone say nothing about amounts. Up to v0.2.0 it held without A1, because `rho` entered `r` only through the XOR and the prover drew from the system generator; Section 5.7 explains why both had to change. The argument needs challenges for which the simulator is defined; degenerate challenges occur with negligible probability. And it is an argument about the protocol of [[BP]](#ref-bp), not about the deployed code.

### 5.2 IND-HNDL

**Theorem 1.** Model SHA-256 as a random oracle that 𝒜₁ queries classically and 𝒜₂ in superposition, and assume A7. For every IND-HNDL adversary 𝒜 (Definition 2) against PedKEM instantiated as in Section 4.1 there are adversaries ℬ₁ … ℬ₆, each of which runs 𝒜 once, such that

```text
Adv(𝒜) ≤ 2·[ n_w·(Adv_ext(ℬ₁) + 6·Adv_prf(ℬ₂)) + n_k·Adv_prg(ℬ₃) + n_k·q_e·Adv_cca(ℬ₄)
             + q_e·Adv_kdf(ℬ₅) + Adv_dl(ℬ₆) + ε_stat
             + (q_1 + q_c)·(q_e + q_o)/2^256 + 2·d_2·√(w·(q_e + q_o)/2^256) ]
         + q_p·ε_wi

ε_stat = (n_k·(q_1 + q_t) + 2·q_d)/2^256 + q_t·(ℓ/2^512 + 2/ℓ) + q_t²/2^252 + 260·q_p·ℓ/2^512
         + n_k·q_e·δ + q_e·(q_d + q_e)·γ + (q_e + q_o)²/2^257
```

`n_w` is the number of honest wallets and `n_k` of honest KEM keys. `q_t` counts honest transfers, `q_e` those of them that are encapsulated under an honest key, `q_o` honest owner records and `q_p` honest range proofs, all per attempt; `q_d` counts the adversary's credits to honest accounts and `q_1` its classical random-oracle queries; `q_c` counts the random-oracle queries that the challenger makes in Phase 1, `d_2` is the query depth of 𝒜₂, and `w = max(1, w_2)` for the largest number `w_2` of queries that 𝒜₂ makes in parallel. `Adv_ext` and `Adv_prf` are advantages against the two parts of A1, `Adv_prg` and `Adv_cca` against A2, `Adv_kdf` against A3. `Adv_dl` is the advantage of a classical algorithm in computing `log_G H` (A6); the term is zero if no honest transaction is delayed or fails. `ε_wi` is the statistical distance between honest range proofs for two witnesses of one statement (A5, first part). ℬ₁ … ℬ₅ are classical while they have an oracle and quantum afterwards. None of the assumptions has a random oracle, so each of these reductions answers the random oracle of both phases with one function that it samples at the start: a uniformly random polynomial of degree below `2q` over a large binary field, truncated to 256 bits, where `q` counts all random-oracle queries. By [[ZHA12]](#ref-zha12) (Theorem 3.1), an algorithm with `q` quantum queries cannot tell such a function from a random one, and a classical query is a quantum query with a measured input. So 𝒜 runs once, with consistent answers in both phases.

*Proof sketch.* A sequence of games, starting from the real game with adversarial scheduling.

- **G1.** Publish the honest public keys together at setup. Count the mandatory digest query for each published key in `q_1` and count the corresponding challenger work in `q_c`. Count each honest transfer preparation in `q_t`, even if the key check or an identity test fails. Abort on a distinct key with the digest of an honest key. The comparison covers all supplied keys and the published keys themselves.
- **G2.** Replace `PRK` of every honest wallet by a uniform string and the PRF under it and under each of the five subkeys by random functions (A1). Replace the expanded seed of every honest KEM key by fresh coins (A2, generator).
- **G3.** Replace each fresh mask by a uniform 512-bit value, XOR with `rho`, then reduce. Use independent proof scalars for indices of first proof requests, at most 260 per proof. Reduction costs at most `ℓ/2^512` per scalar. Couple the random tables until the first repeated input: `rho` and `rho_pr` distinguish ordinary requests except for repeats of hidden 512-bit draws, and fresh `r` values distinguish encapsulation requests except for blinding collisions. On a new transfer the identity checks fail with probability at most `2/ℓ` for uniform `r`. These events are charged in `ε_stat`.
- **G4.** When an honest key is created, `q_e` encapsulations under it are sampled in advance, and the `i`-th honest encapsulation under that key uses the `i`-th of them. Honest receivers take the shared secret of an honest ciphertext from a table instead of decapsulating. A table entry differs from the decapsulation with probability δ per pre-sampled pair, `n_k·q_e·δ` in all: δ is averaged over key pairs, and the adversary chooses after seeing the keys under which key each encapsulation is made. The spread γ pays for two built ciphertexts under one key that are equal, and for a credit of the adversary that carries a pre-sampled ciphertext before the honest encapsulation with it is built; the game aborts on both.
- **G5.** For every pre-sampled encapsulation under an honest key, replace `ss` by a uniform value, one at a time. Each step is an IND-CCA game (A2): the reduction embeds the challenge `(ct*, k*)` as the pre-sampled pair and uses `k*` wherever the receiver would use `Decaps(ct*)`. Pre-sampling is what lets it hold `ct*` from the start: a credit of the adversary that carries `ct*` before the honest encapsulation is built has already made the game abort in G4, so the reduction never asks its oracle for `ct*`. It needs the decapsulation oracle to answer `Sync` for credits made by the adversary; these queries are classical and all happen in Phase 1. The factor `n_k` pays for not knowing in advance under which key an encapsulation will be made.
- **G6.** Replace `KDF(ss, ·)` of each such encapsulation by a random function (A3).
- **G7.** A credit of the adversary that carries an honest ciphertext is rejected by the commitment check, except with probability `2^-255` per attempt (Section 5.5).
- **G8.** `enc` is now a one-time pad and is replaced by a uniform string.
- **G9.** Replace each credit anchor `a` by a uniform string, and each owner anchor `A` by the value of a random function at its context and opening. An anchor is a hash of an input that ends in a uniform 256-bit secret, `s_c` or `salt`, and there are `N = q_e + q_o` of them. The secrets are distinct except with probability `N²/2^257`, a term of `ε_stat`. A classical query of Phase 1 ends in one of them with probability `N/2^256`, which gives `(q_1 + q_c)·N/2^256`. For Phase 2, the one-way-to-hiding theorem of [[AHU]](#ref-ahu) (Theorem 3 there), applied to 𝒜₂ alone, gives `2·d_2·√(w·N/2^256)`. Applied once to the whole experiment, whose query depth is `d = q_1 + q_c + d_2`, the same theorem gives `2d·√(w·N/2^256)`, the term of earlier versions of this document. That form is never smaller, since `(q_1 + q_c)·N/2^256 ≤ 2·(q_1 + q_c)·√(w·N/2^256)` for `N ≤ 2^256`: only the quantum depth has to multiply the square root.
- **G10.** Owner records. The mask of `ae` is a random-function output over `(mint, account, incarnation, seq, C_new)`. A sequence number is used again when an attempt was not executed or failed, so two records can share a mask; they do so only if they share the commitment. Then they hold the same opening and are equal, unless the owner holds two openings of one commitment, which gives `log_G H` to a classical algorithm (A6). After this step `ae` and `A` are random-function values at `(context, C_new)`, a public value.

In G10 the adversary's view consists of uniform strings, of random-function values at public points, and of the commitments and honest proofs. Sample the commitment of every transfer attempt between honest accounts uniformly and let the blinding be whatever fits the amount of the world in question: this changes nothing, and the commitments, the control flow of honest clients and of the program, and the outcomes of all executions are then the same in both worlds. The proofs differ only in their witnesses (Lemma 1, part b). Credits to adversary accounts carry the same amounts in both schedules (condition 3), and the adversary's own credits are its own. ∎

What the theorem does not give:

- **A7.** The theorem is for working generators. Section 5.7 drops A7.
- **Forgeries.** The game does not let 𝒜₁ act for an honest account. A version that does would add the unforgeability of Ed25519 for classical adversaries to the hypotheses.
- **Key compromise.** There is no forward secrecy. With historic transactions and authenticated account context, `IKM` opens well-formed incoming credits and owner records. A sender can reconstruct a sent opening from adjacent owner records (Section 6.6).
- **Metadata.** Definition 1 makes the transaction graph, timing, counts and the accept-or-return pattern equal in both worlds. None of it is hidden.
- **Deposits.** A balance that consists of deposits only has blinding zero and is public until the account sends or receives a transfer.

### 5.3 Supply soundness

The program moves commitments between buckets and never creates one, except `d·G` in a deposit and `−w·G` in a withdrawal. So, as group elements,

```text
Σ over accounts (available + pending.agg + sealed.agg + parked.agg + return_overflow.agg) = (D − W)·G
```

where `D` and `W` are the totals deposited and withdrawn. This is an invariant of the code, checked by the state-machine tests ([MEASUREMENTS.md](MEASUREMENTS.md#test-strength)). Soundness is the statement that the same holds for *values*. After a partial Process only the unprocessed prefix contributes to `sealed.agg`, tracked by the cursor. Its original whole-bucket digest and count remain until completion. RequeueReturn subtracts one commitment from overflow and adds exactly that commitment to pending. Parked value has no spend path.

**Theorem 3.** Under A4 (collision resistance), the second part of A5, and the first part of A6, no 𝒜_cl wins the supply-soundness game (Definition 4), except with probability at most `q_a·Adv_se + Adv_cr + Adv_dl`. Here `q_a` is the number of range proofs in the adversary's transactions, `Adv_se` the advantage against the extractability of the range proof, `Adv_cr` the probability of finding a SHA-256 collision and `Adv_dl` that of computing `log_G H`. The adversary may hold the mint authority, and no assumption on signatures is used: every instruction keeps the invariant below, whoever signs it.

*Proof sketch.* By induction over executed instructions we maintain: every commitment in every bucket has an opening, held by an honest owner or produced by the extractor, with a non-negative integer value, and the values sum to `D − W`.

- *Deposit.* `C = d·G`, value `d`, paid from the public balance.
- *Transfer.* The proof context starts with `[P, C]` and bit lengths `[64, 64]`, where the program itself computes `P = available − C`. By A5 the adversary can be made to output openings of `C` and `P` with values `x, p ∈ [0, 2^64)`. `available` has a known opening with value `v`. By binding, `v − x ≡ p (mod ℓ)`; all three are far below ℓ, so `v − x = p ≥ 0`. An honest sender's opening is known by construction.
- *Apply, Process.* Sums of commitments with known openings. For Process, the program checks that the submitted records fold to the stored digest before it moves any of them; by collision resistance they are the logged records. A Return moves the same commitment to another account.
- *Withdraw.* With a proof: as for Transfer, `v − w = p ≥ 0`. Without a proof: Lemma 3.

Values are non-negative and bounded by the number of instructions times `2^64`, far below ℓ, so no sum wraps. Hence no account spends more than its value and `W ≤ D`. ∎

Simulation-extractability, not plain knowledge soundness, is needed because the adversary sees honest proofs and may try to reuse or maul them. What the proof uses is extraction in the presence of honest proofs for true statements. A proof that the adversary copies together with its statement needs no extraction: the honest prover's witness is at hand.

Two consequences. A credit has a value whether or not its ciphertext can be opened; a credit that nobody can open keeps its value in a pending, sealed or parked bucket. And if the public supply of the mint is below `2^64`, every value is below `2^64`, so an owner can always prove the range of its remainder.

**Lemma 3 (S16).** Under A6: (a) if `WithdrawPq` succeeds without a proof, the value of `available` was exactly `w`; (b) the no-proof branch and the client retry rule reveal nothing about hidden amounts.

*Proof sketch.* (a) Write `available = v·G + s·H`. The identity branch satisfies `(v − w)·G + s·H = 0`. Classical binding under A6 gives `v = w` and `s = 0` except for its binding error. (b) Testing `available = w·G` requires only public data. For a fresh uniform transfer blinding and fixed pre-state, each of the two identity checks can exclude at most one scalar. Their union costs at most `2/ℓ`. Repeated attempts in Section 5.7 reuse `C` and recompute the public test for the current remainder. ∎

The rejection of an identity remainder in `TransferPq` is covered by a test since v0.2.0.

### 5.4 Receiver protection and history integrity

**Lemma 4 (history integrity).** Let a client hold records `R₁ … R_n` and a value `g` with `fold(g, R₁ … R_n) = digest` and `n = count`, where `digest` and `count` are those of a bucket. Then `R₁ … R_n` is the sequence the program appended to that bucket and `g` is its genesis, unless a SHA-256 collision was found.

*Proof sketch.* Every link hashes a fixed-width input `tag ‖ digest ‖ C ‖ meta`, so equal outputs with different inputs are collisions. Two sequences of equal length with the same end either agree, start included, or differ in some link, and the last link where they differ gives a collision. The count matters: without it, a suffix of the log folded from an intermediate digest would pass. The genesis binds the account, its incarnation and the bucket number, so records of another bucket cannot be replayed. ∎

The comparison is against an authenticated snapshot of the correct account, incarnation and bucket. For the remaining sealed prefix compare against the cursor. For the overflow stack verify its own domain and count, replaying automatic pushes and signed pops in order. Supplied history alone establishes neither the authenticity nor the freshness of the reference state. Successful on-chain comparison authenticates the corresponding instruction inputs at execution. Withholding data can still prevent progress.

**[implemented]** In v0.3.0 ApplyPendingPq, WithdrawPq and accepting ProcessSealedChunk gained `exp_available` to distinguish transactions with the same sequence but different resulting balances. In v0.3.2 those three also check the owner's signed incarnation. TransferPq already uses `src_inc` and the linked range-proof context. The public sequence-zero record binds the incarnation the program computes at InitAccount. Recovery verifies the record, including the anchor.

**[implemented]** A receiver rebuilds every Transfer record from its transaction alone. `meta` covers the key version the sender used, so a record stays unambiguous if keys rotate (Section 8.3). The transfer instruction carries the incarnation of the source, and the program rejects the transfer unless it equals the incarnation in the source account; the receiver takes it from the instruction and need not read the source account, which may have been closed since. In v0.1.0 the key version was absent from `meta` and the incarnation from the instruction.

**Theorem 4 (receiver protection).** Let the adversary of Definition 5 play against an owner that follows the client rules. Each of the following holds except with negligible probability.

- (a) Under A4 (collision resistance) and the second part of A6, `available` is at every time the sum of commitments of which the owner held an opening when it signed the instruction that added or subtracted them.
- (b) Under the assumptions of Theorem 3 in addition, the value in the resulting opening is the value of `available`.
- (c) Under the second part of A6, the stored owner record is at every time the one that the owner computed for the stored `available`.

*Proof sketch.* An honest owner signs only complete ordered messages with direct program calls and retains each candidate opening before releasing the signature. InitAccount installs the canonical zero opening. (a) TransferPq and WithdrawPq subtract commitments chosen by the owner. ApplyPendingPq checks the signed digest and count. By Lemma 4 the records the owner opened are exactly those added. ProcessSealedChunk adds only individual entries the owner opened and marked accepted. The owner stores candidate openings indexed by the full resulting record and selects the executed one using an authenticated current snapshot. An unavailable snapshot can delay that selection. (b) On the joint success event of (a) and Theorem 3, compare the owner's opening of each credited or debited item with its accounting opening under binding. Signed differences are ordinary integers within the execution bound, so the resulting values agree. (c) Each later owner write checks the signed account context, incarnation, sequence and resulting commitment before storing exactly the signed record. No other instruction changes it. All three parts exclude unauthorized signatures. ∎

Part (a) needs neither discrete logarithms nor the KEM, and it does not depend on what a provider told the owner: the answers only decide what the owner signs. A sender can waste the receiver's time with credits that do not open. It cannot damage the receiver's balance.

The theorem is conditional on the client rule. An owner that applies a log containing a record it did not open breaks its own account, permanently; no instruction repairs this. Wallets must treat the rule as a safety property and test it.

### 5.5 The accept-or-return oracle

A receiver's decision about each credit is public. For a credit made by the adversary, the decision is one bit about `Decaps(dk, ct)`. This is why A2 asks for IND-CCA and not IND-CPA: the proof of Theorem 1 answers these queries with the decapsulation oracle, and we do not know how to do without it.

What the oracle returns for a credit *derived from an honest credit* is "return", except with negligible probability. Let an honest credit have context `ctx` and key `K = pad ‖ s_c`. A credit of the adversary that carries the same `ct` has another context: the context contains `src`, and the adversary cannot be the source of a transfer from an honest account. The receiver derives `K′ = KDF(ss, ctx′)`, independent of `K` (A3), and reads the plaintext through `pad′`, which the adversary does not know. The credit opens only if that plaintext is an opening of `C′`. For any `C′` there are `2^64` openings among `2^320` plaintexts, so an attempt succeeds with probability about `2^-256`, and a rejected attempt rules out only `2^64` values of `pad′`.

So a derived credit is rejected by the commitment check alone. This needs neither the anchor nor the random oracle; the anchor is a second, independent check. That the adversary cannot use the source's own context is the rule that only the owner of `src` can transfer from it. In the game of Definition 2 this is part of the model; in a deployment it rests on A6. The range proof is one more layer, since reusing `C` in a transfer from another account requires an opening of `C`.

**Binding to the key and the ciphertext [implemented].** The context of `K` contains `Hash(ek)` and `Hash(ct)`. Without them, whether one shared secret can be reached through another key or ciphertext is a property of the KEM. The X-Wing draft states that X-Wing binds the shared secret to both (MAL-BIND-K-PK and MAL-BIND-K-CT, notions from [[CDM]](#ref-cdm)), with the reference to a proof still open in the draft, and notes that ML-KEM alone has neither property [[XW-D]](#ref-xwd), [[SCH]](#ref-sch). We did not find a property of Section 3.2 whose proof needs this binding: against an honest receiver key a second ciphertext with the same `ss` would be the sender's own second record of the same payment. But a construction that relied on it would be generic only over KEMs with that binding, which is more than Section 4.1 promises, and v0.1.0 did rely on it. With the two digests in the context, IND-CCA is all that is asked of the KEM.

### 5.6 Hedged encapsulation and FIPS 203

PedKEM does not call `Encaps` with coins from the system generator. It derives them:

```text
coins = PRF(k_es, nonce ‖ mint ‖ src ‖ dst ‖ x ‖ r ‖ Hash(ek_dst) ‖ ek_version)
```

**Why.** A generator that repeats or is predictable at encapsulation time would otherwise expose `ss`, and with it the amount, to a classical observer at once. Deriving the coins from a long-term secret and fresh randomness together is the approach of RFC 8937, whose stated goal is output that stays indistinguishable from random if the generator is broken, as long as the private key is unknown [[RFC8937]](#ref-rfc8937). For public-key encryption the idea of hashing the encryption inputs into the coins is studied as hedged encryption [[BBN+]](#ref-bbn), [[BPS]](#ref-bps).

**What it costs in the proof.** Under A7, G3 charges the probability of coincident inputs across distinct instances. Until then the coins are independent random-function outputs. Section 5.7 handles repeated supplied draws.

**Where it departs from the standards.**

- FIPS 203 says of its derandomized internal interfaces that they "should not be made available to applications other than for testing purposes", and requires encapsulation randomness from an approved random bit generator [[FIPS203]](#ref-fips203). PedKEM's coins are a PRF output, not the output of such a generator. A module validated to FIPS 203 may not offer the interface at all.
- The X-Wing draft presents `EncapsulateDerand` as a testing aid that an implementation MAY provide [[XW-D]](#ref-xwd).
- [[BPS]](#ref-bps) observe that libraries often do not expose per-encryption randomness, so implementers assemble low-level pieces themselves. That is the situation here: the prototype uses the `hazmat` interfaces of the `x-wing` and `ml-kem` crates, neither of which has an independent audit.

This is a deliberate trade: robustness to generator failure, against conformance to the letter of FIPS 203. A deployment that needs conformance can call randomized `Encaps`; it then loses property P2. We recommend keeping the hedge.

**Binding the coins to the key [implemented].** The coin derivation covers `Hash(ek)` and `ek_version`. Distinct registration pairs select distinct inputs. This avoids deterministic coin reuse caused solely by a change of registration. The argument relies on the digest check and allows ordinary random output collisions. v0.1.0 omitted these registration fields.

### 5.7 Randomness failure

Drop A7 only on selected honest transaction attempts. Add a Phase 1 oracle `BadRand` with the interface of `Act` plus the entire transfer draw `θ = (rho*, nonce*, rho_pr*)` or a withdrawal proof draw `rho_pr*`. Identity withdrawals ignore the draw. The oracle makes one attempt, including any checks and derivations before a failure. A retry counts separately. Wallet initialization still uses independent uniform `IKM`.

A transfer from one wallet is indexed by the credit key `(mint, src, out_counter, dst, x, θ)`. Two schedules must meet Definition 1 and preserve amount equality between every pair of `BadRand` transfers of one account with the same `out_counter`, receiver and entire `θ`. They therefore induce the same partition into credit keys. The receiver has a fixed authenticated encapsulation key and version for credit equality. If registration changes, distinguish the encapsulations by registered key and version.

The client computes `r = reduce64(rho XOR PRF(k_r, "pedx1/r", mint ‖ src ‖ u64(out_counter) ‖ dst ‖ u64(x) ‖ nonce ‖ rho ‖ rho_pr, 64))`. The 256 bytes following the tag encode the credit key in a fixed order. The counter increments on successful execution only. The transfer prover uses the same `rho_pr`. Its PRF input after the tag is `context ‖ witness ‖ rho_pr ‖ u32(i)` ([SPEC.md](SPEC.md#range-proof-prover)). The wallet selects the PRF in each case.

**Theorem 2.** Under A1–A4, the first part of A5 and the first part of A6, PedKEM is IND-HNDL secure with `BadRand`: the bound of Theorem 1 holds with `(q_t² + q_p²)/2^514` added to `ε_stat`. The term `Adv_dl` is zero if no honest transaction is delayed or fails and the adversary supplies no `rho_pr*` twice. Attempts of one account that agree in `out_counter`, receiver, amount, `rho*`, `nonce*` and `rho_pr*` produce the same credit, and this equality is visible.

*Proof sketch.* After G2 use tables per wallet. A new credit key gets one uniform masked value before reduction. Reuse it on every repeat, including after an identity failure, and recheck the remainder against current state. Only a new instance incurs the fresh identity bound. A first encapsulation under a given registration gets independent coins, cached with its credit for this instance, except for the blinding collisions charged in G3. Repeated proofs use a separate table indexed by `(wallet, context, witness, rho_pr)`. Under A6 a repeat of `(wallet, context, rho_pr)` cannot use two different valid witnesses except for the same classical binding event as in Theorem 1. Apply A5 on first proof requests only.

For the additional term, use a comparison experiment with private labels for ordinary draws. Generate its outputs independently of the labels until tables would disagree, and test label equality afterwards. For each 512-bit stream the complete path of that experiment selects at most `a·b ≤ q²/4` mixed pairs of ordinary and supplied draws. Each matches with probability `2^-512`. Ordinary pairs are covered by G3. Apply the mixed bound once with `q_t` and once with `q_p`. This accounts for the first possible disagreement even for adaptive schedules. Subsequent games use one record for each distinct encapsulation, and at most one proof sample per proof key. The public partition and all deterministic failure checks coincide in both worlds. ∎

**Direct inputs [implemented].** v0.3.1 replaced three inner digests with the fixed-width PRF inputs of the blinding, encapsulation coins and prover scalars. v0.3.2 also includes `rho_pr` directly in the blinding mask. The full transfer draw now determines the same equality classes in the schedule condition and in the blinding table. No digest comparison is required for this step.

The measured negative variants show the hedges doing work: with a repeated `rho` and no hedge the blindings cancel, and with coins derived from the nonce alone the ciphertext repeats ([MEASUREMENTS.md](MEASUREMENTS.md#h7-and-negative-variants)).

**What v0.2.0 got wrong.** Two things, both changed in v0.3.0.

- *The blinding* **[implemented]**. `rho` entered `r` only through the XOR; the PRF input did not cover it. Take two attempts with the same counter, receiver, amount and nonce, one with `rho` and one with its bitwise complement. The PRF output `m` is the same in both, and `(m ⊕ rho) + (m ⊕ ¬rho) = 2^512 − 1` as integers. So `r₁ + r₂` is a known constant modulo ℓ, and `C₁ + C₂` reveals `2x·G`. An adversary that chose the generator's output learned the amount without a quantum computer, from two attempts that need not even be executed. The theorem of the previous release said that only equal credits were visible; that was wrong for attempts that differed in `rho`. Now `rho` is part of the PRF input.
- *The prover* **[implemented]**. The proof builders of `solana-zk-sdk` take no randomness argument and draw their blinding scalars from the system generator. This was checked in version 7.0.1, which the prototype pins, and in 8.1.0; the transcript and the places where randomness is drawn are the same in both (`range_proof/range.rs`, lines 106, 126, 127 and 131 of 7.0.1 for `a_blinding`, `s_L`, `s_R` and `s_blinding`; the blindings of `T_1` and `T_2` come from `Pedersen::new`, which calls `PedersenOpening::new_rand`). With a failed generator the blindings of `T_1` and `T_2` are known, and the proof then reveals `(z²·v_P + z³·v_C)·G` for the public challenge `z`: any guess of the two amounts can be tested. The client now has its own prover for the same proof format, with scalars derived as above. The verifier is the native program, unchanged. **[proposed]** An interface in the SDK that takes the prover's randomness from the caller would make the port unnecessary (Appendix A.8).

### 5.8 Owner record and mask reuse

The owner checks the opening against `available` and verifies its anchor after reading an authenticated snapshot. A faulty owner that wrote a bad `ae` and lost local state cannot necessarily recover its balance. The program checks the signed context and commitment as described in Section 5.4.

The mask must not repeat for two different openings. The implemented mask is a PRF output over `(mint, account, incarnation, seq, C_new)`. A sequence number can be reused — a failed transaction and its replacement both carry `seq + 1` and both are public — which is why the commitment is part of the input ([MEASUREMENTS.md](MEASUREMENTS.md#h7-and-negative-variants), H7).

The general bound behind this choice:

**Lemma 2 (mask reuse).** Let `p` be prime and `f` a uniformly random polynomial of degree at most `d` over 𝔽_p. Let `t₁ … t_n` be distinct public points and `e_i = m_i + f(t_i)` for arbitrary messages `m_i`. If `n ≤ d + 1`, then `(e₁ … e_n)` is uniform and independent of the messages. If `n = d + 2`, there are public non-zero coefficients `λ_i` with `Σ λ_i·e_i = Σ λ_i·m_i`, so the view reveals a linear function of the messages.

*Proof.* The map from the `d + 1` coefficients of `f` to its values at `d + 1` distinct points is a bijection (Vandermonde), so any `n ≤ d + 1` values are jointly uniform. For `n = d + 2`, the values of a polynomial of degree at most `d` at `d + 2` points satisfy the linear relation given by Lagrange interpolation, whose coefficients are all non-zero. ∎

The bound is tight, and [`pedx-core/tests/lemma2.rs`](pedx-core/tests/lemma2.rs) checks it exhaustively for small fields ([MEASUREMENTS.md](MEASUREMENTS.md#mask-reuse-bound-lemma-2-of-the-design-document)). The implemented formats do not use polynomial masks. The lemma matters for any design in which a mask must be committed in advance by a linear commitment, as in the auditor variant of Section 10.4: such a mask tolerates only as many uses as its dimension. A PRF mask has no such limit, but its correctness cannot be checked by the program.

### 5.9 Relation to switch commitments

The pair `(C, a)` — a Pedersen commitment and a hash of its opening under a secret — has the shape of a switch commitment [[RM]](#ref-rm), and so has `(available, A)`. What can be said about them is in Section 7.3, together with the comparison to [[HRR]](#ref-hrr).

## 6. Liveness and denial of service

Safety (Section 5) does not depend on transaction history or on other users behaving. Progress does. This section says what an honest receiver needs in order to make progress, what an adversary can do about it, and what remains open.

### 6.1 Dependence on history

The account stores a digest. To apply or process a bucket, the owner must present, or have checked, every record in it, and the records exist only in the transactions that created them. The owner finds them through an RPC provider's per-address index.

On devnet, a client of release v0.1.0 recovered and opened 200 of 200 pending credits from each of two providers 61 hours after the first credit, with no input other than the receiver's key and the chain ([MEASUREMENTS.md](MEASUREMENTS.md#h3-recovery-from-rpc-history)). That run had one sender, no Deposit or Return records, no shared slots and no unrelated transactions on the receiver's address. Mainnet history depth was probed by slot only, not through the per-address index that recovery uses. So availability is measured on one cluster for one simple pattern, and is an assumption elsewhere.

### 6.2 Flooding

`max_pending` limits all pending records, including Returns. An adversary can fill the log. Honest senders then get `PendingFull` until the owner applies or seals. Even a zero-valued credit can be junk if its ciphertext does not open.

A receiver can seal and then process in chunks. The [H5 measurements](MEASUREMENTS.md#h5-chunk-capacity-and-cost) cover a particular case with distinct live sources. Mixed accept/exclude chunks have different encodings and a full source takes a different execution path. The result does not guarantee one transaction for every bucket.

`InitAccount` accepts limits from 1 to 256. Sealing requires the previous sealed bucket to be finished. The pending bound does not cap the overflow or parked history. Each has a checked 64-bit count.

### 6.3 The Apply race

`ApplyPendingPq` names the digest and count the owner checked. A credit that lands between the owner's read and its transaction makes Apply fail with `PendingSnapshot`. An adversary can repeat this, paying one transfer per failed Apply.

The owner escapes by sealing. `SealPending` takes no snapshot and cannot be raced, and the sealed bucket is immutable, so chunks cannot be raced either. An owner under attack therefore clears a bucket at the rate of Section 6.2, regardless of what arrives meanwhile. A wallet should switch from Apply to Seal after a failed Apply.

### 6.4 A missing record

In the ordinary profile, a missing record can prevent full reconstruction. An owner who knows a suffix and its starting digest can still process that suffix. To exclude a transfer the owner needs the fields that hash to its `meta`. If those fields are unavailable, the cursor can stall. The existing `available` balance remains spendable. Sealing a pending log frees space for new credits, but the owner must clear the sealed log before sealing again.

A provider may lose or withhold records. We tested the first option below in a separate program. The other two remain proposals.

1. *Retained records.* The [retained profile](RETAINED.md) allocates two banks, each with `max_pending` slots of 105 bytes (`C`, kind, source, source incarnation and `rest`). The full mock account needs `640 + 210 × max_pending` bytes. An authenticated account read suffices to construct a transfer exclusion. The receiver still needs openings for acceptance, a Deposit cannot be excluded and requeuing an overflow Return requires a separate witness.
2. *Alternative: slot hints.* Store the slot of each pending record, or of the first and last. This does not remove the dependence on history; it turns a per-address index query into block fetches by slot, which archives serve more reliably, and it bounds the search under history spam (Section 6.5).
3. *Alternative: sender redundancy.* Require senders to keep the record and hand it to the receiver off chain on request. No protocol change, but the receiver depends on a party that may be the adversary.

### 6.5 History spam

The per-address index returns every transaction that mentions the receiver's account. Anyone can mention any account in a transaction of their own, read-only, at the cost of a fee. A receiver that scans its address must page through this noise before it finds its records. The client filters by program and instruction, and Lemma 4 guarantees it ends with the right records, but the scan is linear in the noise. This was not measured ([MEASUREMENTS.md](MEASUREMENTS.md#h3-recovery-from-rpc-history)).

Mitigation **[proposed]**: the slot hints of Section 6.4, option 2, or an indexer keyed by program and receiver. Neither is implemented.

### 6.6 What a sender must keep

A returned credit arrives in the sender's pending log or return overflow stack as `(C, meta)` only. Its original sender must retain the opening until final acceptance. RequeueReturn requires the predecessor digest, commitment and metadata of the top stack entry. The client reconstructs these from successful execution history. An older entry can be delayed by newer pushes.

The sender cannot derive an outgoing blinding `r` from `IKM` and the public transfer fields alone after erasing `rho` and `rho_pr`. It must retain `(x, r)` or preserve access to the transaction history that gives the opening ([SPEC.md](SPEC.md#client-requirements)). For the latter, recover and verify the adjacent owner records immediately before and after the successful debit in the same account incarnation, starting from `(0, 0)` at initialization. Subtract the openings and check the result against the original credit commitment. Current state alone overwrites the earlier record.

A sender that can do neither must exclude the Return. It is then parked in the sender's account, and the prototype has no instruction that moves a parked credit (Section 8.5). So a sender that loses both its local state and access to its history loses the value of the credits that are returned to it.

Other consequences of returning:

- A transfer is final for the sender only once the receiver has accepted it. Until then the receiver can send it back. Applications that treat a transfer as payment must wait for acceptance, which is visible on chain.
- A receiver cannot create more Returns than it received credits, and a Return cannot be returned again, so returning gives no amplification.
- When the original source is closed or recreated under a different incarnation, the excluded Transfer is parked at the receiver. No Return is created.

### 6.7 Incarnations

An account incarnation is the 64-bit prefix of a hash of its address and InitAccount slot. The slot can repeat for same-slot creations and a truncated hash can collide. The prototype has no close instruction. A system supporting address reuse must enforce a fresh incarnation under each creation, both for return routing and to prevent a signed update from an old lifetime from matching the new one (Section 8.8).

## 7. Migration and Q-day

### 7.1 What breaks

When discrete logarithms in Ristretto255 can be computed, commitments stop binding, range proofs stop being sound and Ed25519 signatures can be forged. Amounts written under PedKEM stay hidden (Theorem 1). Value does not stay safe: anyone can open a balance to any amount.

The only defence is to stop accepting discrete-log evidence *before* that moment, and to have, already on the ledger, evidence of each balance that does not rest on discrete logarithms. PedKEM prepares both and implements the first.

### 7.2 Modes

**[implemented]** The mint mode moves only forward, by the mint authority's signature.

| Mode | Purpose | Allowed |
| --- | --- | --- |
| Active | normal operation | everything |
| Grace | wind-down | apply, seal, process (including returns), requeue, withdraw |
| Frozen | discrete-log evidence no longer accepted | changing the mode only |

Returns stay allowed in Grace because a Return creates no value; without it a receiver could not clean a poisoned pending log during wind-down.

**[proposed]** Policy. The authority enters Grace on published resource estimates or in an emergency, and Frozen before a discrete-log break is believed possible. The instructions that act in Frozen (Section 7.3) are deployed before Grace is declared. Who decides, on what evidence, and whether one authority per mint is the right place for the decision, are governance questions this document does not answer. The alternative to an authority is a cluster-wide switch, such as disabling the ZK ElGamal Proof Program by feature gate, as was done in 2025 for a different reason [[SOL-PM]](#ref-sol-pm); it is coarser but does not depend on each mint's authority acting.

### 7.3 What the anchors give

**[implemented]** Every owner instruction that changes `available` stores `A = Hash(tag ‖ mint ‖ account ‖ incarnation ‖ seq ‖ b ‖ r_b ‖ salt)`. Every credit carries `a = Hash(tag ‖ dst ‖ C ‖ x ‖ r ‖ s_c)`. The ordinary program stores `A` and hashes `a` into the log without checking their preimages on normal writes. The sequence-zero owner record is the exception. InitAccount computes its public anchor using the canonical zero opening and zero salt.

**[proposed]** A migration could use a public opening after freeze. The separate [claim profile](CLAIM.md) checks a disclosed opening against a frozen available balance and its anchor. It permits repeated checks and pays nothing. Such a claim would reveal the amount. A migration would need distinct handling of the remaining sealed prefix, pending, parked and overflow records. A Return binds the original transfer metadata and may lack a usable credit-anchor preimage. This sketch supplies no procedure for those claims or authorization and replay protection. No migration instruction exists in the prototype.

**Theorem 5 (anchor binding) [for the proposed mechanism].** Consider a two-phase adversary. In Phase 1 it is an 𝒜_cl and interacts with the system until the mint is Frozen. In Phase 2 it is quantum and outputs, for some account, a triple `(b′, r′, salt′)` that hashes to the stored anchor `A` and satisfies `available = Com(b′; r′)`. Under A4, A5 and A6 (the latter two for Phase 1 only), `b′` equals the value of `available`, except with negligible probability.

*Proof sketch.* Model `Hash` as a random oracle, queried classically in Phase 1 and in superposition in Phase 2. `A` is fixed at the end of Phase 1. Either a preimage of `A` was queried in Phase 1 or not. If not, Phase 2 must find a preimage of a fixed value; if one was queried and the output differs from it, Phase 2 must find a second preimage. Both are infeasible by A4. Otherwise the output is the Phase 1 preimage `(b₁, r₁, salt₁)` with `available = Com(b₁; r₁)`. The Phase 1 adversary is classical, and by the argument of Theorem 3 it can be made to output the opening of `available` with its value `v`; if `b₁ ≠ v`, the two openings give the discrete logarithm of `H` to a classical algorithm. ∎

The same argument applies to `(C, a)` for a credit.

What the theorem needs, and what it does not give:

- **Frozen must come first.** If the adversary is quantum while the mint is Active or Grace, it can forge range proofs and write anchors for forged balances. The theorem then says nothing. A discrete-log break that stays secret defeats the whole plan; the authors of [[HRR]](#ref-hrr) make the same kind of assumption when they separate a classical and a quantum phase.
- **The anchor must be right.** After initialization the ordinary program records `A` without checking the opening. An owner whose client wrote a wrong anchor cannot claim. This is why SPEC.md asks clients to verify the stored record after each write. The program does check that the record belongs to the stored balance (Theorem 4, part c), so the requirement is on the client's own arithmetic, not on the honesty of its provider.
- **The composition is informal.** The sketch reuses the extractor of Theorem 3 inside a two-phase game; this has not been written out.
- **Authorization.** Revealing a preimage in a transaction lets anyone who sees it first copy it. A claim must be bound to its beneficiary by something that survives the break: a post-quantum signature under a key registered beforehand, or a commit-and-reveal over hashes. Solana's announced plan provides two candidates [[SOL-PQ]](#ref-sol-pq): post-quantum recovery keys registered in advance in a native program, and Ed25519-PoKoS, a zero-knowledge proof of knowledge of the seed behind an Ed25519 key, meant to stay sound after a curve break. Either could authorize a claim. Binding a claim to one of them is future work.

**Relation to switch commitments.** A switch commitment is binding computationally at first and can later be switched to a mode whose binding does not rest on the same assumption [[RM]](#ref-rm). Hrubiian, Redko and Ruffing show that in Liquid and Monero the Pedersen commitment together with the on-chain ciphertext that conveys the amount already is one, with a proof in the quantum random-oracle model [[HRR]](#ref-hrr). In their construction the binding after a break comes from how the commitment randomness is derived from what the ciphertext conveys. PedKEM's `r` is not derived that way: it is hedged randomness that only the sender can reproduce (Section 5.7). So their theorem does not apply to the pair `(C, ct)` here. The explicit anchors take over that role, at 32 bytes each.

**Conjecture 1.** `(C, a)` and `(available, A)` satisfy the switch-binding definition of [[HRR]](#ref-hrr). Theorem 5 is our own, weaker formulation; we have not mapped it onto their definition.

Their work concerns soundness. Confidentiality against HNDL is a separate matter, which is what the KEM is for.

### 7.4 What a user must keep

For the proposed claims an honest owner needs:

- `IKM`. From it and the account state come `b`, `r_b` (through `ae`) and `salt`.
- For incoming transfers not yet applied: the original transaction and the matching decapsulation material to recover `x`, `r` and `s_c`. For a Return, follow `meta_orig` to the original destination, key and version. A sender also needs the credit anchor salt or the data to reproduce it. A retained opening alone does not authorize migration. The dependence on history of Section 6 applies.
- A way to authorize the claim after Ed25519 is broken (Section 7.3).

### 7.5 What is written off

Credits that nobody can open — junk, and parked credits whose sender is gone — have no claimant. After Frozen they stay in the commitment sums and can never be withdrawn. Because deposits and withdrawals are public, funds remaining at freeze are deposits less withdrawals. Subtract post-freeze payouts once to determine the unsettled amount. It is not known in advance to anyone.

Moving existing Token-2022 confidential balances into PedKEM before Q-day is not designed here. Their history remains exposed to HNDL whatever is done later.

## 8. Integration into Token-2022

This section is **[proposed]**, except for the parts marked **[implemented]**. The ordinary program uses mock accounts and leaves key distribution to the caller. The [bridge profile](BRIDGE.md) locks and releases Token-2022 tokens through a separate program. A native extension remains a proposal. Each open item gives a recommendation and an alternative.

### 8.1 Where the encapsulation key lives

The account stores `Hash(ek)` and `ek_version`. A sender needs the 1,216-byte `ek` itself.

- *Recommendation.* A wallet-level registry account, one per owner, holding `ek` and `ek_version`, modelled on the ElGamal registry program that Token-2022 uses for the same purpose today [[SOL-CT]](#ref-sol-ct). Senders read it and check it against the hash in the token account.
- *Alternative.* Store `ek` in every token account. No second lookup, but every account pays rent for the key.
- In both cases the key is not authenticated beyond the owner's signature at registration. A sender that is given a wrong key by its RPC provider is protected by the hash check only if it reads the token account from an honest source; a wrong key makes the credit unopenable, and it is returned.

### 8.2 Where IKM comes from

- *Wallet profile.* Generate an independent 64-byte wallet secret with `RootKeys::sample_ikm`, back it up securely and pass it to `RootKeys::derive` for both creation and recovery. The API checks the length. It cannot check how the secret was generated.
- *Assumption.* A1 models that draw as uniform and independent of signing keys and other wallet secrets. The fixed public salt in Extract needs the separate pseudorandomness assumption in A1. `BadRand` applies only after setup.
- *Other wallets.* The earlier profile specified a min-entropy threshold. That condition alone does not imply the distribution assumed by A1. A signature-based wallet interface [[SOL-CT]](#ref-sol-ct), [[SOL-KD]](#ref-sol-kd) would need a separate argument for its particular source and signing behavior.
- *Fixtures.* Fixed inputs in tests and reproducible experiments are outside the wallet profile.
- *Consequence.* Accounts sharing an `IKM` and `ek_version` use the same KEM key pair across mints. The public owner field already links accounts of the same owner.

### 8.3 Key rotation

Not implemented: `ek_version` is fixed at `InitAccount`.

- *Recommendation.* An owner instruction that replaces `Hash(ek)` and increments `ek_version`. `TransferPq` already carries the version the sender used and fails if it is stale. Each record binds the version it was encrypted under **[implemented]** (Section 5.4), so old records stay openable after a rotation.
- *What rotation gives.* All versions derive from one `IKM`, so rotation gives no protection if `IKM` leaks. It helps when only a decapsulation key leaked, for example from a receiving device that holds no `IKM`, and it is the path to another KEM.
- *Alternative.* No rotation; a compromised owner moves funds to a new account under a new wallet.

### 8.4 Recoverability of r

The secret `IKM` alone cannot reproduce the transfer draw after erasure (Section 6.6).

- *Recommendation.* Keep each opening until its credit is resolved. Recovery from history requires authenticated access to both adjacent owner records.
- *Trade-off.* A derivation from public fields and `IKM` would give different repeat behavior and would require a separate security argument.

### 8.5 Parked credits

The prototype parks and never unparks.

- *Recommendation.* One owner instruction, shaped like `ProcessSealedChunk` over the parked log, with two outcomes per record: *accept* (the owner can now open it — the case of a sender that recovered its state), or *return to the account now at `src`*, allowed only with that account owner's signature, since it must be able to open what it receives. What remains at Frozen is written off (Section 7.5).
- *Implemented alternative.* No exit. Parked value remains counted, but the prototype has no instruction to spend or recover it.

### 8.6 Bounds on max_pending

**[implemented]** `InitAccount` accepts `1 ≤ max_pending ≤ 256` and rejects any other value (`MaxPendingRange`). v0.1.0 accepted any value.

- *The upper end.* It bounds what a receiver must fetch and the cost of the record banks (Section 6.4). 256 is the prototype's choice; it is the value of the devnet receiver in the measurements ([devnet/PROTOCOL.md](devnet/PROTOCOL.md#setup-once)). An integration should set it with wallet developers.
- *Default* **[proposed]**. The [H5 measurements](MEASUREMENTS.md#h5-chunk-capacity-and-cost) give a reference for sizing a bucket of transfers from distinct live sources. A wallet must allow multiple transactions for other record mixes.
- *Alternative.* Owner-chosen without a program bound, as with the existing pending-credit counter of Token-2022 [[SOL-CT]](#ref-sol-ct).

### 8.7 Transfers to oneself

**[implemented]** `TransferPq` rejects `src = dst` (`SelfTransfer`). In v0.1.0 a self-transfer was possible as a side effect, not a feature.

- *Why forbid.* A self-transfer achieves nothing that is not public anyway: the account's total is unchanged and the operation is visible. It added paths that are easy to get wrong — one account borrowed as source and receiver, a self-transfer that is excluded and returned into the same account — for no use case.
- *What remains.* The branch of `ProcessSealedChunk` that returns an excluded transfer into the processing account's own pending log is still in the program. No record can reach it, because no Transfer record names its own receiver as source. Removing it is a separate change.
- *The alternative was to allow, and test.* We saw no attack. The conservation invariant of Section 5.3 does not distinguish equal from different accounts; the key context contains `src` and `dst` and is as unique as for any other pair; an excluded self-transfer became a Return in the account's own pending log and, if excluded again, was parked.

### 8.8 Incarnation

**[implemented]** The context of `ae`, `salt` and `A` contains the incarnation (Section 6.7). The source of the incarnation is unchanged: the address and the slot of `InitAccount`.

- *Recommendation.* Derive the incarnation from a value that changes with every creation even inside one slot, for example by hashing in a counter kept in the registry account of Section 8.1.
- *Alternative.* Keep the slot and forbid re-initialization in the slot of a close.

### 8.9 Auditor and fees

The ordinary program implements neither. The [policy profile](POLICY.md) tests an optional [auditor envelope](AUDIT.md) and public charges. A sender can supply an unreadable envelope and still complete a payment. Percentage fees reveal the opening. This profile runs separately from the bridge. Token-2022 lets a mint name an auditor key under which every transfer amount is also encrypted, with the validity proof covering that ciphertext [[SOL-CT]](#ref-sol-ct). Without a proof about the ciphertext, an auditor has no such guarantee from a KEM alone, and unlike the receiver the auditor does not gate acceptance. The variant studied for this purpose is in Section 10.4; we make no claim for it here. The fee proofs were measured over bare commitments ([MEASUREMENTS.md](MEASUREMENTS.md#h2-native-proofs-over-bare-pedersen-commitments)); no instruction uses them.

## 9. Costs

All figures here concern the ordinary prototype with mock accounts, as recorded in [MEASUREMENTS.md](MEASUREMENTS.md). They are enforced by the baseline tests unless noted.

| | Measured |
| --- | --- |
| Account state | 528 bytes |
| Transfer: instruction data | 1,333 bytes |
| Transfer: whole v1 transaction with the range proof | 2,685 bytes of 4,096 |
| Transfer: compute | 204,307 CU, of which 200,000 are the native range proof |
| Apply | 1,773 CU |
| Seal | 1,102 CU |
| Process, per accepted record (marginal) | 880.1 CU |
| Process, per returned record (marginal) | 2,618.1 CU |
| Returns to distinct live sources per Process transaction | 27, with or without Seal |
| Withdraw with proof / full withdrawal without | 115,479 CU / 3,865 CU |
| X-Wing encapsulation + decapsulation, client | 0.514 ms p50 native; 0.829 ms p50 WASM under Node.js (timing, not enforced) |

The cost of the construction, relative to a transfer that carries only a commitment and a range proof, is the 1,120-byte ciphertext and the program's own hashing and point arithmetic, the difference between the two compute figures of the transfer. The range proof dominates compute. Honest receivers reconstruct the log and pay for acceptance. Exclusion requires extra work, and a source receiving a return into overflow has to requeue it.

The Token-2022 figures use the released token program. The mock has different account checks. The client timings are historical, with no browser benchmark.

## 10. Related work and novelty

### 10.1 Confidential payments in the account model

Zether keeps encrypted balances in an account-based smart contract and deals with front-running and replay [[ZETHER]](#ref-zether). PGC builds a confidential payment system with auditability on twisted ElGamal [[PGC]](#ref-pgc). Token-2022 confidential transfers likewise encrypt amounts under ElGamal keys [[SOL-CT]](#ref-sol-ct). In all three the amounts are encrypted under discrete-log assumptions, so all three are exposed to HNDL. Token-2022 already has the pending/available split and an apply step; PedKEM reuses that structure and changes what is stored and what is proved.

The PriDeFUL CT variant of PriDe CT builds on Anonymous Zether and adds forward secrecy: it protects past amounts against a later compromise of a receiver's key by evolving ElGamal keys with updatable public-key encryption under the decisional Diffie–Hellman assumption, and it keeps a zero-knowledge proof that each ciphertext is well formed [[PRIDE]](#ref-pride). Its confidentiality still rests on discrete-log-type assumptions. PedKEM targets an adversary that later computes discrete logarithms: it has no discrete-log ciphertext and no validity proof, and makes an unopenable credit harmless through the pending log.

### 10.2 Post-quantum confidentiality elsewhere

- **Zcash.** A long-standing proposal makes note encryption hybrid, adding Kyber-768 to the existing Diffie–Hellman encryption [[ZEC-6121]](#ref-zec6121). The Ironwood design derives commitment randomness from the note contents so that a note can be recovered if the curve is broken; its stated concern is supply integrity [[ZEC-QR]](#ref-zec-qr).
- **Monero.** A post-quantum turnstile is proposed for Carrot outputs, with amount openings bound through hash-based derivations and inspired by switch commitments; it uses no post-quantum KEM [[XMR-PQ]](#ref-xmr-pq).
- **Qurrency** is a UTXO-based platform designed against HNDL with an auditing mechanism [[QUR]](#ref-qur).
- **MatRiCT** is a RingCT protocol built entirely on module-lattice assumptions [[MATRICT]](#ref-matrict). Its lattice basis alone does not establish security in the quantum random oracle model.

In a note system, an invalid delivery can leave one output unspendable. Aggregation into a single spendable account can affect the old balance too. [Exonum](https://bitfury.com/content/downloads/building-a-private-currency-service-using-exonum-002.pdf) addresses the latter problem by per-transfer acceptance and timeout. [Fomenko](https://opencryptology.org/2025/1194/versions/20260428T172000Z.pdf) studies verifiable encryption of the amount. PedKEM uses an aggregate log with one Apply or explicit suffix processing. Inaction never triggers a timeout payment.

### 10.3 Switch commitments

See Section 7.3 for [[RM]](#ref-rm) and [[HRR]](#ref-hrr). The authors of [[HRR]](#ref-hrr) note that post-quantum hiding additionally needs a post-quantum KEM in place of ECDH, and call this orthogonal to their results. PedKEM is that part, in an account model.

### 10.4 Alternatives considered

- **A proof that the ciphertext is well formed.** It would restore the Token-2022 model: credits could enter the balance directly, and an auditor would get a guarantee. Proving a lattice encapsulation inside a discrete-log proof system, or verifying a lattice proof on chain, did not fit the transaction and compute limits by our estimates. We did not measure this and make no quantitative claim.
- **Lock and claim.** The sender locks, the receiver claims after checking. It protects the receiver equally, but costs a second transaction and state for every transfer, including the honest ones. Exclusion costs nothing when everyone is honest.
- **Deriving `r` from a seed carried by the ciphertext**, as in [[HRR]](#ref-hrr). It would make the ciphertext itself the switch commitment and save the anchor. It would also make the hiding of every commitment depend on the KEM, which gives up Lemma 1, and it removes the hedge of Section 5.7.
- **Variant (B): pre-committed masks for an auditor.** To give an auditor a checkable ciphertext without a KEM proof, the program can check `C + M = e_x·G + e_r·H` against a mask commitment `M` that the auditor approved in advance. After a discrete-log break the adversary knows the logarithm of every published point, so a linearly committed mask can be used only as often as Lemma 2 allows: once per index for a constant mask, `d + 1` times for degree `d`. The design therefore needs on-chain reservation of mask indices and an auditor that is online to approve chains. It is not implemented and not claimed. Its place is here because Lemma 2 and its test remain in the repository.
- **Records on chain.** Section 6.4 describes the bounded retained profile. Account size grows with the configured capacity. Missing openings and overflow witnesses can still block progress.

### 10.5 Scope of the contribution

The proposed combination is a fixed-size account extension with authenticated suffixes, selective returns to live sources, and a confidentiality model that exposes receiver decisions. Receiver protection requires the signing and retention rules in addition to the cryptographic assumptions. The prototype measures this combination on Solana mock accounts.

## 11. Limitations and open problems

**Limitations of the construction.**

1. No post-quantum soundness. Section 7 is a plan, not a mechanism.
2. Confidentiality of amounts only. Addresses, graph, timing, deposit and withdrawal amounts and the accept-or-return pattern are public.
3. No forward secrecy. Disclosure of `IKM` exposes historical well-formed incoming credits and owner records available to the observer.
4. Safety of a receiver depends on its client never applying an unopened record. The program cannot enforce it.
5. Progress depends on transaction history (Section 6).
6. No auditor or fees in the ordinary profile. No key rotation or exit from parked.
7. Deposit-only balances are public.

**Limitations of the argument.**

1. This document gives proof sketches. Full proofs of Theorems 1 to 4 are written up but not yet public, and nothing is peer reviewed or mechanized.
2. A5 is assumed for the deployed proof program, whose transcript we did not compare with the analysed protocol. Its second part is proved in the literature for a range proof with one commitment, not for the aggregate used here.
3. The hedged prover is our own port of the SDK prover. It is tested against the native verifier and has no independent audit. The chain of origin is dalek-cryptography `bulletproofs` (MIT) → `solana-zk-sdk` (Apache-2.0) → this port; `NOTICE` points to both licence texts: Apache-2.0 in `LICENSE`, MIT in `LICENSES/MIT-bulletproofs.txt`.
4. Theorem 5 concerns a proposed migration. The read-only claim check covers only an available opening. Composition with Theorem 3 remains informal.
5. The model has no key exposure, no adaptive corruption and no adversary that is quantum during operation.
6. The `x-wing` and `ml-kem` crates are unaudited and are used through `hazmat` interfaces.

**Open problems.**

1. Progress when a required opening or overflow witness is missing (Section 6.4).
2. Post-quantum authorization of claims after a freeze, and a private claim (Section 7.3).
3. An auditor guarantee without a ciphertext-validity proof and without an online auditor (Section 10.4).
4. A proof of Conjecture 1.
5. Whether IND-CCA is necessary, or the anchor check already makes the validity oracle simulatable for a weaker KEM (Section 5.5).
6. An interface in `solana-zk-sdk` that takes the prover's randomness from the caller, so that the port of Section 5.7 is not needed.
7. Migration of existing Token-2022 confidential balances.

## Appendix A. Code changes

This table records changes through the v0.3.2 control. Its status labels refer to that release. Section 6.4 describes the separate record storage experiment added since then. A.17–A.19 are new in v0.3.2, A.15 and A.16 in v0.3.1, A.8, A.13 and A.14 in v0.3.0, the other implemented items date from v0.2.0. "Vectors" means [`pedx-protocol.txt`](pedx-core/vectors/pedx-protocol.txt) and the independent re-derivation in [`scripts/verify-spec.py`](scripts/verify-spec.py); "baselines" means the compute-unit and size files under [`pedx-tests/baselines`](pedx-tests/baselines). The protocol label `pedx1` is the same in every release; the releases are told apart by their git tags ([SPEC.md](SPEC.md#versions)).

| | Status | Change | Why | What it touches |
| --- | --- | --- | --- | --- |
| A.1 | **[implemented]** | The `eseed` derivation covers `ek_hash_dst ‖ u32(ek_version_dst)` | coins are bound to the encapsulation key (Section 5.6) | client only; vectors from `eseed` on (`ct`, `ss`, `K`, `enc`, `a`, metas, digests); no on-chain cost |
| A.2 | **[implemented]** | The `info` of `K` covers `ek_hash_dst ‖ SHA256(ct)` | the construction does not rely on binding properties of the KEM (Section 5.5) | client only; vectors from `K` on; no on-chain cost |
| A.3 | **[implemented]** | `rest_Transfer` covers `ek_version`. `TransferPq` carries `src_inc`, and the program compares it with the source account (`SourceIncarnation`) | a receiver rebuilds `meta` from the transaction alone; prerequisite for key rotation (Sections 5.4, 8.3) | program and client; `TransferPq` data grew by the 8 bytes of `src_inc`; metas and digests in the vectors; transfer baselines |
| A.4 | **[implemented]** | `TransferPq` rejects `src = dst` (`SelfTransfer`) | Section 8.7 | program; one error code |
| A.5 | **[implemented]** | Tests for `IdentityRemainder`, `InvalidTransferPoint` and `RecipientMismatch`; the H5 test asserts 27 sources with and without Seal, that 28 do not fit, and that a chunk of 26 excluded records and one accepted record fits | these rejections had no test; the test asserted less than the document states ([MEASUREMENTS.md](MEASUREMENTS.md#h5-chunk-capacity-and-cost)) | tests only |
| A.6 | **[implemented]** | `InitAccount` requires `1 ≤ max_pending ≤ 256` (`MaxPendingRange`); `DepositPq` rejects `d = 0` (`ZeroDeposit`) | Section 8.6; a zero deposit appended an identity-commitment record for no purpose | program; two error codes; baselines of InitAccount and DepositPq |
| A.7 | **[implemented]** | The context of `ae`, `salt` and `A` contains the incarnation | records of two incarnations of one address under one `IKM` shared sequence numbers; harmless for the mask, which also covers the commitment, but the anchor salt repeated (Section 6.7) | client only, since the program stores the record unchecked; owner-record vectors |
| A.7 | **[proposed]** | An incarnation source that changes within a slot | Sections 6.7 and 8.8; the prototype cannot close an account, so the case does not arise in it | program |
| A.8 | **[implemented]** | A hedged range-proof prover in the client: the blinding scalars are PRF outputs under the new subkey `k_pr` over the proof context, the witness and fresh randomness | with a failed generator the SDK prover revealed the amounts through the proof (Section 5.7) | client only; key vectors; proofs verify under the native program as before; no on-chain change |
| A.8 | **[proposed]** | The same as an interface of `solana-zk-sdk` that takes the prover's randomness from the caller | the port maintained with the client becomes unnecessary | upstream |
| A.9 | **[implemented]** | Domain tags on both hashes of `rest_Transfer` (`pedx1/transfer`, `pedx1/transfer-body`). v0.2.0 also tagged the inner hashes of `r` and `eseed` (`pedx1/r-digest`, `pedx1/eseed-digest`); A.15 removes those hashes | uniform domain separation; no attack was known, the inputs had distinct fixed lengths | client, and program for `rest_Transfer`; vectors |
| A.10 | **[superseded by A.17]** | The earlier wallet profile specified a min-entropy requirement on `IKM` (Section 8.2) | A1 needs an explicit source distribution | text only |
| A.11 | **[proposed]** | A record window or slot hints in account state | Sections 6.4 and 6.5 | account layout and size, `TransferPq` and `ProcessSealedChunk`; all baselines |
| A.12 | **[proposed]** | An instruction that processes the parked log | Section 8.5 | program; new instruction and tests |
| A.13 | **[implemented]** | The PRF input of `r` covers `rho` | two attempts that differed only in `rho` had blindings with a known relation, which revealed the amount (Section 5.7) | client only; vectors from `r` on; a test that the blindings for the pair `rho`, `¬rho` do not sum to the constant `(2^512 − 1) mod ℓ`, which is the same as `C₁ + C₂` not revealing `2x·G`; no on-chain cost |
| A.14 | **[implemented]** | ApplyPendingPq, WithdrawPq and every ProcessSealedChunk that accepts a record carry `exp_available`, and the program compares it with the new balance (`AvailableMismatch`). A ProcessSealedChunk that only excludes ends with its entries | the owner record is bound to the stored balance; a sequence number alone does not identify it (Section 5.4) | program and client; 32 more bytes of data in ApplyPendingPq and WithdrawPq, and in ProcessSealedChunk only when it accepts a record; a ProcessSealedChunk that only excludes is 80 bytes shorter than in v0.2.0; one error code; tests of the rejection in the three instructions, of the case of Section 5.4, and of a full withdrawal sent with a proof for another balance; baselines of the three instructions |
| A.15 | **[implemented]** | The PRFs of `r`, `eseed` and the prover's scalars take their inputs directly, as fixed-width fields; the tags `pedx1/r-digest`, `pedx1/eseed-digest` and `pedx1/prover-digest` and the value `d_pr` are removed | with an inner digest, a collision found by the adversary repeated a blinding for two different amounts (Section 5.7) | client only; vectors from `r` and from the prover's scalars on, `d_pr` removed; no on-chain change, the program binary is the same |
| A.16 | **[implemented]** | The client library checks `SHA256(ek_dst) = ek_hash` before it encapsulates, and draws no randomness if the check fails | game G1 of Theorem 1 uses that every honest encapsulation is under the key whose hash the receiver stores (Section 5.2) | client only; a test |
| A.17 | **[implemented]** | Independent 64-byte wallet secret. One 144-byte draw per transfer attempt, with `rho_pr` used by both the blinding PRF and the proof | match A1 and the full supplied inputs of Theorem 2 | client, prover interface, tests and vectors |
| A.18 | **[implemented]** | Signed incarnation in every subsequent owner write, public sequence-zero record at InitAccount and full record check on recovery | context and opening must survive a wallet restore (Section 5.4) | program, client, wire, error 6030, vectors and tests |
| A.19 | **[implemented]** | All pending entries consume capacity. A live source with no room receives excess Returns in an authenticated stack. RequeueReturn moves the top entry into pending | a full source must not block exclusion (Sections 4.5 and 6.2) | 72 extra state bytes, instruction 8, errors 6031–6034, vectors and tests |

A.1–A.3, A.7 and A.9 changed bytes that every client must agree on in v0.2.0. A.13 and A.14 did the same in v0.3.0. A.15 changed only the sender derivation in v0.3.1. A.17 changes it again in v0.3.2, while A.18 and A.19 also change instruction and account formats. Historical devnet data must be interpreted using its recorded tag. `scripts/verify-spec.py` generates all 43 protocol fields independently from [SPEC.md](SPEC.md). The Rust vector test checks them and separately compares a Rust-only proof digest for regression testing.

## References

Every source below was opened while this document was written; the entry says what was read. A source that could not be opened is not cited.

- <a name="ref-ahu"></a>**[AHU]** A. Ambainis, M. Hamburg, D. Unruh. *Quantum security proofs using semi-classical oracles.* CRYPTO 2019. [ePrint 2018/904](https://eprint.iacr.org/2018/904). Paper; Theorem 3.
- <a name="ref-bbn"></a>**[BBN+]** M. Bellare, Z. Brakerski, M. Naor, T. Ristenpart, G. Segev, H. Shacham, S. Yilek. *Hedged public-key encryption: how to protect against bad randomness.* ASIACRYPT 2009. [ePrint 2012/220](https://eprint.iacr.org/2012/220). Abstract page.
- <a name="ref-bp"></a>**[BP]** B. Bünz, J. Bootle, D. Boneh, A. Poelstra, P. Wuille, G. Maxwell. *Bulletproofs: short proofs for confidential transactions and more.* IEEE S&P 2018. [ePrint 2017/1066](https://eprint.iacr.org/2017/1066). Full version; Definition 12, Theorem 3, Sections 4.1 and 4.3.
- <a name="ref-bps"></a>**[BPS]** A. Boldyreva, C. Patton, T. Shrimpton. *Hedging public-key encryption in the real world.* CRYPTO 2017. [ePrint 2017/510](https://eprint.iacr.org/2017/510). Abstract page.
- <a name="ref-bzg26"></a>**[BZG+26]** R. Babbush, A. Zalcman, C. Gidney, M. Broughton, T. Khattar, H. Neven, T. Bergamaschi, J. Drake, D. Boneh. *Securing elliptic curve cryptocurrencies against quantum vulnerabilities: resource estimates and mitigations.* [arXiv:2603.28846](https://arxiv.org/abs/2603.28846), 2026. Abstract.
- <a name="ref-cdm"></a>**[CDM]** C. Cremers, A. Dax, N. Medinger. *Keeping up with the KEMs: stronger security notions for KEMs and automated analysis of KEM-based protocols.* [ePrint 2023/1933](https://eprint.iacr.org/2023/1933). Abstract page.
- <a name="ref-fips203"></a>**[FIPS203]** NIST. *FIPS 203: Module-lattice-based key-encapsulation mechanism standard.* 2024. [PDF](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf). Sections 3.2, 3.3 and 6, Table 1.
- <a name="ref-fkl"></a>**[FKL]** G. Fuchsbauer, E. Kiltz, J. Loss. *The algebraic group model and its applications.* CRYPTO 2018. [ePrint 2017/620](https://eprint.iacr.org/2017/620). Abstract page.
- <a name="ref-goptt"></a>**[GOPTT]** C. Ganesh, C. Orlandi, M. Pancholi, A. Takahashi, D. Tschudi. *Fiat–Shamir Bulletproofs are non-malleable (in the algebraic group model).* EUROCRYPT 2022. [ePrint 2021/1393](https://eprint.iacr.org/2021/1393). Paper; Definition 13, Corollary 2.
- <a name="ref-hrr"></a>**[HRR]** Y. Hrubiian, M. Redko, T. Ruffing. *Switch commitments by coincidence: confidential transactions were quantum-upgradable all along.* [ePrint 2026/2173](https://eprint.iacr.org/2026/2173). Abstract page and paper.
- <a name="ref-k10"></a>**[K10]** H. Krawczyk. *Cryptographic extraction and key derivation: the HKDF scheme.* CRYPTO 2010. [ePrint 2010/264](https://eprint.iacr.org/2010/264). Paper.
- <a name="ref-matrict"></a>**[MATRICT]** M. F. Esgin, R. K. Zhao, R. Steinfeld, J. K. Liu, D. Liu. *MatRiCT: efficient, scalable and post-quantum blockchain confidential transactions protocol.* ACM CCS 2019. [ePrint 2019/1287](https://eprint.iacr.org/2019/1287). Abstract page.
- <a name="ref-pgc"></a>**[PGC]** Y. Chen, X. Ma, C. Tang, M. H. Au. *PGC: pretty good decentralized confidential payment system with auditability.* ESORICS 2020. [ePrint 2019/319](https://eprint.iacr.org/2019/319). Abstract page.
- <a name="ref-pride"></a>**[PRIDE]** Y. Guo, H. Karthikeyan, A. Polychroniadou, C. Huussin. *PriDe CT: towards public consensus, private transactions, and forward secrecy in decentralized payments.* IEEE S&P 2024. [ePrint 2023/1948](https://eprint.iacr.org/2023/1948). Paper.
- <a name="ref-qur"></a>**[QUR]** A. R. Choudhuri, S. Garg, M. Gregoire, K. Lee, M. Lodder, H. Montgomery, G. V. Policharla, J. Zhang. *Qurrency: a quantum-secure, private, and auditable platform for digital assets.* [ePrint 2026/015](https://eprint.iacr.org/2026/015). Abstract page.
- <a name="ref-rfc5869"></a>**[RFC5869]** H. Krawczyk, P. Eronen. *HMAC-based extract-and-expand key derivation function (HKDF).* [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), 2010.
- <a name="ref-rfc8937"></a>**[RFC8937]** C. Cremers, L. Garratt, S. Smyshlyaev, N. Sullivan, C. Wood. *Randomness improvements for security protocols.* [RFC 8937](https://www.rfc-editor.org/rfc/rfc8937), 2020.
- <a name="ref-rfc9496"></a>**[RFC9496]** H. de Valence, J. Grigg, M. Hamburg, I. Lovecruft, G. Tankersley, F. Valsorda. *The ristretto255 and decaf448 groups.* [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496), 2023.
- <a name="ref-rm"></a>**[RM]** T. Ruffing, G. Malavolta. *Switch commitments: a safety switch for confidential transactions.* BITCOIN 2017. [ePrint 2017/237](https://eprint.iacr.org/2017/237). Abstract page.
- <a name="ref-sch"></a>**[SCH]** S. Schmieg. *Unbindable Kemmy Schmidt: ML-KEM is neither MAL-BIND-K-CT nor MAL-BIND-K-PK.* [ePrint 2024/523](https://eprint.iacr.org/2024/523). Abstract page.
- <a name="ref-sol-ct"></a>**[SOL-CT]** Solana documentation. *Confidential balances integration guide.* [solana.com](https://solana.com/docs/tokens/extensions/confidential-transfer/integration-guide.md).
- <a name="ref-sol-kd"></a>**[SOL-KD]** solana-foundation/solana-go, pull request 495. *Standardize key derivation on the wallet with a no-seed API.* [GitHub](https://github.com/solana-foundation/solana-go/pull/495). Open when read; it refers to the upstream change in `solana-program/zk-elgamal-proof`.
- <a name="ref-sol-pm"></a>**[SOL-PM]** Solana Foundation. *Post mortem: ZK ElGamal Proof Program bug, June 2025.* [solana.com](https://solana.com/news/post-mortem-june-25-2025).
- <a name="ref-sol-pq"></a>**[SOL-PQ]** Solana Foundation. *Solana is going post-quantum: lands on mainnet by March 2027.* 3 December 2026. [solana.com](https://solana.com/news/solana-is-going-post-quantum).
- <a name="ref-xmr-pq"></a>**[XMR-PQ]** jeffro256. *Post-quantum turnstile design for Carrot/FCMP++ enotes.* [Gist](https://gist.github.com/jeffro256/146bfd5306ea3a8a2a0ea4d660cd2243). A design note with discussion, not a paper.
- <a name="ref-xw"></a>**[XW]** M. Barbosa, D. Connolly, J. D. Duarte, A. Kaiser, P. Schwabe, K. Varner, B. Westerbaan. *X-Wing: the hybrid KEM you've been looking for.* IACR Communications in Cryptology. [ePrint 2024/039](https://eprint.iacr.org/2024/039). Sections 4.2.2 and 6.2, Figures 2 and 4, Theorem 2.
- <a name="ref-xwd"></a>**[XW-D]** D. Connolly, P. Schwabe, B. E. Westerbaan. Internet-Draft [draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11), 23 September 2026. Sections 5.2, 5.3, 5.4.1 and 6.
- <a name="ref-zha12"></a>**[ZHA12]** M. Zhandry. *Secure identity-based encryption in the quantum random oracle model.* CRYPTO 2012. [IACR archive](https://www.iacr.org/archive/crypto2012/74170753/74170753.pdf). Theorem 3.1 and the remark after it.
- <a name="ref-zec6121"></a>**[ZEC-6121]** zcash/zcash, issue 6121. *Post-quantum privacy for Zcash.* [GitHub](https://github.com/zcash/zcash/issues/6121).
- <a name="ref-zec-qr"></a>**[ZEC-QR]** Zcash Ironwood documentation. *Quantum recoverability.* [zcash.github.io](https://zcash.github.io/ironwood/concepts/quantum-recoverability.html).
- <a name="ref-zether"></a>**[ZETHER]** B. Bünz, S. Agrawal, M. Zamani, D. Boneh. *Zether: towards privacy in a smart contract world.* Financial Cryptography 2020. [ePrint 2019/191](https://eprint.iacr.org/2019/191). Abstract page.
