# Retained exclusion records in the local SBF experiment

Enable the `retained` feature on `pedx-program` to support an additional account
layout. The client reader is included in the default `pedx-core` client build.
The default program still accepts the 600-byte mock format and opcodes 0–8.
Its source-level compatibility and the hash of its binary are separate checks.
Use the pinned control artifact for historical comparisons. See [SPEC.md](SPEC.md)
for the unchanged cryptographic payloads, log domains and owner writes.

## Allocation and lifetime

Let `n = max_pending`, in the inclusive range 1 through 256. The experiment
uses one program-owned account. A payer funds its entire allocation up front at
the local runtime's rent-exempt minimum. No side account or instruction-time
growth is needed. The account remains allocated at peak size even when both
banks are empty. Clearing slots permits reuse. There is no close, resize or
lamport refund instruction in this prototype.

| Byte offset | Length | Value |
|---|---:|---|
| 0 | 528 | Existing AccountState |
| 528 | 72 | Existing mint, owner and public balance |
| 600 | 5 | ASCII PKR29 |
| 605 | 1 | Pending bank index, 0 or 1 |
| 606 | 2 | n, little endian |
| 608 | 32 | Binding below |
| 640 | 105n | Bank 0 |
| 640 + 105n | 105n | Bank 1 |

The binding is SHA-256 over the concatenation
`tag("pedx1/retained") ‖ mint ‖ account_key ‖ incarnation ‖ u16(n) ‖ u8(pending_bank)`
with the usual one-byte length prefix for the tag. This is a public consistency
check. Authenticity requires a trusted account read under the expected program
owner at the expected address. Use a current single-slot snapshot and pin the
expected mint and incarnation separately. A replay of a previously valid full
snapshot cannot be identified by the binding alone.

The account size is `640 + 210n` bytes, from 850 to 54,400. The increment over a
600-byte wrapped account is `40 + 210n` bytes. An empty account still reserves
at least two slots. Both banks can be full simultaneously. The first value
above the cap, 257, is rejected. Local measurements of account rent, signed
transactions and compute must use the running emulator's parameters.

## Activation and authority

Opcode 9 carries the same 44-byte payload as InitAccount. The three accounts
are the writable new account, owner signer and mint configuration. In LiteSVM
a fixture can preload the existing mock fields. A fresh fully zeroed
System Program CreateAccount allocation requires both the new account and
its owner to sign initialization. The latter path starts with zero public
balance. The program checks the exact allocation, fresh state, zero extension,
owner, mint and Active mode, then initializes the prefix via the existing
Clock-based path. The pending bank starts at 0. Opcode 0 cannot initialize
this layout. A fixed account cannot be initialized with opcode 9. The program
has no fixed-to-extended conversion.

The usual authorization rules apply. In particular an owner signs Deposit,
Apply, Seal, Process and Requeue on their account. The sender signs a Transfer
and its range proof must verify. A Return to a live sender follows an
authenticated exclusion by the recipient. The sender need not sign that
return. Only the program writes banks through the same writable account that
holds the aggregate and cursor. The retained build supports both lengths.
Operate all participants under the same program version. Downgrading a
program with live extended accounts would make those accounts unrecognized.

## Record identity and processing

The record type is exactly `wire::ExcludedEntry`. Its bytes are the compressed
commitment at 0–31, kind at 32, source key at 33–64, little-endian source
incarnation at 65–72 and rest at 73–104. Identity includes the destination
account and incarnation, bucket sequence and zero-based append position.
Distinct positions can legitimately have identical bytes.

| Kind | Source and historical incarnation | Rest |
|---|---|---|
| Deposit | Depositing account | Deposit hash of the amount |
| Transfer | Sender at the signed transfer | Transfer hash over the encrypted body hash and credit anchor |
| Return | Recipient at the exclusion | Original Transfer meta hash |

An append writes one pending slot at the previous count. Seal requires the
previous sealed bank to be empty. It freezes the old pending log and cursor,
resets the pending log and flips the selector. This avoids copying records.
A subsequent incoming credit uses the other bank. Apply verifies the exact
pending snapshot, updates available and zeroes the consumed pending slots.
After a partial Process, the sealed slots retained are the first
`cursor.remaining` entries in append order. The original sealed count and digest
persist until the last chunk. The current aggregate and cursor track the
unprocessed prefix. Consumed positions are zeroed. A successful final chunk
clears sealed and cursor. An empty Seal can instead leave an empty genesis.

The client call `Retained::parse(data, key, mint, incarnation)` checks the
layout, binding, lengths and counters, replays the active pending and sealed
logs including point sums, and requires unused slots to be zero. It checks
the current sealed digest against the cursor. After a partial drain the
original full digest cannot be recomputed from the remaining records.
No off-chain checkpoint or archive is read by this call.

For a suffix of length `m` of a remaining list of length `r`,
`view.prefix(r - m)` starts from the pending-domain genesis over account key,
incarnation and **sealed** bucket sequence. It folds the first `r - m` records
in append order with their commitments and recomputed metadata. Replay costs
linear client work. The 105-byte suffix entries alone cannot supply the
prefix digest. A client can use `view.exclusion_chunk(m)` to encode opcode 5,
prefix, one-byte count, canonical little-endian bit order and suffix entries
in append order. The call returns no instruction for zero, excessive length
or a suffix containing a Deposit. Supply writable source accounts for
excluded Transfers. The same source can be supplied once.

The program still verifies the suffix against the live cursor, checks final
genesis and aggregate and validates any accepting owner trailer. It also
compares excluded entries byte-for-byte and accepted commitment/meta pairs
against stored slots. It need not replay entire banks on every append.
Transaction rollback is provided by the SBF runtime, including any earlier
writes to other accounts in a failing transaction. Re-read the entire current
account after an interruption. A stale prefix or owner snapshot may no longer
match.

An all-excluded chunk carries `34 + ceil(m/8) + 105m` instruction bytes. Mixed
chunks use 64 bytes per accepted entry and add a 120-byte trailer if any
entry is accepted. The wire count permits 1–255, even at capacity 256.
Actual signed transaction size, account metas, compute and runtime limits
can force much smaller chunks. These encoders do not enforce a transport cap.
The local v1 experiment uses its own 4096-byte envelope.

## What remains unavailable

With full history and valid openings, the owner may accept entries as usual.
A present record with an invalid opening, a gap in the archive and complete
archive loss can each leave a Transfer eligible for exclusion. Reordered or
duplicated history must agree with every authenticated position. An owner
still has to act. Exclusion supplies neither plaintext nor the opening,
the encrypted envelope, an owner key or a recovery guarantee. In particular,
an unknown Deposit cannot be excluded. Accepting without a valid opening can
leave the new available balance unusable. An inactive owner can leave the
queues occupied even when metadata is retained. Previous available is
separate until an accepted balance transition.

An omitted or read-only Transfer source aborts processing. A supplied but
ineligible source, including a replaced incarnation, parks the excluded
Transfer. A matching live source receives a Return in pending if space
exists. An invalid header or length on an otherwise matching live source aborts.
An excluded Return is parked. Parked value remains in the supply accounting
and the prototype has no release mechanism.

A full live source uses the existing overflow stack. Banks store only pending
and sealed entries. The stack retains just aggregate, digest and count.
Requeue on an extended account requires opcode 10 and the 145-byte payload
`expected_incarnation ‖ overflow_prefix ‖ ExcludedEntry`. The entry must be
a Return. The program reconstructs its meta, applies the existing stack
proof and moves the record into a free pending slot. The old opcode 8 provides
only a commitment and opaque meta and is restricted to fixed accounts.
Without the overflow witness and prefix, progress through that stack can
still require independent history.

## Local checks

From the artifact root with the pinned toolchains installed, place the
independent fixed control at `target/control/pedx_program.so` and run

```sh
cargo +1.97.1 test --locked -p pedx-core --lib retained::
cargo +1.97.1 test --locked -p pedx-program --features retained
cargo +1.97.1 build-sbf --manifest-path pedx-program/Cargo.toml --arch v3 \
  --tools-version v1.57 --sbf-out-dir "$PWD/target/retained" \
  --features retained -- --locked
cargo +1.97.1 test --locked -p pedx-tests --test retained -- \
  --ignored --test-threads=1 --nocapture
```

The tests run entirely in memory or in local LiteSVM. They do not submit
transactions or require a remote endpoint.
