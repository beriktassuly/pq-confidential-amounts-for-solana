# Public charges and an optional audit envelope

Use `--features policy` on its own for the program. The host API is in
`pedx_core::policy`. The mint and public token balance are the 33- and
600-byte mock records in SPEC.md. The independent bridge experiment has
its own entry and exit rules. The policy program never charges a live
Token-2022 mint.

## Authority, layout and signed inputs

The local fixture provisions one 102-byte writable program-owned account
at [47; 32] for exactly one mint. This trusted genesis has no provisioning
instruction. Its fields are the 32-byte mint address, a 54-byte Terms record,
the u64 revision and the u64 withheld total. Integers are little endian.
Terms store a u16 rate in basis points, a u64 minimum, a u64 maximum, a
32-byte auditor fingerprint and its u32 version. Either both auditor
fields are zero or both are nonzero. The authority and mode come from
the program-owned MintConfig. Only the authority in Active mode may
revise the terms or collect. There is no withdrawal to an arbitrary third
party. Test keys are deterministic disposable fixtures.

| Opcode | Accounts in order | Fields following the opcode |
|---|---|---|
| 0x30 | source, target, owner signer, mint, instructions sysvar, policy | standard 1332-byte Transfer, quote, optionally 40-byte opening, optionally 1176-byte envelope |
| 0x31 | mint, authority signer, policy | expected revision, new Terms |
| 0x32 | mint, authority signer, destination, policy | none |

The quote is SHA-256 over the ASCII bytes of `pedkem29-fee-v1`, mint,
revision and Terms. It excludes the running withheld balance. A successful
configuration changes the revision even if the terms are unchanged.
The program requires the quote for every payment and rejects the bare
Transfer opcode in this profile. It uses the standard instruction path to
check the transfer and its proof, then debits the public balance. A failure
rolls back the entire transaction. The fee is never taken out of the
proved private credit. The auditor envelope does not enter the pending
hash. Reconstruct it from authenticated transaction data. Clients must
authenticate the program, account and current policy including key
version before constructing the signed transaction. See [AUDIT.md](AUDIT.md).

## Amount and privacy

With b = 0 the limits must agree and specify the fixed charge, including
zero. This mode does not transmit the opening in the clear. With
1 ≤ b ≤ 10000 the sender **publishes the amount and blinding**. The
program checks the opening against the transferred commitment using the
same generator as the claim checker. The charge is
`min(maximum, max(minimum, ceil(amount*b/10000)))`, multiplying in u128.
All additions and subtractions on stored balances are checked. A positive
minimum can apply at zero amount. An identity credit still fails the
ordinary transfer check.

Funds accrue immediately when a transfer succeeds. They remain withheld
through Apply, exclusion and a subsequent Return. They do not belong to
the credit or the return and cannot be collected twice. Collection empties
the account into the authority's initialized public balance for that
mint. An empty collection is rejected. An authority that freezes before
collecting can strand charges. There is no promise of refunds.

## Tests and limits

Run the policy test with the control and policy ELF paths established by
`scripts/reproduce-profiles.sh`. It reuses a single transfer and proof for
the main comparison. From 200 available and nine public units, paying
81 at 250 basis points with limits 2 and 7 charges 3. After acceptance
119 + 81 + 6 + 3 = 209. Exclusion and sender Apply give
200 + 0 + 6 + 3 = 209. In a separate run 81 and 1 are credited before
acceptance and the two charges accumulate to 5. The treasury overflow
and initial withheld overflow fixtures explicitly install artificial
boundary states. They do not represent a reachable 209-unit history.
All other changes to those balances are signed SBF operations.

Changing the audit tag before signing still permits receiver acceptance,
as the program only checks the presence and length of the configured
envelope. The auditor's own check fails. The signed data include both
the envelope and the policy quote. The envelope authentication covers
the original Transfer context, not the fee fields. A guarantee against
a dishonest sender, a confidential proportional charge and extensions
of the base proofs to this profile are open.
