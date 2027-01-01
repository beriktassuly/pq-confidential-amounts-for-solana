# Changelog

## 0.4.0 (2027-01-01)

The ordinary program retains the v0.3.2 credit and account formats.
Wallets with exhaustive matches on `CreditError` need to handle
`RegistrationMismatch` and `EncapsulationEntropy`.

- Check the proposed destination, mint, key version and digest against an authenticated receiver snapshot before requesting randomness. The caller establishes snapshot authenticity and freshness.
- Offer [randomized encapsulation](RANDOMIZED.md) as an explicit alternative. The default client retains its existing schedule.
- Exercise a transfer that the receiver cannot open, selective returns and the payer's separate acceptance.
- Add [two retained record banks](RETAINED.md) for exclusion when transaction history is unavailable. Retention cannot recover an opening or reconstruct the overflow stack.
- Add a [read-only check](CLAIM.md) of a disclosed opening against a frozen available balance. It grants no right to payment.
- Test [Token-2022 escrow](BRIDGE.md) with one configured mint and a separate vault.
- Test [auditor envelopes](AUDIT.md) and [public fees](POLICY.md) in a separate profile. Delivery to the auditor can fail. The percentage fee discloses the opening.

[Replay the local experiments](PROFILES.md) to compare the optional builds with the pinned control. These programs use disposable test fixtures and must never hold real assets.
