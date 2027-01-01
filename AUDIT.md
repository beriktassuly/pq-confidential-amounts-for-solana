# Optional auditor view

This research profile adds a second, independently randomized view of a credit opening. It is separate from the base receiver's envelope. The auditor learns the amount and blinding. A user enabling this profile must authorize that disclosure. The privacy statements for the base profile do not cover the additional view, the auditor or any public fee disclosure.

## Integration contract

- Use the client API in `pedx_core::audit` with an authenticated, current policy. The caller checks the program, mint, policy account, revision, enabled status and auditor key registration. Use an independent auditor wallet and retain the private key for each historical version needed for inspection. A key hash by itself says nothing about the identity of the auditor.
- When the policy disables auditing, omit the envelope and skip both calls. With auditing enabled, create the ordinary transfer and call `audit::seal(&context, &auditor_key, &credit.opening)`. Supply the base `wire::Transfer` exactly as sent. Append the resulting 1,176 bytes in the signed policy instruction. A different registration digest, malformed key or inconsistent opening returns a local error before any new draw. An OS error returns `AuditError::Entropy` and no envelope. Stop that attempt. No fallback path disables auditing.
- The auditor authenticates the successful signed transaction, the actual account addresses, the historical policy and its effective revision. Call `audit::open(&context, &auditor, &envelope)` using those values. A key mismatch, failed tag, noncanonical opening or inconsistent commitment is an error. A successful local check returns the opening of the signed credit commitment. Inspect subsequent acceptance or exclusion separately in authenticated history. A sent credit can still be returned.
- The extension commits to neither the policy quote nor fee fields in its own tag. The enclosing signed instruction and program handle those fields separately. Inspect the effective fee rules and verify accounting independently. A fee profile that discloses the opening publicly does so even with auditing disabled.

The program checks policy and size. It has no auditor secret and treats the envelope as opaque. A malicious sender can submit unusable bytes of the right length. A local authentication failure leaves the ledger outcome unchanged. Even valid envelopes can be made by anyone with the relevant opening and public key. Authenticating the sender and detecting replay require the enclosing transaction and ledger checks. A readable view alone does not establish that the recipient can decrypt its separate channel. No guaranteed delivery, third-party verifiability or security theorem for the combined construction is claimed.

## Encoding

All fields have fixed sizes. `tag(s)` prepends one byte giving the ASCII length. The context digest covers the entire 1,332-byte base transfer including the sender's owner record. The selector and policy suffix are outside that structure.

```text
(ct[1120], ss[32]) = X-Wing encapsulation to the auditor
h[32] = SHA256(tag("pedx1/audit/context") || mint[32] || src[32] || dst[32]
               || wire_transfer[1332] || auditor_key_sha256[32]
               || LE32(auditor_version) || ct)
pad[40] || key[64] = HKDF-SHA512(salt=tag("pedx1/audit/keys"), IKM=ss, info=h, L=104)
enc[40] = (LE64(amount) || canonical_scalar[32]) XOR pad
mac[16] = HMAC-SHA256(key, tag("pedx1/audit/tag") || h || enc)[0:16]
envelope[1176] = ct || enc || mac
```

Encapsulation requests a fresh independent 64-byte OS draw through the [randomized X-Wing interface](RANDOMIZED.md). Use this even if the base channel uses the default client. The key derivation and tag use [RFC 5869 §§2.2–2.3](https://www.rfc-editor.org/rfc/rfc5869#section-2.2) and the prefix truncation convention of [RFC 2104 §5](https://www.rfc-editor.org/rfc/rfc2104#section-5). On receipt the client checks the expected tag with a constant-time equality function before decoding. It checks the decoded opening against the signed commitment. These local checks have no effect on the program's acceptance decision.

## Tests and measurements

Run from the workspace root with Python 3.11 or newer and the pinned Rust toolchain.

```sh
python3 scripts/verify-audit.py
cargo +1.97.1 test --release --locked -p pedx-core --lib audit
mkdir -p target
cargo +1.97.1 test --release --locked -p pedx-core --test audit_timing -- --ignored --nocapture --test-threads=1 > target/audit-timing.log
python3 scripts/audit-timing.py target/audit-timing.log
```

The independent Python calculation uses the first public draft-11 X-Wing vector, the PedKEM vector credit, version 3 for the auditor, source incarnation 9 and an all-zero 80-byte owner field for serialization only. It checks the digest of the complete envelope. The Rust test performs X-Wing encapsulation with those test bytes and obtains the same digest. The example never sends that artificial transfer. Separate tests create a real receiver credit and cover the auditor key, opening, all digest inputs and authentication failures.

The timing test alternates enabled/disabled sender order. It records elapsed nanoseconds with `Instant` for 16 warm-up and 128 measured pairs. Each arm uses the same public inputs with fresh OS randomness and includes base credit preparation, the remainder, owner write and transfer assembly. The enabled arm also seals for the auditor. No proof, fee calculation, policy assembly, signature or transaction execution is timed. Both receiver checks occur outside timing. Auditor opening is timed independently with an existing key. Analyze these observations separately from program CU. The summary reports marginal medians, paired differences and ratios. Descriptive 95% intervals use 5,000 bootstrap samples of 64 adjacent opposite-order blocks, Python seed 296 and one-based ranks 125 and 4875. These intervals concern the recorded series only.
