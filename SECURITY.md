# Security

This is a research prototype. It has not been audited and must not hold real funds.

## Reporting

Report vulnerabilities privately through GitHub: **Security → Report a vulnerability** in this repository. Do not open a public issue.

Useful to include: the affected part (construction, program, client cryptography, wire format), a minimal reproduction or argument, and the impact (amount disclosure, theft, loss of funds, denial of service).

In scope: flaws in the construction itself, not only in this code. The security argument is in [DESIGN.md](DESIGN.md), and [SPEC.md](SPEC.md) with its security considerations defines the formats. A break of anything claimed in either is the most valuable report.

## Known limitations

The full list is in the [README](README.md#limitations). The ones that matter most for security:

- The ordinary program uses mock accounts. The [Token-2022 adapter](BRIDGE.md) depends on trusted configuration and uses a separate vault for one mint.
- Soundness is not post-quantum. After a discrete-log break, commitments stop binding and range proofs stop being sound. Post-quantum migration is not implemented.
- The [policy profile](POLICY.md) does not guarantee [audit delivery](AUDIT.md). Percentage fees disclose the opening. No profile implements confidential percentage fees or key rotation.
- The [snapshot checker](CLAIM.md) verifies a public opening. It neither identifies a beneficiary nor enforces one-time redemption.
- A flood of unreadable credits can fill the pending log. [Retained records](RETAINED.md) support exclusion without the original transaction. They cannot recover lost openings or supply overflow witnesses.
- Registered credit preparation compares the proposed destination, version and key digest with a caller-supplied snapshot. The wallet must establish its authenticity and freshness.
- The default client uses the derandomized `hazmat` interface. The [randomized client](RANDOMIZED.md) relies on a fresh, independent encapsulation draw. Neither path carries an audit or certification claim.
- X-Wing timing in WASM was measured under Node.js only, not in a browser.
- The default build contains test-only instructions (the proof probes `0xF0`–`0xF3` and a smoke instruction), and the devnet build adds two bootstrap instructions (`devnet-bootstrap` feature). None of them must ever ship.
