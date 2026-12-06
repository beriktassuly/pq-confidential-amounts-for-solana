# Security

This is a research prototype. It has not been audited and must not hold real funds.

## Reporting

Report vulnerabilities privately through GitHub: **Security → Report a vulnerability** in this repository. Do not open a public issue.

Useful to include: the affected part (construction, program, client cryptography, wire format), a minimal reproduction or argument, and the impact (amount disclosure, theft, loss of funds, denial of service).

In scope: flaws in the construction itself, not only in this code. The security argument is not published yet; the design document is in preparation. Until it is, [SPEC.md](SPEC.md) and its security considerations are the reference, and a break of anything claimed there is the most valuable report.

## Known limitations

The full list is in the [README](README.md#limitations). The ones that matter most for security:

- Accounts are mocked; nothing is integrated into Token-2022.
- Soundness is not post-quantum. After a discrete-log break, commitments stop binding and range proofs stop being sound. Post-quantum migration is not implemented.
- Auditor support, confidential fees and key rotation are not implemented. Variants of the design other than the one in SPEC.md are not implemented either.
- Receivers and senders depend on transaction history, and a receiver's pending log can be filled with credits it cannot open.
- How a sender obtains and authenticates a receiver's encapsulation key is not specified.
- The `x-wing` and `ml-kem` crates have no independent audit, and PedKEM uses their `hazmat` interface for derandomized encapsulation.
- X-Wing timing in WASM was measured under Node.js only, not in a browser.
- The default build contains test-only instructions (the proof probes `0xF0`–`0xF3` and a smoke instruction), and the devnet build adds two bootstrap instructions (`devnet-bootstrap` feature). None of them must ever ship.
