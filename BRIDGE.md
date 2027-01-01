# Token-2022 escrow experiment

The `bridge` feature enables an external PedKEM program that calls the unmodified Token-2022 program on entry and exit. The public token accounts remain standard Token-2022 accounts. PedKEM balances live in separate program-owned 600-byte accounts, called sidecars below. The experiment adds no SPL instruction or Token-2022 extension. It does not invoke the native confidential transfer extension.

## Trust boundary

The executable test uses LiteSVM, Token-2022 [program@v11.1.0](https://github.com/solana-program/token-2022/tree/8867f751c0f69367ba03af4f85510b5611989491), its release ELF, `spl-token-2022-interface` 3.1.0 from the workspace lockfile, and `solana-cpi` 3.1.0. The interface crate in the upstream source tree declares 3.1.2. The test checks the specific instructions used by the locked client and program against the release ELF. General ABI equivalence between the two interface versions is outside its scope.

This is a single-mint local installation with trusted genesis. It assumes a fresh program, no pre-existing funded mock accounts, an authentic token program, and two preloaded PedKEM-owned records.

* The 33-byte `MintConfig` at `[11; 32]` contains the initial mode and mode authority. This address identifies the PedKEM domain in existing proofs, owner records and channel derivations. It is distinct from the public token mint.
* The 64-byte registry at `[12; 32]` contains the public mint and vault token account addresses in that order. No bridge instruction writes it. Trusted setup pins these exact records to this installation, with an empty vault and an empty side ledger. There is no general registry service, rotation protocol or upgrade safety proof.

The test creates the actual mint, vault, user token accounts and sidecars through signed system allocations and program instructions. It checks that Token-2022 owns the public accounts, the public mint matches the registry, the vault is distinct from the user account, and the vault has the expected program-derived authority, no delegate and no close authority. Its signing seeds are the raw ASCII string `pedx1/vault`, the configuration address, public mint address, vault address and canonical bump. The PDA signs only outbound transfers through `invoke_signed`.

The token administrator controls issuance and freezing in the tested setup. These powers do not confer the vault's transfer or approval authority. Freezing the vault can prevent exit, as the negative tests demonstrate. The mode authority separately controls the monotone PedKEM mode transition. The harness uses the same administrator for the two roles. It assumes trustworthy program deployment and correct setup. No public RPC, key management service, deployment or transaction on a real network is involved.

## Instructions

All opcodes are one byte and all numeric fields are unsigned little-endian. Account lists use the order shown. Fields in the 600-byte sidecar follow the ordinary wire layout.

| Opcode | Body | Operation |
| --- | --- | --- |
| `0x40` | `Init`, 44 bytes | Initialize a fresh sidecar or reopen a logically closed one |
| `0x41` | `incarnation[8] amount[8]` | Lock public tokens and increase `public_balance` |
| `0x42` | `incarnation[8] amount[8]` | Reduce `public_balance` and release tokens |
| `0x43` | `incarnation[8]` | Close an empty sidecar logically |

For initialize and close, pass the writable sidecar, owner signer and configuration. Initialization also requires the sidecar signature, a nonzero receiver-key hash and nonzero version. This binds the selected owner to the new address. It does not prove possession of the receiver key. The original registration check runs on the client before encryption. Mock initialization, retained-bank setup and devnet bootstrap opcodes are disabled in this profile.

For lock and release, pass the writable sidecar, authority signer, configuration, registry, public mint, writable vault, writable user token account, PDA and executable Token-2022 program. The selected user token account must belong to the sidecar owner. Any eligible account of that owner for the registered mint can be used. A change to the token account's owner does not transfer the sidecar. Native allowance checks permit an authorized delegate to lock for that owner. A delegate receives no right to update the sidecar's private balance or release tokens. A release requires the sidecar owner. Multisignature account lists are unsupported.

Both operations use Token-2022 `TransferChecked` and check both post-transfer amount deltas. They are atomic with their public balance updates. The source amount and destination credit must both equal the requested amount. The tests exercise native refusal, an insufficient allowance and a later failing instruction that rolls back a completed inner transfer. The bridge accepts initialized, non-native token accounts with no extensions or only `ImmutableOwner`, and mints without extensions. The test covers a mint with `TransferFeeConfig` and an account with `CpiGuard` as explicit rejections. Other extension combinations are outside the supported profile. Token-2022 enforces its frozen-account rule. The bridge accepts locks only in Active, releases and logical close in Active or Grace, and no bridge operation in Frozen.

`Deposit` consumes escrow-backed `public_balance`. The ordinary `Apply`, `Transfer`, `Seal`, `Process` and `Withdraw` instructions operate on the same sidecar. `Withdraw` credits `public_balance` before a separate release. Deposits, withdrawals, lock and release amounts are public. This design does not conceal the funding relationship or the public token endpoints.

## Accounting and lifecycle

The fixture first performs a public Token-2022 transfer of 67 and its reverse. The bridge then locks 200 of 250, applies the full deposit, sends 67 and accepts it, sends another 11 and returns it through a sealed exclusion, applies the return, withdraws 17 with a range proof and releases 17. The two public user accounts finish with 50 and 17, the vault with 183, and the two available balances with 133 and 50. After each transition the test compares token supply to the sum of native accounts including the vault. It also checks the vault amount against the commitment sum over sidecar public balances, available, pending, residual sealed, parked and overflow.

These equality checks concern the tested closed system. Standard token accounts can receive unsolicited public transfers. The bridge does not assign an unsolicited vault deposit to a sidecar or implement surplus recovery. No general solvency or liveness theorem is claimed.

Native empty accounts can be closed and recreated. A sidecar closes only with zero public balance, identity available point and empty queues. A zero amount with nonzero blinding does not meet the identity condition. Logical close retains the allocation, owner, mint and last incarnation. It does not refund rent. Reopening uses the original slot-based incarnation derivation, rejects the same incarnation, clears prior owner state and establishes the new receiver-key registration. Tests reject same-slot reopening, a stale signed-operation payload and use of a previous key version. The original incarnation assumptions still apply.

## Reproduction

Use the pinned host and SBF toolchains. Supply the ordinary control ELF built from `930db44291076fa101bb5c58f0f22965ada67e2d` at `target/bridge-control/pedx_program.so`. Its SHA-256 is `31601c2ebc7b5080467d592d37ba2706b0fe3cc8ec3a0618c112f93ded073539`. Place the [Token-2022 v11.1.0 release](https://github.com/solana-program/token-2022/releases/tag/program%40v11.1.0) ELF in `target/token-2022-baseline/spl_token_2022-11.1.0.so`. The test checks its SHA-256 against `3dde54d202caa2d10514fd58a154df5f26f07643f9f5fd0402ff08084f0cb954`.

```bash
CARGO_TARGET_DIR="$PWD/target/build-bridge" cargo +1.97.1 build-sbf \
  --manifest-path pedx-program/Cargo.toml --arch v3 --tools-version v1.57 \
  --sbf-out-dir "$PWD/target/bridge" --features bridge -- --locked
CARGO_TARGET_DIR="$PWD/target/host-bridge" cargo +1.97.1 test --locked \
  -p pedx-tests --test bridge -- --ignored --nocapture --test-threads=1
```

Expect five passed tests. Each `S5` row records the label, CU, sum of instruction data lengths including proofs, full signed v1 bytes, signatures, outer instruction count, observed Token-2022 CPI count and custom status code. Zero denotes success in this output. `S5_INNER` reports CU logged by Token-2022 within a successful CPI. It is already included in the transaction cost. The `mock/` rows reuse the same funded prestates and instruction contents in a second VM with the ordinary control ELF. Blockhashes and signatures may differ. The fixture checks both sidecar records byte-for-byte after every paired operation. A direct public transfer is a separate reference for different functionality.
