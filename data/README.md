# Raw run outputs

Outputs of the runs behind [MEASUREMENTS.md](../MEASUREMENTS.md). All runs used release v0.1.0, except those in `devnet-v0.3.1`, which used the v0.3.1 formats (main at `b60d4b1`). The v0.1.0 outputs are copied unchanged from the artifacts of GitHub Actions runs. The files hold public devnet and mainnet data: signatures, slots, timings and counts. The only keys are the root keys of the two devnet receivers, published on purpose so that H3 can be recomputed ([below](#recompute-h3)).

| Path | Contents | Produced by |
| --- | --- | --- |
| `devnet/receiver-ikm.hex` | the devnet receiver's 64-byte root key in hex | devnet setup |
| `devnet/sends/devnet-sends-<run>.json` | one record per credit: signature, provider, outcome, bounds per commitment level, poll statistics. 8 runs, 200 credits | `pedx-devnet series` |
| `devnet/recover-preliminary/1/`, `devnet/recover-preliminary/2/` | preliminary recovery before and after the pacing change; not an H3 verdict | `pedx-devnet recover … --preliminary` |
| `devnet/recover/2026-12-03/` | the run that decides H3, 61 h after the first credit | `pedx-devnet recover` |
| `devnet/recover/2026-12-06/` | repeat at 127 h, not part of the verdict | `pedx-devnet recover` |
| `mainnet/2026-12-01/`, `mainnet/2026-12-03/`, `mainnet/2026-12-06/` | read-only mainnet probes; 3 December is the deciding run | `pedx-devnet mainnet` |
| `bench/xwing-wasm.txt` | X-Wing timing in WASM under Node.js | [`xwing-wasm.yml`](../.github/workflows/xwing-wasm.yml) |
| `devnet-v0.3.1/deployment.json` | v0.3.1 repeat of H3: program id, accounts and setup signatures | `pedx-devnet install` |
| `devnet-v0.3.1/receiver-ikm.hex` | the root key of that run's receiver, 64 bytes in hex | devnet setup |
| `devnet-v0.3.1/sends/devnet-sends-<run>.json` | one record per credit, as above. 92 runs, 200 credits, public RPC only | `pedx-devnet series` |
| `devnet-v0.3.1/measurement.json` | summary of the sending half: commits, builds, first and last credit | written after the sends |
| `devnet-v0.3.1/recovery/recover-public.json` | the run that decides H3 on v0.3.1, 91 h after the first credit | `pedx-devnet recover` |
| `devnet-v0.3.1/recovery/statuses.json` | `getSignatureStatuses` with `searchTransactionHistory` for the 200 credit signatures | read after the recovery |
| `devnet-v0.3.1/recovery/summary.json` | summary of the recovery half: start time, calls by method, comparison of the receiver's history with the send logs | written after the recovery |

Each v0.1.0 recovery and mainnet folder holds one file per provider: `…-public.json` and `…-helius.json`.

Recompute H4 from the send logs:

```bash
cargo +1.97.1 run --locked --release --manifest-path devnet/client/Cargo.toml -- h4 h4.json data/devnet/sends/*.json
```

### Recompute H3

The receiver's root key is in [`devnet/receiver-ikm.hex`](devnet/receiver-ikm.hex). It derives only the receiver's decryption keys. The receiver account is owned by a separate devnet key that stays private, so the published key opens the credits but cannot sign for the account. It was generated for this devnet run and is used nowhere else.

The credits were sent with v0.1.0, and v0.2.0 changed the formats, so build the client from that tag. The commands need `jq` and the Rust toolchain that `bash scripts/check.sh setup` installs. From the repository root:

```bash
git worktree add ../pedkem-v0.1.0 v0.1.0
export PEDX_DEVNET_RECEIVER_IKM="$(cat data/devnet/receiver-ikm.hex)"
cd ../pedkem-v0.1.0
cargo +1.97.1 run --locked --release --manifest-path devnet/client/Cargo.toml -- \
  recover public "$(jq -r .program_id devnet/deployment.json)" "$(jq -r .receiver devnet/deployment.json)" h3-public.json
```

The client reads the receiver's history from the public devnet RPC and runs the checks in [`devnet/PROTOCOL.md`](../devnet/PROTOCOL.md#recovery-h3). It paces public requests at one per second, so a run takes several minutes. Compare `h3-public.json` with `devnet/recover/2026-12-03/recover-public.json`: the verdict, the numbers of credits found and opened, the digest and the aggregate should match. The archived output does not list individual credits; timings and call counts will differ.

This works for as long as devnet keeps the receiver's history and the receiver does not apply its pending credits.

For the repeat on v0.3.1, the receiver's root key is in [`devnet-v0.3.1/receiver-ikm.hex`](devnet-v0.3.1/receiver-ikm.hex), generated for that run and used nowhere else. The key that owned the receiver account was destroyed after the run. The credits use the v0.3.1 formats, so use a separate checkout of v0.3.1. The v0.3.2 account and instruction decoder cannot read those accounts. Run from the repository root:

```bash
git worktree add ../pedkem-v0.3.1 v0.3.1
cd ../pedkem-v0.3.1
export PEDX_DEVNET_RECEIVER_IKM="$(cat data/devnet-v0.3.1/receiver-ikm.hex)"
cargo +1.97.1 run --locked --release --manifest-path devnet/client/Cargo.toml -- \
  recover public "$(jq -r .program_id data/devnet-v0.3.1/deployment.json)" "$(jq -r .receiver data/devnet-v0.3.1/deployment.json)" h3-public.json
```

Compare `h3-public.json` with `devnet-v0.3.1/recovery/recover-public.json` in the same way. The same condition on devnet's history applies.
