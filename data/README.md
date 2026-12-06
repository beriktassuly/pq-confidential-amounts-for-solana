# Raw run outputs

Outputs of the GitHub Actions runs behind [MEASUREMENTS.md](../MEASUREMENTS.md), copied unchanged from the run artifacts. All runs used release v0.1.0. They hold public devnet and mainnet data only: signatures, slots, timings and counts. No keys.

| Path | Contents | Produced by |
| --- | --- | --- |
| `devnet/sends/devnet-sends-<run>.json` | one record per credit: signature, provider, outcome, bounds per commitment level, poll statistics. 8 runs, 200 credits | `pedx-devnet series` |
| `devnet/recover-preliminary/1/`, `devnet/recover-preliminary/2/` | preliminary recovery before and after the pacing change; not an H3 verdict | `pedx-devnet recover … --preliminary` |
| `devnet/recover/2026-12-03/` | the run that decides H3, 61 h after the first credit | `pedx-devnet recover` |
| `devnet/recover/2026-12-06/` | repeat at 127 h, not part of the verdict | `pedx-devnet recover` |
| `mainnet/2026-12-01/`, `mainnet/2026-12-03/`, `mainnet/2026-12-06/` | read-only mainnet probes; 3 December is the deciding run | `pedx-devnet mainnet` |
| `bench/xwing-wasm.txt` | X-Wing timing in WASM under Node.js | [`xwing-wasm.yml`](../.github/workflows/xwing-wasm.yml) |

Each recovery and mainnet folder holds one file per provider: `…-public.json` and `…-helius.json`.

Recompute H4 from the send logs:

```bash
cargo +1.97.1 run --locked --release --manifest-path devnet/client/Cargo.toml -- h4 h4.json data/devnet/sends/*.json
```

Recomputing H3 needs the receiver's secret key, which is not published. Without it, anyone can still fetch the receiver's 200 transactions from devnet and check that they fold to the digest in the receiver's account; opening the credits is the part that needs the key. The receiver address is in [`devnet/deployment.json`](../devnet/deployment.json).
