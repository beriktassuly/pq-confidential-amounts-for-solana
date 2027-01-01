# Credit recovery and integration tests

These experiments run in LiteSVM. The ordinary program and the four
optional profiles are built from the checkout under test. The reference
program is built separately from v0.3.2. Use disposable fixtures only.

## Replay the measurements

From a full Git clone on x86-64 GNU/Linux, run

```sh
bash scripts/check.sh setup
bash scripts/reproduce-profiles.sh
```

Install Python 3.12 with `cryptography==50.0.1` in a virtual environment
and put it on PATH. The build uses Rust 1.97.1, Agave 4.3.2,
cargo-build-sbf 4.4.0 and platform-tools v1.57. See [the pinned build
inputs](scripts/install-profile-tools.sh) for archive checksums. Use the same Solana tool
paths as `scripts/check.sh`. Also install Bash, curl, tar, basic GNU
utilities and a C/C++ build toolchain. The replay downloads missing
dependencies and the official Token-2022 program if needed. It sends no
transactions or RPC requests to a cluster.

The driver extracts the build inputs for the control from commit
`930db44291076fa101bb5c58f0f22965ada67e2d`. For a shallow checkout or a
source archive, set `PEDKEM_CONTROL` to the absolute path of a separate
v0.3.2 checkout or supply it under `control/`. The driver compares the
control binary to its published SHA-256. The ordinary binary must match
it byte for byte. The four optional profiles have separate checksums.
For offline use, prepare all dependencies of both lockfiles and
`target/token-2022-baseline/spl_token_2022-11.1.0.so` in advance.

## Outputs and checks

The replay verifies the protocol and audit vectors, builds the programs
and runs the signed transaction tests. A separate recovery log covers
46 combinations of lost records and return partitions. Two traces
compare a 27-credit return that empties the log with one that leaves
a credit behind. It measures three prover runs
of 200 pairs per shape and records the CPU, order and timing of each
run. Raw observations and tables appear in `target/profile-logs/`.
The timing tables use medians of paired ratios. Compute units, lamports
for storage and public mock token fees have different units.

For two independent builds of each program, run
`bash scripts/clean-profiles.sh`. The checked files appear in
`target/double/`. From a committed checkout, `bash scripts/elf.sh`
runs the pinned Docker build and writes `target/elf/`.

Set `PEDKEM_EXTENDED=1` for a longer run on the current checkout,
including Clippy, host tests, negative cases, parser fuzzing, mutation
testing and ten state-machine batches of 1,000 cases. The seeds select
operation schedules. Cryptographic inputs also use OS randomness.
The fuzz and mutation tools are pinned in Cargo.toml. They need
additional installation time and disk space. A failed command stops
the run. CI splits these checks across jobs.

## Profile selection

| Build | Behavior and reproduction notes |
|---|---|
| ordinary | Fixed state, deterministic encapsulation by default. The registered-credit client checks an authenticated snapshot before entropy. The older API still relies on trusted arguments. |
| retained | Fixed records plus optional preallocated pending and sealed banks. See RETAINED.md. |
| claim | Public, read-only verification of one available opening. See CLAIM.md. |
| bridge | Token-2022 adapter with a trusted local registry. See BRIDGE.md. |
| policy | Optional auditor and public fees. See AUDIT.md and POLICY.md. |
| devnet-bootstrap | Historical auxiliary build for binary comparison only. Never use it as a source of backed balances. |

Build one program profile at a time. Arbitrary Cargo feature combinations
are outside the tested scope. The randomized client uses ordinary
program bytes. See RANDOMIZED.md for the exact randomness boundary.
The extra experiments make no production, certification or migration
claim. No upstream program has been patched. The Token-2022 program
binary is from the upstream program@v11.1.0 release under Apache-2.0.
The upstream code is obtained independently through public git refs.
Its SHA-256 is checked prior to the tests.

Keep local build products private except for the selected binaries,
checksums and measurement outputs. Some SBF drivers write disposable
keypairs under `target/`. The historical network experiments are not
inputs to the profile tests.
