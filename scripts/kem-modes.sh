#!/usr/bin/env bash
# Run from the workspace root. Provide target/deploy/pedx_program.so.
set -eu -o pipefail
out="${1:-target/kem-modes}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
exec > >(tee "$out/run.log") 2>&1
trap 'printf "exit=%s\n" "$?"' EXIT
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/kem-modes-build}"
export CARGO_TERM_COLOR=never
tool=+1.97.1
program=target/deploy/pedx_program.so
export S4_PROGRAM_SHA256="${S4_PROGRAM_SHA256:-$(sha256sum "$program" | cut -d" " -f1)}"
printf '%s  %s\n' "$S4_PROGRAM_SHA256" "$program" | sha256sum -c -
date -u
pwd
uname -srm
grep -m1 'model name' /proc/cpuinfo
grep 'Cpus_allowed_list' /proc/self/status
python3 -V
rustc "$tool" -Vv
cargo "$tool" -V
printf '%s\n' "CARGO_TARGET_DIR=$CARGO_TARGET_DIR CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-auto} RUSTFLAGS=${RUSTFLAGS:-}"
printf '%s\n' "Test keys and order fixed in source. OS draws per preparation. Bootstrap seed 294."
sha256sum Cargo.toml Cargo.lock pedx-core/Cargo.toml pedx-core/src/crypto.rs \
    pedx-core/src/crypto/{randomized,tests,vectors}.rs pedx-core/examples/kem_mode_timing.rs \
    pedx-tests/tests/{kem_modes.rs,stage3a/fixture.rs} scripts/kem-modes.{py,sh} "$program"
set -x
cargo "$tool" test --release --locked -p pedx-core --lib -- --test-threads=1
cargo "$tool" test --locked -p pedx-tests --test kem_modes -- --ignored --nocapture --test-threads=1 2>&1 | tee "$out/svm.log"
cargo "$tool" build --locked --release -p pedx-core --example kem_mode_timing
exe="$CARGO_TARGET_DIR/release/examples/kem_mode_timing"
sha256sum "$exe"
find "$CARGO_TARGET_DIR"/{release,debug}/deps -maxdepth 1 -type f -executable \
    \( -name 'kem_modes-*' -o -name 'pedx_core-*' \) -exec sha256sum {} \;
date -u
cat /proc/loadavg
"$exe" > "$out/pairs.tsv"
cat /proc/loadavg
date -u
python3 scripts/kem-modes.py "$out"
sha256sum "$program" "$out"/{pairs.tsv,timing.csv,svm.csv}
