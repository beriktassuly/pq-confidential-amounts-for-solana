#!/usr/bin/env bash
# Local execution only. Supply a pre-installed toolchain as described in PROFILES.md.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
export TZ=UTC CARGO_INCREMENTAL=0 SOURCE_DATE_EPOCH=0
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-3}
export CARGO_TARGET_DIR="$root/target/replay-host"
logs="$root/target/profile-logs"
mkdir -p "$logs"
exec > >(tee "$logs/replay.log") 2>&1
cmd(){
    local label=$1
    shift
    printf 'cwd=%q\n' "$PWD"
    date -u
    printf '%q ' "$@"; printf '\n'
    local rc=0
    "$@" >"$logs/$label.stdout" 2>"$logs/$label.stderr" || rc=$?
    printf 'exit=%s\n' "$rc"
    tail -n 8 "$logs/$label.stdout"
    if [[ $rc -ne 0 ]]; then tail -n 35 "$logs/$label.stderr"; return "$rc"; fi
}
sbf(){
    local label=$1 profile=$2 src=$3
    local args=()
    if [[ $profile != ordinary ]];then args=(--features "$profile");fi
    mkdir -p "$root/target/$label"
    (cd "$src"
    export CARGO_TARGET_DIR="$src/target/sbf-build"
    cmd "sbf-$label" cargo +1.97.1 build-sbf --manifest-path pedx-program/Cargo.toml --arch v3 \
       --tools-version v1.57 --sbf-out-dir "$root/target/$label" "${args[@]}" -- --locked)
    sha256sum "$root/target/$label/pedx_program.so"
}
check(){
    local name=$1 target=$2 filter=$3
    shift 3
    cmd "$name" cargo +1.97.1 test --locked -p pedx-tests --release --test "$target" "$filter" \
       -- --ignored --nocapture --test-threads=1 "$@"
    grep -E 'test result: ok\. [1-9][0-9]* passed' "$logs/$name.stdout"
}
uname -srmo
grep -m1 'model name' /proc/cpuinfo || true
rustc +1.97.1 -Vv
cargo +1.97.1 -V
solana --version | grep -F 'solana-cli 4.3.2 '
cargo +1.97.1 build-sbf --version | tee "$logs/toolchain"
grep -Fxq "cargo-build-sbf 4.4.0" "$logs/toolchain"
grep -Fxq "platform-tools v1.57" "$logs/toolchain"
# A release checkout has no nested control workspace. Extract only the
# pinned build inputs, never archived network data or wallet material.
base=930db44291076fa101bb5c58f0f22965ada67e2d
control="${PEDKEM_CONTROL:-$root/control}"
if [[ -z ${PEDKEM_CONTROL:-} && ! -f "$control/Cargo.lock" ]]; then
    if ! git cat-file -e "$base^{commit}" 2>/dev/null; then
        echo "Missing control $base. Use a full clone or set PEDKEM_CONTROL (PROFILES.md)." >&2
        exit 1
    fi
    control=$(mktemp -d "$root/target/control-src.XXXXXXXX")
    trap 'rm -rf -- "$control"' EXIT
    git archive "$base" -- .cargo Cargo.toml Cargo.lock pedx-core pedx-program pedx-tests pedx-bench |
        tar xf - -C "$control"
fi
test -f "$control/Cargo.lock"
control=$(cd "$control" && pwd -P)
[[ "$control" != "$(pwd -P)" ]] || { echo "Use a separate control workspace." >&2; exit 1; }
echo "Reference build: $base"
git rev-parse HEAD 2>/dev/null || echo 'Source archive'
cmd spec python3 -I -B scripts/verify-spec.py .
sbf control ordinary "$control"
echo '31601c2ebc7b5080467d592d37ba2706b0fe3cc8ec3a0618c112f93ded073539  target/control/pedx_program.so' | sha256sum -c -
sbf deploy ordinary "$root"
sbf retained retained "$root"
cmd core cargo +1.97.1 test --locked --release -p pedx-core
cmd storage-host cargo +1.97.1 test --locked --release -p pedx-program --features retained
check three stage3a 'novelty::'
check retained retained '' --skip regression_
check recovery retained regression_
grep -F 'test result: ok. 2 passed' "$logs/recovery.stdout"
test "$(grep -c '^LOSS_CASE' "$logs/recovery.stdout")" -eq 46

sbf claim claim "$root"
sbf bridge bridge "$root"
sbf policy policy "$root"
while read -r digest name; do
    variant="${name#pedx_program-}"
    variant="${variant%.so}"
    printf '%s  target/%s/pedx_program.so\n' "$digest" "$variant"
done < pedx-tests/baselines/profiles.sha256 | sha256sum -c -
cmp target/control/pedx_program.so target/deploy/pedx_program.so
mkdir -p target/bridge-control target/token-2022-baseline
cp target/control/pedx_program.so target/bridge-control/
token=target/token-2022-baseline/spl_token_2022-11.1.0.so
if [[ -s fixtures/spl_token_2022-11.1.0.so ]]; then
  cp fixtures/spl_token_2022-11.1.0.so "$token"
elif [[ ! -f "$token" ]]; then
  curl -fsSL --retry 3 'https://github.com/solana-program/token-2022/releases/download/program%40v11.1.0/spl_token_2022-11.1.0.so' -o "$token"
fi
echo "3dde54d202caa2d10514fd58a154df5f26f07643f9f5fd0402ff08084f0cb954  $token" | sha256sum -c -
check claim claim ''
cmd audit-vector python3 -I -B scripts/verify-audit.py
check modes kem_modes ''
check bridge bridge ''
check policy policy ''
cmd token env PEDX_TOKEN_2022_PROGRAM="$root/$token" cargo +1.97.1 test --locked --release -p pedx-tests \
    --test token_2022_baseline -- --ignored --nocapture
grep -F 'test result: ok. 1 passed' "$logs/token.stdout"
cmd audit-cpu cargo +1.97.1 test --release --locked -p pedx-core --test audit_timing -- --ignored --nocapture --test-threads=1
cmd audit-summary python3 scripts/audit-timing.py "$logs/audit-cpu.stdout"
cmd kem-cpu cargo +1.97.1 run --release --locked -p pedx-core --example kem_mode_timing
cp "$logs/modes.stdout" "$logs/svm.log"
cp "$logs/kem-cpu.stdout" "$logs/pairs.tsv"
cmd kem-summary python3 scripts/kem-modes.py "$logs"
for i in 1 2 3; do cmd "bench-$i" bash scripts/check.sh bench; done
cmd reduce python3 scripts/analyze-profiles.py "$logs" "$logs/tables"
cmd accounting python3 scripts/account-profiles.py "$logs" "$logs/tables"
if [[ ${PEDKEM_EXTENDED:-0} == 1 ]]; then
  cmd native bash scripts/check.sh native
  cmd quantum bash scripts/check.sh quantum
  cmd negative bash scripts/check.sh negative
  cmd cu bash scripts/check.sh cu
  cmd token-baseline bash scripts/check.sh token-2022-baseline
  cmd properties env PROPTEST_CASES=4 PROPTEST_RNG_SEED=2026123100 bash scripts/check.sh properties
  cmd double bash scripts/clean-profiles.sh
  (
    export CARGO_TARGET_DIR="$root/target/build"
    cmd fuzz-setup bash scripts/check.sh fuzz-setup
    cmd fuzz env PEDX_FUZZ_SECONDS=30 bash scripts/check.sh fuzz
    cmd mutation-setup bash scripts/mutations.sh setup
    for suite in owner wire program; do
      case $suite in owner) n=1;; wire) n=4;; program) n=6;; esac
      for ((i=0;i<n;i++)); do cmd "mutations-$suite-$i" bash scripts/mutations.sh "$suite" "$i/$n"; done
    done
    cmd profile-mutations bash scripts/profile-mutations.sh
    for ((i=0;i<10;i++)); do
      cmd "weekly-$i" env PROPTEST_CASES=1000 PROPTEST_RNG_SEED=$((202612310+i)) cargo +1.97.1 test --release --locked -p pedx-tests --test stage3a \
          -- --ignored --exact properties::state_machine_preserves_value_and_owner_records
      grep -F 'test result: ok. 1 passed' "$logs/weekly-$i.stdout"
    done
  )
fi
date -u
echo "Replay finished. Inspect $logs."
