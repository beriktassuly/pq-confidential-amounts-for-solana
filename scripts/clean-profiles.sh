#!/usr/bin/env bash
# Build a file snapshot twice. Does not require .git. No network deployments.
set -euo pipefail
cd "$(dirname "$0")/.."
src=$PWD
out="$src/target/double"
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=0 CARGO_INCREMENTAL=0
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-3}
mkdir -p "$out"
build_root=$(mktemp -d)
trap 'rm -rf -- "$build_root"' EXIT
echo "$build_root"
date -u; uname -srmo
grep -m1 'model name' /proc/cpuinfo || true
solana --version | grep -F 'solana-cli 4.3.2 '
rustc +1.97.1 -Vv
cargo +1.97.1 build-sbf --version | tee "$out/tools"
grep -Fxq 'cargo-build-sbf 4.4.0' "$out/tools"
grep -Fxq 'platform-tools v1.57' "$out/tools"
if (( $# == 0 )); then set -- ordinary devnet-bootstrap retained claim policy bridge; fi
for variant in "$@"; do
    case "$variant" in
        ordinary) flags=() ;;
        devnet-bootstrap|retained|claim|policy|bridge) flags=(--features "$variant");;
        *) exit 2 ;;
    esac
    for pass in a b-in-independent-location; do
        stage="$build_root/$pass/$variant"
        mkdir -p "$stage"
        tar cf - --exclude=target .cargo Cargo.toml Cargo.lock pedx-core pedx-program pedx-bench pedx-tests |
            tar xf - -C "$stage"
        (
            cd "$stage"
            export CARGO_TARGET_DIR="$stage/target"
            printf 'cwd=%s\n' "$PWD"
            date -u
            set -x
            cargo +1.97.1 build-sbf --manifest-path pedx-program/Cargo.toml --arch v3 --tools-version v1.57 \
                --sbf-out-dir "$PWD/target/deploy" "${flags[@]}" -- --locked
            sha256sum target/deploy/pedx_program.so
            date -u
        )
    done
    first="$build_root/a/$variant/target/deploy/pedx_program.so"
    second="$build_root/b-in-independent-location/$variant/target/deploy/pedx_program.so"
    cmp "$first" "$second"
    name="pedx_program-$variant.so"
    install -m 644 "$first" "$out/$name"
    (cd "$out"; wc -c "$name"; sha256sum "$name" | tee "$name.sha256")
    (cd "$out"
     grep -hF "  $name" "$src/pedx-tests/baselines/elf.sha256" \
         "$src/pedx-tests/baselines/profiles.sha256" | sha256sum -c -)
    echo "cmp $variant OK"
done
date -u
