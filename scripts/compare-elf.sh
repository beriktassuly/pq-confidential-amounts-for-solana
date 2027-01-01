#!/usr/bin/env bash
# Called inside the pinned Linux container by elf.sh. The workspace and the
# target directory are different for every build, including all six profiles.
set -euo pipefail
source_dir=${1:?source directory}
out=${2:?output directory}
test "$CARGO_HOME" = /root/.cargo
test "$RUSTUP_HOME" = /root/.rustup
solana --version | grep -F 'solana-cli 4.3.2 '
cargo +1.97.1 build-sbf --version | tee /tmp/pedkem-driver-version
grep -Fxq 'cargo-build-sbf 4.4.0' /tmp/pedkem-driver-version
grep -Fxq 'platform-tools v1.57' /tmp/pedkem-driver-version
rustc +1.97.1 --version
root=$(mktemp -d)
mkdir -p "$out"
variants=(ordinary devnet-bootstrap bridge claim policy retained)
for pass in first second-longer-directory; do
    for variant in "${variants[@]}"; do
        work="$root/$pass/$variant"
        mkdir -p "$work"
        (cd "$source_dir" && tar cf - --exclude=target .cargo Cargo.toml Cargo.lock pedx-program pedx-core pedx-tests pedx-bench) |
            tar xf - -C "$work"
        (
            cd "$work"
            flags=()
            if [[ $variant != ordinary ]]; then flags=(--features "$variant"); fi
            cargo +1.97.1 build-sbf --manifest-path pedx-program/Cargo.toml --arch v3 \
                --tools-version v1.57 --sbf-out-dir "$work/target/deploy" "${flags[@]}" -- --locked
            sha256sum target/deploy/pedx_program.so
        )
    done
done
programs=()
for variant in "${variants[@]}"; do
    a="$root/first/$variant/target/deploy/pedx_program.so"
    b="$root/second-longer-directory/$variant/target/deploy/pedx_program.so"
    cmp "$a" "$b"
    install -m 644 "$a" "$out/pedx_program-$variant.so"
    programs+=("pedx_program-$variant.so")
done
cd "$out"
wc -c "${programs[@]}"
sha256sum "${programs[@]}" | tee SHA256SUMS
baselines="$source_dir/pedx-tests/baselines"
diff -u <(cat "$baselines/elf.sha256" "$baselines/profiles.sha256") SHA256SUMS
