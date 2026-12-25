#!/usr/bin/env bash
# Called inside the pinned Linux container by elf.sh. The workspace and the
# target directory are different for every build, including the two profiles.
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
for pass in first second-longer-directory; do
    for variant in ordinary devnet-bootstrap; do
        work="$root/$pass/$variant"
        mkdir -p "$work"
        (cd "$source_dir" && tar cf - --exclude=target .cargo Cargo.toml Cargo.lock pedx-program pedx-core pedx-tests pedx-bench) |
            tar xf - -C "$work"
        (
            cd "$work"
            flags=()
            if [[ $variant == devnet-bootstrap ]]; then flags=(--features devnet-bootstrap); fi
            cargo +1.97.1 build-sbf --manifest-path pedx-program/Cargo.toml --arch v3 \
                --tools-version v1.57 --sbf-out-dir "$work/target/deploy" "${flags[@]}" -- --locked
            sha256sum target/deploy/pedx_program.so
        )
    done
done
for variant in ordinary devnet-bootstrap; do
    a="$root/first/$variant/target/deploy/pedx_program.so"
    b="$root/second-longer-directory/$variant/target/deploy/pedx_program.so"
    cmp "$a" "$b"
    install -m 644 "$a" "$out/pedx_program-$variant.so"
done
cd "$out"
wc -c pedx_program-ordinary.so pedx_program-devnet-bootstrap.so
sha256sum pedx_program-ordinary.so pedx_program-devnet-bootstrap.so | tee SHA256SUMS
if [[ -f $source_dir/pedx-tests/baselines/elf.sha256 ]]; then
    sha256sum -c "$source_dir/pedx-tests/baselines/elf.sha256"
fi
