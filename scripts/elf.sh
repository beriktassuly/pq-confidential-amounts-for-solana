#!/usr/bin/env bash
# Run from a clean checkout. Only tracked inputs and the two ELF files cross
# the container boundary. This command does not install or deploy a program.
set -euo pipefail
cd "$(dirname "$0")/.."
image='ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391'

if [[ ${1:-} != --inside ]]; then
    mkdir -p target/elf
    git diff --quiet HEAD -- Cargo.toml Cargo.lock .cargo pedx-core pedx-program scripts || {
        echo 'Commit changes to the build inputs first. The builder reads HEAD.' >&2
        exit 1
    }
    git archive HEAD -- .cargo Cargo.toml Cargo.lock pedx-core pedx-program pedx-bench pedx-tests scripts |
        docker run --rm -i --platform linux/amd64 \
            --mount "type=bind,src=$PWD/target/elf,dst=/out" "$image" \
            bash -euc 'mkdir /snapshot; tar xf - -C /snapshot; bash /snapshot/scripts/elf.sh --inside'
    exit 0
fi

export LC_ALL=C TZ=UTC HOME=/root CARGO_HOME=/root/.cargo RUSTUP_HOME=/root/.rustup
export PATH=/root/.cargo/bin:/root/.local/share/solana/install/active_release/bin:$PATH
export CARGO_INCREMENTAL=0 SOURCE_DATE_EPOCH=0
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=3 update -qq
apt-get -y --no-install-recommends install ca-certificates curl bzip2 xz-utils gcc g++ make pkg-config libssl-dev
mkdir -p /opt/dist
cd /opt/dist
fetch() {
    local name=$1 digest=$2 url=$3
    curl -fsSL --retry 4 "$url" -o "$name"
    printf '%s  %s\n' "$digest" "$name" | sha256sum -c -
}
fetch rustup-init dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13 \
    https://static.rust-lang.org/rustup/archive/1.29.4/x86_64-unknown-linux-gnu/rustup-init
chmod +x rustup-init
./rustup-init -y --profile minimal --default-toolchain 1.97.1 --no-modify-path
fetch agave.tar.bz2 5c9599d7fa397375df69d58e8d4f550ee45463dd6d1ecad9e5a1f053ce8e0933 \
    https://github.com/anza-xyz/agave/releases/download/v4.3.2/solana-release-x86_64-unknown-linux-gnu.tar.bz2
agave=/root/.local/share/solana/install/active_release
mkdir -p "$agave"
tar xjf agave.tar.bz2 -C "$agave" --strip-components=1 --wildcards '*/bin/solana' '*/bin/cargo-build-sbf'
fetch tools.tar.bz2 b0f7af104adf726fff2a6a09ea2eb2f2d2965c92295f4d7388c08d140e0c2b00 \
    https://github.com/anza-xyz/platform-tools/releases/download/v1.57/platform-tools-linux-x86_64.tar.bz2
platform=/root/.cache/solana/v1.57/platform-tools
mkdir -p "$platform"
tar xjf tools.tar.bz2 -C "$platform"
bash /snapshot/scripts/compare-elf.sh /snapshot /out
