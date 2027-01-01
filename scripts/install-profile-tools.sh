#!/usr/bin/env bash
# For disposable CI runners and the pinned Docker builder.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
fetch() {
    local name=$1 digest=$2 url=$3
    curl -fsSL --retry 4 "$url" -o "$name"
    printf '%s  %s\n' "$digest" "$name" | sha256sum -c -
}
fetch agave.tar.bz2 5c9599d7fa397375df69d58e8d4f550ee45463dd6d1ecad9e5a1f053ce8e0933 \
    https://github.com/anza-xyz/agave/releases/download/v4.3.2/solana-release-x86_64-unknown-linux-gnu.tar.bz2
agave=$HOME/.local/share/solana/install/active_release
mkdir -p "$agave"
tar xjf agave.tar.bz2 -C "$agave" --strip-components=1 --wildcards '*/bin/solana' '*/bin/cargo-build-sbf'
fetch tools.tar.bz2 b0f7af104adf726fff2a6a09ea2eb2f2d2965c92295f4d7388c08d140e0c2b00 \
    https://github.com/anza-xyz/platform-tools/releases/download/v1.57/platform-tools-linux-x86_64.tar.bz2
platform=$HOME/.cache/solana/v1.57/platform-tools
mkdir -p "$platform"
tar xjf tools.tar.bz2 -C "$platform"
