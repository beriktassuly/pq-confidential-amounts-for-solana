#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

manifest_string() {
    awk -F '"' -v key="$1" '$0 ~ "^" key " = " { print $2; exit }' Cargo.toml
}

host_rust=$(manifest_string host-rust)
cargo_pinned() {
    cargo "+$host_rust" "$@"
}

expect_regression() {
    local flag=$1 test=$2 expected=$3
    local name="crypto::negative::$test"
    if cargo_pinned test --locked -p pedx-core --features "$flag" --lib "$name" \
        -- --exact > "$regression_log" 2>&1; then
        echo "$flag did not trip $name" >&2
        return 1
    fi
    if ! grep -Fq "test $name ... FAILED" "$regression_log" ||
       ! grep -Fq "$expected" "$regression_log"; then
        cat "$regression_log" >&2
        return 1
    fi
    echo "$flag: $expected"
}

build_sbf() {
    # Optional: output directory, then extra cargo-build-sbf arguments.
    local out_dir=${1:-$PWD/target/deploy}
    if [[ $# -gt 0 ]]; then shift; fi
    local agave_version sbf_driver tools_version agave_bin driver_version
    agave_version=$(manifest_string agave)
    sbf_driver=$(manifest_string sbf-driver)
    tools_version=$(manifest_string tools-version)
    agave_bin="$HOME/.local/share/solana/install/active_release/bin"
    if ! "$agave_bin/solana" --version 2>/dev/null | grep -Fq "solana-cli ${agave_version#v} "; then
        bash -c "$(curl -fsSL "https://release.anza.xyz/$agave_version/install")"
    fi
    export PATH="$agave_bin:$PATH"
    solana --version
    driver_version=$(cargo_pinned build-sbf --version)
    printf '%s\n' "$driver_version"
    grep -Fxq "cargo-build-sbf $sbf_driver" <<< "$driver_version"
    grep -Fxq "platform-tools $tools_version" <<< "$driver_version"
    cargo_pinned build-sbf --manifest-path pedx-program/Cargo.toml --arch v3 \
        --tools-version "$tools_version" --sbf-out-dir "$out_dir" "$@" -- --locked
}

case "${1:-}" in
    setup)
        if ! command -v rustup >/dev/null; then
            curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
        fi
        rustup toolchain install "$host_rust" --profile minimal --component rustfmt --component clippy
        ;;
    native)
        cargo_pinned fmt --all -- --check
        cargo_pinned test --locked -p pedx-core --no-default-features --no-run
        cargo_pinned clippy --locked --workspace --all-targets -- -D warnings
        cargo_pinned test --locked --workspace
        cargo_pinned clippy --locked -p pedx-program --all-targets --features devnet-bootstrap -- -D warnings
        cargo_pinned test --locked -p pedx-program --lib --features devnet-bootstrap
        ;;
    devnet-build)
        # Devnet artifact with the bootstrap instructions; CU tests keep target/deploy.
        build_sbf "$PWD/target/devnet" --features devnet-bootstrap
        ;;
    quantum)
        cargo_pinned test --locked --release -p pedx-core --features quantum-oracle \
            --lib crypto::quantum -- --nocapture
        ;;
    negative)
        cargo_pinned test --locked -p pedx-core --lib \
            crypto::negative::blinding_mask_depends_on_rho -- --exact
        cargo_pinned test --locked -p pedx-core --lib \
            crypto::negative::complementary_rho_does_not_cancel_blindings -- --exact
        regression_log=$(mktemp)
        trap 'rm -f -- "$regression_log"' EXIT
        expect_regression vuln-reused-r repeated_rho_does_not_cancel_blindings \
            "PEDX: repeated rho cancelled the blindings"
        expect_regression vuln-nonce-only repeated_nonce_does_not_reuse_kem_ciphertext \
            "PEDX: repeated nonce reused the X-Wing ciphertext"
        expect_regression vuln-ae-no-commitment repeated_seq_does_not_reveal_balance_xor \
            "PEDX: repeated seq revealed the balance XOR"
        expect_regression vuln-meta-fields journal_binds_kind_and_source \
            "PEDX: journal accepted a changed kind or source"
        ;;
    fuzz-setup)
        rustup toolchain install "$(manifest_string fuzz-rust)" --profile minimal
        fuzz_version=$(manifest_string cargo-fuzz-version)
        if ! cargo_pinned fuzz --version 2>/dev/null | grep -Fxq "cargo-fuzz $fuzz_version"; then
            cargo_pinned install cargo-fuzz --version "$fuzz_version" --locked
        fi
        ;;
    fuzz)
        seconds=${PEDX_FUZZ_SECONDS:-20}
        python3 fuzz/seed.py target/fuzz-corpus
        mkdir -p target/fuzz-artifacts
        fuzz_rust=$(manifest_string fuzz-rust)
        cargo "+$fuzz_rust" metadata --locked --manifest-path fuzz/Cargo.toml \
            --format-version 1 > /dev/null
        cargo "+$fuzz_rust" fuzz run wire target/fuzz-corpus -- \
            -max_total_time="$seconds" -max_len=26920 \
            -artifact_prefix="$PWD/target/fuzz-artifacts/"
        ;;
    bench)
        cargo_pinned run --locked --release -p pedx-bench --bin xwing
        cpu_model=$(awk -F ': ' '/^model name[[:space:]]*:/ { print $2; exit }' /proc/cpuinfo 2>/dev/null || true)
        printf 'CPU model: %s\n' "${cpu_model:-unknown}"
        cargo_pinned run --locked --release -p pedx-core --example prover_timing
        ;;
    cu)
        trap 'du -sh target 2>/dev/null || true; du -sh target/build target/deploy 2>/dev/null || true; df -h .' EXIT
        build_sbf
        # Run the optional program profiles separately via reproduce-profiles.sh.
        cargo_pinned test --locked -p pedx-tests --test cu --test h2 --test s16 --test stage3a --no-fail-fast -- --ignored --nocapture --skip properties:: --skip token_2022_baseline
        ;;
    token-2022-baseline)
        program="$PWD/target/token-2022-baseline/spl_token_2022-11.1.0.so"
        mkdir -p "$(dirname "$program")"
        if [[ ! -f "$program" ]]; then
            curl -fLsS --retry 3 \
                'https://github.com/solana-program/token-2022/releases/download/program%40v11.1.0/spl_token_2022-11.1.0.so' \
                -o "$program"
        fi
        PEDX_TOKEN_2022_PROGRAM="$program" cargo_pinned test --locked -p pedx-tests \
            --test token_2022_baseline -- --ignored --nocapture
        ;;
    property-bundle)
        build_sbf
        mkdir -p target/weekly
        cargo_pinned test --locked --release -p pedx-tests --test stage3a --no-run \
            --message-format=json > target/weekly-build.jsonl
        executable=$(jq -er 'select(.reason == "compiler-artifact" and .target.name == "stage3a" and .executable != null) | .executable' target/weekly-build.jsonl)
        install -m 755 "$executable" target/weekly/state-machine
        cp target/deploy/pedx_program.so target/weekly/
        ;;
    properties)
        export PROPTEST_CASES="${PROPTEST_CASES:-4}"
        cargo_pinned test --locked --release -p pedx-tests --test stage3a properties:: -- --ignored --nocapture
        ;;
    *)
        echo "usage: bash scripts/check.sh {setup|native|quantum|negative|bench|cu|properties|property-bundle|token-2022-baseline|devnet-build|fuzz-setup|fuzz}" >&2
        exit 2
        ;;
esac
