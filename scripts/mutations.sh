#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

version() {
    awk -F '"' -v key="$1" '$0 ~ "^" key " = " { print $2; exit }' Cargo.toml
}

cargo=(cargo "+$(version host-rust)")
suite=${1:?expected wire, program, owner or setup}
if [[ $suite == setup ]]; then
    mutants_version=$(version cargo-mutants-version)
    if ! "${cargo[@]}" mutants --version 2>/dev/null | grep -Fxq "cargo-mutants $mutants_version"; then
        "${cargo[@]}" install cargo-mutants --version "$mutants_version" --locked --force
    fi
    exit 0
fi

# Functions whose behaviour the host tests in pedx-program/src/balances
# cover without the SBF runtime. Covered by the SBF tests in pedx-tests only:
# `initialize`, which reads the Clock sysvar before `write_initial_state`,
# and the proof path of transfer_pq and withdraw_pq, which reads the
# Instructions sysvar.
host_functions='process|authorize|account_state|set_mode|require_initialized|write_initial_state|deposit|append_credit|next_owner_seq|save_available|apply_pending|reset_pending|seal|process_chunk|collect|exclusion_meta|try_return|return_credit'

shard=${2:-0/1}
out="$PWD/target/mutations/$suite-${shard//\//-}"
mkdir -p "$out"
options=(--shard "$shard" --output "$out" --jobs 1 --cargo-arg=--locked)
case "$suite" in
    wire)
        "${cargo[@]}" mutants "${options[@]}" -p pedx-core --no-default-features \
            --file pedx-core/src/wire.rs --file pedx-core/src/error.rs -- --test wire_contract
        ;;
    program)
        # Every default mutation operator in the host-testable functions.
        "${cargo[@]}" mutants "${options[@]}" -p pedx-program \
            --file pedx-program/src/balances.rs \
            --file pedx-program/src/balances/sealed.rs \
            --error 'solana_program_error::ProgramError::InvalidArgument' \
            --re "\\b(in|replace) (${host_functions})\\b" \
            -- --lib
        ;;
    owner)
        # Whole-function rejection only: the proof path needs SBF.
        "${cargo[@]}" mutants "${options[@]}" -p pedx-program \
            --file pedx-program/src/balances/owner.rs \
            --error 'solana_program_error::ProgramError::InvalidArgument' \
            --re 'replace (transfer_pq|withdraw_pq) -> .* with Err\(' \
            -- --lib
        ;;
    list)
        # Prints the mutants of the program suite without running them.
        "${cargo[@]}" mutants --list -p pedx-program \
            --file pedx-program/src/balances.rs \
            --file pedx-program/src/balances/sealed.rs \
            --error 'solana_program_error::ProgramError::InvalidArgument' \
            --re "\\b(in|replace) (${host_functions})\\b"
        ;;
    *)
        echo "unexpected mutation suite: $suite" >&2
        exit 2
        ;;
esac
