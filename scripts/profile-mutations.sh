#!/usr/bin/env bash
# Run after "bash scripts/check.sh setup" and "bash scripts/mutations.sh setup".
# These filters cover selected host tests, not an exhaustive mutation campaign.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
export RUST_TEST_THREADS=1 CARGO_TERM_COLOR=never

version() {
    awk -F '"' -v key="$1" '$0 ~ "^" key " = " { print $2; exit }' Cargo.toml
}
cargo=(cargo "+$(version host-rust)")
mutants_version=$(version cargo-mutants-version)
"${cargo[@]}" mutants --version | grep -Fx "cargo-mutants $mutants_version"

out="$PWD/target/profile-mutations"
mkdir -p "$out"
common=(mutants --cargo-arg=--locked --jobs 1 --no-shuffle --cap-lints false --timeout 180)

# The sorted candidate hashes pin the operators and locations as well as counts.
# Review the .selected files before updating them after moving a source line.
run_suite() {
    local name=$1 count=$2 digest=$3 min_tests=$4 pattern=$5
    shift 5
    local dir="$out/$name"
    local cmd=("${cargo[@]}" "${common[@]}" "$@" --re "$pattern")
    local rc=0
    mkdir -p "$dir"
    printf '%s\n' "${tests[@]}" > "$dir/filters.txt"
    "${cmd[@]}" --list > "$dir/$name.selected"
    LC_ALL=C sort "$dir/$name.selected" > "$dir/selected.sorted"
    if ! printf '%s  %s\n' "$digest" "$dir/selected.sorted" | sha256sum -c -; then
        echo "Unexpected $name selection. Inspect $dir/$name.selected" >&2
        status=1
        return
    fi

    "${cmd[@]}" --output "$dir" -- --lib -- "${tests[@]}" 2>&1 | tee "$dir/run.log" || rc=$?
    if ((rc != 0)); then
        echo "$name mutation run failed with exit $rc" >&2
        status=$rc
        return
    fi

    python3 -I -B - "$dir" "$count" "$min_tests" <<'PY' || status=1
import json
import re
import sys
from pathlib import Path

directory = Path(sys.argv[1])
expected, minimum = map(int, sys.argv[2:])
results = directory / "mutants.out"
data = json.loads((results / "outcomes.json").read_text(encoding="utf-8"))
baseline, *mutants = data["outcomes"]
if baseline["scenario"] != "Baseline" or baseline["summary"] != "Success":
    sys.exit("Missing successful baseline")
log = (results / baseline["log_path"]).read_text(encoding="utf-8")
match = re.search(r"test result: ok\. (\d+) passed; 0 failed", log)
if not match or int(match[1]) < minimum:
    sys.exit(f"Expected at least {minimum} passing baseline tests")
selected = (directory / "selected.sorted").read_text(encoding="utf-8").splitlines()
names = sorted(m["scenario"]["Mutant"]["name"] for m in mutants)
if len(set(selected)) != expected or names != selected:
    sys.exit(f"Expected exactly {expected} distinct selected mutations")
if any(m["summary"] != "CaughtMutant" for m in mutants):
    sys.exit("Not all selected mutations were caught")
print(f"{directory.name}: {match[1]} baseline tests passed, {expected} mutations caught")
PY
}

status=0
tests=(retained::tests:: claim::tests:: audit::tests:: policy:: crypto::tests::randomized_
       crypto::tests::registration_key_and_encoding_checks_precede_entropy crypto::randomized::tests::)
core='audit[.]rs:(97:8|102:8|134:8|143:8):'
core+='|claim[.]rs:(82:24|85:43|136:9|140:13|144:27|161:44|175:19): replace .* with (==|&&|Ok[(][(][)][)])'
core+='|policy[.]rs:(39:14|40:20): replace > with >=|policy[.]rs:(41:19|42:49|74:18|89:24):|policy[.]rs:46:41: replace [*] with [+]'
core+='|randomized[.]rs:36:9: replace .* with Err[(]CreditError::RegistrationMismatch[)]'
core+='|randomized[.]rs:(69:9|75:9): replace .* with Ok[(]0[)]|randomized[.]rs:81:9: replace .* with Ok[(][(][)][)]'
core+='|crypto[.]rs:(424:13|420:29):|retained[.]rs:(91:13|161:38|182:17|189:17|229:27):'
run_suite core 29 869745860f8bfb695300fb2b52386a6975f743c1bef4aac7bc6f4cba97179fac 19 "($core)" \
    -p pedx-core --file pedx-core/src/retained.rs --file pedx-core/src/claim.rs \
    --file pedx-core/src/audit.rs --file pedx-core/src/policy.rs \
    --file pedx-core/src/crypto/randomized.rs --file pedx-core/src/crypto.rs \
    --error CreditError::RegistrationMismatch

tests=(records::tests::)
program='records[.]rs:(15:19|18:8|36:60|36:39|110:56|114:16|200:53|203:24):'
run_suite program 8 7e28f6773a358fe4dab3df64c2d3f59cf44c369e11e3e63910ff70c643e8df19 5 "$program" \
    -p pedx-program --features retained --file pedx-program/src/balances/records.rs \
    --error solana_program_error::ProgramError::InvalidArgument
exit "$status"
