"""Attribute the two H5 SBF traces from the stage 3a ELF (see MEASUREMENTS.md)."""

import argparse
import re
from collections import Counter
from pathlib import Path

TRACE = re.compile(r"^\s*\d+ \[([^\]]+)\]\s+(\d+): (.*)$")
STORE = re.compile(r"^stx?\w+ \[r(\d+)([+-]0x[0-9a-f]+)?\],")
INPUT_START = 4 << 32
INPUT_END = 5 << 32


def profile(path):
    counts = Counter()
    inside_chunk = False
    for line in path.read_text().splitlines():
        match = TRACE.match(line)
        if match is None:
            continue
        registers, pc, op = match.groups()
        regs = [int(reg, 16) for reg in registers.split(", ")]
        pc = int(pc)
        inside_chunk |= pc == 1069  # process_chunk at .text + 0x2168
        counts["instructions"] += 1
        if op == "syscall sol_sha256":
            counts[f"sha_{regs[2]}_slices"] += 1
        if op == "syscall sol_curve_group_op":
            counts[f"curve_op_{regs[2]}"] += 1
        if not inside_chunk:
            counts["setup"] += 1
        else:
            # Inlined try_return, its lamports borrow, and return_credit checks.
            if 1572 <= pc <= 1605 or 4091 <= pc <= 4102 or 1980 <= pc <= 2007:
                counts["source_checks"] += 1
            store = STORE.match(op)
            if store is not None:
                reg, offset = store.groups()
                address = regs[int(reg)] + int(offset or "0", 0)
                if INPUT_START <= address < INPUT_END:
                    counts["state_writes"] += 1
        if op == "syscall sol_memcpy_":
            counts["copies"] += 1
            counts["setup" if not inside_chunk else "other_copy_cost"] += 10

    assert inside_chunk, "Trace lacks the expected process_chunk entry"
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("one", type=Path, help="Trace for one exclusion")
    parser.add_argument("batch", type=Path, help="Trace for 27 exclusions")
    args = parser.parse_args()
    one, batch = profile(args.one), profile(args.batch)
    assert (one["sha_5_slices"], batch["sha_5_slices"]) == (3, 81)
    assert (one["sha_4_slices"], batch["sha_4_slices"]) == (3, 55)
    assert (one["curve_op_0"], batch["curve_op_0"]) == (1, 53)
    assert (one["curve_op_1"], batch["curve_op_1"]) == (1, 1)
    delta = batch.copy()
    delta.subtract(one)
    sha = 147 * delta["sha_5_slices"] + 143 * delta["sha_4_slices"]
    curve = 521 * delta["curve_op_0"] + 519 * delta["curve_op_1"]
    total = delta["instructions"] + 10 * delta["copies"] + sha + curve
    assert total == 70272 - 3892, (total, delta)
    groups = {
        "SHA syscall charges": sha,
        "Ristretto syscall charges": curve,
        "Entrypoint, account deserialization and dispatch": delta["setup"],
        "Source validation and borrow": delta["source_checks"],
        "Direct writes to account data": delta["state_writes"],
    }
    groups["Other SBF execution"] = total - sum(groups.values())
    for group, units in groups.items():
        print(f"{group}\t{units}\t{units / 26:.3f}")
    print(f"Total\t{total}\t{total / 26:.3f}")


if __name__ == "__main__":
    main()
