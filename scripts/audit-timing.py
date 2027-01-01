"""Summarize S6 sender timings and separately report the auditor's elapsed time."""
import csv
from pathlib import Path
import random
from statistics import median
import sys

inputs = Path(sys.argv[1]).read_text().splitlines()
rows = [line.split("S6\t", 1)[1].split() for line in inputs if "S6\t" in line]
assert len(rows) == 144
for i, (phase, number, order, disabled, enabled, auditor) in enumerate(rows):
    assert phase == ("warm" if i < 16 else "measure")
    assert number == str(i) and order == ("ED" if i % 2 else "DE")
    assert min(int(disabled), int(enabled), int(auditor)) > 0
d, e, a = map(list, zip(*(map(int, row[3:]) for row in rows[16:])))
ratio = [y/x for x, y in zip(d, e)]
delta = [y-x for x, y in zip(d, e)]
rng = random.Random(296)
samples = [rng.choices(range(64), k=64) for _ in range(5000)]


def bounds(values):
    bootstrap = sorted(median([values[2*k+j] for k in block for j in (0, 1)])
                       for block in samples)
    return bootstrap[124], bootstrap[4874]


w = csv.writer(sys.stdout, lineterminator="\n")
w.writerow(["metric", "n", "median", "lo95", "hi95", "DE_median", "ED_median"])
for label, values in [
    ("sender_disabled_us", d), ("sender_enabled_us", e),
    ("sender_difference_us", delta), ("sender_ratio", ratio),
    ("auditor_only_us", a),
]:
    units = values if label == "sender_ratio" else [x/1000 for x in values]
    w.writerow([label, len(units), median(units), *bounds(units),
                median(units[::2]), median(units[1::2])])
