"""Summarize paired observations. Standard library only, Python 3.11+."""
import csv
import random
import statistics
import sys
from pathlib import Path

out = Path(sys.argv[1])
pairs = [line.split() for line in (out / "pairs.tsv").read_text().splitlines()]
assert len(pairs) == (16 + 128) * 3
for row, (_, i, order, op) in enumerate(
    (values[1:5] for values in pairs)
):
    assert i == str(row // 3)
    assert order == ("DR" if row // 3 % 2 == 0 else "RD")
    assert op == ("prepare", "open", "prove")[row % 3]
    assert pairs[row][:2] == ["S4", "warm" if row < 16 * 3 else "measure"]
    assert len(pairs[row]) == 9 and min(map(int, pairs[row][5:])) > 0

# Resample adjacent DR/RD blocks as units, preserving order balance.
r = random.Random(294)
indices = [r.choices(range(64), k=64) for _ in range(5000)]
median = statistics.median
with (out / "timing.csv").open("w", newline="", encoding="utf8") as f:
    w = csv.writer(f)
    w.writerow(("step", "clock", "n", "D_median_us", "R_median_us",
                "median_diff_us", "median_R_over_D", "lo95", "hi95",
                "DR_median_ratio", "RD_median_ratio"))
    for op in ("prepare", "open", "prove"):
        these = [p for p in pairs if p[1] == "measure" and p[4] == op]
        assert len(these) == 128
        for clock, j in (("thread", 5), ("elapsed", 7)):
            default = [int(p[j]) for p in these]
            random_mode = [int(p[j+1]) for p in these]
            ratio = [b / a for a, b in zip(default, random_mode)]
            diff = [b - a for a, b in zip(default, random_mode)]
            boot = sorted(median([ratio[2*k+t] for k in block for t in (0, 1)])
                          for block in indices)
            w.writerow((op, clock, len(ratio), median(default)/1000, median(random_mode)/1000,
                        median(diff)/1000, median(ratio), boot[124], boot[4874],
                        median(ratio[::2]), median(ratio[1::2])))
print((out / "timing.csv").read_text(), end="")

# --nocapture can prefix the first line with a test name.
cu = [line.split("S4CU\t", 1)[1].split() for line in (out / "svm.log").read_text().splitlines()
      if "S4CU\t" in line]
assert len(cu) == 8
for i, amount in enumerate((65, 1, 200, 99)):
    a, b = cu[2*i:2*i+2]
    assert a[0] == b[0] == str(i)
    assert a[1] + b[1] == ("RD" if i % 2 else "DR")
    assert a[2] == str(amount) and a[2:] == b[2:] and len(a) == 10
    assert min(map(int, a[3:])) > 0
with (out / "svm.csv").open("w", newline="", encoding="utf8") as f:
    w = csv.writer(f)
    w.writerow(("pair", "mode", "amount", "verify_only_cu", "mismatch_cu", "transfer_cu",
                "apply_cu", "verify_data", "transfer_data", "v1_bytes"))
    w.writerows(cu)
print((out / "svm.csv").read_text(), end="")
