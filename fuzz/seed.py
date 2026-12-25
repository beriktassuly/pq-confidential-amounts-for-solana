"""Write small deterministic corpora for every PedX instruction layout."""

import sys
from pathlib import Path


def chunk(count, excluded):
    bitmap = bytearray((count + 7) // 8)
    entries = []
    for i in range(count):
        reject = i in excluded
        if reject:
            bitmap[i // 8] |= 1 << (i % 8)
        entries.append(bytes([i + 1]) * (105 if reject else 64))
    trailer = bytes(120) if len(excluded) < count else b""
    return b"\x05" + bytes(32) + bytes([count]) + bitmap + b"".join(entries) + trailer


path = Path(sys.argv[1])
path.mkdir(parents=True, exist_ok=True)
for op, size in [(0, 44), (1, 8), (2, 1332), (3, 160), (4, 0), (6, 128), (7, 1), (8, 104)]:
    (path / f"op-{op}").write_bytes(bytes([op]) + bytes(size))
for name, count, excluded in [("accept", 1, set()), ("exclude", 1, {0}), ("mixed", 9, {0, 8})]:
    (path / name).write_bytes(chunk(count, excluded))
(path / "maximum").write_bytes(chunk(255, set(range(254))))
