#!/usr/bin/env python3
"""Compare the full-size A2 root ties and product levels before leaf reduction."""

import argparse
from collections import Counter
from pathlib import Path

from compare_g1_forest import P


def read_trace(path):
    geometry = None
    records = {}
    active = False
    with path.open() as log:
        for line in log:
            if line.startswith("A2_FOREST_GEOMETRY "):
                candidate = tuple(map(int, line.split()[1:]))
                active = candidate[1] == 4
                if active:
                    if geometry is not None:
                        raise SystemExit(f"{path}: duplicate main-forest geometry")
                    geometry = candidate
            elif active and line.startswith("A2_FOREST_VALUE "):
                _, kind, row, i, *limbs = line.split()
                key = kind, int(row), int(i)
                value = tuple(map(int, limbs))
                if len(value) != 3 or any(x < 0 or x >= P for x in value):
                    raise SystemExit(f"{path}: invalid coefficient at {key}")
                if key in records and kind != "slot":
                    raise SystemExit(f"{path}: duplicate coefficient at {key}")
                records[key] = tuple((a + b) % P for a, b in zip(records.get(key, (0, 0, 0)), value))
    if geometry != (10630, 4, 25, 4, 11, 18, 1720, 78):
        raise SystemExit(f"{path}: unexpected geometry {geometry}")
    _, _, depth, selector, _, d, _, rows = geometry
    v = depth + selector
    records = {k: value for k, value in records.items() if k[0] != "slot" or any(value)}
    expected_points = {(side, i) for side, n in enumerate((v, 5 + d)) for i in range(n)}
    if {(row, i) for kind, row, i in records if kind == "point"} != expected_points:
        raise SystemExit(f"{path}: incomplete point inventory")
    if {(row, i) for kind, row, i in records if kind == "constant"} != {(i, 0) for i in range(rows)}:
        raise SystemExit(f"{path}: incomplete affine rows")
    if any((k, 0, 0) not in records for k in ("theta", "alpha", "padding")):
        raise SystemExit(f"{path}: missing challenge or padding factor")
    return geometry, records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    rust_geometry, rust = read_trace(args.rust)
    cpp_geometry, cpp = read_trace(args.cpp)
    if rust_geometry != cpp_geometry:
        raise SystemExit(f"Rust geometry {rust_geometry} != C++ {cpp_geometry}")
    for key in sorted(rust.keys() | cpp.keys()):
        if rust.get(key) != cpp.get(key):
            raise SystemExit(f"{key}: Rust {rust.get(key)} != C++ {cpp.get(key)}")
    counts = Counter(kind for kind, _, _ in rust)
    print(f"A2_LOOKUP_DIFFERENTIAL=PASS points={counts['point']} rows={counts['constant']} slots={counts['slot']}")


if __name__ == "__main__":
    main()
