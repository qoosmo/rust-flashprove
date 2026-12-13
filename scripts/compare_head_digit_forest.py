#!/usr/bin/env python3
"""Compare full-size head digit-forest geometry, points and affine equations."""

import argparse
from collections import Counter
from pathlib import Path

from compare_g1_forest import read


def read_trace(path):
    with path.open() as log:
        geometry = [
            tuple(map(int, line.split()[1:]))
            for line in log
            if line.startswith("H_DIGIT_TRACE_GEOMETRY ")
        ]
    if geometry != [(2, 26, 1, 2, 27, 11, 17825792, 17825792, 2168, 3531, 70)]:
        raise SystemExit(f"{path}: unexpected digit-forest geometry {geometry}")
    records = read(path, "H_DIGIT_TRACE_VALUE")
    points = {(row, j) for row, n in enumerate((27, 16, 16, 16)) for j in range(n)}
    if {(row, j) for kind, row, j in records if kind == "point"} != points:
        raise SystemExit(f"{path}: incomplete digit-forest points")
    if {(row, j) for kind, row, j in records if kind == "constant"} != {
        (row, 0) for row in range(70)
    }:
        raise SystemExit(f"{path}: incomplete digit-forest equations")
    coefficients = [(row, slot) for kind, row, slot in records if kind == "slot"]
    if len(coefficients) != 1330 or any(
        not (0 <= row < 70 and 2168 <= slot < 3531) for row, slot in coefficients
    ):
        raise SystemExit(f"{path}: unexpected digit-forest coefficient inventory")
    if any((kind, 0, 0) not in records for kind in ("theta", "alpha", "padding", "leaves_a")):
        raise SystemExit(f"{path}: missing digit-forest scalar")
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    rust, cpp = read_trace(args.rust), read_trace(args.cpp)
    for key in sorted(rust.keys() | cpp.keys()):
        if rust.get(key) != cpp.get(key):
            raise SystemExit(f"{key}: Rust {rust.get(key)} != C++ {cpp.get(key)}")
    counts = Counter(kind for kind, _, _ in rust)
    print(
        "H_DIGIT_FOREST_DIFFERENTIAL=PASS"
        f" points={counts['point']} equations={counts['constant']} coefficients={counts['slot']}"
    )


if __name__ == "__main__":
    main()
