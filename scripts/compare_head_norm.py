#!/usr/bin/env python3
"""Compare full-size head normalization points and affine rows."""

import argparse
from pathlib import Path

from compare_head_planes import read


def geometry(path, prefix):
    with path.open() as log:
        records = [
            tuple(map(int, line.split()[1:]))
            for line in log
            if line.startswith(prefix + " ")
        ]
    if len(records) != 1 or len(records[0]) != 2:
        raise SystemExit(f"{path}: incomplete normalization boundary")
    return records[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    rust = read(args.rust, "HEAD_NORM_RUST")
    cpp = read(args.cpp, "HEAD_NORM_CPP")
    end = geometry(args.rust, "HEAD_NORM_RUST_GEOMETRY")
    if end != geometry(args.cpp, "HEAD_NORM_CPP_GEOMETRY"):
        raise SystemExit("normalization boundary differs")
    expected_points = {
        (row, index)
        for row, width in enumerate((10, 9, 7, 23, 10, 10, 23))
        for index in range(width)
    }
    if {(row, index) for kind, row, index in rust if kind == "point"} != expected_points:
        raise SystemExit("incomplete normalization points")
    if {(row, index) for kind, row, index in rust if kind == "constant"} != {
        (row, 0) for row in range(4)
    }:
        raise SystemExit("incomplete normalization rows")
    for key in sorted(rust.keys() | cpp.keys()):
        if rust.get(key) != cpp.get(key):
            raise SystemExit(f"{key}: Rust {rust.get(key)} != C++ {cpp.get(key)}")
    slots = sum(kind == "slot" for kind, _, _ in rust)
    print(f"HEAD_NORM_DIFFERENTIAL=PASS points={len(expected_points)} rows=4 coefficients={slots} next_round={end[0]} slots={end[1]}")


if __name__ == "__main__":
    main()
