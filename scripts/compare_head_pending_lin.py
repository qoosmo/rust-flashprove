#!/usr/bin/env python3
"""Compare the head pending LIN claim and its external mask binding."""

import argparse
from pathlib import Path


def read(path):
    geometry = []
    values = {}
    with path.open() as lines:
        for line in lines:
            if line.startswith("H_PENDING_LIN_GEOMETRY "):
                geometry.append(tuple(map(int, line.split()[1:])))
            if line.startswith("H_PENDING_LIN_VALUE "):
                _, kind, index, *parts = line.split()
                key = kind, int(index)
                if key in values or len(parts) != 3:
                    raise SystemExit(f"{path}: invalid value record {key}")
                values[key] = tuple(map(int, parts))
    if geometry != [(3076096, 3065840, 3076080, 18, 3569, 4, 12)]:
        raise SystemExit(f"{path}: invalid pending LIN geometry {geometry}")
    expected = {("target", 0), ("beta", 0)}
    expected.update(("point", i) for i in range(18))
    expected.update(("gamma", i) for i in range(3065840, 3076080))
    if values.keys() != expected:
        raise SystemExit(f"{path}: incomplete pending LIN coefficients")
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    rust, cpp = read(args.rust), read(args.cpp)
    for key in sorted(rust):
        if rust[key] != cpp[key]:
            raise SystemExit(f"{key}: Rust {rust[key]}, C++ {cpp[key]}")
    print("H_PENDING_LIN_DIFFERENTIAL=PASS rows=10240 point=18 mask=4/12")


if __name__ == "__main__":
    main()
