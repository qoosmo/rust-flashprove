#!/usr/bin/env python3
"""Compare ordered G1 factor entries and sparse gamma from the two audit traces."""

import argparse
from pathlib import Path


def read_trace(path):
    records = []
    claims = []
    row_counts = []
    gamma_rows = []
    factor_count = 0
    for line in path.open():
        if not line.startswith("G1_FACTOR_"):
            continue
        record = line.split()
        records.append(record)
        if record[0] == "G1_FACTOR_CLAIM":
            claims.append(tuple(map(int, record[1:3])))
        elif record[0] == "G1_FACTOR_ROWS":
            row_counts.append(int(record[1]))
        elif record[:2] == ["G1_FACTOR_VALUE", "gamma"]:
            if not any(map(int, record[-3:])):
                raise ValueError(f"{path}: explicit zero gamma value")
            gamma_rows.append(int(record[2]))
        else:
            factor_count += 1
    if claims != list(enumerate(range(2514, 2546))) or row_counts != [3076096]:
        raise ValueError(f"{path}: wrong claim inventory or gamma size")
    if factor_count != 1706 or len(gamma_rows) != 253780:
        raise ValueError(f"{path}: unexpected factor or nonzero gamma count")
    if gamma_rows != sorted(set(gamma_rows)) or not (
        0 <= gamma_rows[0] <= gamma_rows[-1] < row_counts[0]
    ):
        raise ValueError(f"{path}: invalid gamma indices")
    return records, factor_count, len(gamma_rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    rust, factors, gamma = read_trace(args.rust)
    cpp, _, _ = read_trace(args.cpp)
    for index, (lhs, rhs) in enumerate(zip(rust, cpp)):
        if lhs != rhs:
            raise SystemExit(f"record {index}: Rust {' '.join(lhs)} != C++ {' '.join(rhs)}")
    if len(rust) != len(cpp):
        raise SystemExit(f"record count: Rust {len(rust)} != C++ {len(cpp)}")
    print(f"G1_FACTORS_DIFFERENTIAL=PASS claims=32 factors_and_ka={factors} gamma_nonzero={gamma}")


if __name__ == "__main__":
    main()
