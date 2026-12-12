#!/usr/bin/env python3
"""Compare the G2 pending LIN functional and its index-mask binding."""

import argparse
from pathlib import Path


def read_trace(path):
    with path.open() as log:
        records = [line.split() for line in log if line.startswith("G2_PENDING_LIN_")]
    geometry = "G2_PENDING_LIN_GEOMETRY 3076096 507560 761340 18 2694 4 2".split()
    keys = [("target", "0"), ("beta", "0")] + [("point", str(i)) for i in range(18)]
    if not records or records[0] != geometry:
        raise SystemExit(f"{path}: wrong pending LIN geometry or mask binding")
    values = records[1:]
    if any(len(row) != 6 or row[0] != "G2_PENDING_LIN_VALUE" for row in values):
        raise SystemExit(f"{path}: malformed pending LIN value")
    if [tuple(row[1:3]) for row in values] != keys:
        raise SystemExit(f"{path}: missing or misordered pending LIN values")
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    for rust, cpp in zip(read_trace(args.rust), read_trace(args.cpp)):
        if rust != cpp:
            raise SystemExit(f"Rust {' '.join(rust)} != C++ {' '.join(cpp)}")
    print("G2_PENDING_LIN_DIFFERENTIAL=PASS records=21 point_coordinates=18")


if __name__ == "__main__":
    main()
