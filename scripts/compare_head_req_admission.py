#!/usr/bin/env python3
"""Compare live H SEND receipts and the admitted REQ row against pinned C++."""

import argparse
from collections import Counter
from pathlib import Path


def read(path):
    trace = Counter()
    with path.open() as log:
        for line in log:
            if line.startswith("H_ADMIT_"):
                trace[tuple(line.split())] += 1
    expected = ("H_ADMIT_HANDOFF", "48226", "24", "1316", "1317", "16",
                "181", "8191", "3570", "4621")
    if trace[expected] != 1:
        raise SystemExit(f"{path}: unexpected handoff")
    sends = sorted((int(row[1]), int(row[2])) for row in trace if row[0] == "H_ADMIT_SEND")
    if sends != [(1, 47452), (2, 47455)]:
        raise SystemExit(f"{path}: unexpected SEND schedule {sends}")
    if trace[("H_ADMIT_RUN", "181", "0", "1", "3570")] != 1:
        raise SystemExit(f"{path}: unexpected mask run")
    masks = {}
    for row, n in trace.items():
        if row[:2] == ("H_ADMIT_VALUE", "mask"):
            i = int(row[2])
            if n != 1 or i in masks:
                raise SystemExit(f"{path}: duplicate mask coefficient at {i}")
            masks[i] = tuple(map(int, row[3:]))
    if set(masks) != set(range(3570)) or [i for i, value in masks.items() if not any(value)] != [3569]:
        raise SystemExit(f"{path}: incomplete mask prefix")
    if sum(n for row, n in trace.items() if row[0] == "H_ADMIT_FORM") != 16:
        raise SystemExit(f"{path}: incomplete form inventory")
    if sum(n for row, n in trace.items() if row[:2] == ("H_ADMIT_VALUE", "target")) != 1:
        raise SystemExit(f"{path}: incomplete target")
    return trace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    rust, cpp = read(args.rust), read(args.cpp)
    if rust != cpp:
        raise SystemExit(f"Rust-only {list((rust - cpp).items())[:3]}; C++-only {list((cpp - rust).items())[:3]}")
    print("H_REQ_ADMISSION_DIFFERENTIAL=PASS sends=2 forms=16 masks=3570 carried_rows=1316")


if __name__ == "__main__":
    main()
