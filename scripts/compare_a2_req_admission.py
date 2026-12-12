#!/usr/bin/env python3
"""Compare live A2 SEND receipts and the admitted REQ row against pinned C++."""

import argparse
from collections import Counter
from pathlib import Path


def read(path):
    trace = Counter()
    with path.open() as log:
        for line in log:
            if line.startswith("A2_ADMIT_"):
                trace[tuple(line.split())] += 1
    expected = ("A2_ADMIT_HANDOFF", "11565", "5", "3288", "3289", "13",
                "40", "8191", "4190", "4001")
    if trace[expected] != 1:
        raise SystemExit(f"{path}: unexpected handoff")
    sends = sorted((int(row[1]), int(row[2])) for row in trace if row[0] == "A2_ADMIT_SEND")
    if sends != [(1, 10843), (2, 10846)]:
        raise SystemExit(f"{path}: unexpected SEND schedule {sends}")
    if trace[("A2_ADMIT_RUN", "40", "0", "1", "4190")] != 1:
        raise SystemExit(f"{path}: unexpected mask run")
    masks = {}
    for row, n in trace.items():
        if row[:2] == ("A2_ADMIT_VALUE", "mask"):
            i = int(row[2])
            if n != 1 or i in masks:
                raise SystemExit(f"{path}: duplicate mask coefficient at {i}")
            masks[i] = tuple(map(int, row[3:]))
    if set(masks) != set(range(4190)) or [i for i, value in masks.items() if not any(value)] != []:
        raise SystemExit(f"{path}: incomplete mask prefix")
    if sum(n for row, n in trace.items() if row[0] == "A2_ADMIT_FORM") != 13:
        raise SystemExit(f"{path}: incomplete form inventory")
    if sum(n for row, n in trace.items() if row[:2] == ("A2_ADMIT_VALUE", "target")) != 1:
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
    print("A2_REQ_ADMISSION_DIFFERENTIAL=PASS sends=2 forms=13 masks=4190 carried_rows=3288")


if __name__ == "__main__":
    main()
