#!/usr/bin/env python3
"""Compare ordered position draws and opened symbols for the terminal head switch."""

import argparse
from pathlib import Path


def read(path):
    rows = []
    with path.open() as log:
        for line in log:
            if line.startswith(("H_LOC_TRACE_DRAW ", "H_LOC_TRACE_VALUE symbol ")):
                rows.append(tuple(line.split()))
    draws = [int(row[1]) for row in rows if row[0] == "H_LOC_TRACE_DRAW"]
    symbols = [
        (int(row[2]), int(row[3]))
        for row in rows
        if row[0] == "H_LOC_TRACE_VALUE"
    ]
    if not draws or draws != list(range(len(draws))):
        raise SystemExit(f"{path}: invalid draw inventory")
    if symbols != [(i, j) for i in draws for j in range(3)]:
        raise SystemExit(f"{path}: invalid symbol inventory")
    return rows, len(draws)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    rust, draws = read(args.rust)
    cpp, _ = read(args.cpp)
    if rust != cpp:
        raise SystemExit("terminal head draws or opened symbols differ")
    print(f"H_LOC_DIFFERENTIAL=PASS draws={draws} symbols={3 * draws}")


if __name__ == "__main__":
    main()
