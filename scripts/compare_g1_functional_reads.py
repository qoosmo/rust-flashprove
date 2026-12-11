#!/usr/bin/env python3
"""Compare G1 functional reads and matrix ties against pinned C++."""

import argparse
from collections import Counter
from itertools import zip_longest
from pathlib import Path


def records(path):
    with path.open("rb") as log:
        yield from (line.strip() for line in log if line.startswith(b"G1_READ_"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    tied = []
    reads = []
    seen = set()
    values = Counter()
    expected = Counter(combination=128)
    for i, (rust, cpp) in enumerate(zip_longest(records(args.rust), records(args.cpp))):
        if rust != cpp:
            raise SystemExit(f"record {i}: Rust {rust!r} != C++ {cpp!r}")
        kind, *fields = rust.split()
        if kind == b"G1_READ_TIE":
            matrix, exponent, low, high, digits, rows, columns = map(int, fields)
            tied.append(matrix)
            expected.update(constant=1, low=digits, high=digits, symbol_row=rows, symbol_col=columns)
            if high - low != 499712 or exponent < 801:
                raise SystemExit(f"invalid tie geometry: {fields}")
        elif kind == b"G1_READ_ROW":
            index, matrix, _, exponent, low, high, width, _ = map(int, fields)
            reads.append(index)
            expected.update(constant=1, low=width, high=width)
            if high - low != 499712 or matrix not in range(9) or exponent != 31982369 + 128 * index:
                raise SystemExit(f"invalid read geometry: {fields}")
        elif kind == b"G1_READ_U3":
            index, *limbs = map(int, fields)
            if index in seen or not any(limbs):
                raise SystemExit(f"duplicate or zero-weight U3 address: {index}")
            seen.add(index)
        elif kind == b"G1_READ_VALUE":
            values[fields[0].decode()] += 1
        else:
            raise SystemExit(f"unexpected record: {rust!r}")
    if tied != list(range(9)) or reads != list(range(183)):
        raise SystemExit("incomplete matrix tie or read inventory")
    if values != expected or seen != set(range(407226)):
        raise SystemExit("incomplete coefficient inventory or U3 coverage")
    print(
        "G1_FUNCTIONAL_READ_DIFFERENTIAL=PASS reads=183 u3_entries=407226 "
        f"ties=9 coefficients={sum(values.values()) + len(seen)}"
    )


if __name__ == "__main__":
    main()
