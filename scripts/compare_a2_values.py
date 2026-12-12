#!/usr/bin/env python3
"""Check the full-size A2 value trace against pinned C++."""

import sys
from collections import Counter

from compare_g1_forest import read

PREFIX = "A2_VALUES_VALUE"
CURSORS = [
    "A2_VALUES_CURSOR 0 2012 2070 2110 10734 20",
    "A2_VALUES_CURSOR 1 2110 2163 2203 10754 20",
    "A2_VALUES_CURSOR 2 2111 2245 2285 10770 20",
]


def compare(rust_path, cpp_path):
    for path in (rust_path, cpp_path):
        cursors = []
        inventory = set()
        with open(path) as trace:
            for line in trace:
                if line.startswith("A2_VALUES_CURSOR "):
                    cursors.append(line.strip())
                elif line.startswith(PREFIX + " "):
                    _, kind, row, index, *_ = line.split()
                    inventory.add((kind, int(row), int(index)))
        if cursors != CURSORS:
            raise ValueError(f"{path}: wrong value cursors: {cursors}")
        for k, counts in (
            ("point", (13, 16, 13)),
            ("endpoint", (40, 40, 40)),
            ("constant", (1, 1, 1)),
        ):
            expected = {(row, j) for row, count in enumerate(counts) for j in range(count)}
            if {(row, j) for kind, row, j in inventory if kind == k} != expected:
                raise ValueError(f"{path}: incomplete {k} inventory")

    rust = read(rust_path, PREFIX)
    cpp = read(cpp_path, PREFIX)
    for key in sorted(rust.keys() | cpp.keys()):
        if rust.get(key) != cpp.get(key):
            raise ValueError(f"{key}: Rust {rust.get(key)} != C++ {cpp.get(key)}")
    slots = Counter(row for k, row, _ in rust if k == "slot")
    if slots != {0: 43, 1: 52, 2: 43}:
        raise ValueError(f"Incomplete value relation support: {slots}")
    for k, count in sorted(Counter(k for k, _, _ in rust).items()):
        print(f"A2_VALUES_{k.upper()}={count} MATCH")
    print("A2_VALUES_DIFFERENTIAL=PASS")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: compare_a2_values.py RUST_TRACE CPP_TRACE")
    compare(*sys.argv[1:])
