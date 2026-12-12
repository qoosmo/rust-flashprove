#!/usr/bin/env python3
"""Check the full-size A2 maxima trace against pinned C++."""

import sys
from collections import Counter

from compare_g1_forest import read

PREFIX = "A2_MAXIMA_VALUE"
CURSORS = [
    "A2_MAXIMA_ENDPOINT_SPAN 0 2368 40",
    "A2_MAXIMA_ENDPOINT_SPAN 1 2586 204",
    "A2_MAXIMA_ENDPOINT_SPAN 2 2844 40",
    "A2_MAXIMA_CURSOR 2884 10843",
]


def compare(rust_path, cpp_path):
    for path in (rust_path, cpp_path):
        cursors = []
        inventory = set()
        with open(path) as trace:
            for line in trace:
                if line.startswith(("A2_MAXIMA_CURSOR ", "A2_MAXIMA_ENDPOINT_SPAN ")):
                    cursors.append(line.strip())
                elif line.startswith(PREFIX + " "):
                    _, kind, row, index, *_ = line.split()
                    inventory.add((kind, int(row), int(index)))
        if cursors != CURSORS:
            raise ValueError(f"{path}: wrong maxima cursors: {cursors}")
        for k, counts in (
            ("point", (20, 23, 17)),
            ("endpoint", (40, 204, 40)),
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
    if slots != {0: 83, 1: 198, 2: 54}:
        raise ValueError(f"Incomplete maxima relation support: {slots}")
    for k, count in sorted(Counter(k for k, _, _ in rust).items()):
        print(f"A2_MAXIMA_{k.upper()}={count} MATCH")
    print("A2_MAXIMA_DIFFERENTIAL=PASS")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: compare_a2_maxima.py RUST_TRACE CPP_TRACE")
    compare(*sys.argv[1:])
