#!/usr/bin/env python3
"""Compare the A2 leaf handoff with the pinned C++ verifier."""
import sys
from collections import Counter

from compare_g1_forest import read

PREFIX = "A2_LEAF_VALUE"
CURSOR = "A2_LEAF_CURSOR 10681 1812 1811"


def compare(rust_path, cpp_path):
    for path in (rust_path, cpp_path):
        with open(path) as trace:
            cursors = [line.strip() for line in trace if line.startswith("A2_LEAF_CURSOR ")]
        if cursors != [CURSOR]:
            raise ValueError(f"{path}: unexpected leaf handoff {cursors}")
    rust = read(rust_path, PREFIX)
    cpp = read(cpp_path, PREFIX)
    for key in sorted(rust.keys() | cpp.keys()):
        if rust.get(key) != cpp.get(key):
            raise ValueError(f"{key}: Rust {rust.get(key)} != C++ {cpp.get(key)}")
    for kind, rows, width in (
        ("point", 2, 23),
        ("leaf_scale", 1, 1),
        ("constant", 4, 1),
        ("row", 3, 16384),
        ("column", 3, 512),
    ):
        expected = {(r, j) for r in range(rows) for j in range(width)}
        if {(r, j) for k, r, j in rust if k == kind} != expected:
            raise ValueError(f"Incomplete {kind} inventory")
    slot_counts = Counter(r for kind, r, _ in rust if kind == "slot")
    if slot_counts != {0: 44, 1: 1, 3: 49}:
        raise ValueError(f"Incomplete affine slot inventory: {slot_counts}")
    if rust.get(("slot", 1, 1811)) != (1, 0, 0):
        raise ValueError("Missing multiplicity-bit slot binding")
    for kind, count in sorted(Counter(k for k, _, _ in rust).items()):
        print(f"A2_LEAF_{kind.upper()}={count} MATCH")
    print("A2_LEAF_DIFFERENTIAL=PASS")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: compare_a2_leaf.py RUST_TRACE CPP_TRACE")
    compare(*sys.argv[1:])
