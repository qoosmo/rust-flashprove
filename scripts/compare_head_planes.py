#!/usr/bin/env python3
"""Exact full-size head plane comparison against a pinned C++ trace."""

import sys
from collections import Counter

P = 2**64 - 2**32 + 1


def read(path, prefix):
    records = {}
    with open(path) as source:
        for line in source:
            if not line.startswith(prefix + " "):
                continue
            _, kind, row, index, *limbs = line.split()
            key = kind, int(row), int(index)
            value = tuple(map(int, limbs))
            if len(value) != 3 or any(x < 0 or x >= P for x in value):
                raise ValueError(f"Invalid field value at {key}")
            if key in records and kind not in ("slot", "u3"):
                raise ValueError(f"Duplicate {kind} at {key}")
            existing = records.get(key, (0, 0, 0))
            records[key] = tuple((x + y) % P for x, y in zip(existing, value))
    return {k: v for k, v in records.items() if k[0] in ("point", "constant") or any(v)}


def main(rust_path, cpp_path):
    rust = read(rust_path, "HEAD_PLANES_RUST")
    cpp = read(cpp_path, "HEAD_PLANES_CPP")
    for key in sorted(rust.keys() | cpp.keys()):
        if rust.get(key) != cpp.get(key):
            raise ValueError(f"{key}: Rust {rust.get(key)} != C++ {cpp.get(key)}")
    counts = Counter(kind for kind, _, _ in rust)
    expected_points = {(r, j) for r, n in enumerate((31, 24, 24, 24)) for j in range(n)}
    if {(r, j) for kind, r, j in rust if kind == "point"} != expected_points:
        raise ValueError("Incomplete forest point inventory")
    if {r for kind, r, _ in rust if kind == "constant"} != set(range(85)):
        raise ValueError("Incomplete forest equation inventory")
    if counts["u3"] != 1152:
        raise ValueError("Incomplete U3 plane support")
    for kind in ("point", "constant", "slot", "u3"):
        print(f"HEAD_PLANES_{kind.upper()}={counts[kind]} MATCH")
    print("HEAD_PLANES_DIFFERENTIAL=PASS")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: compare_head_planes.py RUST_TRACE CPP_TRACE")
    main(*sys.argv[1:])
