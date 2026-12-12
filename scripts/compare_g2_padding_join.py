#!/usr/bin/env python3
"""Compare the full-size G2 public padding join with pinned C++."""

import sys
from collections import Counter

P = 2**64 - 2**32 + 1


def read(path, prefix):
    values = {}
    with open(path) as source:
        for line in source:
            if not line.startswith(prefix):
                continue
            tag, *fields = line.split()
            tag = tag.removeprefix(prefix)
            if tag == "_SEG":
                row, call, name, moe = fields
                key = "segment", int(row)
                value = int(call), name, int(moe)
            elif tag == "_COL":
                segment, position, column, *limbs = map(int, fields)
                key = "column", segment, position
                if len(limbs) != 3:
                    raise ValueError(f"Invalid column coefficient: {key}")
                value = column, *limbs
            elif tag == "_TREE":
                tree, count = map(int, fields)
                key = "tree", tree
                value = count,
            elif not tag:
                kind, index, *limbs = fields
                key = kind, int(index)
                value = tuple(map(int, limbs))
            else:
                raise ValueError(f"Unexpected trace record: {line.rstrip()}")
            if key in values:
                raise ValueError(f"Duplicate trace record: {key}")
            if key[0] not in ("segment", "tree"):
                limbs = value[-3:]
                if len(limbs) != 3 or any(x < 0 or x >= P for x in limbs):
                    raise ValueError(f"Invalid field coefficient: {key}")
            values[key] = value
    return values


def main(rust_path, cpp_path):
    rust = read(rust_path, "G2_JOIN_RUST")
    cpp = read(cpp_path, "G2_JOIN_CPP")
    for key in rust.keys() | cpp.keys():
        if rust.get(key) != cpp.get(key):
            raise ValueError(f"{key}: Rust {rust.get(key)} != C++ {cpp.get(key)}")
    counts = Counter(key[0] for key in rust)
    expected = Counter(pad=8, segment=34, column=209991, tree=16, constant=1, start=1)
    for kind, count in expected.items():
        if counts[kind] != count:
            raise ValueError(f"{kind}: expected {count}, got {counts[kind]}")
    if counts["slot"] == 0:
        raise ValueError("Missing terminal slot coefficients")
    for kind, count in sorted(counts.items()):
        print(f"G2_JOIN_{kind.upper()}={count} MATCH")
    print("G2_PADDING_JOIN_DIFFERENTIAL=PASS")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: compare_g2_padding_join.py RUST_TRACE CPP_TRACE")
    main(*sys.argv[1:])
