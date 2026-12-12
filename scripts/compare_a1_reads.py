#!/usr/bin/env python3
"""Compare ordered A1 functional-read coefficients with pinned C++."""

import re
import struct
import sys

WIDTHS = (65536,) * 3 + (1024,) * 8 + (65536,) * 10 + (16384,) * 3
RECORD = re.compile(r"A1_PHI (\d+) (\d+) Ext3\(\[Fp\((\d+)\), Fp\((\d+)\), Fp\((\d+)\)\]\)")
FIELD = struct.Struct("<QQQ")


def compare(rust_path, cpp_path):
    expected = ((family, row) for family, width in enumerate(WIDTHS) for row in range(width))
    with open(rust_path) as rust, open(cpp_path, "rb") as cpp:
        for line in rust:
            if not line.startswith("A1_PHI "):
                continue
            match = RECORD.fullmatch(line.rstrip())
            if match is None:
                raise ValueError(f"Malformed coefficient: {line.rstrip()}")
            family, row, *limbs = map(int, match.groups())
            if next(expected, None) != (family, row):
                raise ValueError(f"Unexpected functional-read index {(family, row)}")
            if FIELD.pack(*limbs) != cpp.read(FIELD.size):
                raise ValueError(f"Coefficient mismatch at family {family}, row {row}")
        if next(expected, None) is not None or cpp.read(1):
            raise ValueError("Incomplete functional-read comparison")
    print(f"A1_READS_DIFFERENTIAL=PASS families={len(WIDTHS)} coefficients={sum(WIDTHS)}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: compare_a1_reads.py RUST_TRACE CPP_BINARY_TRACE")
    compare(*sys.argv[1:])
