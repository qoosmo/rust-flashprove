#!/usr/bin/env python3
"""Compare G1 FOLD polynomials, mask rows, and carried form evaluations."""

import argparse
from itertools import zip_longest
from pathlib import Path


def records(path):
    with path.open("rb") as log:
        yield from (line.strip() for line in log if line.startswith(b"G1_FOLD_TRACE_"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    headers = []
    values = {}
    for i, (rust, cpp) in enumerate(zip_longest(records(args.rust), records(args.cpp))):
        if rust != cpp:
            raise SystemExit(f"record {i}: Rust {rust!r} != C++ {cpp!r}")
        fields = rust.split()
        if fields[0] == b"G1_FOLD_TRACE_VALUE":
            kind, row, index = fields[1:4]
            key = kind, int(row), int(index)
            if key in values:
                raise SystemExit(f"duplicate value {key}")
            values[key] = tuple(map(int, fields[4:]))
        else:
            headers.append(rust)
    forms = [(0, 22), (17, 26), (18, 24)]
    expected_headers = [b"G1_FOLD_TRACE_START 5829 8 0", b"G1_FOLD_TRACE_CARRY 5838 19 2 2 12"]
    expected_headers.extend(f"G1_FOLD_TRACE_FORM {oracle} {bits}".encode() for oracle, bits in forms)
    if headers != expected_headers:
        raise SystemExit(f"unexpected FOLD geometry: {headers}")
    expected = {(kind, 0, 0) for kind in (b"sigma", b"epsilon", b"bat", b"initial", b"final")}
    expected.update((kind, j, 0) for j in range(8) for kind in (b"c0", b"c1", b"c2", b"gamma", b"target"))
    expected.update((b"mask", row, j) for row in range(2) for j in range(8192))
    for oracle, bits in forms:
        expected.update((b"coefficient", oracle, j) for j in (0, 1, (1 << bits) // 2, (1 << bits) - 1))
        expected.update((b"mle", oracle, j) for j in range(2))
    if values.keys() != expected or values[b"final", 0, 0] != values[b"target", 7, 0]:
        raise SystemExit("incomplete FOLD trace or incorrect final target")
    print("G1_FOLD_DIFFERENTIAL=PASS polynomials=8 masks=16384 coefficient_probes=12 form_evaluations=6")


if __name__ == "__main__":
    main()
