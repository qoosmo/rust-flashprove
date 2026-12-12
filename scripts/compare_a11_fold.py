#!/usr/bin/env python3
"""Compare A11 FOLD polynomials, mask rows, and carried form evaluations."""

import argparse
from itertools import zip_longest
from pathlib import Path


def records(path):
    with path.open("rb") as log:
        yield from (line.strip() for line in log if line.startswith(b"A11_FOLD_TRACE_"))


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
        if fields[0] == b"A11_FOLD_TRACE_VALUE":
            kind, row, index = fields[1:4]
            key = kind, int(row), int(index)
            if key in values:
                raise SystemExit(f"duplicate value {key}")
            values[key] = tuple(map(int, fields[4:]))
        else:
            headers.append(rust)
    forms = [(0, 22), (174, 24)]
    expected_headers = [b"A11_FOLD_TRACE_START 46279 7 0", b"A11_FOLD_TRACE_CARRY 46287 176 2 1 3"]
    expected_headers.extend(f"A11_FOLD_TRACE_FORM {oracle} {bits}".encode() for oracle, bits in forms)
    if headers != expected_headers:
        raise SystemExit(f"unexpected FOLD geometry: {headers}")
    expected = {(kind, 0, 0) for kind in (b"sigma", b"epsilon", b"bat", b"initial", b"final")}
    expected.update((kind, j, 0) for j in range(7) for kind in (b"c0", b"c1", b"c2", b"gamma", b"target"))
    expected.update((b"mask", row, j) for row in range(2) for j in range(8192))
    for oracle, bits in forms:
        expected.update((b"coefficient", oracle, j) for j in (0, 1, (1 << bits) // 2, (1 << bits) - 1))
        expected.update((b"mle", oracle, j) for j in range(2))
    if values.keys() != expected or values[b"final", 0, 0] != values[b"target", 6, 0]:
        raise SystemExit("incomplete FOLD trace or incorrect final target")
    print("A11_FOLD_DIFFERENTIAL=PASS polynomials=7 masks=16384 coefficient_probes=8 form_evaluations=4")


if __name__ == "__main__":
    main()
