#!/usr/bin/env python3
"""Compare H FOLD polynomials, mask rows, and carried form evaluations."""

import argparse
from itertools import zip_longest
from pathlib import Path


def records(path):
    with path.open("rb") as log:
        yield from (line.strip() for line in log if line.startswith(b"H_FOLD_TRACE_"))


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
        if fields[0] == b"H_FOLD_TRACE_VALUE":
            kind, row, index = fields[1:4]
            key = kind, int(row), int(index)
            if key in values:
                raise SystemExit(f"duplicate value {key}")
            values[key] = tuple(map(int, fields[4:]))
        else:
            headers.append(rust)
    if len(headers) != 3:
        raise SystemExit(f"unexpected head FOLD headers: {headers}")
    start, k, h = map(int, headers[0].split()[1:])
    if start != 48227 or not 0 < k < 24 or h != 0:
        raise SystemExit(f"unexpected head FOLD entry: {headers[0]}")
    if headers[1] != f"H_FOLD_TRACE_CARRY {start + k + 1} 182 2 0 0".encode():
        raise SystemExit(f"unexpected head FOLD carry: {headers[1]}")
    oracle, bits = map(int, headers[2].split()[1:])
    if oracle != 0 or not 1 < bits < 32:
        raise SystemExit(f"unexpected head FOLD form: {headers[2]}")
    forms = [(oracle, bits)]
    expected = {(kind, 0, 0) for kind in (b"sigma", b"epsilon", b"bat", b"initial", b"final")}
    expected.update((kind, j, 0) for j in range(k) for kind in (b"c0", b"c1", b"c2", b"gamma", b"target"))
    expected.update((b"mask", row, j) for row in range(2) for j in range(8192))
    for oracle, bits in forms:
        expected.update((b"coefficient", oracle, j) for j in (0, 1, (1 << bits) // 2, (1 << bits) - 1))
        expected.update((b"mle", oracle, j) for j in range(2))
    if values.keys() != expected or values[b"final", 0, 0] != values[b"target", k - 1, 0]:
        raise SystemExit("incomplete FOLD trace or incorrect final target")
    print(f"H_FOLD_DIFFERENTIAL=PASS polynomials={k} masks=16384 coefficient_probes=4 form_evaluations=2 next_round={start + k + 1}")


if __name__ == "__main__":
    main()
