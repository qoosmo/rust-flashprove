#!/usr/bin/env python3
"""Compare exact, unbatched A1 ZZ and BZ rank-one factors and affine rows."""

import argparse
from collections import Counter
from itertools import zip_longest
from pathlib import Path


def records(path):
    with path.open("rb") as log:
        yield from (line.strip() for line in log if line.startswith(b"A1_BINDING_"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    counts = Counter()
    terms = []
    for i, (rust, cpp) in enumerate(zip_longest(records(args.rust), records(args.cpp))):
        if rust != cpp:
            raise SystemExit(f"record {i}: Rust {rust!r} != C++ {cpp!r}")
        kind, *fields = rust.split()
        counts[kind] += 1
        if kind == b"A1_BINDING_TERM":
            terms.append(tuple(fields))
    expected = [
        (b"0", b"ZZ", b"0", b"128", b"221184"),
        (b"0", b"ZZ", b"221184", b"128", b"221184"),
        *((str(i).encode(), b"BZ", b"0", b"32", b"2048") for i in range(1, 4)),
    ]
    if terms != expected or any(counts[k] != n for k, n in {
        b"A1_BINDING_ROW": 4,
        b"A1_BINDING_R": 352,
        b"A1_BINDING_C": 448512,
        b"A1_BINDING_PLAN": 1,
    }.items()):
        raise SystemExit(f"incomplete binding trace: {counts}")
    print(
        "A1_DIGIT_BINDINGS_DIFFERENTIAL=PASS rows=4 terms=5 "
        f"row_weights=352 column_weights=448512 slot_coefficients={counts[b'A1_BINDING_SLOT']}"
    )


if __name__ == "__main__":
    main()
