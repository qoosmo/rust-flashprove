#!/usr/bin/env python3
"""Compare exact, unbatched full-size head ZZ and BZ rank-one factors and affine rows."""

import argparse
from collections import Counter
from itertools import zip_longest
from pathlib import Path


def records(path):
    with path.open("rb") as log:
        yield from (line.strip() for line in log if line.startswith(b"H_BINDING_"))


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
        if kind == b"H_BINDING_TERM":
            terms.append(tuple(fields))
    expected = [
        (b"0", b"ZZ", b"0", b"128", b"385024"),
        (b"0", b"ZZ", b"385024", b"128", b"385024"),
        *((str(i).encode(), b"BZ", b"0", b"32", b"2048") for i in range(1, 4)),
    ]
    if terms != expected or any(counts[k] != n for k, n in {
        b"H_BINDING_ROW": 4,
        b"H_BINDING_SLOT": 33,
        b"H_BINDING_R": 352,
        b"H_BINDING_C": 776192,
    }.items()):
        raise SystemExit(f"incomplete binding trace: {counts}")
    print(
        "H_DIGIT_BINDINGS_DIFFERENTIAL=PASS rows=4 terms=5 "
        f"row_weights=352 column_weights=776192 slot_coefficients={counts[b'H_BINDING_SLOT']}"
    )


if __name__ == "__main__":
    main()
