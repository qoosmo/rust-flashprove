#!/usr/bin/env python3
"""Compare H functional reads and matrix ties against pinned C++."""

import argparse
import gzip
import sys
from collections import Counter
from itertools import zip_longest
from pathlib import Path


def records(path):
    with (gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb")) as log:
        yield from (line.strip() for line in log if line.startswith(b"H_READ_"))


def streamed_records(path):
    prefixes = (b"H_", b"FF_SMALLNESS", b"FF_FUNCTIONAL", b"AUDIT_EXIT=", b"MIG01_INFERENCE_REPLAY_ERROR")
    with gzip.open(path, "wb", compresslevel=1) as remainder:
        for line in sys.stdin.buffer:
            if line.startswith(b"H_READ_"):
                yield line.strip()
            elif line.startswith(prefixes):
                remainder.write(line)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    parser.add_argument("--stream-remainder", type=Path,
                        help="read Rust from stdin and save the other H diagnostics as gzip")
    args = parser.parse_args()
    rust_records = streamed_records(args.stream_remainder) if args.stream_remainder else records(args.rust)
    tied = []
    reads = []
    seen = set()
    values = Counter()
    expected = Counter(combination=128)
    plan_seen = chi_seen = False
    for i, (rust, cpp) in enumerate(zip_longest(rust_records, records(args.cpp))):
        if rust != cpp:
            raise SystemExit(f"record {i}: Rust {rust!r} != C++ {cpp!r}")
        kind, *fields = rust.split()
        if kind == b"H_READ_PLAN":
            round_number, slots, claims = map(int, fields)
            if plan_seen or round_number < 47457 or slots <= 2168 or claims != 297:
                raise SystemExit(f"invalid settlement plan: {fields}")
            plan_seen = True
        elif kind == b"H_READ_CHI":
            limbs = tuple(map(int, fields))
            if chi_seen or len(limbs) != 3 or not any(limbs):
                raise SystemExit(f"invalid settlement challenge: {fields}")
            chi_seen = True
        elif kind == b"H_READ_TIE":
            matrix, exponent, low, high, digits, rows, columns = map(int, fields)
            tied.append(matrix)
            expected.update(constant=1, low=digits, high=digits, symbol_row=rows, symbol_col=columns)
            if high - low != 385024 or exponent < 297:
                raise SystemExit(f"invalid tie geometry: {fields}")
        elif kind == b"H_READ_ROW":
            index, matrix, _, exponent, low, high, width, _ = map(int, fields)
            reads.append(index)
            expected.update(constant=1, low=width, high=width)
            if high - low != 385024 or matrix not in range(8) or exponent != 24641833 + 128 * index:
                raise SystemExit(f"invalid read geometry: {fields}")
        elif kind == b"H_READ_U3":
            index, *limbs = map(int, fields)
            if index in seen or not any(limbs):
                raise SystemExit(f"duplicate or zero-weight U3 address: {index}")
            seen.add(index)
        elif kind == b"H_READ_VALUE":
            values[fields[0].decode()] += 1
        else:
            raise SystemExit(f"unexpected record: {rust!r}")
    if not plan_seen or not chi_seen:
        raise SystemExit("missing settlement boundary or challenge")
    if tied != list(range(8)) or reads != list(range(93)):
        raise SystemExit("incomplete matrix tie or read inventory")
    if values != expected or seen != set(range(61680)):
        raise SystemExit("incomplete coefficient inventory or U3 coverage")
    print(
        "H_FUNCTIONAL_READ_DIFFERENTIAL=PASS reads=93 u3_entries=61680 "
        f"ties=8 coefficients={sum(values.values()) + len(seen)}"
    )


if __name__ == "__main__":
    main()
