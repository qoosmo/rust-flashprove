#!/usr/bin/env python3
"""Compare every normalized rank-one factor in the G1 physical REQ equation."""

import argparse
from collections import Counter
from pathlib import Path


def inventory(log):
    terms = {}
    ends = []
    while line := log.readline():
        if line.startswith(b"G1_REQ_TERM "):
            born, array, ordinal, rows, columns = line.split()[1:]
            key = int(born), array, int(ordinal)
            dims = int(rows), int(columns)
            if key in terms or min(dims) <= 0:
                raise SystemExit(f"{log.name}: invalid term {key}")
            terms[key] = dims, log.tell()
            for _ in range(sum(dims)):
                if not log.readline().startswith(b"G1_REQ_VALUE "):
                    raise SystemExit(f"{log.name}: truncated factors for {key}")
        elif line.startswith(b"G1_REQ_END "):
            ends.append(int(line.split()[1]))
    counts = Counter((born, array) for born, array, _ in terms)
    expected = {(2, b"U3"): 1, (2, b"ZZ"): 4, (2, b"BZ"): 3, (0, b"M7"): 1}
    expected.update({(2, f"M{i}".encode()): 1 for i in range(8)})
    if ends != [17] or counts != expected:
        raise SystemExit(f"{log.name}: unexpected term inventory {counts}")
    for (born, array), count in counts.items():
        if any((born, array, j) not in terms for j in range(count)):
            raise SystemExit(f"{log.name}: missing ordinal for {(born, array)}")
    return terms


def compare(rust, cpp):
    rust_terms = inventory(rust)
    cpp_terms = inventory(cpp)
    count = 0
    for key, (dims, rust_offset) in sorted(rust_terms.items()):
        cpp_dims, cpp_offset = cpp_terms[key]
        if dims != cpp_dims:
            raise SystemExit(f"{key}: Rust dimensions {dims} != C++ {cpp_dims}")
        rust.seek(rust_offset)
        cpp.seek(cpp_offset)
        for i in range(sum(dims)):
            lhs, rhs = rust.readline(), cpp.readline()
            if lhs != rhs:
                axis, index = ("row", i) if i < dims[0] else ("column", i - dims[0])
                raise SystemExit(f"{key} {axis} {index}: Rust {lhs.strip()!r} != C++ {rhs.strip()!r}")
        count += sum(dims)
    print(f"G1_PHYSICAL_REQ_DIFFERENTIAL=PASS arrays=12 terms=17 factor_coefficients={count}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    with args.rust.open("rb") as rust, args.cpp.open("rb") as cpp:
        compare(rust, cpp)


if __name__ == "__main__":
    main()
