#!/usr/bin/env python3
"""Compare the full-size head matrix plan and every received ternary coefficient."""

import argparse
import gzip
import hashlib
from pathlib import Path


def read_trace(path):
    plans = []
    matrices = []
    trits = bytearray()
    with (gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb")) as log:
        for line in log:
            if line.startswith(b"H_SMALLNESS_TRACE_PLAN "):
                plans.append(tuple(map(int, line.split()[1:])))
            elif line.startswith(b"H_SMALLNESS_TRACE_MATRIX "):
                index, name, *geometry = line.split()[1:]
                matrices.append((int(index), name, *map(int, geometry)))
            elif line.startswith(b"H_SMALLNESS_TRACE_TRITS "):
                _, offset, digits = line.split()
                if int(offset) != len(trits) or not digits or digits.translate(None, b"012"):
                    raise SystemExit(f"{path}: invalid trit chunk at {offset.decode()}")
                trits.extend(digits)

    rows = columns = 0
    names = [b"hf0", b"hf1", b"hf2", b"hf3", b"hd", b"hr", b"bH", b"xbL"]
    if [matrix[1] for matrix in matrices] != names:
        raise SystemExit(f"{path}: incomplete matrix inventory")
    for i, (index, _, m, k, row_first, col_first) in enumerate(matrices):
        if (index, row_first, col_first) != (i, rows, columns) or min(m, k) < 1:
            raise SystemExit(f"{path}: invalid matrix layout at {i}")
        rows += m
        columns += k
    if plans != [(len(names), rows, columns, 128, len(trits))] or len(trits) != 128 * columns:
        raise SystemExit(f"{path}: inconsistent plan totals")
    return matrices, trits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    rust_matrices, rust_trits = read_trace(args.rust)
    cpp_matrices, cpp_trits = read_trace(args.cpp)
    if rust_matrices != cpp_matrices:
        raise SystemExit(f"matrix mismatch: Rust {rust_matrices} != C++ {cpp_matrices}")
    if rust_trits != cpp_trits:
        first = next(i for i, (a, b) in enumerate(zip(rust_trits, cpp_trits)) if a != b)
        raise SystemExit(f"trit mismatch at index {first}")
    digest = hashlib.sha256(rust_trits).hexdigest()
    print(f"H_SMALLNESS_DIFFERENTIAL=PASS matrices={len(rust_matrices)} trits={len(rust_trits)} sha256={digest}")


if __name__ == "__main__":
    main()
