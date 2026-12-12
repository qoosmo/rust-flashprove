#!/usr/bin/env python3
"""Compare the ordered G2 affine settlement and logical U3 coefficients."""

import argparse
import gzip
from itertools import zip_longest
from pathlib import Path


def records(path):
    with (gzip.open(path, "rb") if path.suffix == ".gz" else path.open("rb")) as log:
        yield from (line.strip() for line in log if line.startswith(b"G2_BATCH_"))


def compare(rust_path, cpp_path):
    headers = []
    scalars = []
    masks = u3 = 0
    for i, (rust, cpp) in enumerate(zip_longest(records(rust_path), records(cpp_path))):
        if rust != cpp:
            raise SystemExit(f"record {i}: Rust {rust!r} != C++ {cpp!r}")
        fields = rust.split()
        if fields[0] != b"G2_BATCH_VALUE":
            headers.append(fields)
            continue
        _, kind, index, *limbs = fields
        j = int(index)
        zero = not any(map(int, limbs))
        if kind == b"mask":
            if j != masks or zero != (j == 2694):
                raise SystemExit(f"invalid mask at slot {j}")
            masks += 1
        elif kind == b"u3":
            if j != u3 or zero:
                raise SystemExit(f"invalid U3 coefficient at column {j}")
            u3 += 1
        else:
            scalars.append((kind, j))
    if headers != [b"G2_BATCH_INVENTORY 801 4058".split(), b"G2_BATCH_U3_LENGTH 407226".split()]:
        raise SystemExit(f"invalid ordered batch headers: {headers}")
    if scalars != [(kind, 0) for kind in (b"chi", b"raw", b"shift", b"constant", b"target")]:
        raise SystemExit(f"incomplete scalar inventory: {scalars}")
    if (masks, u3) != (4058, 407226):
        raise SystemExit(f"incomplete coefficient inventory: masks={masks} u3={u3}")
    print(f"G2_ORDERED_SETTLEMENT_DIFFERENTIAL=PASS claims=801 masks={masks} u3={u3} scalars=5")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    compare(args.rust, args.cpp)


if __name__ == "__main__":
    main()
