#!/usr/bin/env python3
"""Exact differential for the full-size non-embedding G2 weight merge."""

import re
import sys

P = 2**64 - 2**32 + 1
LIMB = re.compile(r"Fp\((\d+)\)")


def read(path, side):
    records = {}
    active = side == "CPP"
    prefix = f"MERGE_{side} "
    with open(path) as trace:
        for line in trace:
            if not active:
                active = line.startswith("G2_PUBLIC_JOIN_HANDOFF ")
                continue
            if line.startswith(prefix):
                _, kind, index, rest = line.split(maxsplit=3)
                key = kind, int(index)
                values = tuple(map(int, LIMB.findall(rest) if side == "RUST" else rest.split()))
                if len(values) != 3 or any(x < 0 or x >= P for x in values):
                    raise ValueError(f"Invalid coefficient at {key}")
            elif line.startswith("MERGE_SLOT "):
                key = "outgoing_slot", 0
                values = int(line.split()[1]),
            elif line.startswith("MERGE_CLAIM "):
                _, index, slot = line.split()
                key = "claim", int(index)
                values = int(slot),
            else:
                continue
            if key in records:
                raise ValueError(f"Duplicate merge record: {key}")
            records[key] = values
    return records


def main(rust_path, cpp_path):
    rust = read(rust_path, "RUST")
    cpp = read(cpp_path, "CPP")
    for key in sorted(rust.keys() | cpp.keys()):
        if rust.get(key) != cpp.get(key):
            raise ValueError(f"{key}: Rust {rust.get(key)} != C++ {cpp.get(key)}")
    for kind, count in (("point", 18), ("claim", 32), ("coefficient", 32)):
        if {i for name, i in rust if name == kind} != set(range(count)):
            raise ValueError(f"Incomplete {kind} records")
    for kind in ("row_constant", "fvp", "beta"):
        if (kind, 0) not in rust:
            raise ValueError(f"Missing {kind}")
    if [rust["claim", i][0] for i in range(32)] != list(range(2514, 2546)):
        raise ValueError("Unexpected STACK claim span")
    if rust.get(("outgoing_slot", 0)) != (2694,):
        raise ValueError("Unexpected outgoing slot")
    slots = {i for kind, i in rust if kind == "row_slot"}
    if slots != set(range(2514, 2546)) | set(range(2656, 2694)):
        raise ValueError("Unexpected affine slot support")
    print(f"G2_MERGE_DIFFERENTIAL=PASS records={len(rust)} affine_coefficients={len(slots)}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: compare_g2_weight_merge.py RUST_TRACE CPP_TRACE")
    main(*sys.argv[1:])
