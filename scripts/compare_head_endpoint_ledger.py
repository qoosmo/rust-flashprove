#!/usr/bin/env python3
"""Compare normalized head endpoint and ledger equations against C++."""

import argparse
import gzip
from collections import Counter
from pathlib import Path

P = (1 << 64) - (1 << 32) + 1
PREFIX = b"H_NORM_EQUATION_TRACE "


def read_trace(path):
    terms = {}
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as lines:
        for line in lines:
            if not line.startswith(PREFIX):
                continue
            group, row, kind, index, *limbs = line[len(PREFIX):].split()
            row, index = int(row), int(index)
            value = tuple(map(int, limbs))
            if kind not in (b"constant", b"slot", b"u3") or index < 0:
                raise SystemExit(f"{path}: invalid coefficient coordinate {line!r}")
            if len(value) != 3 or any(not 0 <= x < P for x in value):
                raise SystemExit(f"{path}: noncanonical coefficient {line!r}")
            key = group, row, kind, index
            if kind == b"constant" and key in terms:
                raise SystemExit(f"{path}: duplicate constant {key!r}")
            before = terms.get(key, (0, 0, 0))
            terms[key] = tuple((a + b) % P for a, b in zip(before, value))
    return {k: v for k, v in terms.items() if k[2] == b"constant" or any(v)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    rust, cpp = map(read_trace, (args.rust, args.cpp))
    expected = {(group, i, b"constant", 0) for group, count in (
        (b"endpoint", 4), (b"ledger", 22)
    ) for i in range(count)}
    if {key for key in rust if key[2] == b"constant"} != expected:
        raise SystemExit("incomplete endpoint or ledger constants")
    for key in sorted(rust.keys() | cpp.keys()):
        if rust.get(key) != cpp.get(key):
            raise SystemExit(f"{key!r}: Rust {rust.get(key)!r}, C++ {cpp.get(key)!r}")
    counts = Counter((group, kind) for group, _, kind, _ in rust)
    if counts[b"endpoint", b"u3"] != 800 or counts[b"ledger", b"u3"] == 0:
        raise SystemExit("incomplete endpoint or ledger U3 support")
    print(
        "H_ENDPOINT_LEDGER_DIFFERENTIAL=PASS endpoints=4 ledger=22 "
        f"endpoint_u3={counts[b'endpoint', b'u3']} ledger_u3={counts[b'ledger', b'u3']} "
        f"slots={counts[b'endpoint', b'slot'] + counts[b'ledger', b'slot']}"
    )


if __name__ == "__main__":
    main()
