#!/usr/bin/env python3
"""Compare HEAD code-switch draws, folded symbols and admitted head rows."""

import argparse
from itertools import zip_longest
from pathlib import Path


def records(path):
    with path.open("rb") as log:
        yield from (line.strip() for line in log if line.startswith(b"HEAD_CS_TRACE_"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    draws = []
    symbols = []
    carried = []
    handoffs = []
    oracles = []
    for i, (rust, cpp) in enumerate(zip_longest(records(args.rust), records(args.cpp))):
        if rust != cpp:
            raise SystemExit(f"record {i}: Rust {rust!r} != C++ {cpp!r}")
        fields = rust.split()
        kind = fields[0]
        if kind == b"HEAD_CS_TRACE_DRAW":
            draws.append(tuple(map(int, fields[1:])))
        elif kind == b"HEAD_CS_TRACE_VALUE":
            record = tuple(map(int, fields[2:]))
            if fields[1] == b"symbol":
                symbols.append(record)
            elif fields[1] == b"carry":
                carried.append(record)
            else:
                raise SystemExit(f"invalid value kind: {rust!r}")
        elif kind == b"HEAD_CS_TRACE_HANDOFF":
            handoffs.append(tuple(map(int, fields[1:])))
        elif kind == b"HEAD_CS_TRACE_ORACLE":
            oracles.append(tuple(map(int, fields[1:])))
        else:
            raise SystemExit(f"unexpected record: {rust!r}")

    if len(draws) != 219 or [i for i, _ in draws] != list(range(len(draws))):
        raise SystemExit("incomplete draw sequence")
    if [(i, j) for i, j, *_ in symbols] != [
        (i, j) for i in range(len(draws)) for j in range(6)
    ]:
        raise SystemExit("incomplete opened symbol matrix")
    if [i for i, *_ in carried] != list(range(len(carried))) or len(carried) != 2 + len(symbols):
        raise SystemExit("incomplete admitted rows")
    if [k for _, k, *_ in carried] != [0] * 2 + [2] * len(symbols):
        raise SystemExit("invalid admitted row order")
    if [r[2:] for r in carried[2:]] != [s[2:] for s in symbols]:
        raise SystemExit("generator targets differ from opened symbols")
    if handoffs != [(46290, 24, 179, 182, len(carried))] or [
        (i, oracle) for i, oracle, *_ in oracles
    ] != list(enumerate(range(179, 183))):
        raise SystemExit(f"unexpected head handoff {handoffs}")
    print(
        f"HEAD_CS_DIFFERENTIAL=PASS draws={len(draws)} symbols={len(symbols)} "
        f"admitted_rows={len(carried)} destination_oracles={len(oracles)}"
    )


if __name__ == "__main__":
    main()
