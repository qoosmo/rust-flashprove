#!/usr/bin/env python3
"""Compare every full-size head functional and request-coverage coefficient."""

import argparse
import gzip
from itertools import zip_longest
from pathlib import Path

P = (1 << 64) - (1 << 32) + 1
PREFIX = b"H_FUNCTIONAL_TRACE_"
TABLES = [
    *((name, m, 4816, 65536, 1)
      for name in (b"hf@Z", b"hf@phiZ") for m in range(4)),
    (b"xbL@Z_V", 7, 400, 65536, 1),
    (b"xbL@Y_N", 7, 400, 65536, 1),
    (b"hd@zt_FC", 4, 10240, 1024, 16),
    (b"hd@r_H", 4, 10240, 1024, 16),
    *((name, 5, 120, 1024, 8) for name in (
        b"hr@zt_ROW", b"hr@P_V", b"hr@r_tV", b"hr@rt_N", b"hr@phiC", b"hr@rhoC"
    )),
    *((name, 6, 384, 32768, 1) for name in (b"bH-bits-0", b"bH-bits-1", b"bH-pin")),
]


def records(path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as stream:
        for line in stream:
            if line.startswith(PREFIX):
                kind, *fields = line.split()
                yield kind[len(PREFIX):], fields


def checked(path, key):
    first = 0
    table_index = 0
    index = 0
    phi_tables = 0
    positions = []
    head = []
    for kind, fields in records(path):
        if kind != key:
            continue
        if kind == b"TABLE":
            ident, name, matrix, offset, length, run, segments = fields
            expected = TABLES[table_index]
            observed = (name, *map(int, (matrix, length, run, segments)))
            if int(ident) != table_index or int(offset) != first or observed != expected:
                raise SystemExit(f"{path}: invalid table geometry at {table_index}")
            first += int(length)
            table_index += 1
        elif kind == b"PHI":
            ident, coordinate, *limbs = map(int, fields)
            if ident != phi_tables or coordinate != index:
                raise SystemExit(f"{path}: incomplete phi at {phi_tables}/{index}")
            if len(limbs) != 3 or any(not 0 <= limb < P for limb in limbs):
                raise SystemExit(f"{path}: invalid phi at {ident}/{coordinate}")
            index += 1
            if index == TABLES[phi_tables][3]:
                index = 0
                phi_tables += 1
        elif kind == b"COST":
            positions.append(tuple(map(int, fields)))
        else:
            head.append(tuple(map(int, fields)))
        yield fields
    if key == b"TABLE" and (first, table_index) != (61680, 21):
        raise SystemExit(f"{path}: incomplete U3 table coverage")
    if key == b"PHI" and (phi_tables, index) != (21, 0):
        raise SystemExit(f"{path}: incomplete phi coefficient inventory")
    if key == b"COST":
        if len(positions) != 1024:
            raise SystemExit(f"{path}: incomplete request coverage")
        for i, (t, token, on, cost, win) in enumerate(positions):
            if (t, on, cost) != (i, int(i >= 23), int(23 <= i < 1023)):
                raise SystemExit(f"{path}: invalid request coverage at {i}")
            if token >= 202048 or win >= 202048 or (i < 23 and win != 0):
                raise SystemExit(f"{path}: invalid request token at {i}")
            if 23 <= i < 1023 and win != positions[i + 1][1]:
                raise SystemExit(f"{path}: invalid shifted token at {i}")
    if key == b"ERC" and (len(head) != 1 or len(head[0]) != 3 or any(not 0 <= x < P for x in head[0])):
        raise SystemExit(f"{path}: invalid ERC coefficient")
    if key == b"HANDOFF" and head != [(47452, 2168)]:
        raise SystemExit(f"{path}: invalid U3 commitment boundary")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    for key in (b"HANDOFF", b"TABLE", b"PHI", b"COST", b"ERC"):
        for index, (rust, cpp) in enumerate(zip_longest(checked(args.rust, key), checked(args.cpp, key))):
            if rust != cpp:
                raise SystemExit(f"{key!r} {index}: Rust {rust!r}, C++ {cpp!r}")
    print("H_FUNCTIONAL_DIFFERENTIAL=PASS tables=21 phi=761856 reads=93 u3_entries=61680 cost_positions=1000")


if __name__ == "__main__":
    main()
