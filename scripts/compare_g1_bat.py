#!/usr/bin/env python3
"""Compare the G1 BAT cursor, ordered targets, masks and form evaluations."""

import argparse
from itertools import zip_longest
from pathlib import Path


def records(path):
    with path.open("rb") as log:
        yield from (line.strip() for line in log if line.startswith(b"G1_BAT_TRACE_"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    layout = []
    members = []
    inputs = []
    masks = []
    forms = []
    evaluations = []
    scalars = []
    for i, (rust, cpp) in enumerate(zip_longest(records(args.rust), records(args.cpp))):
        if rust != cpp:
            raise SystemExit(f"record {i}: Rust {rust!r} != C++ {cpp!r}")
        fields = rust.split()
        if fields[0] == b"G1_BAT_TRACE_LAYOUT":
            layout.append(tuple(map(int, fields[1:])))
        elif fields[0] == b"G1_BAT_TRACE_MEMBER":
            members.append(tuple(map(int, fields[1:])))
        elif fields[0] == b"G1_BAT_TRACE_FORM":
            forms.append(tuple(map(int, fields[1:])))
        elif fields[0] == b"G1_BAT_TRACE_VALUE":
            _, kind, row, index, *_ = fields
            row, index = int(row), int(index)
            if kind == b"input":
                inputs.append((row, index))
            elif kind == b"mask":
                masks.append(index)
            elif kind == b"mle":
                evaluations.append((row, index))
            else:
                scalars.append((kind, row, index))
    if len(layout) != 1 or layout[0][0] != 5828 or layout[0][-1] != 1324:
        raise SystemExit(f"unexpected BAT layout {layout}")
    if [m[0] for m in members] != [14, 15, 16, 17, 18, 20, 21]:
        raise SystemExit("incomplete group members")
    kinds = [0, 0, 0] + [1] * 7 + [2] * 1314
    if inputs != list(enumerate(kinds)):
        raise SystemExit("incomplete or misordered BAT inputs")
    _, _, h, _, mask_bits, _ = layout[0]
    if masks != list(range(1 << (h + mask_bits))):
        raise SystemExit("incomplete BAT mask coefficients")
    if [f[0] for f in forms] != [0, 17, 18] or evaluations != [
        (form, point) for form, _ in forms for point in range(2)
    ]:
        raise SystemExit("incomplete BAT form evaluations")
    if scalars != [(b"theta", 0, 0), (b"target", 0, 0)]:
        raise SystemExit("missing BAT challenge or target")
    print(f"G1_BAT_DIFFERENTIAL=PASS inputs={len(inputs)} masks={len(masks)} form_evaluations={len(evaluations)}")


if __name__ == "__main__":
    main()
