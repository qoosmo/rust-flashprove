#!/usr/bin/env python3
"""Compare the attention BAT cursor, ordered targets, masks and form evaluations."""

import argparse
from itertools import zip_longest
from pathlib import Path


def records(path, prefix):
    with path.open("rb") as log:
        yield from (line.strip() for line in log if line.startswith(prefix))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    parser.add_argument("--stage", choices=("A1", "A2"), default="A1")
    args = parser.parse_args()
    prefix = f"{args.stage}_BAT_TRACE_".encode()
    layout = []
    members = []
    inputs = []
    masks = []
    forms = []
    evaluations = []
    scalars = []
    for i, (rust, cpp) in enumerate(zip_longest(records(args.rust, prefix), records(args.cpp, prefix))):
        if rust != cpp:
            raise SystemExit(f"record {i}: Rust {rust!r} != C++ {cpp!r}")
        fields = rust.split()
        if fields[0] == prefix + b"LAYOUT":
            layout.append(tuple(map(int, fields[1:])))
        elif fields[0] == prefix + b"MEMBER":
            members.append(tuple(map(int, fields[1:])))
        elif fields[0] == prefix + b"FORM":
            forms.append(tuple(map(int, fields[1:])))
        elif fields[0] == prefix + b"VALUE":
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
    expected_round = {"A1": 7708, "A2": 11565}[args.stage]
    if len(layout) != 1 or layout[0][0] != expected_round:
        raise SystemExit(f"unexpected BAT layout {layout}")
    _, _, h, _, mask_bits, row_count = layout[0]
    expected_members = {
        "A1": [22, 23, 24, 25, 27, 28],
        "A2": [37, 38, 39, 40, 42, 43],
    }
    if row_count != 3295 or [m[0] for m in members] != expected_members[args.stage]:
        raise SystemExit("unexpected BAT inventory")
    kinds = [0] * 4 + [1] * 6 + [2] * 3285
    if inputs != list(enumerate(kinds)):
        raise SystemExit("incomplete or misordered BAT inputs")
    if masks != list(range(1 << (h + mask_bits))):
        raise SystemExit("incomplete BAT mask coefficients")
    if [f[0] for f in forms] != [0, *(m[0] for m in members if m[1])] or evaluations != [
        (form, point) for form, _ in forms for point in range(2)
    ]:
        raise SystemExit("incomplete BAT form evaluations")
    if scalars != [(b"theta", 0, 0), (b"target", 0, 0)]:
        raise SystemExit("missing BAT challenge or target")
    print(f"{args.stage}_BAT_DIFFERENTIAL=PASS inputs={len(inputs)} masks={len(masks)} form_evaluations={len(evaluations)}")


if __name__ == "__main__":
    main()
