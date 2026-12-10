#!/usr/bin/env python3
"""Compare full-size A0 BAT, FOLD, and code-switch traces against pinned C++."""

import re
import sys

COUNTS = {
    "theta": 1,
    "bat-input": 3295,
    "bat": 1,
    "fold": 7,
    "fold-final": 1,
    "draw": 219,
    "symbol": 1314,
    "carry": 1316,
}
LIMBS = re.compile(r"Fp\((\d+)\)")
SYMBOL = re.compile(r"A0_CS_SYMBOL draw=(\d+) x=(\d+) symbol=(\d+) value=([\d,]+)$")


def put(trace, kind, index, value):
    records = trace.setdefault(kind, {})
    if index in records and (kind != "draw" or records[index] != value):
        raise ValueError(f"Duplicate or inconsistent {kind} record at {index}")
    records[index] = value


def rust_trace(path):
    trace = {}
    with open(path) as source:
        for line in source:
            if line.startswith("A0_BAT_CHALLENGE="):
                put(trace, "theta", 0, tuple(map(int, LIMBS.findall(line))))
            elif line.startswith("A0_BAT_INPUT index="):
                index = int(line.split()[1].split("=")[1])
                put(trace, "bat-input", index, tuple(map(int, LIMBS.findall(line))))
            elif line.startswith(("A0_BAT_TARGET=", "A0_FOLD_TARGET=")):
                kind = "bat" if line.startswith("A0_BAT_") else "fold-final"
                put(trace, kind, 0, tuple(map(int, line.split("=")[1].split(","))))
            elif line.startswith("A0_FOLD_ROUND index="):
                index = int(line.split()[1].split("=")[1])
                put(trace, "fold", index, tuple(map(int, LIMBS.findall(line))))
            elif line.startswith("A0_CS_SYMBOL "):
                match = SYMBOL.fullmatch(line.rstrip())
                if match is None:
                    raise ValueError(f"Malformed CS symbol record: {line.rstrip()}")
                draw, position, symbol = map(int, match.groups()[:3])
                put(trace, "draw", draw, (position,))
                put(trace, "symbol", 6 * draw + symbol, tuple(map(int, match[4].split(","))))
            elif line.startswith("A0_CARRY_RUST "):
                _, kind, index, *value = line.split()
                put(trace, kind, int(index), tuple(map(int, value)))
    return trace


def cpp_trace(path):
    trace = {}
    with open(path) as source:
        for line in source:
            if line.startswith("A0_CARRY_CPP "):
                _, kind, index, *value = line.split()
                put(trace, kind, int(index), tuple(map(int, value)))
            elif line.startswith("A0_CARRY_CPP_DRAW "):
                _, index, position = line.split()
                put(trace, "draw", int(index), (int(position),))
    return trace


def main(rust_path, cpp_path):
    rust = rust_trace(rust_path)
    cpp = cpp_trace(cpp_path)
    for kind, count in COUNTS.items():
        expected = set(range(count))
        if rust.get(kind, {}).keys() != expected or cpp.get(kind, {}).keys() != expected:
            raise ValueError(f"{kind}: expected {count} consecutive records on both sides")
        for i in range(count):
            if rust[kind][i] != cpp[kind][i]:
                raise ValueError(f"{kind}[{i}]: Rust {rust[kind][i]} != C++ {cpp[kind][i]}")
        print(f"{kind} {count}/{count} PASS")
    print("A0_CARRY_DIFFERENTIAL=PASS")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: compare_a0_carry.py RUST_TRACE CPP_TRACE")
    main(*sys.argv[1:])
