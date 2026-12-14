#!/usr/bin/env python3
"""Compare the request terminal boundaries and public verdict of one full-size fixture."""

import argparse
from pathlib import Path
import re


def record(pattern, log):
    matches = re.findall(pattern, log, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(f"expected one {pattern!r} record, found {len(matches)}")
    return matches[0]


def compare_batt_values(cpp, rust):
    terminal = rust.split("FULL_SIZE_TERMINAL_IOPP_HANDOFF ", 1)[1]
    terminal = terminal.split("FULL_SIZE_BATT_HANDOFF ", 1)[0]
    element = r"Ext3\(\[Fp\((\d+)\), Fp\((\d+)\), Fp\((\d+)\)\]\)"
    rows = []
    for kind, label in (("challenge", "X"), ("target", "TARGET")):
        rows.append((kind, "0", "0", *record(rf"^LIN_BATT_{label}={element}$", terminal)))
    for kind, label in (("scale", "WEIGHT_SCALE claim"), ("point", "GAMMA index")):
        rows.extend(
            (kind, index, "0", *value)
            for index, *value in re.findall(
                rf"^LIN_BATT_{label}=(\d+) value={element}$", terminal, re.MULTILINE
            )
        )
    rows.extend(
        ("mask", oracle, index, *value)
        for oracle, index, *value in re.findall(
            rf"^LIN_BATT_OUTPUT_MASK oracle=(\d+) index=(\d+) coeff={element}$",
            terminal,
            re.MULTILINE,
        )
    )
    expected = re.findall(
        r"^CPP_REQUEST_BATT_VALUE (\w+) (\d+) (\d+) (\d+) (\d+) (\d+)$",
        cpp,
        re.MULTILINE,
    )
    if len(rows) != len({row[:3] for row in rows}) or sorted(rows) != sorted(expected):
        raise ValueError("BATT challenge, target, factors, point or masks differ")
    for kind, count in (("scale", 13), ("point", 18), ("mask", 50)):
        if sum(row[0] == kind for row in rows) != count:
            raise ValueError(f"incomplete BATT {kind} inventory")
    print(f"BATT field elements={len(rows)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cpp", type=Path)
    parser.add_argument("rust", type=Path)
    args = parser.parse_args()
    cpp = args.cpp.read_text()
    rust = args.rust.read_text()

    cpp_round, cpp_claims = record(
        r"^CPP_REQUEST_BATT next_round=(\d+) claims=(\d+)$", cpp
    )
    rust_round = record(
        r"^FULL_SIZE_TERMINAL_IOPP_HANDOFF stages=\d+ next_round=(\d+)$", rust
    )
    rust_claims = record(r"^FULL_SIZE_BATT_HANDOFF claims=(\d+) next_round=\d+$", rust)
    if (cpp_round, cpp_claims) != (rust_round, rust_claims) or cpp_claims != "13":
        raise ValueError("BATT admission differs or does not include all 13 claims")

    for name, label in (("FIRST", "46524d01"), ("SHARED", "46524d03"), ("SECOND", "46524d04")):
        expected = record(rf"^CPP_REQUEST_{name} rounds=(\d+)$", cpp)
        actual = record(rf"^chain {label}: .*? rounds=(\d+) ", rust)
        if actual != expected:
            raise ValueError(f"{name} round count differs: C++ {expected}, Rust {actual}")
        print(f"{name} rounds={actual}")

    compare_batt_values(cpp, rust)
    record(r"^(LIN_REQUEST_RELATIONS_DISCHARGED=PASS)$", rust)
    verdict_pattern = r"^(YES|WITHIN LIMITS: clipped-gap .+)$"
    expected = record(verdict_pattern, cpp)
    if record(verdict_pattern, rust) != expected:
        raise ValueError("public verdict differs")
    print(f"BATT round={rust_round} claims={rust_claims}")
    print(expected)


if __name__ == "__main__":
    main()
