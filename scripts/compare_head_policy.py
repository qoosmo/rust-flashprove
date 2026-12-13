#!/usr/bin/env python3
"""Compare full-size output-head policy equations and the optional lookup join."""

import argparse
from collections import Counter
from pathlib import Path

from compare_head_endpoint_ledger import read_trace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    parser.add_argument("--join", action="store_true")
    args = parser.parse_args()
    group = b"join" if args.join else b"policy"
    traces = [
        {key[1:]: value for key, value in read_trace(path).items() if key[0] == group}
        for path in (args.rust, args.cpp)
    ]
    rust, cpp = traces
    expected = Counter({(i, b"constant"): 1 for i in range(4)})
    expected.update({(i, b"u3"): n for i, n in enumerate((11, 3, 10, 9474))})
    counts = Counter((row, kind) for row, kind, _ in rust)
    if args.join:
        if counts[0, b"constant"] != 1 or not counts[0, b"slot"] or not counts[0, b"u3"] or any(row != 0 for row, _ in counts):
            raise SystemExit("incomplete lookup join")
    elif counts != expected:
        raise SystemExit("incomplete policy equation inventory")
    for key in sorted(rust.keys() | cpp.keys()):
        if rust.get(key) != cpp.get(key):
            raise SystemExit(f"{key!r}: Rust {rust.get(key)!r}, C++ {cpp.get(key)!r}")
    if args.join:
        print(f"H_JOIN_DIFFERENTIAL=PASS slots={counts[0, b'slot']} u3={counts[0, b'u3']}")
    else:
        print("H_POLICY_DIFFERENTIAL=PASS equations=4 u3=9498")


if __name__ == "__main__":
    main()
