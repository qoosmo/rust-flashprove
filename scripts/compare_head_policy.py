#!/usr/bin/env python3
"""Compare the four full-size output-head acceptance-policy equations."""

import argparse
from collections import Counter
from pathlib import Path

from compare_head_endpoint_ledger import read_trace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path)
    parser.add_argument("cpp", type=Path)
    args = parser.parse_args()
    traces = [
        {key[1:]: value for key, value in read_trace(path).items() if key[0] == b"policy"}
        for path in (args.rust, args.cpp)
    ]
    rust, cpp = traces
    expected = Counter({(i, b"constant"): 1 for i in range(4)})
    expected.update({(i, b"u3"): n for i, n in enumerate((11, 3, 10, 9474))})
    if Counter((row, kind) for row, kind, _ in rust) != expected:
        raise SystemExit("incomplete policy equation inventory")
    for key in sorted(rust.keys() | cpp.keys()):
        if rust.get(key) != cpp.get(key):
            raise SystemExit(f"{key!r}: Rust {rust.get(key)!r}, C++ {cpp.get(key)!r}")
    print("H_POLICY_DIFFERENTIAL=PASS equations=4 u3=9498")


if __name__ == "__main__":
    main()
