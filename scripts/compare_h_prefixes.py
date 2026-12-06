#!/usr/bin/env python3
"""Exact H constant-prefix differential."""

import re
import sys

P = 2**64 - 2**32 + 1
Z = (0, 0, 0)
N = 897


def sub(a, b):
    return tuple((x-y) % P for x, y in zip(a, b))


def main():
    rust = {}
    cpp = {}
    weighted = {}

    with open(sys.argv[1]) as f:
        for line in f:
            if not line.startswith("H_CONST_PREFIX "):
                continue

            m = re.fullmatch(
                r"H_CONST_PREFIX (\d+) Ext3\(\[Fp\((\d+)\), Fp\((\d+)\), Fp\((\d+)\)\]\)",
                line.strip()
            )

            assert m, line

            i = int(m[1])
            assert i not in rust

            rust[i] = tuple(map(int, m.groups()[1:]))

    with open(sys.argv[2]) as f:
        for line in f:
            if not line.startswith("H_CONST_CPP "):
                continue

            tag, i, k, a, b, c = line.split()

            j = int(i)-1
            assert k in ("0", "1")

            dest = weighted if k == "0" else cpp
            assert j not in dest

            dest[j] = tuple(map(int, (a,b,c)))

    expected = set(range(N))

    assert set(rust) == expected
    assert set(cpp) == expected
    assert set(weighted) == expected

    rp = cp = Z
    bad = []
    contributions = []

    for i in range(N):
        rw = sub(rust[i], rp)
        cw = sub(cpp[i], cp)

        assert cw == weighted[i]

        if rust[i] != cpp[i]:
            bad.append(i)

        if rw != cw:
            contributions.append(i)

        rp, cp = rust[i], cpp[i]

    print(f"H_PREFIX_MATCH={N-len(bad)}/{N}")
    print(f"H_CONTRIBUTIONS_MATCH={N-len(contributions)}/{N}")
    print("H_PREFIX_MISMATCHES", bad)
    print("H_CONTRIBUTION_MISMATCHES", contributions)

    if bad or contributions:
        print("H_CLAIM_PREFIX_DIFFERENTIAL=FAIL")
        return 1

    print("H_CLAIM_PREFIX_DIFFERENTIAL=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
