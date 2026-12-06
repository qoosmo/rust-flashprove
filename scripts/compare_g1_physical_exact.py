#!/usr/bin/env python3
"""Exact G1 physical coefficient differential.

Uses the independently tested G0 rank-basis kernel.

No randomized sampling.
No reference coefficients enter the Rust verifier.
"""

from pathlib import Path
from collections import defaultdict
import re
import sys

from compare_physical_exact import (
    P, Z, O,
    neg, compare, self_test,
)

if sys.flags.optimize:
    raise RuntimeError("Assertions must be enabled")

# Identity includes segment of origin.
EXPECTED = {
    (2, "U3"): (1, 166688, 1),
    (2, "ZZ"): (128, 131072, 4),
    (2, "BZ"): (32, 2048, 3),
    (2, "M0"): (2731, 247, 1),
    (2, "M1"): (2731, 247, 1),
    (2, "M2"): (2731, 247, 1),
    (2, "M3"): (1366, 160, 1),
    (2, "M4"): (1366, 14, 1),
    (2, "M5"): (2731, 2048, 1),
    (2, "M6"): (2731, 96, 1),
    (2, "M7"): (2731, 20, 1),
    (0, "M7"): (2731, 20, 1),
}


def canonical(value):
    assert len(value) == 3, value
    assert all(0 <= v < P for v in value), value

    return value


def put(data, key, value):
    assert key not in data, ("duplicate coefficient", key)

    data[key] = canonical(value)


def read_rust(path):
    arrays = defaultdict(list)

    inventory = {}
    factors = {}
    ends = []

    for line in Path(path).read_text().splitlines():
        p = line.split()

        if not p:
            continue

        if p[0] == "G1_PHYS_RUST_TERM":
            assert len(p) == 6, line

            _, t, born, name, nr, nc = p

            t = int(t)
            born = int(born)
            nr = int(nr)
            nc = int(nc)

            key = born, name

            assert t not in inventory
            assert key in EXPECTED
            assert (nr, nc) == EXPECTED[key][:2]

            inventory[t] = key, nr, nc

            arrays[key].append(t)

        elif p[0] == "G1_PHYS_RUST":
            kind = p[1]
            t = int(p[2])
            j = int(p[3])

            assert kind in ("row", "col")
            assert t in inventory

            _, nr, nc = inventory[t]

            assert 0 <= j < (
                nr if kind == "row" else nc
            )

            value = tuple(
                map(int, re.findall(
                    r"Fp\((\d+)\)", line
                ))
            )

            put(factors, (t, kind, j), value)

        elif p[0] == "G1_PHYS_RUST_END":
            assert len(p) == 2

            ends.append(int(p[1]))

        else:
            raise AssertionError(
                ("unknown Rust record", line)
            )

    assert ends == [17], ends
    assert set(inventory) == set(range(17))
    assert set(arrays) == set(EXPECTED)

    count = 0

    for key, (nr, nc, nt) in EXPECTED.items():
        assert len(arrays[key]) == nt

        count += nt * (nr + nc)

        for t in arrays[key]:
            for kind, size in [
                ("row", nr), ("col", nc)
            ]:
                for j in range(size):
                    assert (t, kind, j) in factors, (
                        "missing Rust coefficient",
                        key, t, kind, j,
                    )

    assert len(factors) == count

    assert count == 722677
    print("G1_RUST_FACTOR_RECORDS", count)

    return arrays, factors


def read_cpp(path):
    arrays = defaultdict(list)

    inventory = {}
    factors = {}
    ends = []

    for line in Path(path).read_text().splitlines():
        p = line.split()

        if not p:
            continue

        if p[0] == "G1_PHYS_CPP_ARRAY":
            assert len(p) == 7, line

            _, t, born, name, nr, nc, nt = p

            t = int(t)
            born = int(born)
            nr = int(nr)
            nc = int(nc)
            nt = int(nt)

            key = born, name

            assert t not in inventory
            assert key in EXPECTED

            assert (nr, nc, nt) == EXPECTED[key]

            inventory[t] = key, nr, nc, nt

            arrays[key].extend(
                (t, k) for k in range(nt)
            )

        elif p[0] == "G1_PHYS_CPP":
            assert len(p) == 8, line

            _, kind, t, k, j, x, y, z = p

            t, k, j = map(int, (t, k, j))

            assert kind in ("row", "col")
            assert t in inventory

            _, nr, nc, nt = inventory[t]

            assert 0 <= k < nt

            assert 0 <= j < (
                nr if kind == "row" else nc
            )

            value = tuple(map(int, (x, y, z)))

            put(
                factors,
                (t, k, kind, j),
                value,
            )

        elif p[0] == "G1_PHYS_CPP_END":
            ends.append(p[1:])

        else:
            raise AssertionError(
                ("unknown C++ record", line)
            )

    assert ends == [["12"]], ends

    assert len(inventory) == 12

    assert set(arrays) == set(EXPECTED)

    count = 0

    for key, (nr, nc, nt) in EXPECTED.items():
        assert len(arrays[key]) == nt

        count += nt * (nr + nc)

        for t, k in arrays[key]:
            for kind, size in [
                ("row", nr), ("col", nc)
            ]:
                for j in range(size):
                    assert (
                        t, k, kind, j
                    ) in factors, (
                        "missing C++ coefficient",
                        key, t, k, kind, j,
                    )

    assert len(factors) == count
    assert count == 722677

    print("G1_CPP_FACTOR_RECORDS", count)

    return arrays, factors


def main():
    self_test()

    if sys.argv[1:] == ["--self-test"]:
        return 0

    assert len(sys.argv) == 3

    R, rust = read_rust(sys.argv[1])
    C, cpp = read_cpp(sys.argv[2])

    assert set(R) == set(C) == set(EXPECTED)

    passed = 0
    logical = 0
    checked_total = 0

    expected_logical = sum(
        nr * nc
        for nr, nc, _ in EXPECTED.values()
    )

    assert expected_logical == 25235299

    for key in sorted(EXPECTED):
        nr, nc, nt = EXPECTED[key]

        ct = C[key]
        rt = R[key]

        assert len(ct) == len(rt) == nt

        # Difference matrix D = CPP - Rust.
        #
        # Absorb the negative sign into Rust's
        # row factors.

        rows = [
            [
                cpp[t, k, "row", i]
                for t, k in ct
            ] + [
                neg(rust[t, "row", i])
                for t in rt
            ]
            for i in range(nr)
        ]

        columns = (
            [
                cpp[t, k, "col", j]
                for t, k in ct
            ] + [
                rust[t, "col", j]
                for t in rt
            ]
            for j in range(nc)
        )

        ok, rank, checked, mismatch = compare(
            rows, columns, len(ct)
        )

        checked_total += checked

        print(
            "G1_EXACT_ARRAY", key,
            f"shape={nr}x{nc}",
            f"terms={nt}",
            f"rank={rank}",
            f"checked={checked}",
            "PASS" if ok else "FAIL",
            flush=True,
        )

        if ok:
            passed += 1
            logical += nr * nc

        else:
            print(
                "G1_PHYSICAL_MISMATCH", key,
                "(row,col,cpp,rust,delta)",
                mismatch,
                flush=True,
            )

    print(
        f"G1_EXACT_ARRAYS={passed}/{len(EXPECTED)}"
    )

    print(
        "G1_TOTAL_BASIS_ENTRIES_CHECKED",
        checked_total,
    )

    print(
        "G1_PROVEN_EQUAL_LOGICAL_CELLS",
        logical,
    )

    print(
        "G1_EXPECTED_LOGICAL_CELLS",
        expected_logical,
    )

    ok = (
        passed == len(EXPECTED)
        and logical == expected_logical
    )

    print(
        "G1_PHYSICAL_EXACT="
        + ("PASS" if ok else "FAIL")
    )

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
