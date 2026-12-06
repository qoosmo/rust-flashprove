#!/usr/bin/env python3
"""Exact H physical coefficient differential.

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
    (4, "U3"): (1, 11264, 1),
    (4, "ZZ"): (128, 81920, 4),
    (4, "BZ"): (32, 2048, 3),
    (4, "M0"): (5462, 20, 1),
    (4, "M1"): (1366, 16, 1),
    (4, "M2"): (1366, 2, 1),
    (4, "M3"): (2731, 1536, 1),
    (2, "M7"): (2731, 20, 1),
}


def canonical(value):
    assert len(value) == 3, value
    assert all(0 <= v < P for v in value), value

    return value


def put(data, key, value):
    assert key not in data, ("duplicate coefficient", key)

    data[key] = canonical(value)



def mul(x, y):
    a, b, c = x
    d, e, f = y

    return (
        (a*d + 2*(b*f+c*e)) % P,
        (a*e+b*d+2*c*f) % P,
        (a*f+b*e+c*d) % P,
    )


def read_rust(path):
    arrays = defaultdict(list)
    inventory = {}
    factors = {}
    scales = {}
    ends = []

    def coeff(line):
        return canonical(tuple(
            map(int, re.findall(
                r"Fp\((\d+)\)", line
            ))
        ))

    with Path(path).open() as f:
        for line in f:
            if line.startswith("H_PHYSICAL_TERM "):
                p = dict(re.findall(
                    r"(\w+)=([^\s]+)", line
                ))

                t = int(p["id"])
                key = int(p["born"]), p["array"]
                nr = int(p["rows"])
                nc = int(p["columns"])

                assert t not in inventory
                assert key in EXPECTED
                assert (nr,nc) == EXPECTED[key][:2]

                inventory[t] = key,nr,nc
                scales[t] = coeff(line)
                arrays[key].append(t)

            elif line.startswith("H_PHYSICAL_FACTOR "):
                p = dict(re.findall(
                    r"(\w+)=([^\s]+)", line
                ))

                t = int(p["term"])
                j = int(p["index"])
                kind = p["axis"]

                assert kind in ("row", "column")
                assert t in inventory

                if kind == "column":
                    kind = "col"

                _, nr, nc = inventory[t]

                assert 0 <= j < (
                    nr if kind == "row" else nc
                )

                value = coeff(line)

                if kind == "row":
                    value = mul(scales[t], value)

                put(factors, (t,kind,j), value)

            elif line.startswith("H_PHYSICAL_REQ "):
                ends.append(line.strip())

    assert ends == [
        "H_PHYSICAL_REQ terms=13 arrays=8 masks=2879"
    ], ends

    assert set(inventory) == set(range(13))
    assert set(arrays) == set(EXPECTED)

    count = 0

    for key, (nr,nc,nt) in EXPECTED.items():
        assert len(arrays[key]) == nt

        count += nt * (nr+nc)

        for t in arrays[key]:
            for kind,size in [
                ("row",nr), ("col",nc)
            ]:
                for j in range(size):
                    assert (t,kind,j) in factors, (
                        "missing Rust coefficient",
                        key,t,kind,j
                    )

    assert len(factors) == count == 360947

    print("H_RUST_FACTOR_RECORDS", count)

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

        if p[0] == "H_PHYS_CPP_ARRAY":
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

        elif p[0] == "H_PHYS_CPP":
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

        elif p[0] == "H_PHYS_CPP_END":
            ends.append(p[1:])

        else:
            raise AssertionError(
                ("unknown C++ record", line)
            )

    assert ends == [["8"]], ends

    assert len(inventory) == 8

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
    assert count == 360947

    print("H_CPP_FACTOR_RECORDS", count)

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
            "H_EXACT_ARRAY", key,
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
                "H_PHYSICAL_MISMATCH", key,
                "(row,col,cpp,rust,delta)",
                mismatch,
                flush=True,
            )

    print(
        f"H_EXACT_ARRAYS={passed}/{len(EXPECTED)}"
    )

    print(
        "H_TOTAL_BASIS_ENTRIES_CHECKED",
        checked_total,
    )

    print(
        "H_PROVEN_EQUAL_LOGICAL_CELLS",
        logical,
    )

    print(
        "H_EXPECTED_LOGICAL_CELLS",
        expected_logical,
    )

    ok = (
        passed == len(EXPECTED)
        and logical == expected_logical
    )

    print(
        "H_PHYSICAL_EXACT="
        + ("PASS" if ok else "FAIL")
    )

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
