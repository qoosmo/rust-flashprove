#!/usr/bin/env python3
"""Deterministic G0 physical coefficient differential."""

from pathlib import Path
import runpy
import sys

P = 2**64 - 2**32 + 1
Z = (0, 0, 0)
O = (1, 0, 0)

if sys.flags.optimize:
    raise RuntimeError("Assertions must be enabled")


def e(n):
    return (n % P, 0, 0)


def add(a, b):
    return tuple((x+y) % P for x, y in zip(a, b))


def sub(a, b):
    return tuple((x-y) % P for x, y in zip(a, b))


def neg(a):
    return sub(Z, a)


def mul(a, b):
    if a == Z or b == Z:
        return Z
    if a == O:
        return b
    if b == O:
        return a

    x, y, z = a
    u, v, w = b

    return (
        (x*u + 2*(y*w+z*v)) % P,
        (x*v + y*u + 2*z*w) % P,
        (x*w + y*v + z*u) % P,
    )


def inv(a):
    assert a != Z
    base = a
    n = P**3 - 2
    out = O

    while n:
        if n & 1:
            out = mul(out, base)
        base = mul(base, base)
        n >>= 1

    assert mul(a, out) == O
    return out


def dot(a, b):
    assert len(a) == len(b)
    c0 = c1 = c2 = 0

    # Reduce the accumulated cubic-field product once per limb.
    for (x, y, z), (u, v, w) in zip(a, b):
        c0 += x*u + 2*(y*w + z*v)
        c1 += x*v + y*u + 2*z*w
        c2 += x*w + y*v + z*u

    return c0 % P, c1 % P, c2 % P


def reduce(row, basis):
    v = list(row)

    for pivot, b in basis:
        factor = v[pivot]

        if factor != Z:
            v = [
                sub(x, mul(factor, y))
                for x, y in zip(v, b)
            ]

    return v


def row_basis(rows):
    assert rows
    width = len(rows[0])

    basis = []
    selected = []

    for i, row in enumerate(rows):
        assert len(row) == width
        v = reduce(row, basis)

        pivot = next(
            (j for j, x in enumerate(v) if x != Z),
            None,
        )

        if pivot is None:
            continue

        scale = inv(v[pivot])
        v = [mul(x, scale) for x in v]

        assert v[pivot] == O

        basis.append((pivot, v))
        selected.append(i)

    # Independently confirm spanning of every row.
    for i, row in enumerate(rows):
        assert all(
            x == Z for x in reduce(row, basis)
        ), ("basis span failure", i)

    assert len(selected) <= width

    return selected


def compare(rows, columns, cpp_count):
    selected = row_basis(rows)
    checked = 0

    for j, column in enumerate(columns):
        for i in selected:
            row = rows[i]
            delta = dot(row, column)
            checked += 1

            if delta != Z:
                cv = dot(
                    row[:cpp_count],
                    column[:cpp_count],
                )
                rv = neg(dot(
                    row[cpp_count:],
                    column[cpp_count:],
                ))

                assert sub(cv, rv) == delta

                return False, len(selected), checked, (
                    i, j, cv, rv, delta
                )

    return True, len(selected), checked, None


def self_test():
    assert mul((0, 1, 0), (0, 0, 1)) == e(2)

    a = (17, 29, 41)
    assert mul(a, inv(a)) == O

    # Equivalent but differently scaled factors.
    rows = [
        [e(3), e(-6)],
        [e(5), e(-10)],
        [Z, Z],
    ]

    half = inv(e(2))

    cols = [
        [e(7), mul(e(7), half)],
        [e(11), mul(e(11), half)],
    ]

    assert compare(rows, cols, 1) == (
        True, 1, 2, None
    )

    # One rank-one term split into two terms.
    rows = [
        [e(3), e(-3), e(-3)],
        [e(5), e(-5), e(-5)],
    ]

    cols = [
        [e(7), e(2), e(5)],
        [e(11), e(4), e(7)],
    ]

    assert compare(rows, cols, 1)[0]

    # Negative column mutation.
    cols[1][2] = e(8)
    assert not compare(rows, cols, 1)[0]
    cols[1][2] = e(7)

    # Negative row mutation.
    rows[1][2] = add(rows[1][2], O)
    assert not compare(rows, cols, 1)[0]

    # Rank zero.
    assert compare([[Z, Z]], [[O, O]], 1) == (
        True, 0, 0, None
    )

    # Rank two over the extension field.
    assert len(row_basis([
        [O, Z],
        [Z, (0, 1, 0)],
        [O, (0, 1, 0)],
    ])) == 2

    print("EXACT_COMPARATOR_SELF_TEST=PASS")


def main():
    self_test()

    if sys.argv[1:] == ["--self-test"]:
        return 0

    assert len(sys.argv) == 3

    data = runpy.run_path(str(
        Path(__file__).with_name(
            "compare_physical_inventory.py"
        )
    ))

    C, R = data["C"], data["R"]
    cpp, rust = data["cpp"], data["rust"]

    shapes = {
        "U3": (1, 167328),
        "BZ": (32, 2048),
        "ZZ": (128, 131072),
        "M0": (2731, 247),
        "M1": (2731, 247),
        "M2": (2731, 247),
        "M3": (1366, 160),
        "M4": (1366, 14),
        "M5": (2731, 2048),
        "M6": (2731, 96),
        "M7": (2731, 20),
        "M8": (2731, 20),
    }

    expected = {(0, name) for name in shapes}

    assert set(C) == expected, "CPP inventory"
    assert set(R) == expected, "Rust inventory"
    assert not data["bad"], "U3 mismatch"

    passed = 0
    logical = 0
    checked_total = 0

    for key in sorted(expected):
        nr, nc = shapes[key[1]]

        assert {
            (a, b) for _, a, b, _ in C[key]
        } == {(nr, nc)}, ("CPP shape", key)

        assert {
            (a, b) for _, a, b in R[key]
        } == {(nr, nc)}, ("Rust shape", key)

        ct = [
            (tree, k)
            for tree, _, _, nt in C[key]
            for k in range(nt)
        ]

        rt = [term for term, _, _ in R[key]]

        assert ct and rt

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
            "EXACT_ARRAY", key,
            f"shape={nr}x{nc}",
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
                "MISMATCH", key,
                "(row,col,cpp,rust,delta)",
                mismatch,
                flush=True,
            )

    print("EXACT_ARRAYS", passed, "/", len(expected))
    print("TOTAL_BASIS_ENTRIES_CHECKED", checked_total)
    print("PROVEN_EQUAL_LOGICAL_CELLS", logical)

    ok = passed == len(expected)

    print("PHYSICAL_EXACT=" + ("PASS" if ok else "FAIL"))

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
