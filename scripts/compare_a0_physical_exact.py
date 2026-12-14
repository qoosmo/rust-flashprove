#!/usr/bin/env python3
"""Exact A0 physical coefficient differential.

Uses the independently tested G0 rank-basis kernel.

No randomized sampling.
No reference coefficients enter the Rust verifier.
"""

from array import array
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
    (1, "U3"): (1, 34152, 1),
    (1, "ZZ"): (128, 61440, 4),
    (1, "BZ"): (32, 2048, 3),
    (1, "M0"): (683, 120, 1),
    (1, "M1"): (1366, 4, 1),
    (1, "M2"): (2731, 32, 1),
    (1, "M3"): (2731, 1024, 1),
    (0, "M6"): (2731, 96, 1),
}


FULL_SIZE = {
    (1, "U3"): (1, 60640, 1),
    (1, "ZZ"): (128, 442368, 4),
    (1, "BZ"): (32, 2048, 3),
    (1, "M0"): (21846, 7200, 1),
    (1, "M1"): (2731, 360, 1),
    (1, "M2"): (21846, 640, 1),
    (1, "M3"): (5462, 512, 1),
    (0, "M6"): (21846, 1536, 1),
}


FULL_SIZE_HEAD = {
    (24, "U3"): (1, 61680, 1),
    (24, "ZZ"): (128, 770048, 4),
    (24, "BZ"): (32, 2048, 3),
    **{(24, f"M{i}"): (21846, 4816, 1) for i in range(4)},
    (24, "M4"): (5462, 640, 1),
    (24, "M5"): (2731, 15, 1),
    (24, "M6"): (10923, 384, 1),
    (22, "M7"): (21846, 400, 1),
}


def canonical(value):
    assert len(value) == 3, value
    assert all(0 <= v < P for v in value), value

    return value


def put(data, key, value):
    assert key not in data, ("duplicate coefficient", key)

    data[key] = canonical(value)


class PackedFactors:
    """Keep each factor in a contiguous buffer of three limbs per coefficient."""

    def __init__(self):
        self.buffers = {}
        self.count = 0

    def reserve(self, term, rows, columns):
        for axis, size in (("row", rows), ("col", columns)):
            self.buffers[(*term, axis)] = array("Q", [P]) * (3 * size)

    def append(self, key, value):
        *term, index = key
        data = self.buffers[tuple(term)]
        offset = index * 3
        assert data[offset] == P, ("duplicate coefficient", key)
        data[offset], data[offset + 1], data[offset + 2] = canonical(value)
        self.count += 1

    def __getitem__(self, key):
        *term, index = key
        data = self.buffers[tuple(term)]
        offset = index * 3
        return data[offset], data[offset + 1], data[offset + 2]


def read_rust(path, expected, group):
    arrays = defaultdict(list)

    inventory = {}
    factors = PackedFactors()
    ends = []

    for line in Path(path).open():
        p = line.split()

        if not p:
            continue

        if p[0] == f"{group}_PHYS_RUST_TERM":
            assert len(p) == 6, line

            _, t, born, name, nr, nc = p

            t = int(t)
            born = int(born)
            nr = int(nr)
            nc = int(nc)

            key = born, name

            assert t not in inventory
            assert key in expected
            assert (nr, nc) == expected[key][:2]

            inventory[t] = key, nr, nc

            arrays[key].append(t)
            factors.reserve((t,), nr, nc)

        elif p[0] == f"{group}_PHYS_RUST":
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

            factors.append((t, kind, j), value)

        elif p[0] == f"{group}_PHYS_RUST_END":
            assert len(p) == 2

            ends.append(int(p[1]))

        elif p[0].startswith(f"{group}_PHYS_RUST"):
            raise AssertionError(("unknown Rust record", line))

    term_count = sum(shape[2] for shape in expected.values())
    assert ends == [term_count], ends
    assert set(inventory) == set(range(term_count))
    assert set(arrays) == set(expected)

    count = 0

    for key, (nr, nc, nt) in expected.items():
        assert len(arrays[key]) == nt

        count += nt * (nr + nc)

    # Every entry is in bounds and unique, so the exact total implies completeness.
    assert factors.count == count

    print(f"{group}_RUST_FACTOR_RECORDS", count)

    return arrays, factors


def read_cpp(path, expected, group):
    arrays = defaultdict(list)

    inventory = {}
    factors = PackedFactors()
    ends = []

    for line in Path(path).open():
        p = line.split()

        if not p:
            continue

        if p[0] == f"{group}_PHYS_CPP_ARRAY":
            assert len(p) == 7, line

            _, t, born, name, nr, nc, nt = p

            t = int(t)
            born = int(born)
            nr = int(nr)
            nc = int(nc)
            nt = int(nt)

            key = born, name

            assert t not in inventory
            assert key in expected

            assert (nr, nc, nt) == expected[key]

            inventory[t] = key, nr, nc, nt

            for k in range(nt):
                arrays[key].append((t, k))
                factors.reserve((t, k), nr, nc)

        elif p[0] == f"{group}_PHYS_CPP":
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

            factors.append((t, k, kind, j), value)

        elif p[0] == f"{group}_PHYS_CPP_END":
            ends.append(p[1:])

        elif p[0].startswith(f"{group}_PHYS_CPP") and p[0] not in (
            f"{group}_PHYS_CPP_MASK", f"{group}_PHYS_CPP_TARGET",
        ):
            raise AssertionError(("unknown C++ record", line))

    assert ends == [[str(sum(shape[2] for shape in expected.values()))]], ends

    assert len(inventory) == len(expected)

    assert set(arrays) == set(expected)

    count = 0

    for key, (nr, nc, nt) in expected.items():
        assert len(arrays[key]) == nt

        count += nt * (nr + nc)

    assert factors.count == count

    print(f"{group}_CPP_FACTOR_RECORDS", count)

    return arrays, factors


def compare_full_size_masks(rust_path, cpp_path, group, mask_count=4190):
    masks = {}
    target = None
    with Path(rust_path).open() as trace:
        for line in trace:
            fields = line.split()
            if fields[:1] == [f"{group}_PHYS_RUST_END"]:
                break
            if fields[:2] == [f"{group}_DIFF", "mask"]:
                put(masks, int(fields[2]), tuple(map(int, re.findall(r"Fp\((\d+)\)", line))))
            if fields[:2] == [f"{group}_DIFF", "target"]:
                value = canonical(tuple(map(int, re.findall(r"Fp\((\d+)\)", line))))
                assert target is None or (group == "H" and target == value)
                target = value
    seen = set()
    cpp_target = None
    with Path(cpp_path).open() as trace:
        for line in trace:
            fields = line.split()
            if fields[:1] == [f"{group}_PHYS_CPP_MASK"]:
                index = int(fields[1])
                assert index not in seen
                seen.add(index)
                value = canonical(tuple(map(int, fields[2:])))
                assert masks[index] == value, ("mask mismatch", index, masks[index], value)
            if fields[:1] == [f"{group}_PHYS_CPP_TARGET"]:
                assert cpp_target is None
                cpp_target = canonical(tuple(map(int, fields[1:])))
    assert seen == set(masks) == set(range(mask_count))
    assert target is not None and target == cpp_target, (target, cpp_target)
    print(f"{group}_EXACT_MASKS={mask_count}/{mask_count}")
    print(f"{group}_EXACT_TARGET=PASS")


def main():
    self_test()

    if sys.argv[1:] == ["--self-test"]:
        return 0

    args = sys.argv[1:]
    stage = re.fullmatch(r"--a([1-9]|1[01])", args[0]) if args else None
    attention = int(stage[1]) if stage else 0
    head = args[:1] == ["--head"]
    group = "H" if head else f"A{attention}"
    full = head or attention != 0 or args[:1] == ["--full-size"]
    if full:
        args = args[1:]
    assert len(args) == 2
    expected = FULL_SIZE_HEAD if head else FULL_SIZE if full else EXPECTED
    if attention:
        expected = {(born + 2 * attention, name): shape for (born, name), shape in expected.items()}
    if full:
        compare_full_size_masks(*args, group, 3570 if head else 4190)
    R, rust = read_rust(args[0], expected, group)
    C, cpp = read_cpp(args[1], expected, group)

    assert set(R) == set(C) == set(expected)

    passed = 0
    logical = 0
    checked_total = 0

    expected_logical = sum(
        nr * nc
        for nr, nc, _ in expected.values()
    )

    for key in sorted(expected):
        nr, nc, nt = expected[key]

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
            f"{group}_EXACT_ARRAY", key,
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
                f"{group}_PHYSICAL_MISMATCH", key,
                "(row,col,cpp,rust,delta)",
                mismatch,
                flush=True,
            )

    print(
        f"{group}_EXACT_ARRAYS={passed}/{len(expected)}"
    )

    print(
        f"{group}_TOTAL_BASIS_ENTRIES_CHECKED",
        checked_total,
    )

    print(
        f"{group}_PROVEN_EQUAL_LOGICAL_CELLS",
        logical,
    )

    print(
        f"{group}_EXPECTED_LOGICAL_CELLS",
        expected_logical,
    )

    ok = (
        passed == len(expected)
        and logical == expected_logical
    )

    print(
        f"{group}_PHYSICAL_EXACT="
        + ("PASS" if ok else "FAIL")
    )

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
