#!/usr/bin/env python3

from pathlib import Path
import re
import sys

P = (1 << 64) - (1 << 32) + 1
N = 3204

RUST = re.compile(
    r"G0_DIFF (chi|mask|constant|target)"
    r"(?: (\d+))? "
    r"Ext3\(\[Fp\((\d+)\), "
    r"Fp\((\d+)\), Fp\((\d+)\)\]\)"
)

CPP = re.compile(
    r"G0_DIFF (chi|mask|constant|target)"
    r" (-?\d+) (\d+) (\d+) (\d+)"
)


def read(path, pattern):
    out = {}

    for line in Path(path).read_text().splitlines():
        if not line.startswith("G0_DIFF "):
            continue

        m = pattern.fullmatch(line)

        if m is None:
            raise ValueError(f"Malformed record: {line}")

        name, index, *values = m.groups()

        key = (
            name,
            int(index) if index is not None else -1
        )

        if key in out:
            raise ValueError(f"Duplicate record: {key}")

        out[key] = tuple(map(int, values))

    return out


def validate(data):
    expected = {
        ("chi", -1),
        ("constant", -1),
        ("target", -1)
    }

    expected.update(
        ("mask", j) for j in range(N)
    )

    if set(data) != expected:
        raise ValueError(
            f"Missing={sorted(expected-set(data))[:10]} "
            f"Extra={sorted(set(data)-expected)[:10]}"
        )

    for key, value in data.items():
        if len(value) != 3 or any(
            x < 0 or x >= P for x in value
        ):
            raise ValueError(
                f"Noncanonical element: {key}"
            )

    if data["target", -1] != tuple(
        -x % P for x in data["constant", -1]
    ):
        raise ValueError("Target/constant inconsistency")

    zeros = [
        j for j in range(N)
        if data["mask", j] == (0, 0, 0)
    ]

    if zeros != [2005]:
        raise ValueError(
            f"Unexpected zero mask slots: {zeros}"
        )


def main():
    rust = read(sys.argv[1], RUST)
    validate(rust)

    if len(sys.argv) == 2:
        print("RUST_G0_EXPORT_OK records=3207")
        print("RUST_G0_FREE_SLOT=2005")
        return

    cpp = read(sys.argv[2], CPP)
    validate(cpp)

    bad = [
        key for key in sorted(rust)
        if rust[key] != cpp[key]
    ]

    masks = [
        key[1] for key in bad
        if key[0] == "mask"
    ]

    print("G0_DIFF_RECORDS=3207")

    for name in ("chi", "constant", "target"):
        match = rust[name, -1] == cpp[name, -1]

        print(
            f"G0_DIFF_{name.upper()}_MATCH={match}"
        )

    print(
        f"G0_DIFF_MASK_MATCHES={N-len(masks)}/{N}"
    )

    print("CPP_TARGET", cpp["target", -1])
    print("RUST_TARGET", rust["target", -1])

    if masks:
        print("FIRST_BAD_MASK_SLOT", masks[0])

    for name, lo, hi in [
        ("MAIN_FOREST", 0, 1582),
        ("MODEL", 1582, 2006),
        ("SMALLNESS", 2006, 3204)
    ]:
        n = sum(lo <= j < hi for j in masks)

        print(
            f"G0_DIFF_{name}_MISMATCHES={n}/{hi-lo}"
        )

    for key in bad[:30]:
        print(
            "DIFFERENCE",
            key,
            "rust=", rust[key],
            "cpp=", cpp[key]
        )

    if bad:
        print("G0_SETTLEMENT_DIFFERENTIAL=FAIL")
        sys.exit(1)

    print("G0_SETTLEMENT_DIFFERENTIAL=PASS")


if __name__ == "__main__":
    main()
