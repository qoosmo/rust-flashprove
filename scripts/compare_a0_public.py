#!/usr/bin/env python3
"""Compare original C++ and native Rust public lookup states."""

from pathlib import Path
import re
import sys

P = 2**64 - 2**32 + 1

EXPECTED = {
    "theta": 1,
    "alpha": 1,
    "padding_product": 1,
    "shifted_table": 1,
    "leaves_a": 1,
    "table_mle": 4,
    "forest_weight": 4,
    "padding_key": 4,
    "padding_count": 4,
    "zx": 20,
    "zy": 2,
    "leaf_point": 23,
}

def read(path, side):
    prefix = f"A0_PUBLIC_{side} "

    result = {}
    ends = 0

    for line in Path(path).read_text().splitlines():
        if line == f"A0_PUBLIC_{side}_END":
            ends += 1

        if not line.startswith(prefix):
            continue

        p = line.split()
        name = p[1]
        j = int(p[2])

        if side == "RUST":
            value = tuple(
                map(int,re.findall(
                    r'Fp\((\d+)\)',line
                ))
            )
        else:
            value = tuple(map(int,p[3:6]))

        assert len(value) == 3,line
        assert all(0 <= x < P for x in value)

        key = (name,j)

        assert key not in result,(
            "duplicate",side,key
        )

        result[key] = value

    assert ends == 1,(side,ends)

    expected_keys = {
        (name,j)
        for name,count in EXPECTED.items()
        for j in range(count)
    }

    assert set(result) == expected_keys,(
        side,
        "missing",
        sorted(expected_keys-set(result)),
        "unexpected",
        sorted(set(result)-expected_keys),
    )

    return result

def main():
    a = read(sys.argv[1],"RUST")
    b = read(sys.argv[2],"CPP")

    total = 0
    exact = 0

    for name,count in EXPECTED.items():
        matches = 0

        for j in range(count):
            key = (name,j)

            total += 1

            if a[key] == b[key]:
                matches += 1
                exact += 1
            else:
                print(
                    "A0_PUBLIC_MISMATCH",
                    name,j,
                    "RUST",a[key],
                    "CPP",b[key],
                )

        print(
            f"A0_PUBLIC_DIFF name={name} "
            f"match={matches}/{count}"
        )

    print(
        f"A0_PUBLIC_TOTAL_MATCH={exact}/{total}"
    )

    if exact != total:
        print("A0_PUBLIC_STATE_DIFFERENTIAL=FAIL")
        return 1

    print("A0_PUBLIC_STATE_DIFFERENTIAL=PASS")
    return 0

if __name__ == "__main__":
    sys.exit(main())
