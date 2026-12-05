#!/usr/bin/env python3

from pathlib import Path
import re
import sys

P = (1 << 64) - (1 << 32) + 1

rust = Path(sys.argv[1]).read_text().splitlines()
cpp = Path(sys.argv[2]).read_text().splitlines()

def field(line):
    values = re.findall(r"Fp\((\d+)\)", line)

    if len(values) != 3:
        raise ValueError(line)

    return tuple(map(int, values))

def subtract(a, b):
    return tuple((x-y) % P for x,y in zip(a,b))

def unique(lines, prefix):
    matches = [
        x for x in lines
        if x.startswith(prefix)
    ]

    if len(matches) != 1:
        raise ValueError(
            f"{prefix}: expected one record, "
            f"found {len(matches)}"
        )

    return matches[0]

rr = field(unique(rust, "G0_RAW_CONSTANT "))
rs = field(unique(rust, "G0_SETTLEMENT_SHIFT "))

cr = tuple(map(int,
    unique(cpp, "G0_RAW_CPP ").split()[1:]
))

cs = tuple(map(int,
    unique(cpp, "G0_SHIFT_CPP ").split()[1:]
))

print("RAW_CONSTANT_MATCH", rr == cr)
print("SETTLEMENT_SHIFT_MATCH", rs == cs)

print("RAW_CONSTANT_DELTA", subtract(rr, cr))
print("SETTLEMENT_SHIFT_DELTA", subtract(rs, cs))

rp = {}

for line in rust:
    if line.startswith("G0_CONST_PREFIX "):
        j = int(line.split()[1])

        if j in rp:
            raise ValueError(f"duplicate Rust prefix {j}")

        rp[j] = field(line)

assert sorted(rp) == list(range(1549))

cp = {}

for line in cpp:
    if line.startswith("G0_CONST_CPP "):
        _, j, kind, a, b, c = line.split()

        if kind == "1":
            cp[int(j)] = tuple(map(int, (a,b,c)))

print("RUST_PREFIX_RECORDS", len(rp))
print("CPP_PREFIX_RECORDS", len(cp))

if sorted(cp) != list(range(1,1550)):
    print("CLAIM_INDEX_ALIGNMENT_UNCONFIRMED")
    print("Raw constant and shift comparison remains valid.")
    sys.exit(1)

regions = [
    ("main-forest", 0,75),
    ("norm-psc",75,80),
    ("norm-reads",80,112),
    ("carries",112,184),
    ("ledger",184,248),
    ("second-token-reads",248,266),
    ("gated-selectors-planes-embedding",266,278),
    ("digit-forest",278,345),
    ("digit-bindings",345,349),
    ("matrix-ties",349,358),
    ("functional-reads",358,1545),
    ("stack-weight-merge",1545,1549)
]

prev_r = (0,0,0)
prev_c = (0,0,0)

bad = []

for j in range(1549):
    r = subtract(rp[j], prev_r)
    c = subtract(cp[j+1], prev_c)

    if r != c:
        bad.append(j)

        if len(bad) <= 30:
            print(
                "CLAIM_CONSTANT_DIFFERENCE",
                j, "rust=",r, "cpp=",c
            )

    prev_r = rp[j]
    prev_c = cp[j+1]

for name, lo, hi in regions:
    n = sum(lo <= j < hi for j in bad)

    print(
        f"REGION {name} mismatches={n}/{hi-lo}"
    )

print("CONSTANT_CLAIM_MATCHES",
      1549-len(bad), "/1549")

if bad:
    print("FIRST_BAD_CLAIM", bad[0])

if bad or rr != cr or rs != cs:
    sys.exit(1)

print("G0_CONSTANT_DIFFERENTIAL=PASS")
