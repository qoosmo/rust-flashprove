#!/usr/bin/env python3

from pathlib import Path
import re
import sys
from collections import defaultdict

P = (1 << 64) - (1 << 32) + 1

rust_file, cpp_file = map(Path, sys.argv[1:])

def value(items):
    v = tuple(map(int, items))
    assert len(v) == 3
    assert all(0 <= x < P for x in v)
    return v

def insert(d, k, v):
    assert k not in d, ("duplicate coefficient", k)
    d[k] = v

cpp_arrays = {}
cpp = {}
cpp_end = []

with cpp_file.open() as f:
    for line in f:
        if line.startswith("PHYS_CPP_ARRAY "):
            _, t, born, name, nr, nc, nt = line.split()

            insert(cpp_arrays, int(t),
                   (int(born), name,
                    int(nr), int(nc), int(nt)))

        elif line.startswith("PHYS_CPP "):
            _, kind, t, k, j, a, b, c = line.split()

            assert kind in ("row", "col")

            insert(cpp,
                   (int(t), int(k), kind, int(j)),
                   value((a,b,c)))

        elif line.startswith("PHYS_CPP_END "):
            cpp_end.append(int(line.split()[1]))

assert cpp_end == [len(cpp_arrays)]
assert cpp_arrays
assert sorted(cpp_arrays) == list(range(len(cpp_arrays)))

rust_terms = {}
rust = {}
rust_end = []

with rust_file.open() as f:
    for line in f:
        if line.startswith("PHYS_RUST_TERM "):
            _, t, born, name, nr, nc = line.split()

            insert(rust_terms, int(t),
                   (int(born), name, int(nr), int(nc)))

        elif line.startswith("PHYS_RUST "):
            _, kind, t, j, _ = line.split(maxsplit=4)

            assert kind in ("row", "col")

            v = value(re.findall(r"Fp\((\d+)\)", line))

            insert(rust, (int(t),kind,int(j)), v)

        elif line.startswith("PHYS_RUST_END "):
            rust_end.append(int(line.split()[1]))

assert rust_end == [len(rust_terms)]
assert sorted(rust_terms) == list(range(len(rust_terms)))
assert len(rust_terms) == 17

# Verify that every advertised coefficient was
# exported exactly once and that there are no extras.
expected_cpp = 0

for t, (born,name,nr,nc,nt) in cpp_arrays.items():
    assert nr > 0 and nc > 0 and nt > 0

    expected_cpp += nt * (nr + nc)

    for k in range(nt):
        for kind,n in [("row",nr),("col",nc)]:
            for j in range(n):
                assert (t,k,kind,j) in cpp, (
                    "missing CPP coefficient",t,k,kind,j
                )

assert len(cpp) == expected_cpp

expected_rust = 0

for t, (born,name,nr,nc) in rust_terms.items():
    assert nr > 0 and nc > 0

    expected_rust += nr + nc

    for kind,n in [("row",nr),("col",nc)]:
        for j in range(n):
            assert (t,kind,j) in rust, (
                "missing Rust coefficient",t,kind,j
            )

assert len(rust) == expected_rust

C = defaultdict(list)
R = defaultdict(list)

for t,(born,name,nr,nc,nt) in cpp_arrays.items():
    C[(born,name)].append((t,nr,nc,nt))

for t,(born,name,nr,nc) in rust_terms.items():
    R[(born,name)].append((t,nr,nc))

print("CPP_ARRAYS",len(C))
print("RUST_ARRAYS",len(R))

print("CPP_COEFFICIENT_RECORDS",len(cpp))
print("RUST_COEFFICIENT_RECORDS",len(rust))

print("=== ARRAY INVENTORY ===")

missing = sorted(set(C)-set(R))
unexpected = sorted(set(R)-set(C))

for key in sorted(set(C)|set(R)):
    print(
        "ARRAY",
        key,
        "CPP",C.get(key,[]),
        "RUST",R.get(key,[])
    )

print("MISSING_RUST_ARRAYS",missing)
print("UNEXPECTED_RUST_ARRAYS",unexpected)

shape_errors = []

for key in sorted(set(C)&set(R)):
    cd = {(nr,nc) for _,nr,nc,_ in C[key]}
    rd = {(nr,nc) for _,nr,nc in R[key]}

    if len(cd) != 1 or rd != cd:
        shape_errors.append((key,cd,rd))

print("SHAPE_ERRORS",shape_errors)

# U3 has only one logical row. Compare every
# aggregated column directly without expansion.
#
# For all other arrays, retain the factorized
# records for the next exact tensor comparison.
Z = (0,0,0)

def add(a,b):
    return tuple((x+y)%P for x,y in zip(a,b))

u3 = (0,"U3")
assert u3 in C and u3 in R

assert all(nr == 1 for _,nr,_,_ in C[u3])
assert all(nr == 1 for _,nr,_ in R[u3])

assert {nc for _,_,nc,_ in C[u3]} == {167328}
assert {nc for _,_,nc in R[u3]} == {167328}

for t,_,_,nt in C[u3]:
    for k in range(nt):
        assert cpp[t,k,"row",0] == (1,0,0)

for t,_,_ in R[u3]:
    assert rust[t,"row",0] == (1,0,0)

bad = []

for j in range(167328):
    cv = Z
    rv = Z

    for t,_,_,nt in C[u3]:
        for k in range(nt):
            cv = add(cv,cpp[t,k,"col",j])

    for t,_,_ in R[u3]:
        rv = add(rv,rust[t,"col",j])

    if cv != rv:
        bad.append(j)

print("U3_MATCHES",167328-len(bad),"/167328")
print("U3_FIRST_MISMATCHES",bad[:20])

print("PHYSICAL_EXPORT_INTEGRITY=PASS")

print(
    "PHYSICAL_INVENTORY_MATCH",
    not missing and not unexpected and not shape_errors
)

print("PHYSICAL_COEFFICIENT_EQUIVALENCE=NOT_YET_ESTABLISHED")
