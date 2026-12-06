#!/usr/bin/env python3
"""Exact G1 differential; no tolerance or sampling."""

import re
import sys
from pathlib import Path

P = 2**64 - 2**32 + 1

ZERO = (0,0,0)

def canonical(v):
    assert len(v) == 3, v
    assert all(0 <= x < P for x in v), v
    return tuple(v)

def add(a,b):
    return tuple(
        (x+y)%P for x,y in zip(a,b)
    )

def mul(x,y):
    a,b,c = x
    d,e,f = y

    return (
        (a*d+2*(b*f+c*e))%P,
        (a*e+b*d+2*c*f)%P,
        (a*f+b*e+c*d)%P,
    )

def rust_coeff(line):
    return canonical(tuple(
        map(int,re.findall(
            r'Fp\((\d+)\)',line
        ))
    ))

def put(dst,key,value):
    assert key not in dst,(
        "duplicate record",key
    )
    dst[key] = value

def rust(path):
    scalar = {}
    masks = {}
    u3 = {}
    prefix = {}

    for line in Path(path).read_text().splitlines():
        p = line.split()

        if line.startswith("G1_DIFF "):
            k = p[1]
            v = rust_coeff(line)

            if k == "mask":
                put(masks,int(p[2]),v)
            elif k == "u3":
                put(u3,int(p[2]),v)
            else:
                put(scalar,k,v)

        elif line.startswith("G1_RAW_CONSTANT "):
            put(
                scalar,"raw",
                rust_coeff(line)
            )

        elif line.startswith("G1_SETTLEMENT_SHIFT "):
            put(
                scalar,"shift",
                rust_coeff(line)
            )

        elif line.startswith("G1_CONST_PREFIX "):
            put(
                prefix,int(p[1]),
                rust_coeff(line)
            )

    return scalar,masks,u3,prefix

def cpp(path):
    scalar = {}
    masks = {}
    prefix = {}
    arrays = {}
    factors = {}
    segments = []
    end = []

    for line in Path(path).read_text().splitlines():
        p = line.split()

        if line.startswith("G1_CPP_SEGMENT "):
            segments.append(line)

        elif line.startswith("G1_DIFF_CPP "):
            k = p[1]
            j = int(p[2])
            v = canonical(tuple(
                map(int,p[3:6])
            ))

            if k == "mask":
                put(masks,j,v)
            else:
                assert j == -1
                put(scalar,k,v)

        elif line.startswith("G1_CONST_CPP "):
            # C++ exports the completed claim count.
            # Rust exports the zero-based claim index.
            j = int(p[1]) - 1
            kind = int(p[2])

            assert kind in (0,1)

            if kind == 1:
                put(
                    prefix,j,
                    canonical(tuple(
                        map(int,p[3:6])
                    ))
                )

        elif line.startswith("G1_PHYS_CPP_ARRAY "):
            ti,born = map(int,p[1:3])
            name = p[3]
            rows,cols,terms = map(int,p[4:7])

            put(
                arrays,ti,
                (born,name,rows,cols,terms)
            )

        elif line.startswith("G1_PHYS_CPP "):
            kind = p[1]
            ti,k,j = map(int,p[2:5])

            put(
                factors,
                (ti,k,kind,j),
                canonical(tuple(
                    map(int,p[5:8])
                ))
            )

        elif line.startswith("G1_PHYS_CPP_END "):
            end.append(int(p[1]))

    assert len(segments) == 1,segments
    assert "link=2 " in segments[0]
    assert "slots=3203 " in segments[0]
    assert "claims=1516 " in segments[0]

    assert len(arrays) == 12,arrays
    assert len(factors) == 722677,len(factors)
    assert end == [len(arrays)],end
    assert sorted(arrays) == list(
        range(len(arrays))
    )

    u3_arrays = [
        (ti,a)
        for ti,a in arrays.items()
        if a[1] == "U3"
    ]

    assert len(u3_arrays) == 1,u3_arrays

    ti,(born,name,rows,cols,terms) = u3_arrays[0]

    assert born == 2,born
    assert rows == 1,rows
    assert cols == 166688,cols
    assert terms == 1,terms

    # Independently expand the original C++
    # rank-one physical U3 terms.
    u3 = {}

    for j in range(cols):
        value = ZERO

        for k in range(terms):
            value = add(
                value,
                mul(
                    factors[(ti,k,"row",0)],
                    factors[(ti,k,"col",j)],
                )
            )

        if j < 166688:
            u3[j] = value
        else:
            assert value == ZERO,(
                "nonzero U3 padding",j,value
            )

    print(
        f"CPP_U3_PHYSICAL born={born} "
        f"rows={rows} columns={cols} "
        f"terms={terms}"
    )

    print("CPP_PHYSICAL_ARRAYS",len(arrays))
    print("CPP_PHYSICAL_FACTORS",len(factors))

    for ti,a in arrays.items():
        print("CPP_ARRAY",ti,*a)

    return scalar,masks,u3,prefix

def compare(name,a,b):
    assert set(a) == set(b),(
        name,
        "inventory mismatch",
        len(a),len(b),
        list(set(a)-set(b))[:10],
        list(set(b)-set(a))[:10],
    )

    differences = [
        (k,a[k],b[k])
        for k in sorted(a)
        if a[k] != b[k]
    ]

    print(
        f"{name}_MATCH="
        f"{len(a)-len(differences)}/{len(a)}"
    )

    for k,x,y in differences[:8]:
        print(
            name,"MISMATCH",k,
            "RUST",x,"CPP",y
        )

    if differences:
        print(
            name,
            "FIRST_MISMATCH",
            differences[0][0]
        )

    return not differences

def main():
    if sys.flags.optimize:
        raise RuntimeError(
            "Assertions must be enabled"
        )
    a = rust(sys.argv[1])
    b = cpp(sys.argv[2])

    assert set(a[0]) == {
        "chi","raw","shift",
        "constant","target",
    }

    assert set(b[0]) == set(a[0])

    for side in [a,b]:
        assert sorted(side[1]) == list(
            range(3203)
        )

        free = [
            j for j,v in side[1].items()
            if v == ZERO
        ]

        assert free == [2004],free

        assert sorted(side[2]) == list(
            range(166688)
        )

        assert sorted(side[3]) == list(
            range(1516)
        )

        assert side[0]["target"] == tuple(
            (-x)%P
            for x in side[0]["constant"]
        )

        assert add(
            side[0]["raw"],
            side[0]["shift"],
        ) == side[0]["constant"]

    for k in [
        "chi","raw","shift",
        "constant","target"
    ]:
        print(
            f"G1_{k.upper()}_MATCH="
            + ("PASS" if a[0][k]==b[0][k]
               else "FAIL")
        )

    checks = [
        compare("G1_SCALARS",a[0],b[0]),
        compare("G1_MASKS",a[1],b[1]),
        compare("G1_U3",a[2],b[2]),
        compare("G1_PREFIXES",a[3],b[3]),
    ]

    if not all(checks):
        print("G1_CPP_DIFFERENTIAL=FAIL")
        return 1

    print("G1_CPP_DIFFERENTIAL=PASS")

    return 0

if __name__ == "__main__":
    sys.exit(main())
