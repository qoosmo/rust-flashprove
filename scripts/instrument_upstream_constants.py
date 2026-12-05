#!/usr/bin/env python3

from pathlib import Path
import sys

root = Path(sys.argv[1])

p = root / "verifier/src/vf_subproof_engine.h"

s = p.read_text()

anchor = "    c0 = c0 + w * a.c;"

assert s.count(anchor) == 1
assert "G0_CONST_CPP" not in s

addition = r'''
    // Diagnostic-only cumulative constant export.
    if (G_.find("G0") != string::npos
        || G_.find("G_0") != string::npos) {
      const Ex values[2] = {w * a.c, c0};

      for (int kind = 0; kind < 2; kind++) {
        const blk::E x = toBlkE(values[kind]);

        fprintf(
            stderr,
            "G0_CONST_CPP %u %d %llu %llu %llu\n",
            nClaim,
            kind,
            (unsigned long long)x.c[0].v,
            (unsigned long long)x.c[1].v,
            (unsigned long long)x.c[2].v);
      }
    }
'''

s = s.replace(
    anchor,
    anchor + "\n" + addition,
    1
)

# The serializer is defined later in
# vf_subproof_segment.h. Declare it before HFork.
declaration = "static blk::E toBlkE(const Ex &x);"

assert s.count("#pragma once") == 1
assert declaration not in s

s = s.replace(
    "#pragma once",
    "#pragma once\n" + declaration + "\n",
    1
)

p.write_text(s)

p = root / "verifier/src/vf_subproof_segment.h"

s = p.read_text()

anchor = "  F.settle(LS, c0, T.used);"

assert s.count(anchor) == 1

addition = r'''
  if (T.used == 3204) {
    const blk::E raw = toBlkE(F.c0);
    const blk::E shift = toBlkE(c0 - F.c0);

    fprintf(
        stderr,
        "G0_RAW_CPP %llu %llu %llu\n",
        (unsigned long long)raw.c[0].v,
        (unsigned long long)raw.c[1].v,
        (unsigned long long)raw.c[2].v);

    fprintf(
        stderr,
        "G0_SHIFT_CPP %llu %llu %llu\n",
        (unsigned long long)shift.c[0].v,
        (unsigned long long)shift.c[1].v,
        (unsigned long long)shift.c[2].v);
  }
'''

p.write_text(
    s.replace(anchor, anchor + "\n" + addition, 1)
)

print("PASS: upstream constant instrumentation")
