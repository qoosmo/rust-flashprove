#!/usr/bin/env python3
"""Diagnostic-only G1 export on pinned H821."""

from pathlib import Path
import sys

root = Path(sys.argv[1])

p = root / "verifier/src/vf_subproof_engine.h"

s = p.read_text()

anchor = "    c0 = c0 + w * a.c;"

assert s.count(anchor) == 1
assert "G1_CONST_CPP" not in s

addition = r'''
    // Diagnostic-only G1 constant prefixes.
    if (G_ == "G1:") {
      const Ex values[2] = {w * a.c, c0};

      for (int kind = 0; kind < 2; kind++) {
        const blk::E x = toBlkE(values[kind]);

        std::fprintf(
            stderr,
            "G1_CONST_CPP %u %d %llu %llu %llu\n",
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
    1,
)

declaration = "static blk::E toBlkE(const Ex &x);"

if declaration not in s:
    assert s.count("#pragma once") == 1

    s = s.replace(
        "#pragma once",
        "#pragma once\n" + declaration + "\n",
        1,
    )

p.write_text(s)

print("G1_CPP_PREFIX_INSTRUMENTATION=PASS")

p = root / "verifier/src/vf_subproof_segment.h"

s = p.read_text()

assert "G1_PHYS_CPP_ARRAY" not in s
assert "G1_DIFF_CPP" not in s

anchor = """  blk::ReqEquation eq;
  for (size_t ti = 0; ti < T.nt.size(); ti++) {"""

assert s.count(anchor) == 1

physical = r'''
  // Diagnostic-only G1 physical export.
  // Never changes the original REQ equation.
  if (currentSegment->link == 2 && T.used == 3203) {
    std::fprintf(
        stderr,
        "G1_CPP_SEGMENT link=%zu slots=%u claims=%u trees=%zu\n",
        (size_t)currentSegment->link,
        (unsigned)T.used,
        (unsigned)F.nClaim,
        T.nt.size());

    auto emitG1Physical = [](
        const char *kind,
        size_t tree,
        size_t term,
        size_t index,
        const Ex &value) {

      const blk::E x = toBlkE(value);

      std::fprintf(
          stderr,
          "G1_PHYS_CPP %s %zu %zu %zu %llu %llu %llu\n",
          kind, tree, term, index,
          (unsigned long long)x.c[0].v,
          (unsigned long long)x.c[1].v,
          (unsigned long long)x.c[2].v);
    };

    for (size_t ti = 0; ti < T.nt.size(); ti++) {
      const HTree &X = F.trees[ti];
      const auto &id = (*currentSegment->arrayOf)[ti];

      std::fprintf(
          stderr,
          "G1_PHYS_CPP_ARRAY %zu %zu %s %llu %llu %zu\n",
          ti,
          (size_t)id.first,
          id.second.c_str(),
          (unsigned long long)X.R,
          (unsigned long long)X.K,
          X.rows.size());

      for (size_t k = 0; k < X.rows.size(); k++) {
        const HRow &r = X.rows[k];

        if (r.coef.size() != X.R ||
            r.L.size() != X.K || r.L0)
          refuse(F.G_ + "g1-export-shape");

        for (size_t i = 0; i < r.coef.size(); i++)
          emitG1Physical("row",ti,k,i,r.coef[i]);

        for (size_t j = 0; j < r.L.size(); j++)
          emitG1Physical("col",ti,k,j,r.L[j]);
      }
    }

    std::fprintf(
        stderr,
        "G1_PHYS_CPP_END %zu\n",
        T.nt.size());
  }

'''

s = s.replace(
    anchor,
    physical + anchor,
    1,
)

anchor = "  F.settle(LS, c0, T.used);"

assert s.count(anchor) == 1

settlement = r'''
  // Diagnostic-only G1 mask settlement.
  if (currentSegment->link == 2 && T.used == 3203) {
    auto emitG1 = [](
        const char *name,
        long long index,
        const Ex &value) {

      const blk::E x = toBlkE(value);

      std::fprintf(
          stderr,
          "G1_DIFF_CPP %s %lld %llu %llu %llu\n",
          name,index,
          (unsigned long long)x.c[0].v,
          (unsigned long long)x.c[1].v,
          (unsigned long long)x.c[2].v);
    };

    emitG1("chi",-1,F.theta);
    emitG1("raw",-1,F.c0);
    emitG1("shift",-1,c0-F.c0);

    for (size_t j = 0; j < T.used; j++)
      emitG1("mask",(long long)j,LS[j]);

    emitG1("constant",-1,c0);
    emitG1("target",-1,eZ()-c0);
  }
'''

s = s.replace(
    anchor,
    anchor + "\n" + settlement,
    1,
)

p.write_text(s)

print("G1_CPP_SETTLEMENT_INSTRUMENTATION=PASS")
print("G1_CPP_PHYSICAL_INSTRUMENTATION=PASS")
