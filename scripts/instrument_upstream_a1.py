#!/usr/bin/env python3
"""Diagnostic-only A1 export on pinned H821."""

from pathlib import Path
import sys

root = Path(sys.argv[1])

p = root / "verifier/src/vf_subproof_engine.h"

s = p.read_text()

anchor = "    c0 = c0 + w * a.c;"

assert s.count(anchor) == 1
assert "A1_CONST_CPP" not in s

addition = r'''
    // Diagnostic-only A1 constant prefixes.
    if (G_.find("A1") != string::npos
        || G_.find("A_1") != string::npos) {
      const Ex values[2] = {w * a.c, c0};

      for (int kind = 0; kind < 2; kind++) {
        const blk::E x = toBlkE(values[kind]);

        std::fprintf(
            stderr,
            "A1_CONST_CPP %u %d %llu %llu %llu\n",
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

print("A1_CPP_PREFIX_INSTRUMENTATION=PASS")

p = root / "verifier/src/vf_subproof_segment.h"

s = p.read_text()

assert "A1_PHYS_CPP_ARRAY" not in s
assert "A1_DIFF_CPP" not in s

anchor = """  blk::ReqEquation eq;
  for (size_t ti = 0; ti < T.nt.size(); ti++) {"""

assert s.count(anchor) == 1

physical = r'''
  // Diagnostic-only A1 physical export.
  // Never changes the original REQ equation.
  if (currentSegment->link == 3 && T.used == 3076) {
    std::fprintf(
        stderr,
        "A1_CPP_SEGMENT link=%zu slots=%u claims=%u trees=%zu\n",
        (size_t)currentSegment->link,
        (unsigned)T.used,
        (unsigned)F.nClaim,
        T.nt.size());

    auto emitA1Physical = [](
        const char *kind,
        size_t tree,
        size_t term,
        size_t index,
        const Ex &value) {

      const blk::E x = toBlkE(value);

      std::fprintf(
          stderr,
          "A1_PHYS_CPP %s %zu %zu %zu %llu %llu %llu\n",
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
          "A1_PHYS_CPP_ARRAY %zu %zu %s %llu %llu %zu\n",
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
          refuse(F.G_ + "a1-export-shape");

        for (size_t i = 0; i < r.coef.size(); i++)
          emitA1Physical("row",ti,k,i,r.coef[i]);

        for (size_t j = 0; j < r.L.size(); j++)
          emitA1Physical("col",ti,k,j,r.L[j]);
      }
    }

    std::fprintf(
        stderr,
        "A1_PHYS_CPP_END %zu\n",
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
  // Diagnostic-only A1 mask settlement.
  if (currentSegment->link == 3 && T.used == 3076) {
    auto emitA1 = [](
        const char *name,
        long long index,
        const Ex &value) {

      const blk::E x = toBlkE(value);

      std::fprintf(
          stderr,
          "A1_DIFF_CPP %s %lld %llu %llu %llu\n",
          name,index,
          (unsigned long long)x.c[0].v,
          (unsigned long long)x.c[1].v,
          (unsigned long long)x.c[2].v);
    };

    emitA1("chi",-1,F.theta);
    emitA1("raw",-1,F.c0);
    emitA1("shift",-1,c0-F.c0);

    for (size_t j = 0; j < T.used; j++)
      emitA1("mask",(long long)j,LS[j]);

    emitA1("constant",-1,c0);
    emitA1("target",-1,eZ()-c0);
  }
'''

s = s.replace(
    anchor,
    anchor + "\n" + settlement,
    1,
)

p.write_text(s)

print("A1_CPP_SETTLEMENT_INSTRUMENTATION=PASS")
print("A1_CPP_PHYSICAL_INSTRUMENTATION=PASS")

# Export the actual public state of the
# main A1 forest, not a reconstruction.

p = root / "verifier/src/vf_lookup_argument.h"

s = p.read_text()

anchor = "    h.leavesA = h.alpha - eO() - row;"

assert s.count(anchor) == 1
assert "A1_PUBLIC_CPP" not in s

addition = r'''
    // Diagnostic-only public lookup state.
    if ((F.G_.find("A1") != string::npos ||
         F.G_.find("A_1") != string::npos) &&
         NC == 4 && dT == 20 && rK == 2 &&
         d == 18 && m == 23) {

      auto emit = [](const char *name,
                     size_t j,
                     const Ex &value) {

        const blk::E x = toBlkE(value);

        std::fprintf(
            stderr,
            "A1_PUBLIC_CPP %s %zu %llu %llu %llu\n",
            name, j,
            (unsigned long long)x.c[0].v,
            (unsigned long long)x.c[1].v,
            (unsigned long long)x.c[2].v);
      };

      emit("theta", 0, h.theta);
      emit("alpha", 0, h.alpha);
      emit("padding_product", 0, h.a);
      emit("shifted_table", 0, row);
      emit("leaves_a", 0, h.leavesA);

      for (int c = 0; c < NC; c++) {
        emit("table_mle", c, h.tT[c]);
        emit("forest_weight", c, h.e[c]);
        emit("padding_key", c, h.padKey(c));

        std::fprintf(
            stderr,
            "A1_PUBLIC_CPP_CALL %d %s %llu %llu %llu\n",
            c, cl[c]->name.c_str(),
            (unsigned long long)cl[c]->t0,
            (unsigned long long)cl[c]->tauAt(cl[c]->t0),
            (unsigned long long)h.first[c]);
      }

      for (int y = 0; y < h.NT; y++) {
        emit("padding_count", y, eB(h.pub[y]));

        std::fprintf(
            stderr,
            "A1_PUBLIC_CPP_TREE %d %d %llu\n",
            y, h.callOf[y],
            (unsigned long long)h.pub[y]);
      }

      for (size_t j = 0; j < h.zx.size(); j++)
        emit("zx", j, h.zx[j]);

      for (size_t j = 0; j < h.zy.size(); j++)
        emit("zy", j, h.zy[j]);

      for (size_t j = 0; j < h.zb[0].size(); j++)
        emit("leaf_point", j, h.zb[0][j]);

      std::fprintf(stderr, "A1_PUBLIC_CPP_END\n");
    }
'''

p.write_text(
    s.replace(anchor, anchor + "\n" + addition, 1)
)

print("A1_CPP_PUBLIC_STATE_INSTRUMENTATION=PASS")
