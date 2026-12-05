#!/usr/bin/env python3
"""Diagnostic-only export of G0 physical virtual rows."""

from pathlib import Path
import sys

p = Path(sys.argv[1]) / \
    "verifier/src/vf_subproof_segment.h"

s = p.read_text()

anchor = """  blk::ReqEquation eq;
  for (size_t ti = 0; ti < T.nt.size(); ti++) {"""

assert s.count(anchor) == 1

addition = r'''
  // Diagnostic-only export of G0 physical coefficients.
  if (currentSegment->link == 0 && T.used == 3204) {
    auto emitPhysical = [](const char *kind,
                           size_t tree,
                           size_t term,
                           size_t index,
                           const Ex &value) {
      const blk::E x = toBlkE(value);

      std::fprintf(
          stderr,
          "PHYS_CPP %s %zu %zu %zu %llu %llu %llu\n",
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
          "PHYS_CPP_ARRAY %zu %zu %s %llu %llu %zu\n",
          ti,
          id.first,
          id.second.c_str(),
          (unsigned long long)X.R,
          (unsigned long long)X.K,
          X.rows.size());

      for (size_t k = 0; k < X.rows.size(); k++) {
        const HRow &r = X.rows[k];

        if (r.coef.size() != X.R ||
            r.L.size() != X.K || r.L0)
          refuse(F.G_ + "physical-export-shape");

        for (size_t i = 0; i < r.coef.size(); i++)
          emitPhysical("row", ti, k, i, r.coef[i]);

        for (size_t j = 0; j < r.L.size(); j++)
          emitPhysical("col", ti, k, j, r.L[j]);
      }
    }

    std::fprintf(stderr, "PHYS_CPP_END %zu\n", T.nt.size());
  }

'''

p.write_text(s.replace(
    anchor, addition + anchor, 1
))

print("PASS: upstream physical virtual rows instrumented")
