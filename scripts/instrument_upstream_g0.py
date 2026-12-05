#!/usr/bin/env python3
"""Diagnostic-only settlement export on pinned upstream."""

from pathlib import Path
import sys

root = Path(sys.argv[1])

p = root / "verifier/src/vf_subproof_segment.h"

s = p.read_text()

anchor = "  F.settle(LS, c0, T.used);"

assert s.count(anchor) == 1
assert "RUSTFLASH_G0_SETTLEMENT" not in s

addition = r'''
  // RUSTFLASH_G0_SETTLEMENT: diagnostic only.
  // Emit the first 3204-slot settlement in this
  // process, with the canonical block-field encoding.
  static bool rustflashG0Emitted = false;

  if (!rustflashG0Emitted && T.used == 3204) {
    rustflashG0Emitted = true;

    auto emitG0 = [](const char *name,
                     long long index,
                     const Ex &value) {
      const blk::E x = toBlkE(value);

      std::fprintf(
          stderr,
          "G0_DIFF %s %lld %llu %llu %llu\n",
          name,
          index,
          (unsigned long long)x.c[0].v,
          (unsigned long long)x.c[1].v,
          (unsigned long long)x.c[2].v);
    };

    emitG0("chi", -1, F.theta);

    for (size_t j = 0; j < T.used; j++)
      emitG0("mask", (long long)j, LS[j]);

    emitG0("constant", -1, c0);
    emitG0("target", -1, eZ() - c0);
  }
'''

s = s.replace(
    anchor,
    anchor + "\n" + addition,
    1
)

s = "#include <cstdio>\n" + s

p.write_text(s)

print("PASS: upstream settlement instrumented")
print("PASS: existing canonical serializer reused")
