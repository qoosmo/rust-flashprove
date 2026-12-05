#!/usr/bin/env python3
from pathlib import Path
import sys

root = Path(sys.argv[1]) / "verifier/src"

p = root / "vf_sumcheck_psc.h"
s = p.read_text()

anchor = "  p.claim = blk::poly_at(q, ExFieldAdapter{r}).v;"

assert s.count(anchor) == 1

addition = r'''
  if (p.first == 1902 || p.first == 1943) {
    auto emit = [&](const char *name, const Ex &x) {
      fprintf(stderr,
        "PSC_ROUND_CPP %u %zu %s %llu %llu %llu\n",
        p.first, p.r.size(), name,
        (unsigned long long)x.c[0],
        (unsigned long long)x.c[1],
        (unsigned long long)x.c[2]);
    };
    emit("challenge", r);
    emit("running", p.claim);
  }
'''

p.write_text(s.replace(
    anchor, anchor + "\n" + addition, 1
))

p = root / "vf_subproof_engine.h"
s = p.read_text()

anchor = "    o.r[mu - 1 - v] = roundIn(F, tr, slot, RoundForm::EQ2, p, rho[mu - 1 - v]);"

assert s.count(anchor) == 1

addition = r'''
    if ((F.G_ == "G0" || F.G_ == "G_0") &&
        (p.first == 1902 || p.first == 1943)) {
      const Ex x = rho[mu - 1 - v];
      fprintf(stderr,
        "GATED_WEIGHT_CPP %u %d %d %llu %llu %llu\n",
        p.first, j, v,
        (unsigned long long)x.c[0],
        (unsigned long long)x.c[1],
        (unsigned long long)x.c[2]);
    }
'''

p.write_text(s.replace(anchor, addition + anchor, 1))

p = root / "vf_layers_check.inc"
s = p.read_text()

a = s.index("    Ex As = F.shown(sA0), Bs = F.shown(sB0);")
b = s.index("    if (wD != ll + lPf)", a)

section = s[a:b]

anchor = "    for (auto &b : bl) {"

assert section.count(anchor) == 1

addition = r'''
      const Ex beforeA = As, beforeB = Bs, beforeLin = Alin.c;
      auto emitPanel = [&]() {
        if (g != 0) return;
        auto emit = [&](const char *name, const Ex &x) {
          fprintf(stderr,
            "PANEL_CPP %zu %s %llu %llu %llu\n",
            b.listNo, name,
            (unsigned long long)x.c[0],
            (unsigned long long)x.c[1],
            (unsigned long long)x.c[2]);
        };
        fprintf(stderr,
          "PANEL_GEOMETRY_CPP %zu %llu %d\n",
          b.listNo, (unsigned long long)b.off, b.w);
        emit("ec", b.ec);
        emit("delta_a", As - beforeA);
        emit("delta_b", Bs - beforeB);
        emit("alin", Alin.c - beforeLin);
        for (size_t i = 0; i < b.wt.size(); i++)
          emit("wt", b.wt[i]);
      };
'''

section = section.replace(
    anchor, anchor + "\n" + addition, 1
)

assert section.count("        continue;") == 2

section = section.replace(
    "        continue;",
    "        emitPanel();\n        continue;"
)

anchor = "    }\n"

pos = section.rfind(anchor)

assert pos >= 0

section = (
    section[:pos] +
    "      emitPanel();\n" +
    section[pos:]
)

p.write_text(s[:a] + section + s[b:])

print("PASS: upstream gated rounds exported")
print("PASS: upstream stack panel contributions exported")
