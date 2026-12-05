#!/usr/bin/env python3

from pathlib import Path
import sys

root = Path(sys.argv[1])

p = root / "verifier/src/vf_sumcheck_psc.h"
s = p.read_text()

anchor = "  affAdd(u, kept, p.eps);"

assert s.count(anchor) == 1

addition = r'''
  if (F.G_.find("G0") != string::npos
      || F.G_.find("G_0") != string::npos) {

    auto emit = [&](const char *name, const Ex &x) {
      fprintf(stderr,
          "PSC_CPP %u %s %llu %llu %llu\n",
          p.first, name,
          (unsigned long long)x.c[0],
          (unsigned long long)x.c[1],
          (unsigned long long)x.c[2]);
    };

    emit("target", p.target);
    emit("eps", p.eps);
    emit("running", p.claim);
    emit("summand", S0);
    emit("old_factor", P);
    emit("start_constant", p.start.c);
    emit("row_constant", u.c);
  }
'''

p.write_text(s.replace(
    anchor, anchor + "\n" + addition, 1
))

p = root / "verifier/src/vf_layers_check.inc"
s = p.read_text()

anchor = "    rowS = pscRow(F, st.p, As * Bs);"

assert s.count(anchor) == 1

addition = r'''
    if (g == 0) {
      auto emit = [&](const char *name, const Ex &x) {
        fprintf(stderr,
            "STACK_CPP %s %llu %llu %llu\n",
            name,
            (unsigned long long)x.c[0],
            (unsigned long long)x.c[1],
            (unsigned long long)x.c[2]);
      };
      emit("As", As);
      emit("Bs", Bs);
      emit("Alin_constant", Alin.c);
      emit("Blin_constant", Blin.c);
      emit("start_constant", st.p.start.c);
    }
'''

p.write_text(s.replace(
    anchor, addition + "\n" + anchor, 1
))

print("PASS: upstream operands instrumented")
