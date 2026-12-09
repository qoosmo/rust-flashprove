#!/usr/bin/env python3
"""Instrument disposable pinned C++ sources and compare first-group SEMANTICS traces."""

import argparse
from pathlib import Path


def instrument(root):
    path = root / "verifier/src/vf_layers_check.inc"
    source = path.read_text()
    if "SEMANTICS_CPP" in source:
        raise ValueError("already instrumented")
    start = source.index("    F.section(\"norms: the layer's two end")
    gated = source.index("    // The product layers for hh", start)
    selectors = source.index("      F.section(\"the selector's entries sum to 1\");", gated)
    end = source.index("    // The lookup's three claims", selectors)
    norms = source[start:gated].replace("F.lin(", "semLin(")
    # The token PSC itself is reconstructed earlier and is outside SEMANTICS.
    norms = norms.replace("semLin(pscRow(F, tV.p, S0));", "F.lin(pscRow(F, tV.p, S0));")
    one_hot = source[selectors:end].replace("F.lin(", "semLin(")
    helper = r"""    size_t semRow = 0;
    auto semLin = [&](const Aff &form) {
      if (g == 0) {
        auto emit = [&](const char *kind, u64 index, const Ex &x) {
          fprintf(stderr, "SEMANTICS_CPP %zu %s %llu %llu %llu %llu\n", semRow, kind,
                  (unsigned long long)index, (unsigned long long)eC(x, 0),
                  (unsigned long long)eC(x, 1), (unsigned long long)eC(x, 2));
        };
        emit("constant", 0, form.c);
        std::map<u64, Ex> arrays, slots;
        for (const auto &term : form.e) {
          const u64 index = (u64)term.row * F.trees[term.tree].K + term.idx;
          auto &x = arrays.emplace(index, eZ()).first->second;
          x = x + term.coef;
        }
        for (const auto &term : form.s) {
          auto &x = slots.emplace(term.first, eZ()).first->second;
          x = x + term.second;
        }
        for (const auto &term : arrays) if (!(term.second == eZ())) emit("array", term.first, term.second);
        for (const auto &term : slots) if (!(term.second == eZ())) emit("slot", term.first, term.second);
        ++semRow;
      }
      F.lin(form);
    };
"""
    path.write_text(source[:start] + helper + norms + source[gated:selectors] + one_hot + source[end:])


def read_trace(path, side):
    records = {}
    with path.open() as stream:
        for line in stream:
            if not line.startswith(f"SEMANTICS_{side} "):
                continue
            _, row, kind, index, *values = line.split()
            key = (int(row), kind, int(index))
            if key in records or len(values) != 3:
                raise ValueError(f"Invalid or repeated record in {path}: {line}")
            records[key] = tuple(map(int, values))
    return records


def compare(rust, cpp):
    actual, expected = read_trace(rust, "RUST"), read_trace(cpp, "CPP")
    for records in (actual, expected):
        rows = {row for row, kind, _ in records if kind == "constant"}
        if rows != set(range(439)):
            raise ValueError(f"Unexpected SEMANTICS row inventory: {len(rows)}")
    differences = [key for key in actual.keys() | expected.keys()
                   if actual.get(key) != expected.get(key)]
    for key in sorted(differences)[:10]:
        print(f"{key}: Rust={actual.get(key)} C++={expected.get(key)}")
    if differences:
        raise ValueError(f"{len(differences)} SEMANTICS mismatches")
    print(f"SEMANTICS_CPP_DIFFERENTIAL=PASS rows=439 records={len(actual)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("instrument").add_argument("source", type=Path)
    comparer = modes.add_parser("compare")
    comparer.add_argument("rust", type=Path)
    comparer.add_argument("cpp", type=Path)
    args = parser.parse_args()
    if args.mode == "instrument":
        instrument(args.source)
    else:
        compare(args.rust, args.cpp)
