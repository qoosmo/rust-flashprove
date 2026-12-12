#!/usr/bin/env python3
"""Temporary LINE oracle for disposable Rust and pinned C++ checkouts."""

import argparse
import re
from pathlib import Path

rust_line = r'^MODEL_LINE call=(\d+) name=(\w+) layer=(\d+) terms=(\d+) constant=Ext3\(\[Fp\((\d+)\), Fp\((\d+)\), Fp\((\d+)\)\]\)$'
cpp_line = r'^LINE_CPP (\d+) (\w+) (\d+) (\d+) (\d+) (\d+) (\d+)$'
rust_coef = r'^LINE_RUST_COEF (\d+) (\w+) (\d+) (\d+) Ext3\(\[Fp\((\d+)\), Fp\((\d+)\), Fp\((\d+)\)\]\)$'
cpp_coef = r'^LINE_CPP_COEF (\d+) (\w+) (\d+) (\d+) (\d+) (\d+) (\d+)$'

def read(data, pattern, with_index=False):
    result = {}
    for call, name, layer, index_or_count, *values in re.findall(pattern, data, re.M):
        key = (int(call), name, int(layer))
        if with_index:
            key += (int(index_or_count),)
        else:
            values = [index_or_count, *values]
        if key in result:
            raise ValueError(f'duplicate entry {key}')
        result[key] = tuple(map(int, values))
    return result

def compare(actual, expected, label):
    differences = [key for key in actual.keys() | expected.keys() if actual.get(key) != expected.get(key)]
    for key in sorted(differences)[:10]:
        print(f'{label} {key}: Rust={actual.get(key)} C++={expected.get(key)}')
    if differences:
        raise ValueError(f'{len(differences)} {label} differences')
    print(f'{len(actual)} {label} matched exactly')


def instrument(rust: Path, cpp: Path):
    edits = [
        (rust / "crates/flashprove-walk/src/model_lines.rs",
         '                out.add_scaled(&a, E::ZERO - local.factor * wl);', r"""                for (index, coefficient) in &a.entries {
                    println!("LINE_RUST_COEF {q} {} {lam} {index} {coefficient:?}", seg.name);
                }
                out.add_scaled(&a, E::ZERO - local.factor * wl);"""),
        (cpp / "verifier/src/vf_layers_check.inc",
         '        affAdd(lines, LINE(s.name, lam), eZ() - el[lam]);',
         r"""        const Aff form = LINE(s.name, lam);
        if (g == 0) {
          std::map<u64, Ex> terms;
          for (const auto &entry : form.e) {
            const u64 index = (u64) entry.row * F.trees[entry.tree].K + entry.idx;
            auto it = terms.emplace(index, eZ()).first;
            it->second = it->second + entry.coef;
          }
          size_t nonzero = 0;
          for (const auto &term : terms) {
            if (term.second == eZ()) continue;
            ++nonzero;
            fprintf(stderr, "LINE_CPP_COEF %zu %s %llu %llu %llu %llu %llu\n", q,
                    s.name.c_str(), (unsigned long long)lam, (unsigned long long)term.first,
                    (unsigned long long)eC(term.second, 0), (unsigned long long)eC(term.second, 1),
                    (unsigned long long)eC(term.second, 2));
          }
          fprintf(stderr, "LINE_CPP %zu %s %llu %zu %llu %llu %llu\n", q, s.name.c_str(),
                  (unsigned long long)lam, nonzero,
                  (unsigned long long)eC(form.c, 0), (unsigned long long)eC(form.c, 1),
                  (unsigned long long)eC(form.c, 2));
        }
        affAdd(lines, form, eZ() - el[lam]);"""),
    ]
    for path, anchor, replacement in edits:
        source = path.read_text()
        if source.count(anchor) != 1 or replacement in source:
            raise ValueError(f"Unexpected or already instrumented source: {path}")
        path.write_text(source.replace(anchor, replacement, 1))


def compare_logs(paths, marker=None):
    rust, cpp = (Path(p).read_text() for p in paths)
    if marker:
        _, found, rust = rust.partition(f"\n{marker} ")
        if not found:
            raise ValueError(f"missing {marker} in Rust trace")
    rust_forms, cpp_forms = read(rust, rust_line), read(cpp, cpp_line)
    assert len(rust_forms) == len(cpp_forms) == 118
    compare(rust_forms, cpp_forms, 'form constants and nonzero term counts')

    rust_terms, cpp_terms = read(rust, rust_coef, True), read(cpp, cpp_coef, True)
    assert len(rust_terms) == sum(form[0] for form in rust_forms.values())
    assert len(cpp_terms) == sum(form[0] for form in cpp_forms.values())
    compare(rust_terms, cpp_terms, 'logical U3 indices and coefficients')

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("instrument", "compare"))
    parser.add_argument("paths", nargs=2, type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--g2", action="store_true", help="compare the third feed-forward group")
    group.add_argument("--g1", action="store_true", help="compare the second feed-forward group")
    args = parser.parse_args()
    if args.mode == "instrument":
        instrument(*args.paths)
    else:
        marker = "G2_PUBLIC_JOIN_HANDOFF" if args.g2 else "G1_ROOT_TIE_HANDOFF" if args.g1 else None
        compare_logs(args.paths, marker)
