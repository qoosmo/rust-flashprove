#!/usr/bin/env python3
"""Compare STACK state and affine forms with pinned C++."""
from pathlib import Path
import sys

def instrument(root):
    p=Path(root)/'verifier/src/vf_layers_check.inc'
    s=p.read_text(); anchor='    rowS = pscRow(F, st.p, As * Bs);'
    assert s.count(anchor)==1
    p.write_text(s.replace(anchor,anchor+r'''
    if (g == 0) {
      auto emit = [&](const string &name, u64 index, const Ex &x) {
        fprintf(stderr, "STACK_ORACLE %s %llu %llu %llu %llu\n", name.c_str(),
            (unsigned long long)index, (unsigned long long)eC(x,0),
            (unsigned long long)eC(x,1), (unsigned long long)eC(x,2));
      };
      auto emitForm = [&](const string &name, const Aff &form) {
        emit(name + "_constant", 0, form.c);
        std::map<u64, Ex> terms, slots;
        for (const auto &entry : form.e) {
          const u64 index = (u64)entry.row * F.trees[entry.tree].K + entry.idx;
          auto it = terms.emplace(index,eZ()).first;
          it->second = it->second + entry.coef;
        }
        for (const auto &entry : form.s) {
          auto it = slots.emplace(entry.first,eZ()).first;
          it->second = it->second + entry.second;
        }
        for (const auto &entry : terms) if (!(entry.second == eZ())) emit(name + "_array",entry.first,entry.second);
        for (const auto &entry : slots) if (!(entry.second == eZ())) emit(name + "_slot",entry.first,entry.second);
      };
      emit("target",0,st.p.target);
      emit("epsilon",0,st.p.eps);
      emit("batching",0,om[1]);
      emit("running",0,st.p.claim);
      emit("As",0,As); emit("Bs",0,Bs);
      for (size_t j=0;j<st.rs.size();j++) emit("point",j,st.rs[j]);
      for (u64 j=0;j<2+NVIRT+NCLp;j++) emit("end",j,F.shown(sA0+(u32)j));
      emitForm("row",rowS);
      // Rust retains the negative of the two upstream F.lin endpoint rows.
      emitForm("Alin",Alin-affSlot(sA0));
      emitForm("Blin",Blin-affSlot(sB0));
    }
''',1))

def load(path, marker=None):
    data={}
    active = marker is None
    with open(path) as f:
        for line in f:
            if not active:
                active = line.startswith(marker + " ")
                continue
            if not line.startswith('STACK_ORACLE '): continue
            _,name,index,*vals=line.split()
            assert len(vals)==3
            key=name,int(index)
            if key in data: raise ValueError(f'Duplicate {key} in {path}')
            data[key]=tuple(map(int,vals))
    return data

def compare(rust,cpp,bits,group=None):
    marker = {"G1": "G1_ROOT_TIE_HANDOFF", "G2": "G2_PUBLIC_JOIN_HANDOFF"}.get(group)
    a,b=load(rust, marker),load(cpp)
    for d in (a,b):
        for label in ['target','epsilon','batching','running','As','Bs','row_constant','Alin_constant','Blin_constant']:
            assert (label,0) in d,label
        assert {i for n,i in d if n=='point'}==set(range(bits))
        assert {i for n,i in d if n=='end'}==set(range(37))
        for name in ['row_array','row_slot','Alin_array','Alin_slot','Blin_array','Blin_slot']:
            assert any(k[0]==name for k in d),name
    token_points = {}
    token_rows = ()
    if group:
        token_points = {"pv": 10, "norm_point": 26, "norm_weights": 56,
                        "tv_point": 10, "tt_point": 10, "tv_end": 32, "tt_end": 266}
        token_rows = ("norm_row", "tv_row", "tt_row", "kt_row")
        for data in (a, b):
            for name, count in token_points.items():
                assert {j for n, j in data if n == name} == set(range(count)), name
            for name in ("norm_gamma", "tv_epsilon", "tt_epsilon"):
                assert (name, 0) in data, name
            for name in token_rows:
                assert (name + "_constant", 0) in data, name
                assert any(n == name + "_slot" for n, _ in data), name
    diff=[k for k in a.keys()|b.keys() if a.get(k)!=b.get(k)]
    if diff:
        for k in sorted(diff)[:15]: print(f'STACK_DIFFERENCE {k} Rust={a.get(k)} C++={b.get(k)}')
        raise ValueError(f'STACK coefficient comparison failed: {len(diff)} differences')
    for name in sorted({n for n,_ in a}): print(f'STACK_COMPARE {name}={sum(n==name for n,_ in a)}')
    if group:
        token_count = sum(
            label in token_points
            or label in ("norm_gamma", "tv_epsilon", "tt_epsilon")
            or label.startswith(tuple(row + "_" for row in token_rows))
            for label, _ in a
        )
        print(f"{group}_TOKEN_CPP_DIFFERENTIAL=PASS values={token_count}")
    else:
        token_count = 0
    print(f'STACK_CPP_DIFFERENTIAL=PASS values={len(a) - token_count} bits={bits} ends=37')

if sys.argv[1]=='instrument': instrument(sys.argv[2])
elif sys.argv[1]=='compare':
    if sys.argv[5:] not in ([], ['--g1'], ['--g2']): raise ValueError('expected --g1, --g2 or no group flag')
    group = sys.argv[5][2:].upper() if len(sys.argv) > 5 else None
    compare(sys.argv[2],sys.argv[3],int(sys.argv[4]),group)
else: raise ValueError('mode')
