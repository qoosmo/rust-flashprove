#!/usr/bin/env python3
"""Diagnostic-only exact GATED comparison against the pinned C++ verifier."""
import re
import sys
from pathlib import Path

def instrument(root, group=0):
    p = Path(root) / "verifier/src/vf_layers_check.inc"
    s = p.read_text()
    anchor = '    F.section("gated product: the product layer");'
    helper = r'''
    auto gatedEmit = [&](const string &name, u64 index, const Ex &x) {
      if (g != 0) return;
      fprintf(stderr, "GATED_CPP %s %llu %llu %llu %llu\n", name.c_str(),
          (unsigned long long)index, (unsigned long long)eC(x,0),
          (unsigned long long)eC(x,1), (unsigned long long)eC(x,2));
    };
    auto gatedForm = [&](const string &name, const Aff &form) {
      if (g != 0) return;
      gatedEmit(name+"_constant",0,form.c);
      std::map<u64,Ex> terms, slots;
      for (const auto &entry : form.e) {
        const u64 index = (u64)entry.row * F.trees[entry.tree].K + entry.idx;
        auto it = terms.emplace(index,eZ()).first;
        it->second = it->second + entry.coef;
      }
      for (const auto &entry : form.s) {
        auto it = slots.emplace(entry.first,eZ()).first;
        it->second = it->second + entry.second;
      }
      for (const auto &entry : terms) if (!(entry.second == eZ())) gatedEmit(name+"_array",entry.first,entry.second);
      for (const auto &entry : slots) if (!(entry.second == eZ())) gatedEmit(name+"_slot",entry.first,entry.second);
    };
    auto gatedLayer = [&](const string &name, const ProductLevel &o) {
      if (g != 0) return;
      for (size_t i=0;i<o.r.size();i++) gatedEmit(name+"_point",i,o.r[i]);
      gatedEmit(name+"_tau",0,o.tau);
      fprintf(stderr, "GATED_SLOT %s %u %u\n",name.c_str(),o.sL,o.sR);
      gatedForm(name+"_row",o.row);
    };
'''
    assert s.count(anchor) == 1
    s = s.replace(anchor, helper + anchor, 1)
    for name, obj in [("H1","hd"), ("H2","hd2")]:
        anchor = f"layerObject(F, {obj});"
        assert s.count(anchor) == 1
        s = s.replace(anchor,anchor+f'\n    gatedLayer("{name}",{obj});',1)
    # Insert exactly within the two product endpoint blocks.
    for name, obj in [("H1","hd"), ("H2","hd2")]:
        anchor = f"Aff a = affSlot({obj}.sL), b = affSlot({obj}.sR);"
        i = s.index(anchor)
        j = s.index("F.lin(a);",i)
        s = s[:j]+f'gatedForm("{name}_left",a);\n      gatedForm("{name}_right",b);\n      '+s[j:]
    # Capture the input challenge vectors separately before reduction.
    for name, obj in [("H1","hd"),("H2","hd2")]:
        anchor = f"{obj} = readProductLevelRounds("
        assert s.count(anchor)==1
        s = s.replace(anchor, r'''if (g == 0) {
      for (size_t i=0;i<rho.size();i++)
        fprintf(stderr,"GATED_CPP '''+name+r'''_rho %llu %llu %llu %llu\n",
          (unsigned long long)i,(unsigned long long)eC(rho[i],0),
          (unsigned long long)eC(rho[i],1),(unsigned long long)eC(rho[i],2));
    }
    '''+anchor,1)
    if group:
        # Limit the diagnostic to the second feed-forward group. The baseline
        # script continues to trace G0 when no group flag is supplied.
        s = s.replace('if (g != 0) return;', f'if (g != {group} || !getenv("FP_MIG01_GATED_TRACE")) return;')
        marker = 'if (g == 0) {\n      for (size_t i=0;i<rho.size();i++)'
        assert s.count(marker) == 2
        s = s.replace(marker, marker.replace('g == 0', f'g == {group} && getenv("FP_MIG01_GATED_TRACE")'))
    p.write_text(s)

def load(path, rust, marker=None):
    data={}
    prefix="GATED_RUST " if rust else "GATED_CPP "
    active = marker is None
    for line in Path(path).read_text().splitlines():
        if not active:
            active = line.startswith(marker + " ")
            continue
        if line.startswith("GATED_SLOT "):
            _, name, left, right = line.split()
            key=(name+"_slots",0)
            val=(int(left),int(right))
        elif line.startswith(prefix):
            _, name, idx, raw = line.split(maxsplit=3)
            key=(name,int(idx))
            val=tuple(map(int,re.findall(r"Fp\((\d+)\)",raw) if rust else raw.split()))
            if len(val)!=3: raise ValueError(line)
        else: continue
        if key in data: raise ValueError(f"duplicate {key} in {path}")
        data[key]=val
    return data

def compare(rust,cpp,mu1,mu2,group=0):
    marker = {1: "G1_ROOT_TIE_HANDOFF", 2: "G2_PUBLIC_JOIN_HANDOFF"}.get(group)
    a,b=load(rust,True,marker),load(cpp,False)
    for d in (a,b):
        for n,mu in [("H1",mu1),("H2",mu2)]:
            for label in ["point","rho"]:
                assert {i for k,i in d if k==n+"_"+label}==set(range(mu)),(n,label)
            for label in ["slots","tau","row_constant","left_constant","right_constant"]:
                assert (n+"_"+label,0) in d,(n,label)
            for label in ["row_slot","left_slot","right_slot","left_array","right_array"]:
                assert any(k==n+"_"+label for k,i in d),(n,label)
    diff=[k for k in a.keys()|b.keys() if a.get(k)!=b.get(k)]
    for k in sorted(diff)[:20]:
        print(f"GATED_DIFFERENCE {k}: Rust={a.get(k)} C++={b.get(k)}")
    if diff: raise ValueError(f"{len(diff)} GATED differences")
    for k in sorted({n for n,i in a}):
        print(f"GATED_COMPARE {k}={sum(n==k for n,i in a)}")
    print(f"GATED_CPP_DIFFERENTIAL=PASS values={len(a)}")

if __name__=="__main__":
    if sys.argv[1]=="instrument":
        if sys.argv[3:] not in ([], ["--g1"], ["--g2"]): raise ValueError("expected --g1, --g2 or no group flag")
        instrument(sys.argv[2], group=int(sys.argv[3][-1]) if len(sys.argv) > 3 else 0)
    elif sys.argv[1]=="compare":
        if sys.argv[6:] not in ([], ["--g1"], ["--g2"]): raise ValueError("expected --g1, --g2 or no group flag")
        compare(sys.argv[2],sys.argv[3],int(sys.argv[4]),int(sys.argv[5]),group=int(sys.argv[6][-1]) if len(sys.argv) > 6 else 0)
    else: raise ValueError("mode")
