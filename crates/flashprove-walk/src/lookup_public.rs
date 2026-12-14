//! Public lookup configuration for the H821 reference fixture.
//! Source: cp_verify.cpp, place(), layout(), setTau().
//! This is a restricted fixture parser, not a general policy verifier.

use std::collections::{BTreeMap, BTreeSet};

use flashprove_field::{Ext3 as E, Fp};
use flashprove_iop::lookup_forest::{CallSpec, Forest};

#[derive(Debug)]
pub struct PlacedSegment {
    pub name: String,
    pub moe: bool,
    pub positions: Vec<usize>,
}

#[derive(Debug)]
pub struct PlacedCall {
    pub name: String,
    pub spec: CallSpec,
    pub used: Vec<u8>,
    pub segments: Vec<PlacedSegment>,
}

pub fn reconstruct(policy: &[u8]) -> Result<Forest, String> {
    Ok(reconstruct_placed(policy)?.0)
}

pub fn reconstruct_placed(policy: &[u8]) -> Result<(Forest, Vec<PlacedCall>), String> {
    let source = std::str::from_utf8(policy).map_err(|_| "LOOKUP PUBLIC: policy encoding")?;

    let mut words = BTreeMap::<&str, u64>::new();
    let mut calls = Vec::new();

    for line in source.lines() {
        let v: Vec<_> = line.split_whitespace().collect();

        if v.is_empty() || v[0].starts_with('#') {
            continue;
        }

        if v[0] == "call" {
            if v.len() < 4 {
                return Err("LOOKUP PUBLIC: bad call".into());
            }
            calls.push(v);
        } else if v.len() == 2 {
            if let Ok(n) = v[1].parse::<u64>() {
                if words.insert(v[0], n).is_some() {
                    return Err("LOOKUP PUBLIC: duplicate parameter".into());
                }
            }
        }
    }

    let get = |key: &str| {
        words
            .get(key)
            .copied()
            .ok_or_else(|| format!("LOOKUP PUBLIC: missing {key}"))
    };

    // Restrict this first port to the exact reference
    // model family. General policy validation is separate.
    let full = match (get("lt")?, get("L")?, get("d")?) {
        (6, 8, 512) => false,
        (10, 48, 5120) => true,
        _ => return Err("LOOKUP PUBLIC: unsupported model geometry".into()),
    };
    for (key, expected) in [
        ("lt", if full { 10 } else { 6 }),
        ("ll", 2),
        ("L", if full { 48 } else { 8 }),
        ("d", if full { 5120 } else { 512 }),
        ("H", if full { 40 } else { 4 }),
        ("G", if full { 8 } else { 2 }),
        ("dh", 128),
        ("f", if full { 16384 } else { 1024 }),
        ("fe", if full { 8192 } else { 512 }),
        ("NE", if full { 128 } else { 4 }),
        ("xl", 5),
        ("rcl", 1),
        ("gcl", 1),
        ("ut", 1),
        ("nmin", 20),
        ("lidb", if full { 28 } else { 24 }),
        ("lmb", if full { 16 } else { 13 }),
        ("hq", 2),
        ("hv", 1),
        ("ho", 1),
        ("hgD", 1),
        ("huD", 1),
        ("hdD", 1),
        ("hr", 1),
    ] {
        if get(key)? != expected {
            return Err(format!(
                "LOOKUP PUBLIC: unsupported fixture parameter {key}"
            ));
        }
    }

    let d = get("d")?;
    let f = get("f")?;
    let ne = get("NE")?;

    let lt = get("lt")? as u32;
    let ll = get("ll")? as u32;
    let layers = 1_u64 << ll;
    let tokens = 1_u64 << lt;

    let dkv = get("G")? * get("dh")?;
    let nqk = get("H")? * get("dh")? + dkv;

    let floor = get("nmin")? as u32 - ll - lt;

    // ledNR(5) = 99; NN = 2.
    let row_width = 198_u64;

    // Segment name, table kind, columns, MoE-only.
    let segments = [
        ("G", "R16", f, false),
        ("U", "R16", f, false),
        ("UT", "R16", f, false),
        ("QK", "R16", nqk, false),
        ("QKH", "R16", nqk, false),
        ("N1", "R16", d, false),
        ("N1H", "R16", d, false),
        ("N2", "R16", d, false),
        ("N2H", "R16", d, false),
        ("O", "R16", d, false),
        ("D", "R16", d, false),
        ("V", "R16", dkv, false),
        ("XR", "R16", d, true),
        ("LR", "R16", ne, true),
        ("LT", "R16", ne, true),
        ("DD", "R16", ne, true),
        ("GH", "R8", f, false),
        ("UH", "R8", f, false),
        ("OH", "R8", d, false),
        ("DH", "R8", d, false),
        ("VH", "R8", dkv, false),
        ("ROW", "R8", row_width, false),
        ("LH", "R8", ne, true),
        ("SEL", "R8", ne, true),
        ("L3", "R8", ne, true),
        ("G0", "R8", f, false),
        ("CN1", "FC", d, false),
        ("CN2", "FC", d, false),
        ("CQK", "FC", nqk, false),
        ("CV", "FC", dkv, false),
        ("CLR", "FC", ne, true),
        ("MR", "FS", 1, true),
        ("CG", "FS", f, false),
        ("F", "FL", f, false),
    ];

    let mut seen = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut placed = Vec::new();

    if calls.len() != 8 {
        return Err("LOOKUP PUBLIC: expected eight calls".into());
    }

    for line in calls {
        let name = line[1];
        let kind = line[2];

        if !names.insert(name) {
            return Err("LOOKUP PUBLIC: duplicate call".into());
        }

        // size, state, segment index, original start.
        let mut chunks = Vec::<(u64, u8, usize, usize)>::new();

        let mut placed_segments = Vec::new();
        let mut total = 0_u64;

        for &sn in &line[3..] {
            let &(_, sk, count, moe) = segments
                .iter()
                .find(|s| s.0 == sn)
                .ok_or_else(|| format!("LOOKUP PUBLIC: unknown segment {sn}"))?;

            if sk != kind || !seen.insert(sn) {
                return Err(format!("LOOKUP PUBLIC: invalid segment {sn}"));
            }

            let segment = placed_segments.len();

            placed_segments.push(PlacedSegment {
                name: sn.into(),
                moe,
                positions: vec![usize::MAX; count as usize],
            });

            let mut first = 0_usize;

            // Upstream decomposes each segment
            // before stable decreasing-size sorting.
            for b in (0..=40).rev() {
                if (count >> b) & 1 != 0 {
                    let size = 1_u64 << b;

                    chunks.push((size, if moe { 2 } else { 1 }, segment, first));

                    first += size as usize;
                }
            }

            if first != count as usize {
                return Err("LOOKUP PUBLIC: chunk count".into());
            }

            total += count;
        }

        chunks.sort_by_key(|c| std::cmp::Reverse(c.0));

        let lj = (64 - (total - 1).leading_zeros()).max(floor);

        let columns = 1_usize << lj;
        let mut used = vec![0_u8; columns];
        let mut at = 0_usize;

        for (size, state, segment, first) in chunks {
            let end = at + size as usize;

            if at % size as usize != 0 {
                return Err("LOOKUP PUBLIC: unaligned chunk".into());
            }

            used[at..end].fill(state);

            for x in 0..size as usize {
                placed_segments[segment].positions[first + x] = at + x;
            }

            at = end;
        }

        let (k, t0, padding_key) = match kind {
            "R16" => (16, 0, 0),
            "R8" => (8, 0, 0),

            // clamp(0;2047) = 0:
            "FC" => (16, 32768, 32768 + (2048_u64 << 28)),

            // SiLU(0) = 0:
            "FL" => (16, 32768, 32768 + (4096_u64 << 28)),

            // GCL=1: at t=32768, clamped
            // c=-16384 becomes -127; +128 = 1.
            "FS" => (16, 32768, 32768 + (1_u64 << 28) + (1_u64 << 40)),

            _ => return Err("LOOKUP PUBLIC: unsupported table".into()),
        };

        let spec = CallSpec {
            n: ll + lj + lt,
            k,
            t0,
            padding_key: Fp::from_canonical(padding_key)
                .map_err(|_| "LOOKUP PUBLIC: invalid field key")?,
        };

        println!(
            "LKP_PUBLIC_CALL name={} kind={} n={} columns={} real_columns={} padding_key={}",
            name, kind, spec.n, columns, total, padding_key
        );

        placed.push(PlacedCall {
            name: name.into(),
            spec,
            used,
            segments: placed_segments,
        });
    }

    if seen.len() != segments.len() {
        return Err("LOOKUP PUBLIC: omitted segment".into());
    }

    let specs: Vec<_> = placed.iter().map(|c| c.spec).collect();

    let mut forest = Forest::new(&specs, get("lidb")? as u32)?;

    for (q, c) in placed.iter().enumerate() {
        if forest.iota[q] as u64 != get(&format!("iota_{q}"))? {
            return Err(format!("LOOKUP PUBLIC: iota mismatch for {}", c.name));
        }

        // Each (layer,column) accounts for T keys.
        // The intervals constructed here are disjoint.
        let width = c.used.len() as u64;

        for lam in 0..layers {
            for (j, &state) in c.used.iter().enumerate() {
                if state == 0 || (state == 2 && lam % 2 == 0) {
                    let first = (lam * width + j as u64) * tokens;

                    forest.add_padding(q, first, tokens)?;
                }
            }
        }
    }

    forest.validate_padding()?;

    for y in 0..forest.nt {
        println!(
            "LKP_PUBLIC_TREE tree={} call={} padding={}",
            y, placed[forest.call_of[y]].name, forest.public[y]
        );
    }

    if !full
        && (forest.dt != 20
            || forest.nt != 9
            || forest.rk != 4
            || forest.table_variables() != 19
            || forest.plane_columns(13)? != 2048)
    {
        return Err("LOOKUP PUBLIC: reference geometry mismatch".into());
    }

    forest.plane_columns(get("lmb")? as u32)?;
    println!(
        "LKP_PUBLIC_GEOMETRY dt={} nt={} rk={} v={} d={} empty_keys={} total_padding={}",
        forest.dt,
        forest.nt,
        forest.rk,
        forest.key_variables(),
        forest.table_variables(),
        forest.empty_keys(),
        forest.padding_count()?
    );

    Ok((forest, placed))
}

pub fn factor(policy: &[u8], theta: E, alpha: E) -> Result<E, String> {
    let forest = reconstruct(policy)?;

    let a = forest.padding_factor(theta, alpha)?;

    println!("LKP_THETA={theta:?}");
    println!("LKP_ALPHA={alpha:?}");
    println!("LKP_PADDING_FACTOR={a:?}");

    Ok(a)
}
