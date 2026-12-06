//! H821 output-head public lookup reconstruction.
//!
//! Upstream revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! cp_verify.cpp:1643-1840
//! vf_norm_digit_rows.h:24-52
//! vf_output_head_plan.inc
//!
//! Restricted reference-policy implementation.
//! No lookup equation or token proof is discharged here.

use std::collections::{BTreeMap, BTreeSet};

use flashprove_field::Fp;
use flashprove_iop::lookup_forest::{CallSpec, Forest};

use crate::lookup_public::{PlacedCall, PlacedSegment};

#[derive(Debug)]
pub struct HeadGeometry {
    pub tokens: u64,
    pub channels: u64,
    pub vocabulary: u64,
    pub jv: u64,
    pub jva: u64,
    pub row_digits: u64,
    pub features: u64,
    pub filled: u64,
    pub m: u64,
    pub k: u64,
    pub md: u64,
    pub kd: u64,
    pub mr: u64,
    pub kr: u64,
    pub fill_d: u64,
    pub fill_r: u64,
    pub kb: u64,
}

pub struct PublicHead {
    pub geometry: HeadGeometry,
    pub calls: Vec<PlacedCall>,
    pub forest: Forest,
    pub tables: Vec<Vec<u64>>,
    pub token: u32,
}

/// Exact integer FE recurrence.
/// Upstream cp_verify.cpp:1735-1748.
pub fn exponential_table(st: u32, sh: u32, f: u32) -> Result<Vec<u64>, &'static str> {
    const NQ: [u128; 7] = [
        4034748383, 4162825045, 4228380000, 4261543596, 4278222806, 4286586875, 4290775040,
    ];

    if f != 24 || !(7..=8).contains(&sh) {
        return Err("H FE: invalid policy");
    }

    let n = if st.checked_add(4) == Some(sh) {
        484_u128
    } else {
        let q = st.checked_sub(sh).ok_or("H FE: invalid exponent")?;

        if !(4..=10).contains(&q) {
            return Err("H FE: invalid exponent");
        }

        NQ[(q - 4) as usize]
    };

    let mut g = 1_u128 << (f + 17);

    let mut table = Vec::with_capacity(65536);

    for u in 0_u64..65536 {
        let ex = ((g + 131071) >> 17) as u64;

        if ex == 0 || ex > (1_u64 << f) {
            return Err("H FE: exponential range");
        }

        table.push(u + (ex << 16));

        g = (g * n + 0xffff_ffff) >> 32;
    }

    Ok(table)
}

fn table(kind: &str, fe: &[u64]) -> Result<(u32, u64, Vec<u64>), String> {
    let (k, t0, values) = match kind {
        "R16" => (16, 0, (0..65536_u64).collect()),

        "R8" => (8, 0, (0..256_u64).collect()),

        "FC" => {
            let values = (0..65536_i64)
                .map(|t| {
                    let c = (t - 32768).clamp(-2047, 2047);
                    t as u64 + (((c + 2048) as u64) << 28)
                })
                .collect();

            (16, 32768, values)
        }

        "FE" => (16, 0, fe.to_vec()),

        _ => return Err("H: unsupported lookup kind".into()),
    };

    if values.len() != (1_usize << k) || values.iter().any(|&v| Fp::from_canonical(v).is_err()) {
        return Err("H: invalid lookup table".into());
    }

    Ok((k, t0, values))
}

pub fn reconstruct(policy: &[u8], token: u32, vocabulary: u32) -> Result<PublicHead, String> {
    let source = std::str::from_utf8(policy).map_err(|_| "H: invalid policy encoding")?;

    let mut words = BTreeMap::<&str, u64>::new();
    let mut lines = Vec::new();

    for line in source.lines() {
        let w: Vec<_> = line.split_whitespace().collect();

        if w.is_empty() || w[0].starts_with('#') {
            continue;
        }

        if w[0] == "callH" {
            if w.len() < 4 {
                return Err("H: incomplete callH".into());
            }

            lines.push(w);
        } else if w.len() == 2 {
            if let Ok(n) = w[1].parse::<u64>() {
                if words.insert(w[0], n).is_some() {
                    return Err("H: duplicate policy key".into());
                }
            }
        }
    }

    let get = |key: &str| {
        words
            .get(key)
            .copied()
            .ok_or_else(|| format!("H: missing policy key {key}"))
    };

    // The first implementation deliberately supports
    // the validated H821 reference policy only.
    for (key, expected) in [
        ("lt", 6),
        ("d", 512),
        ("V", 512),
        ("lB", 4),
        ("xl", 5),
        ("la", 8),
        ("nmin", 20),
        ("lidb", 24),
        ("lmhf", 14),
        ("NHf", 1),
        ("lmhd", 12),
        ("lmhr", 12),
        ("lmbH", 13),
        ("toksrc", 1),
        ("F", 24),
        ("sT", 4),
        ("sh", 8),
    ] {
        if get(key)? != expected {
            return Err(format!("H: unsupported policy parameter {key}"));
        }
    }

    if words.contains_key("nminH") {
        return Err("H: unsupported nminH override".into());
    }

    let lt = get("lt")? as u32;
    let tokens = 1_u64 << lt;
    let d = get("d")?;
    let v = get("V")?;

    if u64::from(vocabulary) != v || token >= vocabulary {
        return Err("H: invalid client-bound token".into());
    }

    let s2 = 1_u64 << get("lB")?;

    let jv = v.div_ceil(s2) * s2;
    let jva = 1_u64 << (64 - (jv - 1).leading_zeros() - 1);

    let row_digits: u64 = 99 + 21;

    let features = 4 * d + 6 * jv;

    let m = 1_u64 << get("lmhf")?;
    let md = 1_u64 << get("lmhd")?;
    let mr = 1_u64 << get("lmhr")?;

    let unit = get("NHf")? * m / tokens;

    let filled = features.div_ceil(unit) * unit;

    let fill_d = (2 * d).div_ceil(md / tokens) * (md / tokens);

    let fill_r = row_digits.div_ceil(mr / tokens) * (mr / tokens);

    let segments = [
        ("NF", "R16", d),
        ("NFH", "R16", d),
        ("HD0", "R16", jv),
        ("HD1", "R16", jv),
        ("ROW", "R8", row_digits),
        ("HD2", "R8", jv),
        ("CNF", "FC", d),
        ("HE0", "FE", jva),
        ("HE1", "FE", jv - jva),
    ];

    let fe = exponential_table(get("sT")? as u32, get("sh")? as u32, get("F")? as u32)?;

    if lines.len() != 6 {
        return Err("H: expected six lookup calls".into());
    }

    let mut seen = BTreeSet::new();
    let mut names = BTreeSet::new();

    let mut calls = Vec::new();
    let mut tables = Vec::new();

    let floor = get("nmin")? as u32 - lt;

    for line in lines {
        let name = line[1];
        let kind = line[2];

        if !names.insert(name) {
            return Err("H: duplicate lookup call".into());
        }

        let mut chunks = Vec::<(u64, usize, usize)>::new();
        let mut placed_segments = Vec::new();
        let mut total = 0_u64;

        for &sn in &line[3..] {
            let &(_, sk, count) = segments
                .iter()
                .find(|s| s.0 == sn)
                .ok_or_else(|| format!("H: unknown segment {sn}"))?;

            if sk != kind || !seen.insert(sn) {
                return Err(format!("H: invalid segment {sn}"));
            }

            let segment = placed_segments.len();

            placed_segments.push(PlacedSegment {
                name: sn.into(),
                moe: false,
                positions: vec![usize::MAX; count as usize],
            });

            let mut first = 0_usize;

            for b in (0..=40).rev() {
                if (count >> b) & 1 != 0 {
                    let size = 1_u64 << b;
                    chunks.push((size, segment, first));
                    first += size as usize;
                }
            }

            if first != count as usize {
                return Err("H: segment chunk inventory".into());
            }

            total += count;
        }

        chunks.sort_by_key(|c| std::cmp::Reverse(c.0));

        let lj = (64 - (total - 1).leading_zeros()).max(floor);

        let columns = 1_usize << lj;

        let mut used = vec![0_u8; columns];
        let mut at = 0_usize;

        for (size, segment, first) in chunks {
            let end = at + size as usize;

            if at % size as usize != 0 || end > columns {
                return Err("H: invalid chunk placement".into());
            }

            used[at..end].fill(1);

            for x in 0..size as usize {
                placed_segments[segment].positions[first + x] = at + x;
            }

            at = end;
        }

        let (k, t0, values) = table(kind, &fe)?;

        let pad = values[t0 as usize];

        let spec = CallSpec {
            n: lj + lt,
            k,
            t0,
            padding_key: Fp::from_canonical(pad).map_err(|_| "H: invalid padding key")?,
        };

        println!(
            "H_PUBLIC_CALL name={} kind={} n={} k={} columns={} real_columns={} real_keys={} t0={} pad_key={}",
            name,
            kind,
            spec.n,
            spec.k,
            columns,
            total,
            total * tokens,
            t0,
            pad,
        );

        for seg in &placed_segments {
            for (index, position) in seg.positions.iter().enumerate() {
                println!(
                    "H_PUBLIC_SEGMENT call={} name={} index={} position={}",
                    name, seg.name, index, position,
                );
            }
        }

        for (index, value) in values.iter().enumerate() {
            println!(
                "H_PUBLIC_TABLE call={} index={} value={}",
                name, index, value,
            );
        }

        calls.push(PlacedCall {
            name: name.into(),
            spec,
            used,
            segments: placed_segments,
        });

        tables.push(values);
    }

    if seen.len() != segments.len() {
        return Err("H: omitted lookup segment".into());
    }

    let specs: Vec<_> = calls.iter().map(|c| c.spec).collect();

    let mut forest = Forest::new(&specs, get("lidb")? as u32)?;

    for (q, c) in calls.iter().enumerate() {
        if u64::from(forest.iota[q]) != get(&format!("iotaH_{q}"))? {
            return Err("H: invalid forest iota".into());
        }

        for (j, &state) in c.used.iter().enumerate() {
            if state == 0 {
                forest.add_padding(q, j as u64 * tokens, tokens)?;
            }
        }

        // Padded vocabulary entries are additional
        // public keys. For this fixture V == JV.
        for seg in &c.segments {
            if seg.name.starts_with('H') {
                let v0 = if seg.name == "HE1" { jva } else { 0 };

                let start = v.saturating_sub(v0);

                for &position in seg.positions.iter().skip(start as usize) {
                    forest.add_padding(q, position as u64 * tokens, tokens)?;
                }
            }
        }
    }

    forest.validate_padding()?;

    let kb = forest.plane_columns(get("lmbH")? as u32)?;

    if forest.dt != 20
        || forest.nt != 6
        || forest.rk != 3
        || forest.key_variables() != 23
        || forest.table_variables() != 19
        || kb != 1536
    {
        return Err("H: unexpected forest geometry".into());
    }

    for y in 0..forest.nt {
        println!(
            "H_PUBLIC_TREE tree={} call={} padding={}",
            y, calls[forest.call_of[y]].name, forest.public[y],
        );
    }

    println!(
        "H_PUBLIC_GEOMETRY dt={} nt={} rk={} v={} d={} planes={} empty_keys={} padding={}",
        forest.dt,
        forest.nt,
        forest.rk,
        forest.key_variables(),
        forest.table_variables(),
        kb,
        forest.empty_keys(),
        forest.padding_count()?,
    );

    let geometry = HeadGeometry {
        tokens,
        channels: d,
        vocabulary: v,
        jv,
        jva,
        row_digits,
        features,
        filled,
        m,
        k: filled / unit,
        md,
        kd: fill_d / (md / tokens),
        mr,
        kr: fill_r / (mr / tokens),
        fill_d,
        fill_r,
        kb,
    };

    println!("H_PUBLIC_MATRICES {:?}", geometry);

    println!("H_PUBLIC_TOKEN token={} vocabulary={}", token, v);
    println!("H_PUBLIC_LOOKUP_NATIVE=PASS");

    Ok(PublicHead {
        geometry,
        calls,
        forest,
        tables,
        token,
    })
}

/// Outstanding head lookup relations.
/// Upstream vf_lookup_argument.h:206-312.
pub struct HeadLookup {
    pub public: PublicHead,
    pub state: crate::lookup_levels::LookupState,
    pub key: crate::lookup_levels::ProductClaim,
    pub table: crate::lookup_levels::ProductClaim,
    pub leaves: crate::lookup_leaves::LookupLeaves,
    pub theta: flashprove_field::Ext3,
    pub alpha: flashprove_field::Ext3,
}

pub fn reduce(
    proof: &[u8],
    chain: &crate::ChainWalk,
    public: PublicHead,
    first_round: usize,
    capacity: usize,
) -> Result<HeadLookup, String> {
    use crate::lookup_levels::{
        default_order, draw_point, eq_index, forest_range_order, level, LookupState, ProductClaim,
    };
    use flashprove_iop::hidden::Affine;

    if chain.label != 0x46524d01 || first_round != 6410 || capacity != 8191 {
        return Err("H LOOKUP: invalid entry".into());
    }

    let v = public.forest.key_variables() as usize;
    let d = public.forest.table_variables() as usize;
    let rk = public.forest.rk as usize;

    if (v, d, rk) != (23, 19, 3) {
        return Err("H LOOKUP: invalid geometry".into());
    }

    let at = first_round - 1;

    let theta = draw_point(chain, at, "LKP shift", 1)?[0];

    let alpha = draw_point(chain, at + 1, "LKP", 1)?[0];

    let padding = public.forest.padding_factor(theta, alpha)?;

    println!("H_LOOKUP_THETA={theta:?}");
    println!("H_LOOKUP_ALPHA={alpha:?}");
    println!("H_LOOKUP_PADDING={padding:?}");

    // Upstream forestTie always has 32 plane roots.
    let roots =
        crate::lookup_tie::reconstruct_root_ties(proof, chain, at + 2, capacity, 32, padding)?;

    let mut state = LookupState {
        slots: roots.slots,
        equations: roots.equations,
        next_slot: roots.next_slot,
        at: roots.next_index,
        key_root: roots.key_root,
        plane_roots: roots.plane_roots,
    };

    if state.next_slot != 187
        || state.equations.len() != 31
        || state.plane_roots.len() != 32
        || state.at + 1 != 6505
    {
        return Err("H LOOKUP: root accounting".into());
    }

    println!(
        "H_ROOT_TIES roots=32 equations={} slots={} next_round={}",
        state.equations.len(),
        state.next_slot,
        state.at + 1,
    );

    let mut point = draw_point(chain, state.at, "JOIN", 5)?;

    state.at += 1;
    point.reverse();

    let mut claim = Affine::default();

    for (j, &root) in state.plane_roots.iter().enumerate() {
        claim.add_scaled(&Affine::slot(root), eq_index(&point, j));
    }

    let mut table = ProductClaim { rho: point, claim };

    let mut key = ProductClaim {
        rho: Vec::new(),
        claim: Affine::slot(state.key_root),
    };

    // Key tree: 23 levels.
    for mu in 0..v {
        let order = if mu + 1 == v {
            forest_range_order(mu, rk)?
        } else {
            default_order(mu)
        };

        key = level(proof, chain, &mut state, &key, &order)?;
    }

    if key.rho.len() != 23
        || state.next_slot != 808
        || state.equations.len() != 54
        || state.at + 1 != 6851
    {
        return Err("H LOOKUP: key accounting".into());
    }

    println!(
        "H_KEY_LEVELS levels=23 slots={} equations={} next_round={}",
        state.next_slot,
        state.equations.len(),
        state.at + 1,
    );

    // Table tree: 19 levels starting with 5 coordinates.
    for l in 0..d {
        table = level(proof, chain, &mut state, &table, &default_order(5 + l))?;
    }

    if table.rho.len() != 24
        || state.next_slot != 1435
        || state.equations.len() != 73
        || state.at + 1 != 7193
    {
        return Err("H LOOKUP: table accounting".into());
    }

    println!(
        "H_TABLE_LEVELS levels=19 point=24 slots={} equations={} next_round={}",
        state.next_slot,
        state.equations.len(),
        state.at + 1,
    );

    let leaves = crate::lookup_leaves::run_generic(proof, chain, &mut state, &table, d)?;

    if state.next_slot != 1531
        || state.equations.len() != 74
        || state.at + 1 != 7246
        || leaves.bit_slot != 1530
        || leaves.pending_leaf.point.len() != 24
        || leaves.bit_point.len() != 24
    {
        return Err("H LOOKUP: leaf accounting".into());
    }

    state.slots.require_initialized(state.next_slot as usize)?;

    let mut mask_terms = 0;

    for eq in &state.equations {
        let row = state.slots.materialize(eq)?;

        if row.coefficients.is_empty() || row.coefficients.keys().any(|&i| i >= state.next_slot) {
            return Err("H LOOKUP: invalid affine row".into());
        }

        mask_terms += row.coefficients.len();
    }

    println!(
        "H_LOOKUP_ROWS equations={} slots={} mask_terms={} pending_leaf=1",
        state.equations.len(),
        state.next_slot,
        mask_terms,
    );

    println!(
        "H_LEAVES slots={} bit_slot={} next_round={}",
        state.next_slot,
        leaves.bit_slot,
        state.at + 1,
    );

    println!("H_KEY_POINT={:?}", key.rho);
    println!("H_TABLE_POINT={:?}", table.rho);
    println!("H_ROOT_TIES_NATIVE=PASS");
    println!("H_PRODUCT_LEVELS_NATIVE=PASS");
    println!("H_LEAVES_NATIVE=PASS");

    Ok(HeadLookup {
        public,
        state,
        key,
        table,
        leaves,
        theta,
        alpha,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fe_special_case_is_exact() {
        let t = exponential_table(4, 8, 24).unwrap();

        assert_eq!(t.len(), 65536);
        assert_eq!(t[0], 1_u64 << 40);
        assert_eq!(t[1], 1 + (2_u64 << 16));
        assert_eq!(t[2], 2 + (1_u64 << 16));
        assert_eq!(t[65535], 65535 + (1_u64 << 16));
    }

    #[test]
    fn fe_general_integer_recurrence() {
        let t = exponential_table(12, 8, 24).unwrap();

        assert_eq!(t.len(), 65536);
        assert_eq!(t[0], 1_u64 << 40);

        for w in t.windows(2) {
            assert!(w[1] >> 16 <= w[0] >> 16);
            assert!(w[1] >> 16 >= 1);
        }
    }

    #[test]
    fn fe_rejects_invalid_parameters() {
        for (st, sh, f) in [(5, 8, 24), (11, 8, 24), (19, 8, 24), (4, 6, 24), (4, 8, 23)] {
            assert!(exponential_table(st, sh, f).is_err());
        }
    }

    #[test]
    fn clamp_table_boundaries() {
        let (_, t0, t) = table("FC", &[]).unwrap();

        assert_eq!(t0, 32768);

        assert_eq!(t[0], 1_u64 << 28);

        assert_eq!(t[32768], 32768 + (2048_u64 << 28),);

        assert_eq!(t[65535], 65535 + (4095_u64 << 28),);
    }

    #[test]
    fn range_tables() {
        for (kind, size) in [("R8", 256), ("R16", 65536)] {
            let (_, t0, t) = table(kind, &[]).unwrap();

            assert_eq!(t0, 0);
            assert_eq!(t.len(), size);

            for (i, &x) in t.iter().enumerate() {
                assert_eq!(x, i as u64);
            }
        }
    }

    #[test]
    fn malformed_policy_rejected() {
        assert!(reconstruct(b"", 199, 512).is_err());

        assert!(reconstruct(b"lt 6\nlt 6\n", 199, 512).is_err());
    }
}
