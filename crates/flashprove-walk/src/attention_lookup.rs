//! Native attention lookup reconstruction.
//!
//! Upstream:
//! verifier/src/vf_attention_shape.h
//! verifier/src/vf_attention_check.h: aforkShapeHid
//! verifier/src/vf_lookup_argument.h: forestPad
//!
//! Revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! Restricted H821 policy reconstruction.
//! Outstanding lookup equations are not a verdict.

use std::collections::BTreeMap;

use flashprove_field::{Ext3 as E, Fp};

use flashprove_iop::attention_forest::{self, Call, Geometry, Kind, Line, Segment};

use flashprove_iop::hidden::Affine;
use flashprove_iop::lookup_forest::Forest;

use crate::lookup_levels::{
    default_order, draw_point, eq_index, forest_range_order, level, LookupState, ProductClaim,
};

use crate::ChainWalk;

pub struct PublicAttention {
    pub geometry: Geometry,
    pub calls: Vec<Call>,
    pub forest: Forest,
    pub tables: Vec<Vec<u64>>,
    pub softmax: Vec<u64>,
    pub lmb: u32,
}

fn segment(name: &str) -> Result<Segment, String> {
    match name {
        "RM" => Ok(Segment::RM),
        "RD" => Ok(Segment::RD),
        "FM" => Ok(Segment::FM),
        "FD" => Ok(Segment::FD),
        "WL" => Ok(Segment::WL),
        "WH" => Ok(Segment::WH),
        "IX" => Ok(Segment::IX),
        _ => Err(format!("A0: unknown segment {name}")),
    }
}

fn kind(name: &str) -> Result<Kind, String> {
    match name {
        "KR" => Ok(Kind::KR),
        "KFD" => Ok(Kind::KFD),
        "R16" => Ok(Kind::R16),
        "WH" => Ok(Kind::WH),
        _ => Err(format!("A0: unknown kind {name}")),
    }
}

pub fn softmax_table(s: u32, rx: u32) -> Result<Vec<u64>, &'static str> {
    if !(1..=14).contains(&s) || !(1..=12).contains(&rx) {
        return Err("A0: invalid softmax policy");
    }

    let scale = (1_u64 << s) as f64;
    let rate = (1_u64 << rx) as f64;

    let mut out = Vec::new();

    for u in 0..=(1_u64 << 20) {
        let v = (scale * (-(u as f64) / rate).exp()).round_ties_even() as u64;

        if v == 0 {
            return Ok(out);
        }

        out.push(v);
    }

    Err("A0: excessive softmax table")
}

pub fn table(call: &Call, softmax: &[u64], ldh: u32) -> Result<(u64, Vec<u64>), &'static str> {
    if !(8..=16).contains(&call.k)
        || ldh > 16
        || softmax.is_empty()
        || softmax.len() > (1 << 20)
        || softmax.iter().any(|&v| v == 0 || v > 16384)
    {
        return Err("A0: invalid table geometry");
    }

    let len = 1_u64 << call.k;

    let mut rows = Vec::with_capacity(len as usize);

    let t0 = match call.kind {
        Kind::R16 => {
            rows.extend(0..len);
            0
        }

        Kind::KR => {
            if !(4..=12).contains(&call.shift) {
                return Err("A0: invalid KR shift");
            }

            for t in 0..len {
                rows.push(
                    (t & 255) + ((t >> 8) << 20) + (u64::from(t >= (1_u64 << call.shift)) << 40),
                );
            }

            0
        }

        Kind::WH => {
            for t in 0..len {
                rows.push((t & 255) + ((t >> 8) << 20));
            }

            0
        }

        Kind::KFD => {
            if !(4..=12).contains(&call.shift) {
                return Err("A0: invalid KFD shift");
            }

            let sh = call.shift;

            let u0 = softmax.len() as u64;

            let smax = (1_u64 << ldh) * 2047 * 2047;

            let c = u0 << sh;

            let rho = 65536 - (1_u64 << sh);

            let nh = (4 * smax + 1).div_ceil(rho);

            if len < u0 + nh || len - u0 - nh > nh || c + 65536 > (1_u64 << 24) {
                return Err("A0: invalid KFD coverage");
            }

            for t in 0..len {
                let v = if t < u0 {
                    (t << sh) + (softmax[t as usize] << 33)
                } else if t < u0 + nh {
                    c - (1_u64 << sh) + rho * (t - u0) + (1_u64 << 32)
                } else {
                    c - (1_u64 << sh) + rho * (t - u0 - nh) + rho / 2 + (1_u64 << 32)
                };

                rows.push(v);
            }

            u0
        }
    };

    if rows.len() != len as usize
        || t0 >= len
        || rows.iter().any(|&v| Fp::from_canonical(v).is_err())
    {
        return Err("A0: invalid table values");
    }

    Ok((t0, rows))
}

pub fn reconstruct(policy: &[u8]) -> Result<PublicAttention, String> {
    let source = std::str::from_utf8(policy).map_err(|_| "A0: policy encoding")?;

    let mut words = BTreeMap::new();

    let mut lines = Vec::new();

    for line in source.lines() {
        let w: Vec<_> = line.split_whitespace().collect();

        if w.is_empty() || w[0].starts_with('#') {
            continue;
        }

        if w[0] == "callA" {
            if w.len() < 4 {
                return Err("A0: incomplete callA".into());
            }

            lines.push(Line {
                name: w[1].into(),
                kind: kind(w[2])?,
                segments: w[3..]
                    .iter()
                    .map(|s| segment(s))
                    .collect::<Result<Vec<_>, _>>()?,
            });
        } else if w.len() == 2 {
            if let Ok(n) = w[1].parse::<u64>() {
                if words.insert(w[0], n).is_some() {
                    return Err(format!("A0: duplicate policy key {}", w[0]));
                }
            }
        }
    }

    let get = |key: &str| {
        words
            .get(key)
            .copied()
            .ok_or_else(|| format!("A0: missing policy key {key}"))
    };

    // Deliberately restricted to the known H821
    // policy family until general policy validation
    // is independently implemented.
    for (key, expected) in [
        ("lt", 6),
        ("ll", 2),
        ("H", 4),
        ("G", 2),
        ("dh", 128),
        ("lB", 4),
        ("S", 12),
        ("rx", 8),
        ("sh", 8),
        ("kFD", 16),
        ("nmin", 20),
        ("lidb", 24),
        ("lmbA", 13),
        ("lmS", 11),
    ] {
        if get(key)? != expected {
            return Err(format!("A0: unsupported policy parameter {key}"));
        }
    }

    let geometry = Geometry {
        lt: get("lt")? as u32,
        lb: get("lB")? as u32,
        lgk: get("G")?.trailing_zeros(),
        ldh: get("dh")?.trailing_zeros(),
        heads: get("H")?,
        shifts: vec![get("sh")? as u32; 1_usize << get("ll")?],
        nmin: get("nmin")? as u32,
        kfd: get("kFD")? as u32,
    };

    let calls = attention_forest::expand(&geometry, &lines)?;

    let softmax = softmax_table(get("S")? as u32, get("rx")? as u32)?;

    let mut tables = Vec::new();

    let mut padding_rows = Vec::new();

    for call in &calls {
        let (t0, rows) = table(call, &softmax, geometry.ldh)?;

        let pad = Fp::from_canonical(rows[t0 as usize]).map_err(|_| "A0: padding key")?;

        println!(
            "A0_CALL name={} kind={:?} n={} k={} pieces={} real={} padding={} t0={} pad_key={}",
            call.name,
            call.kind,
            call.n,
            call.k,
            call.pieces.len(),
            call.total,
            call.padding(),
            t0,
            pad.value(),
        );

        padding_rows.push((t0, pad));

        tables.push(rows);
    }

    let forest = attention_forest::forest(&calls, &padding_rows, get("lidb")? as u32)?;

    let lmb = get("lmbA")? as u32;

    let real: u64 = calls.iter().map(|c| c.total).sum();

    if calls.len() != 4
        || forest.nt != 4
        || forest.dt != 20
        || forest.rk != 2
        || forest.key_variables() != 22
        || forest.table_variables() != 18
        || forest.plane_columns(lmb)? != 1024
        || forest.empty_keys() != 0
        || real != 492544
        || forest.padding_count()? != 3701760
    {
        return Err("A0: reference forest mismatch".into());
    }

    println!(
        "A0_FOREST calls={} dt={} rk={} v={} d={} planes={} real={} padding={}",
        calls.len(),
        forest.dt,
        forest.rk,
        forest.key_variables(),
        forest.table_variables(),
        forest.plane_columns(lmb)?,
        real,
        forest.padding_count()?,
    );

    println!(
        "A0_SOFTMAX u0={} first={} last={}",
        softmax.len(),
        softmax[0],
        softmax[softmax.len() - 1],
    );

    Ok(PublicAttention {
        geometry,
        calls,
        forest,
        tables,
        softmax,
        lmb,
    })
}

pub struct A0Lookup {
    pub public: PublicAttention,
    pub state: LookupState,
    pub key: ProductClaim,
    pub table: ProductClaim,
    pub theta: E,
    pub alpha: E,
}

/// Reconstruct root ties and both product forests.
/// Stops before table-leaf and multiplicity-bit PSCs.
pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    policy: &[u8],
    first_round: usize,
) -> Result<A0Lookup, String> {
    if chain.label != 0x46524d01 || first_round != 1667 {
        return Err("A0: invalid entry boundary".into());
    }

    let public = reconstruct(policy)?;

    // ChainWalk indices are zero-based.
    let at = first_round - 1;

    let theta = draw_point(chain, at, "LKP shift", 1)?[0];

    let alpha = draw_point(chain, at + 1, "LKP", 1)?[0];

    let padding = public.forest.padding_factor(theta, alpha)?;

    println!("A0_THETA={theta:?}");
    println!("A0_ALPHA={alpha:?}");
    println!("A0_PADDING_FACTOR={padding:?}");

    let roots = crate::lookup_tie::reconstruct_root_ties(proof, chain, at + 2, 8191, 32, padding)?;

    let mut state = LookupState {
        slots: roots.slots,
        equations: roots.equations,
        next_slot: roots.next_slot,
        at: roots.next_index,
        key_root: roots.key_root,
        plane_roots: roots.plane_roots,
    };

    if state.next_slot != 187 || state.equations.len() != 31 || state.plane_roots.len() != 32 {
        return Err("A0: root tie inventory".into());
    }

    println!(
        "A0_ROOT_TIES equations={} roots={} slots={} next_round={}",
        state.equations.len(),
        state.plane_roots.len(),
        state.next_slot,
        state.at + 1,
    );

    let mut plane_point = draw_point(chain, state.at, "JOIN", 5)?;

    state.at += 1;

    plane_point.reverse();

    let mut table_claim = Affine::default();

    for (j, &id) in state.plane_roots.iter().enumerate() {
        table_claim.add_scaled(&Affine::slot(id), eq_index(&plane_point, j));
    }

    let mut table = ProductClaim {
        rho: plane_point,
        claim: table_claim,
    };

    let mut key = ProductClaim {
        rho: Vec::new(),
        claim: Affine::slot(state.key_root),
    };

    let v = public.forest.key_variables() as usize;

    let d = public.forest.table_variables() as usize;

    for mu in 0..v {
        let order = if mu + 1 == v {
            forest_range_order(mu, public.forest.rk as usize)?
        } else {
            default_order(mu)
        };

        key = level(proof, chain, &mut state, &key, &order)?;
    }

    if key.rho.len() != 22 || state.next_slot != 759 || state.equations.len() != 53 {
        return Err("A0: key forest accounting".into());
    }

    println!(
        "A0_KEY_LEVELS levels={} slots={} equations={} next_round={}",
        v,
        state.next_slot,
        state.equations.len(),
        state.at + 1,
    );

    for l in 0..d {
        let mu = 5 + l;

        table = level(proof, chain, &mut state, &table, &default_order(mu))?;
    }

    if table.rho.len() != 23 || state.next_slot != 1335 || state.equations.len() != 71 {
        return Err("A0: table forest accounting".into());
    }

    state.slots.require_initialized(state.next_slot as usize)?;

    if chain.rounds.get(state.at).map(|r| r.name.as_str()) != Some("PSC epsilon") {
        return Err("A0: missing leaf PSC".into());
    }

    println!(
        "A0_TABLE_LEVELS levels={} slots={} equations={} next_round={}",
        d,
        state.next_slot,
        state.equations.len(),
        state.at + 1,
    );

    // Materialize every outstanding relation.
    let mut mask_terms = 0_usize;

    for (i, eq) in state.equations.iter().enumerate() {
        let row = state.slots.materialize(eq)?;

        if row.coefficients.is_empty() || row.coefficients.keys().any(|&j| j >= state.next_slot) {
            return Err("A0: invalid affine row".into());
        }

        mask_terms += row.coefficients.len();

        println!(
            "A0_FOREST_ROW index={} constant={:?} mask_terms={}",
            i,
            row.constant,
            row.coefficients.len(),
        );
    }

    println!(
        "A0_FOREST_ROWS equations={} mask_terms={} slots={}",
        state.equations.len(),
        mask_terms,
        state.next_slot,
    );

    println!("A0_ROOT_TIES_NATIVE=PASS");
    println!("A0_PRODUCT_LEVELS_NATIVE=PASS");
    println!("A0_TABLE_LEAVES=PENDING");

    Ok(A0Lookup {
        public,
        state,
        key,
        table,
        theta,
        alpha,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(kind: Kind, shift: u32) -> Call {
        Call {
            name: "test".into(),
            kind,
            shift,
            pieces: Vec::new(),
            total: 1,
            n: 20,
            k: 16,
        }
    }

    #[test]
    fn exact_softmax_fixture() {
        let s = softmax_table(12, 8).unwrap();

        assert_eq!(s[0], 4096);

        assert_eq!(s.last(), Some(&1));

        assert!(s.windows(2).all(|w| w[0] >= w[1]));

        assert_eq!(s.len(), 2307);
    }

    #[test]
    fn exact_kr_rows() {
        let s = softmax_table(12, 8).unwrap();

        let (t0, t) = table(&call(Kind::KR, 8), &s, 7).unwrap();

        assert_eq!(t0, 0);
        assert_eq!(t[0], 0);
        assert_eq!(t[255], 255);

        assert_eq!(t[256], (1_u64 << 20) + (1_u64 << 40));

        assert_eq!(t[65535], 255 + (255_u64 << 20) + (1_u64 << 40));
    }

    #[test]
    fn exact_wh_and_range_tables() {
        let s = softmax_table(12, 8).unwrap();

        let (_, wh) = table(&call(Kind::WH, 0), &s, 7).unwrap();

        let (_, r) = table(&call(Kind::R16, 0), &s, 7).unwrap();

        for i in 0..65536 {
            assert_eq!(r[i], i as u64);

            assert_eq!(wh[i], ((i & 255) + ((i >> 8) << 20)) as u64);
        }
    }

    #[test]
    fn exact_kfd_boundaries() {
        let s = softmax_table(12, 8).unwrap();

        let (t0, t) = table(&call(Kind::KFD, 8), &s, 7).unwrap();

        let c = (s.len() as u64) << 8;

        let rho = 65536_u64 - 256;

        let smax = 128_u64 * 2047 * 2047;

        let nh = (4 * smax + 1).div_ceil(rho);

        assert_eq!(t0, s.len() as u64);

        assert_eq!(t[0], 4096_u64 << 33);

        assert_eq!(t[t0 as usize], c - 256 + (1_u64 << 32));

        assert_eq!(t[(t0 + nh) as usize], c - 256 + rho / 2 + (1_u64 << 32));
    }

    #[test]
    fn invalid_table_parameters_rejected() {
        let s = softmax_table(12, 8).unwrap();

        assert!(softmax_table(0, 8).is_err());
        assert!(softmax_table(12, 13).is_err());

        assert!(table(&call(Kind::KR, 13), &s, 7,).is_err());

        let mut c = call(Kind::KFD, 8);

        c.k = 8;

        assert!(table(&c, &s, 7).is_err());
    }
}
