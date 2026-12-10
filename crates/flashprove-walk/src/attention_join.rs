//! Final ordinary attention lookup relations.
//!
//! Upstream:
//! vf_attention_check.h: claims 3-5, A-J, 9.
//! vf_lookup_argument.h: forestJoin,
//! forestPlaneClaims, forestPhiB, forestPhiP.
//!
//! This constructs outstanding equations,
//! not an acceptance decision.

use flashprove_field::{Ext3 as E, Fp};

use flashprove_iop::attention_forest::Segment;
use flashprove_iop::hidden::Affine;
use flashprove_iop::lookup_u3::{self, PlaneOffsets, U3Equation};

use crate::attention_endpoints::A0Endpoints;

fn e(x: u64) -> E {
    E::from_base(Fp::from_canonical(x).unwrap())
}

fn slot(x: u32) -> Affine {
    Affine::slot(x)
}

fn add(a: &mut Affine, x: u32, c: E) {
    a.add_scaled(&slot(x), c);
}

fn sum(xs: &[E]) -> E {
    xs.iter().copied().fold(E::ZERO, |a, b| a + b)
}

fn ones(xs: &[E]) -> E {
    xs.iter().copied().fold(E::ONE, |a, b| a * b)
}

pub fn identity(point: &[E]) -> E {
    point.iter().fold(E::ZERO, |v, &x| v + v + x)
}

/// MLE of x <= y, high-bit-first coordinates.
pub fn le(x: &[E], y: &[E]) -> Result<E, String> {
    if x.len() != y.len() {
        return Err("A0 JOIN: LE dimension".into());
    }

    let mut equal = E::ONE;

    let mut less = E::ZERO;

    for (&a, &b) in x.iter().zip(y) {
        less += equal * (E::ONE - a) * b;

        equal *= a * b + (E::ONE - a) * (E::ONE - b);
    }

    Ok(less + equal)
}

pub fn forest_join(
    alpha: E,
    theta: E,
    weights: &[E],
    keys: &[Affine],
    endpoint: &Affine,
) -> Result<Affine, String> {
    forest_join_with_padding(alpha, theta, weights, keys, endpoint, E::ZERO)
}

fn forest_join_with_padding(
    alpha: E,
    theta: E,
    weights: &[E],
    keys: &[Affine],
    endpoint: &Affine,
    empty_weight: E,
) -> Result<Affine, String> {
    if weights.len() != 4 || keys.len() != 4 || sum(weights) + empty_weight != E::ONE {
        return Err("A0 JOIN: forest partition".into());
    }

    let mut out = Affine::constant(empty_weight * alpha);

    for (q, (&w, k)) in weights.iter().zip(keys).enumerate() {
        out.constant += w * (alpha - e(q as u64) * theta);

        out.add_scaled(k, E::ZERO - w);
    }

    out.add_scaled(endpoint, E::ZERO - E::ONE);

    Ok(out)
}

pub fn key_join(endpoints: &A0Endpoints) -> Result<Affine, String> {
    let context = endpoints
        .u3
        .settlement
        .bound
        .digits
        .small
        .reads
        .maxima
        .values
        .scores
        .attention
        .lookup
        .context;

    let v = &endpoints
        .u3
        .settlement
        .bound
        .digits
        .small
        .reads
        .maxima
        .values;

    let scores = &v.scores;

    let a = &scores.attention;

    let mut keys = vec![Affine::default(); 4];

    if a.call_points.len() != 4 || scores.planes.len() != 4 || scores.scores.len() != 2 {
        return Err("A0 JOIN: call inventory".into());
    }

    // KR:
    // (c0+128)+2^20(c1+128)+2^40 c2.
    for pc in &scores.planes {
        if !matches!(pc.segment, Segment::RM | Segment::RD) {
            continue;
        }

        if pc.call != 0 || pc.planes != 3 {
            return Err("A0 JOIN: KR geometry".into());
        }

        let lw = pc.pieces.iter().fold(E::ZERO, |s, w| s + w.weight);

        let f = &mut keys[0];

        f.constant += lw * e(128) * (E::ONE + e(1 << 20));

        add(f, pc.first_slot, E::ONE);
        add(f, pc.first_slot + 1, e(1 << 20));
        add(f, pc.first_slot + 2, e(1 << 40));
    }

    // KFD public parameters:
    // u0=2307, sh=8, dh=128.
    //
    // C = u0 << sh
    // Om = 2*Smax+C
    //
    // These are the H821 fixture parameters.
    let public = &a.lookup.public;

    let call = public
        .calls
        .get(1)
        .ok_or("A0 JOIN: missing public KFD call")?;

    if call.kind != flashprove_iop::attention_forest::Kind::KFD {
        return Err("A0 JOIN: invalid public KFD call".into());
    }

    let u0 = public.softmax.len() as u64;

    let c = u0 << call.shift;

    let dh = 1_u64 << public.geometry.ldh;

    let smax = dh * 2047 * 2047;

    let om = 2 * smax + c;

    let kfd = a
        .call_points
        .iter()
        .find(|p| p.call == 1)
        .ok_or("A0 JOIN: missing KFD")?;

    // KFD's padding key is not zero.
    let padding_key = *public
        .tables
        .get(1)
        .and_then(|table| table.get(u0 as usize))
        .ok_or("A0 JOIN: missing public padding key")?;

    keys[1].constant += kfd.padding_weight * e(padding_key);

    for k in &scores.scores {
        let pc = scores
            .planes
            .get(k.plane_claim)
            .ok_or("A0 JOIN: score plane")?;

        if pc.call != 1 || pc.planes != 5 {
            return Err("A0 JOIN: KFD geometry".into());
        }

        let lw = pc.pieces.iter().fold(E::ZERO, |s, w| s + w.weight);

        let s = k.first_slot;

        let dp = match k.segment {
            Segment::FM => lw * e(c) * ones(&k.zs),

            Segment::FD => lw * e(om) * (E::ONE - le(&k.zj, &k.zi)?),

            _ => return Err("A0 JOIN: invalid KFD segment".into()),
        };

        let f = &mut keys[1];

        f.constant += dp - lw * e(128) - lw * e(128) * e(256) + lw * e(128) * e(1_u64 << 33);

        add(f, s + 5, E::ONE);
        add(f, s + 6, E::ZERO - E::ONE);

        add(f, s, E::ZERO - E::ONE);
        add(f, s + 1, E::ZERO - e(256));
        add(f, s + 2, e(1_u64 << 32));
        add(f, s + 3, e(1_u64 << 33));
        add(f, s + 4, e(1_u64 << 41));
    }

    // R16:
    // REM = 2 ACC + ZC - 2 ZO.
    let mut rem = Affine::default();

    add(&mut rem, v.acc, e(2));
    add(&mut rem, v.zc, E::ONE);
    add(&mut rem, v.zo, E::ZERO - e(2));

    let mut tw0 = rem.clone();

    add(&mut tw0, v.rh, E::ZERO - e(65536));

    tw0.constant -= v.wl.sum * e(128) * e(65536);

    let mut tw1 = Affine::constant(E::ZERO - v.wl.sum - v.wl.sum * e(128) * e(65536));

    add(&mut tw1, v.zc, e(2));
    add(&mut tw1, v.rhp, E::ZERO - e(65536));

    tw1.add_scaled(&rem, E::ZERO - E::ONE);

    let lt = public.geometry.lt as usize;
    if v.wl.call != 2 || v.ix.call != 2 || v.wh.call != 3 || v.zix.len() != lt {
        return Err("A0 JOIN: division call geometry".into());
    }

    keys[2].add_scaled(&tw0, E::ONE - v.zsl);

    keys[2].add_scaled(&tw1, v.zsl);

    // IX:
    // 2^(16-lt) * (LWX*id(ziX)-IB).
    let mut ix = Affine::constant(v.ix.sum * identity(&v.zix));

    for k in 0..lt {
        add(&mut ix, v.ib + k as u32, E::ZERO - e(1 << k));
    }

    keys[2].add_scaled(&ix, e(1 << (16 - lt)));

    // WH:
    // (RH2+128*LWH)
    // + 2^20*(RHP2+128*LWH).
    keys[3].constant += v.wh.sum * e(128) * (E::ONE + e(1 << 20));

    add(&mut keys[3], v.rh2, E::ONE);
    add(&mut keys[3], v.rhp2, e(1 << 20));

    let weights = a
        .call_points
        .iter()
        .map(|p| p.forest_weight)
        .collect::<Vec<_>>();

    for (q, p) in a.call_points.iter().enumerate() {
        if p.call != q {
            return Err("A0 JOIN: call order".into());
        }
    }

    for (q, k) in keys.iter().enumerate() {
        println!(
            "{}_KEY_FORM call={} slots={} constant={:?}",
            context.name(),
            q,
            k.slots.len(),
            k.constant,
        );
    }

    let forest = &public.forest;
    let trees = flashprove_iop::lookup_tables::eq_table(&a.lookup.key.rho[forest.dt as usize..])?;
    if padding_key == 0 || public.tables.first().and_then(|table| table.first()) != Some(&0) {
        return Err("A0 JOIN: unexpected padding key".into());
    }
    let empty_weight = sum(trees.get(forest.nt..).ok_or("A0 JOIN: tree inventory")?);
    forest_join_with_padding(
        a.lookup.alpha,
        a.lookup.theta,
        &weights,
        &keys,
        &a.lookup.key.claim,
        empty_weight,
    )
}

pub fn multiplicities(endpoints: &A0Endpoints) -> Result<[U3Equation; 3], String> {
    let a = &endpoints
        .u3
        .settlement
        .bound
        .digits
        .small
        .reads
        .maxima
        .values
        .scores
        .attention;

    let offsets = PlaneOffsets::from_tail(
        endpoints.u3.tables.total as u64,
        a.column_weights.len() as u64,
    )?;

    let c = lookup_u3::claims(
        &offsets,
        a.leaves.pending_leaf.mask_part.clone(),
        a.leaf_array_scale,
        a.leaves.bit_slot,
        &a.column_weights,
        &a.bit_column_weights,
        a.real_keys,
    )?;

    Ok([c.leaves, c.bits, c.count])
}

pub fn run(mut endpoints: A0Endpoints) -> Result<A0Endpoints, String> {
    let context = endpoints
        .u3
        .settlement
        .bound
        .digits
        .small
        .reads
        .maxima
        .values
        .scores
        .attention
        .lookup
        .context;

    let claims = &endpoints.u3.settlement.claims;
    let join_index = claims.section("main-key-join")?.first;
    let mult = claims.section("main-multiplicities")?.first;
    if endpoints.ordered.missing() != [join_index, mult, mult + 1, mult + 2] {
        return Err("A0 JOIN: pending inventory".into());
    }

    let join = key_join(&endpoints)?;

    let planes = multiplicities(&endpoints)?;

    endpoints.ordered.put(join_index, U3Equation::new(join))?;

    for (q, row) in planes.into_iter().enumerate() {
        endpoints.ordered.put(mult + q, row)?;
    }

    if !endpoints.ordered.missing().is_empty() {
        return Err("A0 JOIN: incomplete equations".into());
    }

    println!("{}_KEY_JOIN_NATIVE=PASS", context.name());
    println!("{}_MULTIPLICITY_BINDINGS_NATIVE=PASS", context.name());
    println!(
        "{}_ORDINARY_CLAIMS_CONSTRUCTED={}",
        context.name(),
        claims.ordinary
    );

    Ok(endpoints)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_boolean_le() {
        for x in 0..16_u64 {
            for y in 0..16_u64 {
                let px: Vec<_> = (0..4).rev().map(|i| e((x >> i) & 1)).collect();

                let py: Vec<_> = (0..4).rev().map(|i| e((y >> i) & 1)).collect();

                assert_eq!(le(&px, &py).unwrap(), e(u64::from(x <= y)),);
            }
        }
    }

    #[test]
    fn exact_boolean_identity() {
        for x in 0..64_u64 {
            let p: Vec<_> = (0..6).rev().map(|i| e((x >> i) & 1)).collect();

            assert_eq!(identity(&p), e(x));
        }
    }

    #[test]
    fn exact_forest_join_sign() {
        let k = [slot(0), slot(1), slot(2), slot(3)];

        let w = [E::ZERO, E::ZERO, E::ONE, E::ZERO];

        let j = forest_join(e(19), e(3), &w, &k, &slot(9)).unwrap();

        assert_eq!(j.constant, e(13));
        assert_eq!(j.slots[&2], E::ZERO - E::ONE);

        assert_eq!(j.slots[&9], E::ZERO - E::ONE);
    }

    #[test]
    fn wrong_forest_partition_rejected() {
        assert!(forest_join(
            e(19),
            e(3),
            &[E::ONE; 4],
            &[slot(0), slot(1), slot(2), slot(3)],
            &slot(9),
        )
        .is_err());
    }

    #[test]
    fn invalid_comparator_dimensions() {
        assert!(le(&[E::ONE; 3], &[E::ONE; 4]).is_err());
    }
}
