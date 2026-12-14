//! Native attention output and value-product reductions.
//!
//! Upstream vf_attention_check.h, steps 5 and 6.
//! Revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! Outstanding endpoint ties must subsequently
//! bind every claim to its committed source.

use flashprove_field::Ext3 as E;

use flashprove_iop::attention_forest::Segment;

use flashprove_iop::attention_sc::{reduce_sc3, Sc3, Sc3Shape};

use flashprove_iop::hidden::Affine;
use flashprove_iop::lookup_tables::eq_table;

use crate::attention_lookup::A0Leaves;
use crate::attention_scores::{cover, eq_points, A0Scores, PieceWeight};

use crate::lookup_levels::LookupState;
use crate::psc_channel::PscChannel;
use crate::ChainWalk;

#[derive(Debug)]
pub struct WeightedSegment {
    pub call: usize,
    pub point: Vec<E>,
    pub pieces: Vec<PieceWeight>,
    pub sum: E,
}

pub struct A0Values {
    pub scores: A0Scores,
    pub wl: WeightedSegment,
    pub ix: WeightedSegment,
    pub wh: WeightedSegment,

    pub acc: u32,
    pub zo: u32,
    pub zc: u32,
    pub rh: u32,
    pub rhp: u32,
    pub ib: u32,
    pub rh2: u32,
    pub rhp2: u32,

    pub zsl: E,
    pub zgw: Vec<E>,
    pub ziw: Vec<E>,
    pub zcw: Vec<E>,
    pub zgx: Vec<E>,
    pub zix: Vec<E>,
    pub zgh: Vec<E>,
    pub zih: Vec<E>,
    pub zch: Vec<E>,

    pub gamma: E,
    pub combined: u32,

    pub output: Sc3,
    pub vpm: Sc3,
    pub vpd: Sc3,

    pub wjv: Vec<E>,
    pub output_weights: Vec<E>,
    pub vpm_weights: Vec<E>,
    pub vpd_weights: Vec<E>,
}

fn segment(attention: &A0Leaves, wanted: Segment) -> Result<WeightedSegment, String> {
    let mut found = None;

    for c in &attention.call_points {
        let mut pieces: Vec<_> = c.pieces.iter().filter(|p| p.segment == wanted).collect();

        if pieces.is_empty() {
            continue;
        }

        if found.is_some() {
            return Err("A0 VALUES: duplicate segment call".into());
        }

        pieces.sort_by_key(|p| (p.layer, p.head));

        let point = pieces[0].point.clone();

        let mut weights = Vec::new();

        let mut sum = E::ZERO;

        for p in pieces {
            if p.point != point {
                return Err("A0 VALUES: inconsistent piece point".into());
            }

            sum += p.weight;

            weights.push(PieceWeight {
                layer: p.layer,
                head: p.head,
                weight: p.weight,
            });
        }

        if weights
            .windows(2)
            .any(|w| (w[0].layer, w[0].head) >= (w[1].layer, w[1].head))
        {
            return Err("A0 VALUES: duplicate piece".into());
        }

        found = Some(WeightedSegment {
            call: c.call,
            point,
            pieces: weights,
            sum,
        });
    }

    found.ok_or_else(|| "A0 VALUES: missing segment".into())
}

fn prefix(
    context: crate::attention_lookup::AttentionContext,
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    count: usize,
) -> Result<u32, String> {
    let r = chain
        .rounds
        .get(state.at)
        .ok_or("A0 VALUES: missing prefix")?;

    if r.name != "PSC epsilon" || r.message_bytes != (count + 1) * 24 {
        return Err(format!(
            "A0 VALUES: invalid prefix round={} name={} bytes={} expected={}",
            r.round,
            r.name,
            r.message_bytes,
            (count + 1) * 24,
        ));
    }

    let end = r
        .message_offset
        .checked_add(count * 24)
        .ok_or("A0 VALUES: prefix overflow")?;

    let raw = proof
        .get(r.message_offset..end)
        .ok_or("A0 VALUES: prefix bounds")?;

    let values = raw
        .chunks_exact(24)
        .map(|b| E::from_le_bytes(b).map_err(|_| "A0 VALUES: noncanonical scalar"))
        .collect::<Result<Vec<_>, _>>()?;

    let first = state.next_slot;

    for (j, v) in values.into_iter().enumerate() {
        state.slots.hide(first + j as u32, v, E::ONE)?;
    }

    state.next_slot += count as u32;

    println!(
        "{}_VALUE_PREFIX round={} first={} count={} next_slot={}",
        context.name(),
        r.round,
        first,
        count,
        state.next_slot,
    );

    Ok(first)
}

fn batch(
    context: crate::attention_lookup::AttentionContext,
    chain: &ChainWalk,
    state: &mut LookupState,
) -> Result<E, String> {
    let r = chain
        .rounds
        .get(state.at)
        .ok_or("A0 VALUES: missing batch")?;

    if r.name != "BAT-sigma" || r.message_bytes != 0 {
        return Err(format!(
            "A0 VALUES: expected BAT-sigma at {}, got {} bytes={}",
            r.round, r.name, r.message_bytes,
        ));
    }

    let mut draw = chain.draw(r.round).ok_or("A0 VALUES: missing batch draw")?;

    let gamma = draw.extension().map_err(|e| e.to_string())?;

    state.at += 1;

    println!(
        "{}_VALUE_BATCH round={} gamma={gamma:?}",
        context.name(),
        r.round,
    );

    Ok(gamma)
}

/// Marginal tile weights and their pairing with
/// the public query-token high coordinates.
///
/// Upstream VPM:
///
/// f = sum_(P,sg valid)
///     eq(rP,P) eq(rs,sg) eq(zI,I(P,sg))
///
/// WJ[J] = sum_(P,sg:J(P,sg)=J)
///         eq(rP,P) eq(rs,sg).
pub fn value_tile_weights(zihi: &[E], rp: &[E], rs: &[E]) -> Result<(E, Vec<E>), &'static str> {
    if zihi.len() != rs.len() || rp.len() + 1 != rs.len() || rs.len() < 2 || rs.len() > 16 {
        return Err("A0 VALUES: tile geometry");
    }

    let ei = eq_table(zihi)?;
    let ep = eq_table(rp)?;
    let es = eq_table(rs)?;

    let nt = es.len();

    let mut wi = vec![E::ZERO; nt];
    let mut wj = vec![E::ZERO; nt];

    let mut f = E::ZERO;

    for (p, &wp) in ep.iter().enumerate() {
        for (sg, &ws) in es[..nt - 1].iter().enumerate() {
            let (i, j) = cover(nt, p, sg)?;

            let w = wp * ws;

            f += w * ei[i];

            wi[i] += w;
            wj[j] += w;
        }
    }

    // Independent marginal contraction.
    let direct = wi.iter().zip(&ei).fold(E::ZERO, |s, (&w, &z)| s + w * z);

    if direct != f {
        return Err("A0 VALUES: tile contraction mismatch");
    }

    let excluded = rs.iter().copied().fold(E::ONE, |s, v| s * v);

    let expected = E::ONE - excluded;

    for weights in [&wi, &wj] {
        let sum = weights.iter().copied().fold(E::ZERO, |s, v| s + v);

        if sum != expected {
            return Err("A0 VALUES: tile marginal mismatch");
        }
    }

    Ok((f, wj))
}

fn times_weights(segment: &WeightedSegment, factor: E) -> Vec<E> {
    segment.pieces.iter().map(|p| p.weight * factor).collect()
}

fn run_sc3(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    diagnostic: (crate::attention_lookup::AttentionContext, &str),
    start: u32,
    shape: Sc3Shape,
    weights: impl FnOnce(&[E]) -> Result<Vec<E>, &'static str>,
) -> Result<Sc3, String> {
    let (context, name) = diagnostic;

    let first = state.next_slot;

    let mut channel = PscChannel::new(proof, chain, state.at)?;

    let sc = reduce_sc3(
        &mut channel,
        &mut state.slots,
        first,
        &Affine::slot(start),
        shape,
        weights,
    )?;

    state.next_slot = sc.next_slot;

    state.at = channel.next_index();

    let row = state.slots.materialize(&sc.row)?;

    if row.coefficients.is_empty() || row.coefficients.keys().any(|&j| j >= state.next_slot) {
        return Err("A0 VALUES: invalid affine reduction".into());
    }

    println!("{}_VALUE_SC3 name={} vars={} pairs={} start={} hp_first={} end_first={} next_slot={} next_round={} mask_terms={} constant={:?}", context.name(),
        name,
        sc.point.len(),
        sc.pairs,
        start,
        first,
        sc.end_first,
        state.next_slot,
        state.at + 1,
        row.coefficients.len(),
        row.constant,
    );

    let group = context.name();
    if std::env::var_os(format!("FP_MIG01_{group}_VALUES_TRACE")).is_some() {
        let pass = match name {
            "E" => 0,
            "VPM" => 1,
            "VPD" => 2,
            _ => return Err("A1 VALUES: unknown trace pass".into()),
        };
        let emit = |kind: &str, j: usize, value: E| {
            let [a, b, c] = value.0.map(flashprove_field::Fp::value);
            println!("{group}_VALUES_VALUE {kind} {pass} {j} {a} {b} {c}");
        };
        println!(
            "{group}_VALUES_CURSOR {pass} {start} {} {} {} {}",
            sc.end_first,
            sc.next_slot,
            state.at + 1,
            sc.pairs
        );
        emit("constant", 0, sc.row.constant);
        for (&j, &value) in &sc.row.slots {
            emit("slot", j as usize, value);
        }
        for (j, &value) in sc.point.iter().enumerate() {
            emit("point", j, value);
        }
        for j in sc.end_first..sc.next_slot {
            emit(
                "endpoint",
                (j - sc.end_first) as usize,
                state.slots.shown(j)?,
            );
        }
    }

    Ok(sc)
}

pub fn run(proof: &[u8], chain: &ChainWalk, mut scores: A0Scores) -> Result<A0Values, String> {
    let context = scores.attention.lookup.context;

    let a = &scores.attention;

    let g = &a.lookup.public.geometry;

    let lgk = g.lgk as usize;
    let lt = g.lt as usize;
    let ldh = g.ldh as usize;
    let lb = g.lb as usize;
    let lnt = lt.checked_sub(lb).ok_or("A0 VALUES: invalid tile width")?;

    let np = g.shifts.len() * g.query_heads() as usize;

    if !(2..=16).contains(&lnt) || np == 0 {
        return Err("A0 VALUES: unsupported geometry".into());
    }

    let wl = segment(a, Segment::WL)?;
    let ix = segment(a, Segment::IX)?;
    let wh = segment(a, Segment::WH)?;

    if wl.pieces.len() != np
        || ix.pieces.len() != np
        || wh.pieces.len() != np
        || wl.point.len() != 1 + lgk + lt + ldh
        || ix.point.len() != lgk + lt
        || wh.point.len() != lgk + lt + ldh
    {
        return Err("A0 VALUES: segment geometry".into());
    }

    for j in 0..np {
        let p = &wl.pieces[j];

        for q in [&ix.pieces[j], &wh.pieces[j]] {
            if (p.layer, p.head) != (q.layer, q.head) {
                return Err("A0 VALUES: inconsistent pair order".into());
            }
        }
    }

    let zsl = wl.point[0];

    let zgw = wl.point[1..1 + lgk].to_vec();

    let ziw = wl.point[1 + lgk..1 + lgk + lt].to_vec();

    let zcw = wl.point[1 + lgk + lt..].to_vec();

    let zgx = ix.point[..lgk].to_vec();

    let zix = ix.point[lgk..].to_vec();

    let zgh = wh.point[..lgk].to_vec();

    let zih = wh.point[lgk..lgk + lt].to_vec();

    let zch = wh.point[lgk + lt..].to_vec();

    let state = &mut scores.attention.lookup.state;

    let initial_at = state.at;
    let initial_equations = state.equations.len();
    let initial_slots = state.next_slot as usize;

    // Step 5: five WL claims, lt IX claims,
    // two WH claims, followed by SC3 epsilon.
    let first = prefix(context, proof, chain, state, 5 + lt + 2)?;

    let acc = first;
    let zo = first + 1;
    let zc = first + 2;
    let rh = first + 3;
    let rhp = first + 4;

    let ib = first + 5;

    let rh2 = ib + lt as u32;
    let rhp2 = rh2 + 1;

    let mut output_weights = Vec::new();

    let output = run_sc3(
        proof,
        chain,
        state,
        (context, "E"),
        zo,
        Sc3Shape {
            variables: lgk + lt,
            pairs: np,
        },
        |r| {
            let f = eq_points(&zgw, &r[..lgk])? * eq_points(&ziw, &r[lgk..])?;

            output_weights = times_weights(&wl, f);

            Ok(output_weights.clone())
        },
    )?;

    // Step 6: numerator and denominator
    // are combined with one public challenge.
    let gamma = batch(context, chain, state)?;

    let combined = prefix(context, proof, chain, state, 2)?;

    let zihi = &ziw[..lnt];

    let mut wjv = Vec::new();

    let mut vpm_weights = Vec::new();

    let vpm = run_sc3(
        proof,
        chain,
        state,
        (context, "VPM"),
        combined,
        Sc3Shape {
            variables: lgk + 2 * lnt - 1 + lb,
            pairs: np,
        },
        |r| {
            let rp = &r[lgk..lgk + lnt - 1];

            let rs = &r[lgk + lnt - 1..lgk + 2 * lnt - 1];

            let (tile, wj) = value_tile_weights(zihi, rp, rs)?;

            wjv = wj;

            let f = tile * eq_points(&zgw, &r[..lgk])?;

            vpm_weights = times_weights(&wl, f);

            Ok(vpm_weights.clone())
        },
    )?;

    if wjv.len() != 1 << lnt {
        return Err("A0 VALUES: VPM inventory".into());
    }

    let mut vpd_weights = Vec::new();

    let vpd = run_sc3(
        proof,
        chain,
        state,
        (context, "VPD"),
        combined + 1,
        Sc3Shape {
            variables: lgk + lnt + lb,
            pairs: np,
        },
        |r| {
            let f = eq_points(&zgw, &r[..lgk])? * eq_points(zihi, &r[lgk..lgk + lnt])?;

            vpd_weights = times_weights(&wl, f);

            Ok(vpd_weights.clone())
        },
    )?;

    // The following round belongs to the
    // maximum-attainment / index-bit protocol.
    let expected_rounds = output.point.len() + vpm.point.len() + vpd.point.len() + 10;
    let expected_slots = initial_slots
        + 5
        + lt
        + 2
        + 2
        + flashprove_iop::attention_sc::sc3_slots(lgk + lt, np)?
        + flashprove_iop::attention_sc::sc3_slots(lgk + 2 * lnt - 1 + lb, np)?
        + flashprove_iop::attention_sc::sc3_slots(lgk + lnt + lb, np)?;
    if state.at != initial_at + expected_rounds
        || state.next_slot as usize != expected_slots
        || state.equations.len() != initial_equations
    {
        return Err(format!(
            "A0 VALUES: final state slots={} equations={} next_round={}",
            state.next_slot,
            state.equations.len(),
            state.at + 1,
        ));
    }

    let next = chain
        .rounds
        .get(state.at)
        .ok_or("A0 VALUES: missing maxima point")?;

    if next.name != "ZERO" || next.message_bytes != 0 {
        return Err("A0 VALUES: expected maxima ZERO".into());
    }

    state.slots.require_initialized(state.next_slot as usize)?;

    // The first semantic equality of claim 6.
    // Remaining output/value endpoint ties
    // will be constructed in source claim order.
    let mut balance = Affine::slot(combined);

    balance.add_scaled(&Affine::slot(combined + 1), E::ONE);

    balance.add_scaled(&Affine::slot(acc), E::ZERO - E::ONE);

    balance.add_scaled(&Affine::slot(zc), E::ZERO - gamma);

    let materialized = state.slots.materialize(&balance)?;

    println!(
        "{}_VALUE_BALANCE constant={:?} masks={}",
        context.name(),
        materialized.constant,
        materialized.coefficients.len(),
    );

    println!("{}_VALUE_WJV={wjv:?}", context.name());

    println!(
        "{}_VALUE_HANDOFF sumchecks=3 endpoints={} slots={} next_round={}",
        context.name(),
        6 * np,
        state.next_slot,
        state.at + 1,
    );

    println!("{}_OUTPUT_SC3_NATIVE=PASS", context.name());
    println!("{}_VPM_SC3_NATIVE=PASS", context.name());
    println!("{}_VPD_SC3_NATIVE=PASS", context.name());

    println!("{}_VALUE_ARRAY_TIES=PENDING", context.name());
    println!("{}_MAXIMA_REDUCTION=PENDING", context.name());

    Ok(A0Values {
        scores,
        wl,
        ix,
        wh,

        acc,
        zo,
        zc,
        rh,
        rhp,
        ib,
        rh2,
        rhp2,

        zsl,
        zgw,
        ziw,
        zcw,
        zgx,
        zix,
        zgh,
        zih,
        zch,

        gamma,
        combined,

        output,
        vpm,
        vpd,

        wjv,
        output_weights,
        vpm_weights,
        vpd_weights,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(n: u64) -> E {
        E::from_base(Fp::from_canonical(n).unwrap())
    }

    #[test]
    fn exact_tile_marginals() {
        let zihi = [e(2), e(3)];
        let rp = [e(5)];
        let rs = [e(7), e(11)];

        let (f, wj) = value_tile_weights(&zihi, &rp, &rs).unwrap();

        // Independent enumeration for nt=4.
        let ep = [E::ONE - rp[0], rp[0]];
        let es = eq_table(&rs).unwrap();
        let ei = eq_table(&zihi).unwrap();

        let pairs = [[(3, 0), (3, 1), (3, 2)], [(1, 0), (2, 0), (2, 1)]];

        let mut expected = E::ZERO;

        let mut columns = vec![E::ZERO; 4];

        for p in 0..2 {
            for sg in 0..3 {
                let (i, j) = pairs[p][sg];

                let w = ep[p] * es[sg];

                expected += w * ei[i];

                columns[j] += w;
            }
        }

        assert_eq!(f, expected);
        assert_eq!(wj, columns);
    }

    #[test]
    fn excluded_tile_has_zero_weight() {
        let (f, wj) = value_tile_weights(&[e(2), e(3)], &[e(5)], &[E::ONE, E::ONE]).unwrap();

        assert_eq!(f, E::ZERO);
        assert_eq!(wj, vec![E::ZERO; 4]);
    }

    #[test]
    fn exact_boolean_tile_contraction() {
        let (f, wj) =
            value_tile_weights(&[E::ONE, E::ONE], &[E::ZERO], &[E::ZERO, E::ONE]).unwrap();

        assert_eq!(f, E::ONE);

        assert_eq!(wj, [E::ZERO, E::ONE, E::ZERO, E::ZERO,],);
    }

    #[test]
    fn incorrect_tile_geometry_rejected() {
        assert!(value_tile_weights(&[E::ONE; 2], &[E::ONE; 2], &[E::ONE; 2],).is_err());

        assert!(value_tile_weights(&[E::ONE; 3], &[E::ONE], &[E::ONE; 2],).is_err());
    }

    #[test]
    fn combined_numerator_denominator() {
        let weights = [e(2), e(3), e(5)];

        let values = [e(7), e(11), e(13)];

        let gamma = e(17);

        let n = weights
            .iter()
            .zip(values)
            .fold(E::ZERO, |s, (&w, v)| s + w * v);

        let d = weights.iter().copied().fold(E::ZERO, |s, w| s + w);

        let combined = weights
            .iter()
            .zip(values)
            .fold(E::ZERO, |s, (&w, v)| s + w * (v + gamma));

        assert_eq!(combined, n + gamma * d,);

        assert_eq!(combined, e(282));
    }
}
