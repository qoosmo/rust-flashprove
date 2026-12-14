//! Attention maximum attainment, keys at index,
//! and index-bit Booleanity.
//!
//! Upstream:
//! verifier/src/vf_attention_check.h, step 7.
//! verifier/src/vf_sumcheck_attention.h.
//! prover/attn/plan_rounds.h.
//!
//! Pinned revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! These reductions produce outstanding relations.
//! Physical array ties remain mandatory.

use flashprove_field::Ext3 as E;

use flashprove_iop::attention_sc::{reduce_sc3, Sc3, Sc3Shape};

use flashprove_iop::attention_scd::{attention_shape, reduce_scd, Scd};

use flashprove_iop::hidden::Affine;

use crate::attention_scores::eq_points;
use crate::attention_values::A0Values;
use crate::lookup_levels::LookupState;
use crate::psc_channel::PscChannel;
use crate::ChainWalk;

pub struct A0Maxima {
    pub values: A0Values,

    pub tg: Vec<E>,
    pub ti: Vec<E>,
    pub tk: Vec<E>,
    pub tbg: Vec<E>,
    pub tbi: Vec<E>,

    pub maxima_first: u32,

    pub om: Vec<E>,
    pub om4: Vec<E>,
    pub om5: Vec<E>,

    pub attained: Sc3,
    pub selected: Scd,
    pub bits: Sc3,

    pub attained_weights: Vec<E>,
    pub bit_weights: Vec<E>,
}

fn powers(x: E, count: usize) -> Vec<E> {
    let mut p = E::ONE;

    (0..count)
        .map(|_| {
            let v = p;
            p *= x;
            v
        })
        .collect()
}

fn point(
    context: crate::attention_lookup::AttentionContext,
    chain: &ChainWalk,
    state: &mut LookupState,
    count: usize,
) -> Result<Vec<E>, String> {
    let r = chain
        .rounds
        .get(state.at)
        .ok_or("A0 MAX: missing ZERO round")?;

    if r.name != "ZERO" || r.message_bytes != 0 {
        return Err("A0 MAX: incorrect ZERO round".into());
    }

    let mut draw = chain.draw(r.round).ok_or("A0 MAX: missing point draw")?;

    let point = (0..count)
        .map(|_| draw.extension().map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;

    state.at += 1;

    println!(
        "{}_MAX_ZERO round={} coordinates={}",
        context.name(),
        r.round,
        point.len(),
    );

    Ok(point)
}

/// BAT-sigma may carry hidden values preceding
/// the actual challenge in the same round.
fn batch(
    context: crate::attention_lookup::AttentionContext,
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    count: usize,
    shown: usize,
) -> Result<(u32, Vec<E>), String> {
    let r = chain
        .rounds
        .get(state.at)
        .ok_or("A0 MAX: missing batch round")?;

    let bytes = shown.checked_mul(24).ok_or("A0 MAX: prefix overflow")?;

    if r.name != "BAT-sigma" || r.message_bytes != bytes {
        return Err(format!(
            "A0 MAX: round {} expected BAT-sigma bytes={}, got {} bytes={}",
            r.round, bytes, r.name, r.message_bytes,
        ));
    }

    let end = r
        .message_offset
        .checked_add(bytes)
        .ok_or("A0 MAX: message overflow")?;

    let raw = proof
        .get(r.message_offset..end)
        .ok_or("A0 MAX: message bounds")?;

    let values = raw
        .chunks_exact(24)
        .map(|b| E::from_le_bytes(b).map_err(|_| "A0 MAX: noncanonical scalar"))
        .collect::<Result<Vec<_>, _>>()?;

    let first = state.next_slot;

    for (j, v) in values.into_iter().enumerate() {
        state.slots.hide(first + j as u32, v, E::ONE)?;
    }

    state.next_slot += shown as u32;

    let mut draw = chain.draw(r.round).ok_or("A0 MAX: missing batching draw")?;

    let x = draw.extension().map_err(|e| e.to_string())?;

    state.at += 1;

    println!(
        "{}_MAX_BATCH round={} prefix={} first={} count={} challenge={x:?}",
        context.name(),
        r.round,
        shown,
        first,
        count,
    );

    Ok((first, powers(x, count)))
}

/// The public evaluation of the bit-selection
/// polynomial. Index bits are low-bit first,
/// while the key-token point is high-bit first.
pub fn select_factor(pj: &[E], bits: &[E]) -> Result<E, &'static str> {
    if pj.len() != bits.len() || pj.is_empty() {
        return Err("A0 MAX: selection dimension");
    }

    Ok(bits
        .iter()
        .zip(pj.iter().rev())
        .fold(E::ONE, |s, (&b, &y)| {
            s * (b * (y + y - E::ONE) + E::ONE - y)
        }))
}

/// SCD endpoint polynomial.
///
/// Endpoints:
/// KC[0..layers],
/// IBP[pair][bit].
///
/// The caller multiplies this by the public
/// equality weights of the query/head points.
pub fn selected_key_sum(
    pj: &[E],
    ends: &[E],
    om: &[E],
    layers: usize,
    heads_per_group: usize,
) -> Result<E, &'static str> {
    if layers == 0 || heads_per_group == 0 || pj.is_empty() {
        return Err("A0 MAX: invalid selection geometry");
    }

    let np = layers
        .checked_mul(heads_per_group)
        .ok_or("A0 MAX: pair overflow")?;

    let expected = np
        .checked_mul(pj.len())
        .and_then(|v| v.checked_add(layers))
        .ok_or("A0 MAX: endpoint overflow")?;

    if om.len() != np || ends.len() != expected {
        return Err("A0 MAX: endpoint inventory");
    }

    let mut sum = E::ZERO;

    for (b, &w) in om.iter().enumerate() {
        let start = layers + b * pj.len();

        let bits = &ends[start..start + pj.len()];

        let key = ends[b / heads_per_group];

        sum += w * key * select_factor(pj, bits)?;
    }

    Ok(sum)
}

fn inspect_sc3(
    context: crate::attention_lookup::AttentionContext,
    state: &LookupState,
    name: &str,
    sc: &Sc3,
) -> Result<(), String> {
    let row = state.slots.materialize(&sc.row)?;

    if row.coefficients.is_empty() || row.coefficients.keys().any(|&j| j >= state.next_slot) {
        return Err("A0 MAX: invalid SC3 affine row".into());
    }

    println!("{}_MAX_SC3 name={} vars={} pairs={} hp_first={} end_first={} slots={} next_round={} mask_terms={} constant={:?}", context.name(),
        name,
        sc.point.len(),
        sc.pairs,
        sc.first_slot,
        sc.end_first,
        state.next_slot,
        state.at + 1,
        row.coefficients.len(),
        row.constant,
    );

    Ok(())
}

pub fn run(proof: &[u8], chain: &ChainWalk, mut values: A0Values) -> Result<A0Maxima, String> {
    let context = values.scores.attention.lookup.context;

    let g = &values.scores.attention.lookup.public.geometry;

    let lt = g.lt as usize;
    let lgk = g.lgk as usize;
    let ldh = g.ldh as usize;

    let layers = g.shifts.len();

    let ha = g.query_heads() as usize;

    let np = layers * ha;

    let shape = attention_shape(lt, lgk, np, layers)?;
    let state = &mut values.scores.attention.lookup.state;
    let initial_at = state.at;
    let initial_slots = state.next_slot as usize;
    let initial_equations = state.equations.len();

    // ZERO:
    // tg | ti | tk | tbg | tbi.
    let points = point(context, chain, state, 2 * lgk + 2 * lt + 4)?;

    let tg = points[..lgk].to_vec();

    let ti = points[lgk..lgk + lt].to_vec();

    let tk = points[lgk + lt..lgk + lt + 4].to_vec();

    let tbg = points[lgk + lt + 4..2 * lgk + lt + 4].to_vec();

    let tbi = points[2 * lgk + lt + 4..].to_vec();

    // Maximum values, then the first
    // batching challenge.
    let (maxima_first, om) = batch(context, proof, chain, state, np, np)?;

    let mut start_f = Affine::default();

    for (b, &w) in om.iter().enumerate() {
        start_f.add_scaled(&Affine::slot(maxima_first + b as u32), w);
    }

    // SC3-F: q*k at the chosen index.
    let mut attained_weights = Vec::new();

    let mut channel = PscChannel::new(proof, chain, state.at)?;

    let attained = reduce_sc3(
        &mut channel,
        &mut state.slots,
        state.next_slot,
        &start_f,
        Sc3Shape {
            variables: lt + lgk + ldh,
            pairs: np,
        },
        |r| {
            let ri = &r[..lt];

            let rg = &r[lt..lt + lgk];

            let f = eq_points(&tg, rg)? * eq_points(&ti, ri)?;

            attained_weights = om.iter().map(|&w| w * f).collect();

            Ok(attained_weights.clone())
        },
    )?;

    state.next_slot = attained.next_slot;

    state.at = channel.next_index();

    inspect_sc3(context, state, "F", &attained)?;

    let ri = &attained.point[..lt];

    let rg = &attained.point[lt..lt + lgk];

    // SCD starts from the batched B endpoints
    // of SC3-F. No standalone selected-key
    // array is assumed to exist.
    let (_, om4) = batch(context, proof, chain, state, np, 0)?;

    let mut start_d = Affine::default();

    for (b, &w) in om4.iter().enumerate() {
        start_d.add_scaled(&attained.b(b)?, w);
    }

    let mut channel = PscChannel::new(proof, chain, state.at)?;

    let selected = reduce_scd(
        &mut channel,
        &mut state.slots,
        state.next_slot,
        &start_d,
        &shape,
        |r, ends| {
            if r.len() != 2 * lt + lgk {
                return Err("A0 MAX: SCD point dimension");
            }

            let pj = &r[..lt];

            let pg = &r[lt..lt + lgk];

            let pi = &r[lt + lgk..];

            let s0 = selected_key_sum(pj, ends, &om4, layers, ha)?;

            Ok(eq_points(ri, pi)? * eq_points(rg, pg)? * s0)
        },
    )?;

    state.next_slot = selected.next_slot;

    state.at = channel.next_index();

    let drow = state.slots.materialize(&selected.row)?;

    if drow.coefficients.is_empty() || drow.coefficients.keys().any(|&j| j >= state.next_slot) {
        return Err("A0 MAX: invalid SCD row".into());
    }

    println!("{}_MAX_SCD vars={} degree_y={} endpoints={} hp_first={} end_first={} slots={} next_round={} mask_terms={} constant={:?}", context.name(),
        selected.point.len(),
        shape.degree_y,
        selected.endpoints,
        selected.first_slot,
        selected.end_first,
        state.next_slot,
        state.at + 1,
        drow.coefficients.len(),
        drow.constant,
    );

    // Index Booleanity:
    // the two endpoint maps are tied later
    // to bit and bit-minus-one.
    let (_, om5) = batch(context, proof, chain, state, np, 0)?;

    let mut bit_weights = Vec::new();

    let mut channel = PscChannel::new(proof, chain, state.at)?;

    let bits = reduce_sc3(
        &mut channel,
        &mut state.slots,
        state.next_slot,
        &Affine::constant(E::ZERO),
        Sc3Shape {
            variables: lt + lgk + 4,
            pairs: np,
        },
        |r| {
            let ri2 = &r[..lt];

            let rg2 = &r[lt..lt + lgk];

            let rk = &r[lt + lgk..];

            let f = eq_points(&tbi, ri2)? * eq_points(&tbg, rg2)? * eq_points(&tk, rk)?;

            bit_weights = om5.iter().map(|&w| w * f).collect();

            Ok(bit_weights.clone())
        },
    )?;

    state.next_slot = bits.next_slot;

    state.at = channel.next_index();

    // Four point and batch rounds, plus three framing rounds per sumcheck.
    let expected_rounds = attained.point.len() + selected.point.len() + bits.point.len() + 13;
    let expected_slots = initial_slots
        + np
        + flashprove_iop::attention_sc::sc3_slots(lt + lgk + ldh, np)?
        + shape.slots()?
        + flashprove_iop::attention_sc::sc3_slots(lt + lgk + 4, np)?;
    if state.at != initial_at + expected_rounds
        || state.next_slot as usize != expected_slots
        || state.equations.len() != initial_equations
    {
        return Err(format!(
            "A0 MAX: final inventory slots={} equations={} next_round={}",
            state.next_slot,
            state.equations.len(),
            state.at + 1,
        ));
    }

    inspect_sc3(context, state, "H", &bits)?;

    let group = context.name();
    if std::env::var_os(format!("FP_MIG01_{group}_MAXIMA_TRACE")).is_some() {
        let passes = [
            (
                &attained.point,
                &attained.row,
                attained.end_first,
                attained.next_slot,
            ),
            (
                &selected.point,
                &selected.row,
                selected.end_first,
                selected.next_slot,
            ),
            (&bits.point, &bits.row, bits.end_first, bits.next_slot),
        ];
        for (pass, (point, row, start, end)) in passes.into_iter().enumerate() {
            let emit = |kind: &str, j: usize, value: E| {
                let [a, b, c] = value.0.map(flashprove_field::Fp::value);
                println!("{group}_MAXIMA_VALUE {kind} {pass} {j} {a} {b} {c}");
            };
            println!(
                "{group}_MAXIMA_ENDPOINT_SPAN {pass} {start} {}",
                end - start
            );
            emit("constant", 0, row.constant);
            for (&j, &value) in &row.slots {
                emit("slot", j as usize, value);
            }
            for (j, &value) in point.iter().enumerate() {
                emit("point", j, value);
            }
            for j in start..end {
                emit("endpoint", (j - start) as usize, state.slots.shown(j)?);
            }
        }
        println!("{group}_MAXIMA_CURSOR {} {}", state.next_slot, state.at + 1);
    }

    let next = chain
        .rounds
        .get(state.at)
        .ok_or("A0 MAX: missing U3 SEND")?;

    if next.name != "SEND seed" || next.message_bytes != 32 {
        return Err("A0 MAX: incorrect U3 boundary".into());
    }

    state.slots.require_initialized(state.next_slot as usize)?;

    // Check all endpoint identities and bounds.
    for b in 0..np {
        attained.a(b)?;
        attained.b(b)?;
        bits.a(b)?;
        bits.b(b)?;

        for k in 0..lt {
            selected.index_bit(b, k, lt, layers)?;
        }
    }

    for l in 0..layers {
        selected.key(l, layers)?;
    }

    println!(
        "{}_MAX_HANDOFF sc3=2 scd=1 endpoints={} slots={} next_round={}",
        context.name(),
        4 * np + selected.endpoints,
        state.next_slot,
        state.at + 1,
    );

    println!("{}_MAX_ATTAINED_NATIVE=PASS", context.name());
    println!("{}_SELECTED_KEY_NATIVE=PASS", context.name());
    println!("{}_INDEX_BOOLEANITY_NATIVE=PASS", context.name());
    println!("{}_MAX_ARRAY_TIES=PENDING", context.name());
    println!("{}_SMALLNESS=PENDING", context.name());

    Ok(A0Maxima {
        values,

        tg,
        ti,
        tk,
        tbg,
        tbi,

        maxima_first,

        om,
        om4,
        om5,

        attained,
        selected,
        bits,

        attained_weights,
        bit_weights,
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
    fn exact_boolean_index_selector() {
        for i in 0..64 {
            let bits: Vec<_> = (0..6).map(|k| e((i >> k) & 1)).collect();

            for j in 0..64 {
                let pj: Vec<_> = (0..6).rev().map(|k| e((j >> k) & 1)).collect();

                let expected = if i == j { E::ONE } else { E::ZERO };

                assert_eq!(select_factor(&pj, &bits).unwrap(), expected,);
            }
        }
    }

    #[test]
    fn extension_selector_matches_expansion() {
        let pj = [e(2), e(3)];

        // Low-bit first.
        let bits = [e(5), e(7)];

        let expected = (e(5) * e(3) + (E::ONE - e(5)) * (E::ONE - e(3)))
            * (e(7) * e(2) + (E::ONE - e(7)) * (E::ONE - e(2)));

        assert_eq!(select_factor(&pj, &bits).unwrap(), expected,);

        assert_eq!(expected, e(460));
    }

    #[test]
    fn selected_key_layer_order() {
        let pj = [E::ONE, E::ZERO];

        // Key values for 2 layers.
        // Then 2 index bits per pair.
        // Index 2 = bits [0,1].
        let ends = [
            e(11),
            e(13),
            E::ZERO,
            E::ONE,
            E::ONE,
            E::ZERO,
            E::ZERO,
            E::ONE,
            E::ZERO,
            E::ZERO,
        ];

        let om = [e(1), e(2), e(4), e(8)];

        let got = selected_key_sum(&pj, &ends, &om, 2, 2).unwrap();

        // Only pair 0 and pair 2 select j=2.
        assert_eq!(got, e(63));
    }

    #[test]
    fn selected_key_bit_mutation_changes_claim() {
        let pj = [E::ONE];

        let om = [E::ONE];

        let honest = [e(17), E::ONE];

        let altered = [e(17), E::ZERO];

        assert_eq!(selected_key_sum(&pj, &honest, &om, 1, 1).unwrap(), e(17),);

        assert_eq!(selected_key_sum(&pj, &altered, &om, 1, 1).unwrap(), E::ZERO,);
    }

    #[test]
    fn selected_key_bad_geometry_rejected() {
        assert!(selected_key_sum(&[E::ONE], &[E::ONE], &[E::ONE], 1, 1,).is_err());

        assert!(selected_key_sum(&[E::ONE], &[E::ONE; 2], &[E::ONE; 2], 1, 1,).is_err());

        assert!(select_factor(&[E::ONE], &[E::ONE; 2],).is_err());

        assert!(select_factor(&[], &[]).is_err());
    }

    #[test]
    fn exact_reference_scd_slots() {
        let s = attention_shape(6, 1, 8, 4).unwrap();

        assert_eq!(s.degrees, [2, 2, 2, 2, 2, 2, 8, 7, 7, 7, 7, 7, 7,],);

        assert_eq!(s.degree_y, 7);
        assert_eq!(s.endpoints, 52);
        assert_eq!(s.hp_slots().unwrap(), 70);
        assert_eq!(s.slots().unwrap(), 122);
    }

    #[test]
    fn exact_batch_powers() {
        assert_eq!(powers(e(3), 5), [e(1), e(3), e(9), e(27), e(81),],);
    }
}
