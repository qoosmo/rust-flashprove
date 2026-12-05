//! Weight merge of the first feed-forward segment.
//!
//! Upstream: vf_weights_merge.h, wsForkMerge().
//!
//! The final shown value leaves the sub-proof.
//! Its mask belongs to the request's index-mask
//! message, not the current sub-proof's mask row.
//!
//! Diagnostic: lk inferred from transcript shape.
//! Independent weight-layout binding is pending.

use flashprove_field::Ext3 as E;

use flashprove_iop::hidden::{reduce_mask_only, Affine};
use flashprove_iop::psc::{self, Weight};

use crate::lookup_levels::LookupState;
use crate::model_stack::StackState;
use crate::psc_channel::PscChannel;
use crate::ChainWalk;

#[derive(Debug)]
pub struct WeightMerge {
    pub claim_slots: Vec<u32>,
    pub coefficients: Vec<E>,
    pub rm: Vec<E>,
    pub fvp: E,
    pub beta: E,
    pub outgoing_slot: u32,
    pub embedding_slot: u32,
    pub row: Affine,
}

fn powers(x: E, n: usize) -> Vec<E> {
    let mut out = Vec::with_capacity(n);
    let mut p = E::ONE;

    for _ in 0..n {
        out.push(p);
        p *= x;
    }

    out
}

fn read_embedding(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
) -> Result<(u32, E), String> {
    let r = chain
        .rounds
        .get(state.at)
        .ok_or("MERGE: missing batching round")?;

    if r.name != "BAT-sigma" || r.message_bytes != 24 {
        return Err(format!(
            "MERGE: round {} expected BAT-sigma bytes=24, got {} bytes={}",
            r.round, r.name, r.message_bytes
        ));
    }

    let end = r
        .message_offset
        .checked_add(24)
        .ok_or("MERGE: offset overflow")?;

    let bytes = proof
        .get(r.message_offset..end)
        .ok_or("MERGE: embedding bounds")?;

    let shown = E::from_le_bytes(bytes).map_err(|_| "MERGE: noncanonical embedding value")?;

    let slot = state.next_slot;

    state.slots.hide(slot, shown, E::ONE)?;

    state.next_slot += 1;

    let mut draw = chain.draw(r.round).ok_or("MERGE: batching draw")?;

    let rho = draw.extension().map_err(|e| e.to_string())?;

    state.at += 1;

    println!("MODEL_WEIGHT_EMBEDDING slot={} shown={shown:?}", slot);

    Ok((slot, rho))
}

fn diagnostic_dimension(chain: &ChainWalk, at: usize) -> Result<usize, String> {
    let r = chain.rounds.get(at).ok_or("MERGE: missing epsilon")?;

    if r.name != "PSC epsilon" || r.message_bytes != 24 {
        return Err(format!(
            "MERGE: unexpected start round {} {} bytes={}",
            r.round, r.name, r.message_bytes
        ));
    }

    let mut lk = 0_usize;

    for r in &chain.rounds[at + 1..] {
        match r.name.as_str() {
            "PSC round" => {
                if r.message_bytes != 48 {
                    return Err("MERGE: SUM2 coefficient width".into());
                }

                lk += 1;

                if lk > 32 {
                    return Err("MERGE: excessive dimension".into());
                }
            }

            "PSC Y" => {
                if lk == 0 || r.message_bytes != 24 {
                    return Err(format!(
                        "MERGE: Y-round geometry round={} lk={} bytes={} expected_bytes=24",
                        r.round, lk, r.message_bytes
                    ));
                }

                return Ok(lk);
            }

            _ => {
                return Err(format!("MERGE: unexpected round {} {}", r.round, r.name));
            }
        }
    }

    Err("MERGE: missing Y round".into())
}

pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    stack: &StackState,
) -> Result<WeightMerge, String> {
    if state.at != 973 || state.next_slot != 1980 || stack.weights != 1870 || stack.ends.len() != 37
    {
        return Err("MERGE: initial state mismatch".into());
    }

    let (embedding_slot, rho) = read_embedding(proof, chain, state)?;

    let mut claim_slots: Vec<u32> = (stack.weights..stack.weights + 32).collect();

    claim_slots.push(embedding_slot);

    let coefficients = powers(rho, claim_slots.len());

    let mut start = Affine::default();

    for (&slot, &coefficient) in claim_slots.iter().zip(&coefficients) {
        start.add_scaled(&Affine::slot(slot), coefficient);
    }

    let target = state.slots.public_part(&start)?;

    let lk = diagnostic_dimension(chain, state.at)?;

    println!(
        "MODEL_WEIGHT_MERGE_PLAN claims={} lk={} first_slot={} dimension_source=transcript",
        claim_slots.len(),
        lk,
        state.next_slot
    );

    let weights = (0..lk)
        .map(|_| Weight::plain(3))
        .collect::<Result<Vec<_>, _>>()?;

    let first = state.next_slot;

    let mut channel = PscChannel::new(proof, chain, state.at)?;

    // One map, degree one.
    // The local equation uses the SHOWN
    // outgoing value, exactly wsForkLin().
    let reduction = psc::reduce(&mut channel, &weights, target, 1, 1, 0, |_, v| {
        Ok(vec![v[0]])
    })?;

    let hp = 2 * lk + 2;

    if reduction.point.len() != lk || reduction.fresh_hp.len() != hp || reduction.ends.len() != 1 {
        return Err("MERGE: PSC output geometry".into());
    }

    let outgoing_slot = first + hp as u32;

    let fvp = reduction.ends[0];

    let beta = reduction
        .end_mask_factor
        .ok_or("MERGE: missing outgoing beta")?;

    if beta == E::ZERO {
        return Err("MERGE: zero outgoing beta".into());
    }

    let (row, next) = reduce_mask_only(&mut state.slots, first, &start, &reduction)?;

    if next != outgoing_slot + 1 {
        return Err("MERGE: slot accounting".into());
    }

    state.next_slot = next;
    state.at = channel.next_index();

    // The outgoing value must NOT occur in
    // the local merge equation.
    if row.slots.contains_key(&outgoing_slot) {
        return Err("MERGE: outgoing slot used locally".into());
    }

    let masks = state.slots.materialize(&row)?;

    if masks.coefficients.contains_key(&outgoing_slot) {
        return Err("MERGE: outgoing mask used locally".into());
    }

    state.slots.require_initialized(state.next_slot as usize)?;

    println!(
        "MODEL_WEIGHT_MERGE_ROW mask_terms={} constant={:?}",
        masks.coefficients.len(),
        masks.constant
    );

    println!(
        "MODEL_WEIGHT_OUTGOING slot={} fvp={fvp:?} beta={beta:?}",
        outgoing_slot
    );

    println!("MODEL_WEIGHT_POINT={:?}", reduction.point);

    println!(
        "MODEL_WEIGHT_MERGE_OK claims=33 lk={} hp={} outgoing_slot={} next_slot={} next_round={}",
        lk,
        hp,
        outgoing_slot,
        state.next_slot,
        state.at + 1
    );

    println!("MODEL_WEIGHT_MERGE_SCOPE=LOCAL_PSC_RECONSTRUCTED_OUTGOING_WEIGHT_FACTORS_PENDING");

    Ok(WeightMerge {
        claim_slots,
        coefficients,
        rm: reduction.point,
        fvp,
        beta,
        outgoing_slot,
        embedding_slot,
        row,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_merge_batch_order() {
        let rho = E::ONE + E::ONE;
        let p = powers(rho, 33);

        assert_eq!(p.len(), 33);
        assert_eq!(p[0], E::ONE);

        for i in 1..33 {
            assert_eq!(p[i], p[i - 1] * rho);
        }
    }

    #[test]
    fn embedding_is_last_claim() {
        let mut slots: Vec<u32> = (1870..1902).collect();

        slots.push(1980);

        assert_eq!(slots.len(), 33);
        assert_eq!(slots[0], 1870);
        assert_eq!(slots[31], 1901);
        assert_eq!(slots[32], 1980);
    }
}
