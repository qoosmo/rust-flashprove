//! Request lookup leaves and Booleanity.
//! Upstream: forestPad(), forestPlaneClaims().
//!
//! The table-leaf evaluation remains an explicit
//! unresolved committed-array claim.

use flashprove_field::Ext3 as E;
use flashprove_iop::hidden::{reduce_mask_only, Affine};
use flashprove_iop::psc::{self, Weight};

use crate::lookup_levels::{LookupState, ProductClaim};
use crate::psc_channel::PscChannel;
use crate::ChainWalk;

pub struct PendingLeaf {
    pub mask_part: Affine,
    pub point: Vec<E>,
    pub array_scale: E,
}

pub struct LookupLeaves {
    pub pending_leaf: PendingLeaf,
    pub bit_point: Vec<E>,
    pub bit_slot: u32,
}

fn table_leaf_weights(rho: &[E], d: usize) -> Result<Vec<Weight>, &'static str> {
    if rho.is_empty() || d > rho.len() {
        return Err("LEAVES: invalid point shape");
    }

    rho.iter()
        .enumerate()
        .map(|(j, &z)| Weight::equality(z, if j < d { 3 } else { 2 }))
        .collect()
}

fn equality_point(chain: &ChainWalk, at: usize, count: usize) -> Result<Vec<E>, String> {
    let r = chain.rounds.get(at).ok_or("LEAVES: missing ZERO round")?;

    if r.name != "ZERO" || r.message_bytes != 0 {
        return Err(format!(
            "LEAVES: expected ZERO at {}, got {} bytes={}",
            r.round, r.name, r.message_bytes
        ));
    }

    let mut draw = chain.draw(r.round).ok_or("LEAVES: missing draw")?;

    let mut point = (0..count)
        .map(|_| draw.extension().map_err(|e| e.to_string()))
        .collect::<Result<Vec<E>, String>>()?;

    // Upstream stores these coordinates
    // in high-bit-first order.
    point.reverse();

    Ok(point)
}

pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    table: &ProductClaim,
) -> Result<LookupLeaves, String> {
    if state.at != 812
        || state.next_slot != 1486
        || state.equations.len() != 74
        || table.rho.len() != 24
    {
        return Err("LEAVES: invalid product-tree state".into());
    }

    let result = run_generic(proof, chain, state, table, 19)?;

    if state.next_slot != 1582
        || state.at != 865
        || state.equations.len() != 75
        || result.bit_slot != 1581
    {
        return Err("LEAVES: reference accounting mismatch".into());
    }

    Ok(result)
}

pub(crate) fn run_generic(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    table: &ProductClaim,
    d: usize,
) -> Result<LookupLeaves, String> {
    let m = table.rho.len();
    let mu = m.checked_sub(d).ok_or("LEAVES: invalid plane dimension")?;

    if d == 0 || !(1..=6).contains(&mu) {
        return Err("LEAVES: generic point geometry".into());
    }

    let start_at = state.at;
    let start_equations = state.equations.len();

    let first = state.next_slot;

    let weights = table_leaf_weights(&table.rho, d)?;

    let target = state.slots.public_part(&table.claim)?;

    let mut channel = PscChannel::new(proof, chain, state.at)?;

    // The true summand is:
    //
    // 1 + A(z) * b(z)
    //
    // Here the kept map is explicitly defined as
    // K(z) = A(z) * b(z).
    //
    // Hence A0=1 and A1=1.
    // Its actual evaluation is not guessed.
    let mut reduction = psc::reduce(&mut channel, &weights, target, 0, 0, 1, |_, _| {
        Ok(vec![E::ONE, E::ONE])
    })?;

    if reduction.point.len() != m
        || reduction.fresh_hp.len() != 1 + 2 * d + mu
        || reduction.kept_coefficients.len() != 1
        || !reduction.ends.is_empty()
        || reduction.end_mask_factor.is_some()
        || channel.next_index() != start_at + m + 1
    {
        return Err("LEAVES: unexpected PSC output".into());
    }

    // Save the unresolved kept-map coefficient
    // before constructing the mask-only part.
    let scale = reduction
        .kept_coefficients
        .pop()
        .ok_or("LEAVES: missing array coefficient")?;

    let point = reduction.point.clone();

    let (mask_part, next) = reduce_mask_only(&mut state.slots, first, &table.claim, &reduction)?;

    if next != first + (1 + 2 * d + mu) as u32 {
        return Err("LEAVES: wrong slot accounting".into());
    }

    // This equation must not enter the mask-only
    // equation list without its missing array term.
    let pending_leaf = PendingLeaf {
        mask_part,
        point,
        array_scale: scale,
    };

    state.next_slot = next;
    state.at = channel.next_index();

    println!(
        "LKP_LEAF_PSC_OK slots={} next_slot={} next_round={} array_pending=1",
        1 + 2 * d + mu,
        state.next_slot,
        state.at + 1
    );

    println!("LKP_LEAF_POINT={:?}", pending_leaf.point);

    println!("LKP_LEAF_ARRAY_SCALE={:?}", pending_leaf.array_scale);

    // Booleanity: fresh random equality point.
    let rho = equality_point(chain, state.at, m)?;

    state.at += 1;

    let weights = rho
        .iter()
        .map(|&z| Weight::equality(z, 3))
        .collect::<Result<Vec<_>, _>>()?;

    let mut channel = PscChannel::new(proof, chain, state.at)?;

    let reduction = psc::reduce(&mut channel, &weights, E::ZERO, 1, 2, 0, |_, v| {
        Ok(vec![v[0] * v[0] - v[0]])
    })?;

    if reduction.point.len() != m
        || reduction.fresh_hp.len() != 2 * m + 3
        || reduction.ends.len() != 1
        || channel.next_index() != start_at + 2 * m + 5
    {
        return Err("BITS: unexpected PSC output".into());
    }

    let bit_slot = state.next_slot + reduction.fresh_hp.len() as u32;

    let bit_point = reduction.point.clone();

    let (row, next) = reduce_mask_only(
        &mut state.slots,
        state.next_slot,
        &Affine::constant(E::ZERO),
        &reduction,
    )?;

    state.equations.push(row);
    state.next_slot = next;
    state.at = channel.next_index();

    if next != first + (1 + 2 * d + mu + 2 * m + 4) as u32
        || bit_slot + 1 != next
        || state.at != start_at + 2 * m + 5
        || state.equations.len() != start_equations + 1
    {
        return Err("BITS: final lookup accounting mismatch".into());
    }

    state.slots.require_initialized(state.next_slot as usize)?;

    println!(
        "LKP_BITS_OK slot={} next_slot={} next_round={}",
        bit_slot,
        state.next_slot,
        state.at + 1
    );

    println!("LKP_BITS_POINT={bit_point:?}");

    println!(
        "LKP_LEAVES_BITS_OK slots={} mask_equations={} next_round={} pending_leaf=1",
        state.next_slot,
        state.equations.len(),
        state.at + 1
    );

    Ok(LookupLeaves {
        pending_leaf,
        bit_point,
        bit_slot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_degree_leaf_weights() {
        let rho = vec![E::ONE; 24];

        let weights = table_leaf_weights(&rho, 19).unwrap();

        assert_eq!(weights.len(), 24);

        for (j, w) in weights.iter().enumerate() {
            let count = if j < 19 { 2 } else { 1 };

            assert!(w.complete(&vec![E::ZERO; count], E::ONE).is_ok());
        }

        assert_eq!(psc::hp_form(&weights, &rho).unwrap().len(), 44);
    }

    #[test]
    fn invalid_leaf_shape_rejected() {
        assert!(table_leaf_weights(&[], 0).is_err());

        assert!(table_leaf_weights(&[E::ONE], 2).is_err());
    }
}
