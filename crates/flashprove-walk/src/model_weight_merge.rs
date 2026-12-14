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

/// Common merge result, independent of whether
/// an embedding claim was included.
#[derive(Debug)]
pub struct MergeCore {
    pub claim_slots: Vec<u32>,
    pub coefficients: Vec<E>,
    pub rm: Vec<E>,
    pub fvp: E,
    pub beta: E,
    pub outgoing_slot: u32,
    pub row: Affine,
}

fn merge_core(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    claim_slots: Vec<u32>,
    rho: E,
    expected_lk: usize,
) -> Result<MergeCore, String> {
    if !matches!(claim_slots.len(), 1 | 32 | 33) {
        return Err("MERGE: invalid claim inventory".into());
    }

    let start_at = state.at;
    let start_slot = state.next_slot;
    let start_equations = state.equations.len();

    if claim_slots.iter().any(|&slot| slot >= start_slot) {
        return Err("MERGE: unallocated claim slot".into());
    }

    let unique: std::collections::BTreeSet<_> = claim_slots.iter().copied().collect();

    if unique.len() != claim_slots.len() {
        return Err("MERGE: duplicate claim slot".into());
    }

    let coefficients = powers(rho, claim_slots.len());

    let mut start = Affine::default();

    for (&slot, &coefficient) in claim_slots.iter().zip(&coefficients) {
        start.add_scaled(&Affine::slot(slot), coefficient);
    }

    let target = state.slots.public_part(&start)?;

    let lk = expected_lk;
    if diagnostic_dimension(chain, state.at)? != lk {
        return Err("MERGE: policy/transcript dimension mismatch".into());
    }

    println!(
        "MODEL_WEIGHT_MERGE_PLAN claims={} lk={} first_slot={} dimension_source=policy",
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
        "MODEL_WEIGHT_MERGE_OK claims={} lk={} hp={} outgoing_slot={} next_slot={} next_round={}",
        claim_slots.len(),
        lk,
        hp,
        outgoing_slot,
        state.next_slot,
        state.at + 1
    );

    println!("MODEL_WEIGHT_MERGE_SCOPE=LOCAL_PSC_RECONSTRUCTED_OUTGOING_WEIGHT_FACTORS_PENDING");

    if state.next_slot != start_slot + hp as u32 + 1
        || state.at != start_at + lk + 3
        || state.equations.len() != start_equations
    {
        return Err("MERGE: relative accounting mismatch".into());
    }

    println!(
        "FF_MERGE_CORE claims={} lk={} hp={} first_slot={} outgoing_slot={} next_slot={} start_round={} next_round={}",
        claim_slots.len(),
        lk,
        hp,
        start_slot,
        outgoing_slot,
        state.next_slot,
        start_at + 1,
        state.at + 1,
    );

    if std::env::var_os("FP_MIG01_MERGE_TRACE").is_some() {
        println!("MERGE_RUST fvp 0 {fvp:?}");
        println!("MERGE_RUST beta 0 {beta:?}");
        println!("MERGE_RUST row_constant 0 {:?}", row.constant);
        println!("MERGE_SLOT {outgoing_slot}");
        for (i, x) in reduction.point.iter().enumerate() {
            println!("MERGE_RUST point {i} {x:?}");
        }
        for (i, x) in coefficients.iter().enumerate() {
            println!("MERGE_RUST coefficient {i} {x:?}");
        }
        for (i, x) in claim_slots.iter().enumerate() {
            println!("MERGE_CLAIM {i} {x}");
        }
        for (i, x) in &row.slots {
            if *x != E::ZERO {
                println!("MERGE_RUST row_slot {i} {x:?}");
            }
        }
    }

    Ok(MergeCore {
        claim_slots,
        coefficients,
        rm: reduction.point,
        fvp,
        beta,
        outgoing_slot,
        row,
    })
}

pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    stack: &StackState,
    policy: &[u8],
) -> Result<WeightMerge, String> {
    let lk = crate::model_weight_factors::policy_layout(policy)?.lk;
    let end = stack
        .weights
        .checked_add(32)
        .ok_or("MERGE: claim slot overflow")?;
    if stack.ends.len() != 37 || end > state.next_slot {
        return Err("MERGE: initial state mismatch".into());
    }

    let (embedding_slot, rho) = read_embedding(proof, chain, state)?;

    let mut claim_slots: Vec<u32> = (stack.weights..stack.weights + 32).collect();

    claim_slots.push(embedding_slot);

    let result = merge_core(proof, chain, state, claim_slots, rho, lk)?;

    Ok(WeightMerge {
        claim_slots: result.claim_slots,
        coefficients: result.coefficients,
        rm: result.rm,
        fvp: result.fvp,
        beta: result.beta,
        outgoing_slot: result.outgoing_slot,
        embedding_slot,
        row: result.row,
    })
}

/// The ordinary weight merge of a later
/// feed-forward group. There is no embedding slot.
pub fn run_without_embedding(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    stack: &StackState,
    policy: &[u8],
) -> Result<MergeCore, String> {
    let lk = crate::model_weight_factors::policy_layout(policy)?.lk;
    let claim_end = stack
        .first_end
        .checked_add(stack.ends.len() as u32)
        .ok_or("MERGE: STACK endpoint slot overflow")?;
    if stack.ends.len() != crate::model_stack::END_VALUES
        || stack
            .weights
            .checked_add(crate::model_stack::WEIGHT_CLAIMS as u32)
            != Some(claim_end)
        || claim_end > state.next_slot
    {
        return Err("MERGE: initial non-embedding geometry".into());
    }

    let r = chain
        .rounds
        .get(state.at)
        .ok_or("MERGE: missing BAT-sigma")?;

    if r.name != "BAT-sigma" || r.message_bytes != 0 {
        return Err(format!(
            "MERGE: non-embedding round {} expected BAT-sigma bytes=0, got {} bytes={}",
            r.round, r.name, r.message_bytes,
        ));
    }

    let mut draw = chain.draw(r.round).ok_or("MERGE: missing batching draw")?;

    let rho = draw.extension().map_err(|e| e.to_string())?;

    state.at += 1;

    let claim_slots: Vec<u32> = (stack.weights..claim_end).collect();

    println!(
        "FF_MERGE_NO_EMBEDDING claims={} first_claim={} last_claim={} next_slot={} next_round={}",
        claim_slots.len(),
        claim_slots[0],
        claim_end - 1,
        state.next_slot,
        state.at + 1,
    );

    merge_core(proof, chain, state, claim_slots, rho, lk)
}

/// Common read-only interface for the
/// embedding and non-embedding merges.
#[derive(Clone, Copy)]
pub struct MergeView<'a> {
    pub claim_slots: &'a [u32],
    pub coefficients: &'a [E],
    pub rm: &'a [E],
    pub fvp: E,
    pub beta: E,
    pub outgoing_slot: u32,
    pub embedding_slot: Option<u32>,
    pub row: &'a Affine,
}

impl WeightMerge {
    pub fn view(&self) -> MergeView<'_> {
        MergeView {
            claim_slots: &self.claim_slots,
            coefficients: &self.coefficients,
            rm: &self.rm,
            fvp: self.fvp,
            beta: self.beta,
            outgoing_slot: self.outgoing_slot,
            embedding_slot: Some(self.embedding_slot),
            row: &self.row,
        }
    }
}

impl MergeCore {
    pub fn view(&self) -> MergeView<'_> {
        MergeView {
            claim_slots: &self.claim_slots,
            coefficients: &self.coefficients,
            rm: &self.rm,
            fvp: self.fvp,
            beta: self.beta,
            outgoing_slot: self.outgoing_slot,
            embedding_slot: None,
            row: &self.row,
        }
    }
}

impl MergeView<'_> {
    pub fn validate_group(&self, group: usize) -> Result<(), String> {
        let has_embedding = group == 0;
        let expected = 32 + usize::from(has_embedding);
        if self.claim_slots.len() != expected
            || self.coefficients.len() != expected
            || !(1..=32).contains(&self.rm.len())
            || self.beta == E::ZERO
            || self.embedding_slot.is_some() != has_embedding
            || self.coefficients.first() != Some(&E::ONE)
        {
            return Err("MERGE_VIEW: invalid geometry".into());
        }
        let first = self.claim_slots[0];
        for (i, &slot) in self.claim_slots[..32].iter().enumerate() {
            if first.checked_add(i as u32) != Some(slot) {
                return Err("MERGE_VIEW: ordinary slot order".into());
            }
        }
        let hp = (2 * self.rm.len() + 2) as u32;
        let first_hp = self
            .outgoing_slot
            .checked_sub(hp)
            .ok_or("MERGE_VIEW: outgoing slot underflow")?;
        if self.claim_slots[31] >= first_hp || self.row.slots.contains_key(&self.outgoing_slot) {
            return Err("MERGE_VIEW: invalid outgoing slot".into());
        }
        if let Some(slot) = self.embedding_slot {
            if slot.checked_add(1) != Some(first_hp)
                || self.claim_slots[32] != slot
                || slot <= self.claim_slots[31]
            {
                return Err("MERGE_VIEW: embedding slot order".into());
            }
        }
        Ok(())
    }
}

/// Single output-head weight claim.
/// Upstream wsForkEnd(), with no embedding.
pub fn run_head(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    claim_slot: u32,
    lk: usize,
) -> Result<MergeCore, String> {
    if claim_slot >= state.next_slot || lk == 0 {
        return Err("H MERGE: initial geometry".into());
    }

    let first_slot = state.next_slot;
    let first_round = state.at;
    let r = chain
        .rounds
        .get(state.at)
        .ok_or("H MERGE: missing BAT-sigma")?;

    if r.name != "BAT-sigma" || r.message_bytes != 0 {
        return Err("H MERGE: invalid BAT-sigma".into());
    }

    let mut draw = chain.draw(r.round).ok_or("H MERGE: missing draw")?;

    let rho = draw.extension().map_err(|e| e.to_string())?;

    state.at += 1;

    let result = merge_core(proof, chain, state, vec![claim_slot], rho, lk)?;

    if result.rm.len() != lk
        || result.coefficients != [E::ONE]
        || result.outgoing_slot != first_slot + (2 * lk + 2) as u32
        || state.next_slot != result.outgoing_slot + 1
        || state.at != first_round + lk + 4
    {
        return Err(format!(
            "H MERGE: final geometry lk={} outgoing={} slots={} round={}",
            result.rm.len(),
            result.outgoing_slot,
            state.next_slot,
            state.at + 1,
        ));
    }

    println!(
        "H_WEIGHT_MERGE_NATIVE claims=1 lk={lk} outgoing_slot={} next_slot={} next_round={}",
        result.outgoing_slot,
        state.next_slot,
        state.at + 1,
    );

    Ok(result)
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
