//! Feed-forward stack PSC.
//! Upstream: vf_layers_check.inc, stackRounds().
//!
//! Retains the equation with the final summand
//! explicitly unresolved. No verifier verdict.

use flashprove_field::Ext3 as E;

use flashprove_iop::hidden::{reduce_mask_only, Affine};
use flashprove_iop::lookup_u3::U3Equation;
use flashprove_iop::psc::{self, Weight};

use crate::lookup_levels::LookupState;
use crate::psc_channel::PscChannel;
use crate::ChainWalk;

pub const STACK_BITS: usize = 15;
pub const WEIGHT_CLAIMS: usize = 32;
pub const VIRTUAL_VALUES: usize = 3;
pub const END_VALUES: usize = 2 + VIRTUAL_VALUES + WEIGHT_CLAIMS;

#[derive(Debug)]
pub struct StackState {
    pub point: Vec<E>,
    pub first_end: u32,
    pub a0: u32,
    pub h1: u32,
    pub h2: [u32; 2],
    pub b0: u32,
    pub weights: u32,
    pub ends: Vec<E>,
    pub epsilon: E,
    pub batching: E,
    pub pending: U3Equation,
}

fn draw_batch(chain: &ChainWalk, at: usize) -> Result<E, String> {
    let r = chain
        .rounds
        .get(at)
        .ok_or("STACK: missing batching round")?;

    if r.name != "BAT-sigma" || r.message_bytes != 0 {
        return Err(format!(
            "STACK: round {} expected BAT-sigma bytes=0, got {} bytes={}",
            r.round, r.name, r.message_bytes
        ));
    }

    let mut draw = chain.draw(r.round).ok_or("STACK: missing batching draw")?;

    draw.extension().map_err(|e| e.to_string())
}

pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    jf: &U3Equation,
    kt: &Affine,
) -> Result<StackState, String> {
    if state.at != 911 {
        return Err("STACK: G0 transcript boundary".into());
    }

    run_at(proof, chain, state, jf, kt)
}

/// Shared feed-forward stack reduction.
/// The transcript cursor is absolute.
pub fn run_at(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    jf: &U3Equation,
    kt: &Affine,
) -> Result<StackState, String> {
    if state.next_slot != 1832 || state.equations.len() != 77 {
        return Err("STACK: initial state mismatch".into());
    }

    let start_at = state.at;
    let start_slot = state.next_slot;
    let start_equations = state.equations.len();

    state.slots.require_initialized(start_slot as usize)?;

    let batching = draw_batch(chain, state.at)?;

    state.at += 1;

    let mut start = jf.clone();

    start.hidden.add_scaled(kt, batching);

    // The upstream publicPart() drops committed
    // array terms and replaces hidden values
    // by their shown values.
    let target = state.slots.public_part(&start.hidden)?;

    if std::env::var_os("RUSTFLASH_G0_DUMP").is_some() {
        println!("STACK_RUST start_constant {:?}", start.hidden.constant);
    }

    let weights = (0..STACK_BITS)
        .map(|_| Weight::plain(3))
        .collect::<Result<Vec<_>, _>>()?;

    let rr = chain.rounds.get(state.at).ok_or("STACK: epsilon round")?;

    let mut draw = chain.draw(rr.round).ok_or("STACK: epsilon draw")?;

    let epsilon = draw.extension().map_err(|e| e.to_string())?;

    let first = state.next_slot;

    let mut ch = PscChannel::new(proof, chain, state.at)?;

    // S0 is deliberately zero in this partial
    // reduction. The resulting equation is
    // incomplete until epsilon * As * Bs is added.
    let reduction = psc::reduce(&mut ch, &weights, target, END_VALUES, 2, 0, |_, _| {
        Ok(vec![E::ZERO])
    })?;

    if reduction.point.len() != STACK_BITS
        || reduction.fresh_hp.len() != 33
        || reduction.ends.len() != END_VALUES
    {
        return Err("STACK: unexpected PSC geometry".into());
    }

    let first_end = first + 33;

    // Preserve the array component of
    // P * (target - start).
    let old_factor = reduction.old_mask_factor;

    let (row, next) = reduce_mask_only(&mut state.slots, first, &start.hidden, &reduction)?;

    let mut pending = U3Equation::new(row);

    for (&index, &coefficient) in &start.entries {
        pending.add_entry(index, E::ZERO - old_factor * coefficient);
    }

    let a0 = first_end;
    let h1 = a0 + 1;
    let h2 = [h1 + 1, h1 + 2];
    let b0 = h1 + 3;
    let weight_first = b0 + 1;

    if next != weight_first + 32 || next != 1902 {
        return Err("STACK: slot accounting mismatch".into());
    }

    state.next_slot = next;
    state.at = ch.next_index();

    if state.at != start_at + 19
        || state.next_slot != start_slot + 70
        || state.equations.len() != start_equations
    {
        return Err("STACK: relative accounting mismatch".into());
    }

    println!(
        "FF_STACK_REDUCTION start_round={} next_round={} first_slot={} next_slot={} equations={} ends={}",
        start_at + 1,
        state.at + 1,
        start_slot,
        state.next_slot,
        state.equations.len(),
        reduction.ends.len(),
    );

    state.slots.require_initialized(state.next_slot as usize)?;

    println!(
        "MODEL_STACK_PSC_OK vars={} ends={} first_end={} next_slot={} next_round={}",
        STACK_BITS,
        END_VALUES,
        first_end,
        state.next_slot,
        state.at + 1
    );

    println!(
        "MODEL_STACK_SLOTS a0={} h1={} h2_0={} h2_1={} b0={} weights_first={} weights_count=32",
        a0, h1, h2[0], h2[1], b0, weight_first
    );

    let masks = pending.materialize_masks(&state.slots)?;

    println!(
        "MODEL_STACK_PENDING array_terms={} mask_terms={} constant={:?}",
        pending.entries.len(),
        masks.coefficients.len(),
        masks.constant
    );

    println!("MODEL_STACK_POINT={:?}", reduction.point);

    println!("MODEL_STACK_SCOPE=PSC_RECEIVED_FINAL_SUMMAND_AND_PANEL_BINDINGS_PENDING");

    // IMPORTANT: do not append pending to the
    // completed equations. S0 is unresolved.
    Ok(StackState {
        // Upstream stackRounds receives challenges
        // from the highest bit to the lowest bit,
        // but stores rs[v] by numerical bit index.
        point: reduction.point.into_iter().rev().collect(),
        first_end,
        a0,
        h1,
        h2,
        b0,
        weights: weight_first,
        ends: reduction.ends,
        epsilon,
        batching,
        pending,
    })
}
