//! Real request lookup tie reconstruction.
//! Upstream: vf_lookup_argument.h, forestTie().
//! The first tie's public padding factor is pending.
//! The remaining 30 relations are reconstructed using
//! both the generic PSC kernel and direct arithmetic.
//! This diagnostic is not a proof verdict.

use std::collections::BTreeMap;

use flashprove_field::Ext3 as E;
use flashprove_iop::hidden::{reduce_mask_only, Affine, HiddenSlots};
use flashprove_iop::psc::{self, Channel};
use flashprove_transcript::RoundKind;

use crate::psc_channel::PscChannel;
use crate::ChainWalk;

fn round_message<'a>(
    proof: &'a [u8],
    chain: &ChainWalk,
    at: usize,
    name: &str,
    kind: RoundKind,
    elements: usize,
) -> Result<&'a [u8], String> {
    let r = chain.rounds.get(at).ok_or("TIE: missing round")?;

    if r.round != (at + 1) as u64
        || r.name != name
        || r.kind != kind
        || r.message_bytes != elements * 24
    {
        return Err(format!(
            "TIE: unexpected round {}: {} bytes={}",
            r.round, r.name, r.message_bytes
        ));
    }

    let end = r
        .message_offset
        .checked_add(r.message_bytes)
        .ok_or("TIE: message overflow")?;

    proof
        .get(r.message_offset..end)
        .ok_or_else(|| "TIE: truncated message".into())
}

fn decode(bytes: &[u8]) -> Result<Vec<E>, String> {
    if bytes.len() % 24 != 0 {
        return Err("TIE: invalid scalar length".into());
    }

    bytes
        .chunks_exact(24)
        .map(|b| E::from_le_bytes(b).map_err(|_| "TIE: noncanonical scalar".to_string()))
        .collect()
}

fn draw(chain: &ChainWalk, at: usize, nonzero: bool) -> Result<E, String> {
    let mut d = chain.draw((at + 1) as u64).ok_or("TIE: missing draw")?;

    let result = if nonzero {
        d.extension_nonzero()
    } else {
        d.extension()
    };

    result.map_err(|e| e.to_string())
}

pub fn inspect(proof: &[u8], chain: &ChainWalk) -> Result<(), String> {
    if chain.label != 0x46524d01 {
        return Err("TIE: wrong chain".into());
    }

    let mut slots = HiddenSlots::new(8191);

    // Independent slot metadata for the direct
    // reconstruction, not obtained from PSC output.
    let mut factors = BTreeMap::<u32, E>::new();

    let mut at = 4_usize;
    let mut slot = 0_u32;

    // First tie:
    // Z - a * P_1^2 * G_0 = 0.
    //
    // Its transcript is consumed, but no equation
    // is constructed until a is independently known.
    round_message(proof, chain, at, "PSC epsilon", RoundKind::Epsilon, 1)?;

    round_message(proof, chain, at + 1, "PSC Y", RoundKind::Algebraic, 3)?;

    round_message(proof, chain, at + 2, "PSC values", RoundKind::Empty, 3)?;

    let mut first = PscChannel::new(proof, chain, at)?;

    first.hiding_sum()?;
    first.epsilon()?;
    first.coefficients(3)?;

    let beta0 = first.challenge(true)?;
    let values = first.end_values(3)?;

    // Four hiding coefficients precede the
    // three masked end values: Z, P_1, G_0.
    //
    // Register the slot convention, not a
    // verified equation.
    for j in 0..4 {
        slots.hide(j, E::ZERO, E::ZERO - E::ONE)?;
    }

    for (j, &v) in values.iter().enumerate() {
        let id = 4 + j as u32;

        slots.hide(id, v, beta0)?;
        factors.insert(id, beta0);
    }

    let mut previous = 5_u32;

    slot += 7;
    at = first.next_index();

    println!(
        "LKP_TIE_FIRST_PENDING padding_factor=missing next_round={} next_slot={}",
        at + 1,
        slot
    );

    let mut compared = 0_usize;

    for j in 1..31 {
        let start = Affine::slot(previous);

        let target = slots.public_part(&start)?;

        let first_slot = slot;

        // Independently decode all three rounds.
        let mu = decode(round_message(
            proof,
            chain,
            at,
            "PSC epsilon",
            RoundKind::Epsilon,
            1,
        )?)?[0];

        let q = decode(round_message(
            proof,
            chain,
            at + 1,
            "PSC Y",
            RoundKind::Algebraic,
            3,
        )?)?;

        let end = decode(round_message(
            proof,
            chain,
            at + 2,
            "PSC values",
            RoundKind::Empty,
            2,
        )?)?;

        let eps = draw(chain, at, false)?;
        let gamma = draw(chain, at + 1, true)?;

        // q_0 is determined by evaluation at Y=0.
        let q0 = mu + eps * target;

        let running = ((q[2] * gamma + q[1]) * gamma + q[0]) * gamma + q0;

        let direct_constant = eps * end[0] * end[0] * end[1] - running;

        let previous_factor = *factors.get(&previous).ok_or("TIE: missing old factor")?;

        let mut expected = BTreeMap::new();

        let mut insert = |id, value| {
            if value != E::ZERO {
                expected.insert(id, value);
            }
        };

        insert(previous, eps * previous_factor);
        insert(first_slot, E::ONE);
        insert(first_slot + 1, gamma);
        insert(first_slot + 2, gamma * gamma);
        insert(first_slot + 3, gamma * gamma * gamma);

        // Generic PSC arithmetic.
        let mut channel = PscChannel::new(proof, chain, at)?;

        let reduction = psc::reduce(&mut channel, &[], target, 2, 3, 0, |_, v| {
            Ok(vec![v[0] * v[0] * v[1]])
        })?;

        if reduction.ends != end || reduction.end_mask_factor != Some(gamma) {
            return Err("TIE: end values or factor differ".into());
        }

        let (affine, next) = reduce_mask_only(&mut slots, first_slot, &start, &reduction)?;

        let actual = slots.materialize(&affine)?;

        if actual.constant != direct_constant {
            return Err(format!("TIE: constant mismatch at j={j}"));
        }

        if actual.coefficients != expected {
            return Err(format!("TIE: coefficient mismatch at j={j}"));
        }

        if next != first_slot + 6 {
            return Err("TIE: slot count mismatch".into());
        }

        if channel.next_index() != at + 3 {
            return Err("TIE: round count mismatch".into());
        }

        previous = first_slot + 4;

        factors.insert(previous, gamma);
        factors.insert(previous + 1, gamma);

        println!(
            "LKP_TIE_MATCH j={} rounds={}-{} first_slot={} next_slot={} constant={:?}",
            j,
            at + 1,
            at + 3,
            first_slot,
            next,
            actual.constant,
        );

        slot = next;
        at = channel.next_index();
        compared += 1;
    }

    slots.require_initialized(slot as usize)?;

    if compared != 30 || slot != 187 || at != 97 {
        return Err("TIE: unexpected reference dimensions".into());
    }

    println!("LKP_TIE_RECONSTRUCTED relations=30 slots=187 next_round=98 first_tie_pending=1");

    println!(
        "LKP_TIE_SCOPE=REAL_TRANSCRIPT_NATIVE_DIRECT_ARITHMETIC_COMPARISON_NOT_CPP_DIFFERENTIAL_OR_VERDICT"
    );

    Ok(())
}
