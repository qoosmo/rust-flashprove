//! Real request lookup tie reconstruction.
//! Upstream: vf_lookup_argument.h, forestTie().
//! Public padding reconstructed from the H821 fixture policy.
//! The remaining 30 relations are reconstructed using
//! both the generic PSC kernel and direct arithmetic.
//! This diagnostic is not a proof verdict.

use std::collections::BTreeMap;

use flashprove_field::Ext3 as E;
use flashprove_iop::hidden::{reduce_mask_only, Affine, HiddenSlots};
use flashprove_iop::psc;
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

pub fn inspect(
    proof: &[u8],
    chain: &ChainWalk,
    policy: &[u8],
    kl: &[u8],
    request: &[u8],
    statement: &[u8],
) -> Result<flashprove_iop::req_equation::ReqEquation, String> {
    if chain.label != 0x46524d01 {
        return Err("TIE: wrong chain".into());
    }

    // Reconstruct public configuration and real challenges.
    round_message(proof, chain, 2, "LKP shift", RoundKind::Algebraic, 0)?;

    round_message(proof, chain, 3, "LKP", RoundKind::Algebraic, 0)?;

    let theta = draw(chain, 2, false)?;
    let alpha = draw(chain, 3, false)?;

    let padding = crate::lookup_public::factor(policy, theta, alpha)?;

    let mut slots = HiddenSlots::new(8191);
    let mut factors = BTreeMap::<u32, E>::new();

    let mut equations = Vec::with_capacity(75);
    let mut plane_roots = Vec::with_capacity(32);

    let mut at = 4_usize;
    let mut slot = 0_u32;

    // First tie: Z - a * P_1^2 * G_0 = 0.
    let start = Affine::constant(E::ZERO);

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
        3,
    )?)?;

    let eps = draw(chain, at, false)?;
    let gamma = draw(chain, at + 1, true)?;

    let running = ((q[2] * gamma + q[1]) * gamma + q[0]) * gamma + mu;

    let direct_constant = eps * (end[0] - padding * end[1] * end[1] * end[2]) - running;

    let mut first = PscChannel::new(proof, chain, at)?;

    let reduction = psc::reduce(&mut first, &[], E::ZERO, 3, 3, 0, |_, v| {
        Ok(vec![v[0] - padding * v[1] * v[1] * v[2]])
    })?;

    let (row, next) = reduce_mask_only(&mut slots, slot, &start, &reduction)?;

    let actual = slots.materialize(&row)?;

    equations.push(row);
    plane_roots.push(6_u32);

    let expected: BTreeMap<u32, E> = [
        (0, E::ONE),
        (1, gamma),
        (2, gamma * gamma),
        (3, gamma * gamma * gamma),
    ]
    .into_iter()
    .filter(|(_, v)| *v != E::ZERO)
    .collect();

    if actual.constant != direct_constant
        || actual.coefficients != expected
        || reduction.ends != end
        || reduction.end_mask_factor != Some(gamma)
        || next != 7
        || first.next_index() != 7
    {
        return Err("TIE: first relation mismatch".into());
    }

    println!(
        "LKP_TIE_MATCH j=0 rounds=5-7 first_slot=0 next_slot=7 constant={:?}",
        actual.constant
    );

    for id in 4..7 {
        factors.insert(id, gamma);
    }

    let mut previous = 5_u32;

    slot = next;
    at = first.next_index();

    let mut compared = 1_usize;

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
        equations.push(affine);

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
        plane_roots.push(previous + 1);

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
    plane_roots.push(previous);

    if compared != 31 || slot != 187 || at != 97 {
        return Err("TIE: unexpected reference dimensions".into());
    }

    println!("LKP_TIE_RECONSTRUCTED relations=31 slots=187 next_round=98 first_tie_pending=0");

    println!(
        "LKP_TIE_SCOPE=REAL_TRANSCRIPT_NATIVE_DIRECT_ARITHMETIC_COMPARISON_NOT_CPP_DIFFERENTIAL_OR_VERDICT"
    );

    crate::lookup_levels::run(
        proof,
        chain,
        crate::lookup_levels::LookupState {
            slots,
            equations,
            next_slot: slot,
            at,
            key_root: 4,
            plane_roots,
        },
        policy,
        kl,
        request,
        statement,
    )
}
