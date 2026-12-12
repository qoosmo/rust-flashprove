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
) -> Result<(
    flashprove_iop::req_equation::ReqEquation,
    crate::model_weight_pending::PendingWeight,
), String> {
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

    // Cross-check the generalized root-tie kernel
    // against the established G0 implementation.
    let generic = reconstruct_g0_root_ties(proof, chain, 4, 8191, 32, padding)?;

    if generic.next_slot != slot
        || generic.next_index != at
        || generic.key_root != 4
        || generic.plane_roots != plane_roots
        || generic.equations.len() != equations.len()
    {
        return Err("ROOT TIES: G0 inventory regression".into());
    }

    for (j, (old, new)) in equations.iter().zip(&generic.equations).enumerate() {
        let a = slots.materialize(old)?;
        let b = generic.slots.materialize(new)?;

        if a.constant != b.constant || a.coefficients != b.coefficients {
            return Err(format!("ROOT TIES: G0 coefficient mismatch at {j}"));
        }
    }

    for bad_roots in [0, 1, 2, 3, 16, 31, 33, 64] {
        if reconstruct_g0_root_ties(proof, chain, 4, 8191, bad_roots, padding).is_ok() {
            return Err("ROOT TIES: invalid geometry accepted".into());
        }
    }

    if reconstruct_g0_root_ties(proof, chain, 4, 186, 32, padding).is_ok() {
        return Err("ROOT TIES: insufficient capacity accepted".into());
    }

    if reconstruct_g0_root_ties(proof, chain, chain.rounds.len(), 8191, 32, padding).is_ok() {
        return Err("ROOT TIES: truncated transcript accepted".into());
    }

    println!("GENERIC_ROOT_TIES_G0_EXACT=31/31");
    println!("GENERIC_ROOT_TIES_ROOTS=32");
    println!("GENERIC_ROOT_TIES_SLOTS=187");
    println!("GENERIC_ROOT_TIES_NEGATIVES=PASS");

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

/// Entry state for a feed-forward lookup segment.
///
/// Transcript indices are absolute.
/// Hidden-slot indices are local to the segment.
pub struct FeedForwardLookup {
    pub group: usize,
    pub theta: E,
    pub alpha: E,
    pub padding: E,
    pub forest: flashprove_iop::lookup_forest::Forest,
    pub placed: Vec<crate::lookup_public::PlacedCall>,
    pub state: crate::lookup_levels::LookupState,
}

/// Reconstruct the public lookup forest and its
/// masked root relations.
///
/// No reference coefficients or notes are imported.
pub fn begin_feed_forward(
    proof: &[u8],
    chain: &ChainWalk,
    policy: &[u8],
    group: usize,
    first_round: usize,
    capacity: usize,
) -> Result<FeedForwardLookup, String> {
    if chain.label != 0x46524d01 {
        return Err("FF LOOKUP: wrong chain".into());
    }

    let layers = crate::native_model_smallness::policy_number(policy, "L")?;
    let group_bits = crate::native_model_smallness::policy_number(policy, "ll")?;
    let layers_per_group = 1usize.checked_shl(group_bits as u32).ok_or("FF LOOKUP: invalid layer group size")?;
    if group % 2 != 0 || group / 2 >= layers / layers_per_group {
        return Err("FF LOOKUP: unsupported group".into());
    }

    let at = first_round
        .checked_sub(1)
        .ok_or("FF LOOKUP: invalid round")?;

    if capacity == 0 {
        return Err("FF LOOKUP: empty mask capacity".into());
    }

    round_message(proof, chain, at, "LKP shift", RoundKind::Algebraic, 0)?;

    round_message(proof, chain, at + 1, "LKP", RoundKind::Algebraic, 0)?;

    let theta = draw(chain, at, false)?;
    let alpha = draw(chain, at + 1, false)?;

    let (forest, placed) = crate::lookup_public::reconstruct_placed(policy)?;

    let padding = forest.padding_factor(theta, alpha)?;

    // The full plane-root inventory is determined
    // by the padded forest's tree dimension.
    let roots = 2_usize
        .checked_shl(forest.rk)
        .ok_or("FF LOOKUP: root inventory overflow")?;

    let ties = reconstruct_root_ties(proof, chain, at + 2, capacity, roots, padding)?;

    let expected_relations = roots - 1;

    let expected_slots = 6 * expected_relations + 1;

    let expected_index = at + 2 + 3 * expected_relations;

    if ties.equations.len() != expected_relations
        || ties.plane_roots.len() != roots
        || ties.next_slot as usize != expected_slots
        || ties.next_index != expected_index
    {
        return Err("FF LOOKUP: root accounting".into());
    }

    ties.slots.require_initialized(expected_slots)?;

    println!(
        "FF_LOOKUP_ENTRY group={} first_round={} capacity={} roots={}",
        group, first_round, capacity, roots,
    );

    println!(
        "FF_LOOKUP_GEOMETRY group={} dt={} nt={} rk={} v={} d={}",
        group,
        forest.dt,
        forest.nt,
        forest.rk,
        forest.key_variables(),
        forest.table_variables(),
    );

    println!(
        "FF_LOOKUP_CHALLENGES group={} theta={:?} alpha={:?} padding={:?}",
        group, theta, alpha, padding,
    );

    println!(
        "FF_ROOT_TIES group={} relations={} slots={} next_round={}",
        group,
        ties.equations.len(),
        ties.next_slot,
        ties.next_index + 1,
    );

    let state = crate::lookup_levels::LookupState {
        slots: ties.slots,
        equations: ties.equations,
        next_slot: ties.next_slot,
        at: ties.next_index,
        key_root: ties.key_root,
        plane_roots: ties.plane_roots,
    };

    Ok(FeedForwardLookup {
        group,
        theta,
        alpha,
        padding,
        forest,
        placed,
        state,
    })
}

/// Reconstructed root ties of one lookup forest.
///
/// The public padding factor and the number of roots
/// must be derived from the caller's public geometry.
///
/// No relation here is independently discharged.
pub struct RootTies {
    pub slots: HiddenSlots,
    pub equations: Vec<Affine>,
    pub key_root: u32,
    pub plane_roots: Vec<u32>,
    pub next_slot: u32,
    pub next_index: usize,
}

/// Strict G0 root-inventory boundary for the supported
/// H821 inference profile.
///
/// The generic reconstruction kernel intentionally supports
/// partial and non-power-of-two inventories, including WF.
/// G0 must instead consume its complete plane-root inventory.
fn reconstruct_g0_root_ties(
    proof: &[u8],
    chain: &ChainWalk,
    at: usize,
    capacity: usize,
    roots: usize,
    padding: E,
) -> Result<RootTies, String> {
    if roots != 32 {
        return Err(
            "G0 ROOT TIES: invalid root inventory".into()
        );
    }

    let result = reconstruct_root_ties(
        proof, chain, at, capacity, roots, padding
    )?;

    if result.plane_roots.len() != 32
        || result.equations.len() != 31
        || result.next_slot != 187
        || Some(result.next_index) != at.checked_add(93)
    {
        return Err(
            "G0 ROOT TIES: incomplete reconstruction".into()
        );
    }

    Ok(result)
}

pub fn reconstruct_root_ties(
    proof: &[u8],
    chain: &ChainWalk,
    at: usize,
    capacity: usize,
    roots: usize,
    padding: E,
) -> Result<RootTies, String> {
    if roots < 2 {
        return Err("ROOT TIES: invalid root inventory".into());
    }

    let expected_slots = roots
        .checked_sub(1)
        .and_then(|n| n.checked_mul(6))
        .and_then(|n| n.checked_add(1))
        .ok_or("ROOT TIES: slot count overflow")?;

    if expected_slots > capacity || expected_slots > u32::MAX as usize {
        return Err("ROOT TIES: insufficient mask capacity".into());
    }

    let relations = roots - 1;

    let expected_end = relations
        .checked_mul(3)
        .and_then(|n| n.checked_add(at))
        .ok_or("ROOT TIES: transcript overflow")?;

    if expected_end > chain.rounds.len() {
        return Err("ROOT TIES: truncated transcript".into());
    }

    let mut slots = HiddenSlots::new(capacity);
    let mut equations = Vec::with_capacity(relations);
    let mut plane_roots = Vec::with_capacity(roots);

    let mut factors = BTreeMap::<u32, E>::new();

    let mut cursor = at;
    let mut first_slot = 0_u32;

    let mut previous = None;

    for j in 0..relations {
        let start = match previous {
            Some(id) => Affine::slot(id),
            None => Affine::constant(E::ZERO),
        };

        let shown = if j == 0 { 3 } else { 2 };

        let target = slots.public_part(&start)?;

        let mu = decode(round_message(
            proof,
            chain,
            cursor,
            "PSC epsilon",
            RoundKind::Epsilon,
            1,
        )?)?[0];

        let q = decode(round_message(
            proof,
            chain,
            cursor + 1,
            "PSC Y",
            RoundKind::Algebraic,
            3,
        )?)?;

        let ends = decode(round_message(
            proof,
            chain,
            cursor + 2,
            "PSC values",
            RoundKind::Empty,
            shown,
        )?)?;

        let eps = draw(chain, cursor, false)?;
        let beta = draw(chain, cursor + 1, true)?;

        if beta == E::ZERO {
            return Err("ROOT TIES: zero beta".into());
        }

        // Independent evaluation of the Y polynomial.
        let q0 = mu + eps * target;

        let running = ((q[2] * beta + q[1]) * beta + q[0]) * beta + q0;

        let endpoint = |v: &[E]| -> E {
            if j == 0 {
                v[0] - padding * v[1] * v[1] * v[2]
            } else {
                v[0] * v[0] * v[1]
            }
        };

        let expected_constant = eps * endpoint(&ends) - running;

        let mut channel = PscChannel::new(proof, chain, cursor)?;

        let reduction = psc::reduce(&mut channel, &[], target, shown, 3, 0, |_, values| {
            Ok(vec![endpoint(values)])
        })?;

        if reduction.ends != ends
            || reduction.end_mask_factor != Some(beta)
            || reduction.fresh_hp.len() != 4
        {
            return Err("ROOT TIES: PSC output mismatch".into());
        }

        let (row, next) = reduce_mask_only(&mut slots, first_slot, &start, &reduction)?;

        let actual = slots.materialize(&row)?;

        let mut expected = BTreeMap::new();

        if let Some(id) = previous {
            let factor = factors
                .get(&id)
                .ok_or("ROOT TIES: missing previous factor")?;

            let c = eps * *factor;

            if c != E::ZERO {
                expected.insert(id, c);
            }
        }

        let mut power = E::ONE;

        for i in 0..4 {
            expected.insert(first_slot + i, power);
            power *= beta;
        }

        if actual.constant != expected_constant || actual.coefficients != expected {
            return Err(format!("ROOT TIES: independent arithmetic mismatch at {j}"));
        }

        let end_first = first_slot + 4;

        let (new_previous, plane_root) = if j == 0 {
            (end_first + 1, end_first + 2)
        } else {
            (end_first, end_first + 1)
        };

        factors.insert(new_previous, beta);
        factors.insert(plane_root, beta);

        previous = Some(new_previous);

        plane_roots.push(plane_root);

        equations.push(row);

        if next != first_slot + 4 + shown as u32 || channel.next_index() != cursor + 3 {
            return Err("ROOT TIES: local accounting mismatch".into());
        }

        first_slot = next;
        cursor = channel.next_index();
    }

    plane_roots.push(previous.ok_or("ROOT TIES: missing final root")?);

    if plane_roots.len() != roots
        || equations.len() != relations
        || first_slot as usize != expected_slots
        || cursor != expected_end
    {
        return Err("ROOT TIES: final accounting mismatch".into());
    }

    slots.require_initialized(expected_slots)?;

    Ok(RootTies {
        slots,
        equations,
        key_root: 4,
        plane_roots,
        next_slot: first_slot,
        next_index: cursor,
    })
}

/// Split the product-root claim of a WF lookup into
/// its independent key-part claims.
///
/// All generated equations remain outstanding until
/// authenticated against the committed mask oracle.
pub(crate) fn wf_split_products(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut crate::lookup_levels::LookupState,
    parts: usize,
) -> Result<Vec<Affine>, String> {
    if parts < 2 {
        return Err("WF SPLIT: invalid part count".into());
    }

    let mut root=Affine::slot(state.key_root);
    let mut out=Vec::with_capacity(parts);

    for _ in 0..parts-1 {
        let start=state.at;
        let first=state.next_slot;

        let target=state.slots.public_part(&root)?;

        let mut channel=PscChannel::new(
            proof,chain,start
        )?;

        let reduction=psc::reduce(
            &mut channel,
            &[],
            target,
            2,
            2,
            0,
            |_,v| Ok(vec![v[0]*v[1]])
        )?;

        if reduction.ends.len()!=2
            || reduction.fresh_hp.len()!=3
            || reduction.end_mask_factor.is_none()
            || channel.next_index()!=start+3
        {
            return Err("WF SPLIT: wrong PSC shape".into());
        }

        let (row,next)=reduce_mask_only(
            &mut state.slots,
            first,
            &root,
            &reduction,
        )?;

        if next!=first+5 {
            return Err("WF SPLIT: wrong mask accounting".into());
        }

        state.equations.push(row);

        out.push(Affine::slot(first+3));

        root=Affine::slot(first+4);

        state.next_slot=next;
        state.at=channel.next_index();
    }

    out.push(root);

    state.slots.require_initialized(
        state.next_slot as usize
    )?;

    Ok(out)
}
