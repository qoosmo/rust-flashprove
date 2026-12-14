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

/// Geometry shared by the stack reduction and its panel reconstruction.
/// The current H821 routed profiles have four layers per group; the two
/// virtual H2 slots remain explicit until the other group topologies are ported.
#[derive(Debug, Clone, Copy)]
pub struct StackGeometry {
    pub bits: usize,
    pub d: usize,
    pub dq: usize,
    pub f: usize,
    pub fe: usize,
    pub ne: usize,
    pub layers: usize,
    pub cells: usize,
}
impl StackGeometry {
    pub(crate) fn small() -> Self {
        Self {
            bits: STACK_BITS,
            d: 512,
            dq: 512,
            f: 1024,
            fe: 512,
            ne: 4,
            layers: 8,
            cells: 27674,
        }
    }
    pub fn from_policy(policy: &[u8], group: usize) -> Result<Self, String> {
        use crate::native_model_callbacks::CallbackConfiguration;
        use crate::native_model_own::{layer_inner_inventory, layer_spec_from_policy};
        let cfg = CallbackConfiguration::from_policy(policy)?;
        let spec = layer_spec_from_policy(policy, group, cfg.ledger)?;
        if spec.ll != 2
            || !spec.routed
            || !spec.with_terms
            || spec.never_sent != 3
            || spec.weight_claims != 32
        {
            return Err("STACK: unsupported routed group geometry".into());
        }
        let text = std::str::from_utf8(policy).map_err(|e| e.to_string())?;
        let mut numbers = std::collections::BTreeMap::new();
        for line in text.lines() {
            let words: Vec<_> = line
                .split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect();
            if words.len() == 2 {
                if let Ok(v) = words[1].parse::<usize>() {
                    if numbers.insert(words[0], v).is_some() {
                        return Err("STACK: duplicate policy number".into());
                    }
                }
            }
        }
        let n = |k: &str| {
            numbers
                .get(k)
                .copied()
                .ok_or_else(|| format!("STACK: missing {k}"))
        };
        let d = n("d")?;
        let f = n("f")?;
        let fe = n("fe")?;
        let ne = n("NE")?;
        let dq = n("H")?
            .checked_mul(n("dh")?)
            .ok_or("STACK: query width overflow")?;
        let layers = n("L")?;
        if [d, dq, f, fe, ne].iter().any(|&v| v == 0 || v > 1 << 20)
            || fe > f
            || group >= layers / 4
            || layers % 4 != 0
        {
            return Err("STACK: invalid policy dimensions".into());
        }
        let cells = usize::try_from(layer_inner_inventory(
            4, 2, d as u64, dq as u64, f as u64, fe as u64, ne as u64,
        )?)
        .map_err(|_| "STACK: cells overflow")?;
        let bits = spec.lams as usize;
        if bits == 0
            || bits > 32
            || cells
                .checked_next_power_of_two()
                .ok_or("STACK: domain overflow")?
                .trailing_zeros() as usize
                != bits
        {
            return Err("STACK: invalid sumcheck domain".into());
        }
        Ok(Self {
            bits,
            d,
            dq,
            f,
            fe,
            ne,
            layers,
            cells,
        })
    }
}

#[derive(Debug)]
pub struct StackState {
    pub geometry: StackGeometry,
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
    run_with_geometry(proof, chain, state, jf, kt, StackGeometry::small())
}

/// Dynamic entry used by the first layer audit. The cursor is established by
/// the preceding checked token reduction; no fixture round number is an input.
pub fn run_policy(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    jf: &U3Equation,
    kt: &Affine,
    policy: &[u8],
    group: usize,
) -> Result<StackState, String> {
    run_with_geometry(
        proof,
        chain,
        state,
        jf,
        kt,
        StackGeometry::from_policy(policy, group)?,
    )
}

fn run_with_geometry(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    jf: &U3Equation,
    kt: &Affine,
    geometry: StackGeometry,
) -> Result<StackState, String> {
    let bits = geometry.bits;
    let hp = 2 * bits + 3;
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

    let weights = (0..bits)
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

    if reduction.point.len() != bits
        || reduction.fresh_hp.len() != hp
        || reduction.ends.len() != END_VALUES
    {
        return Err("STACK: unexpected PSC geometry".into());
    }

    let first_end = first.checked_add(hp as u32).ok_or("STACK: slot overflow")?;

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

    if next != weight_first + WEIGHT_CLAIMS as u32 {
        return Err("STACK: slot accounting mismatch".into());
    }

    state.next_slot = next;
    state.at = ch.next_index();

    if state.at != start_at + bits + 4
        || state.next_slot != start_slot + (hp + END_VALUES) as u32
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
        bits,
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
    if std::env::var_os("FP_MIG01_STACK_TRACE").is_some() {
        trace_value("target", 0, target);
        trace_value("epsilon", 0, epsilon);
        trace_value("batching", 0, batching);
        trace_value("running", 0, reduction.row_target);
        for (j, &v) in reduction.point.iter().rev().enumerate() {
            trace_value("point", j as u64, v);
        }
        for (j, &v) in reduction.ends.iter().enumerate() {
            trace_value("end", j as u64, v);
        }
    }
    Ok(StackState {
        geometry,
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

/// Diagnostic outputs are canonical field limbs, not proof inputs.
pub(crate) fn trace_value(label: &str, index: u64, v: E) {
    let bytes = v.to_le_bytes();
    let word = |j: usize| u64::from_le_bytes(bytes[8 * j..8 * j + 8].try_into().unwrap());
    println!(
        "STACK_ORACLE {label} {index} {} {} {}",
        word(0),
        word(1),
        word(2)
    );
}
pub(crate) fn trace_form(label: &str, form: &U3Equation) {
    trace_value(&format!("{label}_constant"), 0, form.hidden.constant);
    for (&i, &v) in &form.entries {
        if v != E::ZERO {
            trace_value(&format!("{label}_array"), i, v);
        }
    }
    for (&i, &v) in &form.hidden.slots {
        if v != E::ZERO {
            trace_value(&format!("{label}_slot"), u64::from(i), v);
        }
    }
}
