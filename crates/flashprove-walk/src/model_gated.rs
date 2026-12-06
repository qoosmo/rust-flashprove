//! Gated feed-forward product reductions.
//!
//! Upstream:
//! vf_layers_check.inc: hd, hd2
//! vf_subproof_engine.h: readProductLevelRounds()
//! orderRange(): 2,1,0,5,4,3,8,7,6,
//! followed by mu-1 down to 9.
//!
//! Reconstructs six equations, without
//! discharging their commitment bindings.

use flashprove_field::Ext3 as E;

use flashprove_iop::hidden::{reduce_mask_only, Affine};
use flashprove_iop::lookup_tables::eq_table;
use flashprove_iop::lookup_u3::U3Equation as A;
use flashprove_iop::model_access;
use flashprove_iop::model_plan::ModelPlan;
use flashprove_iop::psc::{self, Weight};

use crate::lookup_levels::LookupState;
use crate::model_stack::StackState;
use crate::model_token::TokenState;
use crate::psc_channel::PscChannel;
use crate::ChainWalk;

pub fn range_order(mu: usize) -> Result<Vec<usize>, String> {
    if !(9..=32).contains(&mu) {
        return Err("GATED: invalid range dimension".into());
    }

    let mut order = vec![2, 1, 0, 5, 4, 3, 8, 7, 6];

    order.extend((9..mu).rev());

    if order.len() != mu {
        return Err("GATED: invalid variable order".into());
    }

    Ok(order)
}

fn draw_one(chain: &ChainWalk, at: usize, name: &str) -> Result<E, String> {
    let r = chain.rounds.get(at).ok_or("GATED: missing round")?;

    if r.name != name || r.message_bytes != 0 {
        return Err(format!(
            "GATED: round {} expected {} bytes=0, got {} bytes={}",
            r.round, name, r.name, r.message_bytes
        ));
    }

    let mut d = chain.draw(r.round).ok_or("GATED: missing draw")?;

    d.extension().map_err(|e| e.to_string())
}

#[derive(Debug)]
pub struct ProductLayer {
    pub point: Vec<E>,
    pub left: u32,
    pub right: u32,
    pub tau: E,
    pub row: Affine,
    pub left_binding: A,
    pub right_binding: A,
}

#[derive(Debug)]
pub struct GatedState {
    pub h1: ProductLayer,
    pub h2: ProductLayer,
    pub eta: E,
}

fn endpoint(
    plan: &ModelPlan,
    tensor: &str,
    slot: u32,
    point: &[E],
    routed: bool,
) -> Result<A, String> {
    let mu = if routed { 16 } else { 18 };

    if point.len() != mu {
        return Err("GATED: endpoint dimension".into());
    }

    // hiTab(r, la, ...), where la = 8.
    let hi = eq_table(&point[..mu - 8])?;

    let t = plan.tensor(tensor)?;

    let table = plan.table(if routed { "af@Z_b" } else { "af@Z_a" })?;

    let mut out = A::new(Affine::slot(slot));

    let layers = if routed { 2 } else { 4 };
    let blocks = if routed { 128 } else { 256 };

    if hi.len() != layers * blocks {
        return Err("GATED: endpoint weight geometry".into());
    }

    for i in 0..layers {
        let lam = if routed { 2 * i + 1 } else { i };

        for j in 0..blocks {
            let kh = if routed { 128 + j } else { j };

            let a = model_access::long(table, &t.tensor, lam as u64, kh as u64, plan.s2)?;

            out.add_scaled(&a, hi[i * blocks + j]);
        }
    }

    if out.entries.keys().any(|&i| i >= plan.total) {
        return Err("GATED: U3 address overflow".into());
    }

    Ok(out)
}

fn layer(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    plan: &ModelPlan,
    rho: &[E],
    start: &Affine,
    routed: bool,
) -> Result<ProductLayer, String> {
    let mu = rho.len();

    if mu != if routed { 16 } else { 18 } {
        return Err("GATED: product dimension".into());
    }

    let order = range_order(mu)?;

    // rho is high-bit-first, whereas
    // order identifies numerical bit indices.
    let weights = order
        .iter()
        .map(|&bit| Weight::equality(rho[mu - 1 - bit], 3))
        .collect::<Result<Vec<_>, _>>()?;

    let target = state.slots.public_part(start)?;

    let first = state.next_slot;

    let mut ch = PscChannel::new(proof, chain, state.at)?;

    let reduction = psc::reduce(&mut ch, &weights, target, 2, 2, 0, |_, v| {
        Ok(vec![v[0] * v[1]])
    })?;

    let hp = 2 * mu + 3;

    if reduction.fresh_hp.len() != hp || reduction.ends.len() != 2 || reduction.point.len() != mu {
        return Err("GATED: PSC output geometry".into());
    }

    let left = first + hp as u32;
    let right = left + 1;

    let (row, next) = reduce_mask_only(&mut state.slots, first, start, &reduction)?;

    state.next_slot = next;
    state.at = ch.next_index();

    let tau = draw_one(chain, state.at, "LINE")?;

    state.at += 1;

    // Restore canonical high-bit-first
    // challenge coordinates.
    let mut point = vec![E::ZERO; mu];

    for (j, &bit) in order.iter().enumerate() {
        point[mu - 1 - bit] = reduction.point[j];
    }

    let left_binding = endpoint(plan, "s", left, &point, routed)?;

    let right_binding = endpoint(plan, "u", right, &point, routed)?;

    let expected = if routed { 512 } else { 2048 };

    for form in [&left_binding, &right_binding] {
        if form.entries.len() != expected {
            return Err("GATED: endpoint coefficient count".into());
        }

        let masks = form.materialize_masks(&state.slots)?;

        if masks.coefficients.len() != 1 {
            return Err("GATED: endpoint mask count".into());
        }
    }

    println!(
        "MODEL_GATED_PRODUCT_OK name={} vars={} hp={} left={} right={} next_slot={} next_round={}",
        if routed { "H2" } else { "H1" },
        mu,
        hp,
        left,
        right,
        state.next_slot,
        state.at + 1
    );

    println!(
        "MODEL_GATED_BINDINGS name={} left_terms={} right_terms={} mask_terms_each=1",
        if routed { "H2" } else { "H1" },
        left_binding.entries.len(),
        right_binding.entries.len()
    );

    println!(
        "MODEL_GATED_TABLE_POINT name={} point={:?}",
        if routed { "Z_b" } else { "Z_a" },
        &point[mu - 8..]
    );

    Ok(ProductLayer {
        point,
        left,
        right,
        tau,
        row,
        left_binding,
        right_binding,
    })
}

pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    plan: &ModelPlan,
    key_point: &[E],
    tokens: &TokenState,
    stack: &StackState,
) -> Result<GatedState, String> {
    if state.at != 930 {
        return Err("GATED: G0 transcript boundary".into());
    }

    run_at(proof, chain, state, plan, key_point, tokens, stack)
}

/// Shared gated-product reduction with an
/// absolute transcript cursor.
pub fn run_at(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    plan: &ModelPlan,
    key_point: &[E],
    tokens: &TokenState,
    stack: &StackState,
) -> Result<GatedState, String> {
    if state.next_slot != 1902
        || key_point.len() != 24
        || stack.point.len() != 15
        || tokens.tt.point.len() != 6
    {
        return Err("GATED: initial state mismatch".into());
    }

    let start_at = state.at;
    let start_slot = state.next_slot;
    let start_equations = state.equations.len();

    let mut rho1: Vec<E> = stack.point[..12].iter().rev().copied().collect();

    rho1.extend_from_slice(&key_point[14..20]);

    let h1 = layer(
        proof,
        chain,
        state,
        plan,
        &rho1,
        &Affine::slot(stack.h1),
        false,
    )?;

    let eta = draw_one(chain, state.at, "JOIN")?;

    state.at += 1;

    let mut start2 = Affine::default();

    start2.add_scaled(&Affine::slot(stack.h2[0]), E::ONE - eta);

    start2.add_scaled(&Affine::slot(stack.h2[1]), eta);

    let mut rho2 = vec![eta];

    rho2.extend(stack.point[..9].iter().rev().copied());

    rho2.extend_from_slice(&tokens.tt.point);

    let h2 = layer(proof, chain, state, plan, &rho2, &start2, true)?;

    state.slots.require_initialized(state.next_slot as usize)?;

    if state.next_slot != start_slot + 78
        || state.at != start_at + 43
        || state.equations.len() != start_equations
    {
        return Err(format!(
            "GATED: final cursor slot={} round={}",
            state.next_slot,
            state.at + 1
        ));
    }

    println!(
        "MODEL_GATED_STATE_OK products=2 endpoint_bindings=4 equations=6 next_slot={} next_round={}",
        state.next_slot,
        state.at+1
    );

    println!(
        "FF_GATED_REDUCTION start_round={} next_round={} first_slot={} next_slot={} equations={} products=2 bindings=4",
        start_at + 1,
        state.at + 1,
        start_slot,
        state.next_slot,
        state.equations.len(),
    );

    Ok(GatedState { h1, h2, eta })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_range_order_18() {
        assert_eq!(
            range_order(18).unwrap(),
            vec![2, 1, 0, 5, 4, 3, 8, 7, 6, 17, 16, 15, 14, 13, 12, 11, 10, 9]
        );
    }

    #[test]
    fn exact_range_order_16() {
        assert_eq!(
            range_order(16).unwrap(),
            vec![2, 1, 0, 5, 4, 3, 8, 7, 6, 15, 14, 13, 12, 11, 10, 9]
        );
    }

    #[test]
    fn range_order_is_permutation() {
        for mu in 9..=32 {
            let mut p = range_order(mu).unwrap();

            p.sort_unstable();

            assert_eq!(p, (0..mu).collect::<Vec<_>>());
        }
    }

    #[test]
    fn invalid_range_rejected() {
        assert!(range_order(8).is_err());
        assert!(range_order(33).is_err());
    }
}
