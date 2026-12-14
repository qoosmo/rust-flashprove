//! Norm-product and token PSCs of the first layer group.
//!
//! Upstream:
//! vf_layers_check.inc, steps 2--9
//! vf_sumcheck_token.h
//! vf_sumcheck_psc.h
//! vf_subproof_engine.h
//!
//! Reconstructs equations; does not discharge them.

use flashprove_field::{Ext3 as E, Fp};

use flashprove_iop::hidden::{reduce_mask_only, Affine};
use flashprove_iop::lookup_tables::eq_table;
use flashprove_iop::psc::{self, Weight};
use flashprove_iop::psc_weights::inverse;

use crate::lookup_levels::LookupState;
use crate::native_model_callbacks::CallbackConfiguration;
use crate::native_model_own::{layer_spec_from_policy, LayerSpec};
use crate::psc_channel::PscChannel;
use crate::ChainWalk;

fn e(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

pub(crate) fn powers(x: E, n: usize) -> Vec<E> {
    let mut out = Vec::with_capacity(n);
    let mut p = E::ONE;

    for _ in 0..n {
        out.push(p);
        p *= x;
    }

    out
}

pub(crate) fn point(
    chain: &ChainWalk,
    at: usize,
    name: &str,
    n: usize,
    prefix_bytes: usize,
) -> Result<Vec<E>, String> {
    let r = chain.rounds.get(at).ok_or("TOKEN: missing round")?;

    if r.name != name || r.message_bytes != prefix_bytes {
        return Err(format!(
            "TOKEN: round {} expected {} bytes={}, got {} bytes={}",
            r.round, name, prefix_bytes, r.name, r.message_bytes
        ));
    }

    let mut draw = chain.draw(r.round).ok_or("TOKEN: missing draw")?;

    (0..n)
        .map(|_| draw.extension().map_err(|e| e.to_string()))
        .collect()
}

pub(crate) fn prefix(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    count: usize,
    trailing: usize,
) -> Result<u32, String> {
    let r = chain.rounds.get(state.at).ok_or("TOKEN: missing prefix")?;

    let bytes = count.checked_mul(24).ok_or("TOKEN: prefix overflow")?;

    if r.message_bytes != bytes + trailing {
        return Err(format!(
            "TOKEN: prefix round {} expected {} bytes, got {}",
            r.round,
            bytes + trailing,
            r.message_bytes
        ));
    }

    let first = state.next_slot;

    let end = r
        .message_offset
        .checked_add(bytes)
        .ok_or("TOKEN: message overflow")?;

    let msg = proof
        .get(r.message_offset..end)
        .ok_or("TOKEN: prefix bounds")?;

    for (j, b) in msg.chunks_exact(24).enumerate() {
        let v = E::from_le_bytes(b).map_err(|_| "TOKEN: invalid scalar")?;

        state.slots.hide(first + j as u32, v, E::ONE)?;
    }

    state.next_slot += count as u32;

    println!(
        "MODEL_PREFIX round={} first={} count={} next_slot={}",
        r.round, first, count, state.next_slot
    );

    Ok(first)
}

#[derive(Debug)]
pub struct NormProduct {
    pub point: Vec<E>,
    pub left: u32,
    pub right: u32,
    pub gamma: E,
    pub convolution_first: u32,
    pub products_first: u32,
    pub product_weights: Vec<E>,
}

#[derive(Debug)]
pub struct TokenClaim {
    pub claim_slot: u32,
    pub end_first: u32,
    pub point: Vec<E>,
    pub ends: Vec<E>,
    pub epsilon: E,
    pub row: Affine,
}

#[derive(Debug)]
pub struct TokenState {
    pub pv: Vec<E>,
    pub ze: Vec<E>,
    pub tkh: Vec<E>,
    pub norm: NormProduct,
    pub tv: TokenClaim,
    pub tt: TokenClaim,
    pub kt: Affine,
}

fn norm_product(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    pv: &[E],
    spec: &LayerSpec,
) -> Result<NormProduct, String> {
    // claimsIn(W) followed by the
    // convolution batching challenge.
    let convolutions = (spec.ns * spec.ni) as usize;
    let products = (spec.np * spec.ni) as usize;
    let first = prefix(proof, chain, state, convolutions, 0)?;
    let gamma = point(chain, state.at, "BAT-sigma", 1, convolutions * 24)?[0];

    state.at += 1;

    let gp = powers(gamma, spec.ns as usize);

    let rhoi = point(chain, state.at, "JOIN", spec.lni as usize, 0)?;

    state.at += 1;

    let ei = eq_table(&rhoi)?;

    let half = inverse(e(2)).ok_or("TOKEN: inverse of two")?;

    let scale = inverse(e(1_u64 << spec.lpd)).ok_or("TOKEN: inverse of feature width")?;

    let mut start = Affine::default();

    for (i, &w) in ei.iter().enumerate() {
        for (s, &g) in gp.iter().enumerate() {
            start.add_scaled(
                &Affine::slot(first + (gp.len() * i + s) as u32),
                scale * w * g,
            );
        }
    }

    let mut rho = rhoi;
    rho.extend(std::iter::repeat_n(half, spec.lpd as usize));
    rho.extend_from_slice(pv);
    let variables = rho.len();
    let fresh = 2 * variables + 3;

    let weights = rho
        .iter()
        .map(|&z| Weight::equality(z, 3))
        .collect::<Result<Vec<_>, _>>()?;

    let target = state.slots.public_part(&start)?;

    let mut ch = PscChannel::new(proof, chain, state.at)?;

    let reduction = psc::reduce(&mut ch, &weights, target, 2, 2, 0, |_, v| {
        Ok(vec![v[0] * v[1]])
    })?;

    if reduction.fresh_hp.len() != fresh
        || reduction.ends.len() != 2
        || reduction.point.len() != variables
    {
        return Err("TOKEN: norm PSC geometry".into());
    }

    let left = state.next_slot + fresh as u32;
    let right = left + 1;

    let (row, next) = reduce_mask_only(&mut state.slots, state.next_slot, &start, &reduction)?;

    state.equations.push(row);

    state.next_slot = next;
    state.at = ch.next_index();

    // The upstream product layer always draws
    // LINE, even when handDown() is not used.
    let _tau = point(chain, state.at, "LINE", 1, 0)?[0];

    state.at += 1;

    println!(
        "MODEL_NORM_PRODUCT_OK vars={variables} left={} right={} next_slot={} next_round={}",
        left,
        right,
        state.next_slot,
        state.at + 1
    );

    // Hidden norm products, followed by
    // their batching challenge.
    let products_first = prefix(proof, chain, state, products, 0)?;

    let omega = point(chain, state.at, "BAT-sigma", 1, products * 24)?[0];

    state.at += 1;

    Ok(NormProduct {
        point: reduction.point,
        left,
        right,
        gamma,
        convolution_first: first,
        products_first,
        product_weights: powers(omega, products),
    })
}

fn token(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    p: &[E],
    shown: usize,
    degree: usize,
    product_weights: &[E],
) -> Result<TokenClaim, String> {
    let claim_slot = prefix(proof, chain, state, 1, 24)?;

    let start = Affine::slot(claim_slot);

    let target = state.slots.public_part(&start)?;

    let weights = p
        .iter()
        .map(|&z| Weight::equality(z, 3))
        .collect::<Result<Vec<_>, _>>()?;

    let mut ch = PscChannel::new(proof, chain, state.at)?;

    // Capture eps from its actual transcript
    // round, without modifying channel state.
    let rr = chain.rounds.get(state.at).ok_or("TOKEN: epsilon round")?;

    let mut draw = chain.draw(rr.round).ok_or("TOKEN: epsilon draw")?;

    let epsilon = draw.extension().map_err(|e| e.to_string())?;

    let reduction = psc::reduce(&mut ch, &weights, target, shown, degree, 0, |_, v| {
        if !product_weights.is_empty() {
            if v.len() % 4 != 0 || product_weights.len() != (v.len() / 4) * 7 {
                return Err("TOKEN: norm weight count");
            }

            let mut out = E::ZERO;

            for (i, values) in v.chunks_exact(4).enumerate() {
                let [a, b, lo, hi] = [values[0], values[1], values[2], values[3]];

                let products = [a * a, a * b, b * b, lo * a, lo * b, hi * a, hi * b];

                for j in 0..7 {
                    out += products[j] * product_weights[7 * i + j];
                }
            }

            Ok(vec![out])
        } else {
            // TSC(zt): the retained summand KT is solved for later.
            Ok(vec![E::ZERO])
        }
    })?;

    let expected_hp = 1 + 2 * p.len() + degree;

    if reduction.point.len() != p.len()
        || reduction.fresh_hp.len() != expected_hp
        || reduction.ends.len() != shown
    {
        return Err("TOKEN: PSC output geometry".into());
    }

    let end_first = state.next_slot + expected_hp as u32;

    let (row, next) = reduce_mask_only(&mut state.slots, state.next_slot, &start, &reduction)?;

    state.next_slot = next;
    state.at = ch.next_index();

    println!(
        "MODEL_TOKEN_PSC_OK shown={} degree={} claim_slot={} end_first={} next_slot={} next_round={}",
        shown,degree,
        claim_slot,end_first,
        state.next_slot,state.at+1
    );

    Ok(TokenClaim {
        claim_slot,
        end_first,
        point: reduction.point,
        ends: reduction.ends,
        epsilon,
        row,
    })
}

/// Reconstruct the norm and token reductions using the same layer geometry as the planner.
pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    key_point: &[E],
    key_tree_bits: usize,
    policy: &[u8],
    model_group: usize,
) -> Result<TokenState, String> {
    let cfg = CallbackConfiguration::from_policy(policy)?;
    let spec = layer_spec_from_policy(policy, model_group, cfg.ledger)?;
    if spec.no != 4 || spec.np != 7 || spec.lni == 0 || !spec.with_terms {
        return Err("TOKEN: unsupported norm ledger".into());
    }
    let lt = spec.lt as usize;
    let key_start = key_tree_bits
        .checked_sub(lt)
        .ok_or("TOKEN: key tree width")?;
    let zt = key_point
        .get(key_start..key_tree_bits)
        .ok_or("TOKEN: key point width")?;
    let has_embedding = spec.first_group;

    let start_at = state.at;
    let start_slot = state.next_slot;
    let start_equations = state.equations.len();

    state.slots.require_initialized(start_slot as usize)?;

    let pv = point(chain, state.at, "ZERO", lt, 0)?;

    state.at += 1;

    // Upstream vf_layers_check.inc:58-66:
    // Only the initial layer group proves embedding.
    let (ze, tkh) = if has_embedding {
        let ze = point(chain, state.at, "ZERO", (spec.ls + spec.lt) as usize, 0)?;
        state.at += 1;

        let tkh = point(chain, state.at, "ZERO", (spec.lpd - spec.ls) as usize, 0)?;
        state.at += 1;

        (ze, tkh)
    } else {
        (Vec::new(), Vec::new())
    };

    let expected_prefix = if has_embedding { 3 } else { 1 };

    if state.at != start_at + expected_prefix {
        return Err("TOKEN: challenge prefix accounting".into());
    }

    println!(
        "FF_TOKEN_PREFIX model_group={} embedding={} pv_bits={} ze_bits={} tkh_bits={} next_round={}",
        model_group,
        has_embedding,
        pv.len(),
        ze.len(),
        tkh.len(),
        state.at + 1,
    );

    let norm = norm_product(proof, chain, state, &pv, &spec)?;

    let norm_values = (spec.no * spec.ni) as usize;
    let tv = token(
        proof,
        chain,
        state,
        &pv,
        norm_values,
        2,
        &norm.product_weights,
    )?;

    state.equations.push(tv.row.clone());

    let term_values = spec.shown_by_terms as usize;
    let tt = token(proof, chain, state, zt, term_values, 1, &[])?;

    // Upstream:
    // KT = pscRow(F, p, 0) * (-1/eps).
    let inv = inverse(tt.epsilon).ok_or("TOKEN: zero second epsilon")?;

    let mut kt = Affine::default();

    kt.add_scaled(&tt.row, E::ZERO - inv);

    state.slots.require_initialized(state.next_slot as usize)?;

    println!(
        "MODEL_TOKEN_STATE_OK norms={} convolution={} products={} first_ends={norm_values} second_ends={term_values} next_slot={} next_round={}",
        spec.ni, spec.ns * spec.ni, spec.np * spec.ni, state.next_slot, state.at + 1
    );

    println!("MODEL_KT_FORM={kt:?}");

    if state.at <= start_at
        || state.next_slot <= start_slot
        || state.equations.len() <= start_equations
    {
        return Err("TOKEN: invalid state progression".into());
    }

    println!(
        "FF_TOKEN_REDUCTION start_round={} next_round={} first_slot={} next_slot={} first_equations={} equations={}",
        start_at + 1,
        state.at + 1,
        start_slot,
        state.next_slot,
        start_equations,
        state.equations.len(),
    );

    if model_group != 0
        && std::env::var_os(format!("FP_MIG01_G{model_group}_STACK_TRACE")).is_some()
    {
        use crate::model_stack::{trace_form, trace_value};
        for (label, point) in [
            ("pv", &pv),
            ("norm_point", &norm.point),
            ("tv_point", &tv.point),
            ("tt_point", &tt.point),
            ("tv_end", &tv.ends),
            ("tt_end", &tt.ends),
            ("norm_weights", &norm.product_weights),
        ] {
            for (j, &v) in point.iter().enumerate() {
                trace_value(label, j as u64, v);
            }
        }
        trace_value("norm_gamma", 0, norm.gamma);
        trace_value("tv_epsilon", 0, tv.epsilon);
        trace_value("tt_epsilon", 0, tt.epsilon);
        trace_form(
            "norm_row",
            &flashprove_iop::lookup_u3::U3Equation::new(state.equations[start_equations].clone()),
        );
        for (label, row) in [("tv_row", &tv.row), ("tt_row", &tt.row), ("kt_row", &kt)] {
            trace_form(
                label,
                &flashprove_iop::lookup_u3::U3Equation::new(row.clone()),
            );
        }
    }

    Ok(TokenState {
        pv,
        ze,
        tkh,
        norm,
        tv,
        tt,
        kt,
    })
}
