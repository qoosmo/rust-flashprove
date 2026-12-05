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
use crate::psc_channel::PscChannel;
use crate::ChainWalk;

fn e(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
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

fn point(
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

fn prefix(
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
) -> Result<NormProduct, String> {
    // claimsIn(W) followed by the
    // convolution batching challenge.
    let first = prefix(proof, chain, state, 72, 0)?;

    let gamma = point(chain, state.at, "BAT-sigma", 1, 72 * 24)?[0];

    state.at += 1;

    let gp = powers(gamma, 9);

    let mut rhoi = point(chain, state.at, "JOIN", 3, 0)?;

    state.at += 1;

    rhoi.reverse();

    let ei = eq_table(&rhoi)?;

    let half = inverse(e(2)).ok_or("TOKEN: inverse of two")?;

    let scale = inverse(e(512)).ok_or("TOKEN: inverse of 512")?;

    let mut start = Affine::default();

    for (i, &w) in ei.iter().enumerate() {
        for (s, &g) in gp.iter().enumerate() {
            start.add_scaled(&Affine::slot(first + (9 * i + s) as u32), scale * w * g);
        }
    }

    let mut rho = rhoi;
    rho.extend([half; 9]);
    rho.extend_from_slice(pv);

    if rho.len() != 18 {
        return Err("TOKEN: norm product dimension".into());
    }

    let weights = rho
        .iter()
        .map(|&z| Weight::equality(z, 3))
        .collect::<Result<Vec<_>, _>>()?;

    let target = state.slots.public_part(&start)?;

    let mut ch = PscChannel::new(proof, chain, state.at)?;

    let reduction = psc::reduce(&mut ch, &weights, target, 2, 2, 0, |_, v| {
        Ok(vec![v[0] * v[1]])
    })?;

    if reduction.fresh_hp.len() != 39 || reduction.ends.len() != 2 || reduction.point.len() != 18 {
        return Err("TOKEN: norm PSC geometry".into());
    }

    let left = state.next_slot + 39;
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
        "MODEL_NORM_PRODUCT_OK vars=18 left={} right={} next_slot={} next_round={}",
        left,
        right,
        state.next_slot,
        state.at + 1
    );

    // Hidden norm products, followed by
    // their batching challenge.
    let products_first = prefix(proof, chain, state, 56, 0)?;

    let omega = point(chain, state.at, "BAT-sigma", 1, 56 * 24)?[0];

    state.at += 1;

    Ok(NormProduct {
        point: reduction.point,
        left,
        right,
        gamma,
        convolution_first: first,
        products_first,
        product_weights: powers(omega, 56),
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
    if p.len() != 6 {
        return Err("TOKEN: point shape".into());
    }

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
        if shown == 32 {
            if product_weights.len() != 56 {
                return Err("TOKEN: norm weight count");
            }

            let mut out = E::ZERO;

            for i in 0..8 {
                let a = v[4 * i];
                let b = v[4 * i + 1];
                let lo = v[4 * i + 2];
                let hi = v[4 * i + 3];

                let products = [a * a, a * b, b * b, lo * a, lo * b, hi * a, hi * b];

                for j in 0..7 {
                    out += products[j] * product_weights[7 * i + j];
                }
            }

            Ok(vec![out])
        } else if shown == 18 {
            // TSC(zt): the retained summand
            // KT is solved for later.
            Ok(vec![E::ZERO])
        } else {
            Err("TOKEN: unsupported shape")
        }
    })?;

    let expected_hp = 13 + degree;

    if reduction.point.len() != 6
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

pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    key_point: &[E],
) -> Result<TokenState, String> {
    if state.at != 865 || state.next_slot != 1582 || key_point.len() != 24 {
        return Err("TOKEN: initial lookup state".into());
    }

    let mut pv = point(chain, state.at, "ZERO", 6, 0)?;

    state.at += 1;
    pv.reverse();

    let mut ze = point(chain, state.at, "ZERO", 8, 0)?;

    state.at += 1;
    ze.reverse();

    let mut tkh = point(chain, state.at, "ZERO", 7, 0)?;

    state.at += 1;
    tkh.reverse();

    let norm = norm_product(proof, chain, state, &pv)?;

    let tv = token(proof, chain, state, &pv, 32, 2, &norm.product_weights)?;

    state.equations.push(tv.row.clone());

    let zt = &key_point[18..];

    let tt = token(proof, chain, state, zt, 18, 1, &[])?;

    // Upstream:
    // KT = pscRow(F, p, 0) * (-1/eps).
    let inv = inverse(tt.epsilon).ok_or("TOKEN: zero second epsilon")?;

    let mut kt = Affine::default();

    kt.add_scaled(&tt.row, E::ZERO - inv);

    state.slots.require_initialized(state.next_slot as usize)?;

    println!(
        "MODEL_TOKEN_STATE_OK norms=8 convolution=72 products=56 first_ends=32 second_ends=18 next_slot={} next_round={}",
        state.next_slot,state.at+1
    );

    println!("MODEL_KT_FORM={kt:?}");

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
