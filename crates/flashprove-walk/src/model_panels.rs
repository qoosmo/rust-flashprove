//! Actual stack panels of the reference layer group.
//! Upstream: vf_layers_check.inc, SBlk, plain(), tri().
//!
//! Numerical endpoint reconstruction. Affine
//! bindings of ordinary panels remain outstanding.

use flashprove_field::{Ext3 as E, Fp};
use flashprove_iop::lookup_join::JoinGeometry;
use flashprove_iop::model_access::LayerScales;

use crate::lookup_public::PlacedCall;
use crate::model_stack::{StackGeometry, StackState};
use crate::model_token::TokenState;

fn e(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

fn lift(k: u32) -> E {
    e(1_u64 << 16_u32.saturating_sub(k))
}

fn eq_low(r: &[E], index: usize) -> E {
    r.iter().enumerate().fold(E::ONE, |v, (j, &z)| {
        v * if (index >> j) & 1 == 0 { E::ONE - z } else { z }
    })
}

#[derive(Debug, Clone)]
pub struct Panel {
    pub name: String,
    pub call: usize,
    pub claim: usize,
    pub ni: usize,
    pub ny: usize,
    pub wy: usize,
    pub w: usize,
    pub off: usize,
    pub layers: Vec<usize>,
    pub wt: Vec<E>,
    pub tri: bool,
    pub virtual_index: Option<usize>,
    pub weight_first: Option<usize>,
    pub selectors: Vec<E>,
    pub list_no: usize,
}

#[derive(Debug)]
pub struct PanelResult {
    pub panels: Vec<Panel>,
    pub a: E,
    pub b: E,
    pub summand: E,
    pub w_d: usize,
}

struct Builder {
    panels: Vec<Panel>,
    next_weight: usize,
}

impl Builder {
    fn new() -> Self {
        Self {
            panels: Vec::new(),
            next_weight: 0,
        }
    }

    fn push(&mut self, mut p: Panel, weight_count: usize) -> Result<(), String> {
        if p.ni == 0 || p.ny == 0 {
            return Err("PANEL: invalid domain".into());
        }
        p.wy =
            p.ny.checked_next_power_of_two()
                .ok_or("PANEL: column padding overflow")?
                .trailing_zeros() as usize;
        p.w = p.wy
            + p.ni
                .checked_next_power_of_two()
                .ok_or("PANEL: row padding overflow")?
                .trailing_zeros() as usize;

        p.list_no = self.panels.len();

        if weight_count != 0 {
            p.weight_first = Some(self.next_weight);

            self.next_weight += weight_count;
        }

        self.panels.push(p);

        Ok(())
    }
}

fn panel(
    name: &str,
    call: usize,
    claim: usize,
    layers: Vec<usize>,
    ny: usize,
    wt: Vec<E>,
) -> Panel {
    Panel {
        name: name.into(),
        call,
        claim,
        ni: layers.len(),
        ny,
        wy: 0,
        w: 0,
        off: 0,
        layers,
        wt,
        tri: false,
        virtual_index: None,
        weight_first: None,
        selectors: Vec::new(),
        list_no: 0,
    }
}

fn shifted_weights(
    scales: &LayerScales,
    el: &[E],
    layers: &[usize],
    word: usize,
    moe: bool,
    layer_base: usize,
) -> Result<Vec<E>, String> {
    let mut out = Vec::new();

    for &lam in layers {
        let k = if moe {
            scales.kl_moe(layer_base + lam, word)?
        } else {
            scales.kl(layer_base + lam, word)?
        };

        out.push(el[lam] * lift(k));
    }

    Ok(out)
}

fn requires_token_sumcheck(sn: &str) -> bool {
    // cp_verify.cpp: readsR(), with p3 enabled.
    matches!(
        sn,
        "N1" | "N2" | "QK" | "G" | "U" | "XR" | "D" | "DD" | "MR"
    )
}

fn claim_calls(placed: &[PlacedCall]) -> Result<Vec<usize>, String> {
    let calls: Vec<usize> = placed
        .iter()
        .enumerate()
        .filter_map(|(q, c)| {
            c.segments
                .iter()
                .any(|s| requires_token_sumcheck(&s.name))
                .then_some(q)
        })
        .collect();

    // Reference-specific validation only.
    // The selection above is source-derived.
    if calls != [0, 1, 2, 5] {
        return Err(format!(
            "PANEL: unexpected reference token calls {:?}",
            calls
        ));
    }

    println!("MODEL_TOKEN_CALLS={calls:?}");

    Ok(calls)
}

fn build(
    placed: &[PlacedCall],
    join: &JoinGeometry,
    scales: &LayerScales,
    tokens: &TokenState,
    layer_base: usize,
    geo: StackGeometry,
) -> Result<Vec<Panel>, String> {
    let mut b = Builder::new();

    let dense = vec![0, 1, 2, 3];
    let moe = vec![1, 3];

    // AC: calls containing an accumulator
    // segment, in declared call order.
    for (q, c) in placed.iter().enumerate() {
        let el = join.calls[q].layer_weights()?;

        for seg in &c.segments {
            let sn = seg.name.as_str();

            let (ny, word, layers, is_moe) = match sn {
                "G" => (geo.d, 4, &dense, false),
                "U" => (geo.d, 5, &dense, false),
                "V" => (geo.d, 2, &dense, false),
                "O" => (geo.dq, 3, &dense, false),
                "D" => (geo.f, 6, &dense, false),
                "LR" => (geo.d, 0, &moe, true),
                _ => continue,
            };

            let wt = shifted_weights(scales, &el, layers, word, is_moe, layer_base)?;

            let mut p = panel(sn, q, 0, layers.clone(), ny, wt);

            if sn == "D" {
                p.virtual_index = Some(0);
            }

            b.push(p, layers.len())?;
        }
    }

    // TS: token-sumcheck panels.
    for q in claim_calls(placed)? {
        let c = &placed[q];

        let el = join.calls[q].layer_weights()?;

        let ej = join.calls[q].column_weights()?;

        for seg in &c.segments {
            let sn = seg.name.as_str();

            match sn {
                "N1" | "N2" => {
                    let p = panel(sn, q, 1, dense.clone(), 1, el.clone());

                    b.push(p, 0)?;
                }

                "QK" => {
                    let wt = shifted_weights(scales, &el, &dense, 0, false, layer_base)?;

                    b.push(panel(sn, q, 1, dense.clone(), geo.d, wt), 4)?;
                }

                "XR" => {
                    b.push(panel(sn, q, 1, moe.clone(), 1, vec![el[1], el[3]]), 0)?;
                }

                "DD" | "MR" => {
                    // Upstream: DD uses sumE(ew),
                    // whereas MR uses ew[0].
                    let w = if sn == "MR" {
                        let j = *seg.positions.first().ok_or("PANEL: empty MR segment")?;
                        ej[j]
                    } else {
                        seg.positions
                            .iter()
                            .map(|&j| ej[j])
                            .fold(E::ZERO, |a, b| a + b)
                    };

                    b.push(
                        panel(sn, q, 1, moe.clone(), geo.ne, vec![el[1] * w, el[3] * w]),
                        0,
                    )?;
                }

                "G" | "U" | "D" => {
                    for lm in 0..2 {
                        let lam = 2 * lm + 1;

                        let k = match sn {
                            "G" => scales.kl_moe(layer_base + lam, 1)?,
                            "U" => scales.kl_moe(layer_base + lam, 2)?,
                            "D" => scales.kl(layer_base + lam, 6)?,
                            _ => unreachable!(),
                        };

                        let mut p = panel(
                            sn,
                            q,
                            1,
                            vec![lam],
                            if sn == "D" { geo.fe } else { geo.d },
                            vec![el[lam] * lift(k)],
                        );

                        p.ni = geo.ne;
                        p.tri = true;

                        let start = 10 + geo.ne * lm;
                        p.selectors = tokens
                            .tt
                            .ends
                            .get(start..start + geo.ne)
                            .ok_or("PANEL: selector range")?
                            .to_vec();

                        if sn == "D" {
                            p.virtual_index = Some(1 + lm);
                        }

                        b.push(p, 1)?;
                    }
                }

                _ => {}
            }
        }
    }

    if b.next_weight != 32 {
        return Err(format!("PANEL: weight count {} != 32", b.next_weight));
    }

    let mut order: Vec<_> = (0..b.panels.len()).collect();

    order.sort_by_key(|&i| std::cmp::Reverse(b.panels[i].w));

    let mut off = 0;

    for i in order {
        let p = &mut b.panels[i];
        let size = 1_usize << p.w;

        if off % size != 0 {
            return Err("PANEL: placement alignment".into());
        }

        p.off = off;
        off += size;
    }

    if b.panels.len() != 18
        || off != geo.cells
        || off
            .checked_next_power_of_two()
            .ok_or("PANEL: domain overflow")?
            .trailing_zeros() as usize
            != geo.bits
    {
        return Err(format!(
            "PANEL: allocation mismatch panels={} cells={} expected={}",
            b.panels.len(),
            off,
            geo.cells
        ));
    }

    let mut mr = b.panels.iter().filter(|p| p.name == "MR");

    let p = mr.next().ok_or("PANEL: missing MR panel")?;

    if mr.next().is_some()
        || p.claim != 1
        || p.call != 5
        || p.ni != 2
        || p.ny != geo.ne
        || p.weight_first.is_some()
    {
        return Err("PANEL: invalid MR geometry".into());
    }

    println!(
        "MODEL_PANEL_LAYOUT count={} cells={} domain={} weight_claims={}",
        b.panels.len(),
        off,
        1usize << geo.bits,
        b.next_weight
    );

    Ok(b.panels)
}

pub fn run(
    placed: &[PlacedCall],
    join: &JoinGeometry,
    scales: &LayerScales,
    tokens: &TokenState,
    stack: &mut StackState,
) -> Result<PanelResult, String> {
    run_group(placed, join, scales, tokens, stack, 0)
}

/// Reconstruct stack panels for the selected
/// feed-forward model group.
pub fn run_group(
    placed: &[PlacedCall],
    join: &JoinGeometry,
    scales: &LayerScales,
    tokens: &TokenState,
    stack: &mut StackState,
    model_group: usize,
) -> Result<PanelResult, String> {
    let geo = stack.geometry;
    if model_group >= geo.layers / 4 || scales.layers() != geo.layers {
        return Err("PANEL: unsupported model group".into());
    }

    let layer_base = 4 * model_group;

    let panels = build(placed, join, scales, tokens, layer_base, geo)?;

    println!(
        "FF_PANEL_GROUP model_group={} layer_base={} panels={}",
        model_group,
        layer_base,
        panels.len(),
    );

    if stack.point.len() != geo.bits || stack.ends.len() != 37 {
        return Err("PANEL: stack endpoint shape".into());
    }

    let mut a = stack.ends[0];
    let mut b = stack.ends[4];
    let mut w_d = 0;

    for p in &panels {
        let sb = eq_low(&stack.point[p.w..], p.off >> p.w);

        let ec = join.calls[p.call].factor;

        let om = if p.claim == 0 { E::ONE } else { stack.batching };

        let ei: Vec<_> = (0..p.ni)
            .map(|i| eq_low(&stack.point[p.wy..p.w], i))
            .collect();

        let mut delta_a = E::ZERO;
        let mut delta_b = E::ZERO;

        if p.tri {
            let s1 = p
                .selectors
                .iter()
                .zip(&ei)
                .fold(E::ZERO, |a, (&v, &w)| a + v * w);

            if let Some(v) = p.virtual_index {
                if p.wy != geo.fe.next_power_of_two().trailing_zeros() as usize {
                    return Err("PANEL: H2 dimension".into());
                }

                delta_a = sb * om * ec * p.wt[0] * s1 * stack.ends[1 + v];
            }

            let v = p.weight_first.ok_or("PANEL: tri weight")?;

            delta_b = sb * stack.ends[5 + v];
        } else if let Some(v) = p.virtual_index {
            if v != 0 || w_d != 0 {
                return Err("PANEL: H1 uniqueness".into());
            }

            w_d = p.w;

            delta_a = sb * om * stack.ends[1 + v];

            let first = p.weight_first.ok_or("PANEL: H1 weights")?;

            for (i, &wi) in ei.iter().enumerate() {
                delta_b += sb * wi * ec * p.wt[i] * stack.ends[5 + first + i];
            }
        } else if let Some(first) = p.weight_first {
            for (i, &wi) in ei.iter().enumerate() {
                delta_b += sb * wi * stack.ends[5 + first + i];
            }
        }

        if std::env::var_os("RUSTFLASH_G0_DUMP").is_some() {
            println!(
                "PANEL_RUST id={} off={} bits={} ec={:?} sb={:?} wt={:?} delta_a={:?} delta_b={:?}",
                p.list_no, p.off, p.w, ec, sb, p.wt, delta_a, delta_b
            );
        }

        a += delta_a;
        b += delta_b;

        println!(
            "MODEL_PANEL id={} name={} claim={} call={} ni={} ny={} off={} bits={} weight_first={:?} virt={:?}",
            p.list_no,p.name,p.claim,p.call,
            p.ni,p.ny,p.off,p.w,
            p.weight_first,p.virtual_index
        );
    }

    if w_d != 2 + geo.f.next_power_of_two().trailing_zeros() as usize {
        return Err("PANEL: H1 point dimension".into());
    }

    let summand = a * b;

    let correction = stack.epsilon * summand;

    stack.pending.hidden.constant += correction;

    if std::env::var_os("FP_MIG01_STACK_TRACE").is_some() {
        crate::model_stack::trace_value("As", 0, a);
        crate::model_stack::trace_value("Bs", 0, b);
        crate::model_stack::trace_form("row", &stack.pending);
    }
    println!("MODEL_STACK_AS={a:?}");
    println!("MODEL_STACK_BS={b:?}");
    println!("MODEL_STACK_SUMMAND={summand:?}");

    println!(
        "MODEL_STACK_SUMMAND_OK panels={} weights=32 w_d={}",
        panels.len(),
        w_d
    );

    println!("MODEL_STACK_SCOPE=SUMMAND_RECONSTRUCTED_A0_B0_BINDINGS_PENDING");

    Ok(PanelResult {
        panels,
        a,
        b,
        summand,
        w_d,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_low_bit_equality() {
        let r = [e(2), e(3)];

        assert_eq!(eq_low(&r, 1), e(2) * (E::ONE - e(3)));

        assert_eq!(eq_low(&r, 2), (E::ONE - e(2)) * e(3));
    }

    #[test]
    fn equality_partition() {
        let r = [e(2), e(3), e(5)];

        let total = (0..8).map(|i| eq_low(&r, i)).fold(E::ZERO, |a, b| a + b);

        assert_eq!(total, E::ONE);
    }

    #[test]
    fn exact_token_segment_selection() {
        for sn in ["N1", "N2", "QK", "G", "U", "XR", "D", "DD", "MR"] {
            assert!(requires_token_sumcheck(sn));
        }

        for sn in ["ROW", "LR", "LT", "SEL", "CG", "UT", "F", "CN1", "G0", "L3"] {
            assert!(!requires_token_sumcheck(sn));
        }
    }

    #[test]
    fn lift_coefficients() {
        assert_eq!(lift(9), e(128));
        assert_eq!(lift(16), E::ONE);
        assert_eq!(lift(29), E::ONE);
    }
}
