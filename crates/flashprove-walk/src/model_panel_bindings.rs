//! Affine stack endpoint bindings.
//! Upstream: vf_layers_check.inc, Alin and Blin.
//!
//! Logical U3 equations; physical commitment
//! binding and final batching are external.

use flashprove_field::Ext3 as E;

use flashprove_iop::hidden::Affine;
use flashprove_iop::lookup_join::JoinGeometry;
use flashprove_iop::lookup_tables::eq_table;
use flashprove_iop::lookup_u3::U3Equation as A;
use flashprove_iop::model_access;
use flashprove_iop::model_plan::ModelPlan;

use crate::lookup_public::PlacedCall;
use crate::model_panels::{Panel, PanelResult};
use crate::model_stack::StackState;
use crate::model_token::TokenState;

fn zero() -> A {
    A::new(Affine::default())
}

fn constant(x: E) -> A {
    A::new(Affine::constant(x))
}

fn eq_low(r: &[E], index: usize) -> E {
    r.iter().enumerate().fold(E::ONE, |v, (j, &z)| {
        v * if (index >> j) & 1 == 0 { E::ONE - z } else { z }
    })
}

fn eq_low_table(r: &[E]) -> Vec<E> {
    (0..1_usize << r.len()).map(|i| eq_low(r, i)).collect()
}

fn short(
    plan: &ModelPlan,
    name: &str,
    point: &str,
    instance: usize,
    feature: usize,
) -> Result<A, String> {
    let x = plan.tensor(name)?;

    let matrix = ["af", "ad", "ar", "qa"][x.matrix];

    let t = plan.table(&format!("{matrix}@{point}"))?;

    Ok(model_access::short(
        t,
        &x.tensor,
        instance as u64,
        feature as u64,
    )?)
}

fn segment_weights(
    placed: &[PlacedCall],
    join: &JoinGeometry,
    p: &Panel,
) -> Result<Vec<E>, String> {
    let seg = placed[p.call]
        .segments
        .iter()
        .find(|s| s.name == p.name)
        .ok_or("BIND: missing segment")?;

    let ej = join.calls[p.call].column_weights()?;

    seg.positions
        .iter()
        .map(|&j| {
            ej.get(j)
                .copied()
                .ok_or_else(|| "BIND: column index".into())
        })
        .collect()
}

fn high_weights(
    placed: &[PlacedCall],
    join: &JoinGeometry,
    p: &Panel,
    s2: usize,
) -> Result<Vec<E>, String> {
    let seg = placed[p.call]
        .segments
        .iter()
        .find(|s| s.name == p.name)
        .ok_or("BIND: missing segment")?;

    let z = &join.calls[p.call].columns;

    if !s2.is_power_of_two() {
        return Err("BIND: block size".into());
    }
    let bits = s2.trailing_zeros() as usize;
    if z.len() < bits || seg.positions.len() % s2 != 0 {
        return Err("BIND: high weight geometry".into());
    }

    let eh = eq_table(&z[..z.len() - bits])?;

    seg.positions
        .chunks_exact(s2)
        .map(|q| {
            if q[0] % s2 != 0 || q.iter().enumerate().any(|(i, &j)| j != q[0] + i) {
                return Err("BIND: feature alignment".into());
            }

            eh.get(q[0] / s2)
                .copied()
                .ok_or_else(|| "BIND: high weight index".into())
        })
        .collect()
}

fn stream_y(plan: &ModelPlan, sg: usize, weights: &[E]) -> Result<A, String> {
    if plan.s2 == 0 || weights.len() as u64 != plan.xb.width / plan.s2 || sg > 8 {
        return Err("BIND: stream geometry".into());
    }

    if sg == 0 || sg == 8 {
        return Ok(model_access::weighted_long(
            plan.table(if sg == 0 { "xbI@Y" } else { "xbO@Y" })?,
            &plan.xb,
            0,
            weights,
            plan.s2,
        )?);
    }

    let t = plan.tensor("xs")?;

    Ok(model_access::weighted_long(
        plan.table("af@Y")?,
        &t.tensor,
        (sg - 1) as u64,
        weights,
        plan.s2,
    )?)
}

fn shown(tokens: &TokenState, i: usize) -> Result<A, String> {
    Ok(constant(
        tokens
            .tt
            .ends
            .get(i)
            .copied()
            .ok_or("BIND: token end index")?,
    ))
}

fn a_plain(
    plan: &ModelPlan,
    tokens: &TokenState,
    p: &Panel,
    i: usize,
    y: usize,
    ne: usize,
) -> Result<A, String> {
    let lam = p.layers[i];

    match (p.claim, p.name.as_str()) {
        (0, "G" | "U" | "LR") => short(plan, "m", "zt", lam, y),

        (0, "V") => short(plan, "a", "zt", lam, y),

        (0, "O") => short(plan, "o", "zt", lam, y),

        (1, "QK") => short(plan, "a", "rt", lam, y),

        (1, "N1" | "N2") => shown(tokens, 2 * lam + usize::from(p.name == "N2")),

        (1, "XR") => shown(tokens, 8 + lam / 2),

        (1, "DD" | "MR") => shown(tokens, 10 + ne * (lam / 2) + y),

        _ => Err(format!("BIND: unsupported A panel {}:{}", p.claim, p.name)),
    }
}

fn b_plain(
    plan: &ModelPlan,
    placed: &[PlacedCall],
    join: &JoinGeometry,
    p: &Panel,
    i: usize,
    y: usize,
) -> Result<A, String> {
    let lam = p.layers[i];

    match p.name.as_str() {
        "N1" | "N2" => {
            let wh = high_weights(placed, join, p, plan.s2 as usize)?;

            stream_y(plan, 2 * lam + usize::from(p.name == "N2"), &wh)
        }

        "XR" => {
            let ew = segment_weights(placed, join, p)?;

            if ew.len() as u64 != plan.xb.width {
                return Err("BIND: XR width".into());
            }

            let mut out = zero();

            for (j, &w) in ew.iter().enumerate() {
                out.add_scaled(&short(plan, "m", "rt", lam, j)?, w);
            }

            Ok(out)
        }

        "DD" | "MR" => short(plan, "lr", "rt", lam / 2, y),

        _ => Err(format!("BIND: unsupported B panel {}", p.name)),
    }
}

#[derive(Debug)]
pub struct EndpointBindings {
    pub a: A,
    pub b: A,
}

pub fn run(
    plan: &ModelPlan,
    placed: &[PlacedCall],
    join: &JoinGeometry,
    tokens: &TokenState,
    stack: &StackState,
    result: &PanelResult,
) -> Result<EndpointBindings, String> {
    let geo = stack.geometry;
    if result.panels.len() != 18
        || stack.point.len() != geo.bits
        || tokens.tt.ends.len() != 10 + 2 * geo.ne
    {
        return Err("BIND: reference geometry".into());
    }

    let mut a = zero();
    let mut b = zero();

    let mut a_panels = 0;
    let mut b_panels = 0;
    let mut virtual_panels = 0;

    for p in &result.panels {
        if p.virtual_index.is_some() {
            virtual_panels += 1;
            continue;
        }

        let sb = eq_low(&stack.point[p.w..], p.off >> p.w);

        let ey = eq_low_table(&stack.point[..p.wy]);

        let ei = eq_low_table(&stack.point[p.wy..p.w]);

        let om = if p.claim == 0 { E::ONE } else { stack.batching };

        let co = sb * om * join.calls[p.call].factor;

        let mut pa = zero();
        let mut pb = zero();

        if p.tri {
            if p.layers.len() != 1
                || p.selectors.len() != p.ni
                || p.ni > ei.len()
                || p.wt.len() != 1
            {
                return Err("BIND: tri geometry".into());
            }

            let s1 = p
                .selectors
                .iter()
                .zip(&ei)
                .fold(E::ZERO, |a, (&v, &w)| a + v * w);

            let lm = p.layers[0] / 2;

            for (y, &wy) in ey.iter().take(p.ny).enumerate() {
                pa.add_scaled(&short(plan, "xr", "rt", lm, y)?, co * p.wt[0] * s1 * wy);
            }
        } else {
            for (i, &wi) in ei.iter().take(p.ni).enumerate() {
                for (y, &wy) in ey.iter().take(p.ny).enumerate() {
                    pa.add_scaled(
                        &a_plain(plan, tokens, p, i, y, geo.ne)?,
                        co * p.wt[i] * wi * wy,
                    );

                    if p.weight_first.is_none() {
                        pb.add_scaled(&b_plain(plan, placed, join, p, i, y)?, sb * wi * wy);
                    }
                }
            }
        }

        if std::env::var_os("RUSTFLASH_G0_DUMP").is_some() {
            println!(
                "PANEL_ALIN_RUST id={} constant={:?}",
                p.list_no, pa.hidden.constant
            );
        }

        a.add_scaled(&pa, E::ONE);
        a_panels += 1;

        if p.weight_first.is_none() {
            b.add_scaled(&pb, E::ONE);
            b_panels += 1;
        }

        println!(
            "MODEL_PANEL_BIND id={} name={} claim={} a_terms={} b_terms={} a_constant={:?} b_constant={:?}",
            p.list_no,p.name,p.claim,
            pa.entries.len(),
            pb.entries.len(),
            pa.hidden.constant,
            pb.hidden.constant
        );
    }

    if a_panels != 15 || b_panels != 5 || virtual_panels != 3 {
        return Err(format!(
            "BIND: panel coverage A={} B={} virtual={}",
            a_panels, b_panels, virtual_panels
        ));
    }

    if std::env::var_os("RUSTFLASH_G0_DUMP").is_some() {
        println!("STACK_RUST Alin_constant {:?}", a.hidden.constant);
        println!("STACK_RUST Blin_constant {:?}", b.hidden.constant);
    }

    // The shown selector factors above are
    // constants, but A0 and B0 themselves
    // are hidden values.
    a.hidden
        .add_scaled(&Affine::slot(stack.a0), E::ZERO - E::ONE);

    b.hidden
        .add_scaled(&Affine::slot(stack.b0), E::ZERO - E::ONE);

    for form in [&a, &b] {
        if form.entries.keys().any(|&i| i >= plan.total) {
            return Err("BIND: U3 address overflow".into());
        }

        if form.entries.is_empty() {
            return Err("BIND: empty endpoint form".into());
        }
    }

    if std::env::var_os("FP_MIG01_STACK_TRACE").is_some() {
        crate::model_stack::trace_form("Alin", &a);
        crate::model_stack::trace_form("Blin", &b);
    }
    println!(
        "MODEL_PANEL_BINDINGS_OK a_panels={} b_panels={} virtual_panels={} a_terms={} b_terms={}",
        a_panels,
        b_panels,
        virtual_panels,
        a.entries.len(),
        b.entries.len()
    );

    Ok(EndpointBindings { a, b })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_panel_equality_tables() {
        let two = E::ONE + E::ONE;

        let three = two + E::ONE;

        let r = [two, three];

        let t = eq_low_table(&r);

        assert_eq!(t.len(), 4);

        assert_eq!(t[1], two * (E::ONE - three));

        assert_eq!(t[2], (E::ONE - two) * three);

        assert_eq!(t.iter().copied().fold(E::ZERO, |a, b| a + b), E::ONE);
    }

    #[test]
    fn endpoint_hidden_slot_sign() {
        let mut a = constant(E::ONE);

        a.hidden.add_scaled(&Affine::slot(1865), E::ZERO - E::ONE);

        assert_eq!(a.hidden.slots[&1865], E::ZERO - E::ONE);
    }
}
