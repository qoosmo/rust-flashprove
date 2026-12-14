//! Evaluate model LINE forms at the real key-join point.
//! All 34 affine expressions; no verifier verdict.

use std::collections::BTreeSet;

use flashprove_field::Ext3 as E;
use flashprove_iop::hidden::Affine;
use flashprove_iop::lookup_join::JoinGeometry;
use flashprove_iop::lookup_tables::eq_table;
use flashprove_iop::lookup_u3::U3Equation;
use flashprove_iop::model_access::LayerScales;
use flashprove_iop::model_line::LineContext;
use flashprove_iop::model_plan::ModelPlan;

use crate::lookup_public::PlacedCall;

pub fn run(
    policy: &[u8],
    kl: &[u8],
    placed: &[PlacedCall],
    join: &JoinGeometry,
) -> Result<U3Equation, String> {
    run_group(policy, kl, placed, join, 0)
}

/// Evaluate LINE expressions for either
/// feed-forward model segment.
pub fn run_group(
    policy: &[u8],
    kl: &[u8],
    placed: &[PlacedCall],
    join: &JoinGeometry,
    group: usize,
) -> Result<U3Equation, String> {
    let plan = ModelPlan::reference(policy, group)?;
    let layer_count = crate::native_model_smallness::policy_number(policy, "L")?;
    let scales = LayerScales::parse_for_layers(kl, layer_count)?;

    plan.validate_coverage()?;

    let cx = LineContext {
        plan: &plan,
        scales: &scales,
        group,
    };

    let mut out = U3Equation::new(Affine::default());
    let mut names = BTreeSet::new();
    let mut instances = 0;
    let trace = group != 0 && std::env::var_os(format!("FP_MIG01_G{group}_STACK_TRACE")).is_some();
    let skipped = 0;

    let block = plan.s2 as usize;
    let bits = block.trailing_zeros() as usize;

    for (q, c) in placed.iter().enumerate() {
        let local = &join.calls[q];

        let el = local.layer_weights()?;
        let ej = local.column_weights()?;

        let high_bits = local
            .columns
            .len()
            .checked_sub(bits)
            .ok_or("LINE: column point width")?;
        let eh = eq_table(&local.columns[..high_bits])?;

        for seg in &c.segments {
            let ew = seg.positions.iter().map(|&j| ej[j]).collect::<Vec<_>>();

            let wh = if ew.len() % block == 0 && seg.name != "ROW" {
                seg.positions
                    .chunks_exact(block)
                    .map(|p| {
                        if p[0] % block != 0 || p.iter().enumerate().any(|(i, &j)| j != p[0] + i) {
                            return Err("LINE: nonaligned feature block");
                        }

                        Ok(eh[p[0] / block])
                    })
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                Vec::new()
            };

            for (lam, &wl) in el.iter().enumerate() {
                if seg.moe && lam % 2 == 0 {
                    continue;
                }

                let a = cx.line(&seg.name, lam as u64, &ew, &wh)?;

                if a.entries.keys().any(|&i| i >= plan.total) {
                    return Err("LINE: U3 address overflow".into());
                }

                println!(
                    "MODEL_LINE call={} name={} layer={} terms={} constant={:?}",
                    q,
                    seg.name,
                    lam,
                    a.entries.len(),
                    a.hidden.constant
                );

                if trace {
                    for (index, coefficient) in &a.entries {
                        println!(
                            "LINE_RUST_COEF {q} {} {lam} {index} {coefficient:?}",
                            seg.name
                        );
                    }
                }
                out.add_scaled(&a, E::ZERO - local.factor * wl);

                instances += 1;
                names.insert(seg.name.clone());
            }
        }
    }

    println!(
        "MODEL_LINES_OK names={} instances={} row_pending={} combined_terms={}",
        names.len(),
        instances,
        skipped,
        out.entries.len()
    );

    if names.len() != 34 || instances != 118 || skipped != 0 {
        return Err("LINE: reference coverage mismatch".into());
    }

    println!(
        "FF_MODEL_LINES group={} names={} instances={} u3_length={} terms={}",
        group,
        names.len(),
        instances,
        plan.total,
        out.entries.len(),
    );

    Ok(out)
}
