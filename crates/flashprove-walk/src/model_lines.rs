//! Evaluate model LINE forms at the real key-join point.
//! ROW remains unresolved; no verifier verdict.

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
    let plan = ModelPlan::reference(policy, 0)?;
    let scales = LayerScales::parse_reference(kl)?;

    plan.validate_coverage()?;

    let cx = LineContext {
        plan: &plan,
        scales: &scales,
        group: 0,
    };

    let mut out = U3Equation::new(Affine::default());
    let mut names = BTreeSet::new();
    let mut instances = 0;
    let mut skipped = 0;

    for (q, c) in placed.iter().enumerate() {
        let local = &join.calls[q];

        let el = local.layer_weights()?;
        let ej = local.column_weights()?;

        let ls = 2;
        let eh = eq_table(&local.columns[..local.columns.len() - ls])?;

        for seg in &c.segments {
            let ew = seg.positions.iter().map(|&j| ej[j]).collect::<Vec<_>>();

            if seg.name == "ROW" {
                skipped += el.len();
                continue;
            }

            let wh = if ew.len() % 4 == 0 {
                seg.positions
                    .chunks_exact(4)
                    .map(|p| {
                        if p[0] % 4 != 0 || p.iter().enumerate().any(|(i, &j)| j != p[0] + i) {
                            return Err("LINE: nonaligned feature block");
                        }

                        Ok(eh[p[0] / 4])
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

    if names.len() != 33 || instances != 114 || skipped != 4 {
        return Err("LINE: reference coverage mismatch".into());
    }

    Ok(out)
}
