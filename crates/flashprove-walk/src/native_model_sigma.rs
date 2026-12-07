//! Native model BAT-sigma relation-count geometry.
//!
//! Counts padded equation exponents, not merely
//! nonzero scalar equations.
//!
//! No reference transcript records are inputs.

use flashprove_iop::smallness::Plan;

use crate::{
    model_smallness_forest::Geometry,
    native_model_own::{AttentionSpec, LayerSpec},
    native_req_plan::SubproofInventory,
};

fn add(a: u64, b: u64) -> Result<u64, String> {
    a.checked_add(b)
        .ok_or_else(|| "sigma addition overflow".into())
}

fn mul(a: u64, b: u64) -> Result<u64, String> {
    a.checked_mul(b)
        .ok_or_else(|| "sigma multiplication overflow".into())
}

fn sum(values: &[u64]) -> Result<u64, String> {
    values.iter().copied().try_fold(0_u64, add)
}

/// vf_lookup_argument.h::forestLins.
pub fn forest_linear(v: u32, d: u32)
    -> Result<u64, String>
{
    sum(&[32, u64::from(v), u64::from(d)])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigmaBreakdown {
    pub own_linear: u64,
    pub digit_linear: u64,
    pub matrix_count: u64,
    pub reads: u64,
    pub matrix_equations: u64,
    pub read_equations: u64,
    pub smallness_linear: u64,
    pub total: u64,
}

impl SigmaBreakdown {
    pub fn inventory(&self) -> SubproofInventory {
        SubproofInventory {
            sigma_rows: self.total,
            open_rows: 1,
        }
    }
}

/// vf_smallness_test_members.inc:
/// linsF(), equationsF(), stepF().
pub fn derive_sigma(
    plan: &Plan,
    lid: usize,
    own_linear: u64,
    reads: usize,
) -> Result<SigmaBreakdown, String> {
    if own_linear == 0 || reads == 0
        || plan.matrices.is_empty()
    {
        return Err("empty sigma geometry".into());
    }

    let digit = Geometry::from_shape(
        plan.matrix_rows,
        plan.tau,
        lid,
    )?;

    let digit_linear = digit.equations() as u64;

    let matrix_count = plan.matrices.len() as u64;

    let matrix_equations = plan.equations(0)? as u64;

    let read_equations = mul(
        reads as u64,
        plan.step as u64,
    )?;

    let all_equations = plan.equations(reads)? as u64;

    if add(matrix_equations, read_equations)?
        != all_equations
    {
        return Err("sigma equation decomposition".into());
    }

    let smallness_linear = sum(&[
        digit_linear,
        4,
        matrix_count,
        reads as u64,
    ])?;

    let total = sum(&[
        own_linear,
        smallness_linear,
        matrix_equations,
        read_equations,
    ])?;

    Ok(SigmaBreakdown {
        own_linear,
        digit_linear,
        matrix_count,
        reads: reads as u64,
        matrix_equations,
        read_equations,
        smallness_linear,
        total,
    })
}

/// vf_layers_plan.inc: non-smallness
/// linear relation inventory.
pub fn layer_linear(
    x: &LayerSpec,
    forest_v: u32,
    forest_d: u32,
    ledger_lines: u64,
) -> Result<u64, String> {
    let lam = 1_u64.checked_shl(x.ll)
        .ok_or("layer count overflow")?;

    let lam_m = if x.routed {
        lam / 2
    } else {
        0
    };

    let ledger = sum(&[
        x.no,
        x.ns,
        ledger_lines,
    ])?;

    sum(&[
        forest_linear(forest_v, forest_d)?,
        3,
        add(2, mul(ledger, x.ni)?)?,
        if x.with_terms {
            x.shown_by_terms
        } else {
            0
        },
        3,
        if x.routed { 3 } else { 0 },
        lam_m,
        3,
        u64::from(x.first_group),
        3,
        1,
    ])
}

/// vf_attention_check.h: non-smallness
/// linear relation inventory.
pub fn attention_linear(
    x: &AttentionSpec,
    forest_v: u32,
    forest_d: u32,
) -> Result<u64, String> {
    let np = x.pairs;
    let nkfp = x.score.len() as u64;
    let lt = u64::from(x.lt);

    let sum_np = x.score.iter()
        .map(|&(_, n)| n)
        .try_fold(0_u64, add)?;

    sum(&[
        forest_linear(forest_v, forest_d)?,
        mul(3, x.plane_messages)?,
        add(mul(6, nkfp)?, mul(2, sum_np)?)?,
        sum(&[5, lt, mul(2, np)?])?,
        1,
        add(1, mul(4, np)?)?,
        sum(&[mul(4, np)?, x.lam, mul(np, lt)?])?,
        3,
        add(nkfp, 6)?,
    ])
}

/// vf_attention_check.h: functional
/// evaluation-table reads.
pub fn attention_reads(
    nas: u64,
    nkfp: u64,
    seg_h: u64,
    seg_o: u64,
    seg_q: u64,
) -> Result<u64, String> {
    sum(&[
        mul(3, nas)?,
        mul(add(nkfp, 6)?, seg_h)?,
        seg_o,
        mul(add(mul(2, nkfp)?, 5)?, seg_q)?,
        3,
    ])
}

/// vf_output_head_plan.inc: non-smallness
/// linear relation inventory.
pub fn head_linear(
    forest_v: u32,
    forest_d: u32,
    ledger_no: u64,
    ledger_ns: u64,
    ledger_lines: u64,
) -> Result<u64, String> {
    sum(&[
        forest_linear(forest_v, forest_d)?,
        3,
        sum(&[
            1, 1,
            ledger_no,
            ledger_ns,
            ledger_lines,
        ])?,
        3, 1, 4, 3, 2, 1,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_iop::smallness::Matrix;

    #[test]
    fn forest_inventory() {
        assert_eq!(forest_linear(24,19).unwrap(),75);
        assert_eq!(forest_linear(22,18).unwrap(),72);
        assert_eq!(forest_linear(23,19).unwrap(),74);
    }

    #[test]
    fn head_linear_inventory() {
        assert_eq!(
            head_linear(23,19,4,9,8).unwrap(),
            114,
        );
    }

    #[test]
    fn read_increment_is_step_plus_one() {
        let plan = Plan::new(
            vec![Matrix {
                rows:65536,
                columns:20,
            }],
            128,
        ).unwrap();

        let a = derive_sigma(&plan,24, 100, 20,
        ).unwrap();

        let b = derive_sigma(&plan,24, 100, 21,
        ).unwrap();

        assert_eq!(b.total-a.total,129);
        assert_eq!(b.read_equations-a.read_equations,128);
        assert_eq!(b.smallness_linear-a.smallness_linear,1);
    }

    #[test]
    fn empty_inventory_rejected() {
        let plan = Plan::new(
            vec![Matrix {
                rows:65536,
                columns:20,
            }],
            128,
        ).unwrap();

        assert!(
            derive_sigma(&plan,24,0,20).is_err()
        );

        assert!(
            derive_sigma(&plan,24,100,0).is_err()
        );
    }

    #[test]
    fn arithmetic_overflow_rejected() {
        assert!(add(u64::MAX,1).is_err());
        assert!(mul(u64::MAX,2).is_err());
    }

    #[test]
    fn head_read_increment() {
        let a = head_linear(23,19,4,9,8)
            .unwrap();

        let b = head_linear(24,19,4,9,8)
            .unwrap();

        assert_eq!(b-a,1);
    }
}

#[cfg(test)]
mod ledger_regression {
    use super::*;

    #[test]
    fn exact_layer_linear_inventory() {
        let mut x = LayerSpec {
            lt:6,
            ls:2,
            lni:3,
            lpd:9,
            ll:2,
            lpf:10,
            lfe:9,
            lams:15,
            lkw:11,
            ni:8,
            ns:9,
            np:7,
            no:4,
            with_terms:true,
            shown_by_terms:18,
            never_sent:3,
            weight_claims:32,
            first_group:true,
            routed:true,
        };

        assert_eq!(
            layer_linear(&x,24,19,8).unwrap(),
            282,
        );

        x.first_group=false;

        assert_eq!(
            layer_linear(&x,24,19,8).unwrap(),
            281,
        );
    }
}

/// Count ordinary-layer functional reads using the
/// same table geometry as the algebraic verifier.
pub fn native_layer_reads(
    policy: &[u8],
    group: usize,
) -> Result<usize, String> {
    use flashprove_iop::model_plan::ModelPlan;

    let model = ModelPlan::reference(policy, group)?;

    model.validate_coverage()?;

    crate::model_smallness_claims::functional_read_count(
        &model,
    )
}

/// Count head functional reads from the existing
/// native allocation, not from transcript counts.
pub fn native_head_reads(
    plan: &Plan,
) -> Result<usize, String> {
    let tables = crate::head_lookup::head_allocation(plan)?;

    tables.iter().try_fold(
        0_usize,
        |total, table| {
            total.checked_add(table.segments)
                .ok_or_else(
                    || "head functional read overflow".into()
                )
        },
    )
}

/// Validate the exact physical relation count.
pub fn validate_sigma_count(
    native: &SigmaBreakdown,
    declared: u64,
) -> Result<(), String> {
    if native.total != declared {
        return Err(format!(
            "sigma relation mismatch: native={} declared={declared}",
            native.total,
        ));
    }

    Ok(())
}

#[cfg(test)]
mod count_regression {
    use super::*;
    use flashprove_iop::smallness::Matrix;

    #[test]
    fn relation_count_mutations_rejected() {
        let plan = Plan::new(
            vec![Matrix {
                rows:65536,
                columns:20,
            }],
            128,
        ).unwrap();

        let result = derive_sigma(
            &plan,24,100,20,
        ).unwrap();

        assert!(
            validate_sigma_count(
                &result,result.total
            ).is_ok()
        );

        for delta in [1_u64,128,129] {
            assert!(
                validate_sigma_count(
                    &result,result.total+delta
                ).is_err()
            );

            assert!(
                validate_sigma_count(
                    &result,result.total-delta
                ).is_err()
            );
        }
    }

    #[test]
    fn omitted_functional_read_changes_both_inventories() {
        let plan = Plan::new(
            vec![Matrix {
                rows:65536,
                columns:20,
            }],
            128,
        ).unwrap();

        let a=derive_sigma(
            &plan,24,100,20,
        ).unwrap();

        let b=derive_sigma(
            &plan,24,100,19,
        ).unwrap();

        assert_eq!(a.total-b.total,129);
        assert_eq!(
            a.smallness_linear-b.smallness_linear,1
        );
        assert_eq!(
            a.read_equations-b.read_equations,128
        );
    }
}
