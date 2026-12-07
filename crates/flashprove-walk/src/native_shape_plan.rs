//! Derive structural IOPP planning geometry from
//! the native code and LIN shape representations.
//!
//! SECURITY SCOPE:
//! Bound shapes are not independently authorized here.
//! Query counts and work budgets remain explicit.
//! This module is not a security-sizing algorithm.

use flashprove_iop::code::{
    ceil_log2, Code, Codes,
};

use flashprove_iop::shapes::{
    IoppStage, LinShape,
};

use crate::native_iopp_plan::{
    BaseStage, FoldStage, IoppPlanSpec,
};

#[derive(Debug, Clone, Copy)]
pub struct QueryBudget {
    pub positions: u64,
    pub work: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct StageGeometry {
    pub stage: IoppStage,
    pub main: Code,
    pub mask: Code,
}

fn pow2(k: u32) -> Result<u64, String> {
    1_u64.checked_shl(k)
        .ok_or_else(|| "row geometry overflow".into())
}

fn add(a: u64, b: u64) -> Result<u64, String> {
    a.checked_add(b)
        .ok_or_else(|| "geometry addition overflow".into())
}

fn mul(a: u64, b: u64) -> Result<u64, String> {
    a.checked_mul(b)
        .ok_or_else(|| "geometry multiplication overflow".into())
}

impl StageGeometry {

    pub fn from_stage(
        codes: &Codes,
        stage: IoppStage,
    ) -> Result<Self, String> {

        let main = *codes.base
            .get(stage.code as usize)
            .ok_or("unknown IOPP main code")?;

        let mask = *codes.mask
            .get(stage.mask_code as usize)
            .ok_or("unknown IOPP mask code")?;

        if !main.ok()
            || !mask.ok()
            || stage.h > stage.k
            || stage.k > 32
            || mask.log_n > main.log_n
        {
            return Err(
                "invalid masked IOPP geometry".into()
            );
        }

        Ok(Self {
            stage,
            main,
            mask,
        })
    }

    pub fn cube_bits(&self) -> Result<u32, String> {

        let a = self.stage.k
            .checked_add(
                ceil_log2(self.main.ell)
            )
            .ok_or("main cube overflow")?;

        let b = self.stage.h
            .checked_add(
                ceil_log2(self.mask.ell)
            )
            .ok_or("mask cube overflow")?;

        a.max(b)
            .checked_add(1)
            .ok_or_else(|| "cube overflow".into())
    }

    pub fn base_elements(&self) -> Result<u64, String> {

        if self.stage.k != 0
            || self.stage.h != 0
        {
            return Err(
                "BASE requires single rows".into()
            );
        }

        add(
            add(self.main.ell, self.main.r)?,
            add(self.mask.ell, self.mask.r)?,
        )
    }

    pub fn check_budget(
        &self,
        budget: QueryBudget,
    ) -> Result<(), String> {

        if budget.positions == 0
            || budget.work > 64
        {
            return Err("invalid query budget".into());
        }

        // Each opened position must fit the
        // randomness capacity of both codes.
        // This is a necessary structural check,
        // not a complete hiding theorem.

        if budget.positions > self.main.r
            || budget.positions > self.mask.r
        {
            return Err(
                "query budget exceeds random tail".into()
            );
        }

        Ok(())
    }
}

/// Exact main-message and carried-mask geometry
/// from the reference solve_stages() construction.
///
/// Current scope: masked, single-slot IOPP.
pub fn check_transition(
    old: &StageGeometry,
    next: &StageGeometry,
    samples: u64,
) -> Result<(), String> {

    if old.stage.k == 0
        || samples == 0
    {
        return Err("invalid transition".into());
    }

    let split = pow2(next.stage.k)?;

    if old.main.ell % split != 0
        || old.main.ell / split != next.main.ell
    {
        return Err(
            "IOPP main message transition mismatch".into()
        );
    }

    let carried = add(
        add(
            mul(2, old.mask.ell)?,
            old.main.r,
        )?,
        mul(2, old.mask.r)?,
    )?;

    let mask_rows = pow2(next.stage.h)?;

    let capacity = mul(
        mask_rows,
        next.mask.ell,
    )?;

    if capacity < add(carried, samples)? {
        return Err(
            "IOPP carried mask capacity insufficient".into()
        );
    }

    let needed = add(
        carried,
        samples,
    )?;

    let ceil_div = add(
        needed,
        mask_rows - 1,
    )? / mask_rows;

    let own_fold = if next.stage.k == 0 {
        1
    } else {
        2 * u64::from(next.stage.k)
            + 1
            - u64::from(next.stage.h)
    };

    let min_ell = ceil_div.max(own_fold);

    let expected = min_ell
        .checked_next_power_of_two()
        .ok_or("mask dimension overflow")?;

    if next.mask.ell != expected {
        return Err(format!(
            "IOPP mask dimension mismatch: actual={} expected={}",
            next.mask.ell,
            expected,
        ));
    }

    Ok(())
}

/// Construct the complete structural second-chain
/// specification for the supported no-split,
/// masks-ahead, masks-ride configuration.
///
/// Query budgets and initial BAT rows are
/// intentionally separate inputs.
pub fn derive_second_spec(
    codes: &Codes,
    shape: &LinShape,
    samples: u64,
    initial_rows: u64,
    budgets: &[QueryBudget],
) -> Result<IoppPlanSpec, String> {

    if shape.own_split_needed()
        || !shape.masks_ahead
        || !shape.masks_ride
    {
        return Err(
            "unsupported second-chain LIN configuration".into()
        );
    }

    if samples == 0
        || initial_rows == 0
        || shape.test_own.len() < 2
        || shape.test_own.len() != budgets.len()
    {
        return Err(
            "invalid IOPP stage inventory".into()
        );
    }

    let stages = shape.test_own.iter()
        .map(|s| {
            StageGeometry::from_stage(
                codes,
                *s,
            )
        })
        .collect::<Result<Vec<_>,_>>()?;

    let first = &stages[0];

    if Some(first.stage.code) != shape.w.code
        || first.stage.mask_code != shape.own_mask_code
    {
        return Err(
            "LIN own-test initial code mismatch".into()
        );
    }

    for (stage, budget) in
        stages.iter().zip(budgets)
    {
        stage.check_budget(*budget)?;
    }

    let mut folds = Vec::new();

    for i in 0..stages.len()-1 {

        let from = &stages[i];
        let to = &stages[i+1];

        check_transition(
            from,
            to,
            samples,
        )?;

        folds.push(FoldStage {
            k: from.stage.k,
            h: from.stage.h,

            fresh_mask_roots: 0,

            next_cube_bits: to.cube_bits()?,

            switch_roots: 1,
            switch_answers: samples,

            // Single main row, old mask,
            // and fresh mask.
            switched_symbols: 3,

            // Target inherited from FOLD.
            carried_rows: 1,

            positions: budgets[i].positions,
            log_n: from.main.log_n,
            work: budgets[i].work,
        });
    }

    let last = stages.last()
        .ok_or("missing BASE stage")?;

    last.base_elements()?;

    let budget = budgets.last()
        .ok_or("missing BASE budget")?;

    Ok(IoppPlanSpec {
        initial_rows,
        samples,
        folds,
        base: BaseStage {
            fresh_mask_roots: 0,
            main_ell: last.main.ell,
            mask_ell: last.mask.ell,
            main_tail: last.main.r,
            mask_tail: last.mask.r,
            positions: budget.positions,
            log_n: last.main.log_n,
            work: budget.work,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stage(
        k: u32,
        h: u32,
    ) -> StageGeometry {

        StageGeometry {
            stage: IoppStage {
                code: 0,
                mask_code: 0,
                k,
                h,
            },
            main: Code {
                log_n: 18,
                ell: 256,
                r: 64,
            },
            mask: Code {
                log_n: 16,
                ell: 32,
                r: 64,
            },
        }
    }

    #[test]
    fn sample_cube_exact() {
        assert_eq!(
            stage(4,3).cube_bits().unwrap(),
            13,
        );
    }

    #[test]
    fn base_dimensions_exact() {
        assert_eq!(
            stage(0,0).base_elements().unwrap(),
            416,
        );
    }

    #[test]
    fn nonterminal_base_rejected() {
        assert!(
            stage(1,0).base_elements().is_err()
        );
    }

    #[test]
    fn excessive_queries_rejected() {
        assert!(
            stage(2,1).check_budget(
                QueryBudget {
                    positions: 65,
                    work: 20,
                }
            ).is_err()
        );
    }

    #[test]
    fn valid_queries_supported() {
        assert!(
            stage(2,1).check_budget(
                QueryBudget {
                    positions: 64,
                    work: 20,
                }
            ).is_ok()
        );
    }

    #[test]
    fn invalid_transition_rejected() {
        let a = stage(3,0);
        let b = stage(4,3);

        assert!(
            check_transition(&a,&b,1)
                .is_err()
        );
    }
}
