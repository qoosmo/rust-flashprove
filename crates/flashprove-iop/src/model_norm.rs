//! Five-limb norm digit rows.
//! Upstream: vf_norm_digit_rows.h, ledMu5(), row5().
//!
//! Logical affine forms over U3.
//! Integer soundness requires separate no-wrap checks.

use flashprove_field::{Ext3 as E, Fp};

use crate::hidden::Affine;
use crate::lookup_u3::U3Equation as A;
use crate::model_plan::ModelPlan;

fn e(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

fn constant(x: E) -> A {
    A::new(Affine::constant(x))
}

fn scaled(a: &A, k: u64) -> A {
    let mut out = constant(E::ZERO);
    out.add_scaled(a, e(k));
    out
}

pub const DIGITS: usize = 99;

pub fn digit_multiplier(idx: usize) -> Result<u64, &'static str> {
    if idx >= DIGITS {
        return Err("NORM: digit index");
    }

    Ok(match idx {
        9 => 4,
        58 => 2,
        59 => 128,
        63 => 2,
        76 => 2,
        79 => 32,
        _ => 1,
    })
}

pub fn row_lookup(plan: &ModelPlan, lam: u64, ew: &[E]) -> Result<A, String> {
    if lam >= 4 || ew.len() != 2 * DIGITS {
        return Err("NORM: ROW lookup geometry".into());
    }

    let row = plan.tensor("row")?;
    let table = plan.table("ar@zt")?;

    if row.tensor.width != 99 || row.tensor.count != 8 || row.tensor.limbs != 1 {
        return Err("NORM: reference row shape".into());
    }

    let mut out = constant(E::ZERO);

    for (x, &w) in ew.iter().enumerate() {
        let np = x / DIGITS;
        let idx = x % DIGITS;

        let instance = 2 * lam + np as u64;

        let cell = row.tensor.cell(0, instance, idx as u64)?;

        let coeff = w * e(digit_multiplier(idx)?);

        out.add_entry(table.index(cell)?, coeff);

        out.hidden.constant += e(128) * coeff;
    }

    Ok(out)
}

#[derive(Debug)]
pub struct NormRow {
    pub digits: Vec<A>,
    pub carries: Vec<A>,
    pub vlo: A,
    pub vhi: A,
    pub a: A,
    pub b: A,
    pub sigma: A,
    pub s0: A,
    pub l1: A,
    pub h1: A,
    pub blo: A,
    pub bhi: A,
    pub kappa: A,
    pub rlo: A,
    pub rhi: A,
    pub reciprocal: A,
    pub q1: A,
    pub rr: A,
    pub rq: A,
}

fn dig(digits: &[A], at: usize, n: usize) -> A {
    let mut out = constant(E::ZERO);

    let mut scale = E::ONE;

    for d in &digits[at..at + n] {
        out.add_scaled(d, scale);
        scale *= e(256);
    }

    out
}

impl NormRow {
    pub fn from_digits(digits: Vec<A>) -> Result<Self, &'static str> {
        if digits.len() != DIGITS {
            return Err("NORM: digit vector length");
        }

        let vlo = dig(&digits, 0, 6);
        let vhi = dig(&digits, 6, 4);

        let mut carries = vec![constant(E::ZERO)];

        for s in 1..=8 {
            let mut c = dig(&digits, 10 + 6 * (s - 1), 6);

            c.hidden.constant -= e(1_u64 << 47);

            carries.push(c);
        }

        carries.push(digits[9].clone());

        let s0 = digits[59].clone();

        let mut a = scaled(&digits[58], 2);

        for (i, k) in [(59, 1), (60, 256), (61, 65536)] {
            a.add_scaled(&digits[i], e(k));
        }

        let b = dig(&digits, 62, 2);

        let mut sigma = a.clone();

        sigma.add_scaled(&b, e(1_u64 << 24));

        let l1 = dig(&digits, 64, 5);
        let h1 = dig(&digits, 69, 5);

        let blo = dig(&digits, 74, 3);
        let bhi = dig(&digits, 77, 2);

        let mut kappa = digits[79].clone();
        kappa.hidden.constant -= e(4);

        let rlo = dig(&digits, 80, 3);
        let rhi = dig(&digits, 83, 3);

        let mut reciprocal = rlo.clone();

        reciprocal.add_scaled(&rhi, e(1_u64 << 24));

        let q1 = dig(&digits, 86, 3);
        let rr = dig(&digits, 89, 5);
        let rq = dig(&digits, 94, 5);

        Ok(Self {
            digits,
            carries,
            vlo,
            vhi,
            a,
            b,
            sigma,
            s0,
            l1,
            h1,
            blo,
            bhi,
            kappa,
            rlo,
            rhi,
            reciprocal,
            q1,
            rr,
            rq,
        })
    }

    pub fn read(plan: &ModelPlan, point: &str, instance: u64) -> Result<Self, String> {
        let row = plan.tensor("row")?;

        let table = plan.table(&format!("ar@{point}"))?;

        if row.tensor.width != 99 || row.tensor.count != 8 || row.tensor.limbs != 1 {
            return Err("NORM: reference row shape".into());
        }

        let mut digits = Vec::with_capacity(DIGITS);

        for j in 0..DIGITS {
            let cell = row.tensor.cell(0, instance, j as u64)?;

            let mut a = table.entry(cell)?;

            a.hidden.constant += e(128);

            digits.push(a);
        }

        Ok(Self::from_digits(digits)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_five_limb_multipliers() {
        let mut special = 0;

        for j in 0..99 {
            let m = digit_multiplier(j).unwrap();

            assert_eq!(
                m,
                match j {
                    9 => 4,
                    58 => 2,
                    59 => 128,
                    63 => 2,
                    76 => 2,
                    79 => 32,
                    _ => 1,
                }
            );

            if m != 1 {
                special += 1;
            }
        }

        assert_eq!(special, 6);

        assert!(digit_multiplier(99).is_err());
    }

    fn symbolic_digits() -> Vec<A> {
        (0..99)
            .map(|j| {
                let mut a = constant(E::ZERO);
                a.add_entry(j, E::ONE);
                a
            })
            .collect()
    }

    #[test]
    fn exact_reciprocal_coefficients() {
        let r = NormRow::from_digits(symbolic_digits()).unwrap();

        assert_eq!(r.reciprocal.entries.len(), 6);

        for j in 0..6 {
            assert_eq!(r.reciprocal.entries[&(80 + j)], e(1_u64 << (8 * j)));
        }
    }

    #[test]
    fn exact_sigma_coefficients() {
        let r = NormRow::from_digits(symbolic_digits()).unwrap();

        for (j, k) in [
            (58, 2),
            (59, 1),
            (60, 256),
            (61, 65536),
            (62, 1_u64 << 24),
            (63, 1_u64 << 32),
        ] {
            assert_eq!(r.sigma.entries[&j], e(k));
        }
    }

    #[test]
    fn exact_carry_geometry() {
        let r = NormRow::from_digits(symbolic_digits()).unwrap();

        assert_eq!(r.carries.len(), 10);
        assert!(r.carries[0].entries.is_empty());

        for (s, carry) in r.carries.iter().enumerate().take(9).skip(1) {
            let first = 10 + 6 * (s - 1) as u64;

            assert_eq!(carry.entries.len(), 6);

            assert_eq!(carry.entries[&first], E::ONE);

            assert_eq!(carry.hidden.constant, E::ZERO - e(1_u64 << 47));
        }

        assert_eq!(r.carries[9].entries[&9], E::ONE);
    }

    #[test]
    fn invalid_digit_vector_rejected() {
        assert!(NormRow::from_digits(vec![]).is_err());
    }
}
