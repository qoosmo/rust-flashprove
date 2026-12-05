//! Smallness functional-read equations.
//!
//! Upstream:
//! vf_smallness_test_members.inc:
//! objectsF, powersF, leadF, foldSums.
//!
//! All coefficients include their final batching
//! exponent. Do not batch them a second time.

use crate::smallness::Plan;
use flashprove_field::{Ext3 as E, Fp};

fn e(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

fn power(mut x: E, mut n: usize) -> E {
    let mut y = E::ONE;

    while n != 0 {
        if n & 1 != 0 {
            y *= x;
        }

        x *= x;
        n >>= 1;
    }

    y
}

fn sum(x: &[E]) -> E {
    x.iter().copied().fold(E::ZERO, |a, b| a + b)
}

#[derive(Debug, Clone)]
pub struct Functional {
    pub name: String,
    pub matrix: usize,
    pub first: usize,
    pub phi: Vec<E>,
}

#[derive(Debug)]
pub struct Read {
    pub functional: String,
    pub matrix: usize,
    pub segment: usize,
    pub exponent: usize,
    pub zz_first: usize,
    pub zz_low: Vec<E>,
    pub zz_high: Vec<E>,
    pub u3_indices: Vec<usize>,
    pub u3_weights: Vec<E>,
    pub constant: E,
}

#[derive(Debug)]
pub struct Reads {
    pub combination_weights: Vec<E>,
    pub rows: Vec<Read>,
    pub covered_entries: usize,
    pub next_exponent: usize,
}

pub fn build(
    plan: &Plan,
    functions: &[Functional],
    trits: &[i8],
    chi: E,
    claim_count: usize,
    u3_size: usize,
) -> Result<Reads, String> {
    if functions.is_empty() || chi == E::ZERO || claim_count == 0 || u3_size == 0 {
        return Err("SMALLNESS_READ: invalid inputs".into());
    }

    let combination_weights = plan.powers(chi);

    let sv = sum(&combination_weights);

    let mut covered = vec![false; u3_size];

    let mut rows = Vec::new();

    let base = claim_count
        .checked_add(
            *plan
                .equation_first
                .last()
                .ok_or("SMALLNESS_READ: empty plan")?,
        )
        .ok_or("SMALLNESS_READ: exponent overflow")?;

    for mu in 0..plan.matrices.len() {
        let m = &plan.matrices[mu];

        let gc = plan.fold_columns(mu, trits, chi)?;

        if gc.contains(&E::ZERO) {
            return Err("SMALLNESS_READ: zero folded column".into());
        }

        // Match upstream order:
        // matrix ascending, functional insertion
        // order, segment ascending.
        for f in functions.iter().filter(|f| f.matrix == mu) {
            let l = f.phi.len();

            if l == 0 || m.rows % l != 0 {
                return Err(format!("SMALLNESS_READ: invalid functional {}", f.name));
            }

            let segments = m.rows / l;

            for sg in 0..segments {
                let exponent = base
                    .checked_add(
                        rows.len()
                            .checked_mul(plan.step)
                            .ok_or("SMALLNESS_READ: exponent overflow")?,
                    )
                    .ok_or("SMALLNESS_READ: exponent overflow")?;

                let lead = power(chi, exponent);

                let zz_low: Vec<E> = f.phi.iter().map(|&x| lead * x).collect();

                let zz_high = zz_low.iter().map(|&x| x * e(1024)).collect();

                let mut indices = Vec::with_capacity(m.columns);

                let mut weights = Vec::with_capacity(m.columns);

                for (c, &g) in gc.iter().enumerate() {
                    // Column-major table entries:
                    // a table stores every segment
                    // of column c contiguously.
                    let at = f
                        .first
                        .checked_add(
                            c.checked_mul(segments)
                                .ok_or("SMALLNESS_READ: table overflow")?,
                        )
                        .and_then(|x| x.checked_add(sg))
                        .ok_or("SMALLNESS_READ: table overflow")?;

                    let used = covered.get_mut(at).ok_or("SMALLNESS_READ: table bounds")?;

                    if *used {
                        return Err("SMALLNESS_READ: overlapping table reads".into());
                    }

                    *used = true;

                    indices.push(at);
                    weights.push(E::ZERO - lead * g);
                }

                rows.push(Read {
                    functional: f.name.clone(),
                    matrix: mu,
                    segment: sg,
                    exponent,
                    zz_first: plan.row_first[mu] + sg * l,
                    zz_low,
                    zz_high,
                    u3_indices: indices,
                    u3_weights: weights,
                    constant: E::ZERO - lead * e(131072) * sum(&f.phi) * sv,
                });
            }
        }
    }

    if functions.iter().any(|f| f.matrix >= plan.matrices.len()) {
        return Err("SMALLNESS_READ: invalid matrix index".into());
    }

    if covered.iter().any(|&v| !v) {
        return Err("SMALLNESS_READ: incomplete table coverage".into());
    }

    let next_exponent = base
        .checked_add(
            rows.len()
                .checked_mul(plan.step)
                .ok_or("SMALLNESS_READ: exponent overflow")?,
        )
        .ok_or("SMALLNESS_READ: exponent overflow")?;

    Ok(Reads {
        combination_weights,
        rows,
        covered_entries: u3_size,
        next_exponent,
    })
}

impl Read {
    /// Test-only evaluation on independently
    /// available digits and table values.
    pub fn residual(
        &self,
        combination_weights: &[E],
        low: &[E],
        high: &[E],
        u3: &[E],
    ) -> Result<E, String> {
        let l = self.zz_low.len();

        if l.checked_mul(combination_weights.len()) != Some(low.len()) || low.len() != high.len() {
            return Err("SMALLNESS_READ: digit shape".into());
        }

        let mut v = self.constant;

        for (u, &w) in combination_weights.iter().enumerate() {
            for i in 0..l {
                let at = u * l + i;

                v += w * (self.zz_low[i] * low[at] + self.zz_high[i] * high[at]);
            }
        }

        for (&at, &w) in self.u3_indices.iter().zip(&self.u3_weights) {
            v += w * (*u3.get(at).ok_or("SMALLNESS_READ: U3 bounds")?);
        }

        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smallness::{digits, Matrix};

    fn signed(x: i64) -> E {
        let v = e(x.unsigned_abs());

        if x < 0 {
            E::ZERO - v
        } else {
            v
        }
    }

    fn plan() -> Plan {
        Plan::new(
            vec![Matrix {
                rows: 4,
                columns: 2,
            }],
            3,
        )
        .unwrap()
    }

    fn functions() -> Vec<Functional> {
        vec![Functional {
            name: "test".into(),
            matrix: 0,
            first: 0,
            phi: vec![e(2), e(3)],
        }]
    }

    const CF: [i8; 6] = [1, 0, -1, -1, 1, 1];

    #[test]
    fn exact_read_order_and_exponents() {
        let r = build(&plan(), &functions(), &CF, e(17), 11, 4).unwrap();

        assert_eq!(r.rows.len(), 2);

        assert_eq!(r.rows[0].u3_indices, [0, 2]);

        assert_eq!(r.rows[1].u3_indices, [1, 3]);

        assert_eq!(r.rows[0].exponent, 19);
        assert_eq!(r.rows[1].exponent, 23);
        assert_eq!(r.next_exponent, 27);

        assert_eq!(r.rows[0].zz_first, 0);
        assert_eq!(r.rows[1].zz_first, 2);
    }

    #[test]
    fn exact_functional_read_and_mutations() {
        let r = build(&plan(), &functions(), &CF, e(17), 11, 4).unwrap();

        let cells = [[2_i64, -3], [5, 7], [-1, 4], [9, -2]];

        let mut u3 = Vec::new();

        for (((a, b), c), d) in cells[0].iter().zip(&cells[1]).zip(&cells[2]).zip(&cells[3]) {
            u3.push(signed(2 * a + 3 * b));
            u3.push(signed(2 * c + 3 * d));
        }

        for row in &r.rows {
            let mut low = Vec::new();
            let mut high = Vec::new();

            for u in 0..3 {
                for i in 0..2 {
                    let x = cells[2 * row.segment + i];

                    let z = x[0] * i64::from(CF[u]) + x[1] * i64::from(CF[3 + u]);

                    let (a, b) = digits(z).unwrap();

                    low.push(e(u64::from(a)));
                    high.push(e(u64::from(b)));
                }
            }

            assert_eq!(
                row.residual(&r.combination_weights, &low, &high, &u3)
                    .unwrap(),
                E::ZERO
            );

            for &at in &row.u3_indices {
                let mut bad = u3.clone();

                bad[at] += E::ONE;

                assert_ne!(
                    row.residual(&r.combination_weights, &low, &high, &bad)
                        .unwrap(),
                    E::ZERO
                );
            }

            for at in 0..low.len() {
                let mut bad = low.clone();

                bad[at] += E::ONE;

                assert_ne!(
                    row.residual(&r.combination_weights, &bad, &high, &u3)
                        .unwrap(),
                    E::ZERO
                );
            }

            for at in 0..high.len() {
                let mut bad = high.clone();

                bad[at] += E::ONE;

                assert_ne!(
                    row.residual(&r.combination_weights, &low, &bad, &u3)
                        .unwrap(),
                    E::ZERO
                );
            }
        }
    }

    #[test]
    fn overlapping_reads_rejected() {
        let mut f = functions();

        f.push(f[0].clone());

        assert!(build(&plan(), &f, &CF, e(17), 11, 4).is_err());
    }

    #[test]
    fn incomplete_coverage_rejected() {
        assert!(build(&plan(), &functions(), &CF, e(17), 11, 5).is_err());
    }

    #[test]
    fn out_of_bounds_table_rejected() {
        assert!(build(&plan(), &functions(), &CF, e(17), 11, 3).is_err());
    }

    #[test]
    fn invalid_functional_shape_rejected() {
        let mut f = functions();

        f[0].phi.push(E::ONE);

        assert!(build(&plan(), &f, &CF, e(17), 11, 4).is_err());
    }

    #[test]
    fn invalid_matrix_rejected() {
        let mut f = functions();

        f.push(Functional {
            name: "bad".into(),
            matrix: 1,
            first: 0,
            phi: vec![E::ONE],
        });

        assert!(build(&plan(), &f, &CF, e(17), 11, 4).is_err());
    }
}
