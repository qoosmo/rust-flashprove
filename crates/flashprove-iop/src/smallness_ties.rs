//! Factorized smallness matrix ties.
//!
//! Upstream:
//! vf_smallness_test_members.inc:
//! powersF, objectsF, tileSelfTestF.
//!
//! The physical array identities and batching
//! challenge are supplied by the enclosing segment.

use crate::smallness::Plan;
use flashprove_field::{Ext3 as E, Fp};

fn e(x: u64) -> E {
    E::from_base(Fp::from_canonical(x).unwrap())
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

fn powers(x: E, n: usize) -> Vec<E> {
    let mut a = E::ONE;

    (0..n)
        .map(|_| {
            let v = a;
            a *= x;
            v
        })
        .collect()
}

fn sum(x: &[E]) -> E {
    x.iter().copied().fold(E::ZERO, |a, b| a + b)
}

#[derive(Debug)]
pub struct MatrixTie {
    pub matrix: usize,
    pub first_exponent: usize,
    pub zz_first: usize,
    pub combination_weights: Vec<E>,
    pub low_weights: Vec<E>,
    pub high_weights: Vec<E>,
    pub symbol_rows: Vec<E>,
    pub symbol_columns: Vec<E>,
    pub constant: E,
}

impl MatrixTie {
    pub fn build(
        plan: &Plan,
        mu: usize,
        trits: &[i8],
        chi: E,
        radix: E,
        claim_count: usize,
    ) -> Result<Self, String> {
        if chi == E::ZERO || radix == E::ZERO || claim_count == 0 {
            return Err("SMALLNESS_TIE: invalid challenge or radix".into());
        }

        let m = plan
            .matrices
            .get(mu)
            .ok_or("SMALLNESS_TIE: matrix bounds")?;

        let first_exponent = claim_count
            .checked_add(plan.equation_first[mu])
            .ok_or("SMALLNESS_TIE: exponent overflow")?;

        let ka = power(chi, first_exponent);

        let combination_weights = powers(chi, plan.tau);

        let symbol_rows = powers(power(chi, plan.step), m.rows.div_ceil(3));

        let g = plan.fold_columns(mu, trits, chi)?;

        let mut low_weights = Vec::with_capacity(m.rows);

        let rb = [E::ONE, radix, radix * radix];

        for i in 0..m.rows {
            low_weights.push(ka * symbol_rows[i / 3] * rb[i % 3]);
        }

        let high_weights = low_weights.iter().map(|&x| x * e(1024)).collect();

        let symbol_columns = g.iter().map(|&x| E::ZERO - ka * x).collect();

        let constant = E::ZERO - e(131072) * sum(&combination_weights) * sum(&low_weights);

        Ok(Self {
            matrix: mu,
            first_exponent,
            zz_first: plan.row_first[mu],
            combination_weights,
            low_weights,
            high_weights,
            symbol_rows,
            symbol_columns,
            constant,
        })
    }

    /// Evaluate only for tests or independently
    /// available witness matrices.
    ///
    /// The actual verifier must use commitments.
    pub fn residual(&self, low: &[E], high: &[E], symbols: &[E]) -> Result<E, String> {
        let rows = self.low_weights.len();

        let columns = self.symbol_columns.len();

        if rows.checked_mul(self.combination_weights.len()) != Some(low.len())
            || low.len() != high.len()
            || self.symbol_rows.len().checked_mul(columns) != Some(symbols.len())
        {
            return Err("SMALLNESS_TIE: evaluation shape".into());
        }

        let mut v = self.constant;

        for (u, &w) in self.combination_weights.iter().enumerate() {
            for i in 0..rows {
                let j = u * rows + i;

                v += w * (self.low_weights[i] * low[j] + self.high_weights[i] * high[j]);
            }
        }

        for (j, &w) in self.symbol_rows.iter().enumerate() {
            for c in 0..columns {
                v += w * self.symbol_columns[c] * symbols[j * columns + c];
            }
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

    fn fixture() -> (MatrixTie, Vec<E>, Vec<E>, Vec<E>) {
        let p = Plan::new(
            vec![Matrix {
                rows: 4,
                columns: 2,
            }],
            3,
        )
        .unwrap();

        // Deliberately include negative cells,
        // zero trits and an incomplete last symbol.
        let cells = [[2_i64, -3], [5, 7], [-1, 4], [9, -2]];

        let cf = [1_i8, 0, -1, -1, 1, 1];

        let radix = e(256);

        let mut low = Vec::new();
        let mut high = Vec::new();

        for u in 0..3 {
            for row in &cells {
                let z = row[0] * i64::from(cf[u]) + row[1] * i64::from(cf[3 + u]);

                let (a, b) = digits(z).unwrap();

                low.push(e(u64::from(a)));
                high.push(e(u64::from(b)));
            }
        }

        let mut symbols = Vec::new();

        for j in 0..2 {
            for c in 0..2 {
                let mut v = E::ZERO;
                let mut w = E::ONE;

                for l in 0..3 {
                    if let Some(row) = cells.get(3 * j + l) {
                        v += w * signed(row[c]);
                    }

                    w *= radix;
                }

                symbols.push(v);
            }
        }

        let tie = MatrixTie::build(&p, 0, &cf, e(17), radix, 11).unwrap();

        (tie, low, high, symbols)
    }

    #[test]
    fn exact_packed_tie() {
        let (t, a, b, p) = fixture();

        assert_eq!(t.residual(&a, &b, &p).unwrap(), E::ZERO);
    }

    #[test]
    fn low_digit_mutation_rejected() {
        let (t, mut a, b, p) = fixture();

        for i in 0..a.len() {
            a[i] += E::ONE;

            assert_ne!(t.residual(&a, &b, &p).unwrap(), E::ZERO);

            a[i] -= E::ONE;
        }
    }

    #[test]
    fn high_digit_mutation_rejected() {
        let (t, a, mut b, p) = fixture();

        for i in 0..b.len() {
            b[i] += E::ONE;

            assert_ne!(t.residual(&a, &b, &p).unwrap(), E::ZERO);

            b[i] -= E::ONE;
        }
    }

    #[test]
    fn symbol_mutation_rejected() {
        let (t, a, b, mut p) = fixture();

        for i in 0..p.len() {
            p[i] += E::ONE;

            assert_ne!(t.residual(&a, &b, &p).unwrap(), E::ZERO);

            p[i] -= E::ONE;
        }
    }

    #[test]
    fn exact_exponent_allocation() {
        let p = Plan::new(
            vec![
                Matrix {
                    rows: 8,
                    columns: 1,
                },
                Matrix {
                    rows: 4,
                    columns: 1,
                },
            ],
            3,
        )
        .unwrap();

        let cf = [1, 0, -1, 1, -1, 0];

        let a = MatrixTie::build(&p, 0, &cf, e(17), e(256), 100).unwrap();

        let b = MatrixTie::build(&p, 1, &cf, e(17), e(256), 100).unwrap();

        assert_eq!(a.first_exponent, 100);
        assert_eq!(b.first_exponent, 116);
        assert_eq!(a.zz_first, 0);
        assert_eq!(b.zz_first, 8);

        assert_eq!(a.symbol_rows[1], power(e(17), 4));

        assert_eq!(b.low_weights[0], power(e(17), 116));
    }

    #[test]
    fn malformed_tie_rejected() {
        let (t, a, b, p) = fixture();

        assert!(t.residual(&a[..1], &b, &p).is_err());
    }
}
