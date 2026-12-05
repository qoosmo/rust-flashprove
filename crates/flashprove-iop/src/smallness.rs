//! Smallness-test geometry and ternary combinations.
//!
//! Upstream:
//! vf_smallness_test.h
//! vf_smallness_test_members.inc
//! t2BL, drawMatrixF, equationsF,
//! powersF, foldSums.
//!
//! This module does not authenticate commitments
//! or implement the transcript RNG decoder.

use flashprove_field::{Ext3 as E, Fp};

const SHIFT: i64 = 1 << 17;
const LIMIT: i64 = 1 << 18;

fn e(v: u64) -> E {
    E::from_base(Fp::from_canonical(v).unwrap())
}

#[derive(Debug, Clone, Copy)]
pub struct Matrix {
    pub rows: usize,
    pub columns: usize,
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub matrices: Vec<Matrix>,
    pub tau: usize,
    pub step: usize,
    pub matrix_rows: usize,
    pub matrix_columns: usize,
    pub row_first: Vec<usize>,
    pub column_first: Vec<usize>,
    pub equation_first: Vec<usize>,
}

pub fn row_blocks(rows: usize) -> Result<Vec<(usize, usize)>, String> {
    if rows == 0 {
        return Err("SMALLNESS: empty rows".into());
    }

    let mut out = Vec::new();
    let mut first = 0_usize;

    while first < rows {
        let remain = rows - first;

        let size = 1_usize << (usize::BITS - 1 - remain.leading_zeros());

        if first & (size - 1) != 0 {
            return Err("SMALLNESS: block alignment".into());
        }

        out.push((first, size));
        first += size;
    }

    Ok(out)
}

impl Plan {
    pub fn new(matrices: Vec<Matrix>, tau: usize) -> Result<Self, String> {
        if matrices.is_empty() || matrices.len() >= 256 || tau == 0 || tau > 4096 {
            return Err("SMALLNESS: plan dimensions".into());
        }

        let step = tau.next_power_of_two();

        let mut row_first = vec![0_usize];
        let mut column_first = vec![0_usize];
        let mut equation_first = vec![0_usize];

        let mut mr = 0_usize;
        let mut mc = 0_usize;
        let mut eq = 0_usize;

        for m in &matrices {
            if m.rows == 0 || m.columns == 0 || m.rows > 1 << 30 || m.columns > 1 << 24 {
                return Err("SMALLNESS: matrix dimensions".into());
            }

            mr = mr.checked_add(m.rows).ok_or("SMALLNESS: row overflow")?;

            mc = mc
                .checked_add(m.columns)
                .ok_or("SMALLNESS: column overflow")?;

            let packed = m.rows.div_ceil(3);

            let count = step
                .checked_mul(packed.next_power_of_two())
                .ok_or("SMALLNESS: exponent overflow")?;

            eq = eq
                .checked_add(count)
                .ok_or("SMALLNESS: exponent overflow")?;

            row_first.push(mr);
            column_first.push(mc);
            equation_first.push(eq);
        }

        if mr >= 1 << 31 {
            return Err("SMALLNESS: row domain overflow".into());
        }

        Ok(Self {
            matrices,
            tau,
            step,
            matrix_rows: mr,
            matrix_columns: mc,
            row_first,
            column_first,
            equation_first,
        })
    }

    pub fn trit_count(&self) -> Result<usize, String> {
        self.matrix_columns
            .checked_mul(self.tau)
            .ok_or_else(|| "SMALLNESS: trit count overflow".into())
    }

    pub fn zz_columns(&self) -> usize {
        2 * self.matrix_rows
    }

    pub fn equations(&self, reads: usize) -> Result<usize, String> {
        let read_count = reads
            .checked_mul(self.step)
            .ok_or("SMALLNESS: read exponent overflow")?;

        self.equation_first
            .last()
            .copied()
            .unwrap()
            .checked_add(read_count)
            .ok_or_else(|| "SMALLNESS: equation overflow".into())
    }

    pub fn powers(&self, theta: E) -> Vec<E> {
        let mut v = E::ONE;

        (0..self.tau)
            .map(|_| {
                let x = v;
                v *= theta;
                x
            })
            .collect()
    }

    /// Cf is column-major:
    /// Cf[(global_column * tau) + u].
    pub fn fold_columns(&self, mu: usize, trits: &[i8], theta: E) -> Result<Vec<E>, String> {
        let m = self.matrices.get(mu).ok_or("SMALLNESS: matrix index")?;

        if trits.len() != self.trit_count()? || trits.iter().any(|&x| !(-1..=1).contains(&x)) {
            return Err("SMALLNESS: malformed trits".into());
        }

        let powers = self.powers(theta);
        let first = self.column_first[mu];

        let mut out = Vec::with_capacity(m.columns);

        for c in 0..m.columns {
            let at = (first + c) * self.tau;

            let mut value = E::ZERO;

            for (&t, &w) in trits[at..at + self.tau].iter().zip(&powers) {
                match t {
                    -1 => value -= w,
                    0 => {}
                    1 => value += w,
                    _ => unreachable!(),
                }
            }

            out.push(value);
        }

        Ok(out)
    }
}

/// Encode a signed combination using the two
/// digit lookup tables.
pub fn digits(z: i64) -> Result<(u32, u32), String> {
    if !(-SHIFT..LIMIT - SHIFT).contains(&z) {
        return Err("SMALLNESS: digit range".into());
    }

    let x = (z + SHIFT) as u32;

    Ok((x & 1023, x >> 10))
}

pub fn from_digits(low: u32, high: u32) -> Result<i64, String> {
    if low >= 1024 || high >= 256 {
        return Err("SMALLNESS: invalid lookup digits".into());
    }

    Ok(i64::from(low) + 1024 * i64::from(high) - SHIFT)
}

/// Coefficients of the affine digit reconstruction.
pub fn digit_coefficients() -> [E; 3] {
    [E::ZERO - e(SHIFT as u64), E::ONE, e(1024)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_power_of_two_blocks() {
        assert_eq!(row_blocks(160).unwrap(), vec![(0, 128), (128, 32)]);

        assert_eq!(row_blocks(129).unwrap(), vec![(0, 128), (128, 1)]);

        assert!(row_blocks(0).is_err());
    }

    #[test]
    fn exact_matrix_offsets() {
        let p = Plan::new(
            vec![
                Matrix {
                    rows: 8,
                    columns: 3,
                },
                Matrix {
                    rows: 7,
                    columns: 5,
                },
            ],
            5,
        )
        .unwrap();

        assert_eq!(p.step, 8);
        assert_eq!(p.row_first, [0, 8, 15]);
        assert_eq!(p.column_first, [0, 3, 8]);
        assert_eq!(p.zz_columns(), 30);
        assert_eq!(p.trit_count().unwrap(), 40);
        assert_eq!(p.equation_first, [0, 32, 64]);
        assert_eq!(p.equations(3).unwrap(), 88);
    }

    #[test]
    fn exhaustive_digit_roundtrip() {
        for z in -131072..131072 {
            let (a, b) = digits(z).unwrap();

            assert!(a < 1024);
            assert!(b < 256);

            assert_eq!(from_digits(a, b).unwrap(), z);
        }
    }

    #[test]
    fn invalid_digits_rejected() {
        assert!(digits(-131073).is_err());
        assert!(digits(131072).is_err());

        assert!(from_digits(1024, 0).is_err());

        assert!(from_digits(0, 256).is_err());
    }

    #[test]
    fn exact_ternary_fold() {
        let p = Plan::new(
            vec![
                Matrix {
                    rows: 1,
                    columns: 1,
                },
                Matrix {
                    rows: 2,
                    columns: 2,
                },
            ],
            3,
        )
        .unwrap();

        let cf = [1, 0, 1, -1, 0, 1, 1, -1, 0];

        let theta = e(5);

        let actual = p.fold_columns(1, &cf, theta).unwrap();

        assert_eq!(actual, vec![e(24), E::ONE - e(5)]);
    }

    #[test]
    fn folded_matrix_matches_direct() {
        let p = Plan::new(
            vec![Matrix {
                rows: 2,
                columns: 3,
            }],
            4,
        )
        .unwrap();

        let cf = [1, 0, -1, 1, -1, 1, 1, 0, 0, -1, 1, -1];

        let m = [e(7), e(11), e(13)];
        let theta = e(17);

        let gx = p.fold_columns(0, &cf, theta).unwrap();

        let actual = gx.iter().zip(m).fold(E::ZERO, |a, (&g, v)| a + g * v);

        let powers = p.powers(theta);

        let mut expected = E::ZERO;

        for u in 0..4 {
            let mut z = E::ZERO;

            for c in 0..3 {
                match cf[c * 4 + u] {
                    -1 => z -= m[c],
                    1 => z += m[c],
                    0 => {}
                    _ => unreachable!(),
                }
            }

            expected += powers[u] * z;
        }

        assert_eq!(actual, expected);
    }

    #[test]
    fn malformed_trits_rejected() {
        let p = Plan::new(
            vec![Matrix {
                rows: 1,
                columns: 1,
            }],
            2,
        )
        .unwrap();

        assert!(p.fold_columns(0, &[0, 2], E::ONE).is_err());

        assert!(p.fold_columns(0, &[0], E::ONE).is_err());
    }

    #[test]
    fn malformed_plan_rejected() {
        assert!(Plan::new(vec![], 128).is_err());

        assert!(Plan::new(
            vec![Matrix {
                rows: 0,
                columns: 1
            }],
            128
        )
        .is_err());

        assert!(Plan::new(
            vec![Matrix {
                rows: 1,
                columns: 1
            }],
            0
        )
        .is_err());
    }
}
