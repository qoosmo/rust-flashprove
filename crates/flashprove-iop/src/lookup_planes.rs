//! Public multiplicity-plane weights.
//! Upstream: forestPhiB(), forestPhiP(),
//! forestPlaneClaims(), vf_lookup_argument.h.
//!
//! Coordinate convention: high bit first.
//! No witness values or claimed evaluations are injected.

use flashprove_field::{Ext3 as E, Fp};

#[derive(Debug, Clone)]
pub struct PlaneWeights {
    pub row_point: Vec<E>,
    pub column_point: Vec<E>,
}

fn base(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

pub fn eq_at(point: &[E], index: usize) -> E {
    point.iter().enumerate().fold(E::ONE, |v, (j, &x)| {
        let bit = point.len() - 1 - j;

        v * if (index >> bit) & 1 == 0 {
            E::ONE - x
        } else {
            x
        }
    })
}

impl PlaneWeights {
    pub fn new(point: &[E], kt: usize, ck: usize, lm: usize) -> Result<Self, &'static str> {
        if kt > 16 || ck > 4 || lm < 5 || lm > kt + 5 || point.len() != kt + ck + 5 {
            return Err("PLANES: invalid geometry");
        }

        let w = kt + 5 - lm;

        let mut row_point = point[w..kt].to_vec();

        row_point.extend_from_slice(&point[kt + ck..]);

        let mut column_point = point[kt..kt + ck].to_vec();

        column_point.extend_from_slice(&point[..w]);

        if row_point.len() != lm || column_point.len() != w + ck {
            return Err("PLANES: invalid permutation");
        }

        Ok(Self {
            row_point,
            column_point,
        })
    }

    pub fn rows(&self) -> usize {
        1_usize << self.row_point.len()
    }

    pub fn columns(&self) -> usize {
        1_usize << self.column_point.len()
    }

    pub fn row_weights(&self) -> Vec<E> {
        (0..self.rows())
            .map(|r| eq_at(&self.row_point, r))
            .collect()
    }

    pub fn column_weights(&self, nc: usize, ck: usize) -> Result<Vec<E>, &'static str> {
        if ck > 4 || ck > self.column_point.len() || nc == 0 || nc > (1_usize << ck) {
            return Err("PLANES: invalid call count");
        }

        let w = self.column_point.len() - ck;
        let count = nc << w;

        Ok((0..count).map(|c| eq_at(&self.column_point, c)).collect())
    }

    pub fn coefficient(&self, row: usize, column: usize) -> Result<E, &'static str> {
        if row >= self.rows() || column >= self.columns() {
            return Err("PLANES: index outside domain");
        }

        Ok(eq_at(&self.row_point, row) * eq_at(&self.column_point, column))
    }
}

pub fn count_weights(lm: usize) -> Result<Vec<E>, &'static str> {
    if !(5..=21).contains(&lm) {
        return Err("PLANES: invalid count dimension");
    }

    Ok((0..(1_usize << lm))
        .map(|r| base(1_u64 << (r & 31)))
        .collect())
}

pub fn real_key_count(v: u32, padding: u64) -> Result<u64, &'static str> {
    if v >= 32 {
        return Err("PLANES: too many keys");
    }

    (1_u64 << v)
        .checked_sub(padding)
        .ok_or("PLANES: excessive padding")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_reference_permutation() {
        let p: Vec<_> = (1..=24).map(base).collect();

        let w = PlaneWeights::new(&p, 16, 3, 13).unwrap();

        let row: Vec<_> = (9..=16).chain(20..=24).map(base).collect();

        let col: Vec<_> = (17..=19).chain(1..=8).map(base).collect();

        assert_eq!(w.row_point, row);
        assert_eq!(w.column_point, col);
        assert_eq!(w.rows(), 8192);
        assert_eq!(w.columns(), 2048);
    }

    #[test]
    fn weights_match_original_cube() {
        // kt=3, ck=1, lm=6.
        // Original ordering: [t2,t1,t0,c,j4..j0].
        let p: Vec<_> = (2..=10).map(base).collect();

        let w = PlaneWeights::new(&p, 3, 1, 6).unwrap();

        assert_eq!(w.rows(), 64);
        assert_eq!(w.columns(), 8);

        for row in 0..64 {
            for col in 0..8 {
                let t_hi = col & 3;
                let call = col >> 2;
                let t_lo = row >> 5;
                let plane = row & 31;

                let t = (t_hi << 1) | t_lo;

                let index = (t << 6) | (call << 5) | plane;

                assert_eq!(w.coefficient(row, col).unwrap(), eq_at(&p, index));
            }
        }
    }

    #[test]
    fn weights_sum_to_one() {
        let p: Vec<_> = (2..=25).map(base).collect();

        let w = PlaneWeights::new(&p, 16, 3, 13).unwrap();

        let sr = w.row_weights().into_iter().fold(E::ZERO, |a, b| a + b);

        let sc = w
            .column_weights(8, 3)
            .unwrap()
            .into_iter()
            .fold(E::ZERO, |a, b| a + b);

        assert_eq!(sr, E::ONE);
        assert_eq!(sc, E::ONE);
    }

    #[test]
    fn count_weights_repeat_every_32_rows() {
        let w = count_weights(13).unwrap();

        assert_eq!(w.len(), 8192);

        for (r, &x) in w.iter().enumerate() {
            assert_eq!(x, base(1_u64 << (r % 32)));
        }
    }

    #[test]
    fn reference_key_count() {
        assert_eq!(real_key_count(24, 12_462_976).unwrap(), 4_314_240);
    }

    #[test]
    fn invalid_geometry_rejected() {
        let p = vec![E::ONE; 24];

        assert!(PlaneWeights::new(&p, 16, 3, 4).is_err());

        assert!(PlaneWeights::new(&p, 16, 3, 22).is_err());

        assert!(PlaneWeights::new(&p[..23], 16, 3, 13).is_err());

        assert!(count_weights(4).is_err());
        assert!(real_key_count(32, 0).is_err());
        assert!(real_key_count(4, 17).is_err());
    }

    #[test]
    fn invalid_indices_rejected() {
        let w = PlaneWeights::new(&[E::ONE; 24], 16, 3, 13).unwrap();

        assert!(w.coefficient(8192, 0).is_err());
        assert!(w.coefficient(0, 2048).is_err());
        assert!(w.column_weights(9, 3).is_err());
    }
}
