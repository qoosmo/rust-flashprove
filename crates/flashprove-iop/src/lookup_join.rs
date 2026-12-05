//! Public key-join geometry.
//! Upstream: forestPad(), forestJoin(),
//! joinPart() in vf_layers_check.inc.
//!
//! High-bit-first coordinate convention.
//! Model-specific LINE expressions are external.

use flashprove_field::{Ext3 as E, Fp};

use crate::lookup_forest::Forest;
use crate::lookup_tables::eq_table;

fn base(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

#[derive(Debug, Clone)]
pub struct CallPoint {
    pub call: usize,
    pub factor: E,
    pub point: Vec<E>,
    pub layers: Vec<E>,
    pub columns: Vec<E>,
    pub tokens: Vec<E>,
}

#[derive(Debug)]
pub struct JoinGeometry {
    pub calls: Vec<CallPoint>,
    pub empty_weight: E,
    pub tree_point: Vec<E>,
}

fn eq_prefix(point: &[E], index: usize) -> Result<E, &'static str> {
    if point.len() > 20 || index >= (1_usize << point.len()) {
        return Err("JOIN: invalid prefix");
    }

    Ok(point.iter().enumerate().fold(E::ONE, |v, (j, &z)| {
        let bit = point.len() - 1 - j;

        v * if (index >> bit) & 1 == 0 {
            E::ONE - z
        } else {
            z
        }
    }))
}

impl JoinGeometry {
    pub fn new(forest: &Forest, point: &[E], ll: usize, lt: usize) -> Result<Self, &'static str> {
        let rk = forest.rk as usize;

        if point.len() != forest.key_variables() as usize
            || ll + lt > forest.dt as usize
            || rk > point.len()
        {
            return Err("JOIN: invalid key point");
        }

        // Upstream forest terminal point is (zx | zy).
        let dt = forest.dt as usize;
        let zx = &point[..dt];
        let zy = &point[dt..];

        let mut calls = Vec::new();

        for (c, &iota) in forest.iota.iter().enumerate() {
            let iota = iota as usize;

            let hi = rk.checked_sub(iota).ok_or("JOIN: invalid tree prefix")?;

            let prefix = forest.first[c] >> iota;

            let factor = eq_prefix(&zy[..hi], prefix)?;

            let mut local = zy[hi..].to_vec();
            local.extend_from_slice(zx);

            let lj = local
                .len()
                .checked_sub(ll + lt)
                .ok_or("JOIN: local point shape")?;

            let layers = local[..ll].to_vec();

            let columns = local[ll..ll + lj].to_vec();

            let tokens = local[ll + lj..].to_vec();

            calls.push(CallPoint {
                call: c,
                factor,
                point: local,
                layers,
                columns,
                tokens,
            });
        }

        let trees = eq_table(zy)?;

        let empty_weight = trees[forest.nt..]
            .iter()
            .copied()
            .fold(E::ZERO, |a, b| a + b);

        let total = calls.iter().fold(empty_weight, |a, c| a + c.factor);

        if total != E::ONE {
            return Err("JOIN: invalid forest partition");
        }

        Ok(Self {
            calls,
            empty_weight,
            tree_point: zy.to_vec(),
        })
    }

    /// Public alpha and shift terms, including
    /// trees containing only padding.
    ///
    /// Does not include padding within occupied
    /// calls, model LINE terms, or terminal claims.
    pub fn public_prefix(&self, theta: E, alpha: E, empty_key: E) -> E {
        self.calls
            .iter()
            .fold(self.empty_weight * (alpha - empty_key), |a, c| {
                a + c.factor * (alpha - base(c.call as u64) * theta)
            })
    }
}

impl CallPoint {
    pub fn layer_weights(&self) -> Result<Vec<E>, &'static str> {
        eq_table(&self.layers)
    }

    pub fn column_weights(&self) -> Result<Vec<E>, &'static str> {
        eq_table(&self.columns)
    }

    pub fn token_weights(&self) -> Result<Vec<E>, &'static str> {
        eq_table(&self.tokens)
    }

    /// Used states:
    /// 0 = padding
    /// 1 = every layer
    /// 2 = odd layers only
    pub fn padding_weight(&self, used: &[u8]) -> Result<E, &'static str> {
        let el = self.layer_weights()?;
        let ej = self.column_weights()?;

        if used.len() != ej.len() || used.iter().any(|&v| v > 2) {
            return Err("JOIN: invalid columns");
        }

        let mut out = E::ZERO;

        for (lam, &wl) in el.iter().enumerate() {
            for (j, &state) in used.iter().enumerate() {
                if state == 0 || (state == 2 && lam % 2 == 0) {
                    out += wl * ej[j];
                }
            }
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The existing fixtures describe (zy | zx).
    // Adapt their inputs to upstream's (zx | zy).
    fn old_fixture_to_canonical(forest: &Forest, point: &[E]) -> Vec<E> {
        let rk = forest.rk as usize;
        let mut out = point[rk..].to_vec();
        out.extend_from_slice(&point[..rk]);
        out
    }

    fn from_old_fixture(
        forest: &Forest,
        point: &[E],
        ll: usize,
        lt: usize,
    ) -> Result<JoinGeometry, &'static str> {
        if point.len() != forest.key_variables() as usize {
            return Err("JOIN: invalid key point");
        }

        JoinGeometry::new(forest, &old_fixture_to_canonical(forest, point), ll, lt)
    }

    use crate::lookup_forest::CallSpec;

    fn forest() -> Forest {
        Forest::new(
            &[
                CallSpec {
                    n: 10,
                    k: 8,
                    t0: 0,
                    padding_key: Fp::ZERO,
                },
                CallSpec {
                    n: 11,
                    k: 8,
                    t0: 0,
                    padding_key: Fp::ZERO,
                },
            ],
            10,
        )
        .unwrap()
    }

    #[test]
    fn exact_call_prefixes() {
        let f = forest();

        let p: Vec<_> = (2..14).map(base).collect();

        let g = from_old_fixture(&f, &p, 2, 2).unwrap();

        assert_eq!(f.first, [2, 0]);

        assert_eq!(g.calls[0].factor, p[0] * (E::ONE - p[1]));

        assert_eq!(g.calls[1].factor, E::ONE - p[0]);

        assert_eq!(g.empty_weight, p[0] * p[1]);
    }

    #[test]
    fn local_coordinate_shapes() {
        let f = forest();

        let g = from_old_fixture(&f, &[E::ONE; 12], 2, 2).unwrap();

        assert_eq!(g.calls[0].point.len(), 10);
        assert_eq!(g.calls[1].point.len(), 11);

        assert_eq!(g.calls[0].columns.len(), 6);
        assert_eq!(g.calls[1].columns.len(), 7);

        assert_eq!(g.calls[0].layers.len(), 2);
        assert_eq!(g.calls[1].tokens.len(), 2);
    }

    #[test]
    fn malformed_point_rejected() {
        let f = forest();

        assert!(from_old_fixture(&f, &[E::ONE; 11], 2, 2).is_err());

        assert!(from_old_fixture(&f, &[E::ONE; 12], 7, 7).is_err());
    }

    #[test]
    fn padding_on_odd_layers() {
        let c = CallPoint {
            call: 0,
            factor: E::ONE,
            point: vec![],
            layers: vec![base(3)],
            columns: vec![base(5)],
            tokens: vec![],
        };

        // Column zero always padding.
        // Column one active only on odd layers.
        let expected = (E::ONE - base(5)) + (E::ONE - base(3)) * base(5);

        assert_eq!(c.padding_weight(&[0, 2]).unwrap(), expected);
    }

    #[test]
    fn malformed_padding_rejected() {
        let c = CallPoint {
            call: 0,
            factor: E::ONE,
            point: vec![],
            layers: vec![base(3)],
            columns: vec![base(5)],
            tokens: vec![],
        };

        assert!(c.padding_weight(&[0]).is_err());
        assert!(c.padding_weight(&[0, 3]).is_err());
    }

    #[test]
    fn public_prefix_matches_direct() {
        let f = forest();

        let p: Vec<_> = (2..14).map(base).collect();

        let g = from_old_fixture(&f, &p, 2, 2).unwrap();

        let theta = base(17);
        let alpha = base(31);

        let expected = alpha - (E::ONE - p[0]) * theta;

        assert_eq!(g.public_prefix(theta, alpha, E::ZERO), expected);
    }
}
