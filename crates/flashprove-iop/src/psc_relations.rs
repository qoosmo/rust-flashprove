//! LINE and BATT algebraic reductions.
//! Upstream: blocks/iop/{line,batt,summand}.h
//! Revision: 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c.
//!
//! Mask identifiers are symbolic at this stage.
//! The caller must enforce committed mask provenance,
//! fresh allocation and authenticated challenge ordering.

use crate::psc::{self, Channel, Reduction, Weight};
use flashprove_field::Ext3 as E;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaskId {
    pub oracle: u32,
    pub index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskTerm {
    pub id: MaskId,
    pub coeff: E,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointClaim {
    pub point: Vec<E>,
    pub masks: Vec<MaskTerm>,
    pub value: E,
}

fn scaled_masks(masks: Vec<MaskTerm>, factor: E) -> impl Iterator<Item = MaskTerm> {
    masks.into_iter().map(move |mut m| {
        m.coeff *= factor;
        m
    })
}

/// LINE: merge claims on the two halves of one map.
/// rho must be drawn after both input claims are fixed.
pub fn line(half0: PointClaim, half1: PointClaim, rho: E) -> Result<PointClaim, &'static str> {
    if half0.point != half1.point {
        return Err("LINE: different points");
    }

    let a = E::ONE - rho;
    let mut point = half0.point;
    point.push(rho);

    let masks = scaled_masks(half0.masks, a)
        .chain(scaled_masks(half1.masks, rho))
        .collect();

    Ok(PointClaim {
        point,
        masks,
        value: a * half0.value + rho * half1.value,
    })
}

/// SumClaim::at_point: equality weights with
/// one degree bound for each coordinate.
pub fn point_weights(point: &[E], degrees: &[usize]) -> Result<Vec<Weight>, &'static str> {
    if point.len() != degrees.len() {
        return Err("PSC: point/degree mismatch");
    }

    point
        .iter()
        .zip(degrees)
        .map(|(&z, &d)| Weight::equality(z, d))
        .collect()
}

/// Equality polynomial evaluated at arbitrary
/// extension-field points.
pub fn eq_eval(a: &[E], b: &[E]) -> Result<E, &'static str> {
    if a.len() != b.len() {
        return Err("BATT: point length mismatch");
    }

    Ok(a.iter().zip(b).fold(E::ONE, |s, (&x, &y)| {
        s * (x * y + (E::ONE - x) * (E::ONE - y))
    }))
}

/// A BATT claim's public column point, target
/// and symbolic mask form.
/// Row-weight tensors remain external.
#[derive(Debug, Clone)]
pub struct BattInput {
    pub psi: Vec<E>,
    pub target: E,
    pub masks: Vec<MaskTerm>,
}

pub struct BattClaim {
    chi: Vec<E>,
    psi: Vec<Vec<E>>,
    pub target: E,
    pub masks: Vec<MaskTerm>,
    pub weights: Vec<Weight>,
}

impl BattClaim {
    /// Algebraic part of batt_claim().
    /// x is the authenticated BAT-sigma challenge.
    pub fn new(rows: Vec<BattInput>, x: E) -> Result<Self, &'static str> {
        let k = rows.first().ok_or("BATT: no rows")?.psi.len();

        if k == 0 {
            return Err("BATT: one-column matrix");
        }

        let mut b = Self {
            chi: Vec::new(),
            psi: Vec::new(),
            target: E::ZERO,
            masks: Vec::new(),
            weights: vec![Weight::plain(3)?; k],
        };

        let mut power = E::ONE;

        for r in rows {
            if r.psi.len() != k {
                return Err("BATT: inconsistent column shape");
            }

            b.target += power * r.target;
            b.masks.extend(scaled_masks(r.masks, power));
            b.chi.push(power);
            b.psi.push(r.psi);

            power *= x;
        }

        Ok(b)
    }

    /// S(point, W) = sum_j A_j(point) W_j(point).
    /// Returns A_0 followed by the kept-map weights.
    pub fn summand(&self, point: &[E]) -> Result<Vec<E>, &'static str> {
        let mut a = vec![E::ZERO];

        for (&chi, psi) in self.chi.iter().zip(&self.psi) {
            a.push(chi * eq_eval(psi, point)?);
        }

        Ok(a)
    }

    /// BATT uses PSC without shown maps or Y.
    /// This produces a reduction, not a proof verdict.
    pub fn reduce(&self, ch: &mut impl Channel) -> Result<Reduction, &'static str> {
        psc::reduce(
            ch,
            &self.weights,
            self.target,
            0,
            0,
            self.chi.len(),
            |point, ends| {
                if !ends.is_empty() {
                    return Err("BATT: unexpected shown maps");
                }
                self.summand(point)
            },
        )
    }

    /// Number of fresh hiding-polynomial coefficients.
    pub fn fresh_mask_count(&self) -> usize {
        1 + 2 * self.weights.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(x: u64) -> E {
        E::from_base(Fp::from_canonical(x).unwrap())
    }

    fn mask(index: u32, coeff: E) -> MaskTerm {
        MaskTerm {
            id: MaskId { oracle: 7, index },
            coeff,
        }
    }

    #[test]
    fn line_merges_values_and_masks() {
        let a = PointClaim {
            point: vec![e(3)],
            masks: vec![mask(0, e(2))],
            value: e(10),
        };
        let b = PointClaim {
            point: vec![e(3)],
            masks: vec![mask(1, e(4))],
            value: e(17),
        };

        let c = line(a, b, e(5)).unwrap();

        assert_eq!(c.point, [e(3), e(5)]);
        assert_eq!(c.value, e(45));
        assert_eq!(c.masks[0], mask(0, E::ZERO - e(8)));
        assert_eq!(c.masks[1], mask(1, e(20)));
    }

    #[test]
    fn line_rejects_mismatched_points() {
        let a = PointClaim {
            point: vec![E::ZERO],
            masks: vec![],
            value: e(2),
        };
        let mut b = a.clone();
        b.point[0] = E::ONE;

        assert!(line(a, b, e(3)).is_err());
    }

    #[test]
    fn equality_on_boolean_cube() {
        for i in 0..8 {
            let a: Vec<E> = (0..3).map(|j| e((i >> j) & 1)).collect();

            for k in 0..8 {
                let b: Vec<E> = (0..3).map(|j| e((k >> j) & 1)).collect();

                assert_eq!(
                    eq_eval(&a, &b).unwrap(),
                    if i == k { E::ONE } else { E::ZERO }
                );
            }
        }
    }

    #[test]
    fn point_weight_construction() {
        assert!(point_weights(&[e(3)], &[2, 3]).is_err());

        let w = point_weights(&[e(2)], &[3]).unwrap();

        assert_eq!(
            w[0].complete(&[e(3), e(5)], e(20)).unwrap(),
            [e(4), e(3), e(5)]
        );
    }

    #[test]
    fn batt_target_and_mask_batching() {
        let b = BattClaim::new(
            vec![
                BattInput {
                    psi: vec![E::ZERO, E::ONE],
                    target: e(10),
                    masks: vec![mask(0, e(2))],
                },
                BattInput {
                    psi: vec![E::ONE, E::ONE],
                    target: e(20),
                    masks: vec![mask(1, e(3))],
                },
            ],
            e(7),
        )
        .unwrap();

        assert_eq!(b.target, e(150));
        assert_eq!(b.masks, [mask(0, e(2)), mask(1, e(21))]);
        assert_eq!(b.fresh_mask_count(), 5);

        assert_eq!(
            b.summand(&[E::ZERO, E::ONE]).unwrap(),
            [E::ZERO, E::ONE, E::ZERO]
        );

        assert_eq!(
            b.summand(&[E::ONE, E::ONE]).unwrap(),
            [E::ZERO, E::ZERO, e(7)]
        );
    }

    #[test]
    fn batt_invalid_shapes() {
        assert!(BattClaim::new(vec![], e(3)).is_err());

        let a = BattInput {
            psi: vec![E::ONE],
            target: e(4),
            masks: vec![],
        };

        let mut b = a.clone();
        b.psi.push(E::ONE);

        assert!(BattClaim::new(vec![a, b], e(3)).is_err());
    }

    struct ToyChannel {
        step: usize,
    }

    impl Channel for ToyChannel {
        fn hiding_sum(&mut self) -> Result<E, &'static str> {
            assert_eq!(self.step, 0);
            self.step += 1;
            Ok(e(7))
        }

        fn epsilon(&mut self) -> Result<E, &'static str> {
            assert_eq!(self.step, 1);
            self.step += 1;
            Ok(e(2))
        }

        fn coefficients(&mut self, count: usize) -> Result<Vec<E>, &'static str> {
            assert_eq!(self.step, 2);
            assert_eq!(count, 2);
            self.step += 1;
            Ok(vec![e(3), e(5)])
        }

        fn challenge(&mut self, is_y: bool) -> Result<E, &'static str> {
            assert_eq!(self.step, 3);
            assert!(!is_y);
            self.step += 1;
            Ok(e(4))
        }

        fn end_values(&mut self, _: usize) -> Result<Vec<E>, &'static str> {
            Err("unexpected BATT end values")
        }
    }

    #[test]
    fn batt_connects_to_psc_kernel() {
        let b = BattClaim::new(
            vec![
                BattInput {
                    psi: vec![E::ZERO],
                    target: e(10),
                    masks: vec![],
                },
                BattInput {
                    psi: vec![E::ONE],
                    target: e(20),
                    masks: vec![],
                },
            ],
            e(3),
        )
        .unwrap();

        let mut ch = ToyChannel { step: 0 };
        let r = b.reduce(&mut ch).unwrap();

        // target = 10 + 3*20 = 70
        // running = 7 + 2*70 = 147
        // q = 3 + 136X + 5X^2
        // q(4) = 627
        assert_eq!(r.row_target, e(627));
        assert_eq!(r.point, [e(4)]);
        assert_eq!(r.fresh_hp, [e(1), e(4), e(16)]);
        assert_eq!(r.old_mask_factor, e(8));
        assert_eq!(r.kept_coefficients, [E::ZERO - e(6), e(24)]);
        assert!(r.ends.is_empty());
        assert_eq!(r.end_mask_factor, None);
        assert_eq!(ch.step, 4);
    }
}
