//! Product-tree and lookup tie arithmetic.
//! Upstream: blocks/iop/lkp.h, psc.h, line.h.
//! Pinned revision: 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c.
//!
//! Mask provenance and authenticated challenge ordering
//! remain obligations of the caller.

use flashprove_field::Ext3 as E;

use crate::psc::{self, Channel, Reduction};
use crate::psc_relations::{line, point_weights, MaskId, MaskTerm, PointClaim};

/// Product of the two shown maps.
pub fn product_summand(ends: &[E]) -> Result<Vec<E>, &'static str> {
    if ends.len() != 2 {
        return Err("PRODUCT: expected two shown maps");
    }

    Ok(vec![ends[0] * ends[1]])
}

/// First lookup tie:
/// Z - padding * P_next^2 * G = 0.
pub fn first_tie_summand(padding: E, ends: &[E]) -> Result<Vec<E>, &'static str> {
    if ends.len() != 3 {
        return Err("LKP: first tie arity");
    }

    Ok(vec![ends[0] - padding * ends[1] * ends[1] * ends[2]])
}

/// Later lookup ties:
/// P_next^2 * G = P_current.
pub fn tie_summand(ends: &[E]) -> Result<Vec<E>, &'static str> {
    if ends.len() != 2 {
        return Err("LKP: tie arity");
    }

    Ok(vec![ends[0] * ends[0] * ends[1]])
}

/// The Booleanity polynomial b^2-b.
pub fn bit_summand(ends: &[E]) -> Result<Vec<E>, &'static str> {
    if ends.len() != 1 {
        return Err("LKP: bit arity");
    }

    Ok(vec![ends[0] * ends[0] - ends[0]])
}

/// Table leaf relation:
/// 1 + b(alpha - 1 - table_value).
/// b is a kept map.
pub fn table_leaf_summand(alpha: E, table_value: E) -> Vec<E> {
    vec![E::ONE, alpha - E::ONE - table_value]
}

/// Reference product-tree level.
/// P[i] = child[i] * child[i+n].
pub fn parent_level(child: &[E]) -> Result<Vec<E>, &'static str> {
    if child.len() < 2 || !child.len().is_power_of_two() {
        return Err("PRODUCT: invalid level size");
    }

    let n = child.len() / 2;

    Ok((0..n).map(|i| child[i] * child[i + n]).collect())
}

/// A product-tree level reduced by PSC.
/// The input point fixes equality weights.
/// Two shown maps; degree two in the maps.
pub fn reduce_product(
    ch: &mut impl Channel,
    claim: &PointClaim,
) -> Result<Reduction, &'static str> {
    let weights = point_weights(&claim.point, &vec![3; claim.point.len()])?;

    psc::reduce(ch, &weights, claim.value, 2, 2, 0, |_, ends| {
        product_summand(ends)
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskRow {
    pub terms: Vec<MaskTerm>,
    pub target: E,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProductOutput {
    pub mask_row: MaskRow,
    pub next: PointClaim,
}

/// Finish a product-tree reduction by assigning
/// symbolic mask identities and merging the
/// two evaluation claims through LINE.
///
/// The LINE challenge must be authenticated and
/// generated after the PSC end values are fixed.
pub fn finish_product(
    input: PointClaim,
    reduction: Reduction,
    fresh: &[MaskId],
    rho: E,
) -> Result<ProductOutput, &'static str> {
    if reduction.point.len() != input.point.len()
        || reduction.ends.len() != 2
        || !reduction.kept_coefficients.is_empty()
    {
        return Err("PRODUCT: incompatible reduction");
    }

    let beta = reduction
        .end_mask_factor
        .ok_or("PRODUCT: missing Y challenge")?;

    if beta == E::ZERO {
        return Err("PRODUCT: zero Y challenge");
    }

    let n = reduction.fresh_hp.len();

    if fresh.len() != n + 2 {
        return Err("PRODUCT: wrong mask count");
    }

    for (i, id) in fresh.iter().enumerate() {
        if fresh[..i].contains(id) || input.masks.iter().any(|m| m.id == *id) {
            return Err("PRODUCT: repeated fresh mask");
        }
    }

    let mut terms: Vec<MaskTerm> = fresh[..n]
        .iter()
        .zip(&reduction.fresh_hp)
        .map(|(&id, &coeff)| MaskTerm { id, coeff })
        .collect();

    terms.extend(input.masks.into_iter().map(|mut m| {
        m.coeff *= reduction.old_mask_factor;
        m
    }));

    let half0 = PointClaim {
        point: reduction.point.clone(),
        masks: vec![MaskTerm {
            id: fresh[n],
            coeff: beta,
        }],
        value: reduction.ends[0],
    };

    let half1 = PointClaim {
        point: reduction.point,
        masks: vec![MaskTerm {
            id: fresh[n + 1],
            coeff: beta,
        }],
        value: reduction.ends[1],
    };

    Ok(ProductOutput {
        mask_row: MaskRow {
            terms,
            target: reduction.row_target,
        },
        next: line(half0, half1, rho)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(x: u64) -> E {
        E::from_base(Fp::from_canonical(x).unwrap())
    }

    fn id(index: u32) -> MaskId {
        MaskId { oracle: 7, index }
    }

    #[test]
    fn product_tree_levels() {
        let v = [e(2), e(3), e(5), e(7)];

        let p = parent_level(&v).unwrap();

        assert_eq!(p, [e(10), e(21)]);
        assert_eq!(parent_level(&p).unwrap(), [e(210)]);
    }

    #[test]
    fn malformed_tree_shape() {
        assert!(parent_level(&[]).is_err());
        assert!(parent_level(&[E::ONE]).is_err());
        assert!(parent_level(&[E::ONE; 3]).is_err());
    }

    #[test]
    fn lookup_tie_formulas() {
        assert_eq!(
            first_tie_summand(e(2), &[e(90), e(3), e(5)]).unwrap(),
            [E::ZERO]
        );

        assert_eq!(tie_summand(&[e(3), e(5)]).unwrap(), [e(45)]);

        assert!(first_tie_summand(e(2), &[e(3)]).is_err());
    }

    #[test]
    fn bit_and_table_leaves() {
        assert_eq!(bit_summand(&[E::ZERO]).unwrap(), [E::ZERO]);
        assert_eq!(bit_summand(&[E::ONE]).unwrap(), [E::ZERO]);
        assert_eq!(bit_summand(&[e(2)]).unwrap(), [e(2)]);

        let a = table_leaf_summand(e(19), e(7));

        assert_eq!(a, [E::ONE, e(11)]);

        assert_eq!(a[0] + a[1] * E::ZERO, E::ONE);
        assert_eq!(a[0] + a[1] * E::ONE, e(12));
    }

    fn input() -> PointClaim {
        PointClaim {
            point: vec![e(2)],
            masks: vec![MaskTerm {
                id: id(0),
                coeff: e(3),
            }],
            value: e(100),
        }
    }

    fn reduction() -> Reduction {
        Reduction {
            point: vec![e(4)],
            fresh_hp: vec![e(5), e(6)],
            old_mask_factor: e(7),
            kept_coefficients: vec![],
            row_target: e(20),
            ends: vec![e(10), e(15)],
            end_mask_factor: Some(e(8)),
        }
    }

    #[test]
    fn product_output_mask_propagation() {
        let r = finish_product(input(), reduction(), &[id(1), id(2), id(3), id(4)], e(3)).unwrap();

        assert_eq!(r.mask_row.target, e(20));
        assert_eq!(r.mask_row.terms.len(), 3);
        assert_eq!(r.mask_row.terms[2].coeff, e(21));

        assert_eq!(r.next.point, [e(4), e(3)]);
        assert_eq!(r.next.value, e(25));
        assert_eq!(r.next.masks[0].coeff, E::ZERO - e(16));
        assert_eq!(r.next.masks[1].coeff, e(24));
    }

    #[test]
    fn fresh_mask_reuse_rejected() {
        assert!(
            finish_product(input(), reduction(), &[id(1), id(1), id(3), id(4)], e(3),).is_err()
        );

        assert!(
            finish_product(input(), reduction(), &[id(0), id(2), id(3), id(4)], e(3),).is_err()
        );

        assert!(finish_product(input(), reduction(), &[id(1), id(2)], e(3),).is_err());
    }

    struct RootChannel {
        step: usize,
    }

    impl Channel for RootChannel {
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
            Ok(vec![e(3), e(4)])
        }

        fn challenge(&mut self, is_y: bool) -> Result<E, &'static str> {
            assert_eq!(self.step, 3);
            assert!(is_y);
            self.step += 1;
            Ok(e(5))
        }

        fn end_values(&mut self, count: usize) -> Result<Vec<E>, &'static str> {
            assert_eq!(self.step, 4);
            assert_eq!(count, 2);
            self.step += 1;
            Ok(vec![e(6), e(8)])
        }
    }

    #[test]
    fn root_product_psc_reduction() {
        let claim = PointClaim {
            point: vec![],
            masks: vec![],
            value: e(10),
        };

        let mut ch = RootChannel { step: 0 };

        let r = reduce_product(&mut ch, &claim).unwrap();

        // running=7+2*10=27
        // q(Y)=27+3Y+4Y^2
        // q(5)=142
        // row_target=142-2*6*8=46

        assert_eq!(r.row_target, e(46));
        assert_eq!(r.fresh_hp, [E::ONE, e(5), e(25)]);
        assert_eq!(r.end_mask_factor, Some(e(5)));
        assert_eq!(r.ends, [e(6), e(8)]);
        assert_eq!(ch.step, 5);

        let out = finish_product(claim, r, &[id(1), id(2), id(3), id(4), id(5)], e(3)).unwrap();

        assert_eq!(out.next.point, [e(3)]);
        assert_eq!(out.next.value, e(12));
        assert_eq!(out.mask_row.target, e(46));
    }
}
