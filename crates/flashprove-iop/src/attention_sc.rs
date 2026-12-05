//! Attention-specific PSC adapter.
//!
//! Upstream:
//! verifier/src/vf_sumcheck_attention.h
//! sc3In, sc3A, sc3B, sc3Row.
//!
//! Revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! This produces an outstanding affine equation.
//! Every endpoint must still be tied to its source map.

use flashprove_field::Ext3 as E;

use crate::hidden::{reduce_mask_only, Affine, HiddenSlots};
use crate::psc::{self, Channel, Weight};

#[derive(Debug)]
pub struct Sc3 {
    pub point: Vec<E>,
    pub first_slot: u32,
    pub end_first: u32,
    pub next_slot: u32,
    pub pairs: usize,
    pub row: Affine,
}

impl Sc3 {
    fn endpoint(&self, pair: usize, side: usize) -> Result<Affine, &'static str> {
        if pair >= self.pairs || side > 1 {
            return Err("SC3: endpoint outside pair inventory");
        }

        let offset = pair
            .checked_mul(2)
            .and_then(|v| v.checked_add(side))
            .ok_or("SC3: endpoint overflow")?;

        let offset = u32::try_from(offset).map_err(|_| "SC3: endpoint overflow")?;

        let slot = self
            .end_first
            .checked_add(offset)
            .ok_or("SC3: endpoint overflow")?;

        if slot >= self.next_slot {
            return Err("SC3: endpoint outside slot range");
        }

        Ok(Affine::slot(slot))
    }

    pub fn a(&self, pair: usize) -> Result<Affine, &'static str> {
        self.endpoint(pair, 0)
    }

    pub fn b(&self, pair: usize) -> Result<Affine, &'static str> {
        self.endpoint(pair, 1)
    }
}

/// Number of hidden slots consumed by SC3.
///
/// 1 hiding sum
/// + 3 coefficients per ordinary round
/// + 2 coefficients for the Y round
/// + 2 endpoint values per pair.
///
/// This count concerns mask slots, not the
/// number of transcript rounds.
pub fn sc3_slots(variables: usize, pairs: usize) -> Result<usize, &'static str> {
    if pairs == 0 {
        return Err("SC3: empty pair inventory");
    }

    let x = variables.checked_mul(3).ok_or("SC3: slot count overflow")?;

    let ends = pairs.checked_mul(2).ok_or("SC3: endpoint count overflow")?;

    x.checked_add(3)
        .and_then(|v| v.checked_add(ends))
        .ok_or("SC3: slot count overflow")
}

/// Evaluate the public weighted endpoint product.
pub fn endpoint_product(weights: &[E], shown: &[E]) -> Result<E, &'static str> {
    if weights.is_empty() || weights.len().checked_mul(2) != Some(shown.len()) {
        return Err("SC3: invalid endpoint arity");
    }

    Ok(weights
        .iter()
        .zip(shown.chunks_exact(2))
        .fold(E::ZERO, |s, (&w, pair)| s + w * pair[0] * pair[1]))
}

pub struct Sc3Shape {
    pub variables: usize,
    pub pairs: usize,
}

/// Read SC3 using the existing native PSC kernel.
///
/// `weights` computes W_b(r) from the caller's
/// public geometry and the actual transcript point.
///
/// No endpoint value is accepted as its map value
/// until the caller adds the corresponding tie.
pub fn reduce_sc3(
    channel: &mut impl Channel,
    slots: &mut HiddenSlots,
    first: u32,
    start: &Affine,
    shape: Sc3Shape,
    weights: impl FnOnce(&[E]) -> Result<Vec<E>, &'static str>,
) -> Result<Sc3, &'static str> {
    let count = sc3_slots(shape.variables, shape.pairs)?;

    let expected_next = first
        .checked_add(u32::try_from(count).map_err(|_| "SC3: slot count overflow")?)
        .ok_or("SC3: slot range overflow")?;

    let shown = shape
        .pairs
        .checked_mul(2)
        .ok_or("SC3: endpoint count overflow")?;

    let vars = (0..shape.variables)
        .map(|_| Weight::plain(4))
        .collect::<Result<Vec<_>, _>>()?;

    let target = slots.public_part(start)?;

    let reduction = psc::reduce(channel, &vars, target, shown, 2, 0, |r, v| {
        let w = weights(r)?;

        if w.len() != shape.pairs {
            return Err("SC3: weight count mismatch");
        }

        Ok(vec![endpoint_product(&w, v)?])
    })?;

    let expected_hp = shape
        .variables
        .checked_mul(3)
        .and_then(|v| v.checked_add(3))
        .ok_or("SC3: hiding coefficient count overflow")?;

    if reduction.point.len() != shape.variables
        || reduction.ends.len() != shown
        || reduction.fresh_hp.len() != expected_hp
    {
        return Err("SC3: reduction inventory mismatch");
    }

    let end_first = first
        .checked_add(u32::try_from(expected_hp).map_err(|_| "SC3: hiding slot overflow")?)
        .ok_or("SC3: hiding slot overflow")?;

    let (row, next_slot) = reduce_mask_only(slots, first, start, &reduction)?;

    if next_slot != expected_next {
        return Err("SC3: final slot mismatch");
    }

    Ok(Sc3 {
        point: reduction.point,
        first_slot: first,
        end_first,
        next_slot,
        pairs: shape.pairs,
        row,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(n: u64) -> E {
        E::from_base(Fp::from_canonical(n).unwrap())
    }

    struct Toy {
        at: usize,
        beta: E,
    }

    impl Toy {
        fn advance(&mut self, expected: usize) {
            assert_eq!(self.at, expected);
            self.at += 1;
        }
    }

    impl Channel for Toy {
        fn hiding_sum(&mut self) -> Result<E, &'static str> {
            self.advance(0);
            Ok(e(7))
        }

        fn epsilon(&mut self) -> Result<E, &'static str> {
            self.advance(1);
            Ok(e(2))
        }

        fn coefficients(&mut self, count: usize) -> Result<Vec<E>, &'static str> {
            match self.at {
                2 => {
                    self.advance(2);
                    assert_eq!(count, 3);

                    // q0, q2, q3
                    Ok(vec![e(3), e(5), e(7)])
                }
                4 => {
                    self.advance(4);
                    assert_eq!(count, 2);

                    // q1, q2
                    Ok(vec![e(11), e(13)])
                }
                _ => Err("unexpected coefficients"),
            }
        }

        fn challenge(&mut self, is_y: bool) -> Result<E, &'static str> {
            if is_y {
                self.advance(5);
                Ok(self.beta)
            } else {
                self.advance(3);
                Ok(e(4))
            }
        }

        fn end_values(&mut self, count: usize) -> Result<Vec<E>, &'static str> {
            self.advance(6);

            if count != 4 {
                return Err("unexpected endpoints");
            }

            Ok(vec![e(17), e(19), e(23), e(29)])
        }
    }

    #[test]
    fn exact_slot_counts() {
        assert_eq!(sc3_slots(0, 1).unwrap(), 5);
        assert_eq!(sc3_slots(1, 2).unwrap(), 10);
        assert_eq!(sc3_slots(9, 4).unwrap(), 38);

        assert!(sc3_slots(1, 0).is_err());
        assert!(sc3_slots(usize::MAX, 1).is_err());
    }

    #[test]
    fn exact_weighted_endpoint_product() {
        let w = [e(2), e(3)];
        let v = [e(5), e(7), e(11), e(13)];

        assert_eq!(endpoint_product(&w, &v).unwrap(), e(499));
    }

    #[test]
    fn malformed_endpoint_product_rejected() {
        assert!(endpoint_product(&[e(2)], &[e(5)]).is_err());

        assert!(endpoint_product(&[], &[]).is_err());
    }

    #[test]
    fn exact_sc3_affine_reduction() {
        let mut channel = Toy { at: 0, beta: e(6) };

        let mut slots = HiddenSlots::new(32);

        // Hidden initial target = 31 - 3*m0.
        slots.hide(0, e(31), e(3)).unwrap();

        let s = reduce_sc3(
            &mut channel,
            &mut slots,
            1,
            &Affine::slot(0),
            Sc3Shape {
                variables: 1,
                pairs: 2,
            },
            |r| {
                assert_eq!(r, [e(4)]);
                Ok(vec![e(2), e(3)])
            },
        )
        .unwrap();

        assert_eq!(channel.at, 7);
        assert_eq!(s.first_slot, 1);
        assert_eq!(s.end_first, 7);
        assert_eq!(s.next_slot, 11);
        assert_eq!(s.pairs, 2);

        // Initial running value:
        // 7 + 2*31 = 69.
        //
        // q_X(0) + q_X(1) = 69.
        // q_X = 3 + 51X + 5X^2 + 7X^3.
        // q_X(4) = 735.
        //
        // q_Y = 735 + 11Y + 13Y^2.
        // q_Y(6) = 1269.
        //
        // A = 2*17*19 + 3*23*29 = 2647.
        // row_target = 1269 - 2*2647 = -4025.
        //
        // The settled affine constant is 4025.

        let row = slots.materialize(&s.row).unwrap();

        assert_eq!(row.constant, e(4025));

        // Old mask factor = eps * gamma_X = 8.
        // Old hidden factor = 3.
        assert_eq!(row.coefficients[&0], e(24));

        // Hiding weights:
        // X, X^2, X^3, 1, Y, Y^2.
        for (i, expected) in [4_u64, 16, 64, 1, 6, 36].into_iter().enumerate() {
            assert_eq!(row.coefficients[&(1 + i as u32)], e(expected));
        }

        assert_eq!(row.coefficients.len(), 7);

        assert_eq!(slots.shown(7).unwrap(), e(17));
        assert_eq!(slots.shown(8).unwrap(), e(19));
        assert_eq!(slots.shown(9).unwrap(), e(23));
        assert_eq!(slots.shown(10).unwrap(), e(29));

        slots.require_initialized(11).unwrap();
    }

    #[test]
    fn endpoint_ties_have_correct_slots_and_masks() {
        let mut channel = Toy { at: 0, beta: e(6) };

        let mut slots = HiddenSlots::new(32);

        let s = reduce_sc3(
            &mut channel,
            &mut slots,
            0,
            &Affine::constant(e(31)),
            Sc3Shape {
                variables: 1,
                pairs: 2,
            },
            |_| Ok(vec![e(2), e(3)]),
        )
        .unwrap();

        let a = slots.materialize(&s.a(1).unwrap()).unwrap();

        let b = slots.materialize(&s.b(1).unwrap()).unwrap();

        assert_eq!(a.constant, e(23));
        assert_eq!(b.constant, e(29));

        assert_eq!(a.coefficients[&8], E::ZERO - e(6));

        assert_eq!(b.coefficients[&9], E::ZERO - e(6));

        assert!(s.a(2).is_err());
        assert!(s.b(2).is_err());
    }

    #[test]
    fn zero_y_challenge_rejected() {
        let mut channel = Toy {
            at: 0,
            beta: E::ZERO,
        };

        let mut slots = HiddenSlots::new(32);

        assert!(reduce_sc3(
            &mut channel,
            &mut slots,
            0,
            &Affine::constant(e(31)),
            Sc3Shape {
                variables: 1,
                pairs: 2,
            },
            |_| Ok(vec![e(2), e(3)]),
        )
        .is_err());

        assert!(slots.shown(0).is_err());
    }

    #[test]
    fn incorrect_public_weight_count_rejected() {
        let mut channel = Toy { at: 0, beta: e(6) };

        let mut slots = HiddenSlots::new(32);

        assert!(reduce_sc3(
            &mut channel,
            &mut slots,
            0,
            &Affine::constant(e(31)),
            Sc3Shape {
                variables: 1,
                pairs: 2,
            },
            |_| Ok(vec![e(2)]),
        )
        .is_err());

        assert!(slots.shown(0).is_err());
    }

    #[test]
    fn reused_mask_slots_rejected() {
        let mut channel = Toy { at: 0, beta: e(6) };

        let mut slots = HiddenSlots::new(32);

        slots.hide(5, e(41), E::ONE).unwrap();

        assert!(reduce_sc3(
            &mut channel,
            &mut slots,
            0,
            &Affine::constant(e(31)),
            Sc3Shape {
                variables: 1,
                pairs: 2,
            },
            |_| Ok(vec![e(2), e(3)]),
        )
        .is_err());

        assert!(slots.shown(0).is_err());

        assert_eq!(slots.shown(5).unwrap(), e(41));
    }
}
