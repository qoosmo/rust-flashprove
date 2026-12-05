//! Attention-specific variable-degree sumcheck.
//!
//! Upstream:
//! verifier/src/vf_sumcheck_attention.h: scdIn
//! verifier/src/vf_sumcheck_receive.h: NODES, roundIn
//! prover/attn/plan_rounds.h: attention_scd
//!
//! Revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! NODES transmits monomial coefficients,
//! omitting the coefficient of degree one.
//!
//! This constructs an outstanding affine equation,
//! not a final verification verdict.

use flashprove_field::Ext3 as E;

use crate::hidden::{reduce_mask_only, Affine, HiddenSlots};
use crate::psc::{self, Channel, Weight};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScdShape {
    pub degrees: Vec<usize>,
    pub degree_y: usize,
    pub endpoints: usize,
}

impl ScdShape {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.degrees.iter().any(|&d| !(1..=64).contains(&d)) {
            return Err("SCD: invalid X degree");
        }

        if self.degree_y == 0 || self.degree_y > 64 || self.endpoints == 0 {
            return Err("SCD: invalid endpoint shape");
        }

        Ok(())
    }

    pub fn hp_slots(&self) -> Result<usize, &'static str> {
        self.validate()?;

        self.degrees
            .iter()
            .try_fold(1_usize + self.degree_y, |n, &d| {
                n.checked_add(d).ok_or("SCD: hiding slot overflow")
            })
    }

    pub fn slots(&self) -> Result<usize, &'static str> {
        self.hp_slots()?
            .checked_add(self.endpoints)
            .ok_or("SCD: slot count overflow")
    }
}

/// Construct the exact attention SCD shape.
///
/// Variable order:
///   lt key-token bits,
///   lgk key-value-head bits,
///   lt query-token bits.
///
/// Endpoint order:
///   Lam key values,
///   pairs * lt index-bit values.
pub fn attention_shape(
    lt: usize,
    lgk: usize,
    pairs: usize,
    layers: usize,
) -> Result<ScdShape, &'static str> {
    if lt == 0 || pairs == 0 || layers == 0 {
        return Err("SCD: invalid attention geometry");
    }

    let head_degree = lt.checked_add(2).ok_or("SCD: degree overflow")?;

    let query_degree = lt.checked_add(1).ok_or("SCD: degree overflow")?;

    if head_degree > 64 {
        return Err("SCD: attention degree too large");
    }

    let count = lt
        .checked_mul(2)
        .and_then(|v| v.checked_add(lgk))
        .ok_or("SCD: variable count overflow")?;

    let endpoints = pairs
        .checked_mul(lt)
        .and_then(|v| v.checked_add(layers))
        .ok_or("SCD: endpoint count overflow")?;

    let mut degrees = Vec::new();

    degrees
        .try_reserve_exact(count)
        .map_err(|_| "SCD: variable allocation failed")?;

    degrees.extend(std::iter::repeat_n(2, lt));

    degrees.extend(std::iter::repeat_n(head_degree, lgk));

    degrees.extend(std::iter::repeat_n(query_degree, lt));

    let shape = ScdShape {
        degrees,
        degree_y: query_degree,
        endpoints,
    };

    shape.validate()?;

    Ok(shape)
}

#[derive(Debug)]
pub struct Scd {
    pub point: Vec<E>,
    pub first_slot: u32,
    pub end_first: u32,
    pub next_slot: u32,
    pub endpoints: usize,
    pub row: Affine,
}

impl Scd {
    pub fn endpoint(&self, index: usize) -> Result<Affine, &'static str> {
        if index >= self.endpoints {
            return Err("SCD: endpoint out of range");
        }

        let offset = u32::try_from(index).map_err(|_| "SCD: endpoint overflow")?;

        let slot = self
            .end_first
            .checked_add(offset)
            .ok_or("SCD: endpoint overflow")?;

        if slot >= self.next_slot {
            return Err("SCD: endpoint outside slots");
        }

        Ok(Affine::slot(slot))
    }

    pub fn key(&self, layer: usize, layers: usize) -> Result<Affine, &'static str> {
        if layer >= layers || layers > self.endpoints {
            return Err("SCD: invalid key endpoint");
        }

        self.endpoint(layer)
    }

    pub fn index_bit(
        &self,
        pair: usize,
        bit: usize,
        lt: usize,
        layers: usize,
    ) -> Result<Affine, &'static str> {
        if bit >= lt || lt == 0 {
            return Err("SCD: invalid bit coordinate");
        }

        let offset = pair
            .checked_mul(lt)
            .and_then(|v| v.checked_add(bit))
            .and_then(|v| v.checked_add(layers))
            .ok_or("SCD: index endpoint overflow")?;

        self.endpoint(offset)
    }
}

/// Execute the existing PSC kernel using
/// per-variable degree bounds.
///
/// The caller supplies the public evaluation
/// of the endpoint polynomial.
///
/// Endpoint-to-array ties remain mandatory.
pub fn reduce_scd(
    channel: &mut impl Channel,
    slots: &mut HiddenSlots,
    first: u32,
    start: &Affine,
    shape: &ScdShape,
    summand: impl FnOnce(&[E], &[E]) -> Result<E, &'static str>,
) -> Result<Scd, &'static str> {
    shape.validate()?;

    let hp = shape.hp_slots()?;
    let count = shape.slots()?;

    let end_first = first
        .checked_add(u32::try_from(hp).map_err(|_| "SCD: slot overflow")?)
        .ok_or("SCD: slot overflow")?;

    let expected_next = first
        .checked_add(u32::try_from(count).map_err(|_| "SCD: slot overflow")?)
        .ok_or("SCD: slot overflow")?;

    let vars = shape
        .degrees
        .iter()
        .map(|&d| Weight::plain(d + 1))
        .collect::<Result<Vec<_>, _>>()?;

    let target = slots.public_part(start)?;

    let reduction = psc::reduce(
        channel,
        &vars,
        target,
        shape.endpoints,
        shape.degree_y,
        0,
        |r, ends| Ok(vec![summand(r, ends)?]),
    )?;

    if reduction.point.len() != shape.degrees.len()
        || reduction.fresh_hp.len() != hp
        || reduction.ends.len() != shape.endpoints
    {
        return Err("SCD: reduction inventory mismatch");
    }

    let (row, next_slot) = reduce_mask_only(slots, first, start, &reduction)?;

    if next_slot != expected_next {
        return Err("SCD: final slot mismatch");
    }

    Ok(Scd {
        point: reduction.point,
        first_slot: first,
        end_first,
        next_slot,
        endpoints: shape.endpoints,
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
        malformed: bool,
    }

    impl Toy {
        fn new() -> Self {
            Self {
                at: 0,
                beta: e(5),
                malformed: false,
            }
        }

        fn advance(&mut self, n: usize) {
            assert_eq!(self.at, n);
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
                    assert_eq!(count, 2);

                    if self.malformed {
                        return Ok(vec![e(3)]);
                    }

                    // Degree 2: q0, q2.
                    Ok(vec![e(3), e(5)])
                }
                4 => {
                    self.advance(4);
                    assert_eq!(count, 4);

                    // Degree 4: q0, q2, q3, q4.
                    Ok(vec![e(11), e(13), e(17), e(19)])
                }
                6 => {
                    self.advance(6);
                    assert_eq!(count, 3);

                    // Y: q1, q2, q3.
                    Ok(vec![e(23), e(29), e(31)])
                }
                _ => Err("unexpected coefficients"),
            }
        }

        fn challenge(&mut self, is_y: bool) -> Result<E, &'static str> {
            match self.at {
                3 => {
                    assert!(!is_y);
                    self.advance(3);
                    Ok(e(3))
                }
                5 => {
                    assert!(!is_y);
                    self.advance(5);
                    Ok(e(4))
                }
                7 => {
                    assert!(is_y);
                    self.advance(7);
                    Ok(self.beta)
                }
                _ => Err("unexpected challenge"),
            }
        }

        fn end_values(&mut self, count: usize) -> Result<Vec<E>, &'static str> {
            self.advance(8);

            if count != 3 {
                return Err("unexpected end count");
            }

            Ok(vec![e(7), e(11), e(13)])
        }
    }

    fn shape() -> ScdShape {
        ScdShape {
            degrees: vec![2, 4],
            degree_y: 3,
            endpoints: 3,
        }
    }

    fn endpoint_eval(r: &[E], ends: &[E]) -> Result<E, &'static str> {
        assert_eq!(r, [e(3), e(4)]);
        assert_eq!(ends, [e(7), e(11), e(13)]);

        Ok(ends[0] * ends[1] * ends[2])
    }

    #[test]
    fn exact_attention_degree_vector() {
        let s = attention_shape(3, 2, 4, 2).unwrap();

        assert_eq!(s.degrees, [2, 2, 2, 5, 5, 4, 4, 4]);

        assert_eq!(s.degree_y, 4);
        assert_eq!(s.endpoints, 14);
        assert_eq!(s.hp_slots().unwrap(), 33);
        assert_eq!(s.slots().unwrap(), 47);
    }

    #[test]
    fn exact_slot_inventory() {
        let s = shape();

        assert_eq!(s.hp_slots().unwrap(), 10);
        assert_eq!(s.slots().unwrap(), 13);
    }

    #[test]
    fn invalid_degree_bounds_rejected() {
        for d in [0, 65, usize::MAX] {
            let mut s = shape();
            s.degrees[0] = d;

            assert!(s.validate().is_err());
        }

        let mut s = shape();

        s.degree_y = 0;
        assert!(s.validate().is_err());

        s.degree_y = 3;
        s.endpoints = 0;
        assert!(s.validate().is_err());
    }

    #[test]
    fn invalid_geometry_rejected() {
        assert!(attention_shape(0, 1, 1, 1).is_err());
        assert!(attention_shape(63, 1, 1, 1).is_err());
        assert!(attention_shape(3, 1, 0, 1).is_err());
        assert!(attention_shape(3, 1, 1, 0).is_err());

        assert!(attention_shape(3, 1, usize::MAX, 1).is_err());
    }

    #[test]
    fn exact_variable_degree_reduction() {
        let mut ch = Toy::new();
        let mut slots = HiddenSlots::new(32);

        slots.hide(0, e(31), e(3)).unwrap();

        let s = reduce_scd(
            &mut ch,
            &mut slots,
            1,
            &Affine::slot(0),
            &shape(),
            endpoint_eval,
        )
        .unwrap();

        assert_eq!(ch.at, 9);
        assert_eq!(s.point, [e(3), e(4)]);
        assert_eq!(s.end_first, 11);
        assert_eq!(s.next_slot, 14);

        // Independent direct recurrence.
        //
        // t0 = 7 + 2*31 = 69
        //
        // qX = 3 + 58X + 5X^2
        // t1 = qX(3) = 222
        //
        // qZ = 11 + 151Z + 13Z^2
        //      + 17Z^3 + 19Z^4
        // t2 = qZ(4) = 6775
        //
        // qY = 6775 + 23Y + 29Y^2 + 31Y^3
        // t3 = qY(5) = 11490

        let t0 = e(69);

        let qx1 = t0 - e(6) - e(5);

        let t1 = e(3) + qx1 * e(3) + e(5) * e(9);

        assert_eq!(t1, e(222));

        let qz1 = t1 - e(22) - e(13) - e(17) - e(19);

        let t2 = e(11) + qz1 * e(4) + e(13) * e(16) + e(17) * e(64) + e(19) * e(256);

        assert_eq!(t2, e(6775));

        let t3 = t2 + e(23) * e(5) + e(29) * e(25) + e(31) * e(125);

        assert_eq!(t3, e(11490));

        let expected = e(2) * e(7) * e(11) * e(13) - t3;

        let row = slots.materialize(&s.row).unwrap();

        assert_eq!(row.constant, expected);

        // eps * rX * rZ * hidden factor.
        assert_eq!(row.coefficients[&0], e(72));

        // X and X^2 multiplied by rZ;
        // Z through Z^4;
        // 1, Y, Y^2, Y^3.
        let hp = [12_u64, 36, 4, 16, 64, 256, 1, 5, 25, 125];

        for (i, n) in hp.into_iter().enumerate() {
            assert_eq!(row.coefficients[&(1 + i as u32)], e(n),);
        }

        assert_eq!(row.coefficients.len(), 11);

        slots.require_initialized(14).unwrap();
    }

    #[test]
    fn endpoint_mask_and_index_mapping() {
        let mut ch = Toy::new();
        let mut slots = HiddenSlots::new(32);

        let s = reduce_scd(
            &mut ch,
            &mut slots,
            0,
            &Affine::constant(e(31)),
            &shape(),
            endpoint_eval,
        )
        .unwrap();

        let key = s.key(0, 1).unwrap();

        let bit = s.index_bit(0, 1, 2, 1).unwrap();

        let k = slots.materialize(&key).unwrap();
        let b = slots.materialize(&bit).unwrap();

        assert_eq!(k.constant, e(7));
        assert_eq!(b.constant, e(13));

        assert_eq!(k.coefficients[&10], E::ZERO - e(5),);

        assert_eq!(b.coefficients[&12], E::ZERO - e(5),);

        assert!(s.endpoint(3).is_err());
        assert!(s.key(1, 1).is_err());
        assert!(s.index_bit(0, 2, 2, 1).is_err());
    }

    #[test]
    fn malformed_round_rejected() {
        let mut ch = Toy::new();
        ch.malformed = true;

        let mut slots = HiddenSlots::new(32);

        assert!(reduce_scd(
            &mut ch,
            &mut slots,
            0,
            &Affine::constant(e(31)),
            &shape(),
            endpoint_eval,
        )
        .is_err());

        assert!(slots.shown(0).is_err());
    }

    #[test]
    fn zero_y_rejected() {
        let mut ch = Toy::new();
        ch.beta = E::ZERO;

        let mut slots = HiddenSlots::new(32);

        assert!(reduce_scd(
            &mut ch,
            &mut slots,
            0,
            &Affine::constant(e(31)),
            &shape(),
            endpoint_eval,
        )
        .is_err());

        assert!(slots.shown(0).is_err());
    }

    #[test]
    fn slot_collision_rejected() {
        let mut ch = Toy::new();

        let mut slots = HiddenSlots::new(32);
        slots.hide(7, e(41), E::ONE).unwrap();

        assert!(reduce_scd(
            &mut ch,
            &mut slots,
            0,
            &Affine::constant(e(31)),
            &shape(),
            endpoint_eval,
        )
        .is_err());

        assert!(slots.shown(0).is_err());
        assert_eq!(slots.shown(7).unwrap(), e(41));
    }

    #[test]
    fn endpoint_evaluator_failure_rejected() {
        let mut ch = Toy::new();
        let mut slots = HiddenSlots::new(32);

        assert!(reduce_scd(
            &mut ch,
            &mut slots,
            0,
            &Affine::constant(e(31)),
            &shape(),
            |_, _| Err("invalid endpoint polynomial"),
        )
        .is_err());

        assert!(slots.shown(0).is_err());
    }
}
