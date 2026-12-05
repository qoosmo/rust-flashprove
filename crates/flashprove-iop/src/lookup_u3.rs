//! Lookup claims on the U3 evaluation vector.
//! Upstream: forestPlaneClaims(), forestPhiB(),
//! forestPhiP(), vf_layers_check.inc.
//!
//! Logical U3 indices, not physical commitment indices.
//! The caller must bind U3 and discharge the equations.

use std::collections::BTreeMap;

use flashprove_field::{Ext3 as E, Fp};

use crate::hidden::{Affine, HiddenSlots, MaskEquation};

#[derive(Debug, Clone, Copy)]
pub struct PlaneOffsets {
    pub tb0: u64,
    pub tb1: u64,
    pub tp: u64,
    pub columns: u64,
    pub total: u64,
}

impl PlaneOffsets {
    pub fn from_tail(total: u64, columns: u64) -> Result<Self, &'static str> {
        if columns == 0 {
            return Err("U3: empty plane table");
        }

        let suffix = columns.checked_mul(3).ok_or("U3: suffix overflow")?;

        let tb0 = total
            .checked_sub(suffix)
            .ok_or("U3: insufficient vector length")?;

        let tb1 = tb0 + columns;
        let tp = tb1 + columns;

        Ok(Self {
            tb0,
            tb1,
            tp,
            columns,
            total,
        })
    }

    pub fn index(&self, table: usize, column: u64) -> Result<u64, &'static str> {
        if column >= self.columns {
            return Err("U3: column outside table");
        }

        let first = match table {
            0 => self.tb0,
            1 => self.tb1,
            2 => self.tp,
            _ => return Err("U3: unknown plane table"),
        };

        let index = first.checked_add(column).ok_or("U3: index overflow")?;

        if index >= self.total {
            return Err("U3: index outside vector");
        }

        Ok(index)
    }
}

#[derive(Debug, Clone)]
pub struct U3Equation {
    pub hidden: Affine,
    pub entries: BTreeMap<u64, E>,
}

impl U3Equation {
    pub fn new(hidden: Affine) -> Self {
        Self {
            hidden,
            entries: BTreeMap::new(),
        }
    }

    pub fn add_entry(&mut self, index: u64, coefficient: E) {
        let c = self.entries.entry(index).or_insert(E::ZERO);

        *c += coefficient;

        if *c == E::ZERO {
            self.entries.remove(&index);
        }
    }

    pub fn add_scaled(&mut self, other: &Self, scale: E) {
        self.hidden.add_scaled(&other.hidden, scale);

        for (&index, &coefficient) in &other.entries {
            self.add_entry(index, coefficient * scale);
        }
    }

    pub fn materialize_masks(&self, slots: &HiddenSlots) -> Result<MaskEquation, &'static str> {
        slots.materialize(&self.hidden)
    }
}

#[derive(Debug)]
pub struct PlaneClaims {
    pub leaves: U3Equation,
    pub bits: U3Equation,
    pub count: U3Equation,
}

pub fn claims(
    offsets: &PlaneOffsets,
    leaf_mask: Affine,
    leaf_scale: E,
    bit_slot: u32,
    w0: &[E],
    w1: &[E],
    real_keys: u64,
) -> Result<PlaneClaims, &'static str> {
    let n = usize::try_from(offsets.columns).map_err(|_| "U3: excessive columns")?;

    if w0.len() != n || w1.len() != n {
        return Err("U3: plane weight shape");
    }

    for w in [w0, w1] {
        let sum = w.iter().copied().fold(E::ZERO, |a, b| a + b);

        if sum != E::ONE {
            return Err("U3: invalid plane weights");
        }
    }

    let target = E::from_base(Fp::from_canonical(real_keys).map_err(|_| "U3: key count overflow")?);

    let mut leaves = U3Equation::new(leaf_mask);

    let mut bits = U3Equation::new(Affine::slot(bit_slot));

    let mut count = U3Equation::new(Affine::constant(E::ZERO - target));

    for c in 0..n {
        leaves.add_entry(offsets.index(0, c as u64)?, leaf_scale * w0[c]);

        bits.add_entry(offsets.index(1, c as u64)?, E::ZERO - w1[c]);

        count.add_entry(offsets.index(2, c as u64)?, E::ONE);
    }

    Ok(PlaneClaims {
        leaves,
        bits,
        count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(n: u64) -> E {
        E::from_base(Fp::from_canonical(n).unwrap())
    }

    #[test]
    fn exact_reference_offsets() {
        let p = PlaneOffsets::from_tail(167328, 2048).unwrap();

        assert_eq!(p.tb0, 161184);
        assert_eq!(p.tb1, 163232);
        assert_eq!(p.tp, 165280);

        assert_eq!(p.index(2, 2047).unwrap(), 167327);
    }

    #[test]
    fn invalid_offsets_rejected() {
        assert!(PlaneOffsets::from_tail(5, 2).is_err());

        assert!(PlaneOffsets::from_tail(0, 0).is_err());

        assert!(PlaneOffsets::from_tail(u64::MAX, u64::MAX).is_err());

        let p = PlaneOffsets::from_tail(100, 4).unwrap();

        assert!(p.index(0, 4).is_err());
        assert!(p.index(3, 0).is_err());
    }

    #[test]
    fn exact_plane_claim_signs() {
        let p = PlaneOffsets::from_tail(100, 2).unwrap();

        let w = [e(2), E::ONE - e(2)];

        let c = claims(&p, Affine::constant(e(7)), e(3), 9, &w, &w, 11).unwrap();

        assert_eq!(c.leaves.hidden.constant, e(7));

        assert_eq!(c.leaves.entries[&94], e(6));

        assert_eq!(c.bits.hidden.slots[&9], E::ONE);

        assert_eq!(c.bits.entries[&96], E::ZERO - e(2));

        assert_eq!(c.count.entries[&98], E::ONE);

        assert_eq!(c.count.entries[&99], E::ONE);

        assert_eq!(c.count.hidden.constant, E::ZERO - e(11));
    }

    #[test]
    fn invalid_weights_rejected() {
        let p = PlaneOffsets::from_tail(100, 2).unwrap();

        assert!(claims(&p, Affine::default(), E::ONE, 0, &[E::ONE], &[E::ONE], 11,).is_err());

        assert!(claims(
            &p,
            Affine::default(),
            E::ONE,
            0,
            &[E::ONE; 2],
            &[E::ONE; 2],
            11,
        )
        .is_err());
    }

    #[test]
    fn entry_cancellation() {
        let mut a = U3Equation::new(Affine::default());

        a.add_entry(7, e(3));
        a.add_entry(7, E::ZERO - e(3));

        assert!(a.entries.is_empty());
    }

    #[test]
    fn batching_preserves_coefficients() {
        let mut a = U3Equation::new(Affine::constant(e(2)));

        let mut b = U3Equation::new(Affine::slot(5));

        a.add_entry(9, e(3));
        b.add_entry(9, e(7));
        b.add_entry(10, e(11));

        a.add_scaled(&b, e(13));

        assert_eq!(a.hidden.slots[&5], e(13));

        assert_eq!(a.hidden.constant, e(2));

        assert_eq!(a.entries[&9], e(94));

        assert_eq!(a.entries[&10], e(143));
    }

    #[test]
    fn mask_materialization_preserves_u3() {
        let mut slots = HiddenSlots::new(1);

        slots.hide(0, e(17), e(3)).unwrap();

        let mut a = U3Equation::new(Affine::slot(0));

        a.add_entry(25, e(7));

        let mask = a.materialize_masks(&slots).unwrap();

        assert_eq!(mask.constant, e(17));

        assert_eq!(mask.coefficients[&0], E::ZERO - e(3));

        assert_eq!(a.entries[&25], e(7));
    }
}
