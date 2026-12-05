//! Request-specific hidden affine claims.
//! Upstream: vf_subproof_engine.h, vf_sumcheck_psc.h.
//!
//! Hidden slot j represents shown[j] - factor[j] * mask[j].
//! This module constructs mask-only equations.
//! Array terms and complete HFork batching remain external.

use flashprove_field::Ext3 as E;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct Affine {
    pub constant: E,
    pub slots: BTreeMap<u32, E>,
}

impl Affine {
    pub fn constant(value: E) -> Self {
        Self {
            constant: value,
            slots: BTreeMap::new(),
        }
    }

    pub fn slot(id: u32) -> Self {
        let mut a = Self::default();
        a.slots.insert(id, E::ONE);
        a
    }

    pub fn add_scaled(&mut self, other: &Self, scale: E) {
        self.constant += other.constant * scale;

        for (&j, &coefficient) in &other.slots {
            *self.slots.entry(j).or_insert(E::ZERO) += coefficient * scale;
        }

        self.slots.retain(|_, v| *v != E::ZERO);
    }
}

#[derive(Debug, Clone, Copy)]
struct HiddenValue {
    shown: E,
    factor: E,
}

#[derive(Debug)]
pub struct HiddenSlots {
    values: Vec<Option<HiddenValue>>,
}

#[derive(Debug, Clone)]
pub struct MaskEquation {
    pub constant: E,
    pub coefficients: BTreeMap<u32, E>,
}

impl HiddenSlots {
    pub fn new(capacity: usize) -> Self {
        Self {
            values: vec![None; capacity],
        }
    }

    pub fn hide(&mut self, slot: u32, shown: E, factor: E) -> Result<(), &'static str> {
        let dst = self
            .values
            .get_mut(slot as usize)
            .ok_or("HIDDEN: slot outside capacity")?;

        if dst.is_some() {
            return Err("HIDDEN: slot already initialized");
        }

        *dst = Some(HiddenValue { shown, factor });

        Ok(())
    }

    fn value(&self, slot: u32) -> Result<HiddenValue, &'static str> {
        self.values
            .get(slot as usize)
            .and_then(|v| *v)
            .ok_or("HIDDEN: uninitialized slot")
    }

    pub fn shown(&self, slot: u32) -> Result<E, &'static str> {
        Ok(self.value(slot)?.shown)
    }

    pub fn public_part(&self, a: &Affine) -> Result<E, &'static str> {
        let mut out = a.constant;

        for (&j, &coefficient) in &a.slots {
            out += coefficient * self.shown(j)?;
        }

        Ok(out)
    }

    /// Convert hidden slots into coefficients of the
    /// actual committed mask row.
    pub fn materialize(&self, a: &Affine) -> Result<MaskEquation, &'static str> {
        let mut coefficients = BTreeMap::new();
        let mut constant = a.constant;

        for (&j, &coefficient) in &a.slots {
            let v = self.value(j)?;

            constant += coefficient * v.shown;

            let c = E::ZERO - coefficient * v.factor;

            if c != E::ZERO {
                coefficients.insert(j, c);
            }
        }

        Ok(MaskEquation {
            constant,
            coefficients,
        })
    }

    pub fn require_initialized(&self, used: usize) -> Result<(), &'static str> {
        let prefix = self
            .values
            .get(..used)
            .ok_or("HIDDEN: used exceeds capacity")?;

        if prefix.iter().any(Option::is_none) {
            return Err("HIDDEN: uninitialized used slot");
        }

        Ok(())
    }
}

/// Convert the output of a PSC reduction into the
/// mask-only affine form used by HFork.
///
/// The caller supplies the original affine start and
/// the first slot of this PSC. No kept array maps
/// are permitted by this specialized adapter.
pub fn reduce_mask_only(
    slots: &mut HiddenSlots,
    first: u32,
    start: &Affine,
    reduction: &crate::psc::Reduction,
) -> Result<(Affine, u32), &'static str> {
    if !reduction.kept_coefficients.is_empty() {
        return Err("HIDDEN PSC: unexpected kept maps");
    }

    let target = slots.public_part(start)?;

    let hp_count =
        u32::try_from(reduction.fresh_hp.len()).map_err(|_| "HIDDEN PSC: slot overflow")?;

    let ends_count =
        u32::try_from(reduction.ends.len()).map_err(|_| "HIDDEN PSC: slot overflow")?;

    let end_first = first
        .checked_add(hp_count)
        .ok_or("HIDDEN PSC: slot overflow")?;

    let next = end_first
        .checked_add(ends_count)
        .ok_or("HIDDEN PSC: slot overflow")?;

    // Check the entire new slot range before mutation.
    for j in first..next {
        match slots.values.get(j as usize) {
            Some(None) => {}
            _ => return Err("HIDDEN PSC: unavailable slot range"),
        }
    }

    let beta = if ends_count == 0 {
        if reduction.end_mask_factor.is_some() {
            return Err("HIDDEN PSC: unexpected beta");
        }
        E::ZERO
    } else {
        let b = reduction
            .end_mask_factor
            .ok_or("HIDDEN PSC: missing beta")?;

        if b == E::ZERO {
            return Err("HIDDEN PSC: zero beta");
        }

        b
    };

    let mut row = Affine::constant(E::ZERO - reduction.row_target);

    // P * (publicPart(start) - start).
    row.constant += reduction.old_mask_factor * target;

    row.add_scaled(start, E::ZERO - reduction.old_mask_factor);

    // U's coefficients: shown = 0, factor = -1.
    for (i, &weight) in reduction.fresh_hp.iter().enumerate() {
        let j = first + i as u32;

        slots.hide(j, E::ZERO, E::ZERO - E::ONE)?;

        row.add_scaled(&Affine::slot(j), weight);
    }

    // Shown end values: hidden = shown - beta * mask.
    for (i, &shown) in reduction.ends.iter().enumerate() {
        slots.hide(end_first + i as u32, shown, beta)?;
    }

    Ok((row, next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(v: u64) -> E {
        E::from_base(Fp::from_canonical(v).unwrap())
    }

    #[test]
    fn hidden_slot_sign_convention() {
        let mut s = HiddenSlots::new(4);

        s.hide(0, e(17), e(3)).unwrap();
        s.hide(1, E::ZERO, E::ZERO - E::ONE).unwrap();

        let mut a = Affine::constant(e(5));

        a.add_scaled(&Affine::slot(0), e(7));
        a.add_scaled(&Affine::slot(1), e(11));

        assert_eq!(s.public_part(&a).unwrap(), e(124));

        let r = s.materialize(&a).unwrap();

        assert_eq!(r.constant, e(124));
        assert_eq!(r.coefficients[&0], E::ZERO - e(21));
        assert_eq!(r.coefficients[&1], e(11));
    }

    #[test]
    fn duplicate_slot_rejected() {
        let mut s = HiddenSlots::new(2);

        s.hide(0, e(7), e(3)).unwrap();

        assert!(s.hide(0, e(9), e(5)).is_err());

        assert_eq!(s.shown(0).unwrap(), e(7));
    }

    #[test]
    fn unknown_slot_rejected() {
        let s = HiddenSlots::new(2);

        assert!(s.public_part(&Affine::slot(0)).is_err());

        assert!(s.materialize(&Affine::slot(7)).is_err());
    }

    #[test]
    fn affine_cancellation() {
        let mut a = Affine::slot(0);

        a.add_scaled(&Affine::slot(0), E::ZERO - E::ONE);

        assert!(a.slots.is_empty());
    }

    #[test]
    fn used_prefix_must_be_initialized() {
        let mut s = HiddenSlots::new(3);

        s.hide(0, E::ZERO, E::ONE).unwrap();
        s.hide(2, E::ZERO, E::ONE).unwrap();

        assert!(s.require_initialized(1).is_ok());
        assert!(s.require_initialized(3).is_err());
    }

    fn reduction() -> crate::psc::Reduction {
        crate::psc::Reduction {
            point: vec![e(7)],
            fresh_hp: vec![e(2), e(3)],
            old_mask_factor: e(5),
            kept_coefficients: Vec::new(),
            row_target: e(19),
            ends: vec![e(29), e(31)],
            end_mask_factor: Some(e(7)),
        }
    }

    #[test]
    fn psc_affine_equation_signs() {
        let mut s = HiddenSlots::new(8);

        s.hide(0, e(11), e(13)).unwrap();

        let (row, next) = reduce_mask_only(&mut s, 1, &Affine::slot(0), &reduction()).unwrap();

        assert_eq!(next, 5);

        let r = s.materialize(&row).unwrap();

        assert_eq!(r.constant, E::ZERO - e(19));

        // P * (shown - hidden) = 5 * 13 * m[0].
        assert_eq!(r.coefficients[&0], e(65));

        assert_eq!(r.coefficients[&1], e(2));
        assert_eq!(r.coefficients[&2], e(3));

        assert_eq!(s.shown(3).unwrap(), e(29));
        assert_eq!(s.shown(4).unwrap(), e(31));

        assert!(s.require_initialized(5).is_ok());
    }

    #[test]
    fn psc_slot_collision_is_transactional() {
        let mut s = HiddenSlots::new(8);

        s.hide(4, e(17), E::ONE).unwrap();

        assert!(reduce_mask_only(&mut s, 1, &Affine::constant(E::ZERO), &reduction(),).is_err());

        assert!(s.shown(1).is_err());
        assert!(s.shown(2).is_err());
        assert!(s.shown(3).is_err());

        assert_eq!(s.shown(4).unwrap(), e(17));
    }

    #[test]
    fn psc_zero_beta_rejected() {
        let mut s = HiddenSlots::new(8);
        let mut r = reduction();

        r.end_mask_factor = Some(E::ZERO);

        assert!(reduce_mask_only(&mut s, 0, &Affine::constant(E::ZERO), &r,).is_err());

        assert!(s.shown(0).is_err());
    }
}
