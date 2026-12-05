//! Physical REQ construction for model segments.
//!
//! Upstream:
//! vf_subproof_segment.h: doorH()
//! vf_smallness_test_members.inc: addTreesF()
//!
//! Partial equation construction, not a verifier verdict.

use flashprove_field::Ext3 as E;
use flashprove_iop::hidden::MaskEquation;
use flashprove_iop::laid_tensor::IndexWeights;
use flashprove_iop::lookup_u3::U3Equation;
use flashprove_iop::req_equation::{ReqEquation, ReqTerm};

/// Convert a logical U3 vector into a one-row
/// committed-array term.
///
/// `size` is the declared logical column count.
/// `capacity` includes any required placement padding.
pub fn u3_term(
    row: &U3Equation,
    born: usize,
    size: usize,
    capacity: usize,
) -> Result<ReqTerm, &'static str> {
    if size == 0 || capacity < size || !capacity.is_power_of_two() || capacity > (1 << 24) {
        return Err("MODEL PHYSICAL: invalid U3 geometry");
    }

    let mut columns = vec![E::ZERO; capacity];

    for (&index, &coefficient) in &row.entries {
        let j = usize::try_from(index).map_err(|_| "MODEL PHYSICAL: U3 index overflow")?;

        if j >= size {
            return Err("MODEL PHYSICAL: U3 index outside array");
        }

        columns[j] = coefficient;
    }

    Ok(ReqTerm {
        born,
        array: "U3".into(),
        scale: E::ONE,
        on_rows: IndexWeights::Product(Vec::new()),
        on_columns: IndexWeights::written(columns),
    })
}

/// Assemble the already reconstructed U3 component,
/// settled masks and target.
///
/// Other physical arrays must be appended before this
/// equation can be admitted to the REQ verifier.
pub fn partial_equation(
    row: &U3Equation,
    masks: &MaskEquation,
    born: usize,
    size: usize,
    capacity: usize,
    mask_count: usize,
) -> Result<ReqEquation, &'static str> {
    if mask_count == 0 || mask_count > (1 << 24) {
        return Err("MODEL PHYSICAL: invalid mask count");
    }

    let mut on_masks = vec![E::ZERO; mask_count];

    for (&index, &coefficient) in &masks.coefficients {
        let j = index as usize;

        if j >= mask_count {
            return Err("MODEL PHYSICAL: mask index outside row");
        }

        on_masks[j] = coefficient;
    }

    Ok(ReqEquation {
        terms: vec![u3_term(row, born, size, capacity)?],
        on_masks,
        target: E::ZERO - masks.constant,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;
    use flashprove_iop::hidden::{Affine, HiddenSlots};

    fn e(n: u64) -> E {
        E::from_base(Fp::from_canonical(n).unwrap())
    }

    fn row() -> U3Equation {
        let mut a = U3Equation::new(Affine::default());

        a.add_entry(0, e(7));
        a.add_entry(2, e(11));

        a
    }

    #[test]
    fn exact_u3_conversion() {
        let t = u3_term(&row(), 0, 3, 4).unwrap();

        assert_eq!(t.array, "U3");
        assert_eq!(t.born, 0);
        assert_eq!(t.scale, E::ONE);
        assert_eq!(t.on_rows.at(0), Ok(E::ONE));

        assert_eq!(t.on_columns.at(0), Ok(e(7)));
        assert_eq!(t.on_columns.at(1), Ok(E::ZERO));
        assert_eq!(t.on_columns.at(2), Ok(e(11)));
        assert_eq!(t.on_columns.at(3), Ok(E::ZERO));

        assert!(t.on_rows.at(1).is_err());
    }

    #[test]
    fn out_of_bounds_u3_rejected() {
        let mut a = row();

        a.add_entry(3, e(13));

        assert!(u3_term(&a, 0, 3, 4).is_err());
    }

    #[test]
    fn invalid_capacity_rejected() {
        assert!(u3_term(&row(), 0, 3, 2).is_err());
        assert!(u3_term(&row(), 0, 3, 3).is_err());
        assert!(u3_term(&row(), 0, 0, 4).is_err());
    }

    #[test]
    fn exact_masks_and_target() {
        let mut a = row();

        a.hidden = Affine::constant(e(19));

        a.hidden.add_scaled(&Affine::slot(0), e(2));
        a.hidden.add_scaled(&Affine::slot(2), e(3));

        let mut slots = HiddenSlots::new(3);

        slots.hide(0, e(5), e(7)).unwrap();
        slots.hide(1, e(11), e(13)).unwrap();
        slots.hide(2, e(17), e(19)).unwrap();

        let m = a.materialize_masks(&slots).unwrap();

        let q = partial_equation(&a, &m, 0, 3, 4, 3).unwrap();

        assert_eq!(q.terms.len(), 1);
        assert_eq!(q.target, E::ZERO - e(80));

        assert_eq!(q.on_masks, vec![E::ZERO - e(14), E::ZERO, E::ZERO - e(57)]);
    }

    #[test]
    fn insufficient_mask_capacity_rejected() {
        let mut a = row();

        a.hidden = Affine::slot(2);

        let mut slots = HiddenSlots::new(3);

        slots.hide(0, e(5), e(7)).unwrap();
        slots.hide(1, e(11), e(13)).unwrap();
        slots.hide(2, e(17), e(19)).unwrap();

        let m = a.materialize_masks(&slots).unwrap();

        assert!(partial_equation(&a, &m, 0, 3, 4, 2).is_err());
    }
}
