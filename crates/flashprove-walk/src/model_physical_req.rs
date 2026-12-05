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
use flashprove_iop::psc_weights::inverse;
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

/// Factor a nonzero rank-one Boolean tensor.
///
/// IndexWeights::Product uses numerical bit order:
/// pair zero belongs to the least significant bit.
///
/// Find a nonzero pivot and normalize the factors
/// around that pivot. Verify every reconstructed
/// coefficient before returning.
pub fn factor_rows(rows: &[E]) -> Result<(E, IndexWeights), &'static str> {
    if rows.is_empty() || !rows.len().is_power_of_two() || rows.len() > (1 << 20) {
        return Err("MODEL PHYSICAL: row geometry");
    }

    let bits = rows.len().trailing_zeros() as usize;

    let Some(pivot) = rows.iter().position(|&x| x != E::ZERO) else {
        return Ok((E::ZERO, IndexWeights::Product(vec![(E::ONE, E::ONE); bits])));
    };

    let scale = rows[pivot];

    let inv = inverse(scale).ok_or("MODEL PHYSICAL: pivot inverse")?;

    let mut pairs = Vec::with_capacity(bits);

    for b in 0..bits {
        let other = rows[pivot ^ (1 << b)] * inv;

        if (pivot >> b) & 1 == 0 {
            pairs.push((E::ONE, other));
        } else {
            pairs.push((other, E::ONE));
        }
    }

    let w = IndexWeights::Product(pairs);

    for (r, &expected) in rows.iter().enumerate() {
        if scale * w.at(r as u64)? != expected {
            return Err("MODEL PHYSICAL: nonfactorizable row");
        }
    }

    Ok((scale, w))
}

/// Convert one logical digit-binding array term.
/// The column support is zero-extended to the
/// complete declared array.
pub fn digit_term(
    t: &crate::model_smallness_claims::ArrayTerm,
    born: usize,
    batching: E,
) -> Result<ReqTerm, &'static str> {
    let (rows, cols) = match t.array {
        "ZZ" => (128, 131072),
        "BZ" => (32, 2048),
        _ => return Err("MODEL PHYSICAL: unknown digit array"),
    };

    if t.rows.len() != rows || t.columns.is_empty() {
        return Err("MODEL PHYSICAL: digit term shape");
    }

    let end = t
        .first_column
        .checked_add(t.columns.len())
        .ok_or("MODEL PHYSICAL: column overflow")?;

    if end > cols {
        return Err("MODEL PHYSICAL: column bounds");
    }

    let (row_scale, on_rows) = factor_rows(&t.rows)?;

    let mut columns = vec![E::ZERO; cols];

    columns[t.first_column..end].copy_from_slice(&t.columns);

    Ok(ReqTerm {
        born,
        array: t.array.into(),
        scale: batching * t.scale * row_scale,
        on_rows,
        on_columns: IndexWeights::written(columns),
    })
}

/// Append the four ordinary digit binding claims.
///
/// These terms have not been independently compared
/// with upstream's physical coefficients yet.
///
/// Their affine parts are already present in Batch.
/// Only array terms are appended here.
pub fn append_digit_bindings(
    equation: &mut ReqEquation,
    claims: &crate::model_smallness_claims::SmallnessClaims,
    born: usize,
) -> Result<(), &'static str> {
    let expected = [
        ("ZZ join", 2),
        ("BZ leaves", 1),
        ("BZ bits", 1),
        ("BZ count", 1),
    ];

    if claims.bindings.len() != expected.len() || claims.chi == E::ZERO {
        return Err("MODEL PHYSICAL: digit claim inventory");
    }

    let mut power = E::ONE;

    for _ in 0..345 {
        power *= claims.chi;
    }

    // Transactional assembly: do not modify equation
    // until all five terms pass validation.
    let mut terms = Vec::with_capacity(5);

    for (claim, (name, count)) in claims.bindings.iter().zip(expected) {
        if claim.name != name || claim.terms.len() != count {
            return Err("MODEL PHYSICAL: digit claim order");
        }

        for t in &claim.terms {
            terms.push(digit_term(t, born, power)?);
        }

        power *= claims.chi;
    }

    equation.terms.extend(terms);

    Ok(())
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

    #[test]
    fn exact_factorized_rows() {
        let rows = [e(6), e(10), e(21), e(35)];

        let (scale, w) = factor_rows(&rows).unwrap();

        for (i, &v) in rows.iter().enumerate() {
            assert_eq!(scale * w.at(i as u64).unwrap(), v);
        }
    }

    #[test]
    fn zero_pivot_row_factorization() {
        let rows = [E::ZERO, e(7), E::ZERO, e(11)];

        let (scale, w) = factor_rows(&rows).unwrap();

        for (i, &v) in rows.iter().enumerate() {
            assert_eq!(scale * w.at(i as u64).unwrap(), v);
        }
    }

    #[test]
    fn all_zero_rows() {
        let (scale, w) = factor_rows(&[E::ZERO; 8]).unwrap();

        assert_eq!(scale, E::ZERO);

        for i in 0..8 {
            assert_eq!(scale * w.at(i).unwrap(), E::ZERO);
        }
    }

    #[test]
    fn nonfactorizable_rows_rejected() {
        assert!(factor_rows(&[e(1), e(2), e(3), e(7)]).is_err());
    }

    #[test]
    fn malformed_row_geometry_rejected() {
        assert!(factor_rows(&[]).is_err());
        assert!(factor_rows(&[E::ONE; 3]).is_err());
    }

    #[test]
    fn exact_digit_column_placement() {
        use crate::model_smallness_claims::ArrayTerm;

        let t = ArrayTerm {
            array: "BZ",
            first_column: 17,
            rows: vec![E::ONE; 32],
            columns: vec![e(3), e(5)],
            scale: e(7),
        };

        let q = digit_term(&t, 0, e(11)).unwrap();

        assert_eq!(q.scale, e(77));

        assert_eq!(q.on_columns.at(16), Ok(E::ZERO));
        assert_eq!(q.on_columns.at(17), Ok(e(3)));
        assert_eq!(q.on_columns.at(18), Ok(e(5)));
        assert_eq!(q.on_columns.at(19), Ok(E::ZERO));

        assert_eq!(q.on_rows.at(31), Ok(E::ONE));
    }

    #[test]
    fn invalid_digit_placement_rejected() {
        use crate::model_smallness_claims::ArrayTerm;

        let mut t = ArrayTerm {
            array: "BZ",
            first_column: 2047,
            rows: vec![E::ONE; 32],
            columns: vec![e(3), e(5)],
            scale: E::ONE,
        };

        assert!(digit_term(&t, 0, E::ONE).is_err());

        t.first_column = 0;
        t.rows.pop();

        assert!(digit_term(&t, 0, E::ONE).is_err());

        t.rows.push(E::ONE);
        t.array = "UNKNOWN";

        assert!(digit_term(&t, 0, E::ONE).is_err());
    }
}
