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
    digit_term_sized(t, born, batching, ZZ_COLS)
}

fn digit_term_sized(
    t: &crate::model_smallness_claims::ArrayTerm,
    born: usize,
    batching: E,
    zz_cols: usize,
) -> Result<ReqTerm, &'static str> {
    let (rows, cols) = match t.array {
        "ZZ" => (128, zz_cols),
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

    let mut columns = vec![E::ZERO; cols.next_power_of_two()];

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

    if born % 2 != 0 {
        return Err("MODEL PHYSICAL: digit segment geometry");
    }
    let first = claims
        .plan
        .ordinary
        .checked_sub(4)
        .ok_or("MODEL PHYSICAL: digit prefix")?
        + claims.plan.forest;
    let zz_cols = claims
        .ties
        .iter()
        .try_fold(0usize, |n, t| n.checked_add(t.low_weights.len()))
        .and_then(|n| n.checked_mul(2))
        .ok_or("MODEL PHYSICAL: ZZ size")?;
    if zz_cols == 0 {
        return Err("MODEL PHYSICAL: empty ZZ");
    }

    let mut power = E::ONE;

    for _ in 0..first {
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
            terms.push(digit_term_sized(t, born, power, zz_cols)?);
        }

        power *= claims.chi;
    }

    equation.terms.extend(terms);

    Ok(())
}

const ZZ_HALF: usize = 65536;
const ZZ_COLS: usize = 2 * ZZ_HALF;
const ZZ_ROWS: usize = 128;

/// Accumulate one already-batched low/high digit
/// window into the corresponding ZZ columns.
fn add_digit_window(
    columns: &mut [E],
    half: usize,
    first: usize,
    low: &[E],
    high: &[E],
) -> Result<(), &'static str> {
    if half.checked_mul(2) != Some(columns.len()) || low.is_empty() || low.len() != high.len() {
        return Err("MODEL PHYSICAL: digit window shape");
    }

    let end = first
        .checked_add(low.len())
        .ok_or("MODEL PHYSICAL: digit window overflow")?;

    if end > half {
        return Err("MODEL PHYSICAL: digit window bounds");
    }

    for (i, (&a, &b)) in low.iter().zip(high).enumerate() {
        columns[first + i] += a;
        columns[half + first + i] += b;
    }

    Ok(())
}

/// Construct a ZZ virtual row whose coefficients
/// already include their full batching powers.
#[cfg(test)]
fn zz_virtual_row(
    born: usize,
    combination: &[E],
    columns: Vec<E>,
) -> Result<ReqTerm, &'static str> {
    if combination.len() != ZZ_ROWS || columns.len() != ZZ_COLS {
        return Err("MODEL PHYSICAL: ZZ virtual row shape");
    }

    let (scale, on_rows) = factor_rows(combination)?;

    Ok(ReqTerm {
        born,
        array: "ZZ".into(),
        scale,
        on_rows,
        on_columns: IndexWeights::written(columns),
    })
}

/// Append the ZZ sides of the nine matrix ties
/// and all 1187 functional reads.
///
/// The U3 sides of the reads are already present
/// in the logical Batch. The symbol-tree sides
/// of the matrix ties remain to be appended.
///
/// Never apply another ordinary claim power here.
pub fn append_smallness_zz(
    equation: &mut ReqEquation,
    ties: &[flashprove_iop::smallness_ties::MatrixTie],
    reads: &flashprove_iop::smallness_reads::Reads,
    born: usize,
) -> Result<(), &'static str> {
    if born % 2 != 0 {
        return Err("MODEL PHYSICAL: invalid ZZ origin");
    }
    if ties.len() != 9
        || reads.rows.is_empty()
        || reads.covered_entries == 0
        || reads.combination_weights.len() != ZZ_ROWS
    {
        return Err("MODEL PHYSICAL: smallness inventory");
    }

    let combination = &reads.combination_weights;

    let half = ties
        .iter()
        .try_fold(0usize, |n, t| n.checked_add(t.low_weights.len()))
        .ok_or("MODEL PHYSICAL: ZZ half overflow")?;
    let cols = half
        .checked_mul(2)
        .ok_or("MODEL PHYSICAL: ZZ columns overflow")?;
    if half == 0 || cols > (1 << 24) {
        return Err("MODEL PHYSICAL: ZZ bounds");
    }
    let mut tie_columns = vec![E::ZERO; cols];
    let mut read_columns = vec![E::ZERO; cols];

    let mut next = 0_usize;

    for (mu, tie) in ties.iter().enumerate() {
        if tie.matrix != mu || tie.zz_first != next || &tie.combination_weights != combination {
            return Err("MODEL PHYSICAL: matrix tie order");
        }

        add_digit_window(
            &mut tie_columns,
            half,
            tie.zz_first,
            &tie.low_weights,
            &tie.high_weights,
        )?;

        next = next
            .checked_add(tie.low_weights.len())
            .ok_or("MODEL PHYSICAL: tie length overflow")?;
    }

    if next != half {
        return Err("MODEL PHYSICAL: incomplete tie coverage");
    }

    let mut previous_exponent = None;

    for read in &reads.rows {
        if let Some(previous) = previous_exponent {
            if previous + ZZ_ROWS != read.exponent {
                return Err("MODEL PHYSICAL: read exponent order");
            }
        }

        previous_exponent = Some(read.exponent);

        let tie = ties
            .get(read.matrix)
            .ok_or("MODEL PHYSICAL: read matrix bounds")?;

        let end = read
            .zz_first
            .checked_add(read.zz_low.len())
            .ok_or("MODEL PHYSICAL: read window overflow")?;

        let matrix_end = tie
            .zz_first
            .checked_add(tie.low_weights.len())
            .ok_or("MODEL PHYSICAL: matrix window overflow")?;

        if read.zz_first < tie.zz_first || end > matrix_end {
            return Err("MODEL PHYSICAL: read outside matrix");
        }

        add_digit_window(
            &mut read_columns,
            half,
            read.zz_first,
            &read.zz_low,
            &read.zz_high,
        )?;
    }

    if previous_exponent.and_then(|x| x.checked_add(ZZ_ROWS)) != Some(reads.next_exponent) {
        return Err("MODEL PHYSICAL: final read exponent");
    }

    // Transactional assembly.
    let (scale, on_rows) = factor_rows(combination)?;
    for mut columns in [tie_columns, read_columns] {
        columns.resize(cols.next_power_of_two(), E::ZERO);
        equation.terms.push(ReqTerm {
            born,
            array: "ZZ".into(),
            scale,
            on_rows: on_rows.clone(),
            on_columns: IndexWeights::written(columns),
        });
    }

    Ok(())
}

/// G0 reference matrix order.
///
/// Upstream vf_layers_plan.inc:
/// qa and xbO are border matrices (PX).
/// Other owned matrices are PK.
///
/// This is reference-specific until the complete
/// authenticated segment plan supplies these identities.
pub(crate) const G0_SYMBOLS: [(&str, usize, usize); 9] = [
    ("M0", 8192, 247),
    ("M1", 8192, 247),
    ("M2", 8192, 247),
    ("M3", 4096, 160),
    ("M4", 4096, 14),
    ("M5", 8192, 2048),
    ("M6", 8192, 96),
    ("M7", 8192, 20),
    ("M8", 8192, 20),
];

fn power(mut base: E, mut exponent: usize) -> E {
    let mut out = E::ONE;

    while exponent != 0 {
        if exponent & 1 != 0 {
            out *= base;
        }

        base *= base;
        exponent >>= 1;
    }

    out
}

/// Convert the symbol side of one smallness tie.
///
/// MatrixTie already includes the full lead exponent
/// and the negative sign in its column coefficients.
///
/// Row weights are geometric in the packed row index.
/// Only the physical layout determines the active rows.
fn symbol_term(
    tie: &flashprove_iop::smallness_ties::MatrixTie,
    chi: E,
    born: usize,
) -> Result<ReqTerm, &'static str> {
    let &(name, logical_rows, logical_columns) = G0_SYMBOLS
        .get(tie.matrix)
        .ok_or("MODEL PHYSICAL: symbol matrix bounds")?;

    let packed_rows = logical_rows.div_ceil(3);

    if chi == E::ZERO
        || tie.low_weights.len() != logical_rows
        || tie.high_weights.len() != logical_rows
        || tie.symbol_rows.len() != packed_rows
        || tie.symbol_columns.len() != logical_columns
    {
        return Err("MODEL PHYSICAL: symbol geometry");
    }

    let row_capacity = packed_rows.next_power_of_two();
    let column_capacity = logical_columns.next_power_of_two();

    let base = power(chi, ZZ_ROWS);

    let on_rows = IndexWeights::powers(base, row_capacity.trailing_zeros())?;

    // Check the product representation on every
    // declared packed row.
    for (j, &expected) in tie.symbol_rows.iter().enumerate() {
        if on_rows.at(j as u64)? != expected {
            return Err("MODEL PHYSICAL: symbol row coefficient");
        }
    }

    let mut columns = vec![E::ZERO; column_capacity];

    columns[..logical_columns].copy_from_slice(&tie.symbol_columns);

    Ok(ReqTerm {
        born,
        array: name.into(),
        scale: E::ONE,
        on_rows,
        on_columns: IndexWeights::written(columns),
    })
}

/// Append the symbol sides of all nine matrix ties.
///
/// Their ZZ sides and public constants were already
/// constructed. Do not apply any further batching.
pub fn append_symbol_ties(
    equation: &mut ReqEquation,
    ties: &[flashprove_iop::smallness_ties::MatrixTie],
    chi: E,
    born: usize,
) -> Result<(), &'static str> {
    if ties.len() != G0_SYMBOLS.len() || chi == E::ZERO {
        return Err("MODEL PHYSICAL: symbol inventory");
    }

    let mut terms = Vec::with_capacity(ties.len());
    let mut packed = 0_usize;

    for (mu, tie) in ties.iter().enumerate() {
        if tie.matrix != mu {
            return Err("MODEL PHYSICAL: symbol order");
        }

        terms.push(symbol_term(tie, chi, born)?);

        packed = packed
            .checked_add(tie.symbol_rows.len())
            .ok_or("MODEL PHYSICAL: symbol row overflow")?;
    }

    if packed != 21849 {
        return Err("MODEL PHYSICAL: packed row inventory");
    }

    equation.terms.extend(terms);

    Ok(())
}

/// Feed-forward physical symbol terms derived from the same policy matrix plan as the ties.
pub fn append_symbol_ties_plan(
    equation: &mut ReqEquation,
    ties: &[flashprove_iop::smallness_ties::MatrixTie],
    plan: &flashprove_iop::smallness::Plan,
    chi: E,
    born: usize,
) -> Result<(), &'static str> {
    if ties.len() != 9
        || plan.matrices.len() != 9
        || plan.tau != ZZ_ROWS
        || chi == E::ZERO
        || born % 2 != 0
    {
        return Err("MODEL PHYSICAL: symbol plan inventory");
    }
    let mut terms = Vec::with_capacity(9);
    for (mu, (tie, m)) in ties.iter().zip(&plan.matrices).enumerate() {
        let packed = m.rows.div_ceil(3);
        if tie.matrix != mu
            || tie.low_weights.len() != m.rows
            || tie.high_weights.len() != m.rows
            || tie.symbol_rows.len() != packed
            || tie.symbol_columns.len() != m.columns
        {
            return Err("MODEL PHYSICAL: policy symbol shape");
        }
        let on_rows = IndexWeights::powers(
            power(chi, plan.tau),
            packed.next_power_of_two().trailing_zeros(),
        )?;
        for (j, &v) in tie.symbol_rows.iter().enumerate() {
            if on_rows.at(j as u64)? != v {
                return Err("MODEL PHYSICAL: policy symbol row");
            }
        }
        let mut columns = tie.symbol_columns.clone();
        columns.resize(m.columns.next_power_of_two(), E::ZERO);
        let (origin, array) = if born != 0 && mu == 8 {
            (born - 2, "M7".into())
        } else {
            (born, format!("M{mu}"))
        };
        terms.push(ReqTerm {
            born: origin,
            array,
            scale: E::ONE,
            on_rows,
            on_columns: IndexWeights::written(columns),
        });
    }
    equation.terms.extend(terms);
    Ok(())
}

/// Diagnostic-only physical coefficient export.
///
/// Absorb the scalar into the row weights.
/// Export product factors as their one-dimensional
/// coefficient vectors, not their tensor product.
///
/// This function never admits an equation.
pub fn export_physical(equation: &ReqEquation) -> Result<(), &'static str> {
    if std::env::var_os("RUSTFLASH_PHYSICAL_DUMP").is_none() {
        return Ok(());
    }

    for (id, term) in equation.terms.iter().enumerate() {
        let (rows, cols) = match term.array.as_str() {
            "U3" => (1, 167328),
            "ZZ" => (128, 131072),
            "BZ" => (32, 2048),
            name => {
                let (_, r, c) = G0_SYMBOLS
                    .iter()
                    .find(|&&(n, _, _)| n == name)
                    .ok_or("MODEL PHYSICAL: export array")?;

                (r.div_ceil(3), *c)
            }
        };

        println!(
            "PHYS_RUST_TERM {} {} {} {} {}",
            id, term.born, term.array, rows, cols
        );

        for i in 0..rows {
            let v = term.scale * term.on_rows.at(i as u64)?;

            println!("PHYS_RUST row {} {} {:?}", id, i, v);
        }

        for j in 0..cols {
            let v = term.on_columns.at(j as u64)?;

            println!("PHYS_RUST col {} {} {:?}", id, j, v);
        }
    }

    println!("PHYS_RUST_END {}", equation.terms.len());

    Ok(())
}

/// Diagnostic completeness gate for the reconstructed G0
/// equation. This is not authenticated layout validation,
/// oracle admission, or a proof verdict.
pub fn validate_g0_handoff(equation: &ReqEquation) -> Result<(), &'static str> {
    validate_g0_handoff_sized(equation, 3204)
}

pub fn validate_g0_handoff_sized(
    equation: &ReqEquation,
    expected_masks: usize,
) -> Result<(), &'static str> {
    use std::collections::BTreeMap;

    let expected = BTreeMap::from([
        ("U3", 1_usize),
        ("ZZ", 4),
        ("BZ", 3),
        ("M0", 1),
        ("M1", 1),
        ("M2", 1),
        ("M3", 1),
        ("M4", 1),
        ("M5", 1),
        ("M6", 1),
        ("M7", 1),
        ("M8", 1),
    ]);

    let mut actual = BTreeMap::new();

    for term in &equation.terms {
        if term.born != 0 {
            return Err("G0 HANDOFF: incorrect origin");
        }

        *actual.entry(term.array.as_str()).or_insert(0_usize) += 1;
    }

    if actual != expected {
        return Err("G0 HANDOFF: incomplete physical inventory");
    }

    if equation.on_masks.len() != expected_masks {
        return Err("G0 HANDOFF: incorrect mask inventory");
    }

    Ok(())
}

#[cfg(test)]
mod handoff_tests {
    use super::*;

    fn fixture() -> ReqEquation {
        let mut terms = Vec::new();

        for (name, count) in [
            ("U3", 1),
            ("ZZ", 4),
            ("BZ", 3),
            ("M0", 1),
            ("M1", 1),
            ("M2", 1),
            ("M3", 1),
            ("M4", 1),
            ("M5", 1),
            ("M6", 1),
            ("M7", 1),
            ("M8", 1),
        ] {
            for _ in 0..count {
                terms.push(ReqTerm {
                    born: 0,
                    array: name.into(),
                    scale: E::ONE,
                    on_rows: IndexWeights::Product(vec![]),
                    on_columns: IndexWeights::Product(vec![]),
                });
            }
        }

        ReqEquation {
            terms,
            on_masks: vec![E::ZERO; 3204],
            target: E::ONE,
        }
    }

    #[test]
    fn complete_handoff() {
        assert!(validate_g0_handoff(&fixture()).is_ok());
    }

    #[test]
    fn missing_term_rejected() {
        let mut eq = fixture();
        eq.terms.pop();
        assert!(validate_g0_handoff(&eq).is_err());
    }

    #[test]
    fn duplicate_identity_rejected() {
        let mut eq = fixture();
        eq.terms[0].array = "M0".into();
        assert!(validate_g0_handoff(&eq).is_err());
    }

    #[test]
    fn wrong_origin_rejected() {
        let mut eq = fixture();
        eq.terms[0].born = 1;
        assert!(validate_g0_handoff(&eq).is_err());
    }

    #[test]
    fn incomplete_masks_rejected() {
        let mut eq = fixture();
        eq.on_masks.pop();
        assert!(validate_g0_handoff(&eq).is_err());
    }

    #[test]
    fn extra_term_rejected() {
        let mut eq = fixture();
        eq.terms.push(eq.terms[0].clone());
        assert!(validate_g0_handoff(&eq).is_err());
    }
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
    fn canonical_g0_symbol_identities() {
        for (i, &(name, _, _)) in G0_SYMBOLS.iter().enumerate() {
            assert_eq!(name, format!("M{i}"));
        }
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

    #[test]
    fn exact_low_high_windows() {
        let mut c = vec![E::ZERO; 8];

        add_digit_window(&mut c, 4, 1, &[e(2), e(3)], &[e(5), e(7)]).unwrap();

        assert_eq!(
            c,
            vec![E::ZERO, e(2), e(3), E::ZERO, E::ZERO, e(5), e(7), E::ZERO]
        );
    }

    #[test]
    fn overlapping_reads_accumulate() {
        let mut c = vec![E::ZERO; 8];

        add_digit_window(&mut c, 4, 0, &[e(2), e(3)], &[e(5), e(7)]).unwrap();

        add_digit_window(&mut c, 4, 1, &[e(11), e(13)], &[e(17), e(19)]).unwrap();

        assert_eq!(
            c,
            vec![e(2), e(14), e(13), E::ZERO, e(5), e(24), e(19), E::ZERO]
        );
    }

    #[test]
    fn invalid_digit_window_is_transactional() {
        let mut c = vec![e(3); 8];
        let before = c.clone();

        assert!(add_digit_window(&mut c, 4, 3, &[e(2), e(3)], &[e(5), e(7)],).is_err());

        assert_eq!(c, before);

        assert!(add_digit_window(&mut c, 4, usize::MAX, &[e(2)], &[e(5)],).is_err());

        assert_eq!(c, before);
    }

    #[test]
    fn malformed_digit_windows_rejected() {
        let mut c = vec![E::ZERO; 8];

        assert!(add_digit_window(&mut c, 4, 0, &[], &[]).is_err());

        assert!(add_digit_window(&mut c, 4, 0, &[e(2)], &[e(3), e(5)]).is_err());

        assert!(add_digit_window(&mut c, 3, 0, &[e(2)], &[e(3)]).is_err());
    }

    #[test]
    fn exact_zz_virtual_row() {
        let mut r = Vec::new();
        let mut power = E::ONE;

        for _ in 0..ZZ_ROWS {
            r.push(power);
            power *= e(3);
        }

        let mut c = vec![E::ZERO; ZZ_COLS];
        c[17] = e(7);
        c[ZZ_HALF + 17] = e(11);

        let t = zz_virtual_row(0, &r, c).unwrap();

        for (u, &w) in r.iter().enumerate() {
            assert_eq!(
                t.scale * t.on_rows.at(u as u64).unwrap() * t.on_columns.at(17).unwrap(),
                w * e(7)
            );

            assert_eq!(
                t.scale
                    * t.on_rows.at(u as u64).unwrap()
                    * t.on_columns.at((ZZ_HALF + 17) as u64).unwrap(),
                w * e(11)
            );
        }
    }

    #[test]
    fn invalid_zz_geometry_rejected() {
        assert!(zz_virtual_row(0, &[E::ONE; 127], vec![E::ZERO; ZZ_COLS]).is_err());

        assert!(zz_virtual_row(0, &[E::ONE; 128], vec![E::ZERO; ZZ_COLS - 1]).is_err());
    }

    fn symbol_fixture(mu: usize) -> flashprove_iop::smallness_ties::MatrixTie {
        use flashprove_iop::smallness_ties::MatrixTie;

        let (_, logical_rows, cols) = G0_SYMBOLS[mu];

        let packed = logical_rows.div_ceil(3);
        let base = power(e(3), ZZ_ROWS);

        let mut v = E::ONE;
        let mut symbol_rows = Vec::new();

        for _ in 0..packed {
            symbol_rows.push(v);
            v *= base;
        }

        MatrixTie {
            matrix: mu,
            first_exponent: 0,
            zz_first: 0,
            combination_weights: vec![E::ONE; ZZ_ROWS],
            low_weights: vec![E::ONE; logical_rows],
            high_weights: vec![E::ONE; logical_rows],
            symbol_rows,
            symbol_columns: (0..cols).map(|j| e((j + 1) as u64)).collect(),
            constant: E::ZERO,
        }
    }

    #[test]
    fn exact_symbol_inventory() {
        let packed: usize = G0_SYMBOLS.iter().map(|&(_, r, _)| r.div_ceil(3)).sum();

        assert_eq!(packed, 21849);

        assert_eq!(G0_SYMBOLS[6].0, "M6");
        assert_eq!(G0_SYMBOLS[7].0, "M7");
        assert_eq!(G0_SYMBOLS[8].0, "M8");
    }

    #[test]
    fn exact_packed_symbol_term() {
        let t = symbol_fixture(0);

        let q = symbol_term(&t, e(3), 0).unwrap();

        assert_eq!(q.array, "M0");
        assert_eq!(q.scale, E::ONE);

        for (r, &v) in t.symbol_rows.iter().enumerate() {
            assert_eq!(q.on_rows.at(r as u64), Ok(v));
        }

        for (c, &v) in t.symbol_columns.iter().enumerate() {
            assert_eq!(q.on_columns.at(c as u64), Ok(v));
        }

        for c in 247..256 {
            assert_eq!(q.on_columns.at(c), Ok(E::ZERO));
        }
    }

    #[test]
    fn malformed_symbol_row_rejected() {
        let mut t = symbol_fixture(3);

        t.symbol_rows[17] += E::ONE;

        assert!(symbol_term(&t, e(3), 0).is_err());
    }

    #[test]
    fn malformed_symbol_columns_rejected() {
        let mut t = symbol_fixture(6);

        t.symbol_columns.pop();

        assert!(symbol_term(&t, e(3), 0).is_err());
    }

    #[test]
    fn invalid_symbol_matrix_rejected() {
        let mut t = symbol_fixture(0);

        t.matrix = 9;

        assert!(symbol_term(&t, e(3), 0).is_err());
    }

    #[test]
    fn symbol_assembly_is_transactional() {
        let mut q = ReqEquation {
            terms: vec![],
            on_masks: vec![],
            target: E::ZERO,
        };

        let mut ties: Vec<_> = (0..9).map(symbol_fixture).collect();

        ties[8].symbol_columns.pop();

        assert!(append_symbol_ties(&mut q, &ties, e(3), 0).is_err());

        assert!(q.terms.is_empty());

        ties[8] = symbol_fixture(8);

        append_symbol_ties(&mut q, &ties, e(3), 0).unwrap();

        assert_eq!(q.terms.len(), 9);

        for (term, expected) in q.terms.iter().zip(G0_SYMBOLS) {
            assert_eq!(term.array, expected.0);
        }
    }
}

/// Logical dimensions of A0's physical arrays.
/// The qa matrix is inherited from G0.
pub(crate) const A0_SYMBOLS: [(&str, usize, usize, usize); 5] = [
    ("M0", 1, 2048, 120),
    ("M1", 1, 4096, 4),
    ("M2", 1, 8192, 32),
    ("M3", 1, 8192, 1024),
    ("M6", 0, 8192, 96),
];

#[cfg(test)]
const A0_ZZ_COLS: usize = 61440;

fn a0_digit_term(
    t: &crate::model_smallness_claims::ArrayTerm,
    batching: E,
    zz_cols: usize,
) -> Result<ReqTerm, &'static str> {
    let (rows, cols) = match t.array {
        "ZZ" => (128, zz_cols),
        "BZ" => (32, 2048),
        _ => return Err("A0 PHYSICAL: digit array"),
    };

    if t.rows.len() != rows || t.columns.is_empty() {
        return Err("A0 PHYSICAL: digit geometry");
    }

    let end = t
        .first_column
        .checked_add(t.columns.len())
        .ok_or("A0 PHYSICAL: digit overflow")?;

    if end > cols {
        return Err("A0 PHYSICAL: digit bounds");
    }

    let (row_scale, on_rows) = factor_rows(&t.rows)?;

    let mut columns = vec![E::ZERO; cols.next_power_of_two()];

    columns[t.first_column..end].copy_from_slice(&t.columns);

    Ok(ReqTerm {
        born: 1,
        array: t.array.into(),
        scale: batching * t.scale * row_scale,
        on_rows,
        on_columns: IndexWeights::written(columns),
    })
}

fn a0_zz_row(
    combination: &[E],
    mut columns: Vec<E>,
    zz_cols: usize,
) -> Result<ReqTerm, &'static str> {
    if combination.len() != ZZ_ROWS || columns.len() != zz_cols {
        return Err("A0 PHYSICAL: ZZ geometry");
    }

    let (scale, on_rows) = factor_rows(combination)?;

    columns.resize(zz_cols.next_power_of_two(), E::ZERO);

    Ok(ReqTerm {
        born: 1,
        array: "ZZ".into(),
        scale,
        on_rows,
        on_columns: IndexWeights::written(columns),
    })
}

fn a0_symbol_term(
    tie: &flashprove_iop::smallness_ties::MatrixTie,
    chi: E,
    matrix: &flashprove_iop::smallness::Matrix,
) -> Result<ReqTerm, &'static str> {
    let &(name, born, _, _) = A0_SYMBOLS
        .get(tie.matrix)
        .ok_or("A0 PHYSICAL: symbol index")?;

    let (logical_rows, logical_columns) = (matrix.rows, matrix.columns);
    let packed = logical_rows.div_ceil(3);

    if chi == E::ZERO
        || tie.low_weights.len() != logical_rows
        || tie.high_weights.len() != logical_rows
        || tie.symbol_rows.len() != packed
        || tie.symbol_columns.len() != logical_columns
    {
        return Err("A0 PHYSICAL: symbol geometry");
    }

    let base = power(chi, ZZ_ROWS);

    let on_rows = IndexWeights::powers(base, packed.next_power_of_two().trailing_zeros())?;

    for (j, &expected) in tie.symbol_rows.iter().enumerate() {
        if on_rows.at(j as u64)? != expected {
            return Err("A0 PHYSICAL: symbol row coefficient");
        }
    }

    let mut columns = vec![E::ZERO; logical_columns.next_power_of_two()];

    columns[..logical_columns].copy_from_slice(&tie.symbol_columns);

    Ok(ReqTerm {
        born,
        array: name.into(),
        scale: E::ONE,
        on_rows,
        on_columns: IndexWeights::written(columns),
    })
}

/// Assemble the A0 physical equation.
/// The input already contains the settled affine
/// equation and complete ordinary batching order.
pub fn assemble_a0(a: &crate::attention_batch::A0Batch) -> Result<ReqEquation, &'static str> {
    let s = &a.endpoints.u3.settlement;

    let plan = &s.bound.digits.small.smallness.plan;
    let total = s.bound.digits.small.allocation.total;
    let zz_cols = plan.zz_columns();
    if s.chi == E::ZERO
        || a.batch.next != s.claims.total
        || s.bound.bindings.len() != 4
        || s.ties.len() != 5
        || s.reads.rows.len() != s.bound.digits.small.allocation.reads
        || s.reads.covered_entries != total
        || s.reads.combination_weights.len() != ZZ_ROWS
    {
        return Err("A0 PHYSICAL: initial inventory");
    }

    let mut eq = partial_equation(
        &a.batch.row,
        &a.masks,
        1,
        total,
        total.next_power_of_two(),
        a.endpoints.u3.settlement.bound.digits.forest.first_slot as usize
            + a.endpoints
                .u3
                .settlement
                .bound
                .digits
                .forest
                .geometry
                .slots(),
    )?;

    if eq.target != a.target {
        return Err("A0 PHYSICAL: target mismatch");
    }

    // Ordinary digit binding claims 344..348.
    // These have not yet been batched on the
    // physical array side.
    let expected = [
        ("ZZ join", 2),
        ("BZ leaves", 1),
        ("BZ bits", 1),
        ("BZ count", 1),
    ];

    let mut w = power(
        s.chi,
        s.claims
            .section("digit-bindings")
            .map_err(|_| "A0 PHYSICAL: digit section")?
            .first,
    );

    for (claim, (name, count)) in s.bound.bindings.iter().zip(expected) {
        if claim.name != name || claim.terms.len() != count {
            return Err("A0 PHYSICAL: binding order");
        }

        for t in &claim.terms {
            eq.terms.push(a0_digit_term(t, w, zz_cols)?);
        }

        w *= s.chi;
    }

    // Matrix ties and functional reads already
    // contain their leadF batching powers.
    let combination = &s.reads.combination_weights;

    let mut tie_columns = vec![E::ZERO; zz_cols];

    let mut read_columns = vec![E::ZERO; zz_cols];

    let mut next = 0_usize;

    for (mu, tie) in s.ties.iter().enumerate() {
        if tie.matrix != mu || tie.zz_first != next || &tie.combination_weights != combination {
            return Err("A0 PHYSICAL: matrix tie order");
        }

        add_digit_window(
            &mut tie_columns,
            plan.matrix_rows,
            tie.zz_first,
            &tie.low_weights,
            &tie.high_weights,
        )?;

        next = next
            .checked_add(tie.low_weights.len())
            .ok_or("A0 PHYSICAL: tie overflow")?;

        eq.terms
            .push(a0_symbol_term(tie, s.chi, &plan.matrices[mu])?);
    }

    if next != plan.matrix_rows {
        return Err("A0 PHYSICAL: incomplete tie coverage");
    }

    let mut previous = None;

    for read in &s.reads.rows {
        if let Some(p) = previous {
            if p + ZZ_ROWS != read.exponent {
                return Err("A0 PHYSICAL: read order");
            }
        }

        previous = Some(read.exponent);

        let tie = s
            .ties
            .get(read.matrix)
            .ok_or("A0 PHYSICAL: read matrix index")?;

        let end = read
            .zz_first
            .checked_add(read.zz_low.len())
            .ok_or("A0 PHYSICAL: read overflow")?;

        let matrix_end = tie
            .zz_first
            .checked_add(tie.low_weights.len())
            .ok_or("A0 PHYSICAL: matrix overflow")?;

        if read.zz_first < tie.zz_first || end > matrix_end {
            return Err("A0 PHYSICAL: foreign read window");
        }

        add_digit_window(
            &mut read_columns,
            plan.matrix_rows,
            read.zz_first,
            &read.zz_low,
            &read.zz_high,
        )?;
    }

    if previous.and_then(|p| p.checked_add(ZZ_ROWS)) != Some(s.reads.next_exponent) {
        return Err("A0 PHYSICAL: final read exponent");
    }

    eq.terms.push(a0_zz_row(combination, tie_columns, zz_cols)?);

    eq.terms
        .push(a0_zz_row(combination, read_columns, zz_cols)?);

    if eq.terms.len() != 13 || eq.on_masks.contains(&E::ZERO) {
        return Err("A0 PHYSICAL: incomplete equation");
    }

    Ok(eq)
}

pub(crate) fn a0_shape(born: usize, array: &str) -> Result<(usize, usize), &'static str> {
    match (born, array) {
        (1, "U3") => Ok((1, 34152)),
        (1, "ZZ") => Ok((128, 61440)),
        (1, "BZ") => Ok((32, 2048)),
        _ => {
            let &(_, _, r, c) = A0_SYMBOLS
                .iter()
                .find(|&&(name, origin, _, _)| array == name && born == origin)
                .ok_or("A0 PHYSICAL: array identity")?;

            Ok((r.div_ceil(3), c))
        }
    }
}

pub fn validate_a0_handoff(eq: &ReqEquation) -> Result<(), &'static str> {
    use std::collections::BTreeMap;

    let expected = BTreeMap::from([
        ((1, "U3"), 1_usize),
        ((1, "ZZ"), 4),
        ((1, "BZ"), 3),
        ((1, "M0"), 1),
        ((1, "M1"), 1),
        ((1, "M2"), 1),
        ((1, "M3"), 1),
        ((0, "M6"), 1),
    ]);

    let mut actual = BTreeMap::new();

    for t in &eq.terms {
        let (r, c) = a0_shape(t.born, &t.array)?;

        t.on_rows.at((r - 1) as u64)?;
        t.on_columns.at((c - 1) as u64)?;

        *actual.entry((t.born, t.array.as_str())).or_insert(0_usize) += 1;
    }

    if actual != expected || eq.terms.len() != 13 {
        return Err("A0 PHYSICAL: incomplete term inventory");
    }

    if eq.on_masks.len() != 3076 || eq.on_masks.contains(&E::ZERO) {
        return Err("A0 PHYSICAL: mask inventory");
    }

    Ok(())
}

/// Convert an attention-local physical identity
/// into the corresponding second attention identity.
fn attention_origin(group: usize, born: usize, name: &str) -> Result<usize, &'static str> {
    match (born, name) {
        (1, "U3" | "ZZ" | "BZ" | "M0" | "M1" | "M2" | "M3") => Ok(group),
        (0, "M6") => group.checked_sub(1).ok_or("ATTENTION REQ: invalid group"),
        _ => Err("ATTENTION REQ: invalid local origin"),
    }
}

#[cfg(test)]
fn a1_origin(born: usize, name: &str) -> Result<usize, &'static str> {
    attention_origin(3, born, name)
}

fn a1_shape(born: usize, name: &str) -> Result<(usize, usize), &'static str> {
    match (born, name) {
        (3, "U3" | "ZZ" | "BZ" | "M0" | "M1" | "M2" | "M3") => a0_shape(1, name),
        (2, "M6") => a0_shape(0, name),
        _ => Err("A1: invalid physical origin"),
    }
}

/// Check the complete physical inventory, including
/// logical origins rather than merely array names.
pub fn validate_a1_handoff(eq: &ReqEquation) -> Result<(), &'static str> {
    validate_attention_inventory(eq, 3, a1_shape)
}

fn validate_attention_inventory(
    eq: &ReqEquation,
    group: usize,
    shape: impl Fn(usize, &str) -> Result<(usize, usize), &'static str>,
) -> Result<(), &'static str> {
    if eq.terms.len() != 13 {
        return Err("A1: wrong physical term count");
    }

    let mut actual = std::collections::BTreeMap::new();

    for t in &eq.terms {
        let (r, c) = shape(t.born, &t.array)?;

        t.on_rows.at((r - 1) as u64)?;
        t.on_columns.at((c - 1) as u64)?;

        *actual.entry((t.born, t.array.as_str())).or_insert(0_usize) += 1;
    }

    let expected = std::collections::BTreeMap::from([
        ((group, "U3"), 1_usize),
        ((group, "ZZ"), 4),
        ((group, "BZ"), 3),
        ((group, "M0"), 1),
        ((group, "M1"), 1),
        ((group, "M2"), 1),
        ((group, "M3"), 1),
        ((group - 1, "M6"), 1),
    ]);

    if actual != expected {
        return Err("A1: physical identity inventory");
    }

    Ok(())
}

fn a1_live_shape(
    settlement: &crate::attention_settlement::A0Settlement,
    born: usize,
    array: &str,
) -> Result<(usize, usize), &'static str> {
    let small = &settlement.bound.digits.small;
    let plan = &small.smallness.plan;
    let group = small
        .reads
        .maxima
        .values
        .scores
        .attention
        .lookup
        .context
        .request_group();
    match (born == group, array) {
        (true, "U3") => Ok((1, small.allocation.total)),
        (true, "ZZ") => Ok((plan.tau, plan.zz_columns())),
        (true, "BZ") => Ok((32, 1 << settlement.bound.digits.forest.geometry.d)),
        _ => {
            let index = A0_SYMBOLS
                .iter()
                .position(|&(name, origin, _, _)| {
                    name == array && attention_origin(group, origin, name) == Ok(born)
                })
                .ok_or("A1 PHYSICAL: array identity")?;
            let matrix = &plan.matrices[index];
            Ok((matrix.rows.div_ceil(3), matrix.columns))
        }
    }
}

pub(crate) fn validate_a1_handoff_sized(
    eq: &ReqEquation,
    settlement: &crate::attention_settlement::A0Settlement,
) -> Result<(), &'static str> {
    let group = settlement
        .bound
        .digits
        .small
        .reads
        .maxima
        .values
        .scores
        .attention
        .lookup
        .context
        .request_group();
    validate_attention_inventory(eq, group, |born, array| {
        a1_live_shape(settlement, born, array)
    })
}

/// Reuse the validated attention coefficient
/// construction. Only physical origins change.
pub fn assemble_a1(a: &crate::attention_batch::A0Batch) -> Result<ReqEquation, &'static str> {
    let mut eq = assemble_a0(a)?;
    let group = a
        .endpoints
        .u3
        .settlement
        .bound
        .digits
        .small
        .reads
        .maxima
        .values
        .scores
        .attention
        .lookup
        .context
        .request_group();

    for t in &mut eq.terms {
        t.born = attention_origin(group, t.born, &t.array)?;
    }

    validate_a1_handoff_sized(&eq, &a.endpoints.u3.settlement)?;

    Ok(eq)
}

/// Export every rank-one coefficient factor.
pub fn export_a1_physical(
    eq: &ReqEquation,
    settlement: &crate::attention_settlement::A0Settlement,
) -> Result<(), &'static str> {
    let label = settlement
        .bound
        .digits
        .small
        .reads
        .maxima
        .values
        .scores
        .attention
        .lookup
        .context
        .name();
    if std::env::var_os(format!("RUSTFLASH_{label}_DUMP")).is_none() {
        return Ok(());
    }

    for (id, t) in eq.terms.iter().enumerate() {
        let (r, c) = a1_live_shape(settlement, t.born, &t.array)?;

        println!(
            "{label}_PHYS_RUST_TERM {} {} {} {} {}",
            id, t.born, t.array, r, c,
        );

        for i in 0..r {
            println!(
                "{label}_PHYS_RUST row {} {} {:?}",
                id,
                i,
                t.scale * t.on_rows.at(i as u64)?,
            );
        }

        for j in 0..c {
            println!(
                "{label}_PHYS_RUST col {} {} {:?}",
                id,
                j,
                t.on_columns.at(j as u64)?,
            );
        }
    }

    println!("{label}_PHYS_RUST_END {}", eq.terms.len());

    Ok(())
}

/// Diagnostic-only factor export.
/// Never imports reference coefficients.
pub fn export_a0_physical(
    eq: &ReqEquation,
    settlement: &crate::attention_settlement::A0Settlement,
) -> Result<(), &'static str> {
    if std::env::var_os("RUSTFLASH_A0_DUMP").is_none() {
        return Ok(());
    }

    let small = &settlement.bound.digits.small;
    let plan = &small.smallness.plan;

    for (id, t) in eq.terms.iter().enumerate() {
        let (r, c) = match (t.born, t.array.as_str()) {
            (1, "U3") => (1, small.allocation.total),
            (1, "ZZ") => (plan.tau, plan.zz_columns()),
            (1, "BZ") => (32, 2048),
            (born, name) => {
                let mu = A0_SYMBOLS
                    .iter()
                    .position(|&(n, b, _, _)| (b, n) == (born, name))
                    .ok_or("A0 PHYSICAL: array identity")?;
                let m = &plan.matrices[mu];
                (m.rows.div_ceil(3), m.columns)
            }
        };

        println!(
            "A0_PHYS_RUST_TERM {} {} {} {} {}",
            id, t.born, t.array, r, c,
        );

        for i in 0..r {
            println!(
                "A0_PHYS_RUST row {} {} {:?}",
                id,
                i,
                t.scale * t.on_rows.at(i as u64)?,
            );
        }

        for j in 0..c {
            println!(
                "A0_PHYS_RUST col {} {} {:?}",
                id,
                j,
                t.on_columns.at(j as u64)?,
            );
        }
    }

    println!("A0_PHYS_RUST_END {}", eq.terms.len());

    Ok(())
}

#[cfg(test)]
mod a0_physical_tests {
    use super::*;

    #[test]
    fn exact_a0_physical_geometry() {
        assert_eq!(a0_shape(1, "U3"), Ok((1, 34152)));
        assert_eq!(a0_shape(1, "ZZ"), Ok((128, 61440)));
        assert_eq!(a0_shape(1, "BZ"), Ok((32, 2048)));
        assert_eq!(a0_shape(1, "M0"), Ok((683, 120)));
        assert_eq!(a0_shape(1, "M1"), Ok((1366, 4)));
        assert_eq!(a0_shape(1, "M2"), Ok((2731, 32)));
        assert_eq!(a0_shape(1, "M3"), Ok((2731, 1024)));
        assert_eq!(a0_shape(0, "M6"), Ok((2731, 96)));
    }

    #[test]
    fn wrong_a0_origin_rejected() {
        assert!(a0_shape(1, "M6").is_err());
        assert!(a0_shape(0, "U3").is_err());
        assert!(a0_shape(0, "M0").is_err());
        assert!(a0_shape(1, "M4").is_err());
    }

    #[test]
    fn exact_a0_zz_padding() {
        let combination = vec![E::ONE; 128];

        let mut cols = vec![E::ZERO; A0_ZZ_COLS];

        cols[0] = E::ONE;
        cols[A0_ZZ_COLS / 2] = E::ONE;
        cols[A0_ZZ_COLS - 1] = E::ONE;

        let t = a0_zz_row(&combination, cols, A0_ZZ_COLS).unwrap();

        assert_eq!(t.born, 1);
        assert_eq!(t.on_columns.at(0), Ok(E::ONE));
        assert_eq!(t.on_columns.at(30720), Ok(E::ONE));
        assert_eq!(t.on_columns.at(61439), Ok(E::ONE));
        assert_eq!(t.on_columns.at(61440), Ok(E::ZERO));
        assert_eq!(t.on_columns.at(65535), Ok(E::ZERO));
    }

    #[test]
    fn invalid_a0_zz_geometry_rejected() {
        assert!(a0_zz_row(&[E::ONE; 64], vec![E::ZERO; A0_ZZ_COLS], A0_ZZ_COLS).is_err());

        assert!(a0_zz_row(&[E::ONE; 128], vec![E::ZERO; A0_ZZ_COLS - 1], A0_ZZ_COLS).is_err());
    }
}

/// G1 uses eight owned symbol matrices and one
/// inherited stream matrix.
///
/// The inherited xbI is G0's xbO, namely M7.
/// Its original commitment identity must survive CS.
pub(crate) const G1_SYMBOL_IDENTITIES: [(usize, &str); 9] = [
    (2, "M0"),
    (2, "M1"),
    (2, "M2"),
    (2, "M3"),
    (2, "M4"),
    (2, "M5"),
    (2, "M6"),
    (2, "M7"),
    (0, "M7"),
];

fn body_symbols(group: usize) -> impl Iterator<Item = (usize, &'static str)> {
    G1_SYMBOL_IDENTITIES
        .into_iter()
        .map(move |(born, name)| (born + group - 2, name))
}

#[cfg(test)]
fn g1_term_count(born: usize, array: &str) -> Option<usize> {
    body_term_count(2, born, array)
}

fn body_term_count(group: usize, born: usize, array: &str) -> Option<usize> {
    match (born == group, array) {
        (true, "U3") => Some(1),
        (true, "ZZ") => Some(4),
        (true, "BZ") => Some(3),
        _ if body_symbols(group).any(|identity| identity == (born, array)) => Some(1),
        _ => None,
    }
}

fn body_layout_shape(
    layout: &flashprove_iop::req_layout::ReqLayout,
    group: usize,
    born: usize,
    array: &str,
) -> Result<(usize, usize), &'static str> {
    if group < 2 || group % 2 != 0 || body_term_count(group, born, array).is_none() {
        return Err("MODEL PHYSICAL: array identity");
    }
    let entry = layout
        .find(born, array)
        .ok_or("MODEL PHYSICAL: missing layout array")?;
    let rows = usize::try_from(entry.matrix.size_i).map_err(|_| "MODEL PHYSICAL: row size")?;
    let cols = usize::try_from(entry.matrix.size_c).map_err(|_| "MODEL PHYSICAL: column size")?;
    if rows == 0 || cols == 0 {
        return Err("MODEL PHYSICAL: empty layout array");
    }
    Ok((rows, cols))
}

/// Validate the complete logical inventory.
///
/// Physical oracle admission remains separate.
pub fn validate_g1_handoff(
    equation: &ReqEquation,
    layout: &flashprove_iop::req_layout::ReqLayout,
    used: u32,
    outgoing: u32,
) -> Result<(), &'static str> {
    validate_body_handoff(equation, layout, 2, used, outgoing)
}

pub(crate) fn validate_body_handoff(
    equation: &ReqEquation,
    layout: &flashprove_iop::req_layout::ReqLayout,
    group: usize,
    used: u32,
    outgoing: u32,
) -> Result<(), &'static str> {
    if group < 2 || group % 2 != 0 {
        return Err("MODEL PHYSICAL: invalid group");
    }
    use std::collections::BTreeMap;

    let mut expected = BTreeMap::from([
        ((group, "U3"), 1_usize),
        ((group, "ZZ"), 4),
        ((group, "BZ"), 3),
    ]);

    for identity in body_symbols(group) {
        expected.insert(identity, 1);
    }

    let mut actual = BTreeMap::new();

    for term in &equation.terms {
        let (rows, cols) = body_layout_shape(layout, group, term.born, &term.array)?;

        term.on_rows.at((rows - 1) as u64)?;
        term.on_columns.at((cols - 1) as u64)?;

        *actual
            .entry((term.born, term.array.as_str()))
            .or_insert(0_usize) += 1;
    }

    if actual != expected || equation.terms.len() != 17 {
        return Err("G1 PHYSICAL: incomplete term inventory");
    }

    if outgoing >= used || equation.on_masks.len() != used as usize {
        return Err("G1 PHYSICAL: mask inventory");
    }

    for (j, &coefficient) in equation.on_masks.iter().enumerate() {
        if (coefficient == E::ZERO) != (j == outgoing as usize) {
            return Err("G1 PHYSICAL: incorrect free mask");
        }
    }

    Ok(())
}

/// Complete the G1 physical equation using the
/// already settled affine and U3 component.
///
/// MatrixTie factors already include leadF.
/// Only digit binding claims need ordinary
/// batching powers applied here.
pub fn assemble_g1(
    equation: ReqEquation,
    claims: &crate::model_smallness_claims::SmallnessClaims,
    reads: &flashprove_iop::smallness_reads::Reads,
    plan: &flashprove_iop::smallness::Plan,
    layout: &flashprove_iop::req_layout::ReqLayout,
) -> Result<ReqEquation, &'static str> {
    assemble_body(equation, claims, reads, plan, layout, 2)
}

pub(crate) fn assemble_body(
    mut equation: ReqEquation,
    claims: &crate::model_smallness_claims::SmallnessClaims,
    reads: &flashprove_iop::smallness_reads::Reads,
    plan: &flashprove_iop::smallness::Plan,
    layout: &flashprove_iop::req_layout::ReqLayout,
    group: usize,
) -> Result<ReqEquation, &'static str> {
    if equation.terms.len() != 1
        || equation.terms[0].born != group
        || equation.terms[0].array != "U3"
        || claims.chi == E::ZERO
        || claims.plan.ties != plan.matrices.len()
        || claims.ties.len() != claims.plan.ties
        || reads.rows.len() != claims.plan.reads
    {
        return Err("G1 PHYSICAL: initial inventory");
    }

    if body_layout_shape(layout, group, group, "U3")? != (1, reads.covered_entries)
        || body_layout_shape(layout, group, group, "ZZ")? != (plan.tau, plan.zz_columns())
        || body_layout_shape(layout, group, group, "BZ")? != (32, 2048)
    {
        return Err("G1 PHYSICAL: digit or U3 layout shape");
    }
    for ((born, name), matrix) in body_symbols(group).zip(&plan.matrices) {
        if body_layout_shape(layout, group, born, name)?
            != (matrix.rows.div_ceil(3), matrix.columns)
        {
            return Err("G1 PHYSICAL: symbol layout shape");
        }
    }

    append_digit_bindings(&mut equation, claims, group)?;
    append_smallness_zz(&mut equation, &claims.ties, reads, group)?;
    append_symbol_ties_plan(&mut equation, &claims.ties, plan, claims.chi, group)?;
    Ok(equation)
}

/// Diagnostic factor export.
/// This does not read any C++ reference coefficients.
pub fn export_g1_physical(
    equation: &ReqEquation,
    layout: &flashprove_iop::req_layout::ReqLayout,
) -> Result<(), &'static str> {
    export_body_physical(equation, layout, 2)
}

pub(crate) fn export_body_physical(
    equation: &ReqEquation,
    layout: &flashprove_iop::req_layout::ReqLayout,
    group: usize,
) -> Result<(), &'static str> {
    let label = format!("G{}", group / 2);
    let old_trace = std::env::var_os(format!("RUSTFLASH_{label}_DUMP")).is_some();
    let trace = std::env::var_os("FP_MIG01_PHYSICAL_REQ_TRACE").is_some();
    if !old_trace && !trace {
        return Ok(());
    }

    let mut ordinals = std::collections::BTreeMap::new();
    for (id, term) in equation.terms.iter().enumerate() {
        let (rows, cols) = body_layout_shape(layout, group, term.born, &term.array)?;
        if old_trace {
            println!(
                "{label}_PHYS_RUST_TERM {id} {} {} {rows} {cols}",
                term.born, term.array
            );
            for i in 0..rows {
                println!(
                    "{label}_PHYS_RUST row {id} {i} {:?}",
                    term.scale * term.on_rows.at(i as u64)?
                );
            }
            for j in 0..cols {
                println!(
                    "{label}_PHYS_RUST col {id} {j} {:?}",
                    term.on_columns.at(j as u64)?
                );
            }
        }
        if trace {
            let ordinal = ordinals
                .entry((term.born, term.array.as_str()))
                .or_insert(0);
            // Rust appends the ZZ tie row before the reads row.
            let reference_index = match (term.array.as_str(), *ordinal) {
                ("ZZ", 2) => 3,
                ("ZZ", 3) => 2,
                _ => *ordinal,
            };
            *ordinal += 1;
            export_normalized_term(&label, term, reference_index, rows, cols)?;
        }
    }

    if old_trace {
        println!("{label}_PHYS_RUST_END {}", equation.terms.len());
    }
    if trace {
        println!("{label}_REQ_END {}", equation.terms.len());
    }

    Ok(())
}

#[cfg(test)]
mod g1_physical_tests {
    use super::*;

    #[test]
    fn g1_owned_symbol_geometry() {
        for &(born, name) in &G1_SYMBOL_IDENTITIES[..8] {
            assert_eq!(born, 2);
            assert_eq!(g1_term_count(born, name), Some(1));
        }
    }

    #[test]
    fn g1_inherited_stream_geometry() {
        assert_eq!(G1_SYMBOL_IDENTITIES[8], (0, "M7"));
        assert_eq!(g1_term_count(0, "M7"), Some(1));
    }

    #[test]
    fn g1_nonexistent_owned_input_rejected() {
        assert_eq!(g1_term_count(2, "M8"), None);
    }

    #[test]
    fn g1_foreign_wrong_origin_rejected() {
        assert_eq!(g1_term_count(1, "M7"), None);
        assert_eq!(g1_term_count(0, "M8"), None);
    }

    #[test]
    fn g1_digit_geometry() {
        assert_eq!(g1_term_count(2, "ZZ"), Some(4));
        assert_eq!(g1_term_count(2, "BZ"), Some(3));
        assert_eq!(g1_term_count(2, "U3"), Some(1));
    }

    #[test]
    fn g1_distinct_physical_identities() {
        let ids: std::collections::BTreeSet<_> = G1_SYMBOL_IDENTITIES.into_iter().collect();
        assert_eq!(ids.len(), 9);
        assert!(ids.contains(&(0, "M7")));
        assert!(ids.contains(&(2, "M7")));
    }
}

pub(crate) fn export_full_g0_physical(
    equation: &ReqEquation,
    plan: &flashprove_iop::smallness::Plan,
    u3_size: usize,
) -> Result<(), &'static str> {
    if std::env::var_os("FP_MIG01_G0_PHYSICAL_TRACE").is_none() {
        return Ok(());
    }
    let mut ordinals = std::collections::BTreeMap::new();
    for term in &equation.terms {
        let (rows, cols) = match term.array.as_str() {
            "U3" => (1, u3_size),
            "ZZ" => (plan.tau, plan.zz_columns()),
            "BZ" => (32, 2048),
            name => {
                let matrix = name
                    .strip_prefix('M')
                    .and_then(|id| id.parse::<usize>().ok())
                    .and_then(|id| plan.matrices.get(id))
                    .ok_or("G0 PHYSICAL: unknown trace array")?;
                (matrix.rows.div_ceil(3), matrix.columns)
            }
        };
        let ordinal = ordinals.entry(term.array.as_str()).or_insert(0);
        let reference_index = match (term.array.as_str(), *ordinal) {
            ("ZZ", 2) => 3,
            ("ZZ", 3) => 2,
            _ => *ordinal,
        };
        *ordinal += 1;
        export_normalized_term("G0", term, reference_index, rows, cols)?;
    }
    println!("G0_REQ_END {}", equation.terms.len());
    Ok(())
}

fn export_normalized_term(
    label: &str,
    term: &ReqTerm,
    reference_index: usize,
    rows: usize,
    cols: usize,
) -> Result<(), &'static str> {
    let pivot = term.on_rows.at(0)?;
    let inv = inverse(pivot).ok_or("MODEL PHYSICAL: zero trace pivot")?;
    let emit = |x: E| {
        let [a, b, c] = x.0.map(flashprove_field::Fp::value);
        println!("{label}_REQ_VALUE {a} {b} {c}");
    };
    println!(
        "{label}_REQ_TERM {} {} {reference_index} {rows} {cols}",
        term.born, term.array
    );
    for i in 0..rows {
        emit(term.on_rows.at(i as u64)? * inv);
    }
    let scale = term.scale * pivot;
    for j in 0..cols {
        emit(scale * term.on_columns.at(j as u64)?);
    }
    Ok(())
}

#[cfg(test)]
mod a1_origin_tests {
    use super::*;

    #[test]
    fn attention_own_arrays_move_to_group3() {
        for name in ["U3", "ZZ", "BZ", "M0", "M1", "M2", "M3"] {
            assert_eq!(a1_origin(1, name), Ok(3));

            assert_eq!(a1_shape(3, name), a0_shape(1, name));
        }
    }

    #[test]
    fn inherited_qa_preserves_relative_origin() {
        assert_eq!(a1_origin(0, "M6"), Ok(2));

        assert_eq!(a1_shape(2, "M6"), Ok((2731, 96)));
    }

    #[test]
    fn inherited_qa_rejects_wrong_origin() {
        for born in [0, 1, 3, 4] {
            assert!(a1_shape(born, "M6").is_err());
        }
    }

    #[test]
    fn unknown_physical_array_rejected() {
        assert!(a1_shape(3, "M7").is_err());
        assert!(a1_origin(1, "M6").is_err());
        assert!(a1_origin(0, "M0").is_err());
    }
}

// H: four new matrices and one inherited
// G1 residual-stream matrix.
pub(crate) const H_SYMBOLS: [(&str, usize, usize, usize); 5] = [
    ("M0", 4, 16384, 20),
    ("M1", 4, 4096, 16),
    ("M2", 4, 4096, 2),
    ("M3", 4, 8192, 1536),
    ("M7", 2, 8192, 20),
];

pub fn assemble_head(a: &crate::head_lookup::HeadBatch) -> Result<ReqEquation, &'static str> {
    let equation = assemble_head_for_group(a, 4)?;
    validate_head_handoff(&equation)?;
    Ok(equation)
}

pub(crate) fn assemble_full_head(
    a: &crate::head_lookup::HeadBatch,
    layout: &flashprove_iop::req_layout::ReqLayout,
    group: usize,
) -> Result<ReqEquation, &'static str> {
    let equation = assemble_head_for_group(a, group)?;
    let bound = &a
        .settlement
        .weight
        .join
        .policy
        .ledger
        .endpoints
        .covered
        .functional
        .bindings;
    let plan = &bound.digits.small.smallness.plan;
    for (born, name, rows, cols) in [
        (group, "U3", 1, a.settlement.reads.covered_entries),
        (group, "ZZ", plan.tau, plan.zz_columns()),
        (group, "BZ", 32, 2048),
    ] {
        let array = layout
            .find(born, name)
            .ok_or("H PHYSICAL: missing layout array")?;
        if (array.matrix.size_i, array.matrix.size_c) != (rows as u64, cols as u64) {
            return Err("H PHYSICAL: layout geometry");
        }
    }
    let trace = std::env::var_os("FP_H_PHYSICAL_TRACE").is_some();
    if trace {
        for (index, value) in equation.on_masks.iter().enumerate() {
            println!("H_DIFF mask {index} {value:?}");
        }
        println!("H_DIFF target {:?}", equation.target);
    }
    for (index, term) in equation.terms.iter().enumerate() {
        let array = layout
            .find(term.born, &term.array)
            .ok_or("H PHYSICAL: missing layout term")?;
        let rows = array.matrix.size_i;
        let columns = array.matrix.size_c;
        if index >= 6 && index < 6 + plan.matrices.len() {
            let matrix = &plan.matrices[index - 6];
            if (rows, columns) != (matrix.rows.div_ceil(3) as u64, matrix.columns as u64) {
                return Err("H PHYSICAL: symbol layout geometry");
            }
        }
        term.on_rows
            .at(rows.checked_sub(1).ok_or("H PHYSICAL: empty row span")?)?;
        term.on_columns.at(columns
            .checked_sub(1)
            .ok_or("H PHYSICAL: empty column span")?)?;
        if trace {
            println!(
                "H_PHYS_RUST_TERM {index} {} {} {rows} {columns}",
                term.born, term.array
            );
            for row in 0..rows {
                println!(
                    "H_PHYS_RUST row {index} {row} {:?}",
                    term.scale * term.on_rows.at(row)?
                );
            }
            for column in 0..columns {
                println!(
                    "H_PHYS_RUST col {index} {column} {:?}",
                    term.on_columns.at(column)?
                );
            }
        }
    }
    if trace {
        println!("H_PHYS_RUST_END {}", equation.terms.len());
    }

    Ok(equation)
}

fn assemble_head_for_group(
    a: &crate::head_lookup::HeadBatch,
    group: usize,
) -> Result<ReqEquation, &'static str> {
    let s = &a.settlement;
    let bound = &s
        .weight
        .join
        .policy
        .ledger
        .endpoints
        .covered
        .functional
        .bindings;
    let plan = &bound.digits.small.smallness.plan;
    let slots = bound.digits.small.norm.planes.lookup.state.next_slot as usize;
    let u3 = s.reads.covered_entries;
    let bindings = &bound.bindings;
    if a.batch.next != s.claims.total
        || bindings.len() != 4
        || s.ties.len() != plan.matrices.len()
        || s.reads.combination_weights.len() != plan.tau
        || s.weight.merge.outgoing_slot as usize >= slots
    {
        return Err("H PHYSICAL: initial inventory");
    }

    let mut eq = partial_equation(
        &a.batch.row,
        &a.masks,
        group,
        u3,
        u3.next_power_of_two(),
        slots,
    )?;

    if eq.target != a.target {
        return Err("H PHYSICAL: target mismatch");
    }

    // Four digit-binding claims, five terms.
    let expected = [
        ("ZZ join", 2),
        ("BZ leaves", 1),
        ("BZ bits", 1),
        ("BZ count", 1),
    ];

    let mut w = power(
        s.chi,
        s.claims
            .section("digit-bindings")
            .map_err(|_| "H PHYSICAL: digit claim order")?
            .0,
    );

    for (claim, (name, count)) in bindings.iter().zip(expected) {
        if claim.name != name || claim.terms.len() != count {
            return Err("H PHYSICAL: digit order");
        }

        for t in &claim.terms {
            eq.terms
                .push(digit_term_sized(t, group, w, plan.zz_columns())?);
        }

        w *= s.chi;
    }

    // Matrix ties and read rows already
    // contain their full leadF coefficients.
    let half = plan.matrix_rows;
    let cols = plan.zz_columns();

    let combination = &s.reads.combination_weights;

    let mut tie_columns = vec![E::ZERO; cols];
    let mut read_columns = vec![E::ZERO; cols];

    let mut next = 0;

    for (mu, tie) in s.ties.iter().enumerate() {
        let matrix = &plan.matrices[mu];
        let (rows, cols) = (matrix.rows, matrix.columns);
        let (born, name) = if mu + 1 == plan.matrices.len() {
            (
                group
                    .checked_sub(2)
                    .ok_or("H PHYSICAL: missing border owner")?,
                "M7".to_string(),
            )
        } else {
            (group, format!("M{mu}"))
        };

        let packed = rows.div_ceil(3);

        if tie.matrix != mu
            || tie.zz_first != next
            || &tie.combination_weights != combination
            || tie.low_weights.len() != rows
            || tie.high_weights.len() != rows
            || tie.symbol_rows.len() != packed
            || tie.symbol_columns.len() != cols
        {
            return Err("H PHYSICAL: tie geometry");
        }

        add_digit_window(
            &mut tie_columns,
            half,
            tie.zz_first,
            &tie.low_weights,
            &tie.high_weights,
        )?;

        next += rows;

        let base = power(s.chi, plan.tau);

        let on_rows = IndexWeights::powers(base, packed.next_power_of_two().trailing_zeros())?;

        for (j, &v) in tie.symbol_rows.iter().enumerate() {
            if on_rows.at(j as u64)? != v {
                return Err("H PHYSICAL: symbol row");
            }
        }

        let mut columns = vec![E::ZERO; cols.next_power_of_two()];

        columns[..cols].copy_from_slice(&tie.symbol_columns);

        eq.terms.push(ReqTerm {
            born,
            array: name,
            scale: E::ONE,
            on_rows,
            on_columns: IndexWeights::written(columns),
        });
    }

    if next != half {
        return Err("H PHYSICAL: incomplete tie coverage");
    }

    for read in &s.reads.rows {
        let tie = s.ties.get(read.matrix).ok_or("H PHYSICAL: read matrix")?;

        let end = read
            .zz_first
            .checked_add(read.zz_low.len())
            .ok_or("H PHYSICAL: read overflow")?;

        if read.zz_first < tie.zz_first || end > tie.zz_first + tie.low_weights.len() {
            return Err("H PHYSICAL: foreign read");
        }

        add_digit_window(
            &mut read_columns,
            half,
            read.zz_first,
            &read.zz_low,
            &read.zz_high,
        )?;
    }

    let (scale, on_rows) = factor_rows(combination)?;
    for mut columns in [tie_columns, read_columns] {
        columns.resize(cols.next_power_of_two(), E::ZERO);
        eq.terms.push(ReqTerm {
            born: group,
            array: "ZZ".into(),
            scale,
            on_rows: on_rows.clone(),
            on_columns: IndexWeights::written(columns),
        });
    }

    let outgoing = s.weight.merge.outgoing_slot as usize;
    if eq.terms.len() != 8 + plan.matrices.len()
        || eq
            .on_masks
            .iter()
            .enumerate()
            .any(|(index, value)| (*value == E::ZERO) != (index == outgoing))
    {
        return Err("H PHYSICAL: final inventory");
    }

    Ok(eq)
}

pub(crate) fn head_shape(born: usize, array: &str) -> Result<(usize, usize), &'static str> {
    match (born, array) {
        (4, "U3") => Ok((1, 11264)),
        (4, "ZZ") => Ok((128, 81920)),
        (4, "BZ") => Ok((32, 2048)),
        _ => {
            let &(_, _, r, c) = H_SYMBOLS
                .iter()
                .find(|&&(name, origin, _, _)| name == array && origin == born)
                .ok_or("H PHYSICAL: array identity")?;

            Ok((r.div_ceil(3), c))
        }
    }
}

pub fn validate_head_handoff(eq: &ReqEquation) -> Result<(), &'static str> {
    use std::collections::BTreeMap;

    let expected = BTreeMap::from([
        ((4, "U3"), 1_usize),
        ((4, "ZZ"), 4),
        ((4, "BZ"), 3),
        ((4, "M0"), 1),
        ((4, "M1"), 1),
        ((4, "M2"), 1),
        ((4, "M3"), 1),
        ((2, "M7"), 1),
    ]);

    let mut actual = BTreeMap::new();

    for t in &eq.terms {
        let (r, c) = head_shape(t.born, &t.array)?;

        t.on_rows.at((r - 1) as u64)?;
        t.on_columns.at((c - 1) as u64)?;

        *actual.entry((t.born, t.array.as_str())).or_insert(0_usize) += 1;
    }

    if actual != expected || eq.terms.len() != 13 {
        return Err("H PHYSICAL: term inventory");
    }

    if eq.on_masks.len() != 2879
        || eq.on_masks[2878] != E::ZERO
        || eq.on_masks[..2878].contains(&E::ZERO)
    {
        return Err("H PHYSICAL: mask inventory");
    }

    Ok(())
}

pub fn export_head_physical(eq: &ReqEquation) -> Result<(), &'static str> {
    validate_head_handoff(eq)?;

    for (i, t) in eq.terms.iter().enumerate() {
        let (r, c) = head_shape(t.born, &t.array)?;

        println!(
            "H_PHYSICAL_TERM id={} born={} array={} rows={} columns={} scale={:?}",
            i, t.born, t.array, r, c, t.scale,
        );

        for j in 0..r {
            println!(
                "H_PHYSICAL_FACTOR term={} axis=row index={} value={:?}",
                i,
                j,
                t.on_rows.at(j as u64)?,
            );
        }

        for j in 0..c {
            println!(
                "H_PHYSICAL_FACTOR term={} axis=column index={} value={:?}",
                i,
                j,
                t.on_columns.at(j as u64)?,
            );
        }
    }

    println!("H_PHYSICAL_REQ terms=13 arrays=8 masks=2879");
    println!("H_PHYSICAL_REQ_ASSEMBLY=PASS");

    Ok(())
}
