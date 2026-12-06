//! Pending linear claim on the committed weight table.
//!
//! Upstream: vf_weights_pending_claim.h, wsPending().
//!
//! The external index-mask entry is deliberately not
//! assigned here. Its allocation belongs to the
//! request-level mask ledger.

use flashprove_field::Ext3 as E;

use crate::model_weight_factors::ProjectionClaims;
use crate::model_weight_merge::{MergeView, WeightMerge};

#[derive(Debug, Clone)]
pub struct PendingWeight {
    matrix_rows: usize,
    first: usize,
    values: Vec<E>,
    psi: Vec<E>,
    beta: E,
    target: E,
}

impl PendingWeight {
    pub fn from_parts(
        gamma: &[E],
        first: usize,
        last: usize,
        rm: &[E],
        beta: E,
        target: E,
    ) -> Result<Self, String> {
        if gamma.is_empty()
            || first >= last
            || last > gamma.len()
            || rm.is_empty()
            || rm.len() > 32
            || beta == E::ZERO
        {
            return Err("WEIGHT_PENDING: invalid geometry".into());
        }

        if gamma[..first]
            .iter()
            .chain(&gamma[last..])
            .any(|&v| v != E::ZERO)
        {
            return Err("WEIGHT_PENDING: coefficients outside support".into());
        }

        let psi = rm.iter().rev().copied().collect();

        Ok(Self {
            matrix_rows: gamma.len(),
            first,
            values: gamma[first..last].to_vec(),
            psi,
            beta,
            target,
        })
    }

    pub fn matrix_rows(&self) -> usize {
        self.matrix_rows
    }

    pub fn first(&self) -> usize {
        self.first
    }

    pub fn last(&self) -> usize {
        self.first + self.values.len()
    }

    pub fn values(&self) -> &[E] {
        &self.values
    }

    pub fn psi(&self) -> &[E] {
        &self.psi
    }

    pub fn beta(&self) -> E {
        self.beta
    }

    pub fn target(&self) -> E {
        self.target
    }

    pub fn row_bits(&self) -> u32 {
        usize::BITS - (self.matrix_rows - 1).leading_zeros()
    }

    pub fn row_coefficient(&self, row: usize) -> E {
        if row < self.first || row >= self.last() {
            E::ZERO
        } else {
            self.values[row - self.first]
        }
    }

    pub fn column_coefficient(&self, col: u64) -> Result<E, String> {
        if col >= (1_u64 << self.psi.len()) {
            return Err("WEIGHT_PENDING: column bounds".into());
        }

        Ok(self.psi.iter().enumerate().fold(E::ONE, |a, (j, &z)| {
            a * if (col >> j) & 1 == 1 { z } else { E::ONE - z }
        }))
    }

    /// Coefficient on logical weight-table cell.
    pub fn coefficient(&self, row: usize, col: u64) -> Result<E, String> {
        Ok(self.row_coefficient(row) * self.column_coefficient(col)?)
    }

    /// Residual of the pending equation after an
    /// authenticated evaluation and mask are supplied.
    ///
    /// Does not authenticate either argument.
    pub fn residual(&self, evaluation: E, external_mask: E) -> E {
        evaluation + self.beta * external_mask - self.target
    }
}

pub fn build(projection: &ProjectionClaims, merge: &WeightMerge) -> Result<PendingWeight, String> {
    build_group(projection, merge.view(), 0)
}

/// Construct the complete pending functional
/// while leaving the external mask unallocated.
pub fn build_group(
    projection: &ProjectionClaims,
    merge: MergeView<'_>,
    model_group: usize,
) -> Result<PendingWeight, String> {
    merge.validate_group(model_group)?;

    let total_claims = 32 + usize::from(model_group == 0);

    let layout = &projection.layout;

    if !projection.missing.is_empty()
        || projection.claims.len() != total_claims
        || merge.claim_slots.len() != total_claims
        || merge.coefficients.len() != total_claims
        || projection.gamma.len() != layout.rows
        || merge.rm.len() != layout.lk
    {
        return Err("WEIGHT_PENDING: incomplete claims".into());
    }

    if merge.row.slots.contains_key(&merge.outgoing_slot) {
        return Err("WEIGHT_PENDING: external slot used locally".into());
    }

    let mut first = usize::MAX;
    let mut last = 0_usize;

    for (i, c) in projection.claims.iter().enumerate() {
        if c.index != i || c.slot != merge.claim_slots[i] {
            return Err("WEIGHT_PENDING: claim order".into());
        }

        c.claim.validate(layout)?;

        let unit = layout
            .units
            .get(c.claim.unit)
            .ok_or("WEIGHT_PENDING: unit bounds")?;

        if model_group == 1 && (unit.x == 12 || !(4..8).contains(&unit.layer)) {
            return Err("WEIGHT_PENDING: foreign model unit".into());
        }

        let end = unit
            .off
            .checked_add(unit.rows)
            .ok_or("WEIGHT_PENDING: unit overflow")?;

        first = first.min(unit.off);
        last = last.max(end);
    }

    let pending = PendingWeight::from_parts(
        &projection.gamma,
        first,
        last,
        merge.rm,
        merge.beta,
        merge.fvp,
    )?;

    // Check that the conversion to LIN's
    // low-bit-first convention preserves every
    // column equality coefficient.
    for col in 0..(1_u64 << layout.lk) {
        let direct = merge.rm.iter().enumerate().fold(E::ONE, |a, (j, &z)| {
            let b = layout.lk - 1 - j;

            a * if (col >> b) & 1 == 1 { z } else { E::ONE - z }
        });

        if pending.column_coefficient(col)? != direct {
            return Err("WEIGHT_PENDING: point orientation".into());
        }
    }

    let nonzero = pending.values().iter().filter(|&&v| v != E::ZERO).count();

    println!(
        "MODEL_WEIGHT_PENDING_SUPPORT first={} last={} length={} nonzero={}",
        pending.first(),
        pending.last(),
        pending.values().len(),
        nonzero
    );

    println!(
        "MODEL_WEIGHT_PENDING_POINT_OK columns={} coordinates={} order=low_bit_first",
        1_u64 << layout.lk,
        pending.psi().len()
    );

    println!(
        "MODEL_WEIGHT_PENDING_MASK external=1 local_slot={} allocated=0",
        merge.outgoing_slot
    );

    println!(
        "MODEL_WEIGHT_PENDING_OK claims={} matrix_rows={} row_bits={} column_bits={} nonzero={}",
        total_claims,
        pending.matrix_rows(),
        pending.row_bits(),
        pending.psi().len(),
        nonzero
    );

    println!(
        "MODEL_WEIGHT_PENDING_SCOPE=FUNCTIONAL_CONSTRUCTED_LIN_LEDGER_AND_AUTHENTICATION_PENDING"
    );

    println!(
        "FF_WEIGHT_PENDING model_group={} claims={} first={} last={} matrix_rows={} columns={} nonzero={} external_slot={}",
        model_group,
        total_claims,
        pending.first(),
        pending.last(),
        pending.matrix_rows(),
        1_u64 << pending.psi().len(),
        nonzero,
        merge.outgoing_slot,
    );

    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(n: u64) -> E {
        E::from_base(Fp::from_canonical(n).unwrap())
    }

    #[test]
    fn exact_support_and_padding() {
        let p = PendingWeight::from_parts(
            &[E::ZERO, e(2), e(3), E::ZERO],
            1,
            3,
            &[e(5)],
            E::ONE,
            E::ZERO,
        )
        .unwrap();

        assert_eq!(p.first(), 1);
        assert_eq!(p.last(), 3);
        assert_eq!(p.row_bits(), 2);

        assert_eq!(p.row_coefficient(0), E::ZERO);
        assert_eq!(p.row_coefficient(1), e(2));
        assert_eq!(p.row_coefficient(2), e(3));
        assert_eq!(p.row_coefficient(3), E::ZERO);
        assert_eq!(p.row_coefficient(4), E::ZERO);
    }

    #[test]
    fn exact_low_bit_column_order() {
        let p = PendingWeight::from_parts(&[E::ONE], 0, 1, &[e(2), e(3)], E::ONE, E::ZERO).unwrap();

        assert_eq!(p.psi(), &[e(3), e(2)]);

        assert_eq!(p.column_coefficient(1).unwrap(), (E::ONE - e(2)) * e(3));

        assert_eq!(p.column_coefficient(2).unwrap(), e(2) * (E::ONE - e(3)));
    }

    #[test]
    fn exact_tensor_evaluation() {
        let p = PendingWeight::from_parts(&[e(2), e(3)], 0, 2, &[e(5)], e(7), E::ZERO).unwrap();

        let w = [[e(11), e(13)], [e(17), e(19)]];

        let mut actual = E::ZERO;

        for (y, row) in w.iter().enumerate() {
            for (c, &value) in row.iter().enumerate() {
                actual += value * p.coefficient(y, c as u64).unwrap();
            }
        }

        let direct = e(2) * (e(11) * (E::ONE - e(5)) + e(13) * e(5))
            + e(3) * (e(17) * (E::ONE - e(5)) + e(19) * e(5));

        assert_eq!(actual, direct);
    }

    #[test]
    fn exact_external_mask_sign() {
        let p = PendingWeight::from_parts(&[E::ONE], 0, 1, &[E::ONE], e(7), e(43)).unwrap();

        assert_eq!(p.residual(e(8), e(5)), E::ZERO);

        assert_ne!(p.residual(e(9), e(5)), E::ZERO);

        assert_ne!(p.residual(e(8), e(6)), E::ZERO);
    }

    #[test]
    fn malformed_support_rejected() {
        assert!(
            PendingWeight::from_parts(&[e(2), e(3)], 1, 2, &[E::ONE], E::ONE, E::ZERO,).is_err()
        );
    }

    #[test]
    fn zero_external_mask_factor_rejected() {
        assert!(PendingWeight::from_parts(&[E::ONE], 0, 1, &[E::ONE], E::ZERO, E::ZERO,).is_err());
    }

    #[test]
    fn invalid_column_rejected() {
        let p = PendingWeight::from_parts(&[E::ONE], 0, 1, &[E::ONE], E::ONE, E::ZERO).unwrap();

        assert!(p.column_coefficient(2).is_err());
    }
}
