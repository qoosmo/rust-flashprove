//! CPU commitments for FOLD's standalone fresh mask.

use crate::coins::{generate_field_coins, generate_leaf_salts, FieldCoinError, LeafSaltError};
use crate::fold_witness::FoldWitnessError;
use crate::oracle::{commit_oracle, AssemblyError, OraclePart, RowBatch, RowField};
use crate::sumcheck::{FoldHidingPolynomial, ProductSumcheckError};
use flashprove_field::{Ext3, Fp};
use flashprove_iop::code::Code;
use flashprove_iop::fold::fold_mask_columns;
use flashprove_merkle::{prover::OracleCommitment, OracleTreeShape};

#[derive(Debug)]
pub enum FreshFoldMaskError {
    Shape,
    Hiding(ProductSumcheckError),
    Table(FoldWitnessError),
    FieldCoins(FieldCoinError),
    LeafSalts(LeafSaltError),
    Assembly(AssemblyError),
}

impl std::fmt::Display for FreshFoldMaskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FOLD fresh mask: {self:?}")
    }
}

impl std::error::Error for FreshFoldMaskError {}

/// A committed mask and its private inputs for the epsilon round and witness.
pub struct FreshFoldMask {
    commitment: OracleCommitment,
    hiding: FoldHidingPolynomial,
    tails: Vec<Ext3>,
}

impl FreshFoldMask {
    /// Independently draw the hiding coefficients, encoding tails, and leaf salts.
    pub fn generate(
        main_bits: u32,
        mask_bits: u32,
        code: Code,
        shape: OracleTreeShape,
    ) -> Result<Self, FreshFoldMaskError> {
        let (rows, _, tail_width) = validate(main_bits, mask_bits, code, &shape)?;
        let hiding = draw_extension(2 * main_bits as usize + 1)?;
        let tail_count = rows
            .checked_mul(tail_width)
            .ok_or(FreshFoldMaskError::Shape)?;
        let tails = draw_extension(tail_count)?;
        let salts = generate_leaf_salts(&shape).map_err(FreshFoldMaskError::LeafSalts)?;
        Self::commit(mask_bits, code, shape, hiding, tails, salts)
    }

    /// Supply independent hiding coefficients in hp_place order, tails in
    /// row-bit order, and the leaves' salts for a standalone mask tree.
    pub fn commit(
        mask_bits: u32,
        code: Code,
        shape: OracleTreeShape,
        hiding: Vec<Ext3>,
        tails: Vec<Ext3>,
        salts: Vec<u8>,
    ) -> Result<Self, FreshFoldMaskError> {
        let hiding = FoldHidingPolynomial::new(&hiding).map_err(FreshFoldMaskError::Hiding)?;
        let main_bits = u32::try_from(hiding.variables()).map_err(|_| FreshFoldMaskError::Shape)?;
        let (rows, width, tail_width) = validate(main_bits, mask_bits, code, &shape)?;
        if rows.checked_mul(tail_width) != Some(tails.len()) {
            return Err(FreshFoldMaskError::Shape);
        }
        let messages = hiding
            .witness_table(mask_bits, width)
            .map_err(FreshFoldMaskError::Table)?;
        let messages = row_major_limbs(&messages, rows)?;
        let tail_limbs = row_major_limbs(&tails, rows)?;
        let part = OraclePart {
            main: None,
            mask: Some(RowBatch {
                code,
                field: RowField::Cubic,
                rows,
                messages: &messages,
                tails: &tail_limbs,
            }),
        };
        let commitment =
            commit_oracle(shape, &[part], salts).map_err(FreshFoldMaskError::Assembly)?;
        Ok(Self {
            commitment,
            hiding,
            tails,
        })
    }

    pub fn commitment(&self) -> &OracleCommitment {
        &self.commitment
    }

    /// Keep the tree for openings and pass the hiding and row-bit ordered tails to FOLD.
    pub fn into_parts(self) -> (OracleCommitment, FoldHidingPolynomial, Vec<Ext3>) {
        (self.commitment, self.hiding, self.tails)
    }
}

fn validate(
    main_bits: u32,
    mask_bits: u32,
    code: Code,
    shape: &OracleTreeShape,
) -> Result<(usize, usize, usize), FreshFoldMaskError> {
    let rows = 1_usize
        .checked_shl(mask_bits)
        .ok_or(FreshFoldMaskError::Shape)?;
    let symbols = rows.checked_mul(3).ok_or(FreshFoldMaskError::Shape)?;
    if main_bits == 0
        || mask_bits > main_bits
        || main_bits >= usize::BITS
        || !code.ok()
        || code.ell < fold_mask_columns(main_bits, mask_bits)
        || shape.validate().is_err()
        || shape.log_n != code.log_n
        || shape.log_n_zk != code.log_n
        || shape.main_symbols != [0]
        || shape.mask_symbols != [symbols]
    {
        return Err(FreshFoldMaskError::Shape);
    }
    let width = usize::try_from(code.ell).map_err(|_| FreshFoldMaskError::Shape)?;
    let tail_width = usize::try_from(code.r).map_err(|_| FreshFoldMaskError::Shape)?;
    Ok((rows, width, tail_width))
}

fn draw_extension(count: usize) -> Result<Vec<Ext3>, FreshFoldMaskError> {
    let limbs = count.checked_mul(3).ok_or(FreshFoldMaskError::Shape)?;
    let fields = generate_field_coins(limbs).map_err(FreshFoldMaskError::FieldCoins)?;
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| FreshFoldMaskError::Table(FoldWitnessError::Allocation))?;
    values.extend(fields.chunks_exact(3).map(|c| Ext3([c[0], c[1], c[2]])));
    Ok(values)
}

fn row_major_limbs(table: &[Ext3], rows: usize) -> Result<Vec<Fp>, FreshFoldMaskError> {
    let mut out = Vec::new();
    let len = table
        .len()
        .checked_mul(3)
        .ok_or(FreshFoldMaskError::Shape)?;
    out.try_reserve_exact(len)
        .map_err(|_| FreshFoldMaskError::Table(FoldWitnessError::Allocation))?;
    if !table.is_empty() {
        for row in 0..rows {
            for entry in table[row..].iter().step_by(rows) {
                out.extend(entry.0);
            }
        }
    }
    Ok(out)
}
