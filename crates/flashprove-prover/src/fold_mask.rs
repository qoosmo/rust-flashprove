//! CPU commitments for FOLD's standalone fresh mask.

use crate::coins::{
    generate_field_coins, generate_leaf_salts, FieldCoinError, LeafSaltError, NumberedCoinError,
    NumberedCoins,
};
use crate::fold_witness::FoldWitnessError;
use crate::oracle::{commit_oracle, AssemblyError, OraclePart, RowBatch, RowField};
use crate::sumcheck::{
    FoldHidingPolynomial, MaskedProductSumcheck, ProductSumcheck, ProductSumcheckError,
};
use flashprove_field::{Ext3, Fp};
use flashprove_iop::code::Code;
use flashprove_iop::fold::fold_mask_columns;
use flashprove_merkle::{prover::OracleCommitment, OracleTreeShape};
use flashprove_transcript::Chain;

#[derive(Debug)]
pub enum FreshFoldMaskError {
    Shape,
    Hiding(ProductSumcheckError),
    Table(FoldWitnessError),
    FieldCoins(FieldCoinError),
    LeafSalts(LeafSaltError),
    Assembly(AssemblyError),
    NumberedCoins(NumberedCoinError),
    CoefficientsChanged,
    TailChanged,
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

/// Standalone FOLD with draw receipts retained through the first round.
pub struct IndexedFoldRun<'a> {
    prover: MaskedProductSumcheck,
    fresh: OracleCommitment,
    tails: Vec<Ext3>,
    provenance: &'a FoldMaskProvenance,
    coins: &'a NumberedCoins,
    first_round: bool,
}

impl<'a> IndexedFoldRun<'a> {
    pub fn write_start(
        product: ProductSumcheck,
        mask: FreshFoldMask,
        provenance: &'a FoldMaskProvenance,
        coins: &'a NumberedCoins,
        chain: &mut Chain,
        proof: &mut Vec<u8>,
    ) -> Result<Self, FreshFoldMaskError> {
        let (fresh, hiding, tails) = mask.into_parts();
        provenance.check_draws(coins, hiding.ordered_coefficients(), &tails)?;
        let prover =
            MaskedProductSumcheck::write_start(product, hiding, Some(fresh.root()), chain, proof)
                .map_err(FreshFoldMaskError::Hiding)?;
        Ok(Self {
            prover,
            fresh,
            tails,
            provenance,
            coins,
            first_round: true,
        })
    }

    pub fn write_round(
        &mut self,
        chain: &mut Chain,
        proof: &mut Vec<u8>,
    ) -> Result<Ext3, FreshFoldMaskError> {
        if self.first_round {
            self.provenance.check_draws(
                self.coins,
                self.prover.hiding().ordered_coefficients(),
                &self.tails,
            )?;
        }
        let draw = self
            .prover
            .write_round(chain, proof)
            .map_err(FreshFoldMaskError::Hiding)?;
        self.first_round = false;
        Ok(draw)
    }

    pub fn into_finished(
        self,
    ) -> Result<(MaskedProductSumcheck, OracleCommitment, Vec<Ext3>), FreshFoldMaskError> {
        if self.prover.end_values().is_none() {
            return Err(FreshFoldMaskError::Shape);
        }
        Ok((self.prover, self.fresh, self.tails))
    }
}

/// The draws that produced one FOLD mask's coefficients and encoding tail.
pub struct FoldMaskProvenance {
    coefficient_draws: Vec<u32>,
    tail_draw: u32,
    rows: usize,
    tail_count: usize,
}

impl FoldMaskProvenance {
    /// Replay the private draws against held coefficient and tail values.
    /// Tail entries use the same row-bit order as the FOLD witness.
    pub fn check_readback(
        &self,
        coins: &NumberedCoins,
        coefficients: &[Ext3],
        tails: &[Ext3],
    ) -> Result<(), FreshFoldMaskError> {
        self.check_draws(coins, coefficients.iter().copied(), tails)
    }

    fn check_draws(
        &self,
        coins: &NumberedCoins,
        coefficients: impl ExactSizeIterator<Item = Ext3>,
        tails: &[Ext3],
    ) -> Result<(), FreshFoldMaskError> {
        if coefficients.len() != self.coefficient_draws.len() || tails.len() != self.tail_count {
            return Err(FreshFoldMaskError::Shape);
        }
        let mut mismatches = 0;
        for (&draw, coefficient) in self.coefficient_draws.iter().zip(coefficients) {
            mismatches += coins
                .count_mismatches(draw, &coefficient.0, &[])
                .map_err(FreshFoldMaskError::NumberedCoins)?;
        }
        let tail_limbs = row_major_limbs(tails, self.rows)?;
        let tail_mismatches = coins
            .count_mismatches(self.tail_draw, &tail_limbs, &[])
            .map_err(FreshFoldMaskError::NumberedCoins)?;
        if mismatches != 0 {
            return Err(FreshFoldMaskError::CoefficientsChanged);
        }
        if tail_mismatches != 0 {
            return Err(FreshFoldMaskError::TailChanged);
        }
        Ok(())
    }
}

/// Holds private draws until the standalone FOLD tree is ready to commit.
pub struct IndexedFoldMask {
    code: Code,
    shape: OracleTreeShape,
    mask_bits: u32,
    coefficients: Vec<Ext3>,
    tails: Vec<Ext3>,
    provenance: FoldMaskProvenance,
}

impl IndexedFoldMask {
    pub fn draw(
        coins: &mut NumberedCoins,
        main_bits: u32,
        mask_bits: u32,
        code: Code,
        shape: OracleTreeShape,
    ) -> Result<Self, FreshFoldMaskError> {
        let (rows, _, tail_width) = validate(main_bits, mask_bits, code, &shape)?;
        let count = 2 * main_bits as usize + 1;
        let tail_count = rows
            .checked_mul(tail_width)
            .ok_or(FreshFoldMaskError::Shape)?;
        let tail_limb_count = tail_count.checked_mul(3).ok_or(FreshFoldMaskError::Shape)?;
        let mut coefficient_draws = zero_buffer(count, 0)?;
        let mut coefficients = zero_buffer(count, Ext3::ZERO)?;
        let mut tails = zero_buffer(tail_count, Ext3::ZERO)?;
        let mut tail_limbs = zero_buffer(tail_limb_count, Fp::ZERO)?;
        for (draw, coefficient) in coefficient_draws.iter_mut().zip(&mut coefficients) {
            *draw = coins
                .draw_fields(&mut coefficient.0)
                .map_err(FreshFoldMaskError::NumberedCoins)?;
        }
        let tail_draw = coins
            .draw_fields(&mut tail_limbs)
            .map_err(FreshFoldMaskError::NumberedCoins)?;
        for (row_major, entries) in tail_limbs.chunks_exact(3).enumerate() {
            // The source index names a coefficient in row-major order.
            let index = row_major / tail_width + rows * (row_major % tail_width);
            tails[index] = Ext3([entries[0], entries[1], entries[2]]);
        }
        Ok(Self {
            code,
            shape,
            mask_bits,
            coefficients,
            tails,
            provenance: FoldMaskProvenance {
                coefficient_draws,
                tail_draw,
                rows,
                tail_count,
            },
        })
    }

    pub fn coefficients(&self) -> &[Ext3] {
        &self.coefficients
    }

    pub fn tails(&self) -> &[Ext3] {
        &self.tails
    }

    pub fn commit(
        self,
        coins: &mut NumberedCoins,
    ) -> Result<(FreshFoldMask, FoldMaskProvenance), FreshFoldMaskError> {
        self.provenance
            .check_readback(coins, &self.coefficients, &self.tails)?;
        let leaves = 1_usize
            .checked_shl(self.shape.log_n)
            .ok_or(FreshFoldMaskError::Shape)?;
        let salt_count = leaves
            .checked_mul(self.shape.salt_bytes)
            .ok_or(FreshFoldMaskError::Shape)?;
        let mut salts = zero_buffer(salt_count, 0)?;
        coins
            .draw_bytes(&mut salts)
            .map_err(FreshFoldMaskError::NumberedCoins)?;
        let mask = FreshFoldMask::commit(
            self.mask_bits,
            self.code,
            self.shape,
            self.coefficients,
            self.tails,
            salts,
        )?;
        Ok((mask, self.provenance))
    }
}

fn zero_buffer<T: Clone>(len: usize, zero: T) -> Result<Vec<T>, FreshFoldMaskError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(len)
        .map_err(|_| FreshFoldMaskError::Table(FoldWitnessError::Allocation))?;
    values.resize(len, zero);
    Ok(values)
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
