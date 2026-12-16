//! CPU commitments for FOLD's standalone fresh mask.

use std::sync::Arc;

use crate::coins::{
    generate_field_coins, generate_leaf_salts, FieldCoinError, LeafSaltError, NumberedCoinError,
    NumberedCoins,
};
use crate::fold_witness::{
    gather_fold_members, FoldWitness, FoldWitnessError, FoldWitnessMember, FoldWitnessWidths,
};
use crate::oracle::{commit_oracle, AssemblyError, OraclePart, RowBatch, RowField};
use crate::sumcheck::{
    FoldHidingPolynomial, MaskedProductSumcheck, ProductSumcheck, ProductSumcheckError,
};
use flashprove_field::{Ext3, Fp};
use flashprove_iop::code::Code;
use flashprove_iop::fold::{fold_low, fold_mask_columns, fold_mask_weights, FoldVerifierRounds};
use flashprove_iop::relation::{GroupLayout, GroupRow};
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
    TargetMismatch,
}

impl std::fmt::Display for FreshFoldMaskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FOLD fresh mask: {self:?}")
    }
}

impl std::error::Error for FreshFoldMaskError {}

/// A committed mask and its private inputs for the epsilon round and witness.
pub struct FreshFoldMask {
    code: Code,
    mask_bits: u32,
    commitment: Arc<OracleCommitment>,
    root_sent: bool,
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
            code,
            mask_bits,
            commitment: Arc::new(commitment),
            root_sent: false,
            hiding,
            tails,
        })
    }

    pub fn commitment(&self) -> &OracleCommitment {
        &self.commitment
    }

    /// Keep the tree for openings and pass the hiding and row-bit ordered tails to FOLD.
    pub fn into_parts(self) -> (Arc<OracleCommitment>, FoldHidingPolynomial, Vec<Ext3>) {
        (self.commitment, self.hiding, self.tails)
    }
}

/// Standalone FOLD with draw receipts retained through the first round.
pub struct IndexedFoldRun<'a> {
    prover: MaskedProductSumcheck,
    fresh: Arc<OracleCommitment>,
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
        let root = (!mask.root_sent).then(|| mask.commitment.root());
        let (fresh, hiding, tails) = mask.into_parts();
        provenance.check_draws(coins, hiding.ordered_coefficients(), &tails)?;
        let prover = MaskedProductSumcheck::write_start(product, hiding, root, chain, proof)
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
    ) -> Result<(MaskedProductSumcheck, Arc<OracleCommitment>, Vec<Ext3>), FreshFoldMaskError> {
        if self.prover.end_main_rows().is_none() {
            return Err(FreshFoldMaskError::Shape);
        }
        Ok((self.prover, self.fresh, self.tails))
    }
}

/// Dense group coefficients in the admitted layout's row-bit order.
pub struct GroupFoldInput<'a> {
    pub layout: &'a GroupLayout,
    pub members: &'a [FoldWitnessMember<'a>],
    pub widths: FoldWitnessWidths,
    pub main_coefficients: Vec<Ext3>,
    pub mask_coefficients: Vec<Ext3>,
    pub kept_value: Ext3,
    pub target: Ext3,
}

impl<'a> GroupFoldInput<'a> {
    /// Lower an admitted group claim against its matching layout and witness members.
    /// Coefficients outside actual columns and kept rows are paired with zero.
    pub fn from_group_row(
        layout: &'a GroupLayout,
        members: &'a [FoldWitnessMember<'a>],
        widths: FoldWitnessWidths,
        row: &GroupRow,
    ) -> Result<Self, FreshFoldMaskError> {
        use flashprove_iop::code::ceil_log2;

        let main_rows = 1_usize
            .checked_shl(layout.k)
            .ok_or(FreshFoldMaskError::Shape)?;
        let mask_rows = 1_usize
            .checked_shl(layout.h)
            .ok_or(FreshFoldMaskError::Shape)?;
        let main_len = main_rows
            .checked_mul(widths.main)
            .ok_or(FreshFoldMaskError::Shape)?;
        let vars = layout
            .k
            .checked_add(layout.log_ell)
            .ok_or(FreshFoldMaskError::Shape)?;
        if layout.k == 0
            || layout.h > layout.k
            || vars >= u64::BITS
            || members.len() != layout.members.len()
            || layout.kept.len() != members.len()
            || layout.main_first.len() != members.len()
            || layout.mask_first.len() != members.len()
            || widths.main == 0
            || widths.mask == 0
            || layout.log_ell != ceil_log2(widths.main as u64)
            || layout.log_ell_zk != ceil_log2(widths.mask as u64)
            || mask_rows.checked_mul(widths.mask) != Some(row.d.len())
            || !row.c.fits(vars)
        {
            return Err(FreshFoldMaskError::Shape);
        }

        let mut kept_value = Ext3::ZERO;
        for kept in &row.kept {
            let index = layout
                .members
                .iter()
                .position(|&id| id == kept.oracle)
                .ok_or(FreshFoldMaskError::Shape)?;
            let part = members[index].main;
            if !layout.kept[index]
                || layout.main_first[index] != GroupLayout::NONE
                || part.rows == 0
                || part.rows.checked_mul(widths.main) != Some(part.messages.len())
                || part.rows.checked_mul(widths.main_tail) != Some(part.tails.len())
            {
                return Err(FreshFoldMaskError::Shape);
            }
            let row_bits = ceil_log2(part.rows as u64);
            let kept_vars = row_bits + layout.log_ell;
            if kept_vars >= u64::BITS || !kept.c.fits(kept_vars) {
                return Err(FreshFoldMaskError::Shape);
            }
            for (column, values) in part.messages.chunks_exact(part.rows).enumerate() {
                let offset = (column as u64) << row_bits;
                for (index, &value) in values.iter().enumerate() {
                    kept_value += kept.c.at(offset | index as u64) * value;
                }
            }
        }

        let mut main_coefficients = zero_buffer(main_len, Ext3::ZERO)?;
        for (index, value) in main_coefficients.iter_mut().enumerate() {
            *value = row.c.at(index as u64);
        }
        let mut mask_coefficients = zero_buffer(row.d.len(), Ext3::ZERO)?;
        mask_coefficients.copy_from_slice(&row.d);
        Ok(Self {
            layout,
            members,
            widths,
            main_coefficients,
            mask_coefficients,
            kept_value,
            target: row.target,
        })
    }
}

/// Public carry and private witnesses of the standalone group FOLD.
pub struct GroupFoldOutput {
    pub gamma: Vec<Ext3>,
    pub target: Ext3,
    pub main_coefficients: Vec<Ext3>,
    /// Ordered coefficients for the old and fresh masks.
    pub mask_coefficients: [Vec<Ext3>; 2],
    pub kept_factor: Ext3,
    pub witness: FoldWitness,
    pub fresh_tree: Arc<OracleCommitment>,
    pub epsilon: Ext3,
}

/// Write a complete standalone FOLD with pre-sum and pre-round indexed
/// readback. Install the resulting proof and transcript only on success.
pub fn write_indexed_group_fold(
    input: GroupFoldInput<'_>,
    mask: FreshFoldMask,
    provenance: &FoldMaskProvenance,
    coins: &NumberedCoins,
    chain: &mut Chain,
    proof: &mut Vec<u8>,
) -> Result<GroupFoldOutput, FreshFoldMaskError> {
    let GroupFoldInput {
        layout,
        members,
        widths,
        main_coefficients,
        mask_coefficients,
        kept_value,
        target,
    } = input;
    if mask.mask_bits != layout.h
        || mask.code.ell != widths.mask as u64
        || mask.code.r != widths.mask_tail as u64
        || mask.hiding.variables() != layout.k as usize
        || mask.code.log_ell() != layout.log_ell_zk
        || flashprove_iop::code::ceil_log2(widths.main as u64) != layout.log_ell
    {
        return Err(FreshFoldMaskError::Shape);
    }
    let (main, old_mask) =
        gather_fold_members(layout, members, widths).map_err(FreshFoldMaskError::Table)?;
    if old_mask.messages.len() != mask_coefficients.len() {
        return Err(FreshFoldMaskError::Shape);
    }
    let product = ProductSumcheck::from_rows(main_coefficients, main.messages, layout.k)
        .map_err(FreshFoldMaskError::Hiding)?;
    if product.claim() + dot(&mask_coefficients, &old_mask.messages) + kept_value != target {
        return Err(FreshFoldMaskError::TargetMismatch);
    }
    let hiding_sum = mask.hiding.sum();
    let mut staged_chain = chain.clone();
    let mut staged_proof = Vec::new();
    let mut run = IndexedFoldRun::write_start(
        product,
        mask,
        provenance,
        coins,
        &mut staged_chain,
        &mut staged_proof,
    )?;
    run.prover = run
        .prover
        .with_existing_rows(layout.h, mask_coefficients, old_mask.messages, kept_value)
        .map_err(FreshFoldMaskError::Hiding)?;
    let epsilon = run.prover.epsilon();
    let mut verifier = FoldVerifierRounds::new(hiding_sum, epsilon, target);
    let mut gamma = Vec::with_capacity(layout.k as usize);
    for _ in 0..layout.k {
        let round = run.prover.round().ok_or(FreshFoldMaskError::Shape)?;
        let challenge = run.write_round(&mut staged_chain, &mut staged_proof)?;
        verifier.round(round.constant, round.quadratic, challenge);
        gamma.push(challenge);
    }
    let (prover, fresh_tree, fresh_tail) = run.into_finished()?;
    let (coefficients, main_messages) = prover.end_main_rows().ok_or(FreshFoldMaskError::Shape)?;
    let existing = prover
        .end_existing_rows()
        .ok_or(FreshFoldMaskError::Shape)?;
    let fresh_messages = prover
        .hiding()
        .witness_table(layout.h, widths.mask)
        .map_err(FreshFoldMaskError::Table)?;
    let witness = FoldWitness {
        main: main_messages.to_vec(),
        main_tail: fold_low(main.tails, &gamma, layout.k),
        mask: [
            existing.mask_messages.to_vec(),
            fold_low(fresh_messages, &gamma, layout.h),
        ],
        mask_tail: [
            fold_low(old_mask.tails, &gamma, layout.h),
            fold_low(fresh_tail, &gamma, layout.h),
        ],
    };
    let output = GroupFoldOutput {
        target: verifier.claim(),
        main_coefficients: coefficients.iter().map(|&x| x * epsilon).collect(),
        mask_coefficients: [
            existing.mask_coefficients,
            fold_mask_weights(layout.k, layout.h, widths.mask as u64, &gamma),
        ],
        kept_factor: existing.kept_factor,
        witness,
        fresh_tree,
        epsilon,
        gamma,
    };
    proof
        .try_reserve(staged_proof.len())
        .map_err(|_| FreshFoldMaskError::Hiding(ProductSumcheckError::OutputSize))?;
    proof.extend_from_slice(&staged_proof);
    *chain = staged_chain;
    Ok(output)
}

fn dot(left: &[Ext3], right: &[Ext3]) -> Ext3 {
    left.iter()
        .zip(right)
        .fold(Ext3::ZERO, |sum, (&l, &r)| sum + l * r)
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

    /// Materialize the mask coefficients and tails for a preceding SEND.
    pub(crate) fn prepare(
        self,
        coins: &NumberedCoins,
    ) -> Result<PreparedFoldMask, FreshFoldMaskError> {
        self.provenance
            .check_readback(coins, &self.coefficients, &self.tails)?;
        let hiding =
            FoldHidingPolynomial::new(&self.coefficients).map_err(FreshFoldMaskError::Hiding)?;
        let rows = self.provenance.rows;
        let width = usize::try_from(self.code.ell).map_err(|_| FreshFoldMaskError::Shape)?;
        let table = hiding
            .witness_table(self.mask_bits, width)
            .map_err(FreshFoldMaskError::Table)?;
        Ok(PreparedFoldMask {
            code: self.code,
            mask_bits: self.mask_bits,
            hiding,
            messages: row_major_limbs(&table, rows)?,
            tail_limbs: row_major_limbs(&self.tails, rows)?,
            tails: self.tails,
            provenance: self.provenance,
        })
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

/// A FOLD mask waiting to be packed into a compound SEND leaf.
pub(crate) struct PreparedFoldMask {
    code: Code,
    mask_bits: u32,
    hiding: FoldHidingPolynomial,
    messages: Vec<Fp>,
    tail_limbs: Vec<Fp>,
    tails: Vec<Ext3>,
    provenance: FoldMaskProvenance,
}

impl PreparedFoldMask {
    pub(crate) fn parts(&self) -> OraclePart<'_> {
        OraclePart {
            main: None,
            mask: Some(RowBatch {
                code: self.code,
                field: RowField::Cubic,
                rows: self.provenance.rows,
                messages: &self.messages,
                tails: &self.tail_limbs,
            }),
        }
    }

    /// Bind the mask to the tree that was built from these exact parts.
    pub(crate) fn attach(
        self,
        tree: Arc<OracleCommitment>,
        part: usize,
    ) -> Result<(FreshFoldMask, FoldMaskProvenance), FreshFoldMaskError> {
        let shape = tree.shape();
        if shape.stored
            || shape.log_n_zk != self.code.log_n
            || shape.main_symbols.get(part) != Some(&0)
            || shape.mask_symbols.get(part) != Some(&(self.provenance.rows * 3))
        {
            return Err(FreshFoldMaskError::Shape);
        }
        Ok((
            FreshFoldMask {
                code: self.code,
                mask_bits: self.mask_bits,
                commitment: tree,
                root_sent: true,
                hiding: self.hiding,
                tails: self.tails,
            },
            self.provenance,
        ))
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
