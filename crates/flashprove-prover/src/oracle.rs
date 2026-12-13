//! Assemble and commit encoded CPU rows in upstream oracle order.
//!
//! The caller supplies all encoding tails and leaf salts.

use flashprove_field::Fp;
use flashprove_iop::code::Code;
use flashprove_iop::encode::{encode_row, EncodeError};
use flashprove_merkle::prover::OracleCommitment;
use flashprove_merkle::{MerkleError, OracleTreeShape};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowField {
    Base,
    Cubic,
}

impl RowField {
    pub(crate) fn degree(self) -> usize {
        match self {
            Self::Base => 1,
            Self::Cubic => 3,
        }
    }
}

/// Coefficients and tails stored in upstream table order: row, then coefficient, then component.
pub struct RowBatch<'a> {
    pub code: Code,
    pub field: RowField,
    pub rows: usize,
    pub messages: &'a [Fp],
    pub tails: &'a [Fp],
}

#[derive(Default)]
pub struct OraclePart<'a> {
    pub main: Option<RowBatch<'a>>,
    pub mask: Option<RowBatch<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AssemblyError {
    InvalidRows(&'static str),
    Overflow,
    Allocation,
    Encoding(EncodeError),
    Merkle(MerkleError),
}

impl fmt::Display for AssemblyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AssemblyError {}

/// Encode each component and commit its column inventory. Main symbols in a column come
/// first, in part and row order. Mask symbols follow, in the same order, at the short
/// position determined by the low mask-depth bits of the column index.
pub fn commit_oracle(
    shape: OracleTreeShape,
    parts: &[OraclePart<'_>],
    salts: Vec<u8>,
) -> Result<OracleCommitment, AssemblyError> {
    shape.validate().map_err(AssemblyError::Merkle)?;
    if parts.len() != shape.main_symbols.len() {
        return Err(AssemblyError::InvalidRows("part count differs from tree"));
    }

    let n = 1_usize
        .checked_shl(shape.log_n)
        .ok_or(AssemblyError::Overflow)?;
    if salts.len() != product(n, shape.salt_bytes)? {
        return Err(AssemblyError::InvalidRows(
            "salt inventory differs from tree",
        ));
    }

    for (i, part) in parts.iter().enumerate() {
        validate_batch(
            part.main.as_ref(),
            shape.main_symbols[i],
            shape.log_n,
            false,
        )?;
        validate_batch(
            part.mask.as_ref(),
            shape.mask_symbols[i],
            shape.log_n_zk,
            true,
        )?;
    }

    let width = shape.width().map_err(AssemblyError::Merkle)?;
    let mut columns = zeros(product(n, width)?)?;
    let mut main_offset = 0;
    let mut mask_offset = shape.main_width().map_err(AssemblyError::Merkle)?;
    for (i, part) in parts.iter().enumerate() {
        if let Some(main) = &part.main {
            encode_into_columns(main, &mut columns, width, main_offset)?;
        }
        if let Some(mask) = &part.mask {
            encode_into_columns(mask, &mut columns, width, mask_offset)?;
        }
        main_offset += shape.main_symbols[i];
        mask_offset += shape.mask_symbols[i];
    }
    OracleCommitment::build(shape, columns, salts).map_err(AssemblyError::Merkle)
}

fn product(left: usize, right: usize) -> Result<usize, AssemblyError> {
    left.checked_mul(right).ok_or(AssemblyError::Overflow)
}

fn zeros(count: usize) -> Result<Vec<Fp>, AssemblyError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| AssemblyError::Allocation)?;
    values.resize(count, Fp::ZERO);
    Ok(values)
}

fn validate_batch(
    batch: Option<&RowBatch<'_>>,
    symbols: usize,
    log_n: u32,
    mask: bool,
) -> Result<(), AssemblyError> {
    let Some(batch) = batch else {
        return if symbols == 0 {
            Ok(())
        } else {
            Err(AssemblyError::InvalidRows("missing rows required by tree"))
        };
    };
    if mask && batch.field != RowField::Cubic {
        return Err(AssemblyError::InvalidRows("mask rows must be cubic"));
    }
    if !batch.code.ok() || batch.code.log_n != log_n {
        return Err(AssemblyError::InvalidRows("code does not match tree depth"));
    }
    if batch.rows == 0 || product(batch.rows, batch.field.degree())? != symbols {
        return Err(AssemblyError::InvalidRows("symbol count differs from tree"));
    }

    let message_len = usize::try_from(batch.code.ell).map_err(|_| AssemblyError::Overflow)?;
    let tail_len = usize::try_from(batch.code.r).map_err(|_| AssemblyError::Overflow)?;
    if batch.messages.len() != product(symbols, message_len)?
        || batch.tails.len() != product(symbols, tail_len)?
    {
        return Err(AssemblyError::InvalidRows(
            "coefficient inventory differs from code",
        ));
    }
    Ok(())
}

fn encode_into_columns(
    batch: &RowBatch<'_>,
    columns: &mut [Fp],
    width: usize,
    offset: usize,
) -> Result<(), AssemblyError> {
    let code = batch.code;
    // The batch has already been checked against a tree depth and coefficient inventory.
    let n = code.n() as usize;
    let degree = batch.field.degree();
    let ell = code.ell as usize;
    let tail_len = code.r as usize;
    let mut message = zeros(ell)?;
    let mut tail = zeros(tail_len)?;
    let mut word = zeros(n)?;

    for row in 0..batch.rows {
        for component in 0..degree {
            for (j, value) in message.iter_mut().enumerate() {
                *value = batch.messages[(row * ell + j) * degree + component];
            }
            for (j, value) in tail.iter_mut().enumerate() {
                *value = batch.tails[(row * tail_len + j) * degree + component];
            }
            encode_row(code, &message, &tail, &mut word).map_err(AssemblyError::Encoding)?;
            let symbol = offset + row * degree + component;
            for (column, value) in columns.chunks_exact_mut(width).zip(word.iter().cycle()) {
                column[symbol] = *value;
            }
        }
    }
    Ok(())
}
