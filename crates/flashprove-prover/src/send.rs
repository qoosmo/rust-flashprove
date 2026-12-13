//! CPU preparation of private SEND sample pads before oracle commitment.

use crate::coins::{generate_field_coins, row_coin_count, FieldCoinError};
use crate::oracle::RowField;
use flashprove_field::Fp;
use flashprove_iop::code::Code;
use std::fmt;

#[derive(Debug)]
pub enum SendPadError {
    Coins(FieldCoinError),
    TableLength,
    Occupied,
}

impl fmt::Display for SendPadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Coins(error) => write!(f, "{error}"),
            Self::TableLength => write!(f, "SEND table length differs from its code and row shape"),
            Self::Occupied => write!(f, "a reserved SEND pad is occupied"),
        }
    }
}

impl std::error::Error for SendPadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Coins(error) => Some(error),
            _ => None,
        }
    }
}

/// Fill reserved sample pads in a CPU table before committing it. Supply the
/// mask table if the oracle has masks, or the main table otherwise. The caller
/// supplies the table in row, coefficient, component order and leaves pads empty.
/// All checks and entropy draws finish before the table is modified.
pub fn fill_send_sample_pads(
    code: Code,
    field: RowField,
    rows: usize,
    answers: u32,
    messages: &mut [Fp],
) -> Result<(), SendPadError> {
    fill_send_sample_pads_from(code, field, rows, answers, messages, generate_field_coins)
}

fn fill_send_sample_pads_from(
    code: Code,
    field: RowField,
    rows: usize,
    answers: u32,
    messages: &mut [Fp],
    draw: impl FnOnce(usize) -> Result<Vec<Fp>, FieldCoinError>,
) -> Result<(), SendPadError> {
    let count = row_coin_count(code, rows, code.ell, field).map_err(SendPadError::Coins)?;
    let pad_count = (answers as usize)
        .checked_mul(RowField::Cubic.degree())
        .ok_or(SendPadError::Coins(FieldCoinError::SizeOverflow))?;
    if messages.len() != count || pad_count > count / rows {
        return Err(SendPadError::TableLength);
    }
    if pad_count == 0 {
        return Ok(());
    }
    // Upstream's logical indices put the row in the low bits. In CPU storage,
    // these entries form a contiguous suffix of the last real row.
    let pads = &mut messages[count - pad_count..];
    if pads.iter().any(|&word| word != Fp::ZERO) {
        return Err(SendPadError::Occupied);
    }
    pads.copy_from_slice(&draw(pad_count).map_err(SendPadError::Coins)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: Code = Code {
        log_n: 4,
        ell: 8,
        r: 2,
    };

    fn field(word: u64) -> Fp {
        Fp::from_canonical(word).unwrap()
    }

    #[test]
    fn pad_placement_matches_pinned_cpp() {
        let source = include_str!("../tests/fixtures/mig02-cpp-send-pads.txt");
        for (line, degree) in source
            .lines()
            .zip([RowField::Base, RowField::Cubic, RowField::Cubic])
        {
            let expected: Vec<_> = line
                .split_whitespace()
                .map(|word| field(word.parse().unwrap()))
                .collect();
            let mut table = vec![field(42); 3 * 8 * degree.degree()];
            let start = table.len() - 6;
            table[start..].fill(Fp::ZERO);
            fill_send_sample_pads_from(CODE, degree, 3, 2, &mut table, |n| {
                Ok((100..100 + n as u64).map(field).collect())
            })
            .unwrap();
            assert_eq!(table, expected);
        }
        assert_eq!(source.lines().count(), 3);
    }

    #[test]
    fn errors_and_unsampled_tables_leave_the_input_unchanged() {
        let mut table = vec![Fp::ZERO; 24];
        let original = table.clone();
        let error = fill_send_sample_pads_from(CODE, RowField::Base, 3, 2, &mut table, |_| {
            Err(FieldCoinError::Entropy(getrandom::Error::UNSUPPORTED))
        });
        assert!(matches!(
            error,
            Err(SendPadError::Coins(FieldCoinError::Entropy(_)))
        ));
        assert_eq!(table, original);

        table[23] = field(1);
        let original = table.clone();
        let no_draw = |_| panic!("invalid or unsampled table reached coin source");
        assert!(matches!(
            fill_send_sample_pads_from(CODE, RowField::Base, 3, 2, &mut table, no_draw),
            Err(SendPadError::Occupied)
        ));
        assert!(matches!(
            fill_send_sample_pads_from(CODE, RowField::Base, 3, 3, &mut table, no_draw),
            Err(SendPadError::TableLength)
        ));
        fill_send_sample_pads_from(CODE, RowField::Base, 3, 0, &mut table, no_draw).unwrap();
        assert_eq!(table, original);
    }
}
