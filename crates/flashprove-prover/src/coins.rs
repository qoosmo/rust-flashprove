//! Operating-system entropy for private CPU oracle leaf salts and field coins.

use crate::oracle::RowField;
use flashprove_field::Fp;
use flashprove_iop::code::Code;
use flashprove_merkle::{MerkleError, OracleTreeShape};
use std::fmt;

#[derive(Debug)]
pub enum LeafSaltError {
    InvalidTree(MerkleError),
    SizeOverflow,
    Allocation,
    Entropy(getrandom::Error),
}

impl fmt::Display for LeafSaltError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTree(error) => write!(f, "invalid oracle tree: {error}"),
            Self::SizeOverflow => write!(f, "oracle salt inventory overflows platform size"),
            Self::Allocation => write!(f, "could not allocate oracle salt inventory"),
            Self::Entropy(error) => write!(f, "could not draw oracle salts from the OS: {error}"),
        }
    }
}

impl std::error::Error for LeafSaltError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidTree(error) => Some(error),
            Self::Entropy(error) => Some(error),
            _ => None,
        }
    }
}

/// Draw a fresh private salt for every physical leaf in the tree.
///
/// The returned bytes are in position order. Keep them private until revealing
/// the corresponding leaves. The OS random source supplies the entire inventory,
/// including separate salts for leaves with the same short mask position.
pub fn generate_leaf_salts(shape: &OracleTreeShape) -> Result<Vec<u8>, LeafSaltError> {
    generate_leaf_salts_from(shape, getrandom::getrandom)
}

fn generate_leaf_salts_from(
    shape: &OracleTreeShape,
    fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<Vec<u8>, LeafSaltError> {
    shape.validate().map_err(LeafSaltError::InvalidTree)?;
    let count = 1_usize
        .checked_shl(shape.log_n)
        .and_then(|leaves| leaves.checked_mul(shape.salt_bytes))
        .ok_or(LeafSaltError::SizeOverflow)?;
    let mut salts = Vec::new();
    salts
        .try_reserve_exact(count)
        .map_err(|_| LeafSaltError::Allocation)?;
    salts.resize(count, 0);
    fill(&mut salts).map_err(LeafSaltError::Entropy)?;
    Ok(salts)
}

#[derive(Debug)]
pub enum FieldCoinError {
    InvalidShape,
    SizeOverflow,
    Allocation,
    Entropy(getrandom::Error),
}

impl fmt::Display for FieldCoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidShape => write!(f, "invalid field coin row shape"),
            Self::SizeOverflow => write!(f, "field coin inventory overflows platform size"),
            Self::Allocation => write!(f, "could not allocate field coin inventory"),
            Self::Entropy(error) => write!(f, "could not draw field coins from the OS: {error}"),
        }
    }
}

impl std::error::Error for FieldCoinError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Entropy(error) => Some(error),
            _ => None,
        }
    }
}

/// Draw independent, uniform Goldilocks elements from OS entropy.
pub fn generate_field_coins(count: usize) -> Result<Vec<Fp>, FieldCoinError> {
    generate_field_coins_from(count, getrandom::getrandom)
}

fn generate_field_coins_from(
    count: usize,
    mut fill: impl FnMut(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<Vec<Fp>, FieldCoinError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| FieldCoinError::Allocation)?;
    let mut buffer = [0_u8; 4096];
    while values.len() < count {
        let words = (count - values.len()).min(buffer.len() / 8);
        let batch = &mut buffer[..words * 8];
        fill(batch).map_err(FieldCoinError::Entropy)?;
        for word in batch.chunks_exact(8) {
            let bits = u64::from_le_bytes(word.try_into().expect("eight byte chunk"));
            if let Ok(value) = Fp::from_canonical(bits) {
                values.push(value);
            }
        }
    }
    Ok(values)
}

/// Draw encoding tails in row, coefficient, component order for a CPU row batch.
pub fn generate_row_tails(
    code: Code,
    field: RowField,
    rows: usize,
) -> Result<Vec<Fp>, FieldCoinError> {
    generate_field_coins(row_coin_count(code, rows, code.r, field)?)
}

/// Draw a SEND mask table in row, coefficient, component order. The last
/// `answers` cubic entries of the last row are reserved for SEND sample pads.
pub fn generate_send_mask(
    code: Code,
    rows: usize,
    answers: u32,
) -> Result<Vec<Fp>, FieldCoinError> {
    generate_send_mask_from(code, rows, answers, generate_field_coins)
}

fn generate_send_mask_from(
    code: Code,
    rows: usize,
    answers: u32,
    draw: impl FnOnce(usize) -> Result<Vec<Fp>, FieldCoinError>,
) -> Result<Vec<Fp>, FieldCoinError> {
    if u64::from(answers) > code.ell {
        return Err(FieldCoinError::InvalidShape);
    }
    let count = row_coin_count(code, rows, code.ell, RowField::Cubic)?;
    let pad = row_coin_count(code, 1, u64::from(answers), RowField::Cubic)?;
    let mut values = draw(count)?;
    values[count - pad..].fill(Fp::ZERO);
    Ok(values)
}

pub(crate) fn row_coin_count(
    code: Code,
    rows: usize,
    width: u64,
    field: RowField,
) -> Result<usize, FieldCoinError> {
    if !code.ok() || rows == 0 {
        return Err(FieldCoinError::InvalidShape);
    }
    usize::try_from(width)
        .ok()
        .and_then(|width| rows.checked_mul(width))
        .and_then(|values| values.checked_mul(field.degree()))
        .ok_or(FieldCoinError::SizeOverflow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;
    use flashprove_merkle::prover::OracleCommitment;
    use flashprove_merkle::{check_opening, read_opening, PositionList};

    fn shape() -> OracleTreeShape {
        OracleTreeShape {
            log_n: 3,
            log_n_zk: 0,
            main_symbols: vec![11],
            mask_symbols: vec![0],
            tree_number: 3,
            salt_bytes: 40,
            stored: false,
            run: [7; 32],
            parameters: [9; 32],
        }
    }

    #[test]
    fn deterministic_salt_layout_matches_cpp_oracle() {
        let shape = shape();
        let salts = generate_leaf_salts_from(&shape, |bytes| {
            assert_eq!(bytes.len(), 8 * 40);
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = (i / 40 * 31 + i % 40) as u8;
            }
            Ok(())
        })
        .unwrap();
        let columns = (0..8)
            .flat_map(|x| (0..11).map(move |j| Fp::from_canonical(x * 1000 + j).unwrap()))
            .collect();
        let commitment = OracleCommitment::build(shape, columns, salts).unwrap();
        let list = PositionList::from_draws(vec![7, 0, 5, 5], 3).unwrap();
        let opening = commitment.open(&list).unwrap();
        let hex =
            |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
        let mut reference =
            include_str!("../../flashprove-merkle/tests/fixtures/mig02-cpp-merkle.txt").lines();
        assert_eq!(hex(&commitment.root()), reference.next().unwrap());
        assert_eq!(hex(&opening), reference.next().unwrap());
    }

    #[test]
    fn entropy_failure_does_not_return_a_partial_inventory() {
        let error = generate_leaf_salts_from(&shape(), |bytes| {
            bytes[0] = 1;
            Err(getrandom::Error::UNSUPPORTED)
        });
        assert!(matches!(error, Err(LeafSaltError::Entropy(_))));

        let mut invalid = shape();
        invalid.salt_bytes = 0;
        assert!(matches!(
            generate_leaf_salts_from(&invalid, |_| panic!("invalid tree reached entropy source")),
            Err(LeafSaltError::InvalidTree(_))
        ));
    }

    #[test]
    fn os_coins_work_with_mixed_oracle_openings() {
        let mut shape = shape();
        shape.log_n_zk = 2;
        shape.salt_bytes = 64;
        shape.main_symbols = vec![2];
        shape.mask_symbols = vec![3];

        let salts = generate_leaf_salts(&shape).unwrap();
        let next = generate_leaf_salts(&shape).unwrap();
        assert_eq!(salts.len(), 8 * 64);
        assert_ne!(salts, next);
        use crate::oracle::{commit_oracle, OraclePart, RowBatch, RowField};
        use flashprove_iop::code::Code;
        let main_code = Code {
            log_n: 3,
            ell: 1,
            r: 1,
        };
        let mask_code = Code {
            log_n: 2,
            ell: 1,
            r: 1,
        };
        let main_tails = generate_row_tails(main_code, RowField::Base, 2).unwrap();
        let mask_tails = generate_row_tails(mask_code, RowField::Cubic, 1).unwrap();
        let mut mask = generate_send_mask(mask_code, 1, 1).unwrap();
        crate::send::fill_send_sample_pads(mask_code, RowField::Cubic, 1, 1, &mut mask).unwrap();
        let part = OraclePart {
            main: Some(RowBatch {
                code: main_code,
                field: RowField::Base,
                rows: 2,
                messages: &[Fp::ZERO; 2],
                tails: &main_tails,
            }),
            mask: Some(RowBatch {
                code: mask_code,
                field: RowField::Cubic,
                rows: 1,
                messages: &mask,
                tails: &mask_tails,
            }),
        };
        let commitment = commit_oracle(shape.clone(), &[part], salts).unwrap();
        let list = PositionList::from_draws(vec![0, 4], 3).unwrap();
        let bytes = commitment.open(&list).unwrap();
        let (opening, consumed) = read_opening(&bytes, &shape, &list).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(opening.mask_column(0), opening.mask_column(1));
        assert_ne!(&opening.salts[..64], &opening.salts[64..]);
        check_opening(&commitment.root(), &shape, &list, &opening, None).unwrap();
    }

    fn mask_code() -> Code {
        Code {
            log_n: 3,
            ell: 4,
            r: 2,
        }
    }

    #[test]
    fn field_admission_and_send_mask_match_cpp() {
        let mut reference = include_str!("../tests/fixtures/mig02-cpp-masks.txt").lines();
        let parse = |line: &str| -> Vec<u64> {
            line.split_whitespace()
                .map(|word| word.parse().unwrap())
                .collect()
        };
        let p = flashprove_field::MODULUS;
        let mut candidates = [0, p - 1, p, u64::MAX, 9].into_iter();
        let accepted = generate_field_coins_from(3, |bytes| {
            for word in bytes.chunks_exact_mut(8) {
                word.copy_from_slice(&candidates.next().unwrap().to_le_bytes());
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(
            accepted.into_iter().map(Fp::value).collect::<Vec<_>>(),
            parse(reference.next().unwrap())
        );
        assert!(candidates.next().is_none());

        let mask = generate_send_mask_from(mask_code(), 3, 2, |count| {
            Ok((1..=count as u64)
                .map(|j| Fp::from_canonical(j).unwrap())
                .collect())
        })
        .unwrap();
        assert_eq!(
            mask.into_iter().map(Fp::value).collect::<Vec<_>>(),
            parse(reference.next().unwrap())
        );
    }

    #[test]
    fn private_row_inventory_and_errors() {
        assert_eq!(
            generate_row_tails(mask_code(), RowField::Base, 3)
                .unwrap()
                .len(),
            6
        );
        assert_eq!(
            generate_row_tails(mask_code(), RowField::Cubic, 3)
                .unwrap()
                .len(),
            18
        );
        assert!(matches!(
            generate_row_tails(mask_code(), RowField::Cubic, usize::MAX),
            Err(FieldCoinError::SizeOverflow)
        ));
        assert!(matches!(
            generate_send_mask(mask_code(), 3, 5),
            Err(FieldCoinError::InvalidShape)
        ));
        let mut draws = 0;
        assert!(matches!(
            generate_field_coins_from(513, |bytes| {
                draws += 1;
                if draws == 2 {
                    return Err(getrandom::Error::UNSUPPORTED);
                }
                bytes.fill(0);
                Ok(())
            }),
            Err(FieldCoinError::Entropy(_))
        ));
    }
}
