//! Operating-system entropy for private CPU oracle leaf salts.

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
    fn os_salts_work_with_mixed_oracle_openings() {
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
        let part = OraclePart {
            main: Some(RowBatch {
                code: Code {
                    log_n: 3,
                    ell: 1,
                    r: 0,
                },
                field: RowField::Base,
                rows: 2,
                messages: &[Fp::ZERO; 2],
                tails: &[],
            }),
            mask: Some(RowBatch {
                code: Code {
                    log_n: 2,
                    ell: 1,
                    r: 0,
                },
                field: RowField::Cubic,
                rows: 1,
                messages: &[Fp::ZERO; 3],
                tails: &[],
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
}
