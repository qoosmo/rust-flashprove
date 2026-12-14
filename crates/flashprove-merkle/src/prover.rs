//! CPU construction of H821 oracle trees and serialized openings.
//!
//! Columns and salts are supplied by the caller. This module does not generate
//! private randomness, produce encoded rows, or check algebraic relations.

use super::{
    leaf_digest, opening_bytes, tree_walk, vertex, Digest, Fp, MerkleError, OracleTreeShape,
    PositionList, Side, MAX_LOG_N,
};

/// Complete digest tree. Levels are ordered from root to leaves.
pub struct Tree {
    pub levels: Vec<Vec<Digest>>,
}
impl Tree {
    pub fn build(
        parameters: &Digest,
        log_n: u32,
        leaves: Vec<Digest>,
    ) -> Result<Self, MerkleError> {
        if log_n > MAX_LOG_N || 1_usize.checked_shl(log_n) != Some(leaves.len()) {
            return Err(MerkleError::InvalidShape("2^depth leaves"));
        }
        let mut levels = vec![leaves];
        while levels.last().expect("non-empty").len() > 1 {
            let below = levels.last().expect("non-empty");
            let mut up = Vec::with_capacity(below.len() / 2);
            for pair in below.chunks(2) {
                up.push(vertex(parameters, &pair[0], &pair[1])?);
            }
            levels.push(up);
        }
        levels.reverse(); // levels[d][place]
        Ok(Self { levels })
    }
    pub fn root(&self) -> Digest {
        self.levels[0][0]
    }
    /// The given digests of an opening, in the walk's order.
    pub fn given(&self, log_n: u32, list: &PositionList) -> Result<Vec<Digest>, MerkleError> {
        if self.levels.len() != log_n as usize + 1 {
            return Err(MerkleError::InvalidShape("opening depth differs from tree"));
        }
        struct Fetch<'a>(&'a Tree, Vec<Digest>);
        impl Side for Fetch<'_> {
            type Value = ();
            fn leaf(&mut self, _: usize) {}
            fn given(&mut self, d: u32, p: u64) -> Option<()> {
                self.1
                    .push(*self.0.levels.get(d as usize)?.get(p as usize)?);
                Some(())
            }
            fn node(&mut self, _: u32, _: u64, _: &(), _: &()) -> Result<(), MerkleError> {
                Ok(())
            }
        }
        let mut f = Fetch(self, Vec::new());
        tree_walk(log_n, list, &mut f)?.ok_or(MerkleError::MissingGiven)?;
        Ok(f.1)
    }
}

/// A CPU oracle commitment that owns the columns and salts it hashed.
pub struct OracleCommitment {
    tree: Tree,
    shape: OracleTreeShape,
    columns: Vec<Fp>,
    salts: Vec<u8>,
    width: usize,
}

impl OracleCommitment {
    /// Columns contains one concatenation of main and mask symbols per position.
    /// Salts contains exactly one caller-provided salt per position.
    pub fn build(
        shape: OracleTreeShape,
        columns: Vec<Fp>,
        salts: Vec<u8>,
    ) -> Result<Self, MerkleError> {
        shape.validate()?;
        let count = 1_usize
            .checked_shl(shape.log_n)
            .ok_or(MerkleError::Overflow)?;
        let width = shape.width()?;
        let elements = count.checked_mul(width).ok_or(MerkleError::Overflow)?;
        let salt_bytes = count
            .checked_mul(shape.salt_bytes)
            .ok_or(MerkleError::Overflow)?;
        if columns.len() != elements || salts.len() != salt_bytes {
            return Err(MerkleError::InvalidShape(
                "column or salt inventory differs from tree",
            ));
        }

        let leaves = columns
            .chunks_exact(width)
            .zip(salts.chunks_exact(shape.salt_bytes))
            .enumerate()
            .map(|(i, (column, salt))| leaf_digest(&shape, i as u64, column, salt))
            .collect::<Result<Vec<_>, _>>()?;
        let tree = Tree::build(&shape.parameters, shape.log_n, leaves)?;
        Ok(Self {
            tree,
            shape,
            columns,
            salts,
            width,
        })
    }

    pub fn root(&self) -> Digest {
        self.tree.root()
    }

    pub fn shape(&self) -> &OracleTreeShape {
        &self.shape
    }

    /// Serialize the opening in the upstream write_opening format.
    pub fn open(&self, list: &PositionList) -> Result<Vec<u8>, MerkleError> {
        let size = opening_bytes(&self.shape, list)?;
        let mut bytes = Vec::with_capacity(size);
        for &position in list.all() {
            let x = position as usize;
            let first_symbol = x * self.width;
            for value in &self.columns[first_symbol..first_symbol + self.width] {
                bytes.extend_from_slice(&value.to_le_bytes());
            }
            let first_salt = x * self.shape.salt_bytes;
            bytes.extend_from_slice(&self.salts[first_salt..first_salt + self.shape.salt_bytes]);
        }
        for digest in self.tree.given(self.shape.log_n, list)? {
            bytes.extend_from_slice(&digest);
        }
        debug_assert_eq!(bytes.len(), size);
        Ok(bytes)
    }
}
