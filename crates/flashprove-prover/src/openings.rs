//! File-only oracle openings for an already drawn LOC positions list.

use flashprove_iop::book::TreeBook;
use flashprove_iop::relation::{OracleId, Statement};
use flashprove_merkle::prover::OracleCommitment;
use flashprove_merkle::{MerkleError, PositionList};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug)]
pub enum OpeningWriteError {
    InvalidLayout(&'static str),
    MissingCommitment(u32),
    HidingBudget(u32),
    Allocation,
    Merkle(MerkleError),
}

impl fmt::Display for OpeningWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLayout(reason) => write!(f, "invalid opening layout: {reason}"),
            Self::MissingCommitment(tree) => write!(f, "missing commitment for tree {tree}"),
            Self::HidingBudget(tree) => write!(f, "opening exceeds the tail budget of tree {tree}"),
            Self::Allocation => write!(f, "could not allocate the openings"),
            Self::Merkle(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for OpeningWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Merkle(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Default)]
struct OpeningCount {
    lists: usize,
    positions: u64,
}

/// Opening counters for one active tree book. Retain it for every opening
/// of those commitments. Cross-chain adoption needs shared counters.
#[derive(Default)]
pub struct OpeningLedger {
    counts: BTreeMap<u32, OpeningCount>,
}

impl OpeningLedger {
    /// Append openings, in tree order, to the proof file. The position list
    /// must come from the caller's already closed positions round. The caller
    /// supplies the live commitments indexed by this book's tree numbers.
    /// A failed call leaves the file and all opening counters untouched.
    pub fn append<'a>(
        &mut self,
        st: &Statement,
        book: &TreeBook,
        oracles: &[OracleId],
        positions: &PositionList,
        commitment: impl Fn(u32) -> Option<&'a OracleCommitment>,
        proof: &mut Vec<u8>,
    ) -> Result<(), OpeningWriteError> {
        use OpeningWriteError::{Allocation, HidingBudget, InvalidLayout, Merkle};
        let asked: BTreeSet<_> = oracles.iter().copied().collect();
        let trees: BTreeSet<_> = asked
            .iter()
            .map(|&id| {
                book.place(id)
                    .map(|place| place.tree)
                    .ok_or(InvalidLayout("unknown oracle"))
            })
            .collect::<Result<_, _>>()?;
        let mut output = Vec::new();
        let mut pending = Vec::new();
        for tree in trees {
            let layout = book.tree(tree);
            if layout.parts.iter().any(|id| !asked.contains(id)) {
                return Err(InvalidLayout(
                    "an opening must include every part of its tree",
                ));
            }
            let commitment = commitment(tree).ok_or(OpeningWriteError::MissingCommitment(tree))?;
            let shape = commitment.shape();
            if shape.tree_number != tree
                || shape.stored
                || shape.log_n != layout.log_n
                || shape.log_n_zk != layout.log_n_zk
                || shape
                    .main_symbols
                    .iter()
                    .map(|&n| n as u64)
                    .ne(layout.main_symbols.iter().copied())
                || shape
                    .mask_symbols
                    .iter()
                    .map(|&n| n as u64)
                    .ne(layout.mask_symbols.iter().copied())
            {
                return Err(InvalidLayout("commitment does not match its tree"));
            }
            let own = positions.for_tree(layout.log_n).map_err(Merkle)?;
            let latest = self.counts.get(&tree);
            let prior_lists = latest.map_or(0, |count| count.lists);
            let total_positions = latest
                .map_or(0, |count| count.positions)
                .checked_add(own.len() as u64)
                .ok_or(HidingBudget(tree))?;
            let mut one_list = false;
            let mut groups = None;
            for &oracle in &layout.parts {
                let oracle = st.checked_oracle(oracle).map_err(InvalidLayout)?;
                if oracle.shape.answers == 0 {
                    one_list = true;
                } else {
                    if groups.is_some_and(|previous| previous != &oracle.groups) {
                        return Err(InvalidLayout(
                            "sampled parts of a tree have different groups",
                        ));
                    }
                    groups = Some(&oracle.groups);
                }
                let codes = st.codes();
                let shape = &oracle.shape;
                for (rows, code, table) in [
                    (shape.main_rows, shape.code, &codes.base),
                    (shape.mask_rows, shape.mask_code, &codes.mask),
                ] {
                    if rows != 0 {
                        let tail = code
                            .and_then(|index| table.get(index as usize))
                            .ok_or(InvalidLayout("missing part code"))?
                            .hiding_positions();
                        if total_positions > tail {
                            return Err(HidingBudget(tree));
                        }
                    }
                }
            }
            if one_list && (prior_lists != 0 || groups.is_some_and(|ids| ids.len() > 1)) {
                return Err(InvalidLayout("single-list tree is used at several lists"));
            }
            let lists = prior_lists.checked_add(1).ok_or(HidingBudget(tree))?;
            let opening = commitment.open(&own).map_err(Merkle)?;
            output.try_reserve(opening.len()).map_err(|_| Allocation)?;
            output.extend_from_slice(&opening);
            pending.push((
                tree,
                OpeningCount {
                    lists,
                    positions: total_positions,
                },
            ));
        }
        proof.try_reserve(output.len()).map_err(|_| Allocation)?;
        proof.extend_from_slice(&output);
        self.counts.extend(pending);
        Ok(())
    }
}
