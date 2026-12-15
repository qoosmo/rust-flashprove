//! File-only oracle openings for an already drawn LOC positions list.

use flashprove_field::{Ext3, Fp};
use flashprove_iop::book::{Tree, TreeBook};
use flashprove_iop::fold::{fold_low, SingleRows};
use flashprove_iop::relation::{OracleId, Statement};
use flashprove_merkle::prover::OracleCommitment;
use flashprove_merkle::{
    check_opening, read_opening, short_position, MerkleError, Opening, PositionList,
};
use flashprove_transcript::Digest;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::rc::Rc;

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

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct OpeningCount {
    lists: usize,
    positions: u64,
}

#[derive(Clone)]
struct RegisteredTree {
    number: u32,
    root: Digest,
    count: Rc<Cell<OpeningCount>>,
}

impl RegisteredTree {
    fn new(commitment: &OracleCommitment) -> Self {
        Self {
            number: commitment.shape().tree_number,
            root: commitment.root(),
            count: Rc::default(),
        }
    }

    fn matches(&self, commitment: &OracleCommitment) -> bool {
        self.number == commitment.shape().tree_number && self.root == commitment.root()
    }
}

/// A tree's local coordinates within a prover chain.
pub struct OpeningTree<'a> {
    pub statement: &'a Statement,
    pub book: &'a TreeBook,
    pub number: u32,
}

impl<'a> OpeningTree<'a> {
    fn layout(&self) -> Result<&'a Tree, OpeningWriteError> {
        ((self.number as usize) < self.book.trees())
            .then(|| self.book.tree(self.number))
            .ok_or(OpeningWriteError::InvalidLayout("unknown adoption tree"))
    }
}

/// Opening counters for one active tree book. Retain it for every opening
/// of those commitments. An adopted tree shares its budget with its origin.
#[derive(Default)]
pub struct OpeningLedger {
    trees: BTreeMap<u32, RegisteredTree>,
}

impl OpeningLedger {
    /// Link a target tree to its source commitment and opening counters.
    /// The target must be newly entered and contain the same sampled parts.
    /// Pass the original commitment under the target's local number when opening.
    pub fn adopt(
        &mut self,
        target: OpeningTree<'_>,
        from: &mut Self,
        source: OpeningTree<'_>,
        commitment: &OracleCommitment,
    ) -> Result<(), OpeningWriteError> {
        use OpeningWriteError::InvalidLayout;
        let target_layout = target.layout()?;
        let source_layout = source.layout()?;
        let registered = from.registration(source.number, commitment)?;
        check_layout(registered.number, source_layout, commitment)?;
        check_layout(registered.number, target_layout, commitment)?;
        if self.trees.contains_key(&target.number)
            || self.trees.values().any(|tree| tree.matches(commitment))
        {
            return Err(InvalidLayout("target tree already registered"));
        }
        if target.statement.codes() != source.statement.codes() {
            return Err(InvalidLayout("adoption requires the same code tables"));
        }
        for (&own, &origin) in target_layout.parts.iter().zip(&source_layout.parts) {
            let own = target
                .statement
                .checked_oracle(own)
                .map_err(InvalidLayout)?;
            let origin = source
                .statement
                .checked_oracle(origin)
                .map_err(InvalidLayout)?;
            if own.shape.answers == 0 || own.shape != origin.shape {
                return Err(InvalidLayout(
                    "adopted parts must have matching sampled shapes",
                ));
            }
        }
        from.trees.insert(source.number, registered.clone());
        self.trees.insert(target.number, registered);
        Ok(())
    }

    fn registration(
        &self,
        tree: u32,
        commitment: &OracleCommitment,
    ) -> Result<RegisteredTree, OpeningWriteError> {
        match self.trees.get(&tree) {
            Some(bound) if bound.matches(commitment) => Ok(bound.clone()),
            None if commitment.shape().tree_number == tree
                && !self.trees.values().any(|bound| bound.matches(commitment)) =>
            {
                Ok(RegisteredTree::new(commitment))
            }
            _ => Err(OpeningWriteError::InvalidLayout(
                "commitment differs from registered tree",
            )),
        }
    }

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
        let prepared = self.prepare_append(st, book, oracles, positions, commitment)?;
        prepared.commit(self, proof)
    }

    pub(crate) fn prepare_append<'a>(
        &mut self,
        st: &Statement,
        book: &TreeBook,
        oracles: &[OracleId],
        positions: &PositionList,
        commitment: impl Fn(u32) -> Option<&'a OracleCommitment>,
    ) -> Result<PreparedOpening, OpeningWriteError> {
        use OpeningWriteError::{Allocation, HidingBudget, InvalidLayout, Merkle};
        let trees = whole_trees(book, oracles)?;
        let mut output = Vec::new();
        let mut pending = Vec::new();
        for tree in trees {
            let layout = book.tree(tree);
            let commitment = commitment(tree).ok_or(OpeningWriteError::MissingCommitment(tree))?;
            let registered = self.registration(tree, commitment)?;
            check_layout(registered.number, layout, commitment)?;
            let own = positions.for_tree(layout.log_n).map_err(Merkle)?;
            let latest = registered.count.get();
            let prior_lists = latest.lists;
            let total_positions = latest
                .positions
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
                registered,
                latest,
                OpeningCount {
                    lists,
                    positions: total_positions,
                },
            ));
        }
        Ok(PreparedOpening { output, pending })
    }
}

pub(crate) struct PreparedOpening {
    output: Vec<u8>,
    pending: Vec<(u32, RegisteredTree, OpeningCount, OpeningCount)>,
}

impl PreparedOpening {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.output
    }

    pub(crate) fn commit(
        self,
        ledger: &mut OpeningLedger,
        proof: &mut Vec<u8>,
    ) -> Result<(), OpeningWriteError> {
        use OpeningWriteError::{Allocation, InvalidLayout};
        for (tree, registered, previous, _) in &self.pending {
            if registered.count.get() != *previous
                || ledger
                    .trees
                    .get(tree)
                    .is_some_and(|live| !Rc::ptr_eq(&live.count, &registered.count))
            {
                return Err(InvalidLayout("opening counters changed during staging"));
            }
        }
        proof
            .try_reserve(self.output.len())
            .map_err(|_| Allocation)?;
        proof.extend_from_slice(&self.output);
        for (tree, registered, _, count) in self.pending {
            registered.count.set(count);
            ledger.trees.insert(tree, registered);
        }
        Ok(())
    }
}

fn whole_trees(book: &TreeBook, oracles: &[OracleId]) -> Result<BTreeSet<u32>, OpeningWriteError> {
    use OpeningWriteError::InvalidLayout;
    let asked: BTreeSet<_> = oracles.iter().copied().collect();
    let trees: BTreeSet<_> = asked
        .iter()
        .map(|&id| {
            book.place(id)
                .map(|place| place.tree)
                .ok_or(InvalidLayout("unknown oracle"))
        })
        .collect::<Result<_, _>>()?;
    for &tree in &trees {
        if book.tree(tree).parts.iter().any(|id| !asked.contains(id)) {
            return Err(InvalidLayout(
                "an opening must include every part of its tree",
            ));
        }
    }
    Ok(trees)
}

fn check_layout(
    tree: u32,
    layout: &Tree,
    commitment: &OracleCommitment,
) -> Result<(), OpeningWriteError> {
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
        return Err(OpeningWriteError::InvalidLayout(
            "commitment does not match its tree",
        ));
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub struct OpenedColumn {
    pub main: Vec<Ext3>,
    pub mask: Vec<Ext3>,
}

/// Each oracle has one column per distinct sorted original position.
#[derive(Debug, PartialEq, Eq)]
pub struct OpenedRows {
    oracles: Vec<OracleId>,
    positions: Vec<u64>,
    columns: Vec<Vec<OpenedColumn>>,
}

impl OpenedRows {
    pub fn positions(&self) -> &[u64] {
        &self.positions
    }

    /// Columns in the same oracle order as the opening request.
    pub fn columns(&self) -> &[Vec<OpenedColumn>] {
        &self.columns
    }
}

/// Recover per-oracle columns from an exact file-only opening suffix. Verify
/// each serialized opening before routing components to its oracle part.
pub fn route_opened_symbols<'a>(
    st: &Statement,
    book: &TreeBook,
    oracles: &[OracleId],
    positions: &PositionList,
    commitment: impl Fn(u32) -> Option<&'a OracleCommitment>,
    suffix: &[u8],
) -> Result<OpenedRows, OpeningWriteError> {
    OpeningLedger::default().route(st, book, oracles, positions, commitment, suffix)
}

impl OpeningLedger {
    /// Recover opened columns for this ledger, including any adopted trees.
    pub fn route<'a>(
        &self,
        st: &Statement,
        book: &TreeBook,
        oracles: &[OracleId],
        positions: &PositionList,
        commitment: impl Fn(u32) -> Option<&'a OracleCommitment>,
        mut suffix: &[u8],
    ) -> Result<OpenedRows, OpeningWriteError> {
        use OpeningWriteError::{InvalidLayout, Merkle, MissingCommitment};
        let mut opened = BTreeMap::<u32, (PositionList, Opening)>::new();
        for tree in whole_trees(book, oracles)? {
            let layout = book.tree(tree);
            let commitment = commitment(tree).ok_or(MissingCommitment(tree))?;
            let registered = self.registration(tree, commitment)?;
            check_layout(registered.number, layout, commitment)?;
            let own = positions.for_tree(layout.log_n).map_err(Merkle)?;
            let shape = commitment.shape();
            let (opening, consumed) = read_opening(suffix, shape, &own).map_err(Merkle)?;
            check_opening(&commitment.root(), shape, &own, &opening, None).map_err(Merkle)?;
            suffix = &suffix[consumed..];
            opened.insert(tree, (own, opening));
        }
        if !suffix.is_empty() {
            return Err(InvalidLayout("trailing opening bytes"));
        }

        let mut columns = Vec::with_capacity(oracles.len());
        for &id in oracles {
            let place = book.place(id).ok_or(InvalidLayout("unknown oracle"))?;
            let layout = book.tree(place.tree);
            let part = place.part as usize;
            let shape = st.checked_oracle(id).map_err(InvalidLayout)?.shape;
            if shape.main_rows.checked_mul(shape.main_deg) != Some(layout.main_symbols[part])
                || shape.mask_rows.checked_mul(3) != Some(layout.mask_symbols[part])
            {
                return Err(InvalidLayout("oracle dimensions differ from its tree part"));
            }
            let main = place.main_at as usize;
            let mask = (place.mask_at - layout.main_width()) as usize;
            let (own, opening) = &opened[&place.tree];
            let mut rows = Vec::with_capacity(positions.len());
            for &position in positions.all() {
                let projected =
                    short_position(positions.log_n(), own.log_n(), position).map_err(Merkle)?;
                let index = own
                    .all()
                    .binary_search(&projected)
                    .map_err(|_| InvalidLayout("opening is missing a projected position"))?;
                let main_col = opening.main_column(index);
                let mask_col = opening.mask_column(index);
                let main = main_col
                    .get(main..main + layout.main_symbols[part] as usize)
                    .ok_or(InvalidLayout("main column does not contain its part"))?;
                let mask = mask_col
                    .get(mask..mask + layout.mask_symbols[part] as usize)
                    .ok_or(InvalidLayout("mask column does not contain its part"))?;
                let main = match shape.main_deg {
                    1 => main
                        .iter()
                        .map(|&value| Ext3([value, Fp::ZERO, Fp::ZERO]))
                        .collect(),
                    3 => cubic_column(main),
                    _ => return Err(InvalidLayout("invalid main row degree")),
                };
                let mask = cubic_column(mask);
                if main.len() as u64 != shape.main_rows || mask.len() as u64 != shape.mask_rows {
                    return Err(InvalidLayout("opened rows do not match the oracle shape"));
                }
                rows.push(OpenedColumn { main, mask });
            }
            columns.push(rows);
        }
        Ok(OpenedRows {
            oracles: oracles.to_vec(),
            positions: positions.all().to_vec(),
            columns,
        })
    }
}

fn cubic_column(words: &[Fp]) -> Vec<Ext3> {
    words
        .chunks_exact(3)
        .map(|value| Ext3([value[0], value[1], value[2]]))
        .collect()
}

/// Return the folded main symbol, kept symbols in member order, and then
/// the folded old and fresh mask symbols, for each distinct original position.
pub fn single_rows_symbols(
    input: &SingleRows,
    opened: &OpenedRows,
) -> Result<Vec<Ext3>, OpeningWriteError> {
    use OpeningWriteError::{Allocation, InvalidLayout};
    let layout = &input.layout;
    let n = layout.members.len();
    if layout.h > layout.k
        || input.gamma.len() != layout.k as usize
        || layout.kept.len() != n
        || layout.main_first.len() != n
        || layout.mask_first.len() != n
        || input.masks > 2
    {
        return Err(InvalidLayout("invalid single-row geometry"));
    }
    let members = layout
        .members
        .iter()
        .copied()
        .chain((input.masks == 2).then_some(input.fresh));
    if members.ne(opened.oracles.iter().copied()) {
        return Err(InvalidLayout("opening is not in single-row oracle order"));
    }
    let main_rows = 1_usize
        .checked_shl(layout.k)
        .ok_or(InvalidLayout("main row count overflows"))?;
    let mask_rows = 1_usize
        .checked_shl(layout.h)
        .ok_or(InvalidLayout("mask row count overflows"))?;
    let kept_rows =
        usize::try_from(input.kept_rows).map_err(|_| InvalidLayout("kept row count overflows"))?;
    let size = kept_rows
        .checked_add(1 + input.masks as usize)
        .and_then(|width| width.checked_mul(opened.positions.len()))
        .ok_or(Allocation)?;
    let mut result = Vec::new();
    result.try_reserve_exact(size).map_err(|_| Allocation)?;
    for i in 0..opened.positions.len() {
        let mut main = zeroes(main_rows)?;
        let mut mask = zeroes(mask_rows)?;
        let first = result.len();
        result.push(Ext3::ZERO);
        for w in 0..n {
            let column = &opened.columns[w][i];
            if layout.kept[w] {
                result.extend_from_slice(&column.main);
            } else {
                place_rows(&mut main, layout.main_first[w], &column.main)?;
            }
            if input.masks == 0 && !column.mask.is_empty() {
                return Err(InvalidLayout("mask symbols in an unmasked fold"));
            }
            place_rows(&mut mask, layout.mask_first[w], &column.mask)?;
        }
        if result.len() - first - 1 != kept_rows {
            return Err(InvalidLayout("kept row count differs from layout"));
        }
        result[first] = fold_low(main, &input.gamma, layout.k)[0];
        if input.masks >= 1 {
            result.push(fold_low(mask, &input.gamma, layout.h)[0]);
        }
        if input.masks == 2 {
            let fresh = &opened.columns[n][i];
            if !fresh.main.is_empty() || fresh.mask.len() != mask_rows {
                return Err(InvalidLayout("invalid fresh mask geometry"));
            }
            result.push(fold_low(fresh.mask.clone(), &input.gamma, layout.h)[0]);
        }
    }
    Ok(result)
}

fn zeroes(count: usize) -> Result<Vec<Ext3>, OpeningWriteError> {
    let mut rows = Vec::new();
    rows.try_reserve_exact(count)
        .map_err(|_| OpeningWriteError::Allocation)?;
    rows.resize(count, Ext3::ZERO);
    Ok(rows)
}

fn place_rows(dst: &mut [Ext3], first: u64, src: &[Ext3]) -> Result<(), OpeningWriteError> {
    if src.is_empty() {
        return Ok(());
    }
    let invalid = OpeningWriteError::InvalidLayout("row block lies outside its folded table");
    let first = usize::try_from(first).map_err(|_| invalid)?;
    let end = first
        .checked_add(src.len())
        .filter(|&end| end <= dst.len())
        .ok_or(OpeningWriteError::InvalidLayout(
            "row block lies outside its folded table",
        ))?;
    dst[first..end].copy_from_slice(src);
    Ok(())
}
