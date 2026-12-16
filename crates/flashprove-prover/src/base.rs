//! CPU payload preparation for the terminal BASE proximity check.

use crate::coins::{NumberedCoinError, NumberedCoins};
use crate::openings::{OpeningLedger, OpeningWriteError};
use crate::oracle::{commit_oracle, AssemblyError, OraclePart, RowBatch, RowField};
use crate::send::{PositionWork, SendWriteError};
use flashprove_field::{Ext3, Fp};
use flashprove_iop::{
    book::{OracleNotice, TreeBook},
    code::Code,
    fold::SingleRows,
    psc_session::PscSession,
    relation::{OracleId, Statement},
    shapes::OracleShape,
};
use flashprove_merkle::{prover::OracleCommitment, MerkleError, OracleTreeShape, PositionList};
use flashprove_transcript::{Chain, RoundKind, TranscriptError};
use std::{cell::Cell, sync::Arc};

/// Rows are in protocol order: the main row followed by mask rows.
pub struct BaseRows<'a> {
    pub messages: &'a [&'a [Ext3]],
    pub tails: &'a [&'a [Ext3]],
}

#[derive(Debug)]
pub enum BaseWriteError {
    Shape,
    Target,
    Allocation,
    Transcript(TranscriptError),
    Positions(MerkleError),
    Opening(OpeningWriteError),
    Coins(NumberedCoinError),
    Commitment(AssemblyError),
    ChangedMask,
    State(&'static str),
    Work(SendWriteError),
}

impl std::fmt::Display for BaseWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shape => f.write_str("BASE: inconsistent row geometry"),
            Self::Target => f.write_str("BASE: witness does not satisfy its target"),
            Self::Allocation => f.write_str("BASE: proof capacity overflow"),
            Self::Transcript(error) => write!(f, "{error}"),
            Self::Positions(error) => write!(f, "{error}"),
            Self::Opening(error) => write!(f, "{error}"),
            Self::Coins(error) => write!(f, "BASE private draw failed: {error:?}"),
            Self::Commitment(error) => write!(f, "{error}"),
            Self::State(error) => write!(f, "BASE: {error}"),
            Self::Work(error) => write!(f, "{error}"),
            Self::ChangedMask => f.write_str("BASE: masking rows differ from their draws"),
        }
    }
}

impl std::error::Error for BaseWriteError {}

struct BaseMaskDraw {
    stream: u32,
    limbs: Vec<Fp>,
    rows: Vec<Vec<Ext3>>,
}

impl BaseMaskDraw {
    fn draw(coins: &mut NumberedCoins, rows: usize, width: u64) -> Result<Self, BaseWriteError> {
        let width = usize::try_from(width).map_err(|_| BaseWriteError::Shape)?;
        let len = width
            .checked_mul(3)
            .and_then(|size| size.checked_mul(rows))
            .ok_or(BaseWriteError::Allocation)?;
        let mut limbs = Vec::new();
        limbs
            .try_reserve_exact(len)
            .map_err(|_| BaseWriteError::Allocation)?;
        limbs.resize(len, Fp::ZERO);
        let stream = coins
            .draw_fields(&mut limbs)
            .map_err(BaseWriteError::Coins)?;
        let rows = (0..rows)
            .map(|row| {
                limbs[row * 3 * width..(row + 1) * 3 * width]
                    .chunks_exact(3)
                    .map(|c| Ext3([c[0], c[1], c[2]]))
                    .collect()
            })
            .collect();
        Ok(Self {
            stream,
            limbs,
            rows,
        })
    }

    fn check(&self, coins: &NumberedCoins) -> Result<(), BaseWriteError> {
        let held: Vec<_> = self
            .rows
            .iter()
            .flatten()
            .flat_map(|entry| entry.0)
            .collect();
        if held != self.limbs
            || coins
                .count_mismatches(self.stream, &held, &[])
                .map_err(BaseWriteError::Coins)?
                != 0
        {
            return Err(BaseWriteError::ChangedMask);
        }
        Ok(())
    }
}

/// A standalone BASE mask commitment and the private rows used to make it.
pub struct IndexedBaseMask {
    tree: Arc<OracleCommitment>,
    part: usize,
    main_code: Code,
    mask_codes: Option<(Code, usize)>,
    main: BaseMaskDraw,
    main_tail: BaseMaskDraw,
    masks: Option<(BaseMaskDraw, BaseMaskDraw)>,
    spent: Cell<bool>,
}

/// Numbered BASE mask rows that may be packed into the preceding CS tree.
pub(crate) struct PreparedBaseMask {
    main_code: Code,
    mask_codes: Option<(Code, usize)>,
    main: BaseMaskDraw,
    main_tail: BaseMaskDraw,
    masks: Option<(BaseMaskDraw, BaseMaskDraw)>,
}

impl PreparedBaseMask {
    pub(crate) fn draw(
        coins: &mut NumberedCoins,
        main: Code,
        mask: Option<(Code, usize)>,
    ) -> Result<Self, BaseWriteError> {
        if !main.ok()
            || mask.is_some_and(|(code, count)| {
                !code.ok() || code.log_n > main.log_n || !(1..=2).contains(&count)
            })
        {
            return Err(BaseWriteError::Shape);
        }
        let main_words = BaseMaskDraw::draw(coins, 1, main.ell)?;
        let masks = if let Some((code, count)) = mask {
            Some((
                BaseMaskDraw::draw(coins, count, code.ell)?,
                BaseMaskDraw::draw(coins, count, code.r)?,
            ))
        } else {
            None
        };
        let main_tail = BaseMaskDraw::draw(coins, 1, main.r)?;
        Ok(Self {
            main_code: main,
            mask_codes: mask,
            main: main_words,
            main_tail,
            masks,
        })
    }

    pub(crate) fn parts(&self) -> OraclePart<'_> {
        let mask =
            self.mask_codes
                .zip(self.masks.as_ref())
                .map(|((code, rows), (messages, tails))| RowBatch {
                    code,
                    rows,
                    field: RowField::Cubic,
                    messages: &messages.limbs,
                    tails: &tails.limbs,
                });
        OraclePart {
            main: Some(RowBatch {
                code: self.main_code,
                rows: 1,
                field: RowField::Cubic,
                messages: &self.main.limbs,
                tails: &self.main_tail.limbs,
            }),
            mask,
        }
    }

    /// Attach to the tree produced using these exact parts.
    pub(crate) fn attach(
        self,
        tree: Arc<OracleCommitment>,
        part: usize,
    ) -> Result<IndexedBaseMask, BaseWriteError> {
        let shape = tree.shape();
        let mask_symbols = self.mask_codes.map_or(0, |(_, rows)| rows * 3);
        if shape.stored
            || shape.log_n != self.main_code.log_n
            || shape.main_symbols.get(part) != Some(&3)
            || shape.mask_symbols.get(part) != Some(&mask_symbols)
            || self
                .mask_codes
                .is_some_and(|(code, _)| shape.log_n_zk != code.log_n)
        {
            return Err(BaseWriteError::Shape);
        }
        Ok(IndexedBaseMask {
            tree,
            part,
            main_code: self.main_code,
            mask_codes: self.mask_codes,
            main: self.main,
            main_tail: self.main_tail,
            masks: self.masks,
            spent: Cell::new(false),
        })
    }
}

struct MaskSpend<'a> {
    flag: &'a Cell<bool>,
    committed: bool,
}

impl Drop for MaskSpend<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.flag.set(false);
        }
    }
}

impl IndexedBaseMask {
    /// Draw the main and mask messages, the mask tail, the engine's main
    /// tail, and the leaf salts in pinned CPU order.
    pub fn commit(
        coins: &mut NumberedCoins,
        main: Code,
        mask: Option<(Code, usize)>,
        shape: OracleTreeShape,
    ) -> Result<Self, BaseWriteError> {
        if !main.ok()
            || shape.stored
            || shape.log_n != main.log_n
            || shape.main_symbols != [3]
            || shape.validate().is_err()
        {
            return Err(BaseWriteError::Shape);
        }
        match mask {
            Some((code, count))
                if code.ok()
                    && code.log_n <= main.log_n
                    && (1..=2).contains(&count)
                    && shape.log_n_zk == code.log_n
                    && shape.mask_symbols == [3 * count] => {}
            None if shape.log_n_zk == 0 && shape.mask_symbols == [0] => {}
            _ => return Err(BaseWriteError::Shape),
        }
        let prepared = PreparedBaseMask::draw(coins, main, mask)?;
        let len = 1_usize
            .checked_shl(shape.log_n)
            .and_then(|n| n.checked_mul(shape.salt_bytes))
            .ok_or(BaseWriteError::Allocation)?;
        let mut salts = Vec::new();
        salts
            .try_reserve_exact(len)
            .map_err(|_| BaseWriteError::Allocation)?;
        salts.resize(len, 0_u8);
        coins
            .draw_bytes(&mut salts)
            .map_err(BaseWriteError::Coins)?;
        let tree =
            commit_oracle(shape, &[prepared.parts()], salts).map_err(BaseWriteError::Commitment)?;
        prepared.attach(Arc::new(tree), 0)
    }

    pub fn commitment(&self) -> &OracleCommitment {
        &self.tree
    }

    /// Check the held rows against their original numbered draws, then
    /// expose them in the exact order expected by the BASE writer.
    pub fn with_checked_rows<T>(
        &self,
        coins: &NumberedCoins,
        use_rows: impl FnOnce(BaseRows<'_>) -> Result<T, BaseWriteError>,
    ) -> Result<T, BaseWriteError> {
        self.main.check(coins)?;
        self.main_tail.check(coins)?;
        let mut messages = vec![self.main.rows[0].as_slice()];
        let mut tails = vec![self.main_tail.rows[0].as_slice()];
        if let Some((mask, tail)) = &self.masks {
            mask.check(coins)?;
            tail.check(coins)?;
            messages.extend(mask.rows.iter().map(Vec::as_slice));
            tails.extend(tail.rows.iter().map(Vec::as_slice));
        }
        use_rows(BaseRows {
            messages: &messages,
            tails: &tails,
        })
    }
}

/// Close the algebraic BASE lambda round and append the masked messages
/// followed by the masked tails. The caller supplies the committed mask's
/// checked rows, and closes the subsequent positions round over the returned
/// suffix before emitting the Merkle openings.
pub fn write_base_masked_rows(
    forms: &[&[Ext3]],
    target: Ext3,
    input: BaseRows<'_>,
    mask: BaseRows<'_>,
    chain: &mut Chain,
    proof: &mut Vec<u8>,
) -> Result<std::ops::Range<usize>, BaseWriteError> {
    write_base_masked_rows_inner(forms, target, input, mask, None, chain, proof)
}

fn write_base_masked_rows_inner(
    forms: &[&[Ext3]],
    target: Ext3,
    input: BaseRows<'_>,
    mask: BaseRows<'_>,
    standalone_root: Option<[u8; 32]>,
    chain: &mut Chain,
    proof: &mut Vec<u8>,
) -> Result<std::ops::Range<usize>, BaseWriteError> {
    let rows = forms.len();
    if !(1..=3).contains(&rows)
        || [input.messages, input.tails, mask.messages, mask.tails]
            .iter()
            .any(|part| part.len() != rows)
        || (0..rows).any(|i| {
            input.messages[i].len() != mask.messages[i].len()
                || input.tails[i].len() != mask.tails[i].len()
                || forms[i].len() > input.messages[i].len()
                || input.messages[i].is_empty()
        })
    {
        return Err(BaseWriteError::Shape);
    }
    let evaluate = |messages: &[&[Ext3]]| {
        forms
            .iter()
            .zip(messages)
            .fold(Ext3::ZERO, |sum, (form, row)| {
                sum + form
                    .iter()
                    .zip(*row)
                    .fold(Ext3::ZERO, |inner, (&a, &b)| inner + a * b)
            })
    };
    if evaluate(input.messages) != target {
        return Err(BaseWriteError::Target);
    }
    let mut lambda_payload = Vec::with_capacity(56);
    if let Some(root) = standalone_root {
        lambda_payload.extend_from_slice(&root);
    }
    lambda_payload.extend_from_slice(&evaluate(mask.messages).to_le_bytes());
    let count = input
        .messages
        .iter()
        .chain(input.tails)
        .try_fold(0_usize, |count, row| count.checked_add(row.len()))
        .and_then(|count| count.checked_mul(24))
        .ok_or(BaseWriteError::Allocation)?;
    let mut next = chain.clone();
    let lambda = next
        .close_round(&lambda_payload, RoundKind::Algebraic, 0, 0)
        .and_then(|mut draw| draw.extension())
        .map_err(BaseWriteError::Transcript)?;
    proof
        .try_reserve(
            count
                .checked_add(lambda_payload.len())
                .ok_or(BaseWriteError::Allocation)?,
        )
        .map_err(|_| BaseWriteError::Allocation)?;
    proof.extend_from_slice(&lambda_payload);
    let start = proof.len();
    for (old, random) in input
        .messages
        .iter()
        .chain(input.tails)
        .zip(mask.messages.iter().chain(mask.tails))
    {
        for (&value, &coin) in old.iter().zip(*random) {
            proof.extend_from_slice(&(coin + lambda * value).to_le_bytes());
        }
    }
    *chain = next;
    Ok(start..proof.len())
}

/// The public positions plan and caller's live opening state.
pub struct BaseOpenings<'a> {
    pub statement: &'a Statement,
    pub book: &'a TreeBook,
    pub oracles: &'a [OracleId],
    pub ledger: &'a mut OpeningLedger,
    pub log_n: u32,
    pub position_count: usize,
}

/// Write both BASE rounds and their file-only openings atomically, for a
/// positions round without proof of work. The caller has already sent and
/// checked the masking commitment and supplies the bound row inventory.
pub fn write_base<'a>(
    claim: (&[&[Ext3]], Ext3),
    input: BaseRows<'_>,
    mask: BaseRows<'_>,
    openings: BaseOpenings<'_>,
    commitment: impl Fn(u32) -> Option<&'a OracleCommitment>,
    chain: &mut Chain,
    proof: &mut Vec<u8>,
) -> Result<PositionList, BaseWriteError> {
    write_base_inner(
        claim,
        input,
        mask,
        openings,
        commitment,
        chain,
        proof,
        None,
        PositionWork {
            bits: 0,
            nonce_bytes: 1,
            max_nonce: 0,
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn write_base_inner<'a>(
    claim: (&[&[Ext3]], Ext3),
    input: BaseRows<'_>,
    mask: BaseRows<'_>,
    openings: BaseOpenings<'_>,
    commitment: impl Fn(u32) -> Option<&'a OracleCommitment>,
    chain: &mut Chain,
    proof: &mut Vec<u8>,
    root: Option<[u8; 32]>,
    work: PositionWork,
) -> Result<PositionList, BaseWriteError> {
    if openings.position_count == 0 || openings.oracles.is_empty() {
        return Err(BaseWriteError::Shape);
    }
    let bits = u8::try_from(openings.log_n).map_err(|_| BaseWriteError::Shape)?;
    let mut staged_chain = chain.clone();
    let mut message = Vec::new();
    let range = write_base_masked_rows_inner(
        claim.0,
        claim.1,
        input,
        mask,
        root,
        &mut staged_chain,
        &mut message,
    )?;
    let mut draw = work
        .close(&mut staged_chain, &mut message, range.start)
        .map_err(BaseWriteError::Work)?;
    let mut drawn = Vec::new();
    drawn
        .try_reserve_exact(openings.position_count)
        .map_err(|_| BaseWriteError::Allocation)?;
    for _ in 0..openings.position_count {
        drawn.push(draw.position(bits).map_err(BaseWriteError::Transcript)?);
    }
    let positions =
        PositionList::from_draws(drawn, openings.log_n).map_err(BaseWriteError::Positions)?;
    let prepared = openings
        .ledger
        .prepare_append(
            openings.statement,
            openings.book,
            openings.oracles,
            &positions,
            commitment,
        )
        .map_err(BaseWriteError::Opening)?;
    let len = message
        .len()
        .checked_add(prepared.bytes().len())
        .ok_or(BaseWriteError::Allocation)?;
    proof
        .try_reserve(len)
        .map_err(|_| BaseWriteError::Allocation)?;
    prepared
        .commit(openings.ledger, &mut message)
        .map_err(BaseWriteError::Opening)?;
    proof.extend_from_slice(&message);
    *chain = staged_chain;
    Ok(positions)
}

/// A standalone BASE absorbs its root in the lambda round. A previously
/// sent mask uses the registered oracle without absorbing its root again.
pub enum BaseMaskSource {
    Standalone { leaf_class: u32 },
    Sent(OracleId),
}

pub struct BaseTransaction<'a> {
    pub session: &'a mut PscSession,
    pub book: &'a mut TreeBook,
    pub ledger: &'a mut OpeningLedger,
    pub chain: &'a mut Chain,
    pub proof: &'a mut Vec<u8>,
    pub source: BaseMaskSource,
    pub position_count: usize,
    pub work: PositionWork,
}

pub struct BaseOutput {
    pub mask_oracle: OracleId,
    pub positions: PositionList,
}

/// Bind a checked BASE masking commitment, write the BASE rounds and old
/// openings, and spend the masking oracle exactly once. Statement, book,
/// ledger, transcript and proof changes are published together.
pub fn write_registered_base<'a>(
    rows: &SingleRows,
    witness: BaseRows<'_>,
    mask: &IndexedBaseMask,
    coins: &NumberedCoins,
    tx: BaseTransaction<'_>,
    commitment: impl Fn(u32) -> Option<&'a OracleCommitment>,
) -> Result<BaseOutput, BaseWriteError> {
    if mask.spent.replace(true) {
        return Err(BaseWriteError::State(
            "private masking commitment was already used",
        ));
    }
    let mut spend = MaskSpend {
        flag: &mask.spent,
        committed: false,
    };
    let BaseTransaction {
        session,
        book,
        ledger,
        chain,
        proof,
        source,
        position_count,
        work,
    } = tx;
    let codes = session.statement().codes();
    let main = *codes
        .base
        .get(rows.code as usize)
        .ok_or(BaseWriteError::Shape)?;
    let count = rows.masks as usize;
    let mask_codes = if count == 0 {
        None
    } else {
        Some((
            *codes
                .mask
                .get(rows.mask_code as usize)
                .ok_or(BaseWriteError::Shape)?,
            count,
        ))
    };
    if rows.kept_rows != 0
        || !rows.kept.is_empty()
        || rows.layout.kept.iter().any(|&kept| kept)
        || count > 2
        || rows.d.len() != count
        || mask.main_code != main
        || mask.mask_codes != mask_codes
    {
        return Err(BaseWriteError::Shape);
    }
    let shape = OracleShape {
        code: Some(rows.code),
        main_rows: 1,
        main_deg: 3,
        mask_code: mask_codes.map(|_| rows.mask_code),
        mask_rows: u64::from(rows.masks),
        answers: 0,
    };
    let mut oracles = rows.layout.members.clone();
    if count == 2 {
        oracles.push(rows.fresh);
    }
    if oracles.is_empty() {
        return Err(BaseWriteError::Shape);
    }
    let mut coefficients = Vec::new();
    coefficients
        .try_reserve_exact(main.ell as usize)
        .map_err(|_| BaseWriteError::Allocation)?;
    coefficients.extend((0..main.ell).map(|index| rows.c.at(index)));
    let forms: Vec<_> = std::iter::once(coefficients.as_slice())
        .chain(rows.d.iter().map(Vec::as_slice))
        .collect();

    let mut next_book = book.clone();
    let mut next_chain = chain.clone();
    let output = mask.with_checked_rows(coins, |checked| {
        session.edit_statement(|statement| {
            let tree = mask.commitment();
            let (oracle, root) = match source {
                BaseMaskSource::Standalone { leaf_class } => {
                    let ids = next_book
                        .enter(statement, &[OracleNotice { shape, leaf_class }])
                        .map_err(BaseWriteError::State)?;
                    (ids[0], Some(tree.root()))
                }
                BaseMaskSource::Sent(oracle) => (oracle, None),
            };
            if oracles.contains(&oracle)
                || statement
                    .checked_oracle(oracle)
                    .map_err(BaseWriteError::State)?
                    .shape
                    != shape
            {
                return Err(BaseWriteError::Shape);
            }
            let placing = next_book.place(oracle).ok_or(BaseWriteError::Shape)?;
            if placing.tree != tree.shape().tree_number
                || placing.part as usize != mask.part
                || (root.is_none()
                    && commitment(placing.tree).is_none_or(|sent| sent.root() != tree.root()))
            {
                return Err(BaseWriteError::Shape);
            }
            statement
                .spend_as_mask(oracle)
                .map_err(BaseWriteError::State)?;
            oracles.push(oracle);
            let positions = write_base_inner(
                (&forms, rows.target),
                witness,
                checked,
                BaseOpenings {
                    statement,
                    book: &next_book,
                    oracles: &oracles,
                    ledger,
                    log_n: main.log_n,
                    position_count,
                },
                |number| {
                    if number == placing.tree {
                        Some(tree)
                    } else {
                        commitment(number)
                    }
                },
                &mut next_chain,
                proof,
                root,
                work,
            )?;
            Ok(BaseOutput {
                mask_oracle: oracle,
                positions,
            })
        })
    })?;
    *book = next_book;
    *chain = next_chain;
    spend.committed = true;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    #[test]
    fn base_payload_replays_and_rejects_a_wrong_target_atomically() {
        let e = |value| Ext3([Fp::from_canonical(value).unwrap(), Fp::ZERO, Fp::ZERO]);
        let messages = [&[e(2), e(3)][..], &[e(5)][..]];
        let tails = [&[e(7)][..], &[e(11)][..]];
        let mask_messages = [&[e(13), e(17)][..], &[e(19)][..]];
        let mask_tails = [&[e(23)][..], &[e(29)][..]];
        let forms = [&[e(3), e(4)][..], &[e(6)][..]];
        let input = || BaseRows {
            messages: &messages,
            tails: &tails,
        };
        let mask = || BaseRows {
            messages: &mask_messages,
            tails: &mask_tails,
        };
        let run = flashprove_transcript::run_value(9, &[7; 32], &[8; 32]).unwrap();
        let first =
            flashprove_transcript::first_value(9, &[7; 32], b"CPU BASE", Some(&run)).unwrap();
        let mut chain = Chain::new(9, first).unwrap();
        let mut replay = chain.clone();
        let mut bytes = vec![0x33];
        assert!(matches!(
            write_base_masked_rows(&forms, e(47), input(), mask(), &mut chain, &mut bytes),
            Err(BaseWriteError::Target)
        ));
        assert_eq!(bytes, [0x33]);
        assert_eq!(chain.rounds(), 0);
        let payload =
            write_base_masked_rows(&forms, e(48), input(), mask(), &mut chain, &mut bytes).unwrap();
        assert_eq!(&bytes[1..25], &e(221).to_le_bytes());
        let lambda = replay
            .close_round(&bytes[1..25], RoundKind::Algebraic, 0, 0)
            .unwrap()
            .extension()
            .unwrap();
        assert_eq!(chain.value(), replay.value());
        let expected: Vec<_> = [(13, 2), (17, 3), (19, 5), (23, 7), (29, 11)]
            .into_iter()
            .flat_map(|(coin, value)| (e(coin) + lambda * e(value)).to_le_bytes())
            .collect();
        assert_eq!(bytes[payload], expected);
        let hex: String = bytes[1..]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            hex,
            include_str!("../tests/fixtures/mig02-cpp-base-payload.txt").trim()
        );
        let mut chain = Chain::new(9, first).unwrap();
        let mut registered = Vec::new();
        write_base_masked_rows_inner(
            &forms,
            e(48),
            input(),
            mask(),
            Some([6; 32]),
            &mut chain,
            &mut registered,
        )
        .unwrap();
        let hex: String = registered
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            hex,
            include_str!("../tests/fixtures/mig02-cpp-registered-base-payload.txt").trim()
        );
    }
    #[test]
    fn base_composition_opens_both_trees_and_rolls_back_on_missing_mask() {
        use crate::oracle::{commit_oracle, OraclePart, RowBatch, RowField};
        use flashprove_iop::{
            book::OracleNotice,
            code::{Code, Codes},
            shapes::OracleShape,
        };
        use flashprove_merkle::{check_opening, read_opening, OracleTreeShape};

        let code = Code {
            log_n: 3,
            ell: 2,
            r: 2,
        };
        let mut statement = Statement::new(Codes {
            base: vec![code],
            mask: vec![],
        });
        let mut book = TreeBook::new(0);
        let notice = |leaf_class, answers| OracleNotice {
            leaf_class,
            shape: OracleShape {
                code: Some(0),
                main_rows: 1,
                main_deg: 3,
                mask_code: None,
                mask_rows: 0,
                answers,
            },
        };
        book.enter(&mut statement, &[notice(0, 1), notice(1, 0)])
            .unwrap();
        let messages = [Ext3::ONE; 2];
        let tails = [Ext3::ZERO; 2];
        let mask_messages = [Ext3::ONE + Ext3::ONE; 2];
        let mask_tails = [Ext3::ONE; 2];
        let tree = |number, messages: &[Ext3], tails: &[Ext3]| {
            let messages: Vec<_> = messages.iter().flat_map(|word| word.0).collect();
            let tails: Vec<_> = tails.iter().flat_map(|word| word.0).collect();
            let main = RowBatch {
                code,
                field: RowField::Cubic,
                rows: 1,
                messages: &messages,
                tails: &tails,
            };
            commit_oracle(
                OracleTreeShape {
                    tree_number: number,
                    log_n: 3,
                    log_n_zk: 0,
                    main_symbols: vec![3],
                    mask_symbols: vec![0],
                    salt_bytes: 40,
                    stored: false,
                    run: [7; 32],
                    parameters: [9; 32],
                },
                &[OraclePart {
                    main: Some(main),
                    mask: None,
                }],
                vec![number as u8; 320],
            )
            .unwrap()
        };
        let trees = [
            tree(0, &messages, &tails),
            tree(1, &mask_messages, &mask_tails),
        ];
        let mut chain = Chain::new(9, [7; 32]).unwrap();
        let mut replay = chain.clone();
        let mut ledger = OpeningLedger::default();
        let mut proof = Vec::new();
        let forms = [&[Ext3::ONE][..]];
        let mut write = |include_mask| {
            write_base(
                (&forms, Ext3::ONE),
                BaseRows {
                    messages: &[&messages],
                    tails: &[&tails],
                },
                BaseRows {
                    messages: &[&mask_messages],
                    tails: &[&mask_tails],
                },
                BaseOpenings {
                    statement: &statement,
                    book: &book,
                    oracles: &[0, 1],
                    ledger: &mut ledger,
                    log_n: 3,
                    position_count: 2,
                },
                |number| {
                    if number == 0 || include_mask {
                        trees.get(number as usize)
                    } else {
                        None
                    }
                },
                &mut chain,
                &mut proof,
            )
        };
        assert!(matches!(
            write(false),
            Err(BaseWriteError::Opening(
                OpeningWriteError::MissingCommitment(1)
            ))
        ));
        let positions = write(true).unwrap();
        replay
            .close_round(&proof[..24], RoundKind::Algebraic, 0, 0)
            .unwrap();
        let mut draws = replay
            .close_round(&proof[24..120], RoundKind::Positions, 0, 0)
            .unwrap();
        assert_eq!(
            positions.draws(),
            [draws.position(3).unwrap(), draws.position(3).unwrap()]
        );
        assert_eq!(chain.value(), replay.value());
        let mut suffix = &proof[120..];
        for tree in &trees {
            let (opening, used) = read_opening(suffix, tree.shape(), &positions).unwrap();
            check_opening(&tree.root(), tree.shape(), &positions, &opening, None).unwrap();
            suffix = &suffix[used..];
        }
        assert!(suffix.is_empty());
    }
    #[test]
    fn indexed_base_mask_matches_pinned_cpu_commitment() {
        use crate::coins::{CoinContext, CoinKind};

        let key = std::array::from_fn(|i| i as u8);
        let context = CoinContext {
            counter: 5,
            version: 0x81902,
            object: 1,
            member: 3,
        };
        let mut coins = NumberedCoins::new(&key, context);
        let main = Code {
            log_n: 4,
            ell: 2,
            r: 2,
        };
        let zk = Code {
            log_n: 3,
            ell: 2,
            r: 2,
        };
        let shape = OracleTreeShape {
            tree_number: 3,
            log_n: 4,
            log_n_zk: 3,
            main_symbols: vec![3],
            mask_symbols: vec![6],
            salt_bytes: 40,
            stored: false,
            run: [7; 32],
            parameters: [9; 32],
        };
        let mut mask = IndexedBaseMask::commit(&mut coins, main, Some((zk, 2)), shape).unwrap();
        let mut fixture = include_str!("../tests/fixtures/mig02-cpp-indexed-base-mask.txt").lines();
        for draw in coins.ledger() {
            let line = format!(
                "{} {} {}",
                draw.stream,
                u8::from(draw.kind == CoinKind::FieldElements),
                draw.count
            );
            assert_eq!(fixture.next(), Some(line.as_str()));
        }
        let hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let tree = mask.commitment();
        assert_eq!(fixture.next(), Some(hex(&tree.root()).as_str()));
        let positions = PositionList::from_draws(vec![15, 0, 15], 4).unwrap();
        assert_eq!(
            fixture.next(),
            Some(hex(&tree.open(&positions).unwrap()).as_str())
        );
        assert_eq!(fixture.next(), None);
        mask.with_checked_rows(&coins, |rows| {
            assert_eq!(rows.messages.len(), 3);
            assert_eq!(rows.tails.len(), 3);
            Ok(())
        })
        .unwrap();
        mask.main.rows[0][0] += Ext3::ONE;
        assert!(matches!(
            mask.with_checked_rows::<()>(&coins, |_| panic!("corrupt mask reached writer")),
            Err(BaseWriteError::ChangedMask)
        ));
        assert_eq!(coins.ledger().len(), 5);
    }

    #[test]
    fn registered_base_binds_root_and_spends_once_after_successful_opening() {
        use crate::coins::CoinContext;
        use flashprove_iop::{code::Codes, relation::GroupLayout};
        use flashprove_merkle::{check_opening, read_opening};

        for already_sent in [false, true] {
            let code = Code {
                log_n: 3,
                ell: 2,
                r: 2,
            };
            let mut statement = Statement::new(Codes {
                base: vec![code],
                mask: vec![],
            });
            let mut book = TreeBook::new(0);
            let shape = OracleShape {
                code: Some(0),
                main_rows: 1,
                main_deg: 3,
                mask_code: None,
                mask_rows: 0,
                answers: 0,
            };
            let notice = OracleNotice {
                shape,
                leaf_class: 0,
            };
            book.enter(&mut statement, &[notice]).unwrap();
            if already_sent {
                book.enter(&mut statement, &[notice]).unwrap();
            }
            let tree_shape = |tree_number| OracleTreeShape {
                tree_number,
                log_n: 3,
                log_n_zk: 0,
                main_symbols: vec![3],
                mask_symbols: vec![0],
                salt_bytes: 40,
                stored: false,
                run: [7; 32],
                parameters: [9; 32],
            };
            let messages = [Ext3::ONE, Ext3::ZERO];
            let tails = [Ext3::ZERO; 2];
            let old = commit_oracle(
                tree_shape(0),
                &[OraclePart {
                    main: Some(RowBatch {
                        code,
                        field: RowField::Cubic,
                        rows: 1,
                        messages: &[Fp::ONE, Fp::ZERO, Fp::ZERO, Fp::ZERO, Fp::ZERO, Fp::ZERO],
                        tails: &[Fp::ZERO; 6],
                    }),
                    mask: None,
                }],
                vec![8; 8 * 40],
            )
            .unwrap();
            let mut coins = NumberedCoins::new(&[1; 32], CoinContext::default());
            let masking = IndexedBaseMask::commit(&mut coins, code, None, tree_shape(1)).unwrap();
            let mut c = flashprove_iop::tensor::Form::default();
            c.add_entry(0, Ext3::ONE);
            let rows = SingleRows {
                code: 0,
                mask_code: 0,
                layout: GroupLayout {
                    k: 0,
                    h: 0,
                    log_ell: 1,
                    log_ell_zk: 0,
                    members: vec![0],
                    kept: vec![false],
                    main_first: vec![0],
                    mask_first: vec![GroupLayout::NONE],
                },
                gamma: vec![],
                masks: 0,
                fresh: u32::MAX,
                c,
                kept: vec![],
                d: vec![],
                target: Ext3::ONE,
                kept_rows: 0,
            };
            let mut session = PscSession::new(statement);
            let mut ledger = OpeningLedger::default();
            let mut chain = Chain::new(9, [7; 32]).unwrap();
            let mut verifier = chain.clone();
            let mut proof = vec![0x34];
            let work = PositionWork {
                bits: 1,
                nonce_bytes: 1,
                max_nonce: 255,
            };
            let mut write = |enable_old| {
                write_registered_base(
                    &rows,
                    BaseRows {
                        messages: &[&messages],
                        tails: &[&tails],
                    },
                    &masking,
                    &coins,
                    BaseTransaction {
                        session: &mut session,
                        book: &mut book,
                        ledger: &mut ledger,
                        chain: &mut chain,
                        proof: &mut proof,
                        source: if already_sent {
                            BaseMaskSource::Sent(1)
                        } else {
                            BaseMaskSource::Standalone { leaf_class: 0 }
                        },
                        position_count: 2,
                        work,
                    },
                    |number| match number {
                        0 if enable_old => Some(&old),
                        1 if already_sent => Some(masking.commitment()),
                        _ => None,
                    },
                )
            };
            assert!(matches!(
                write(false),
                Err(BaseWriteError::Opening(
                    OpeningWriteError::MissingCommitment(0)
                ))
            ));
            let output = write(true).unwrap();
            assert_eq!(output.mask_oracle, 1);
            assert_eq!(book.trees(), 2);
            assert!(session.statement().oracle(1).spent_as_mask);
            let lambda_end = 1 + 24 + if already_sent { 0 } else { 32 };
            if !already_sent {
                assert_eq!(&proof[1..33], &masking.commitment().root());
            }
            verifier
                .close_round(&proof[1..lambda_end], RoundKind::Algebraic, 0, 0)
                .unwrap();
            let nonce_at = lambda_end + 4 * 24;
            let mut draw = verifier
                .close_round(
                    &proof[lambda_end..nonce_at],
                    RoundKind::Positions,
                    1,
                    u64::from(proof[nonce_at]),
                )
                .unwrap();
            assert_eq!(
                output.positions.draws(),
                [draw.position(3).unwrap(), draw.position(3).unwrap()]
            );
            assert_eq!(chain.value(), verifier.value());
            let mut suffix = &proof[nonce_at + 1..];
            for tree in [&old, masking.commitment()] {
                let (opening, used) =
                    read_opening(suffix, tree.shape(), &output.positions).unwrap();
                check_opening(
                    &tree.root(),
                    tree.shape(),
                    &output.positions,
                    &opening,
                    None,
                )
                .unwrap();
                suffix = &suffix[used..];
            }
            assert!(suffix.is_empty());

            let before = proof.len();
            let error = write_registered_base(
                &rows,
                BaseRows {
                    messages: &[&messages],
                    tails: &[&tails],
                },
                &masking,
                &coins,
                BaseTransaction {
                    session: &mut session,
                    book: &mut book,
                    ledger: &mut ledger,
                    chain: &mut chain,
                    proof: &mut proof,
                    source: BaseMaskSource::Sent(1),
                    position_count: 2,
                    work,
                },
                |number| match number {
                    0 => Some(&old),
                    1 => Some(masking.commitment()),
                    _ => None,
                },
            );
            assert!(matches!(error, Err(BaseWriteError::State(_))));
            assert_eq!(proof.len(), before);
            assert_eq!(chain.rounds(), 2);
        }
    }
}
