//! CPU payload preparation for the terminal BASE proximity check.

use crate::coins::{NumberedCoinError, NumberedCoins};
use crate::openings::{OpeningLedger, OpeningWriteError};
use crate::oracle::{commit_oracle, AssemblyError, OraclePart, RowBatch, RowField};
use flashprove_field::{Ext3, Fp};
use flashprove_iop::{
    book::TreeBook,
    code::Code,
    relation::{OracleId, Statement},
};
use flashprove_merkle::{prover::OracleCommitment, MerkleError, OracleTreeShape, PositionList};
use flashprove_transcript::{Chain, RoundKind, TranscriptError};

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
    tree: OracleCommitment,
    main: BaseMaskDraw,
    main_tail: BaseMaskDraw,
    masks: Option<(BaseMaskDraw, BaseMaskDraw)>,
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
        let mask_rows = mask
            .zip(masks.as_ref())
            .map(|((code, rows), (messages, tails))| RowBatch {
                code,
                rows,
                field: RowField::Cubic,
                messages: &messages.limbs,
                tails: &tails.limbs,
            });
        let part = OraclePart {
            main: Some(RowBatch {
                code: main,
                rows: 1,
                field: RowField::Cubic,
                messages: &main_words.limbs,
                tails: &main_tail.limbs,
            }),
            mask: mask_rows,
        };
        let tree = commit_oracle(shape, &[part], salts).map_err(BaseWriteError::Commitment)?;
        Ok(Self {
            tree,
            main: main_words,
            main_tail,
            masks,
        })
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
    let mask_target = evaluate(mask.messages).to_le_bytes();
    let count = input
        .messages
        .iter()
        .chain(input.tails)
        .try_fold(0_usize, |count, row| count.checked_add(row.len()))
        .and_then(|count| count.checked_mul(24))
        .ok_or(BaseWriteError::Allocation)?;
    let mut next = chain.clone();
    let lambda = next
        .close_round(&mask_target, RoundKind::Algebraic, 0, 0)
        .and_then(|mut draw| draw.extension())
        .map_err(BaseWriteError::Transcript)?;
    proof
        .try_reserve(count.checked_add(24).ok_or(BaseWriteError::Allocation)?)
        .map_err(|_| BaseWriteError::Allocation)?;
    proof.extend_from_slice(&mask_target);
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
    if openings.position_count == 0 || openings.oracles.is_empty() {
        return Err(BaseWriteError::Shape);
    }
    let bits = u8::try_from(openings.log_n).map_err(|_| BaseWriteError::Shape)?;
    let mut staged_chain = chain.clone();
    let mut message = Vec::new();
    let range = write_base_masked_rows(
        claim.0,
        claim.1,
        input,
        mask,
        &mut staged_chain,
        &mut message,
    )?;
    let mut draw = staged_chain
        .close_round(&message[range], RoundKind::Positions, 0, 0)
        .map_err(BaseWriteError::Transcript)?;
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
}
