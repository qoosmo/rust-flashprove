//! CPU payload preparation for the terminal BASE proximity check.

use crate::openings::{OpeningLedger, OpeningWriteError};
use flashprove_field::Ext3;
use flashprove_iop::{
    book::TreeBook,
    relation::{OracleId, Statement},
};
use flashprove_merkle::{prover::OracleCommitment, MerkleError, PositionList};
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
        }
    }
}

impl std::error::Error for BaseWriteError {}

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
}
