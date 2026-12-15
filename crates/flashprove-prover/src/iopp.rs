//! Native CPU adapters for the standalone stages of an IOPP prover.

use crate::base::{
    write_registered_base, BaseOutput, BaseRows, BaseTransaction, BaseWriteError, IndexedBaseMask,
};
use crate::coins::NumberedCoins;
use crate::fold_mask::{
    write_indexed_group_fold, FreshFoldMaskError, GroupFoldInput, IndexedFoldMask,
};
use crate::fold_witness::{FoldWitness, FoldWitnessMember, FoldWitnessWidths};
use crate::send::SendCommitmentContext;
use flashprove_field::Ext3;
use flashprove_iop::book::{OracleNotice, TreeBook};
use flashprove_iop::fold::{fold_output, fold_row_check, fold_shape_check, FoldShape, SingleRows};
use flashprove_iop::psc_session::PscSession;
use flashprove_iop::relation::{GroupRow, Statement};
use flashprove_iop::shapes::{IoppStage, OracleShape};
use flashprove_merkle::{prover::OracleCommitment, OracleTreeShape};
use flashprove_transcript::{Chain, RoundKind, TranscriptError};

#[derive(Debug)]
pub enum IoppStageError {
    Shape(&'static str),
    Fold(FreshFoldMaskError),
    Base(BaseWriteError),
    Transcript(TranscriptError),
    Allocation,
}

impl std::fmt::Display for IoppStageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IOPP: {self:?}")
    }
}

impl std::error::Error for IoppStageError {}

pub struct IoppFoldStage<'a> {
    pub stage: IoppStage,
    pub fresh_leaf_class: u32,
    pub commitment: &'a SendCommitmentContext,
}

pub struct IoppFoldState<'a> {
    pub session: &'a mut PscSession,
    pub book: &'a mut TreeBook,
    pub coins: &'a mut NumberedCoins,
    pub chain: &'a mut Chain,
    pub proof: &'a mut Vec<u8>,
}

pub struct IoppFoldCarry {
    pub rows: SingleRows,
    pub witness: FoldWitness,
    pub fresh_commitment: OracleCommitment,
}

/// Fold an already batched group under the public stage geometry and send
/// a standalone hiding rider. The returned claim can feed a code switch.
/// The public state is staged together. Consumed private coins stay consumed.
pub fn write_fold_stage(
    state: IoppFoldState<'_>,
    plan: IoppFoldStage<'_>,
    mut row: GroupRow,
    members: &[FoldWitnessMember<'_>],
) -> Result<IoppFoldCarry, IoppStageError> {
    let IoppFoldState {
        session,
        book,
        coins,
        chain,
        proof,
    } = state;
    let mut next_book = book.clone();
    let mut next_chain = chain.clone();
    let mut next_proof = Vec::new();
    let carry = session.edit_statement(|statement| {
        let group = statement
            .checked_group(row.group)
            .map_err(IoppStageError::Shape)?;
        let layout = statement.layout(row.group);
        let stage = plan.stage;
        if !group.in_run
            || group.code != stage.code
            || group.mask_code != stage.mask_code
            || layout.k != stage.k
            || layout.h != stage.h
            || stage.k >= 64
            || members.len() != layout.members.len()
        {
            return Err(IoppStageError::Shape(
                "FOLD stage differs from the active group",
            ));
        }
        let fold = FoldShape {
            code: stage.code,
            mask_code: stage.mask_code,
            layout,
        };
        fold_shape_check(statement, &fold).map_err(IoppStageError::Shape)?;
        let mask_code = statement.codes().mask[stage.mask_code as usize];
        use_actual_mask_columns(
            &mut row,
            fold.layout.h,
            fold.layout.log_ell_zk,
            mask_code.ell,
        )?;
        fold_row_check(statement, &fold, &row).map_err(IoppStageError::Shape)?;
        for (&id, member) in fold.layout.members.iter().zip(members) {
            let shape = statement
                .checked_oracle(id)
                .map_err(IoppStageError::Shape)?
                .shape;
            if member.main.rows as u64 != shape.main_rows
                || member.mask.rows as u64 != shape.mask_rows
            {
                return Err(IoppStageError::Shape(
                    "FOLD witness differs from its admitted oracle",
                ));
            }
        }
        let base = statement.codes().base[stage.code as usize];
        let mask = statement.codes().mask[stage.mask_code as usize];
        let widths = FoldWitnessWidths {
            main: width(base.ell)?,
            main_tail: width(base.r)?,
            mask: width(mask.ell)?,
            mask_tail: width(mask.r)?,
        };
        let input = GroupFoldInput::from_group_row(&fold.layout, members, widths, &row)
            .map_err(IoppStageError::Fold)?;
        let notice = OracleNotice {
            shape: OracleShape {
                code: None,
                main_rows: 0,
                main_deg: 1,
                mask_rows: 1_u64 << stage.h,
                mask_code: Some(stage.mask_code),
                answers: 0,
            },
            leaf_class: plan.fresh_leaf_class,
        };
        let [fresh] = next_book
            .enter(statement, &[notice])
            .map_err(IoppStageError::Shape)?
            .try_into()
            .map_err(|_| IoppStageError::Shape("expected one fresh FOLD rider"))?;
        statement
            .spend_as_mask(fresh)
            .map_err(IoppStageError::Shape)?;
        let number = next_book
            .place(fresh)
            .ok_or(IoppStageError::Shape("missing fresh FOLD tree"))?
            .tree;
        let tree = next_book.tree(number);
        let context = plan.commitment;
        let shape = OracleTreeShape {
            log_n: tree.log_n,
            log_n_zk: tree.log_n_zk,
            main_symbols: tree
                .main_symbols
                .iter()
                .copied()
                .map(width)
                .collect::<Result<_, _>>()?,
            mask_symbols: tree
                .mask_symbols
                .iter()
                .copied()
                .map(width)
                .collect::<Result<_, _>>()?,
            tree_number: number,
            salt_bytes: context.salt_bytes,
            stored: false,
            run: context.run,
            parameters: context.parameters,
        };
        let (fresh_mask, receipts) = IndexedFoldMask::draw(coins, stage.k, stage.h, mask, shape)
            .and_then(|mask| mask.commit(coins))
            .map_err(IoppStageError::Fold)?;
        let out = write_indexed_group_fold(
            input,
            fresh_mask,
            &receipts,
            coins,
            &mut next_chain,
            &mut next_proof,
        )
        .map_err(IoppStageError::Fold)?;
        // This adapter sends its own root and the hiding sum in the first round.
        let epsilon_payload = next_proof.get(..56).ok_or(IoppStageError::Shape(
            "missing standalone FOLD epsilon round",
        ))?;
        let epsilon = chain
            .clone()
            .close_round(epsilon_payload, RoundKind::Epsilon, 0, 0)
            .and_then(|mut draw| draw.extension())
            .map_err(IoppStageError::Transcript)?;
        let rows = fold_output(
            statement, &fold, row, fresh, epsilon, &out.gamma, out.target,
        );
        proof
            .try_reserve(next_proof.len())
            .map_err(|_| IoppStageError::Allocation)?;
        Ok(IoppFoldCarry {
            rows,
            witness: out.witness,
            fresh_commitment: out.fresh_tree,
        })
    })?;
    *book = next_book;
    *chain = next_chain;
    proof.extend_from_slice(&next_proof);
    Ok(carry)
}

fn width(value: u64) -> Result<usize, IoppStageError> {
    usize::try_from(value).map_err(|_| IoppStageError::Shape("FOLD dimensions exceed platform"))
}

// BAT accumulates on the power-of-two coefficient domain. FOLD and BASE
// consume the physical columns, and the omitted columns are zero witnesses.
fn use_actual_mask_columns(
    row: &mut GroupRow,
    mask_bits: u32,
    column_bits: u32,
    columns: u64,
) -> Result<(), IoppStageError> {
    let width = width(columns)?;
    let actual = 1_usize
        .checked_shl(mask_bits)
        .and_then(|rows| rows.checked_mul(width))
        .ok_or(IoppStageError::Shape("invalid IOPP mask width"))?;
    let padded = mask_bits
        .checked_add(column_bits)
        .and_then(|bits| 1_usize.checked_shl(bits))
        .ok_or(IoppStageError::Shape("invalid IOPP mask domain"))?;
    if row.d.len() == padded {
        row.d.truncate(actual);
    } else if row.d.len() != actual {
        return Err(IoppStageError::Shape("invalid IOPP mask coefficients"));
    }
    Ok(())
}

/// Convert the final, one-row CS destination into the claim expected by BASE.
pub fn terminal_rows(
    st: &Statement,
    stage: IoppStage,
    mut row: GroupRow,
) -> Result<SingleRows, IoppStageError> {
    let group = st.checked_group(row.group).map_err(IoppStageError::Shape)?;
    let mut layout = st.layout(row.group);
    if !group.in_run
        || stage.k != 0
        || stage.h != 0
        || stage.code != group.code
        || stage.mask_code != group.mask_code
        || layout.k != 1
        || layout.h != 0
        || layout.members.len() != 1
        || layout.kept != [false]
        || layout.main_first != [0]
        || layout.mask_first != [0]
        || !row.kept.is_empty()
    {
        return Err(IoppStageError::Shape("invalid terminal IOPP group"));
    }
    let shape = st
        .checked_oracle(layout.members[0])
        .map_err(IoppStageError::Shape)?
        .shape;
    let mask_width = st.codes().mask[stage.mask_code as usize].ell;
    use_actual_mask_columns(&mut row, layout.h, layout.log_ell_zk, mask_width)?;
    if shape.main_rows != 1 || shape.mask_rows != 1 || !row.c.fits(1 + layout.log_ell) {
        return Err(IoppStageError::Shape("invalid terminal IOPP claim"));
    }
    let mut c = row.c;
    c.fix_low(&[Ext3::ZERO], 1, Ext3::ONE);
    layout.k = 0;
    Ok(SingleRows {
        code: stage.code,
        mask_code: stage.mask_code,
        layout,
        gamma: Vec::new(),
        masks: 1,
        fresh: u32::MAX,
        c,
        kept: Vec::new(),
        d: vec![row.d],
        target: row.target,
        kept_rows: 0,
    })
}

/// Close the terminal IOPP stage with the registered BASE oracle. The input
/// witness is the carrying SEND oracle's one main row and one mask row.
pub fn write_terminal_stage<'a>(
    stage: IoppStage,
    row: GroupRow,
    witness: FoldWitnessMember<'_>,
    mask: &IndexedBaseMask,
    coins: &NumberedCoins,
    state: BaseTransaction<'_>,
    commitment: impl Fn(u32) -> Option<&'a OracleCommitment>,
) -> Result<BaseOutput, IoppStageError> {
    let rows = terminal_rows(state.session.statement(), stage, row)?;
    if witness.main.rows != 1 || witness.mask.rows != 1 {
        return Err(IoppStageError::Shape(
            "BASE needs one main and one mask witness row",
        ));
    }
    let messages = [witness.main.messages, witness.mask.messages];
    let tails = [witness.main.tails, witness.mask.tails];
    write_registered_base(
        &rows,
        BaseRows {
            messages: &messages,
            tails: &tails,
        },
        mask,
        coins,
        state,
        commitment,
    )
    .map_err(IoppStageError::Base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fold_witness::WitnessPart;
    use flashprove_iop::code::{Code, Codes};
    use flashprove_iop::relation::{GroupId, Part, Row, RowKind, Unit};

    fn setup_group(main_rows: u64) -> (PscSession, TreeBook, GroupId) {
        let mut session = PscSession::new(Statement::new(Codes {
            base: vec![Code {
                log_n: 5,
                ell: 3,
                r: 1,
            }],
            mask: vec![Code {
                log_n: 5,
                ell: 7,
                r: 1,
            }],
        }));
        let mut book = TreeBook::new(0);
        let ids = session
            .enter_send(
                &mut book,
                &[OracleNotice {
                    shape: OracleShape {
                        code: Some(0),
                        main_rows,
                        main_deg: 3,
                        mask_rows: 1,
                        mask_code: Some(0),
                        answers: 1,
                    },
                    leaf_class: 0,
                }],
            )
            .unwrap();
        let oracle = ids[0];
        let mut sample = Row::new("fixture sample", RowKind::Sample);
        sample.units.push(Unit {
            oracle,
            part: Part::Main,
            index: 0,
            coeff: Ext3::ONE,
        });
        sample.target = Ext3::ONE;
        session.sampled(oracle, vec![sample], Vec::new()).unwrap();
        let group = session.new_group("stage", 0, 0).unwrap();
        session.join(group, oracle, false).unwrap();
        (session, book, group)
    }

    fn claim(group: GroupId) -> GroupRow {
        let mut row = GroupRow {
            group,
            d: vec![Ext3::ZERO; 7],
            target: Ext3::ONE,
            ..GroupRow::default()
        };
        row.c.add_entry(0, Ext3::ONE);
        row.c.add_entry(1, Ext3::ONE);
        row
    }

    #[test]
    fn admitted_standalone_fold_carries_a_structured_claim() {
        let (mut session, mut book, group) = setup_group(2);
        let mut coins = NumberedCoins::new(&[11; 32], Default::default());
        let mut chain = Chain::new(7, [17; 32]).unwrap();
        let mut proof = vec![82];
        let context = SendCommitmentContext {
            parameters: [7; 32],
            run: [9; 32],
            salt_bytes: 40,
        };
        let stage = IoppStage {
            code: 0,
            mask_code: 0,
            k: 1,
            h: 0,
        };
        let one = Ext3::ONE;
        let zero = Ext3::ZERO;
        let members = [FoldWitnessMember {
            main: WitnessPart {
                rows: 2,
                messages: &[one, zero, zero, one, one, one],
                tails: &[zero, one],
            },
            mask: WitnessPart {
                rows: 1,
                messages: &[zero; 7],
                tails: &[zero],
            },
        }];
        let (layout, batched) = crate::bat::start_bat(&mut session, group, 1, &mut chain).unwrap();
        assert_eq!((layout.k, layout.h), (1, 0));
        assert_eq!(batched.target, Ext3::ONE);
        let result = write_fold_stage(
            IoppFoldState {
                session: &mut session,
                book: &mut book,
                coins: &mut coins,
                chain: &mut chain,
                proof: &mut proof,
            },
            IoppFoldStage {
                stage,
                fresh_leaf_class: 0,
                commitment: &context,
            },
            batched,
            &members,
        )
        .unwrap();
        assert_eq!(proof.len(), 1 + 56 + 48);
        assert_eq!(chain.rounds(), 3);
        assert_eq!(book.place(result.rows.fresh).unwrap().tree, 1);
        assert_eq!(result.fresh_commitment.shape().tree_number, 1);
        assert!(session.statement().oracle(result.rows.fresh).spent_as_mask);
        let mut direct = result
            .witness
            .main
            .iter()
            .enumerate()
            .fold(zero, |sum, (i, &x)| sum + x * result.rows.c.at(i as u64));
        for (coefficients, values) in result.rows.d.iter().zip(&result.witness.mask) {
            direct += coefficients
                .iter()
                .zip(values)
                .fold(zero, |sum, (&c, &x)| sum + c * x);
        }
        assert_eq!(result.rows.target, direct);
    }

    #[test]
    fn terminal_adapter_selects_the_real_row() {
        let (mut session, _, group) = setup_group(1);
        session.begin_run(group).unwrap();
        let stage = IoppStage {
            code: 0,
            mask_code: 0,
            k: 0,
            h: 0,
        };
        let rows = terminal_rows(session.statement(), stage, claim(group)).unwrap();
        assert_eq!(rows.c.at(0), Ext3::ONE);
        assert_eq!(rows.c.at(1), Ext3::ZERO);
        assert_eq!(rows.layout.k, 0);
        assert_eq!(rows.masks, 1);
        assert_eq!(rows.target, Ext3::ONE);
    }
}
