//! Native CPU adapters for the standalone stages of an IOPP prover.

use crate::base::{
    write_registered_base, BaseMaskSource, BaseOutput, BaseRows, BaseTransaction, BaseWriteError,
    IndexedBaseMask, PreparedBaseMask,
};
use crate::bat::{start_bat, BatError};
use crate::coins::NumberedCoins;
use crate::cs::{
    switch_with_sidecars, CommittedSwitch, CsError, SwitchPlan, SwitchSidecar, SwitchState,
};
use crate::fold_mask::{
    write_indexed_group_fold, FoldMaskProvenance, FreshFoldMask, FreshFoldMaskError,
    GroupFoldInput, IndexedFoldMask, PreparedFoldMask,
};
use crate::fold_witness::{FoldWitness, FoldWitnessMember, FoldWitnessWidths};
use crate::openings::OpeningLedger;
use crate::send::{PositionWork, SendCommitmentContext};
use flashprove_field::Ext3;
use flashprove_iop::book::{OracleNotice, TreeBook};
use flashprove_iop::fold::{fold_output, fold_row_check, fold_shape_check, FoldShape, SingleRows};
use flashprove_iop::psc_session::PscSession;
use flashprove_iop::relation::{GroupId, GroupRow, OracleId, Statement};
use flashprove_iop::shapes::{IoppStage, OracleShape};
use flashprove_merkle::{prover::OracleCommitment, OracleTreeShape};
use flashprove_transcript::Chain;
use std::sync::Arc;

#[derive(Debug)]
pub enum IoppStageError {
    Shape(&'static str),
    Fold(FreshFoldMaskError),
    Base(BaseWriteError),
    Bat(BatError),
    Switch(CsError),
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
    pub fresh_commitment: Arc<OracleCommitment>,
}

/// Fold an already batched group under the public stage geometry and send
/// a standalone hiding rider. The returned claim can feed a code switch.
/// The public state is staged together. Consumed private coins stay consumed.
pub fn write_fold_stage(
    state: IoppFoldState<'_>,
    plan: IoppFoldStage<'_>,
    row: GroupRow,
    members: &[FoldWitnessMember<'_>],
) -> Result<IoppFoldCarry, IoppStageError> {
    write_fold_stage_inner(state, plan, row, members, None)
}

type AttachedFold = (OracleId, FreshFoldMask, FoldMaskProvenance);

fn write_fold_stage_inner(
    state: IoppFoldState<'_>,
    plan: IoppFoldStage<'_>,
    mut row: GroupRow,
    members: &[FoldWitnessMember<'_>],
    attached: Option<AttachedFold>,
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
        let notice = fold_notice(stage, plan.fresh_leaf_class);
        let (fresh, fresh_mask, receipts) = if let Some((oracle, mask, receipts)) = attached {
            if fold.layout.members.contains(&oracle)
                || statement
                    .checked_oracle(oracle)
                    .map_err(IoppStageError::Shape)?
                    .shape
                    != notice.shape
                || next_book.place(oracle).map(|place| place.tree)
                    != Some(mask.commitment().shape().tree_number)
            {
                return Err(IoppStageError::Shape(
                    "FOLD rider differs from the admitted part",
                ));
            }
            (oracle, mask, receipts)
        } else {
            let [oracle] = next_book
                .enter(statement, &[notice])
                .map_err(IoppStageError::Shape)?
                .try_into()
                .map_err(|_| IoppStageError::Shape("expected one fresh FOLD rider"))?;
            let place = next_book
                .place(oracle)
                .ok_or(IoppStageError::Shape("missing fresh FOLD tree"))?;
            let shape = mask_tree_shape(place.tree, mask, stage.h, plan.commitment);
            let (mask, receipts) = IndexedFoldMask::draw(coins, stage.k, stage.h, mask, shape)
                .and_then(|mask| mask.commit(coins))
                .map_err(IoppStageError::Fold)?;
            (oracle, mask, receipts)
        };
        statement
            .spend_as_mask(fresh)
            .map_err(IoppStageError::Shape)?;
        let out = write_indexed_group_fold(
            input,
            fresh_mask,
            &receipts,
            coins,
            &mut next_chain,
            &mut next_proof,
        )
        .map_err(IoppStageError::Fold)?;
        let rows = fold_output(
            statement,
            &fold,
            row,
            fresh,
            out.epsilon,
            &out.gamma,
            out.target,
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

fn fold_notice(stage: IoppStage, leaf_class: u32) -> OracleNotice {
    OracleNotice {
        shape: OracleShape {
            code: None,
            main_rows: 0,
            main_deg: 1,
            mask_rows: 1_u64 << stage.h,
            mask_code: Some(stage.mask_code),
            answers: 0,
        },
        leaf_class,
    }
}

fn base_notice(stage: IoppStage, leaf_class: u32) -> OracleNotice {
    OracleNotice {
        shape: OracleShape {
            code: Some(stage.code),
            main_rows: 1,
            main_deg: 3,
            mask_rows: 1,
            mask_code: Some(stage.mask_code),
            answers: 0,
        },
        leaf_class,
    }
}

fn mask_tree_shape(
    number: u32,
    code: flashprove_iop::code::Code,
    h: u32,
    context: &SendCommitmentContext,
) -> OracleTreeShape {
    OracleTreeShape {
        log_n: code.log_n,
        log_n_zk: code.log_n,
        main_symbols: vec![0],
        mask_symbols: vec![3_usize << h],
        tree_number: number,
        salt_bytes: context.salt_bytes,
        stored: false,
        run: context.run,
        parameters: context.parameters,
    }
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

/// One CS positions round and the next BAT's expected claim inventory.
pub struct IoppSwitchRound {
    pub position_count: usize,
    pub work: PositionWork,
    pub expected_next_claims: usize,
}

pub struct IoppPlan<'a> {
    pub stages: &'a [IoppStage],
    pub switches: &'a [IoppSwitchRound],
    pub first_claims: usize,
    pub terminal_positions: usize,
    pub terminal_work: PositionWork,
    pub samples: u32,
    pub masks_ride: bool,
    pub leaf_class: u32,
    pub commitment: &'a SendCommitmentContext,
}

/// Keep completed FOLD, SEND and BASE commitments available to later stages.
/// The inventory is updated after each successful subprotocol.
#[derive(Default)]
pub struct IoppCommitments {
    folds: Vec<Arc<OracleCommitment>>,
    switches: Vec<CommittedSwitch>,
    bases: Vec<IndexedBaseMask>,
}

impl IoppCommitments {
    pub fn tree(&self, number: u32) -> Option<&OracleCommitment> {
        self.folds
            .iter()
            .map(Arc::as_ref)
            .chain(self.switches.iter().flat_map(CommittedSwitch::commitments))
            .chain(self.bases.iter().map(IndexedBaseMask::commitment))
            .find(|tree| tree.shape().tree_number == number)
    }
}

pub struct IoppState<'a> {
    pub fold: IoppFoldState<'a>,
    pub openings: &'a mut OpeningLedger,
    pub commitments: &'a mut IoppCommitments,
}

/// Run BAT, FOLD/CS stages and terminal BASE for a group without
/// kept members. Successfully completed subprotocols remain in caller state
/// if a later subprotocol errors. The public plan is checked before BAT.
pub fn prove_iopp<'a>(
    state: IoppState<'_>,
    plan: IoppPlan<'_>,
    group: GroupId,
    members: &[FoldWitnessMember<'_>],
    original: impl Fn(u32) -> Option<&'a OracleCommitment>,
) -> Result<BaseOutput, IoppStageError> {
    let IoppState {
        fold:
            IoppFoldState {
                session,
                book,
                coins,
                chain,
                proof,
            },
        openings,
        commitments,
    } = state;
    check_iopp_plan(session.statement(), &plan, group, members)?;
    let (_, mut row) =
        start_bat(session, group, plan.first_claims, chain).map_err(IoppStageError::Bat)?;
    let first_switch = commitments.switches.len();
    let last = plan.stages.len() - 1;
    let mut terminal_mask = None;
    let mut attached_fold = None;
    for (i, round) in plan.switches.iter().enumerate() {
        let carried_members;
        let members = if i == 0 {
            members
        } else {
            carried_members = [commitments.switches[first_switch + i - 1].carrying_witness()];
            &carried_members
        };
        let folded = write_fold_stage_inner(
            IoppFoldState {
                session,
                book,
                coins,
                chain,
                proof,
            },
            IoppFoldStage {
                stage: plan.stages[i],
                fresh_leaf_class: plan.leaf_class,
                commitment: plan.commitment,
            },
            row,
            members,
            attached_fold.take(),
        )?;
        if commitments
            .tree(folded.fresh_commitment.shape().tree_number)
            .is_none()
        {
            commitments.folds.push(folded.fresh_commitment);
        }
        let next = plan.stages[i + 1];
        let target = flashprove_iop::cs::switch_target_stage(
            next.code,
            next.mask_code,
            next.k,
            next.h,
            plan.samples,
        );
        let codes = session.statement().codes();
        let main = codes.base[next.code as usize];
        let mask = codes.mask[next.mask_code as usize];
        let number = u32::try_from(book.trees())
            .map_err(|_| IoppStageError::Shape("too many IOPP trees"))?;
        let prepared = if plan.masks_ride {
            if i + 1 == last {
                Some(PreparedIoppMask::Base(
                    PreparedBaseMask::draw(coins, main, Some((mask, 1)))
                        .map_err(IoppStageError::Base)?,
                ))
            } else {
                let shape = mask_tree_shape(number, mask, next.h, plan.commitment);
                Some(PreparedIoppMask::Fold(
                    IndexedFoldMask::draw(coins, next.k, next.h, mask, shape)
                        .and_then(|mask| mask.prepare(coins))
                        .map_err(IoppStageError::Fold)?,
                ))
            }
        } else {
            None
        };
        let sidecars: Vec<_> = prepared
            .iter()
            .map(|prepared| prepared.sidecar(next, plan.leaf_class))
            .collect();
        let switched = session.edit_statement(|statement| {
            let mut candidate = PscSession::new(statement.clone());
            let destination = candidate
                .new_group(format!("stage {}", i + 2), next.code, next.mask_code)
                .map_err(IoppStageError::Shape)?;
            let switched = switch_with_sidecars(
                SwitchState {
                    chain,
                    session: &mut candidate,
                    book,
                    openings,
                    proof,
                },
                SwitchPlan {
                    target: &target,
                    destination,
                    leaf_class: plan.leaf_class,
                    position_count: round.position_count,
                    work: round.work,
                    batching: true,
                    commitment_context: plan.commitment,
                },
                &folded.rows,
                &folded.witness,
                &[],
                &sidecars,
                |number| commitments.tree(number).or_else(|| original(number)),
            )
            .map_err(IoppStageError::Switch)?;
            *statement = candidate.statement().clone();
            Ok::<_, IoppStageError>(switched)
        })?;
        commitments.switches.push(switched);
        let switched = &commitments.switches[first_switch + i];
        let (_, batched) = switched
            .batch(session, round.expected_next_claims)
            .map_err(IoppStageError::Switch)?;
        row = batched;
        if let Some(prepared) = prepared {
            let [oracle] = switched.sidecars.as_slice() else {
                return Err(IoppStageError::Shape("expected one CS rider"));
            };
            let place = book
                .place(*oracle)
                .ok_or(IoppStageError::Shape("unregistered CS rider"))?;
            let tree = switched
                .share_tree(place.tree)
                .ok_or(IoppStageError::Shape("missing CS rider tree"))?;
            match prepared {
                PreparedIoppMask::Fold(prepared) => {
                    let (mask, receipts) = prepared
                        .attach(tree, place.part as usize)
                        .map_err(IoppStageError::Fold)?;
                    attached_fold = Some((*oracle, mask, receipts));
                }
                PreparedIoppMask::Base(prepared) => {
                    let mask = prepared
                        .attach(tree, place.part as usize)
                        .map_err(IoppStageError::Base)?;
                    terminal_mask = Some((mask, BaseMaskSource::Sent(*oracle)));
                }
            }
        } else if i + 1 == last {
            let context = plan.commitment;
            let tree_number = u32::try_from(book.trees())
                .map_err(|_| IoppStageError::Shape("too many IOPP trees"))?;
            let committed = IndexedBaseMask::commit(
                coins,
                main,
                Some((mask, 1)),
                OracleTreeShape {
                    log_n: main.log_n,
                    log_n_zk: mask.log_n,
                    main_symbols: vec![3],
                    mask_symbols: vec![3],
                    tree_number,
                    salt_bytes: context.salt_bytes,
                    stored: false,
                    run: context.run,
                    parameters: context.parameters,
                },
            )
            .map_err(IoppStageError::Base)?;
            terminal_mask = Some((
                committed,
                BaseMaskSource::Standalone {
                    leaf_class: plan.leaf_class,
                },
            ));
        }
    }
    let (mask, source) =
        terminal_mask.ok_or(IoppStageError::Shape("missing terminal IOPP stage"))?;
    let terminal_witness = commitments.switches[first_switch + last - 1].carrying_witness();
    let out = write_terminal_stage(
        plan.stages[last],
        row,
        terminal_witness,
        &mask,
        coins,
        BaseTransaction {
            session,
            book,
            ledger: openings,
            chain,
            proof,
            source,
            position_count: plan.terminal_positions,
            work: plan.terminal_work,
        },
        |number| commitments.tree(number).or_else(|| original(number)),
    )?;
    commitments.bases.push(mask);
    Ok(out)
}

enum PreparedIoppMask {
    Fold(PreparedFoldMask),
    Base(PreparedBaseMask),
}

impl PreparedIoppMask {
    fn sidecar(&self, stage: IoppStage, leaf_class: u32) -> SwitchSidecar<'_> {
        match self {
            Self::Fold(mask) => SwitchSidecar {
                notice: fold_notice(stage, leaf_class),
                parts: mask.parts(),
            },
            Self::Base(mask) => SwitchSidecar {
                notice: base_notice(stage, leaf_class),
                parts: mask.parts(),
            },
        }
    }
}

fn check_iopp_plan(
    statement: &Statement,
    plan: &IoppPlan<'_>,
    group: GroupId,
    members: &[FoldWitnessMember<'_>],
) -> Result<(), IoppStageError> {
    use flashprove_iop::code::MOST_LOG_N;
    use flashprove_iop::fold::fold_mask_columns;

    if plan.stages.len() < 2
        || plan.switches.len() + 1 != plan.stages.len()
        || plan.samples == 0
        || plan.first_claims == 0
        || plan.terminal_positions == 0
        || plan
            .switches
            .iter()
            .any(|round| round.position_count == 0 || round.expected_next_claims == 0)
    {
        return Err(IoppStageError::Shape("invalid IOPP round inventory"));
    }
    let initial = statement
        .checked_group(group)
        .map_err(IoppStageError::Shape)?;
    if initial.kept.contains(&true) || initial.members.len() != members.len() || initial.in_run {
        return Err(IoppStageError::Shape("invalid standalone IOPP input group"));
    }
    let layout = statement.layout(group);
    let first = plan.stages[0];
    if (first.code, first.mask_code, first.k, first.h)
        != (initial.code, initial.mask_code, layout.k, layout.h)
    {
        return Err(IoppStageError::Shape(
            "first IOPP stage differs from input group",
        ));
    }
    let mut previous = None;
    for (i, stage) in plan.stages.iter().enumerate() {
        let codes = statement.codes();
        let (Some(main), Some(mask)) = (
            codes.base.get(stage.code as usize),
            codes.mask.get(stage.mask_code as usize),
        ) else {
            return Err(IoppStageError::Shape("unknown IOPP stage code"));
        };
        if !main.ok()
            || !mask.ok()
            || mask.log_n > main.log_n
            || !main.ell.is_power_of_two()
            || !mask.ell.is_power_of_two()
            || stage.k > MOST_LOG_N
            || stage.h > stage.k
            || (i + 1 == plan.stages.len() && stage.k != 0)
            || (i + 1 != plan.stages.len()
                && (stage.k == 0 || mask.ell < fold_mask_columns(stage.k, stage.h)))
        {
            return Err(IoppStageError::Shape("invalid IOPP stage geometry"));
        }
        if let Some((prev_main, prev_mask, tail)) = previous {
            let room = u128::from(mask.ell) << stage.h;
            if u128::from(main.ell) << stage.k != prev_main
                || room < 2 * prev_mask + tail + u128::from(plan.samples)
                || u64::from(plan.samples) > mask.ell
            {
                return Err(IoppStageError::Shape("invalid IOPP code switch room"));
            }
        }
        previous = Some((
            u128::from(main.ell),
            u128::from(mask.ell),
            u128::from(main.r) + 2 * u128::from(mask.r),
        ));
    }
    Ok(())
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

    #[test]
    fn standalone_driver_runs_bat_fold_switch_and_base() {
        check_driver(false);
    }

    #[test]
    fn driver_carries_following_fold_and_base_masks_in_cs() {
        check_driver(true);
    }

    fn check_driver(masks_ride: bool) {
        use crate::oracle::{commit_oracle, OraclePart, RowBatch, RowField};
        use flashprove_field::Fp;

        let old_mask = Code {
            log_n: 6,
            ell: 4,
            r: 4,
        };
        let old = Code { ell: 8, ..old_mask };
        let middle = Code {
            log_n: 8,
            ..old_mask
        };
        let next_mask = Code {
            log_n: 6,
            ell: 32,
            r: 4,
        };
        let mut session = PscSession::new(Statement::new(Codes {
            base: vec![old, middle],
            mask: vec![old_mask, next_mask, Code { ell: 128, ..middle }],
        }));
        let mut book = TreeBook::new(0);
        let context = SendCommitmentContext {
            parameters: [19; 32],
            run: [29; 32],
            salt_bytes: 40,
        };
        let [oracle] = session
            .enter_send(
                &mut book,
                &[OracleNotice {
                    shape: OracleShape {
                        code: Some(0),
                        main_rows: 2,
                        main_deg: 3,
                        mask_rows: 1,
                        mask_code: Some(0),
                        answers: 1,
                    },
                    leaf_class: 0,
                }],
            )
            .unwrap()
            .try_into()
            .unwrap();
        let mut sample = Row::new("initial sample", RowKind::Sample);
        sample.units.push(Unit {
            oracle,
            part: Part::Main,
            index: 0,
            coeff: Ext3::ONE,
        });
        sample.target = Ext3::ONE;
        session
            .sampled(oracle, vec![sample], vec![(Part::Mask, 3)])
            .unwrap();
        let group = session.new_group("initial", 0, 0).unwrap();
        session.join(group, oracle, false).unwrap();

        let main = [Ext3::ONE; 16];
        let main_tail = [Ext3::ZERO; 8];
        let mask = [Ext3::ZERO; 4];
        let mask_tail = [Ext3::ZERO; 4];
        let main_limbs: Vec<_> = main.iter().flat_map(|x| x.0).collect();
        let commitment = commit_oracle(
            OracleTreeShape {
                log_n: 6,
                log_n_zk: 6,
                main_symbols: vec![6],
                mask_symbols: vec![3],
                tree_number: 0,
                salt_bytes: 40,
                stored: false,
                run: context.run,
                parameters: context.parameters,
            },
            &[OraclePart {
                main: Some(RowBatch {
                    code: old,
                    field: RowField::Cubic,
                    rows: 2,
                    messages: &main_limbs,
                    tails: &[Fp::ZERO; 24],
                }),
                mask: Some(RowBatch {
                    code: old_mask,
                    field: RowField::Cubic,
                    rows: 1,
                    messages: &[Fp::ZERO; 12],
                    tails: &[Fp::ZERO; 12],
                }),
            }],
            vec![7; 64 * 40],
        )
        .unwrap();
        let members = [FoldWitnessMember {
            main: WitnessPart {
                rows: 2,
                messages: &main,
                tails: &main_tail,
            },
            mask: WitnessPart {
                rows: 1,
                messages: &mask,
                tails: &mask_tail,
            },
        }];
        let work = PositionWork {
            bits: 0,
            nonce_bytes: 1,
            max_nonce: 0,
        };
        let stages = [
            IoppStage {
                code: 0,
                mask_code: 0,
                k: 1,
                h: 0,
            },
            IoppStage {
                code: 1,
                mask_code: 1,
                k: 1,
                h: 0,
            },
            IoppStage {
                code: 1,
                mask_code: 2,
                k: 0,
                h: 0,
            },
        ];
        let switches: Vec<_> = (0..2)
            .map(|_| IoppSwitchRound {
                position_count: 1,
                work,
                expected_next_claims: 5,
            })
            .collect();
        let mut chain = Chain::new(17, [39; 32]).unwrap();
        let mut proof = Vec::new();
        let mut coins = NumberedCoins::new(&[11; 32], Default::default());
        let mut openings = OpeningLedger::default();
        let mut commitments = IoppCommitments::default();
        let out = prove_iopp(
            IoppState {
                fold: IoppFoldState {
                    session: &mut session,
                    book: &mut book,
                    coins: &mut coins,
                    chain: &mut chain,
                    proof: &mut proof,
                },
                openings: &mut openings,
                commitments: &mut commitments,
            },
            IoppPlan {
                stages: &stages,
                switches: &switches,
                first_claims: 1,
                terminal_positions: 1,
                terminal_work: work,
                samples: 1,
                masks_ride,
                leaf_class: 0,
                commitment: &context,
            },
            group,
            &members,
            |number| (number == 0).then_some(&commitment),
        )
        .unwrap();
        assert_eq!(chain.rounds(), 11);
        assert_eq!(out.positions.draws().len(), 1);
        assert!(session.statement().oracle(out.mask_oracle).spent_as_mask);
        let trees = if masks_ride { 4 } else { 6 };
        assert_eq!(book.trees(), trees);
        assert!((1..trees as u32).all(|number| commitments.tree(number).is_some()));
        if masks_ride {
            assert_eq!(book.place(out.mask_oracle).unwrap().tree, 3);
            assert_eq!(book.tree(3).parts.len(), 2);
        }
        session.statement().require_all_tested().unwrap();
        assert!(!proof.is_empty());
    }
}

#[cfg(test)]
mod parity;
