//! CPU carry tables and claim admission for code switches.

use crate::coins::{generate_field_coins, FieldCoinError};
use crate::fold_witness::{FoldWitness, FoldWitnessMember, WitnessPart};
use crate::openings::{single_rows_symbols, OpenedRows, OpeningLedger, OpeningWriteError};
use crate::oracle::{OraclePart, RowBatch, RowField};
use crate::send::{
    commit_send_with_sidecars, PositionWork, PreparedSendTable, SendCommitmentContext,
    SendCommitmentError, SendDraft, SendPadError, SendWriteError,
};
use flashprove_field::{Ext3, Fp};
use flashprove_iop::bat;
use flashprove_iop::book::{OracleNotice, TreeBook};
use flashprove_iop::code::{ceil_log2, Code};
use flashprove_iop::cs::{
    cut_index, switch_kept, switch_parts_kept, switch_rows_kept, KeptTransfer, SwitchPlaces,
    SwitchTarget,
};
use flashprove_iop::fold::SingleRows;
use flashprove_iop::psc_session::PscSession;
use flashprove_iop::relation::{GroupId, GroupLayout, GroupRow, OracleId, Part, Statement};
use flashprove_merkle::{prover::OracleCommitment, MerkleError, PositionList};
use flashprove_transcript::{Chain, TranscriptError};
use std::sync::Arc;

#[derive(Debug)]
pub enum CsError {
    Shape(&'static str),
    Coins(FieldCoinError),
    Opening(OpeningWriteError),
    PrepareSend(SendPadError),
    CommitSend(SendCommitmentError),
    WriteSend(SendWriteError),
    Transcript(TranscriptError),
    Positions(MerkleError),
    OutputSize,
}

impl std::fmt::Display for CsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shape(error) => write!(f, "CS: {error}"),
            Self::Coins(error) => error.fmt(f),
            Self::Opening(error) => error.fmt(f),
            Self::PrepareSend(error) => error.fmt(f),
            Self::CommitSend(error) => error.fmt(f),
            Self::WriteSend(error) => error.fmt(f),
            Self::Transcript(error) => error.fmt(f),
            Self::Positions(error) => error.fmt(f),
            Self::OutputSize => f.write_str("CS output inventory overflows"),
        }
    }
}

impl std::error::Error for CsError {}

/// The carrying oracle's cubic coefficients in row-major order.
#[derive(Debug, PartialEq, Eq)]
pub struct CarryDraft {
    pub main: Vec<Ext3>,
    pub mask: Vec<Ext3>,
}

struct Geometry {
    old_main: Code,
    old_mask: Code,
    main_width: usize,
    mask_width: usize,
    main_room: u64,
    rest: SwitchPlaces,
    rest_len: u64,
}

fn geometry(
    st: &Statement,
    input: &SingleRows,
    target: &SwitchTarget,
) -> Result<Geometry, CsError> {
    let invalid = || CsError::Shape("invalid carry shape");
    let codes = st.codes();
    let old_main = *codes.base.get(input.code as usize).ok_or_else(invalid)?;
    let old_mask = *codes
        .mask
        .get(input.mask_code as usize)
        .ok_or_else(invalid)?;
    let main = *target
        .shape
        .code
        .and_then(|id| codes.base.get(id as usize))
        .ok_or_else(invalid)?;
    let mask = match target.shape.mask_code {
        Some(id) => Some(*codes.mask.get(id as usize).ok_or_else(invalid)?),
        None => None,
    };
    let main_rows = 1_u64.checked_shl(target.main.bits).ok_or_else(invalid)?;
    let rest_rows = 1_u64.checked_shl(target.rest.bits).ok_or_else(invalid)?;
    let main_room = main.ell.checked_mul(main_rows).ok_or_else(invalid)?;
    if input.masks != 2
        || input.d.len() != 2
        || input.d.iter().any(|row| row.len() as u64 > old_mask.ell)
        || !old_main.ell.is_power_of_two()
        || !old_main.ok()
        || !old_mask.ok()
        || !main.ok()
        || !main.ell.is_power_of_two()
        || target.shape.main_deg != 3
        || target.shape.answers == 0
        || target.main.part != Part::Main
        || target.main.first_row != 0
        || old_main.ell < main_rows
        || old_main.ell > main_room
        || target.main.bits >= 63
        || target.rest.bits >= 63
    {
        return Err(invalid());
    }
    match target.rest.part {
        Part::Main
            if mask.is_none()
                && target.shape.mask_rows == 0
                && target.rest.first_row == main_rows
                && main_rows % rest_rows == 0
                && main_rows.checked_add(rest_rows) == Some(target.shape.main_rows) => {}
        Part::Mask
            if mask.is_some_and(|code| {
                code.ok() && code.ell.is_power_of_two() && code.ell.checked_mul(rest_rows).is_some()
            }) && target.rest.first_row == 0
                && main_rows == target.shape.main_rows
                && rest_rows == target.shape.mask_rows => {}
        _ => return Err(invalid()),
    }
    if ceil_log2(target.shape.main_rows) + main.log_ell() >= 64
        || mask.is_some_and(|code| ceil_log2(target.shape.mask_rows) + code.log_ell() >= 64)
    {
        return Err(invalid());
    }
    let main_width = usize::try_from(main.ell).map_err(|_| invalid())?;
    let mask_width = usize::try_from(mask.map_or(0, |code| code.ell)).map_err(|_| invalid())?;
    let parts = switch_parts_kept(st, input).map_err(CsError::Shape)?;
    let rest = SwitchPlaces::new(codes, target).map_err(CsError::Shape)?;
    if parts.length > rest.len() {
        return Err(CsError::Shape("rest does not fit its cut"));
    }
    Ok(Geometry {
        old_main,
        old_mask,
        main_width,
        mask_width,
        main_room,
        rest,
        rest_len: parts.length,
    })
}

/// Place the FOLD witness in the target's two cuts. Uniform mode draws
/// private coins for unused non-pad entries. The SEND pads stay zero.
pub fn carry_draft(
    st: &Statement,
    input: &SingleRows,
    witness: &FoldWitness,
    target: &SwitchTarget,
    uniform_room: bool,
) -> Result<CarryDraft, CsError> {
    prepare_carry(st, input, witness, target, &[], uniform_room).map(|tables| tables.carrying)
}

/// The old kept main table and its encoded random tail, both row-major.
/// Base-field tables use the first limb of each extension-field value.
#[derive(Clone, Copy)]
pub struct KeptWitness<'a> {
    pub old: OracleId,
    pub main: &'a [Ext3],
    pub tail: &'a [Ext3],
}

#[derive(Debug, PartialEq, Eq)]
pub struct KeptDraft {
    pub old: OracleId,
    pub shape: flashprove_iop::shapes::OracleShape,
    pub main: Vec<Ext3>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SwitchDrafts {
    pub carrying: CarryDraft,
    pub kept: Vec<KeptDraft>,
}

/// Prepare the carrying table and re-send the kept main tables in old
/// member order. Old pads and tails migrate to the rest cut. Kept drafts
/// have zero pads ready for fresh SEND randomness.
pub fn prepare_carry(
    st: &Statement,
    input: &SingleRows,
    witness: &FoldWitness,
    target: &SwitchTarget,
    kept: &[KeptWitness<'_>],
    uniform_room: bool,
) -> Result<SwitchDrafts, CsError> {
    let g = geometry(st, input, target)?;
    if kept.iter().map(|entry| entry.old).ne(switch_kept(input)) {
        return Err(CsError::Shape(
            "kept witness order differs from the old group",
        ));
    }
    if witness.main.len() as u64 != g.old_main.ell
        || witness.main_tail.len() as u64 != g.old_main.r
        || witness
            .mask
            .iter()
            .any(|values| values.len() as u64 != g.old_mask.ell)
        || witness
            .mask_tail
            .iter()
            .any(|values| values.len() as u64 != g.old_mask.r)
    {
        return Err(CsError::Shape(
            "FOLD witness width differs from the old codes",
        ));
    }
    let mut drafts = Vec::with_capacity(kept.len());
    let mut old_pads = Vec::new();
    let main_width = g.old_main.ell as usize;
    for entry in kept {
        let old = st.checked_oracle(entry.old).map_err(CsError::Shape)?.shape;
        let rows = usize::try_from(old.main_rows)
            .map_err(|_| CsError::Shape("kept row count overflows"))?;
        let target_code = target.shape.code.expect("validated target code");
        let target_width = st.codes().base[target_code as usize].ell;
        if target_width != g.old_main.ell
            || !matches!(old.main_deg, 1 | 3)
            || rows.checked_mul(main_width) != Some(entry.main.len())
            || rows.checked_mul(g.old_main.r as usize) != Some(entry.tail.len())
            || (old.main_deg == 1
                && entry.main.iter().chain(entry.tail).any(|value| {
                    value.0[1] != flashprove_field::Fp::ZERO
                        || value.0[2] != flashprove_field::Fp::ZERO
                }))
        {
            return Err(CsError::Shape("invalid kept witness table"));
        }
        let pads = flashprove_iop::send::pad(st.codes(), &old).map_err(CsError::Shape)?;
        let bits = ceil_log2(old.main_rows);
        let mut main = entry.main.to_vec();
        for pad in pads {
            let row = pad.index & ((1_u64 << bits) - 1);
            let column = pad.index >> bits;
            let at = row as usize * main_width + column as usize;
            old_pads.push(std::mem::replace(&mut main[at], Ext3::ZERO));
        }
        drafts.push(KeptDraft {
            old: entry.old,
            shape: flashprove_iop::shapes::OracleShape {
                code: Some(target_code),
                ..old
            },
            main,
        });
    }
    let rest = witness
        .mask
        .iter()
        .flatten()
        .chain(&witness.main_tail)
        .chain(kept.iter().flat_map(|entry| entry.tail))
        .chain(witness.mask_tail.iter().flatten())
        .chain(&old_pads);
    let rest_count =
        usize::try_from(g.rest_len).map_err(|_| CsError::Shape("rest length overflows"))?;
    let rest_room =
        usize::try_from(g.rest.len()).map_err(|_| CsError::Shape("rest room overflows"))?;
    let main_room =
        usize::try_from(g.main_room).map_err(|_| CsError::Shape("main room overflows"))?;
    let unused = (rest_room - rest_count)
        .checked_add(main_room - witness.main.len())
        .ok_or(CsError::Shape("unused room overflows"))?;
    let coins = if uniform_room {
        let count = unused
            .checked_mul(3)
            .ok_or(CsError::Shape("coin inventory overflows"))?;
        generate_field_coins(count).map_err(CsError::Coins)?
    } else {
        Vec::new()
    };
    let mut random = coins.chunks_exact(3).map(|c| Ext3([c[0], c[1], c[2]]));
    let mut main = zeroed(target.shape.main_rows, g.main_width)?;
    let mut mask = zeroed(target.shape.mask_rows, g.mask_width)?;
    let main_bits = ceil_log2(target.shape.main_rows);
    let (table, bits, width) = if target.rest.part == Part::Mask {
        (&mut mask, ceil_log2(target.shape.mask_rows), g.mask_width)
    } else {
        (&mut main, main_bits, g.main_width)
    };
    for (i, value) in rest
        .copied()
        .chain(random.by_ref().take(rest_room - rest_count))
        .enumerate()
    {
        set(table, bits, width, g.rest.at(i as u64), value);
    }
    for (i, value) in witness.main.iter().copied().chain(random).enumerate() {
        set(
            &mut main,
            main_bits,
            g.main_width,
            cut_index(&target.main, main_bits, i as u64),
            value,
        );
    }
    Ok(SwitchDrafts {
        carrying: CarryDraft { main, mask },
        kept: drafts,
    })
}

fn zeroed(rows: u64, width: usize) -> Result<Vec<Ext3>, CsError> {
    let count = usize::try_from(rows)
        .ok()
        .and_then(|n| n.checked_mul(width))
        .ok_or(CsError::Shape("carry table size overflows"))?;
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| CsError::Shape("carry table allocation failed"))?;
    values.resize(count, Ext3::ZERO);
    Ok(values)
}

fn set(table: &mut [Ext3], bits: u32, width: usize, j: u64, value: Ext3) {
    let row = j & ((1_u64 << bits) - 1);
    let column = j >> bits;
    table[row as usize * width + column as usize] = value;
}

/// Join the sampled carrying oracle and add the old and generator claims
/// transactionally. The new mask table stores the rest, so this helper
/// does not allocate any of its cells as fresh masks.
pub fn admit_carry(
    st: &mut Statement,
    input: &SingleRows,
    target: &SwitchTarget,
    to: GroupId,
    carrying: OracleId,
    positions: &PositionList,
    opened: &OpenedRows,
) -> Result<(), CsError> {
    admit_carry_kept(st, input, target, to, carrying, &[], positions, opened)
}

/// Admit the carrying oracle and its kept replacements, transferring the
/// old sample claims before the position-generator claims.
#[allow(clippy::too_many_arguments)]
pub fn admit_carry_kept(
    st: &mut Statement,
    input: &SingleRows,
    target: &SwitchTarget,
    to: GroupId,
    carrying: OracleId,
    transfers: &[KeptTransfer],
    positions: &PositionList,
    opened: &OpenedRows,
) -> Result<(), CsError> {
    let g = geometry(st, input, target)?;
    if positions.log_n() != g.old_main.log_n
        || positions.all() != opened.positions()
        || input.layout.members.contains(&carrying)
        || input.fresh == carrying
    {
        return Err(CsError::Shape(
            "positions or carrying identity differ from the switch",
        ));
    }
    let y = single_rows_symbols(input, opened).map_err(CsError::Opening)?;
    let per_position = 1 + input.kept_rows as usize + input.masks as usize;
    let values: Vec<_> = positions
        .draws()
        .iter()
        .map(|x| {
            let i = positions
                .all()
                .binary_search(x)
                .expect("draw belongs to its position list");
            y[i * per_position..(i + 1) * per_position].to_vec()
        })
        .collect();
    let mut candidate = st.clone();
    candidate
        .join(to, carrying, false)
        .map_err(CsError::Shape)?;
    for transfer in transfers {
        candidate
            .join(to, transfer.new, transfer.kept_again)
            .map_err(CsError::Shape)?;
    }
    for row in switch_rows_kept(
        &candidate,
        input,
        target,
        carrying,
        transfers,
        positions.draws(),
        &values,
    )
    .map_err(CsError::Shape)?
    {
        candidate.add_row(to, row).map_err(CsError::Shape)?;
    }
    *st = candidate;
    Ok(())
}

/// Mutable resources committed together by one code switch.
pub struct SwitchState<'a> {
    pub chain: &'a mut Chain,
    pub session: &'a mut PscSession,
    pub book: &'a mut TreeBook,
    pub openings: &'a mut OpeningLedger,
    pub proof: &'a mut Vec<u8>,
}

/// Caller-supplied public round plan and commitment domain.
pub struct SwitchPlan<'a> {
    pub target: &'a SwitchTarget,
    pub destination: GroupId,
    pub leaf_class: u32,
    pub position_count: usize,
    pub work: PositionWork,
    /// True for CS, false for CS-sigma (LOC).
    pub batching: bool,
    pub commitment_context: &'a SendCommitmentContext,
}

pub struct CommittedSwitch {
    pub carrying: OracleId,
    pub commitment: Arc<OracleCommitment>,
    pub kept: Vec<KeptTransfer>,
    additional_commitments: Vec<Arc<OracleCommitment>>,
    pub sidecars: Vec<OracleId>,
    witnesses: Vec<[OwnedWitnessPart; 2]>,
    pub answers: Vec<Ext3>,
    pub positions: PositionList,
    pub batching: Option<Ext3>,
    destination: GroupId,
}

impl CommittedSwitch {
    /// All new commitments in SEND root order, including shared trees once.
    pub fn commitments(&self) -> impl Iterator<Item = &OracleCommitment> {
        std::iter::once(&*self.commitment)
            .chain(self.additional_commitments.iter().map(Arc::as_ref))
    }

    pub fn share_tree(&self, number: u32) -> Option<Arc<OracleCommitment>> {
        std::iter::once(&self.commitment)
            .chain(&self.additional_commitments)
            .find(|tree| tree.shape().tree_number == number)
            .cloned()
    }

    pub fn carrying_witness(&self) -> FoldWitnessMember<'_> {
        let [main, mask] = &self.witnesses[0];
        FoldWitnessMember {
            main: main.borrow(),
            mask: mask.borrow(),
        }
    }

    pub fn kept_witness(&self, index: usize) -> Option<FoldWitnessMember<'_>> {
        let [main, mask] = self.witnesses.get(index.checked_add(1)?)?;
        Some(FoldWitnessMember {
            main: main.borrow(),
            mask: mask.borrow(),
        })
    }

    /// Begin the destination proximity test and batch its ordered claims with
    /// the challenge drawn during CS. A row-count mismatch leaves it open.
    pub fn batch(
        &self,
        session: &mut PscSession,
        expected_rows: usize,
    ) -> Result<(GroupLayout, GroupRow), CsError> {
        let challenge = self
            .batching
            .ok_or(CsError::Shape("LOC has no batching challenge"))?;
        session.edit_statement(|statement| {
            let input = statement
                .begin_run(self.destination)
                .map_err(CsError::Shape)?;
            if !input.layout.members.contains(&self.carrying)
                || self.kept.iter().any(|transfer| {
                    input
                        .layout
                        .members
                        .iter()
                        .zip(&input.layout.kept)
                        .all(|(&member, &kept)| {
                            member != transfer.new || kept != transfer.kept_again
                        })
                })
                || input.rows.len() != expected_rows
            {
                return Err(CsError::Shape(
                    "CS batching inventory differs from the switch plan",
                ));
            }
            let layout = input.layout.clone();
            let row = bat::combine(statement, self.destination, input, challenge);
            Ok((layout, row))
        })
    }
}

/// Run the compound SEND and CS or LOC positions round, append the old
/// file-only openings, then admit the carry. All caller state is unchanged
/// on error. Old commitments are looked up by their live tree numbers.
pub fn switch_no_kept<'a>(
    state: SwitchState<'_>,
    plan: SwitchPlan<'_>,
    input: &SingleRows,
    witness: &FoldWitness,
    old_commitment: impl Fn(u32) -> Option<&'a OracleCommitment>,
) -> Result<CommittedSwitch, CsError> {
    switch_with_kept(state, plan, input, witness, &[], old_commitment)
}

/// One retained table to send again in the compound SEND batch.
pub struct KeptResend<'a> {
    pub witness: KeptWitness<'a>,
    pub leaf_class: u32,
    pub kept_again: bool,
}

/// Write carrying and retained SEND commitments in old member order, open
/// the old oracles after the positions draw, and transfer their claims.
pub fn switch_with_kept<'a>(
    state: SwitchState<'_>,
    plan: SwitchPlan<'_>,
    input: &SingleRows,
    witness: &FoldWitness,
    kept: &[KeptResend<'_>],
    old_commitment: impl Fn(u32) -> Option<&'a OracleCommitment>,
) -> Result<CommittedSwitch, CsError> {
    switch_with_sidecars(state, plan, input, witness, kept, &[], old_commitment)
}

/// A pre-drawn unsampled oracle in the companion SEND message.
pub struct SwitchSidecar<'a> {
    pub notice: OracleNotice,
    pub parts: OraclePart<'a>,
}

/// Send attached masks in the same compound SEND as the carrying and kept oracles.
pub fn switch_with_sidecars<'a>(
    state: SwitchState<'_>,
    plan: SwitchPlan<'_>,
    input: &SingleRows,
    witness: &FoldWitness,
    kept: &[KeptResend<'_>],
    sidecars: &[SwitchSidecar<'_>],
    old_commitment: impl Fn(u32) -> Option<&'a OracleCommitment>,
) -> Result<CommittedSwitch, CsError> {
    let SwitchState {
        chain,
        session,
        book,
        openings,
        proof,
    } = state;
    if plan.position_count == 0 {
        return Err(CsError::Shape("positions round requires a nonempty draw"));
    }
    let st = session.statement();
    let old_width = st
        .codes()
        .base
        .get(input.code as usize)
        .ok_or(CsError::Shape("missing old base code"))?
        .log_n as u8;
    let shape = plan.target.shape;
    let witnesses: Vec<_> = kept.iter().map(|resend| resend.witness).collect();
    let drafts = prepare_carry(st, input, witness, plan.target, &witnesses, plan.batching)?;
    let mut main: Vec<_> = drafts.carrying.main.into_iter().flat_map(|x| x.0).collect();
    let mut mask: Vec<_> = drafts.carrying.mask.into_iter().flat_map(|x| x.0).collect();
    let mut kept_messages: Vec<Vec<_>> = drafts
        .kept
        .iter()
        .map(|draft| {
            let degree = draft.shape.main_deg as usize;
            draft
                .main
                .iter()
                .flat_map(|value| value.0[..degree].iter().copied())
                .collect()
        })
        .collect();
    let kept_prepared = kept_messages
        .iter_mut()
        .zip(&drafts.kept)
        .map(|(messages, draft)| {
            let field = if draft.shape.main_deg == 1 {
                RowField::Base
            } else {
                RowField::Cubic
            };
            let code = st.codes().base[draft.shape.code.expect("validated kept code") as usize];
            PreparedSendTable::prepare(
                code,
                field,
                draft.shape.main_rows as usize,
                draft.shape.answers,
                messages,
            )
            .map_err(CsError::PrepareSend)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let main_code = st.codes().base[shape.code.expect("validated code") as usize];
    let mask_code = shape.mask_code.map(|id| st.codes().mask[id as usize]);
    let main = PreparedSendTable::prepare(
        main_code,
        RowField::Cubic,
        shape.main_rows as usize,
        if mask_code.is_none() {
            shape.answers
        } else {
            0
        },
        &mut main,
    )
    .map_err(CsError::PrepareSend)?;
    let mask = mask_code
        .map(|code| {
            PreparedSendTable::prepare(
                code,
                RowField::Cubic,
                shape.mask_rows as usize,
                shape.answers,
                &mut mask,
            )
        })
        .transpose()
        .map_err(CsError::PrepareSend)?;
    let mut send_drafts = vec![SendDraft {
        notice: OracleNotice {
            shape,
            leaf_class: plan.leaf_class,
        },
        main: Some(&main),
        mask: mask.as_ref(),
    }];
    for ((draft, prepared), plan) in drafts.kept.iter().zip(&kept_prepared).zip(kept) {
        send_drafts.push(SendDraft {
            notice: OracleNotice {
                shape: draft.shape,
                leaf_class: plan.leaf_class,
            },
            main: Some(prepared),
            mask: None,
        });
    }
    let prepared_sidecars: Vec<_> = sidecars
        .iter()
        .map(|sidecar| {
            [
                sidecar
                    .parts
                    .main
                    .as_ref()
                    .map(PreparedSendTable::unsampled),
                sidecar
                    .parts
                    .mask
                    .as_ref()
                    .map(PreparedSendTable::unsampled),
            ]
        })
        .collect();
    let sidecar_tails: Vec<_> = sidecars
        .iter()
        .map(|sidecar| {
            [
                sidecar
                    .parts
                    .main
                    .as_ref()
                    .map_or(&[][..], |batch| batch.tails),
                sidecar
                    .parts
                    .mask
                    .as_ref()
                    .map_or(&[][..], |batch| batch.tails),
            ]
        })
        .collect();
    for (sidecar, [main, mask]) in sidecars.iter().zip(&prepared_sidecars) {
        send_drafts.push(SendDraft {
            notice: sidecar.notice,
            main: main.as_ref(),
            mask: mask.as_ref(),
        });
    }
    let first_tree = book.trees();
    let mut next_chain = chain.clone();
    let mut next_book = book.clone();
    let mut output = Vec::new();
    let old_oracles: Vec<_> = input
        .layout
        .members
        .iter()
        .copied()
        .chain(std::iter::once(input.fresh))
        .collect();

    let switched = session.edit_statement(|st| {
        let mut send_session = PscSession::new(st.clone());
        let committed = commit_send_with_sidecars(
            &mut send_session,
            &mut next_book,
            &send_drafts,
            &sidecar_tails,
            plan.commitment_context,
        )
        .map_err(CsError::CommitSend)?;
        let mut ids: Vec<_> = (first_tree..next_book.trees())
            .flat_map(|tree| next_book.tree(tree as u32).parts.iter().copied())
            .collect();
        ids.sort_unstable();
        if ids.len() != send_drafts.len() || ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(CsError::Shape(
                "SEND identities differ from the switch draft inventory",
            ));
        }
        let carrying = ids[0];
        let carrying_tree = next_book.place(carrying).expect("registered oracle").tree;
        if committed
            .trees()
            .first()
            .map(|tree| tree.shape().tree_number)
            != Some(carrying_tree)
        {
            return Err(CsError::Shape(
                "carrying tree is not the first new SEND root",
            ));
        }
        let transfers: Vec<_> = kept
            .iter()
            .zip(&ids[1..])
            .map(|(resend, &new)| KeptTransfer {
                old: resend.witness.old,
                new,
                kept_again: resend.kept_again,
            })
            .collect();
        let (answers, mut draw) = committed
            .write_positions_round(&mut next_chain, &mut send_session, &mut output, plan.work)
            .map_err(CsError::WriteSend)?;
        let mut drawn = Vec::new();
        drawn
            .try_reserve_exact(plan.position_count)
            .map_err(|_| CsError::OutputSize)?;
        for _ in 0..plan.position_count {
            drawn.push(draw.position(old_width).map_err(CsError::Transcript)?);
        }
        let positions =
            PositionList::from_draws(drawn, u32::from(old_width)).map_err(CsError::Positions)?;
        let batching = plan
            .batching
            .then(|| draw.extension())
            .transpose()
            .map_err(CsError::Transcript)?;

        let mut next_st = send_session.statement().clone();
        let prepared = openings
            .prepare_append(
                &next_st,
                &next_book,
                &old_oracles,
                &positions,
                &old_commitment,
            )
            .map_err(CsError::Opening)?;
        let opened = openings
            .route(
                &next_st,
                &next_book,
                &old_oracles,
                &positions,
                &old_commitment,
                prepared.bytes(),
            )
            .map_err(CsError::Opening)?;
        admit_carry_kept(
            &mut next_st,
            input,
            plan.target,
            plan.destination,
            carrying,
            &transfers,
            &positions,
            &opened,
        )?;
        let total = output
            .len()
            .checked_add(prepared.bytes().len())
            .ok_or(CsError::OutputSize)?;
        proof.try_reserve(total).map_err(|_| CsError::OutputSize)?;
        let witnesses = (0..1 + kept.len())
            .map(|i| committed.retained_rows(i).map(OwnedWitnessPart::from_batch))
            .collect();
        let sidecars = ids[1 + kept.len()..].to_vec();
        let mut commitments = committed.into_trees().into_iter().map(Arc::new);
        let commitment = commitments.next().expect("validated first SEND tree");
        let additional_commitments = commitments.collect();

        prepared
            .commit(openings, &mut output)
            .map_err(CsError::Opening)?;
        *st = next_st;
        Ok(CommittedSwitch {
            carrying,
            commitment,
            kept: transfers,
            additional_commitments,
            sidecars,
            witnesses,
            answers,
            positions,
            batching,
            destination: plan.destination,
        })
    })?;
    proof.extend_from_slice(&output);
    *chain = next_chain;
    *book = next_book;
    Ok(switched)
}

#[derive(Default)]
struct OwnedWitnessPart {
    rows: usize,
    messages: Vec<Ext3>,
    tails: Vec<Ext3>,
}

impl OwnedWitnessPart {
    fn from_batch(batch: Option<RowBatch<'_>>) -> Self {
        let Some(batch) = batch else {
            return Self::default();
        };
        let degree = batch.field.degree();
        let reorder = |words: &[Fp], width: usize| -> Vec<Ext3> {
            (0..width)
                .flat_map(|column| {
                    (0..batch.rows).map(move |row| {
                        let first = (row * width + column) * degree;
                        match batch.field {
                            RowField::Base => Ext3([words[first], Fp::ZERO, Fp::ZERO]),
                            RowField::Cubic => {
                                Ext3(words[first..first + 3].try_into().expect("cubic entry"))
                            }
                        }
                    })
                })
                .collect()
        };
        Self {
            rows: batch.rows,
            messages: reorder(batch.messages, batch.code.ell as usize),
            tails: reorder(batch.tails, batch.code.r as usize),
        }
    }

    fn borrow(&self) -> WitnessPart<'_> {
        WitnessPart {
            rows: self.rows,
            messages: &self.messages,
            tails: &self.tails,
        }
    }
}
