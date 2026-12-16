//! CPU preparation of private SEND sample pads before oracle commitment.

use crate::coins::{
    generate_field_coins, generate_leaf_salts, generate_row_tails, row_coin_count, FieldCoinError,
    LeafSaltError,
};
use crate::oracle::{commit_oracle, AssemblyError, OraclePart, RowBatch, RowField};
use flashprove_field::Ext3;
use flashprove_field::Fp;
use flashprove_iop::code::Code;
use flashprove_iop::{
    book::{OracleNotice, TreeBook},
    psc_session::PscSession,
    relation::{OracleId, Part, Statement},
    send::{self, SampleSeed},
    shapes::OracleShape,
};
use flashprove_merkle::{prover::OracleCommitment, OracleTreeShape};
use flashprove_transcript::{Chain, Draw, RoundKind, TranscriptError};
use std::{borrow::Cow, cell::Cell, collections::BTreeSet, fmt};

#[derive(Debug)]
pub enum SendPadError {
    Coins(FieldCoinError),
    TableLength,
    Occupied,
}

impl fmt::Display for SendPadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Coins(error) => write!(f, "{error}"),
            Self::TableLength => write!(f, "SEND table length differs from its code and row shape"),
            Self::Occupied => write!(f, "a reserved SEND pad is occupied"),
        }
    }
}

impl std::error::Error for SendPadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Coins(error) => Some(error),
            _ => None,
        }
    }
}

/// Fill reserved sample pads in a CPU table before committing it. Supply the
/// mask table if the oracle has masks, or the main table otherwise. The caller
/// supplies the table in row, coefficient, component order and leaves pads empty.
/// All checks and entropy draws finish before the table is modified.
pub fn fill_send_sample_pads(
    code: Code,
    field: RowField,
    rows: usize,
    answers: u32,
    messages: &mut [Fp],
) -> Result<(), SendPadError> {
    fill_send_sample_pads_from(code, field, rows, answers, messages, generate_field_coins)
}

fn fill_send_sample_pads_from(
    code: Code,
    field: RowField,
    rows: usize,
    answers: u32,
    messages: &mut [Fp],
    draw: impl FnOnce(usize) -> Result<Vec<Fp>, FieldCoinError>,
) -> Result<(), SendPadError> {
    let count = row_coin_count(code, rows, code.ell, field).map_err(SendPadError::Coins)?;
    let pad_count = (answers as usize)
        .checked_mul(RowField::Cubic.degree())
        .ok_or(SendPadError::Coins(FieldCoinError::SizeOverflow))?;
    if messages.len() != count || pad_count > count / rows {
        return Err(SendPadError::TableLength);
    }
    if pad_count == 0 {
        return Ok(());
    }
    // Upstream's logical indices put the row in the low bits. In CPU storage,
    // these entries form a contiguous suffix of the last real row.
    let pads = &mut messages[count - pad_count..];
    if pads.iter().any(|&word| word != Fp::ZERO) {
        return Err(SendPadError::Occupied);
    }
    pads.copy_from_slice(&draw(pad_count).map_err(SendPadError::Coins)?);
    Ok(())
}

/// Errors from drawing and checking an indexed SEND mask table.
#[derive(Debug, PartialEq, Eq)]
pub enum IndexedSendMaskError {
    Shape,
    Allocation,
    Coins(crate::coins::NumberedCoinError),
    MaskChanged,
    TailChanged,
    PadChanged,
}

impl fmt::Display for IndexedSendMaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shape => f.write_str("invalid indexed SEND mask geometry"),
            Self::Allocation => f.write_str("could not allocate indexed SEND mask"),
            Self::Coins(error) => write!(f, "indexed SEND coin error: {error:?}"),
            Self::MaskChanged => f.write_str("held SEND mask differs from its draw"),
            Self::TailChanged => f.write_str("held SEND mask tail differs from its draw"),
            Self::PadChanged => f.write_str("held SEND sample pad differs from its draw"),
        }
    }
}

impl std::error::Error for IndexedSendMaskError {}

/// Private coefficient storage and draw receipts for one cubic SEND mask.
///
/// Run readback on the held tables after encoding or transfer and before
/// emitting any SEND answers. Readback checks the data supplied here, so the
/// caller must supply the same held table that will be used to answer.
pub struct IndexedSendMask {
    code: Code,
    rows: usize,
    answers: u32,
    messages: Vec<Fp>,
    tails: Vec<Fp>,
    mask_draw: u32,
    tail_draw: u32,
    pad_draws: Vec<u32>,
    committed: Cell<bool>,
}

impl IndexedSendMask {
    /// Draw the full mask, fresh sample pads, and mask encoding tail.
    pub fn draw_single(
        coins: &mut crate::coins::NumberedCoins,
        codes: &flashprove_iop::code::Codes,
        shape: OracleShape,
    ) -> Result<Self, IndexedSendMaskError> {
        let mut masks = Self::draw_masks(coins, codes, &[shape])?;
        Ok(masks.pop().expect("one requested mask"))
    }

    /// Prepare the private storage of a mask-only SEND batch in draft order.
    ///
    /// Draw every full mask first, then each oracle's sample pads, then every
    /// mask tail. Leaf salts and commitment registration are separate.
    pub fn draw_batch(
        coins: &mut crate::coins::NumberedCoins,
        codes: &flashprove_iop::code::Codes,
        shapes: &[OracleShape],
    ) -> Result<Vec<Self>, IndexedSendMaskError> {
        if shapes.is_empty() || shapes.iter().any(|shape| shape.main_rows != 0) {
            return Err(IndexedSendMaskError::Shape);
        }
        Self::draw_masks(coins, codes, shapes)
    }

    fn draw_masks(
        coins: &mut crate::coins::NumberedCoins,
        codes: &flashprove_iop::code::Codes,
        shapes: &[OracleShape],
    ) -> Result<Vec<Self>, IndexedSendMaskError> {
        use IndexedSendMaskError::{Allocation, Coins};

        let mut masks = Vec::new();
        let mut pad_locations = Vec::new();
        masks
            .try_reserve_exact(shapes.len())
            .map_err(|_| Allocation)?;
        pad_locations
            .try_reserve_exact(shapes.len())
            .map_err(|_| Allocation)?;

        // Check every shape and reserve table storage before drawing any coins.
        for &shape in shapes {
            let (code, rows, pad_offsets) = indexed_mask_locations(codes, shape)?;
            let mut pad_draws = Vec::new();
            pad_draws
                .try_reserve_exact(pad_offsets.len())
                .map_err(|_| Allocation)?;
            masks.push(Self {
                code,
                rows,
                answers: shape.answers,
                messages: indexed_mask_buffer(code, rows, code.ell)?,
                tails: indexed_mask_buffer(code, rows, code.r)?,
                mask_draw: u32::MAX,
                tail_draw: u32::MAX,
                pad_draws,
                committed: Cell::new(false),
            });
            pad_locations.push(pad_offsets);
        }
        for mask in &mut masks {
            mask.mask_draw = coins.draw_fields(&mut mask.messages).map_err(Coins)?;
        }
        for (mask, offsets) in masks.iter_mut().zip(pad_locations) {
            for offset in offsets {
                // Replace the reserved entries with separately drawn pads.
                let pad = &mut mask.messages[offset..offset + RowField::Cubic.degree()];
                mask.pad_draws.push(coins.draw_fields(pad).map_err(Coins)?);
            }
        }
        for mask in &mut masks {
            mask.tail_draw = coins.draw_fields(&mut mask.tails).map_err(Coins)?;
        }
        Ok(masks)
    }

    pub fn row_batch(&self) -> RowBatch<'_> {
        RowBatch {
            code: self.code,
            field: RowField::Cubic,
            rows: self.rows,
            messages: &self.messages,
            tails: &self.tails,
        }
    }

    /// Bind separately held CPU coefficient storage to this draw receipt.
    pub fn prepare_held<'a>(
        &'a self,
        held: RowBatch<'a>,
    ) -> Result<IndexedSendDraft<'a>, IndexedSendMaskError> {
        if (held.code, held.rows, held.field) != (self.code, self.rows, RowField::Cubic)
            || held.messages.len() != self.messages.len()
            || held.tails.len() != self.tails.len()
        {
            return Err(IndexedSendMaskError::Shape);
        }
        Ok(IndexedSendDraft {
            receipt: self,
            table: PreparedSendTable {
                code: held.code,
                field: held.field,
                rows: held.rows,
                answers: self.answers,
                messages: held.messages,
                sampled: Cell::new(false),
            },
            tails: held.tails,
        })
    }

    pub fn check_readback(
        &self,
        coins: &crate::coins::NumberedCoins,
        codes: &flashprove_iop::code::Codes,
        registered: OracleShape,
        held: RowBatch<'_>,
    ) -> Result<(), IndexedSendMaskError> {
        use IndexedSendMaskError::{Coins, MaskChanged, PadChanged, Shape, TailChanged};

        let (code, rows, pad_offsets) = indexed_mask_locations(codes, registered)?;
        let degree = RowField::Cubic.degree();
        if (code, rows, registered.answers) != (self.code, self.rows, self.answers)
            || (held.code, held.rows, held.field) != (code, rows, RowField::Cubic)
            || held.messages.len() != self.messages.len()
            || held.tails.len() != self.tails.len()
            || pad_offsets.len() != self.pad_draws.len()
        {
            return Err(Shape);
        }
        let excluded: Vec<_> = pad_offsets
            .iter()
            .flat_map(|&offset| offset..offset + degree)
            .collect();
        if coins
            .count_mismatches(self.mask_draw, held.messages, &excluded)
            .map_err(Coins)?
            != 0
        {
            return Err(MaskChanged);
        }
        if coins
            .count_mismatches(self.tail_draw, held.tails, &[])
            .map_err(Coins)?
            != 0
        {
            return Err(TailChanged);
        }
        for (offset, &draw) in pad_offsets.into_iter().zip(&self.pad_draws) {
            let pad = &held.messages[offset..offset + degree];
            if pad != &self.messages[offset..offset + degree]
                || coins.count_mismatches(draw, pad, &[]).map_err(Coins)? != 0
            {
                return Err(PadChanged);
            }
        }
        Ok(())
    }
}

fn indexed_mask_buffer(
    code: Code,
    rows: usize,
    width: u64,
) -> Result<Vec<Fp>, IndexedSendMaskError> {
    let count = row_coin_count(code, rows, width, RowField::Cubic)
        .map_err(|_| IndexedSendMaskError::Shape)?;
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| IndexedSendMaskError::Allocation)?;
    values.resize(count, Fp::ZERO);
    Ok(values)
}

fn indexed_mask_locations(
    codes: &flashprove_iop::code::Codes,
    shape: OracleShape,
) -> Result<(Code, usize, Vec<usize>), IndexedSendMaskError> {
    use IndexedSendMaskError::Shape;

    let code = *shape
        .mask_code
        .and_then(|id| codes.mask.get(id as usize))
        .ok_or(Shape)?;
    let rows = usize::try_from(shape.mask_rows).map_err(|_| Shape)?;
    row_coin_count(code, rows, code.ell, RowField::Cubic).map_err(|_| Shape)?;
    let row_bits = flashprove_iop::code::ceil_log2(shape.mask_rows);
    if row_bits + code.log_ell() >= u64::BITS {
        return Err(Shape);
    }
    // Mask pads are independent of the main oracle's code and shape.
    let mask_only = OracleShape {
        code: None,
        main_rows: 0,
        main_deg: 1,
        ..shape
    };
    let offsets = send::pad(codes, &mask_only)
        .map_err(|_| Shape)?
        .into_iter()
        .map(|pad| {
            let row = pad.index & ((1_u64 << row_bits) - 1);
            let column = pad.index >> row_bits;
            ((row * code.ell + column) as usize) * RowField::Cubic.degree()
        })
        .collect();
    Ok((code, rows, offsets))
}

/// CPU messages whose reserved pads have been filled before commitment.
/// The shared borrow freezes the padded messages for encoding and sampling.
pub struct PreparedSendTable<'a> {
    code: Code,
    field: RowField,
    rows: usize,
    answers: u32,
    messages: &'a [Fp],
    sampled: Cell<bool>,
}

impl<'a> PreparedSendTable<'a> {
    pub fn prepare(
        code: Code,
        field: RowField,
        rows: usize,
        answers: u32,
        messages: &'a mut [Fp],
    ) -> Result<Self, SendPadError> {
        fill_send_sample_pads(code, field, rows, answers, messages)?;
        Ok(Self {
            code,
            field,
            rows,
            answers,
            messages,
            sampled: Cell::new(false),
        })
    }

    /// Hold already drawn messages of an unsampled sidecar without drawing pads.
    pub(crate) fn unsampled(batch: &RowBatch<'a>) -> Self {
        Self {
            code: batch.code,
            field: batch.field,
            rows: batch.rows,
            answers: 0,
            messages: batch.messages,
            sampled: Cell::new(false),
        }
    }

    /// Encode and commit these same messages with separately generated tails.
    pub fn row_batch<'b>(&'b self, tails: &'b [Fp]) -> RowBatch<'b> {
        RowBatch {
            code: self.code,
            field: self.field,
            rows: self.rows,
            messages: self.messages,
            tails,
        }
    }

    fn dimensions(&self) -> (Code, RowField, u64, u32) {
        (self.code, self.field, self.rows as u64, self.answers)
    }

    fn value(&self, row: usize, column: usize) -> Ext3 {
        let degree = self.field.degree();
        let at = (row * self.code.ell as usize + column) * degree;
        match self.field {
            RowField::Base => Ext3([self.messages[at], Fp::ZERO, Fp::ZERO]),
            RowField::Cubic => Ext3(self.messages[at..at + 3].try_into().unwrap()),
        }
    }
}

/// The prepared tables for one SEND message in the current transcript round.
pub struct SendMessage<'a> {
    pub oracle: OracleId,
    pub main: Option<&'a PreparedSendTable<'a>>,
    pub mask: Option<&'a PreparedSendTable<'a>>,
}

impl SendMessage<'_> {
    fn table(&self, part: Part) -> &PreparedSendTable<'_> {
        match part {
            Part::Main => self.main,
            Part::Mask => self.mask,
        }
        .expect("validated SEND table")
    }
}

fn check_tables(
    codes: &flashprove_iop::code::Codes,
    shape: OracleShape,
    main: Option<&PreparedSendTable<'_>>,
    mask: Option<&PreparedSendTable<'_>>,
) -> Result<(), &'static str> {
    if let Some(error) = shape.fault() {
        return Err(error);
    }
    let expected_main = if shape.main_rows == 0 {
        None
    } else {
        let code = shape
            .code
            .and_then(|id| codes.base.get(id as usize))
            .ok_or("CPU SEND: missing main code")?;
        let field = if shape.main_deg == 1 {
            RowField::Base
        } else {
            RowField::Cubic
        };
        let answers = if shape.mask_rows == 0 {
            shape.answers
        } else {
            0
        };
        Some((*code, field, shape.main_rows, answers))
    };
    let expected_mask = if shape.mask_rows == 0 {
        None
    } else {
        let code = shape
            .mask_code
            .and_then(|id| codes.mask.get(id as usize))
            .ok_or("CPU SEND: missing mask code")?;
        Some((*code, RowField::Cubic, shape.mask_rows, shape.answers))
    };
    if main.map(PreparedSendTable::dimensions) != expected_main
        || mask.map(PreparedSendTable::dimensions) != expected_mask
    {
        return Err("CPU SEND: prepared tables differ from the oracle shape");
    }
    Ok(())
}

/// A single mask oracle's held coefficients and indexed draw receipt.
pub struct IndexedSendDraft<'a> {
    receipt: &'a IndexedSendMask,
    table: PreparedSendTable<'a>,
    tails: &'a [Fp],
}

struct IndexedSendReadback<'a> {
    drafts: Vec<&'a IndexedSendDraft<'a>>,
    coins: &'a crate::coins::NumberedCoins,
}

/// One message before its shape is assigned a SEND oracle ID.
pub struct SendDraft<'a> {
    pub notice: OracleNotice,
    pub main: Option<&'a PreparedSendTable<'a>>,
    pub mask: Option<&'a PreparedSendTable<'a>>,
}

/// The active chain values that separate the new oracle trees.
pub struct SendCommitmentContext {
    pub parameters: [u8; 32],
    pub run: [u8; 32],
    pub salt_bytes: usize,
}

#[derive(Debug)]
pub enum SendCommitmentError {
    Geometry(&'static str),
    Tails(FieldCoinError),
    Salts(LeafSaltError),
    Assembly(AssemblyError),
}

impl fmt::Display for SendCommitmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Geometry(error) => f.write_str(error),
            Self::Tails(error) => write!(f, "{error}"),
            Self::Salts(error) => write!(f, "{error}"),
            Self::Assembly(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SendCommitmentError {}

/// New trees and the padded tables used to form them.
pub struct CommittedSend<'a> {
    trees: Vec<OracleCommitment>,
    messages: Vec<SendMessage<'a>>,
    indexed: Option<IndexedSendReadback<'a>>,
    retained_tails: Vec<[Vec<Fp>; 2]>,
}

impl CommittedSend<'_> {
    /// Commitments in the chain's SEND order.
    pub fn trees(&self) -> &[OracleCommitment] {
        &self.trees
    }

    /// Release the encoded commitments after this SEND is complete.
    pub(crate) fn into_trees(self) -> Vec<OracleCommitment> {
        self.trees
    }

    pub(crate) fn retained_rows(&self, index: usize) -> [Option<RowBatch<'_>>; 2] {
        let message = &self.messages[index];
        let tails = &self.retained_tails[index];
        [
            message.main.map(|table| table.row_batch(&tails[0])),
            message.mask.map(|table| table.row_batch(&tails[1])),
        ]
    }

    /// Answer in the same session that registered these commitments.
    pub fn answer(
        &self,
        session: &mut PscSession,
        seeds: &[SampleSeed],
    ) -> Result<Vec<Ext3>, &'static str> {
        self.check_indexed_readback(session.statement())
            .map_err(|_| "CPU SEND: indexed mask readback failed")?;
        answer_send(session, &self.messages, seeds)
    }

    fn check_indexed_readback(&self, statement: &Statement) -> Result<(), IndexedSendMaskError> {
        if let Some(indexed) = &self.indexed {
            for (message, draft) in self.messages.iter().zip(&indexed.drafts) {
                let registered = statement
                    .checked_oracle(message.oracle)
                    .map_err(|_| IndexedSendMaskError::Shape)?
                    .shape;
                draft.receipt.check_readback(
                    indexed.coins,
                    statement.codes(),
                    registered,
                    draft.table.row_batch(draft.tails),
                )?;
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum SendWriteError {
    Sample(&'static str),
    IndexedReadback(IndexedSendMaskError),
    InvalidPositionWork,
    WorkExhausted,
    Transcript(TranscriptError),
    OutputSize,
}

impl fmt::Display for SendWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sample(error) => f.write_str(error),
            Self::IndexedReadback(error) => write!(f, "{error}"),
            Self::InvalidPositionWork => {
                f.write_str("CPU SEND: invalid positions work or nonce width")
            }
            Self::WorkExhausted => f.write_str("CPU SEND: nonce search exhausted"),
            Self::Transcript(error) => write!(f, "{error}"),
            Self::OutputSize => f.write_str("CPU SEND: cannot reserve proof output"),
        }
    }
}

impl std::error::Error for SendWriteError {}

/// Proof-of-work parameters from the positions round's plan, with a caller
/// supplied search bound. Each search starts at nonce zero.
#[derive(Debug, Clone, Copy)]
pub struct PositionWork {
    pub bits: u8,
    pub nonce_bytes: u8,
    pub max_nonce: u64,
}

impl PositionWork {
    fn validate(self) -> Result<(), SendWriteError> {
        if self.bits > 64
            || !(1..=8).contains(&self.nonce_bytes)
            || (self.nonce_bytes < 8 && self.max_nonce >= (1_u64 << (8 * self.nonce_bytes)))
        {
            return Err(SendWriteError::InvalidPositionWork);
        }
        Ok(())
    }

    pub(crate) fn close(
        self,
        chain: &mut Chain,
        payload: &mut Vec<u8>,
        start: usize,
    ) -> Result<Draw, SendWriteError> {
        use SendWriteError::{OutputSize, Transcript, WorkExhausted};
        self.validate()?;
        if start > payload.len() {
            return Err(SendWriteError::InvalidPositionWork);
        }
        if self.bits == 0 {
            return chain
                .close_round(&payload[start..], RoundKind::Positions, 0, 0)
                .map_err(Transcript);
        }
        let width = usize::from(self.nonce_bytes);
        payload.try_reserve(width).map_err(|_| OutputSize)?;
        for nonce in 0..=self.max_nonce {
            match chain.close_round(&payload[start..], RoundKind::Positions, self.bits, nonce) {
                Ok(draw) => {
                    payload.extend_from_slice(&nonce.to_le_bytes()[..width]);
                    return Ok(draw);
                }
                Err(TranscriptError::WorkNotSatisfied) => {}
                Err(error) => return Err(Transcript(error)),
            }
        }
        Err(WorkExhausted)
    }
}

impl CommittedSend<'_> {
    /// Write a standalone SEND with its own answer round. The chain and
    /// session must belong to the commitment context used by `commit_send`.
    /// The output buffer and live state advance only after both rounds close.
    pub fn write_own_rounds(
        &self,
        chain: &mut Chain,
        session: &mut PscSession,
        proof: &mut Vec<u8>,
    ) -> Result<Vec<Ext3>, SendWriteError> {
        let (answers, _) = self.write_rounds(chain, session, proof, |next, payload| {
            next.close_round(payload, RoundKind::Empty, 0, 0)
                .map_err(SendWriteError::Transcript)
        })?;
        Ok(answers)
    }

    /// Close the SEND answers as the caller's CS or LOC positions round.
    /// The caller uses the returned draw for positions and any subsequent
    /// challenges, then appends the corresponding authenticated openings.
    pub fn write_positions_round(
        &self,
        chain: &mut Chain,
        session: &mut PscSession,
        proof: &mut Vec<u8>,
        work: PositionWork,
    ) -> Result<(Vec<Ext3>, Draw), SendWriteError> {
        work.validate()?;
        self.write_rounds(chain, session, proof, |next, payload| {
            work.close(next, payload, 0)
        })
    }

    fn write_rounds(
        &self,
        chain: &mut Chain,
        session: &mut PscSession,
        proof: &mut Vec<u8>,
        close_answers: impl FnOnce(&mut Chain, &mut Vec<u8>) -> Result<Draw, SendWriteError>,
    ) -> Result<(Vec<Ext3>, Draw), SendWriteError> {
        use SendWriteError::{OutputSize, Sample, Transcript};

        let statement = session.statement();
        self.check_indexed_readback(statement)
            .map_err(SendWriteError::IndexedReadback)?;
        let (ids, shapes) = sample_shapes(statement, &self.messages).map_err(Sample)?;
        let (bits, count) = send::seed_shape(statement.codes(), &shapes);
        if count == 0 {
            return Err(Sample("CPU SEND: no sampled oracle"));
        }

        let roots: Vec<u8> = self.trees.iter().flat_map(|tree| tree.root()).collect();
        let mut next = chain.clone();
        let mut draw = next
            .close_round(&roots, RoundKind::Seed, 0, 0)
            .map_err(Transcript)?;
        let mut seeds = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let z = (0..bits)
                .map(|_| draw.extension())
                .collect::<Result<_, _>>()
                .map_err(Transcript)?;
            let beta = draw.extension_nonzero().map_err(Transcript)?;
            seeds.push(SampleSeed { z, beta });
        }
        let answers =
            evaluate_samples(statement, &self.messages, &shapes, &seeds).map_err(Sample)?;
        let mut payload: Vec<u8> = answers
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        let answer_draw = close_answers(&mut next, &mut payload)?;

        let additional = roots.len().checked_add(payload.len()).ok_or(OutputSize)?;
        proof.try_reserve(additional).map_err(|_| OutputSize)?;
        admit_samples(session, &self.messages, &ids, &seeds, &answers).map_err(Sample)?;
        proof.extend_from_slice(&roots);
        proof.extend_from_slice(&payload);
        *chain = next;
        Ok((answers, answer_draw))
    }
}

/// Lay out and commit a SEND batch, then register its oracle IDs. Callers
/// write the roots and derive the seeds before answering. Errors leave the
/// session and tree book unchanged.
pub fn commit_send<'a>(
    session: &mut PscSession,
    book: &mut TreeBook,
    drafts: &[SendDraft<'a>],
    context: &SendCommitmentContext,
) -> Result<CommittedSend<'a>, SendCommitmentError> {
    commit_send_impl(session, book, drafts, context, None, None)
}

/// Commit one indexed mask-only oracle using its held coefficients and tail.
/// All answer paths replay the registered oracle's draw receipt before writing
/// or admitting a sample. Leaf salts still come from the CPU OS source.
pub fn commit_indexed_send_mask<'a>(
    session: &mut PscSession,
    book: &mut TreeBook,
    notice: OracleNotice,
    draft: &'a IndexedSendDraft<'a>,
    coins: &'a crate::coins::NumberedCoins,
    context: &SendCommitmentContext,
) -> Result<CommittedSend<'a>, SendCommitmentError> {
    commit_indexed_send_masks(session, book, &[(notice, draft)], coins, context)
}

/// Commit a mask-only indexed batch in the order given to `IndexedSendMask::draw_batch`.
/// The held coefficients and tails feed the commitments and each receipt is
/// replayed before any answers are written or admitted.
pub fn commit_indexed_send_masks<'a>(
    session: &mut PscSession,
    book: &mut TreeBook,
    batch: &[(OracleNotice, &'a IndexedSendDraft<'a>)],
    coins: &'a crate::coins::NumberedCoins,
    context: &SendCommitmentContext,
) -> Result<CommittedSend<'a>, SendCommitmentError> {
    use SendCommitmentError::Geometry;

    if batch.is_empty() {
        return Err(Geometry("CPU SEND: empty indexed batch"));
    }
    if batch
        .iter()
        .any(|(notice, _)| notice.shape.main_rows != 0 || notice.shape.mask_rows == 0)
    {
        return Err(Geometry("CPU SEND: expected indexed mask-only oracles"));
    }
    if batch.iter().any(|(_, draft)| draft.receipt.committed.get()) {
        return Err(Geometry("CPU SEND: indexed draw already committed"));
    }
    let receipts = || batch.iter().map(|(_, draft)| draft.receipt);
    let mut previous = None;
    for draw in receipts()
        .map(|receipt| receipt.mask_draw)
        .chain(receipts().flat_map(|receipt| receipt.pad_draws.iter().copied()))
        .chain(receipts().map(|receipt| receipt.tail_draw))
    {
        if previous.is_some_and(|last| draw <= last) {
            return Err(Geometry(
                "CPU SEND: indexed draw reused or out of phase order",
            ));
        }
        previous = Some(draw);
    }
    let drafts: Vec<_> = batch
        .iter()
        .map(|&(notice, draft)| SendDraft {
            notice,
            main: None,
            mask: Some(&draft.table),
        })
        .collect();
    let indexed = IndexedSendReadback {
        drafts: batch.iter().map(|&(_, draft)| draft).collect(),
        coins,
    };
    let result = commit_send_impl(session, book, &drafts, context, Some(indexed), None)?;
    for receipt in receipts() {
        receipt.committed.set(true);
    }
    Ok(result)
}

/// Commit the trailing unsampled drafts with their supplied private tails,
/// and retain the newly generated tails of the leading sampled oracles.
pub(crate) fn commit_send_with_sidecars<'a>(
    session: &mut PscSession,
    book: &mut TreeBook,
    drafts: &[SendDraft<'a>],
    sidecar_tails: &[[&[Fp]; 2]],
    context: &SendCommitmentContext,
) -> Result<CommittedSend<'a>, SendCommitmentError> {
    commit_send_impl(session, book, drafts, context, None, Some(sidecar_tails))
}

fn commit_send_impl<'a>(
    session: &mut PscSession,
    book: &mut TreeBook,
    drafts: &[SendDraft<'a>],
    context: &SendCommitmentContext,
    indexed: Option<IndexedSendReadback<'a>>,
    sidecar_tails: Option<&[[&[Fp]; 2]]>,
) -> Result<CommittedSend<'a>, SendCommitmentError> {
    use SendCommitmentError::{Assembly, Geometry, Salts, Tails};

    if drafts.is_empty() {
        return Err(Geometry("CPU SEND: empty batch"));
    }
    let retained = if let Some(sidecars) = sidecar_tails {
        let count = drafts
            .len()
            .checked_sub(sidecars.len())
            .ok_or(Geometry("CPU SEND: too many sidecars"))?;
        if drafts[count..]
            .iter()
            .any(|draft| draft.notice.shape.answers != 0)
        {
            return Err(Geometry("CPU SEND: sidecars must be unsampled"));
        }
        count
    } else {
        0
    };
    let mut retained_tails: Vec<[Vec<Fp>; 2]> = (0..retained).map(|_| Default::default()).collect();
    let mut pads = BTreeSet::new();
    for draft in drafts {
        check_tables(
            session.statement().codes(),
            draft.notice.shape,
            draft.main,
            draft.mask,
        )
        .map_err(Geometry)?;
        for table in [draft.main, draft.mask].into_iter().flatten() {
            if table.answers != 0
                && (table.sampled.get() || !pads.insert(std::ptr::from_ref(table)))
            {
                return Err(Geometry(
                    "CPU SEND: a prepared pad can be sampled only once",
                ));
            }
        }
    }
    let notices: Vec<_> = drafts.iter().map(|draft| draft.notice).collect();
    let first_tree = book.trees();
    let mut layout = book.clone();
    let ids = layout
        .enter(&mut session.statement().clone(), &notices)
        .map_err(Geometry)?;
    let first_oracle = ids[0];
    let mut trees = Vec::with_capacity(layout.trees() - first_tree);
    for number in first_tree..layout.trees() {
        let number = u32::try_from(number).map_err(|_| Geometry("CPU SEND: tree ID overflow"))?;
        let tree = layout.tree(number);
        let widths = |symbols: &[u64]| {
            symbols
                .iter()
                .map(|&width| {
                    usize::try_from(width).map_err(|_| Geometry("CPU SEND: width overflow"))
                })
                .collect::<Result<Vec<_>, _>>()
        };
        let shape = OracleTreeShape {
            log_n: tree.log_n,
            log_n_zk: tree.log_n_zk,
            main_symbols: widths(&tree.main_symbols)?,
            mask_symbols: widths(&tree.mask_symbols)?,
            tree_number: number,
            salt_bytes: context.salt_bytes,
            stored: false,
            run: context.run,
            parameters: context.parameters,
        };
        let tables: Vec<_> = tree
            .parts
            .iter()
            .map(|&id| {
                let index = (id - first_oracle) as usize;
                let draft = &drafts[index];
                (index, [draft.main, draft.mask])
            })
            .collect();
        let tails = tables
            .iter()
            .map(|&(index, parts)| {
                if let Some(sidecars) = sidecar_tails {
                    if index >= retained {
                        let [main, mask] = sidecars[index - retained];
                        return Ok((Cow::Borrowed(main), Cow::Borrowed(mask)));
                    }
                }
                let draw = |table: Option<&PreparedSendTable<'_>>| match table {
                    Some(table) => generate_row_tails(table.code, table.field, table.rows)
                        .map(Cow::Owned)
                        .map_err(Tails),
                    None => Ok(Cow::Borrowed(&[][..])),
                };
                let main = draw(parts[0])?;
                let mask = match &indexed {
                    Some(indexed) => Cow::Borrowed(indexed.drafts[index].tails),
                    None => draw(parts[1])?,
                };
                Ok((main, mask))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let parts: Vec<_> = tables
            .iter()
            .zip(&tails)
            .map(|((_, tables), (main, mask))| OraclePart {
                main: tables[0].map(|table| table.row_batch(main)),
                mask: tables[1].map(|table| table.row_batch(mask)),
            })
            .collect();
        let salts = generate_leaf_salts(&shape).map_err(Salts)?;
        trees.push(commit_oracle(shape, &parts, salts).map_err(Assembly)?);
        for ((index, _), (main, mask)) in tables.into_iter().zip(tails) {
            if index < retained {
                retained_tails[index] = [main.into_owned(), mask.into_owned()];
            }
        }
    }

    let ids = session.enter_send(book, &notices).map_err(Geometry)?;
    let messages = drafts
        .iter()
        .zip(ids)
        .map(|(draft, oracle)| SendMessage {
            oracle,
            main: draft.main,
            mask: draft.mask,
        })
        .collect();
    Ok(CommittedSend {
        trees,
        messages,
        indexed,
        retained_tails,
    })
}

/// Compute the CPU answers for a SEND round and admit the same claims in the
/// live session. The caller binds each oracle to a commitment of its prepared
/// tables and supplies the seeds from the transcript after that commitment.
/// Answers are returned in oracle order, then answer-number order.
pub fn answer_send(
    session: &mut PscSession,
    messages: &[SendMessage<'_>],
    seeds: &[SampleSeed],
) -> Result<Vec<Ext3>, &'static str> {
    let (ids, shapes) = sample_shapes(session.statement(), messages)?;
    let answers = evaluate_samples(session.statement(), messages, &shapes, seeds)?;
    admit_samples(session, messages, &ids, seeds, &answers)?;
    Ok(answers)
}

fn sample_shapes(
    statement: &Statement,
    messages: &[SendMessage<'_>],
) -> Result<(Vec<OracleId>, Vec<OracleShape>), &'static str> {
    let ids: Vec<_> = messages.iter().map(|message| message.oracle).collect();
    if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("CPU SEND: invalid oracle order");
    }

    let mut shapes = Vec::with_capacity(messages.len());
    let mut pads = BTreeSet::new();
    for message in messages {
        let oracle = statement.checked_oracle(message.oracle)?;
        if oracle.sampled {
            return Err("CPU SEND: oracle already sampled");
        }
        let shape = oracle.shape;
        check_tables(statement.codes(), shape, message.main, message.mask)?;
        if shape.answers != 0 {
            let table = message.table(if shape.mask_rows != 0 {
                Part::Mask
            } else {
                Part::Main
            });
            if table.sampled.get() || !pads.insert(std::ptr::from_ref(table)) {
                return Err("CPU SEND: a prepared pad can be sampled only once");
            }
        }
        shapes.push(shape);
    }
    Ok((ids, shapes))
}

fn evaluate_samples(
    statement: &Statement,
    messages: &[SendMessage<'_>],
    shapes: &[OracleShape],
    seeds: &[SampleSeed],
) -> Result<Vec<Ext3>, &'static str> {
    let (bits, count) = send::seed_shape(statement.codes(), shapes);
    if count == 0 || seeds.len() != count as usize {
        return Err("CPU SEND: invalid seed count");
    }
    if seeds
        .iter()
        .any(|seed| seed.z.len() != bits as usize || seed.beta == Ext3::ZERO)
    {
        return Err("CPU SEND: invalid seed");
    }

    let mut answers = Vec::new();
    for (message, shape) in messages.iter().zip(shapes) {
        for (i, seed) in seeds.iter().take(shape.answers as usize).enumerate() {
            let row = send::form(statement, message.oracle, seed, i as u32)?;
            if !row.runs.is_empty() || !row.forms.is_empty() {
                return Err("CPU SEND: unsupported sample form");
            }
            let mut value = Ext3::ZERO;
            for term in &row.terms {
                let table = message.table(term.part);
                let bits = statement.row_bits(message.oracle, term.part);
                for r in 0..table.rows {
                    for c in 0..table.code.ell as usize {
                        let index = r as u64 + ((c as u64) << bits);
                        value += term.v.at(index) * table.value(r, c);
                    }
                }
            }
            for unit in &row.units {
                let bits = statement.row_bits(message.oracle, unit.part);
                let r = unit.index & ((1_u64 << bits) - 1);
                let c = unit.index >> bits;
                value += unit.coeff * message.table(unit.part).value(r as usize, c as usize);
            }
            answers.push(value);
        }
    }
    Ok(answers)
}

fn admit_samples(
    session: &mut PscSession,
    messages: &[SendMessage<'_>],
    ids: &[OracleId],
    seeds: &[SampleSeed],
    answers: &[Ext3],
) -> Result<(), &'static str> {
    session.admit_send(ids, seeds, answers)?;
    for message in messages {
        for table in [message.main, message.mask].into_iter().flatten() {
            if table.answers != 0 {
                table.sampled.set(true);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: Code = Code {
        log_n: 4,
        ell: 8,
        r: 2,
    };

    #[test]
    fn indexed_send_mask_and_tail_readback_match_pinned_cpp() {
        use crate::coins::{CoinContext, CoinKind, NumberedCoins};
        use flashprove_iop::code::Codes;
        use IndexedSendMaskError::{MaskChanged, PadChanged, Shape, TailChanged};

        let codes = Codes {
            base: Vec::new(),
            mask: vec![CODE],
        };
        let shape = OracleShape {
            code: None,
            main_rows: 0,
            main_deg: 1,
            mask_rows: 3,
            mask_code: Some(0),
            answers: 2,
        };
        let key = std::array::from_fn(|i| i as u8);
        let mut coins = NumberedCoins::new(
            &key,
            CoinContext {
                counter: 5,
                version: 0x81902,
                object: 1,
                member: 3,
            },
        );
        let bad_shape = OracleShape {
            answers: 9,
            ..shape
        };
        assert!(matches!(
            IndexedSendMask::draw_single(&mut coins, &codes, bad_shape),
            Err(Shape)
        ));
        assert!(coins.ledger().is_empty());

        let mask = IndexedSendMask::draw_single(&mut coins, &codes, shape).unwrap();
        let batch = mask.row_batch();
        let mut fixture = include_str!("../tests/fixtures/mig02-cpp-indexed-send-mask.txt").lines();
        let mut parse = || {
            fixture
                .next()
                .unwrap()
                .split_whitespace()
                .map(|word| word.parse::<u64>().unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(coins.ledger().len(), 4);
        for draw in coins.ledger() {
            assert_eq!(
                parse(),
                [
                    u64::from(draw.stream),
                    u64::from(draw.kind == CoinKind::FieldElements),
                    draw.count
                ]
            );
        }
        assert!(batch.messages.iter().map(|x| x.value()).eq(parse()));
        assert!(batch.tails.iter().map(|x| x.value()).eq(parse()));
        assert!(fixture.next().is_none());

        // Copy through separate CPU storage to model engine-held tables.
        let mut held_messages = batch.messages.to_vec();
        let mut held_tails = batch.tails.to_vec();
        let check = |messages: &[Fp], tails: &[Fp]| {
            mask.check_readback(
                &coins,
                &codes,
                shape,
                RowBatch {
                    messages,
                    tails,
                    ..batch
                },
            )
        };
        assert_eq!(check(&held_messages, &held_tails), Ok(()));
        held_messages[0] += Fp::ONE;
        assert_eq!(check(&held_messages, &held_tails), Err(MaskChanged));
        held_messages[0] = batch.messages[0];
        held_messages[66] += Fp::ONE;
        assert_eq!(check(&held_messages, &held_tails), Err(PadChanged));
        held_messages[66] = batch.messages[66];
        held_tails[17] += Fp::ONE;
        assert_eq!(check(&held_messages, &held_tails), Err(TailChanged));
        assert_eq!(
            mask.check_readback(
                &coins,
                &codes,
                OracleShape {
                    answers: 1,
                    ..shape
                },
                batch
            ),
            Err(Shape)
        );
        assert_eq!(coins.ledger().len(), 4);
    }

    #[test]
    fn indexed_send_batch_matches_pinned_cpp_draw_phases() {
        use crate::coins::{CoinContext, CoinKind, NumberedCoins};
        use flashprove_iop::code::Codes;

        let codes = Codes {
            base: Vec::new(),
            mask: vec![CODE],
        };
        let first = OracleShape {
            code: None,
            main_rows: 0,
            main_deg: 1,
            mask_rows: 3,
            mask_code: Some(0),
            answers: 2,
        };
        let second = OracleShape {
            mask_rows: 2,
            answers: 1,
            ..first
        };
        let key = std::array::from_fn(|i| i as u8);
        let mut coins = NumberedCoins::new(
            &key,
            CoinContext {
                counter: 5,
                version: 0x81902,
                object: 1,
                member: 3,
            },
        );
        assert!(matches!(
            IndexedSendMask::draw_batch(
                &mut coins,
                &codes,
                &[
                    first,
                    OracleShape {
                        answers: 9,
                        ..second
                    }
                ],
            ),
            Err(IndexedSendMaskError::Shape)
        ));
        assert!(coins.ledger().is_empty());

        let masks = IndexedSendMask::draw_batch(&mut coins, &codes, &[first, second]).unwrap();
        let mut fixture =
            include_str!("../tests/fixtures/mig02-cpp-indexed-send-batch.txt").lines();
        let mut parse = || {
            fixture
                .next()
                .unwrap()
                .split_whitespace()
                .map(|word| word.parse::<u64>().unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(coins.ledger().len(), 7);
        for draw in coins.ledger() {
            assert_eq!(
                parse(),
                [
                    u64::from(draw.stream),
                    u64::from(draw.kind == CoinKind::FieldElements),
                    draw.count
                ]
            );
        }
        assert_eq!(masks.len(), 2);
        for (mask, shape) in masks.iter().zip([first, second]) {
            let batch = mask.row_batch();
            assert!(batch.messages.iter().map(|word| word.value()).eq(parse()));
            assert!(batch.tails.iter().map(|word| word.value()).eq(parse()));
            let messages = batch.messages.to_vec();
            let tails = batch.tails.to_vec();
            mask.check_readback(
                &coins,
                &codes,
                shape,
                RowBatch {
                    messages: &messages,
                    tails: &tails,
                    ..batch
                },
            )
            .unwrap();
        }
        assert!(fixture.next().is_none());
        assert_eq!(coins.ledger().len(), 7);
    }

    #[test]
    fn live_indexed_batch_checks_every_receipt_and_commits_each_tail() {
        use crate::coins::{CoinContext, NumberedCoins};
        use flashprove_iop::code::{point, Codes};
        use flashprove_merkle::{check_opening, read_opening, PositionList};

        let codes = Codes {
            base: Vec::new(),
            mask: vec![CODE],
        };
        let first = OracleShape {
            code: None,
            main_rows: 0,
            main_deg: 1,
            mask_rows: 3,
            mask_code: Some(0),
            answers: 2,
        };
        let second = OracleShape {
            mask_rows: 2,
            answers: 1,
            ..first
        };
        let context = SendCommitmentContext {
            parameters: [7; 32],
            run: [8; 32],
            salt_bytes: 40,
        };
        let notices = [
            OracleNotice {
                leaf_class: 0,
                shape: first,
            },
            OracleNotice {
                leaf_class: 1,
                shape: second,
            },
        ];
        for corrupt in [false, true] {
            let key = std::array::from_fn(|i| i as u8);
            let mut coins = NumberedCoins::new(&key, CoinContext::default());
            let masks = IndexedSendMask::draw_batch(&mut coins, &codes, &[first, second]).unwrap();
            let first_batch = masks[0].row_batch();
            let second_batch = masks[1].row_batch();
            let mut tails = second_batch.tails.to_vec();
            if corrupt {
                tails[0] += Fp::ONE;
            }
            let first_held = masks[0].prepare_held(first_batch).unwrap();
            let second_held = masks[1]
                .prepare_held(RowBatch {
                    tails: &tails,
                    ..second_batch
                })
                .unwrap();
            let batch = [(notices[0], &first_held), (notices[1], &second_held)];
            let mut book = TreeBook::new(0);
            let mut session = PscSession::new(Statement::new(codes.clone()));
            assert!(commit_indexed_send_masks(
                &mut session,
                &mut book,
                &[batch[1], batch[0]],
                &coins,
                &context,
            )
            .is_err());
            assert_eq!(book.trees(), 0);
            let committed =
                commit_indexed_send_masks(&mut session, &mut book, &batch, &coins, &context)
                    .unwrap();
            let mut chain = Chain::new(7, [5; 32]).unwrap();
            let mut proof = vec![0xab];
            let result = committed.write_positions_round(
                &mut chain,
                &mut session,
                &mut proof,
                PositionWork {
                    bits: 0,
                    nonce_bytes: 1,
                    max_nonce: 0,
                },
            );
            assert_eq!(coins.ledger().len(), 7);
            if corrupt {
                assert!(matches!(
                    result,
                    Err(SendWriteError::IndexedReadback(
                        IndexedSendMaskError::TailChanged
                    ))
                ));
                assert_eq!(chain.rounds(), 0);
                assert_eq!(proof, [0xab]);
                for oracle in 0..2 {
                    assert!(!session.statement().oracle(oracle).sampled);
                }
                continue;
            }
            let (answers, _) = result.unwrap();
            assert_eq!(answers.len(), 3);
            assert_eq!(chain.rounds(), 2);
            assert_eq!(proof.len(), 1 + 64 + 3 * 24);
            assert_eq!(book.trees(), 2);
            for (index, (tree, batch)) in committed
                .trees()
                .iter()
                .zip(masks.iter().map(IndexedSendMask::row_batch))
                .enumerate()
            {
                assert_eq!(&proof[1 + 32 * index..1 + 32 * (index + 1)], &tree.root());
                let list = PositionList::from_draws(vec![3], tree.shape().log_n).unwrap();
                let bytes = tree.open(&list).unwrap();
                let (opening, _) = read_opening(&bytes, tree.shape(), &list).unwrap();
                check_opening(&tree.root(), tree.shape(), &list, &opening, None).unwrap();
                let z = point(CODE.log_n, 3);
                let mut expected = Vec::new();
                for row in 0..batch.rows {
                    for limb in 0..3 {
                        let coefficients =
                            (0..CODE.r as usize)
                                .map(|i| batch.tails[(row * CODE.r as usize + i) * 3 + limb])
                                .chain((0..CODE.ell as usize).map(|i| {
                                    batch.messages[(row * CODE.ell as usize + i) * 3 + limb]
                                }));
                        let value = coefficients.rev().fold(Fp::ZERO, |a, x| a * z + x);
                        expected.push(value);
                    }
                }
                assert_eq!(opening.mask_column(0), expected);
            }
            assert_eq!(session.statement().oracle(0).sample_rows.len(), 2);
            assert_eq!(session.statement().oracle(1).sample_rows.len(), 1);
        }
    }

    #[test]
    fn live_indexed_send_checks_held_storage_before_all_answer_paths() {
        use crate::coins::{CoinContext, NumberedCoins};
        use flashprove_iop::code::Codes;
        use flashprove_transcript::first_value;
        use IndexedSendMaskError::{MaskChanged, PadChanged, TailChanged};

        let codes = Codes {
            base: Vec::new(),
            mask: vec![CODE],
        };
        let shape = OracleShape {
            code: None,
            main_rows: 0,
            main_deg: 1,
            mask_rows: 3,
            mask_code: Some(0),
            answers: 2,
        };
        let notice = OracleNotice {
            leaf_class: 0,
            shape,
        };
        let context = SendCommitmentContext {
            parameters: [7; 32],
            run: [8; 32],
            salt_bytes: 40,
        };
        let first = first_value(
            7,
            &context.parameters,
            b"CPU indexed SEND",
            Some(&context.run),
        )
        .unwrap();

        for corruption in [None, Some(MaskChanged), Some(PadChanged), Some(TailChanged)] {
            let key = std::array::from_fn(|i| i as u8);
            let mut coins = NumberedCoins::new(&key, CoinContext::default());
            let mask = IndexedSendMask::draw_single(&mut coins, &codes, shape).unwrap();
            let batch = mask.row_batch();
            let mut messages = batch.messages.to_vec();
            let mut tails = batch.tails.to_vec();
            match corruption {
                Some(MaskChanged) => messages[0] += Fp::ONE,
                Some(PadChanged) => messages[66] += Fp::ONE,
                Some(TailChanged) => tails[17] += Fp::ONE,
                None => {}
                _ => unreachable!(),
            }
            let draft = mask
                .prepare_held(RowBatch {
                    messages: &messages,
                    tails: &tails,
                    ..batch
                })
                .unwrap();
            let mut session = PscSession::new(Statement::new(codes.clone()));
            let mut book = TreeBook::new(0);
            let committed =
                commit_indexed_send_mask(&mut session, &mut book, notice, &draft, &coins, &context)
                    .unwrap();
            assert_eq!(book.trees(), 1);
            assert!(!session.statement().oracle(0).sampled);
            assert!(commit_indexed_send_mask(
                &mut session,
                &mut book,
                notice,
                &draft,
                &coins,
                &context,
            )
            .is_err());
            assert_eq!(book.trees(), 1);

            let mut chain = Chain::new(7, first).unwrap();
            let mut proof = vec![0xab];
            if let Some(expected) = corruption {
                assert_eq!(
                    committed.answer(&mut session, &[]),
                    Err("CPU SEND: indexed mask readback failed")
                );
                assert!(matches!(
                    committed.write_own_rounds(&mut chain, &mut session, &mut proof),
                    Err(SendWriteError::IndexedReadback(actual)) if actual == expected
                ));
                assert!(matches!(
                    committed.write_positions_round(
                        &mut chain,
                        &mut session,
                        &mut proof,
                        PositionWork { bits: 0, nonce_bytes: 1, max_nonce: 0 },
                    ),
                    Err(SendWriteError::IndexedReadback(actual)) if actual == expected
                ));
                assert_eq!(proof, [0xab]);
                assert_eq!(chain.rounds(), 0);
                assert_eq!(*chain.value(), first);
                assert!(!session.statement().oracle(0).sampled);
            } else {
                let root = committed.trees()[0].root();
                let answers = committed
                    .write_own_rounds(&mut chain, &mut session, &mut proof)
                    .unwrap();
                assert_eq!(answers.len(), 2);
                assert_eq!(&proof[1..33], &root);
                for (index, answer) in answers.iter().enumerate() {
                    assert_eq!(
                        &proof[33 + index * 24..33 + (index + 1) * 24],
                        &answer.to_le_bytes()
                    );
                }
                assert_eq!(chain.rounds(), 2);
                assert!(session.statement().oracle(0).sampled);
                assert!(committed
                    .write_own_rounds(&mut chain, &mut session, &mut proof)
                    .is_err());
            }
            assert_eq!(coins.ledger().len(), 4);
        }
    }

    fn field(word: u64) -> Fp {
        Fp::from_canonical(word).unwrap()
    }

    #[test]
    fn answers_and_session_admission_match_pinned_cpp() {
        use flashprove_iop::{code::Codes, relation::Statement, shapes::OracleShape};

        let mask_code = Code {
            log_n: 3,
            ell: 4,
            r: 2,
        };
        let cases = [
            (RowField::Base, 3, 0, 2),
            (RowField::Cubic, 3, 0, 1),
            (RowField::Base, 0, 3, 1),
            (RowField::Base, 3, 2, 2),
        ];
        let mut session = PscSession::new(Statement::new(Codes {
            base: vec![CODE],
            mask: vec![mask_code],
        }));
        let make_table = |code: Code, field_kind: RowField, rows, answers, first| {
            let n = rows * code.ell as usize * field_kind.degree();
            let mut words: Vec<_> = (first..first + n as u64).map(field).collect();
            words[n - 3 * answers as usize..].fill(Fp::ZERO);
            fill_send_sample_pads_from(code, field_kind, rows, answers, &mut words, |count| {
                Ok((100..100 + count as u64).map(field).collect())
            })
            .unwrap();
            words
        };
        let words: Vec<_> = cases
            .iter()
            .map(|&(field, main, mask, answers)| {
                (
                    (main > 0).then(|| {
                        make_table(CODE, field, main, if mask == 0 { answers } else { 0 }, 20)
                    }),
                    (mask > 0).then(|| make_table(mask_code, RowField::Cubic, mask, answers, 60)),
                )
            })
            .collect();
        let tables: Vec<_> = cases
            .iter()
            .zip(&words)
            .map(|(&(field, main, mask, answers), (m, z))| {
                let main = m.as_ref().map(|messages| PreparedSendTable {
                    code: CODE,
                    field,
                    rows: main,
                    answers: if mask == 0 { answers } else { 0 },
                    messages,
                    sampled: Cell::new(false),
                });
                let mask = z.as_ref().map(|messages| PreparedSendTable {
                    code: mask_code,
                    field: RowField::Cubic,
                    rows: mask,
                    answers,
                    messages,
                    sampled: Cell::new(false),
                });
                (main, mask)
            })
            .collect();
        let mut shapes = Vec::new();
        let messages: Vec<_> = cases
            .iter()
            .zip(&tables)
            .map(|(&(field, main, mask, answers), (m, z))| {
                let shape = OracleShape {
                    code: (main > 0).then_some(0),
                    main_rows: main as u64,
                    main_deg: field.degree() as u64,
                    mask_rows: mask as u64,
                    mask_code: (mask > 0).then_some(0),
                    answers,
                };
                shapes.push(shape);
                SendMessage {
                    oracle: session.sent(shape).unwrap(),
                    main: m.as_ref(),
                    mask: z.as_ref(),
                }
            })
            .collect();
        let seeds: Vec<_> = (0..2)
            .map(|i| SampleSeed {
                z: (0..6)
                    .map(|j| Ext3([field(2 + i + j), field(3 + j), field(7 + i)]))
                    .collect(),
                beta: Ext3([field(11 + i), field(2), field(3)]),
            })
            .collect();
        assert!(answer_send(&mut session, &messages, &seeds[..1]).is_err());
        assert!(messages
            .iter()
            .all(|m| !session.statement().oracle(m.oracle).sampled));

        let expected: Vec<_> = include_str!("../tests/fixtures/mig02-cpp-send-answers.txt")
            .lines()
            .map(|line| {
                let words: Vec<_> = line
                    .split_whitespace()
                    .map(|word| field(word.parse().unwrap()))
                    .collect();
                Ext3(words.try_into().unwrap())
            })
            .collect();
        let answers = answer_send(&mut session, &messages, &seeds).unwrap();
        assert_eq!(answers, expected);
        let admitted: Vec<_> = messages
            .iter()
            .flat_map(|message| {
                session
                    .statement()
                    .oracle(message.oracle)
                    .sample_rows
                    .iter()
                    .map(|row| row.target)
            })
            .collect();
        assert_eq!(admitted, expected);

        let mut other = PscSession::new(Statement::new(session.statement().codes().clone()));
        for shape in shapes {
            other.sent(shape).unwrap();
        }
        assert!(answer_send(&mut other, &messages, &seeds).is_err());
    }

    #[test]
    fn commits_the_prepared_tables_before_answering() {
        use flashprove_iop::{code::Codes, relation::Statement};
        use flashprove_merkle::{check_opening, read_opening, PositionList};

        let short = Code {
            log_n: 3,
            ell: 4,
            r: 2,
        };
        let codes = Codes {
            base: vec![CODE],
            mask: vec![short],
        };
        let mut session = PscSession::new(Statement::new(codes));
        let mut book = TreeBook::new(0);
        let mut main = vec![field(5); 24];
        let mut mask = vec![Fp::ZERO; 24];
        let mut extra = vec![Fp::ZERO; 12];
        let main = PreparedSendTable::prepare(CODE, RowField::Base, 3, 0, &mut main).unwrap();
        let mask = PreparedSendTable::prepare(short, RowField::Cubic, 2, 1, &mut mask).unwrap();
        let extra = PreparedSendTable::prepare(short, RowField::Cubic, 1, 1, &mut extra).unwrap();
        let drafts = [
            SendDraft {
                notice: OracleNotice {
                    leaf_class: 0,
                    shape: OracleShape {
                        code: Some(0),
                        main_rows: 3,
                        main_deg: 1,
                        mask_rows: 2,
                        mask_code: Some(0),
                        answers: 1,
                    },
                },
                main: Some(&main),
                mask: Some(&mask),
            },
            SendDraft {
                notice: OracleNotice {
                    leaf_class: 0,
                    shape: OracleShape {
                        code: None,
                        main_rows: 0,
                        main_deg: 1,
                        mask_rows: 1,
                        mask_code: Some(0),
                        answers: 1,
                    },
                },
                main: None,
                mask: Some(&extra),
            },
        ];
        let mut context = SendCommitmentContext {
            parameters: [7; 32],
            run: [8; 32],
            salt_bytes: 0,
        };
        assert!(commit_send(&mut session, &mut book, &drafts, &context).is_err());
        assert_eq!(book.trees(), 0);
        assert!(session.statement().checked_oracle(0).is_err());

        context.salt_bytes = 40;
        let committed = commit_send(&mut session, &mut book, &drafts, &context).unwrap();
        let [tree] = committed.trees() else {
            panic!("expected one mixed tree")
        };
        assert_eq!(book.tree(0).parts, [0, 1]);
        let shape = OracleTreeShape {
            log_n: 4,
            log_n_zk: 3,
            main_symbols: vec![3, 0],
            mask_symbols: vec![6, 3],
            tree_number: 0,
            salt_bytes: 40,
            stored: false,
            parameters: context.parameters,
            run: context.run,
        };
        let list = PositionList::from_draws(vec![7, 0, 8], 4).unwrap();
        let bytes = tree.open(&list).unwrap();
        let (opening, consumed) = read_opening(&bytes, &shape, &list).unwrap();
        assert_eq!(consumed, bytes.len());
        check_opening(&tree.root(), &shape, &list, &opening, None).unwrap();

        let seeds = [SampleSeed {
            z: vec![Ext3::ONE; 6],
            beta: Ext3::ONE,
        }];
        let answers = committed.answer(&mut session, &seeds).unwrap();
        assert_eq!(answers, [mask.value(1, 3), extra.value(0, 3)]);
        assert_eq!(session.admit_send_masks(0).unwrap(), 7);
        assert_eq!(session.admit_send_masks(1).unwrap(), 3);
    }

    #[test]
    fn writes_standalone_send_rounds() {
        check_written_send_rounds(false);
    }

    #[test]
    fn positions_work_hashes_only_the_current_message() {
        let mut chain = Chain::new(9, [7; 32]).unwrap();
        let mut replay = chain.clone();
        let mut proof = b"earlier".to_vec();
        let message = Ext3::ONE.to_le_bytes();
        proof.extend_from_slice(&message);
        let start = b"earlier".len();
        let work = PositionWork {
            bits: 8,
            nonce_bytes: 2,
            max_nonce: u64::from(u16::MAX),
        };
        let mut draw = work.close(&mut chain, &mut proof, start).unwrap();
        let nonce = u16::from_le_bytes(proof[proof.len() - 2..].try_into().unwrap());
        let mut expected = replay
            .close_round(&message, RoundKind::Positions, 8, nonce.into())
            .unwrap();
        assert_eq!(draw.position(4).unwrap(), expected.position(4).unwrap());
        assert_eq!(chain.value(), replay.value());
        assert_eq!(&proof[..start], b"earlier");
    }

    #[test]
    fn writes_compound_send_positions_round() {
        check_written_send_rounds(true);
    }

    fn check_written_send_rounds(positions: bool) {
        use flashprove_iop::code::Codes;
        use flashprove_transcript::{first_value, run_value};

        let mut session = PscSession::new(Statement::new(Codes {
            base: vec![CODE],
            mask: Vec::new(),
        }));
        let oracle = session
            .sent(OracleShape {
                code: Some(0),
                main_rows: 3,
                main_deg: 1,
                mask_rows: 0,
                mask_code: None,
                answers: 2,
            })
            .unwrap();
        let mut words: Vec<_> = (20..44).map(field).collect();
        words[18..].fill(Fp::ZERO);
        fill_send_sample_pads_from(CODE, RowField::Base, 3, 2, &mut words, |count| {
            Ok((100..100 + count as u64).map(field).collect())
        })
        .unwrap();
        let main = PreparedSendTable {
            code: CODE,
            field: RowField::Base,
            rows: 3,
            answers: 2,
            messages: &words,
            sampled: Cell::new(false),
        };
        let run = run_value(7, &[7; 32], &[8; 32]).unwrap();
        let tree = commit_oracle(
            OracleTreeShape {
                log_n: 4,
                log_n_zk: 0,
                main_symbols: vec![3],
                mask_symbols: vec![0],
                tree_number: 0,
                salt_bytes: 40,
                stored: false,
                run,
                parameters: [7; 32],
            },
            &[OraclePart {
                main: Some(main.row_batch(&[Fp::ZERO; 6])),
                mask: None,
            }],
            vec![6; 16 * 40],
        )
        .unwrap();
        let root = tree.root();
        let committed = CommittedSend {
            indexed: None,
            retained_tails: Vec::new(),
            trees: vec![tree],
            messages: vec![SendMessage {
                oracle,
                main: Some(&main),
                mask: None,
            }],
        };
        let before = first_value(7, &[7; 32], b"CPU SEND rounds", Some(&run)).unwrap();
        let mut chain = Chain::new(7, before).unwrap();
        let mut bytes = vec![0xab; 4];
        let work = PositionWork {
            bits: 8,
            nonce_bytes: 2,
            max_nonce: u16::MAX as u64,
        };
        let (answers, draw) = if positions {
            let exhausted = PositionWork {
                max_nonce: 0,
                ..work
            };
            assert!(matches!(
                committed.write_positions_round(&mut chain, &mut session, &mut bytes, exhausted),
                Err(SendWriteError::WorkExhausted)
            ));
            assert_eq!(chain.rounds(), 0);
            assert_eq!(*chain.value(), before);
            assert_eq!(bytes, [0xab; 4]);
            assert!(!session.statement().oracle(oracle).sampled);
            let (answers, draw) = committed
                .write_positions_round(&mut chain, &mut session, &mut bytes, work)
                .unwrap();
            (answers, Some(draw))
        } else {
            (
                committed
                    .write_own_rounds(&mut chain, &mut session, &mut bytes)
                    .unwrap(),
                None,
            )
        };
        assert_eq!(&bytes[..4], &[0xab; 4]);
        assert_eq!(&bytes[4..36], &root);
        assert_eq!(bytes.len(), 4 + 32 + 48 + usize::from(positions) * 2);
        assert_eq!(chain.rounds(), 2);
        let hex = |words: &[u8]| {
            words
                .iter()
                .map(|word| format!("{word:02x}"))
                .collect::<String>()
        };
        let mut actual = format!(
            "{}\n{}\n{}\n",
            hex(&root),
            hex(&bytes[36..84]),
            hex(chain.value())
        );
        let expected = if let Some(mut draw) = draw {
            use std::fmt::Write;
            writeln!(actual, "{}", hex(&bytes[84..])).unwrap();
            for _ in 0..3 {
                writeln!(actual, "{}", draw.position(4).unwrap()).unwrap();
            }
            writeln!(actual, "{}", hex(&draw.extension().unwrap().to_le_bytes())).unwrap();
            include_str!("../tests/fixtures/mig02-cpp-send-positions.txt")
        } else {
            include_str!("../tests/fixtures/mig02-cpp-send-transcript.txt")
        };
        assert_eq!(actual, expected);

        let after = *chain.value();
        let before_bytes = bytes.clone();
        assert!(committed
            .write_own_rounds(&mut chain, &mut session, &mut bytes)
            .is_err());
        assert_eq!(chain.rounds(), 2);
        assert_eq!(*chain.value(), after);
        assert_eq!(bytes, before_bytes);
        assert_eq!(
            session
                .statement()
                .oracle(oracle)
                .sample_rows
                .iter()
                .map(|row| row.target)
                .collect::<Vec<_>>(),
            answers
        );
    }

    #[test]
    fn pad_placement_matches_pinned_cpp() {
        let source = include_str!("../tests/fixtures/mig02-cpp-send-pads.txt");
        for (line, degree) in source
            .lines()
            .zip([RowField::Base, RowField::Cubic, RowField::Cubic])
        {
            let expected: Vec<_> = line
                .split_whitespace()
                .map(|word| field(word.parse().unwrap()))
                .collect();
            let mut table = vec![field(42); 3 * 8 * degree.degree()];
            let start = table.len() - 6;
            table[start..].fill(Fp::ZERO);
            fill_send_sample_pads_from(CODE, degree, 3, 2, &mut table, |n| {
                Ok((100..100 + n as u64).map(field).collect())
            })
            .unwrap();
            assert_eq!(table, expected);
        }
        assert_eq!(source.lines().count(), 3);
    }

    #[test]
    fn errors_and_unsampled_tables_leave_the_input_unchanged() {
        let mut table = vec![Fp::ZERO; 24];
        let original = table.clone();
        let error = fill_send_sample_pads_from(CODE, RowField::Base, 3, 2, &mut table, |_| {
            Err(FieldCoinError::Entropy(getrandom::Error::UNSUPPORTED))
        });
        assert!(matches!(
            error,
            Err(SendPadError::Coins(FieldCoinError::Entropy(_)))
        ));
        assert_eq!(table, original);

        table[23] = field(1);
        let original = table.clone();
        let no_draw = |_| panic!("invalid or unsampled table reached coin source");
        assert!(matches!(
            fill_send_sample_pads_from(CODE, RowField::Base, 3, 2, &mut table, no_draw),
            Err(SendPadError::Occupied)
        ));
        assert!(matches!(
            fill_send_sample_pads_from(CODE, RowField::Base, 3, 3, &mut table, no_draw),
            Err(SendPadError::TableLength)
        ));
        fill_send_sample_pads_from(CODE, RowField::Base, 3, 0, &mut table, no_draw).unwrap();
        assert_eq!(table, original);
    }
}
