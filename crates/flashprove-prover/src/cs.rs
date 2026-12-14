//! CPU carry tables and claim admission for code switches without kept oracles.

use crate::coins::{generate_field_coins, FieldCoinError};
use crate::fold_witness::FoldWitness;
use crate::openings::{single_rows_symbols, OpenedRows, OpeningWriteError};
use flashprove_field::Ext3;
use flashprove_iop::code::{ceil_log2, Code};
use flashprove_iop::cs::{cut_index, switch_parts_kept, switch_rows, SwitchPlaces, SwitchTarget};
use flashprove_iop::fold::SingleRows;
use flashprove_iop::relation::{GroupId, OracleId, Part, Statement};
use flashprove_merkle::PositionList;

#[derive(Debug)]
pub enum CsError {
    Shape(&'static str),
    Coins(FieldCoinError),
    Opening(OpeningWriteError),
}

impl std::fmt::Display for CsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shape(error) => write!(f, "CS: {error}"),
            Self::Coins(error) => error.fmt(f),
            Self::Opening(error) => error.fmt(f),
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
}

fn geometry(
    st: &Statement,
    input: &SingleRows,
    target: &SwitchTarget,
) -> Result<Geometry, CsError> {
    let invalid = || CsError::Shape("invalid carry shape");
    if input.kept_rows != 0 || !input.kept.is_empty() || input.layout.kept.iter().any(|&kept| kept)
    {
        return Err(CsError::Shape("kept oracle transfers are unsupported"));
    }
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
    let g = geometry(st, input, target)?;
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
    let rest = witness
        .mask
        .iter()
        .flatten()
        .chain(&witness.main_tail)
        .chain(witness.mask_tail.iter().flatten());
    let rest_count = witness.mask.iter().map(Vec::len).sum::<usize>()
        + witness.main_tail.len()
        + witness.mask_tail.iter().map(Vec::len).sum::<usize>();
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
    Ok(CarryDraft { main, mask })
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
    let per_position = 1 + input.masks as usize;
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
    for row in switch_rows(
        &candidate,
        input,
        target,
        carrying,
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
