//! CS, the code switch (`blocks/iop/cs.h`), verifier side.
//!
//! The new oracle message $g$ stores the old main row's message (block `main` of its main
//! table) and "the rest" (block `rest`): the mask rows' messages, the main row's random tail,
//! the mask rows' random tails, in that order, skipping $g$'s own pad. Each old row's symbol
//! at a drawn position $x$ becomes a GENERATOR claim on $g$: the old code's generator row at
//! $x$ (for a mask row, the mask code's at $x \bmod 2^{\log n_{zk}}$). The old claim is carried
//! over as one PLAIN claim on $g$.

use std::sync::Arc;

use flashprove_field::{Ext3 as E, Fp};

use crate::code::{ceil_log2, Code, Codes};
use crate::fold::SingleRows;
use crate::foldeq::GeneratorRow;
use crate::relation::{OracleId, Part, Row, RowKind, Run, Statement};
use crate::send;
use crate::shapes::{OracleShape, E_DEGREE};
use crate::tensor::{Form, Tensor};

/// `Cut`: an aligned block of $2^{\text{bits}}$ rows of one table; entry j sits in row
/// `first_row + j mod 2^bits`, at place `j >> bits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut {
    pub part: Part,
    pub bits: u32,
    pub first_row: u64,
}

/// `SwitchTarget` (no kept members).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchTarget {
    pub shape: OracleShape,
    pub main: Cut,
    pub rest: Cut,
}

/// `switch_target_stage`.
pub fn switch_target_stage(
    code: u32,
    mask_code: u32,
    k: u32,
    h: u32,
    answers: u32,
) -> SwitchTarget {
    SwitchTarget {
        shape: OracleShape {
            code: Some(code),
            main_rows: 1 << k,
            main_deg: E_DEGREE,
            mask_rows: 1 << h,
            mask_code: Some(mask_code),
            answers,
        },
        main: Cut {
            part: Part::Main,
            bits: k,
            first_row: 0,
        },
        rest: Cut {
            part: Part::Mask,
            bits: h,
            first_row: 0,
        },
    }
}

fn row_bits(t: &SwitchTarget, part: Part) -> u32 {
    ceil_log2(match part {
        Part::Main => t.shape.main_rows,
        Part::Mask => t.shape.mask_rows,
    })
}
fn row_length(codes: &Codes, t: &SwitchTarget, part: Part) -> u64 {
    match part {
        Part::Main => codes.base[t.shape.code.expect("code") as usize].ell,
        Part::Mask => codes.mask[t.shape.mask_code.expect("mask code") as usize].ell,
    }
}
/// `cut_index`.
pub fn cut_index(cut: &Cut, table_row_bits: u32, j: u64) -> u64 {
    (cut.first_row + (j & ((1_u64 << cut.bits) - 1))) + ((j >> cut.bits) << table_row_bits)
}

/// `SwitchParts` without kept rows: offsets in the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchParts {
    pub kept_tail_at: Vec<u64>,
    pub old_pad_at: Vec<u64>,
    pub mask_at: Vec<u64>,
    pub main_tail_at: u64,
    pub mask_tail_at: Vec<u64>,
    pub length: u64,
}
pub fn switch_parts(codes: &Codes, input: &SingleRows) -> SwitchParts {
    let zk = codes.mask[input.mask_code as usize];
    let base = codes.base[input.code as usize];
    let mut len = 0;
    let mut mask_at = Vec::new();
    for _ in 0..input.masks {
        mask_at.push(len);
        len += zk.ell;
    }
    let main_tail_at = len;
    len += base.r;
    let mut mask_tail_at = Vec::new();
    for _ in 0..input.masks {
        mask_tail_at.push(len);
        len += zk.r;
    }
    SwitchParts {
        mask_at,
        main_tail_at,
        kept_tail_at: Vec::new(),
        mask_tail_at,
        old_pad_at: Vec::new(),
        length: len,
    }
}

/// Kept oracle identities come from the old group layout,
/// not from the subset of nonzero coefficient forms.
pub fn switch_kept(input: &SingleRows) -> Vec<OracleId> {
    input
        .layout
        .members
        .iter()
        .zip(&input.layout.kept)
        .filter_map(|(&id, &kept)| kept.then_some(id))
        .collect()
}

/// Full upstream switch_parts(Statement, SingleRows).
pub fn switch_parts_kept(st: &Statement, input: &SingleRows) -> Result<SwitchParts, &'static str> {
    let codes = st.codes();

    let base = codes
        .base
        .get(input.code as usize)
        .ok_or("CS: missing old base code")?;

    let zk = codes
        .mask
        .get(input.mask_code as usize)
        .ok_or("CS: missing old mask code")?;

    let mut p = SwitchParts {
        mask_at: Vec::new(),
        main_tail_at: 0,
        kept_tail_at: Vec::new(),
        mask_tail_at: Vec::new(),
        old_pad_at: Vec::new(),
        length: 0,
    };

    let advance = |at: &mut u64, n: u64| -> Result<u64, &'static str> {
        let start = *at;
        *at = at.checked_add(n).ok_or("CS: rest length overflow")?;
        Ok(start)
    };

    for _ in 0..input.masks {
        p.mask_at.push(advance(&mut p.length, zk.ell)?);
    }

    p.main_tail_at = advance(&mut p.length, base.r)?;

    let kept = switch_kept(input);

    let mut count = 0_u64;

    for &o in &kept {
        let shape = st.checked_oracle(o)?.shape;

        if shape.mask_rows != 0 || shape.main_rows == 0 || shape.code != Some(input.code) {
            return Err("CS: invalid kept shape");
        }

        count = count
            .checked_add(shape.main_rows)
            .ok_or("CS: kept rows overflow")?;

        for _ in 0..shape.main_rows {
            p.kept_tail_at.push(advance(&mut p.length, base.r)?);
        }
    }

    if count != input.kept_rows {
        return Err("CS: kept row count mismatch");
    }

    for _ in 0..input.masks {
        p.mask_tail_at.push(advance(&mut p.length, zk.r)?);
    }

    for &o in &kept {
        let pad = send::pad(codes, &st.checked_oracle(o)?.shape)?;

        p.old_pad_at.push(advance(&mut p.length, pad.len() as u64)?);
    }

    Ok(p)
}

#[derive(Debug, Clone, Copy)]
pub struct KeptTransfer {
    pub old: OracleId,
    pub new: OracleId,
    pub kept_again: bool,
}

/// Transfer a coefficient form from an old kept message
/// to the new message, except for its old sample pad.
// Keep the upstream CS argument structure explicit.
#[allow(clippy::too_many_arguments)]
fn add_kept_form(
    row: &mut Row,
    pad: &[u64],
    transfer: &KeptTransfer,
    g: OracleId,
    rest_part: Part,
    places: &SwitchPlaces,
    old_pad_at: u64,
    form: &Form,
) -> Result<(), &'static str> {
    if old_pad_at
        .checked_add(pad.len() as u64)
        .ok_or("CS: pad offset overflow")?
        > places.len()
    {
        return Err("CS: old pad does not fit");
    }

    row.add_form(transfer.new, form.clone());

    for (i, &index) in pad.iter().enumerate() {
        let coefficient = form.at(index);

        row.add_unit(transfer.new, Part::Main, index, E::ZERO - coefficient);

        row.add_unit(g, rest_part, places.at(old_pad_at + i as u64), coefficient);
    }

    Ok(())
}

/// Extract the form of a SEND sample claim on one
/// kept message. Reject claims on any other table.
fn form_on_kept(old: OracleId, row: &Row) -> Result<Form, &'static str> {
    let mut c = Form::default();

    let check = |o, part| {
        if o != old || part != Part::Main {
            Err("CS: kept sample reads another table")
        } else {
            Ok(())
        }
    };

    for t in &row.terms {
        check(t.oracle, t.part)?;
        c.add(t.v.clone());
    }

    for u in &row.units {
        check(u.oracle, u.part)?;
        c.add_entry(u.index, u.coeff);
    }

    for r in &row.runs {
        check(r.oracle, r.part)?;

        for j in 0..r.len() {
            c.add_entry(r.first + r.step * j as u64, r.at(j));
        }
    }

    for f in &row.forms {
        check(f.oracle, Part::Main)?;
        c.add_form(f.c.clone(), E::ONE);
    }

    Ok(c)
}

/// `SwitchPlaces`: the rest's entries in fill order, skipping $g$'s pad.
#[derive(Debug, Clone)]
pub struct SwitchPlaces {
    cut: Cut,
    row_bits: u32,
    pad: Vec<u64>,
    size: u64,
}
impl SwitchPlaces {
    pub fn new(codes: &Codes, t: &SwitchTarget) -> Result<Self, &'static str> {
        let cut = t.rest;
        let rb = row_bits(t, cut.part);
        let room = row_length(codes, t, cut.part) << cut.bits;
        let mut pad = Vec::new();
        for p in send::pad(codes, &t.shape)? {
            let row = p.index & ((1_u64 << rb) - 1);
            let place = p.index >> rb;
            if p.part == cut.part && row >= cut.first_row && row < cut.first_row + (1 << cut.bits) {
                pad.push((row - cut.first_row) + (place << cut.bits));
            }
        }
        pad.sort_unstable();
        Ok(Self {
            cut,
            row_bits: rb,
            size: room - pad.len() as u64,
            pad,
        })
    }
    pub fn len(&self) -> u64 {
        self.size
    }
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }
    pub fn at(&self, i: u64) -> u64 {
        let mut j = i;
        for &p in &self.pad {
            if p <= j {
                j += 1;
            }
        }
        cut_index(&self.cut, self.row_bits, j)
    }
}

/// `switch_lift`.
pub fn switch_lift(
    mut c: Form,
    vars: u32,
    cut: &Cut,
    table_row_bits: u32,
    table_bits: u32,
) -> Form {
    assert!(vars >= cut.bits, "CS: the vector is shorter than its block");
    let above = table_row_bits - cut.bits;
    c.insert_choice(cut.bits, above, cut.first_row >> cut.bits);
    c.insert_choice(vars + above, table_bits - (vars + above), 0);
    c
}

/// `SwitchPiece`.
#[derive(Debug, Clone, Copy)]
struct Piece {
    from: usize,
    to: usize,
    first: u64,
    step: u64,
}
fn pieces(places: &SwitchPlaces, first: u64, count: u64) -> Vec<Piece> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < count {
        let begin = places.at(first + i);
        let step = if i + 1 < count {
            places.at(first + i + 1) - begin
        } else {
            1
        };
        let mut end = i + 1;
        let mut last = begin;
        while end < count && places.at(first + end) == last + step {
            last += step;
            end += 1;
        }
        out.push(Piece {
            from: i as usize,
            to: end as usize,
            first: begin,
            step,
        });
        i = end;
    }
    out
}
fn add_rest_own(row: &mut Row, g: OracleId, part: Part, ps: &[Piece], coeff: &[E]) {
    assert_eq!(
        coeff.len(),
        ps.last().map_or(0, |p| p.to),
        "CS: one coefficient per entry"
    );
    for p in ps {
        row.add_run(Run::own(
            g,
            part,
            p.first,
            p.step,
            coeff[p.from..p.to].to_vec(),
        ));
    }
}
fn add_rest_shared(row: &mut Row, g: OracleId, part: Part, ps: &[Piece], coeff: &Arc<Vec<Fp>>) {
    assert_eq!(
        coeff.len(),
        ps.last().map_or(0, |p| p.to),
        "CS: one coefficient per entry"
    );
    for p in ps {
        row.add_run(Run::shared(
            g,
            part,
            p.first,
            p.step,
            coeff.clone(),
            p.from,
            p.to - p.from,
        ));
    }
}

/// `SwitchBox`.
#[derive(Debug, Clone, Copy, Default)]
struct SwitchBox {
    is: bool,
    shift: u32,
    start: u64,
}
fn switch_box(places: &SwitchPlaces, first: u64, vars: u32) -> SwitchBox {
    let mut b = SwitchBox::default();
    let count = 1_u64 << vars;
    if vars == 0 || first + count > places.len() {
        return b;
    }
    let step = places.at(first + 1) - places.at(first);
    if step == 0 || step & (step - 1) != 0 {
        return b;
    }
    for i in 1..count {
        if places.at(first + i) != places.at(first) + i * step {
            return b;
        }
    }
    b.shift = ceil_log2(step);
    b.start = places.at(first);
    b.is = ((b.start >> b.shift) & (count - 1)) == 0;
    b
}
fn switch_on_box(b: &SwitchBox, mut v: Tensor, vars: u32, table_bits: u32) -> Tensor {
    v.insert_choice(0, b.shift, b.start & ((1_u64 << b.shift) - 1));
    v.insert_choice(
        b.shift + vars,
        table_bits - b.shift - vars,
        b.start >> (b.shift + vars),
    );
    v
}

fn generator_tables(code: &Code, x: u64, message: bool) -> (Vec<Fp>, Vec<Fp>) {
    let g = GeneratorRow::at(code, x);
    let m = if message {
        (0..code.ell).map(|j| g.message(j)).collect()
    } else {
        Vec::new()
    };
    let t = (0..code.r).map(|j| g.tail(j)).collect();
    (m, t)
}

/// `switch_rows` for an old group without kept members. `draws`: the positions in the
/// order drawn; `ys[k]`: the single rows' symbols at `draws[k]`
/// ([main, old mask, fresh mask]).
pub fn switch_rows(
    st: &Statement,
    input: &SingleRows,
    t: &SwitchTarget,
    g: OracleId,
    draws: &[u64],
    ys: &[Vec<E>],
) -> Result<Vec<Row>, &'static str> {
    switch_rows_kept(st, input, t, g, &[], draws, ys)
}

/// General CS claim construction, including kept members.
///
/// The caller is responsible for authenticating the
/// SEND identities, draw list and old opened symbols.
pub fn switch_rows_kept(
    st: &Statement,
    input: &SingleRows,
    t: &SwitchTarget,
    g: OracleId,
    transfers: &[KeptTransfer],
    draws: &[u64],
    ys: &[Vec<E>],
) -> Result<Vec<Row>, &'static str> {
    let codes = st.codes();

    let kept = switch_kept(input);

    if transfers.len() != kept.len() || transfers.iter().map(|t| t.old).ne(kept.iter().copied()) {
        return Err("CS: kept transfer inventory");
    }

    if st.checked_oracle(g)?.shape != t.shape {
        return Err("CS: carrying oracle shape");
    }

    let mut unique = std::collections::BTreeSet::new();
    unique.insert(g);

    let mut pads = Vec::new();

    for transfer in transfers {
        if !unique.insert(transfer.new)
            || input.layout.members.contains(&transfer.new)
            || transfer.new == input.fresh
        {
            return Err("CS: aliased kept transfer");
        }

        let old = st.checked_oracle(transfer.old)?;
        let new = st.checked_oracle(transfer.new)?;

        if !old.sampled || !new.sampled {
            return Err("CS: missing kept SEND sample");
        }

        let a = old.shape;
        let b = new.shape;

        if a.mask_rows != 0
            || b.mask_rows != 0
            || a.main_rows != b.main_rows
            || a.main_deg != b.main_deg
            || a.answers != b.answers
            || b.code != t.shape.code
        {
            return Err("CS: incompatible kept shape");
        }

        let ac = codes
            .base
            .get(a.code.ok_or("CS: missing old kept code")? as usize)
            .ok_or("CS: invalid old kept code")?;

        let bc = codes
            .base
            .get(b.code.ok_or("CS: missing new kept code")? as usize)
            .ok_or("CS: invalid new kept code")?;

        if ac.ell != bc.ell {
            return Err("CS: kept message length changed");
        }

        let old_pad = send::pad(codes, &a)?;
        let new_pad = send::pad(codes, &b)?;

        let old_indices: Vec<_> = old_pad.iter().map(|p| (p.part, p.index)).collect();

        let new_indices: Vec<_> = new_pad.iter().map(|p| (p.part, p.index)).collect();

        if old_indices != new_indices
            || old.pad != old_indices
            || new.pad != new_indices
            || old.sample_rows.len() != a.answers as usize
            || new.sample_rows.len() != b.answers as usize
            || old_pad.iter().any(|p| p.part != Part::Main)
        {
            return Err("CS: kept sample pad mismatch");
        }

        pads.push(old_pad.iter().map(|p| p.index).collect::<Vec<_>>());
    }

    for f in &input.kept {
        if !kept.contains(&f.oracle) {
            return Err("CS: unknown kept form");
        }
    }
    if input.masks != 2 {
        return Err("CS: the single rows are not those that a fold leaves");
    }
    let symbols_per_draw = 1 + input.kept_rows as usize + input.masks as usize;

    if ys.len() != draws.len() || ys.iter().any(|y| y.len() != symbols_per_draw) {
        return Err("CS: one symbol for each row at each draw");
    }
    let parts = switch_parts_kept(st, input)?;
    let places = SwitchPlaces::new(codes, t)?;
    if parts.length > places.len() {
        return Err("CS: the rest does not fit its block");
    }
    let rb = row_bits(t, Part::Main);
    let table_bits = rb + codes.base[t.shape.code.expect("code") as usize].log_ell();
    let code = codes.base[input.code as usize];
    let zk = codes.mask[input.mask_code as usize];
    let zk_is_a_cube = zk.ell & (zk.ell - 1) == 0;
    let rest_bits = st.table_bits(g, t.rest.part);
    let boxes: Vec<SwitchBox> = (0..input.masks as usize)
        .map(|j| {
            if zk_is_a_cube {
                switch_box(&places, parts.mask_at[j], ceil_log2(zk.ell))
            } else {
                SwitchBox::default()
            }
        })
        .collect();
    let main_tail = pieces(&places, parts.main_tail_at, code.r);

    let kept_tail: Vec<_> = parts
        .kept_tail_at
        .iter()
        .map(|&at| pieces(&places, at, code.r))
        .collect();
    let mask_message: Vec<Vec<Piece>> = (0..input.masks as usize)
        .map(|j| {
            if boxes[j].is {
                Vec::new()
            } else {
                pieces(&places, parts.mask_at[j], zk.ell)
            }
        })
        .collect();
    let mask_tail: Vec<Vec<Piece>> = (0..input.masks as usize)
        .map(|j| pieces(&places, parts.mask_tail_at[j], zk.r))
        .collect();
    let mut rows = Vec::new();
    {
        let mut old = Row::new("claim carried through a code switch", RowKind::Plain);
        old.add_form(
            g,
            switch_lift(input.c.clone(), code.log_ell(), &t.main, rb, table_bits),
        );
        for f in &input.kept {
            let i = kept
                .iter()
                .position(|&id| id == f.oracle)
                .ok_or("CS: missing kept form owner")?;

            add_kept_form(
                &mut old,
                &pads[i],
                &transfers[i],
                g,
                t.rest.part,
                &places,
                parts.old_pad_at[i],
                &f.c,
            )?;
        }

        for j in 0..input.masks as usize {
            let ps = pieces(&places, parts.mask_at[j], input.d[j].len() as u64);
            add_rest_own(&mut old, g, t.rest.part, &ps, &input.d[j]);
        }
        old.target = input.target;
        rows.push(old);
    }
    // Old sample equations must remain independent
    // of the folded and batched carried claim.
    for (i, transfer) in transfers.iter().enumerate() {
        for sample in &st.checked_oracle(transfer.old)?.sample_rows {
            let mut row = Row::new("old sample row of a kept oracle message", RowKind::Plain);

            let form = form_on_kept(transfer.old, sample)?;

            add_kept_form(
                &mut row,
                &pads[i],
                transfer,
                g,
                t.rest.part,
                &places,
                parts.old_pad_at[i],
                &form,
            )?;

            row.target = sample.target;
            rows.push(row);
        }
    }

    for (k, &x) in draws.iter().enumerate() {
        if x >= (1_u64 << code.log_n) {
            return Err("CS: position outside old code");
        }
        let symbols = &ys[k];
        let at_x = GeneratorRow::at(&code, x);
        let mut on_message = Form::default();
        on_message.add(Tensor::product(
            &at_x.f[..code.log_ell() as usize],
            E::from_base(at_x.message_scale),
        ));
        let (_, tail) = generator_tables(&code, x, false);
        let on_tail = Arc::new(tail);
        {
            let mut gen = Row::new("generator row", RowKind::Generator);
            gen.add_form(
                g,
                switch_lift(on_message.clone(), code.log_ell(), &t.main, rb, table_bits),
            );
            add_rest_shared(&mut gen, g, t.rest.part, &main_tail, &on_tail);
            gen.target = symbols[0];
            rows.push(gen);
        }
        let mut kept_row = 0_usize;

        for (i, transfer) in transfers.iter().enumerate() {
            let shape = st.checked_oracle(transfer.old)?.shape;

            for b in 0..shape.main_rows {
                let mut form = on_message.clone();

                form.insert_choice(0, st.row_bits(transfer.old, Part::Main), b);

                let mut gen = Row::new("generator row", RowKind::Generator);

                add_kept_form(
                    &mut gen,
                    &pads[i],
                    transfer,
                    g,
                    t.rest.part,
                    &places,
                    parts.old_pad_at[i],
                    &form,
                )?;

                add_rest_shared(&mut gen, g, t.rest.part, &kept_tail[kept_row], &on_tail);

                gen.target = symbols[1 + kept_row];

                rows.push(gen);

                kept_row += 1;
            }
        }

        if kept_row != input.kept_rows as usize {
            return Err("CS: generator kept row inventory");
        }

        for j in 0..input.masks as usize {
            let x_zk = x & ((1_u64 << zk.log_n) - 1); // mask_position
            let (zm, zt) = generator_tables(&zk, x_zk, !boxes[j].is);
            let mut gen = Row::new("generator row", RowKind::Generator);
            if boxes[j].is {
                let at_zk = GeneratorRow::at(&zk, x_zk);
                let v = Tensor::product(
                    &at_zk.f[..ceil_log2(zk.ell) as usize],
                    E::from_base(at_zk.message_scale),
                );
                gen.add(
                    g,
                    t.rest.part,
                    switch_on_box(&boxes[j], v, ceil_log2(zk.ell), rest_bits),
                );
            } else {
                add_rest_shared(&mut gen, g, t.rest.part, &mask_message[j], &Arc::new(zm));
            }
            add_rest_shared(&mut gen, g, t.rest.part, &mask_tail[j], &Arc::new(zt));
            gen.target = symbols[1 + input.kept_rows as usize + j];
            rows.push(gen);
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod kept_transfer_tests {
    use super::*;

    fn e(n: u64) -> E {
        E::from_base(Fp::from_canonical(n).unwrap())
    }

    fn places() -> SwitchPlaces {
        SwitchPlaces {
            cut: Cut {
                part: Part::Main,
                bits: 0,
                first_row: 1,
            },
            row_bits: 1,
            pad: vec![1],
            size: 15,
        }
    }

    #[test]
    fn exact_old_pad_transfer() {
        let places = places();

        let transfer = KeptTransfer {
            old: 1,
            new: 7,
            kept_again: false,
        };

        let mut form = Form::default();

        form.add_entry(0, e(2));
        form.add_entry(1, e(3));
        form.add_entry(2, e(5));
        form.add_entry(3, e(7));

        let mut row = Row::new("test kept", RowKind::Plain);

        let pad = [1_u64, 3_u64];

        add_kept_form(&mut row, &pad, &transfer, 9, Part::Main, &places, 2, &form).unwrap();

        // Exact coefficients outside and inside the pad.
        for j in 0..4 {
            let expected = if pad.contains(&j) {
                E::ZERO
            } else {
                form.at(j)
            };

            assert_eq!(row.coefficient(7, Part::Main, j), expected);
        }

        // Every carrying coefficient is checked.
        for j in 0..32 {
            let mut want = E::ZERO;

            for (i, &old) in pad.iter().enumerate() {
                if j == places.at(2 + i as u64) {
                    want += form.at(old);
                }
            }

            assert_eq!(row.coefficient(9, Part::Main, j), want);
        }

        let original = [e(11), e(13), e(17), e(19)];

        let new = [e(11), e(101), e(17), e(103)];

        let lhs = (0..4).fold(E::ZERO, |s, i| s + form.at(i as u64) * original[i]);

        let mut rhs = (0..4).fold(E::ZERO, |s, i| {
            s + row.coefficient(7, Part::Main, i as u64) * new[i]
        });

        for (i, &index) in pad.iter().enumerate() {
            rhs +=
                row.coefficient(9, Part::Main, places.at(2 + i as u64)) * original[index as usize];
        }

        assert_eq!(lhs, rhs);

        // A corruption of one old pad value
        // changes the resulting linear claim.
        let corrupted = rhs + row.coefficient(9, Part::Main, places.at(2));

        assert_ne!(lhs, corrupted);
    }

    #[test]
    fn pad_transfer_outside_rest_rejected() {
        let transfer = KeptTransfer {
            old: 1,
            new: 7,
            kept_again: true,
        };

        let mut row = Row::new("bad pad", RowKind::Plain);

        assert!(add_kept_form(
            &mut row,
            &[0, 1],
            &transfer,
            9,
            Part::Main,
            &places(),
            14,
            &Form::default(),
        )
        .is_err());

        assert!(row.forms.is_empty());
        assert!(row.units.is_empty());
    }

    #[test]
    fn sample_form_exact() {
        let mut row = Row::new("sample", RowKind::Sample);

        row.add_unit(3, Part::Main, 0, e(11));

        row.add_run(Run::own(3, Part::Main, 1, 2, vec![e(5), e(7)]));

        let mut f = Form::default();
        f.add_entry(3, e(13));
        row.add_form(3, f);

        let c = form_on_kept(3, &row).unwrap();

        for j in 0..8 {
            assert_eq!(c.at(j), row.coefficient(3, Part::Main, j),);
        }
    }

    #[test]
    fn foreign_sample_oracle_rejected() {
        let mut row = Row::new("bad sample", RowKind::Sample);

        row.add_unit(4, Part::Main, 0, E::ONE);

        assert!(form_on_kept(3, &row).is_err());
    }

    #[test]
    fn foreign_sample_part_rejected() {
        let mut row = Row::new("bad sample part", RowKind::Sample);

        row.add_unit(3, Part::Mask, 0, E::ONE);

        assert!(form_on_kept(3, &row).is_err());
    }

    #[test]
    fn rest_places_skip_sample_pad() {
        let p = places();

        assert_eq!(p.at(0), 1);
        assert_eq!(p.at(1), 5);
        assert_eq!(p.at(2), 7);

        let all: Vec<_> = (0..p.len()).map(|i| p.at(i)).collect();

        assert!(!all.contains(&3));

        assert!(all.windows(2).all(|w| w[0] < w[1]));
    }
}
