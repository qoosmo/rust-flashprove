//! CPU assembly of the row witnesses carried out of FOLD.

use crate::sumcheck::FoldHidingPolynomial;
use flashprove_field::Ext3;
use flashprove_iop::fold::{fold_low, fold_mask_columns};
use flashprove_iop::relation::GroupLayout;

/// The messages and tails of one oracle part, with row index in the low bits.
/// Supply zero rows with empty slices when the oracle has no such part.
#[derive(Clone, Copy)]
pub struct WitnessPart<'a> {
    pub rows: usize,
    pub messages: &'a [Ext3],
    pub tails: &'a [Ext3],
}

#[derive(Clone, Copy)]
pub struct FoldWitnessMember<'a> {
    pub main: WitnessPart<'a>,
    pub mask: WitnessPart<'a>,
}

/// Code geometry in field elements, without rounding either tail width.
#[derive(Clone, Copy)]
pub struct FoldWitnessWidths {
    pub main: usize,
    pub main_tail: usize,
    pub mask: usize,
    pub mask_tail: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FoldWitness {
    pub main: Vec<Ext3>,
    pub main_tail: Vec<Ext3>,
    /// The group's old mask followed by the fresh hiding mask.
    pub mask: [Vec<Ext3>; 2],
    pub mask_tail: [Vec<Ext3>; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoldWitnessError {
    Shape,
    Allocation,
}

impl std::fmt::Display for FoldWitnessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shape => f.write_str("FOLD witness: invalid layout or part geometry"),
            Self::Allocation => f.write_str("FOLD witness: allocation failed"),
        }
    }
}

impl std::error::Error for FoldWitnessError {}

/// Assemble witnesses from admitted group members in layout order. Kept main
/// rows stay in their original oracles. The fresh tail comes from the caller.
pub fn assemble_fold_witness(
    layout: &GroupLayout,
    members: &[FoldWitnessMember<'_>],
    widths: FoldWitnessWidths,
    hiding: &FoldHidingPolynomial,
    fresh_tail: Vec<Ext3>,
    gamma: &[Ext3],
) -> Result<FoldWitness, FoldWitnessError> {
    if gamma.len() != layout.k as usize || hiding.variables() != layout.k as usize {
        return Err(FoldWitnessError::Shape);
    }
    let (main, mask) = gather_fold_members(layout, members, widths)?;
    if mask.used.len().checked_mul(widths.mask_tail) != Some(fresh_tail.len()) {
        return Err(FoldWitnessError::Shape);
    }
    let fresh_mask = hiding.witness_table(layout.h, widths.mask)?;
    let (main, main_tail) = main.fold(gamma, layout.k);
    let (old_mask, old_tail) = mask.fold(gamma, layout.h);
    Ok(FoldWitness {
        main,
        main_tail,
        mask: [old_mask, fold_low(fresh_mask, gamma, layout.h)],
        mask_tail: [old_tail, fold_low(fresh_tail, gamma, layout.h)],
    })
}
pub(crate) fn gather_fold_members(
    layout: &GroupLayout,
    members: &[FoldWitnessMember<'_>],
    widths: FoldWitnessWidths,
) -> Result<(GatheredPart, GatheredPart), FoldWitnessError> {
    if layout.k == 0
        || layout.h > layout.k
        || members.len() != layout.members.len()
        || layout.main_first.len() != members.len()
        || layout.mask_first.len() != members.len()
        || layout.kept.len() != members.len()
        || widths.main == 0
        || (widths.mask as u64) < fold_mask_columns(layout.k, layout.h)
    {
        return Err(FoldWitnessError::Shape);
    }
    let main_rows = 1_usize
        .checked_shl(layout.k)
        .ok_or(FoldWitnessError::Shape)?;
    let mask_rows = 1_usize
        .checked_shl(layout.h)
        .ok_or(FoldWitnessError::Shape)?;
    let mut main = GatheredPart::new(main_rows, widths.main, widths.main_tail)?;
    let mut mask = GatheredPart::new(mask_rows, widths.mask, widths.mask_tail)?;
    for (i, member) in members.iter().enumerate() {
        if layout.kept[i] {
            if layout.main_first[i] != GroupLayout::NONE || member.main.rows == 0 {
                return Err(FoldWitnessError::Shape);
            }
            check_part(member.main, widths.main, widths.main_tail)?;
        } else {
            main.add(layout.main_first[i], member.main)?;
        }
        mask.add(layout.mask_first[i], member.mask)?;
    }

    if !main.used.contains(&true) {
        return Err(FoldWitnessError::Shape);
    }
    Ok((main, mask))
}

fn check_part(part: WitnessPart<'_>, len: usize, tail_len: usize) -> Result<(), FoldWitnessError> {
    if part.rows.checked_mul(len) != Some(part.messages.len())
        || part.rows.checked_mul(tail_len) != Some(part.tails.len())
    {
        return Err(FoldWitnessError::Shape);
    }
    Ok(())
}

fn zeros<T: Clone>(size: usize, zero: T) -> Result<Vec<T>, FoldWitnessError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(size)
        .map_err(|_| FoldWitnessError::Allocation)?;
    values.resize(size, zero);
    Ok(values)
}

pub(crate) fn zero_table(rows: usize, cols: usize) -> Result<Vec<Ext3>, FoldWitnessError> {
    zeros(
        rows.checked_mul(cols).ok_or(FoldWitnessError::Shape)?,
        Ext3::ZERO,
    )
}

pub(crate) struct GatheredPart {
    used: Vec<bool>,
    pub(crate) messages: Vec<Ext3>,
    pub(crate) tails: Vec<Ext3>,
    len: usize,
    tail_len: usize,
}

impl GatheredPart {
    fn new(rows: usize, len: usize, tail_len: usize) -> Result<Self, FoldWitnessError> {
        Ok(Self {
            used: zeros(rows, false)?,
            messages: zero_table(rows, len)?,
            tails: zero_table(rows, tail_len)?,
            len,
            tail_len,
        })
    }

    fn add(&mut self, first: u64, part: WitnessPart<'_>) -> Result<(), FoldWitnessError> {
        check_part(part, self.len, self.tail_len)?;
        if part.rows == 0 || first == GroupLayout::NONE {
            return if part.rows == 0 && first == GroupLayout::NONE {
                Ok(())
            } else {
                Err(FoldWitnessError::Shape)
            };
        }
        let first = usize::try_from(first).map_err(|_| FoldWitnessError::Shape)?;
        let occupied = part
            .rows
            .checked_next_power_of_two()
            .ok_or(FoldWitnessError::Shape)?;
        let end = first.checked_add(occupied).ok_or(FoldWitnessError::Shape)?;
        let rows = self.used.len();
        if first % occupied != 0 || end > rows || self.used[first..end].contains(&true) {
            return Err(FoldWitnessError::Shape);
        }
        self.used[first..end].fill(true);
        for (dst, src) in self
            .messages
            .chunks_exact_mut(rows)
            .zip(part.messages.chunks_exact(part.rows))
        {
            dst[first..first + part.rows].copy_from_slice(src);
        }
        for (dst, src) in self
            .tails
            .chunks_exact_mut(rows)
            .zip(part.tails.chunks_exact(part.rows))
        {
            dst[first..first + part.rows].copy_from_slice(src);
        }
        Ok(())
    }

    fn fold(self, gamma: &[Ext3], count: u32) -> (Vec<Ext3>, Vec<Ext3>) {
        (
            fold_low(self.messages, gamma, count),
            fold_low(self.tails, gamma, count),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn extension(a: u64, b: u64, c: u64) -> Ext3 {
        Ext3([a, b, c].map(|x| Fp::from_canonical(x).unwrap()))
    }

    fn values(count: u64, start: u64) -> Vec<Ext3> {
        (0..count)
            .map(|i| extension(start + i, i * i, 2 * i + 1))
            .collect()
    }

    fn part<'a>(rows: usize, messages: &'a [Ext3], tails: &'a [Ext3]) -> WitnessPart<'a> {
        WitnessPart {
            rows,
            messages,
            tails,
        }
    }

    #[test]
    fn group_witness_matches_pinned_cpp() {
        let gamma = [extension(2, 3, 5), extension(4, 6, 9), extension(7, 11, 13)];
        let widths = FoldWitnessWidths {
            main: 4,
            main_tail: 2,
            mask: 8,
            mask_tail: 3,
        };
        let hiding = FoldHidingPolynomial::new(&values(7, 220)).unwrap();
        let mut reference = include_str!("../tests/fixtures/mig02-cpp-fold-witness.txt")
            .lines()
            .map(|line| {
                let numbers: Vec<u64> = line
                    .split_whitespace()
                    .map(|word| word.parse().unwrap())
                    .collect();
                let [a, b, c] = numbers.try_into().unwrap();
                extension(a, b, c)
            });
        let expected_main: Vec<_> = reference.by_ref().take(4).collect();
        let expected_main_tail: Vec<_> = reference.by_ref().take(2).collect();
        for h in [0, 1, 3] {
            let rows = 1 << h;
            let last = if h == 0 { GroupLayout::NONE } else { rows - 1 };
            let layout = GroupLayout {
                k: 3,
                h,
                log_ell: 2,
                log_ell_zk: 3,
                members: vec![10, 11, 12],
                kept: vec![false, true, false],
                main_first: vec![0, GroupLayout::NONE, 6],
                mask_first: vec![0, last, GroupLayout::NONE],
            };
            let no_mask = part(0, &[], &[]);
            let extra_messages = values(if h == 0 { 0 } else { 8 }, 140);
            let extra_tails = values(if h == 0 { 0 } else { 3 }, 160);
            let a = (
                values(12, 20),
                values(6, 60),
                values(8, 100),
                values(3, 120),
            );
            let kept = (values(8, 180), values(4, 200));
            let b = (values(4, 40), values(2, 80));
            let members = [
                FoldWitnessMember {
                    main: part(3, &a.0, &a.1),
                    mask: part(1, &a.2, &a.3),
                },
                FoldWitnessMember {
                    main: part(2, &kept.0, &kept.1),
                    mask: part(usize::from(h != 0), &extra_messages, &extra_tails),
                },
                FoldWitnessMember {
                    main: part(1, &b.0, &b.1),
                    mask: no_mask,
                },
            ];
            let assembled = assemble_fold_witness(
                &layout,
                &members,
                widths,
                &hiding,
                values(rows * 3, 240),
                &gamma,
            )
            .unwrap();
            assert_eq!(assembled.main, expected_main);
            assert_eq!(assembled.main_tail, expected_main_tail);
            for x in assembled
                .mask
                .into_iter()
                .chain(assembled.mask_tail)
                .flatten()
            {
                assert_eq!(Some(x), reference.next());
            }
            let mut invalid = layout;
            invalid.main_first[2] = 3; // padding of the first member's reserved block
            assert_eq!(
                assemble_fold_witness(
                    &invalid,
                    &members,
                    widths,
                    &hiding,
                    values(rows * 3, 240),
                    &gamma
                ),
                Err(FoldWitnessError::Shape)
            );
        }
        assert_eq!(reference.next(), None);
    }
}
