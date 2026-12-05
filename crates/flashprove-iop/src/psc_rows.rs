//! PSC and LINE outputs as native committed linear rows.
//! Upstream: blocks/iop/psc_rows.h.
//! Revision: 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c.
//!
//! The caller must bind map descriptors to actual oracles,
//! allocate masks through SEND-backed ledgers and submit
//! the resulting rows through Statement::add_row.

use flashprove_field::Ext3 as E;

use crate::psc::Reduction;
use crate::psc_product::MaskRow;
use crate::psc_relations::{MaskId, MaskTerm, PointClaim};
use crate::relation::{Part, Row, RowKind};
use crate::tensor::Tensor;

#[derive(Debug, Clone, Copy)]
pub enum MapAt {
    Block {
        oracle: u32,
        part: Part,
        table_bits: u32,
        block: u64,
    },
    Row {
        oracle: u32,
        part: Part,
        row_bits: u32,
        which: u64,
    },
}

impl MapAt {
    /// Add coeff * map(point) to a native linear row.
    pub fn add(self, row: &mut Row, point: &[E], coeff: E) -> Result<(), &'static str> {
        let n = u32::try_from(point.len()).map_err(|_| "PSC ROW: point overflow")?;

        if n > 63 {
            return Err("PSC ROW: point too large");
        }

        match self {
            Self::Block {
                oracle,
                part,
                table_bits,
                block,
            } => {
                if table_bits > 63 || n > table_bits {
                    return Err("PSC ROW: invalid block shape");
                }

                let fixed = table_bits - n;

                if block >> fixed != 0 {
                    return Err("PSC ROW: block out of range");
                }

                let mut v = Tensor::eq(point, coeff);

                v.insert_choice(n, fixed, block);

                row.add(oracle, part, v);
            }

            Self::Row {
                oracle,
                part,
                row_bits,
                which,
            } => {
                if row_bits > 63 || row_bits > 63 - n {
                    return Err("PSC ROW: invalid row shape");
                }

                if which >> row_bits != 0 {
                    return Err("PSC ROW: row out of range");
                }

                let mut v = Tensor::eq(point, coeff);

                v.insert_choice(0, row_bits, which);

                row.add(oracle, part, v);
            }
        }

        Ok(())
    }
}

fn add_masks(row: &mut Row, masks: impl IntoIterator<Item = MaskTerm>) {
    for m in masks {
        row.add_unit(m.id.oracle, Part::Mask, u64::from(m.id.index), m.coeff);
    }
}

/// Convert a PSC or LINE point claim to a native row.
pub fn point_row(
    claim: PointClaim,
    map: MapAt,
    name: impl Into<String>,
) -> Result<Row, &'static str> {
    let mut row = Row::new(name, RowKind::Plain);

    map.add(&mut row, &claim.point, E::ONE)?;

    add_masks(&mut row, claim.masks);

    row.target = claim.value;

    Ok(row)
}

/// Convert a mask-only product-tree equation.
pub fn mask_row(claim: MaskRow, name: impl Into<String>) -> Row {
    let mut row = Row::new(name, RowKind::Plain);

    add_masks(&mut row, claim.terms);

    row.target = claim.target;

    row
}

#[derive(Debug)]
pub struct PscRows {
    pub row: Row,
    pub ends: Vec<PointClaim>,
}

/// Convert PSC's U equation and shown end claims.
///
/// fresh contains the hiding polynomial's coefficients,
/// followed by one mask entry per shown map.
///
/// This consumes the reduction but does not establish
/// that its rows are true. The proximity test does that.
pub fn reduce_rows(
    reduction: Reduction,
    old_masks: Vec<MaskTerm>,
    fresh: Vec<MaskId>,
    kept: &[MapAt],
    name: impl Into<String>,
) -> Result<PscRows, &'static str> {
    if kept.len() != reduction.kept_coefficients.len() {
        return Err("PSC ROW: kept-map arity");
    }

    let hp = reduction.fresh_hp.len();

    if hp == 0 {
        return Err("PSC ROW: empty hiding form");
    }

    let required = hp
        .checked_add(reduction.ends.len())
        .ok_or("PSC ROW: mask count overflow")?;

    if fresh.len() != required {
        return Err("PSC ROW: fresh-mask arity");
    }

    for (i, id) in fresh.iter().enumerate() {
        if fresh[..i].contains(id) || old_masks.iter().any(|m| m.id == *id) {
            return Err("PSC ROW: reused fresh mask");
        }
    }

    let beta = match (reduction.ends.is_empty(), reduction.end_mask_factor) {
        (true, None) => None,
        (false, Some(b)) if b != E::ZERO => Some(b),
        _ => return Err("PSC ROW: invalid Y state"),
    };

    let mut row = Row::new(name, RowKind::Plain);

    add_masks(
        &mut row,
        fresh[..hp]
            .iter()
            .zip(&reduction.fresh_hp)
            .map(|(&id, &coeff)| MaskTerm { id, coeff }),
    );

    add_masks(
        &mut row,
        old_masks.into_iter().map(|mut m| {
            m.coeff *= reduction.old_mask_factor;
            m
        }),
    );

    for (&map, &coeff) in kept.iter().zip(&reduction.kept_coefficients) {
        map.add(&mut row, &reduction.point, coeff)?;
    }

    row.target = reduction.row_target;

    let mut ends = Vec::new();

    if let Some(b) = beta {
        for (&value, &id) in reduction.ends.iter().zip(&fresh[hp..]) {
            ends.push(PointClaim {
                point: reduction.point.clone(),
                masks: vec![MaskTerm { id, coeff: b }],
                value,
            });
        }
    }

    Ok(PscRows { row, ends })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(x: u64) -> E {
        E::from_base(Fp::from_canonical(x).unwrap())
    }

    fn id(index: u32) -> MaskId {
        MaskId { oracle: 7, index }
    }

    #[test]
    fn block_tensor_placement() {
        let map = MapAt::Block {
            oracle: 3,
            part: Part::Main,
            table_bits: 3,
            block: 2,
        };

        let mut row = Row::new("block", RowKind::Plain);

        map.add(&mut row, &[e(3)], e(2)).unwrap();

        // Block 2 contains indices 4 and 5.
        for i in 0..8 {
            let expected = match i {
                4 => E::ZERO - e(4),
                5 => e(6),
                _ => E::ZERO,
            };

            assert_eq!(row.coefficient(3, Part::Main, i), expected);
        }
    }

    #[test]
    fn row_tensor_placement() {
        let map = MapAt::Row {
            oracle: 3,
            part: Part::Main,
            row_bits: 2,
            which: 1,
        };

        let mut row = Row::new("row", RowKind::Plain);

        map.add(&mut row, &[e(3)], e(2)).unwrap();

        // Row 1 occurs at indices 1 and 5.
        for i in 0..8 {
            let expected = match i {
                1 => E::ZERO - e(4),
                5 => e(6),
                _ => E::ZERO,
            };

            assert_eq!(row.coefficient(3, Part::Main, i), expected);
        }
    }

    #[test]
    fn invalid_map_shapes_rejected() {
        let mut row = Row::new("bad", RowKind::Plain);

        let bad_block = MapAt::Block {
            oracle: 0,
            part: Part::Main,
            table_bits: 3,
            block: 4,
        };

        assert!(bad_block.add(&mut row, &[E::ONE], E::ONE).is_err());

        let bad_row = MapAt::Row {
            oracle: 0,
            part: Part::Main,
            row_bits: 2,
            which: 4,
        };

        assert!(bad_row.add(&mut row, &[E::ONE], E::ONE).is_err());

        assert!(row.terms.is_empty());
    }

    #[test]
    fn point_claim_preserves_masks() {
        let claim = PointClaim {
            point: vec![e(2)],
            masks: vec![MaskTerm {
                id: id(9),
                coeff: e(5),
            }],
            value: e(27),
        };

        let row = point_row(
            claim,
            MapAt::Block {
                oracle: 3,
                part: Part::Main,
                table_bits: 1,
                block: 0,
            },
            "point",
        )
        .unwrap();

        assert_eq!(row.target, e(27));

        assert_eq!(row.coefficient(3, Part::Main, 0), E::ZERO - E::ONE);

        assert_eq!(row.coefficient(3, Part::Main, 1), e(2));

        assert_eq!(row.coefficient(7, Part::Mask, 9), e(5));
    }

    fn reduction() -> Reduction {
        Reduction {
            point: vec![e(3)],
            fresh_hp: vec![e(2), e(4)],
            old_mask_factor: e(5),
            kept_coefficients: vec![e(7)],
            row_target: e(100),
            ends: vec![e(17)],
            end_mask_factor: Some(e(11)),
        }
    }

    fn map() -> MapAt {
        MapAt::Block {
            oracle: 3,
            part: Part::Main,
            table_bits: 1,
            block: 0,
        }
    }

    #[test]
    fn psc_row_and_end_claim() {
        let out = reduce_rows(
            reduction(),
            vec![MaskTerm {
                id: id(0),
                coeff: e(3),
            }],
            vec![id(1), id(2), id(3)],
            &[map()],
            "psc",
        )
        .unwrap();

        assert_eq!(out.row.target, e(100));

        assert_eq!(out.row.coefficient(7, Part::Mask, 0), e(15));

        assert_eq!(out.row.coefficient(7, Part::Mask, 1), e(2));

        assert_eq!(out.row.coefficient(7, Part::Mask, 2), e(4));

        assert_eq!(out.row.coefficient(3, Part::Main, 0), E::ZERO - e(14));

        assert_eq!(out.row.coefficient(3, Part::Main, 1), e(21));

        assert_eq!(out.ends.len(), 1);
        assert_eq!(out.ends[0].point, [e(3)]);
        assert_eq!(out.ends[0].value, e(17));
        assert_eq!(out.ends[0].masks[0].id, id(3));
        assert_eq!(out.ends[0].masks[0].coeff, e(11));
    }

    #[test]
    fn reused_masks_rejected() {
        assert!(reduce_rows(
            reduction(),
            vec![],
            vec![id(1), id(1), id(3)],
            &[map()],
            "duplicate",
        )
        .is_err());

        assert!(reduce_rows(
            reduction(),
            vec![MaskTerm {
                id: id(1),
                coeff: E::ONE,
            }],
            vec![id(1), id(2), id(3)],
            &[map()],
            "reuse",
        )
        .is_err());
    }

    #[test]
    fn inconsistent_reduction_rejected() {
        assert!(reduce_rows(
            reduction(),
            vec![],
            vec![id(1), id(2), id(3)],
            &[],
            "bad maps",
        )
        .is_err());

        assert!(reduce_rows(reduction(), vec![], vec![id(1)], &[map()], "bad masks",).is_err());

        let mut r = reduction();
        r.end_mask_factor = Some(E::ZERO);

        assert!(reduce_rows(r, vec![], vec![id(1), id(2), id(3)], &[map()], "bad beta",).is_err());
    }

    #[test]
    fn mask_only_row() {
        let row = mask_row(
            MaskRow {
                terms: vec![MaskTerm {
                    id: id(3),
                    coeff: e(7),
                }],
                target: e(42),
            },
            "mask only",
        );

        assert!(row.terms.is_empty());
        assert_eq!(row.target, e(42));

        assert_eq!(row.coefficient(7, Part::Mask, 3), e(7));
    }
}
