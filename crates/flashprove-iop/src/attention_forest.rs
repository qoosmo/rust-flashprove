//! Attention lookup call geometry.
//!
//! Upstream:
//! verifier/src/vf_attention_shape.h
//! AFork::segB(), AFork::shape(), APiece.
//!
//! Pinned revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! This module constructs geometry and public padding.
//! Full policy validation and table generation remain
//! responsibilities of the caller.

use std::collections::BTreeSet;

use flashprove_field::Fp;

use crate::lookup_forest::{CallSpec, Forest};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Segment {
    RM,
    RD,
    FM,
    FD,
    WL,
    WH,
    IX,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    KR,
    KFD,
    R16,
    WH,
}

impl Kind {
    pub fn allows(self, s: Segment) -> bool {
        matches!(
            (self, s),
            (Self::KR, Segment::RM | Segment::RD)
                | (Self::KFD, Segment::FM | Segment::FD)
                | (Self::R16, Segment::WL | Segment::IX)
                | (Self::WH, Segment::WH)
        )
    }

    fn by_shift(self) -> bool {
        matches!(self, Self::KR | Self::KFD)
    }
}

#[derive(Debug, Clone)]
pub struct Geometry {
    pub lt: u32,
    pub lb: u32,
    pub lgk: u32,
    pub ldh: u32,
    pub heads: u64,
    pub shifts: Vec<u32>,
    pub nmin: u32,
    pub kfd: u32,
}

impl Geometry {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(2..=16).contains(&self.lt) || self.lb > self.lt - 2 || self.lgk > 16 || self.ldh > 16 {
            return Err("ATT FOREST: invalid dimensions");
        }

        let g = 1_u64 << self.lgk;

        if self.heads == 0 || self.heads % g != 0 || self.heads > 65536 {
            return Err("ATT FOREST: invalid head geometry");
        }

        if self.shifts.is_empty()
            || !self.shifts.len().is_power_of_two()
            || self.shifts.len() > 256
            || self.shifts.iter().any(|&s| !(4..=12).contains(&s))
        {
            return Err("ATT FOREST: invalid layer shifts");
        }

        if !(10..=44).contains(&self.nmin) || !(8..=16).contains(&self.kfd) {
            return Err("ATT FOREST: invalid lookup bounds");
        }

        Ok(())
    }

    pub fn query_heads(&self) -> u64 {
        self.heads >> self.lgk
    }

    pub fn bits(&self, s: Segment) -> u32 {
        match s {
            Segment::RM | Segment::FM => self.lgk + 2 * self.lt - 1,
            Segment::RD | Segment::FD => self.lgk + self.lt + self.lb,
            Segment::WL => 1 + self.lgk + self.lt + self.ldh,
            Segment::WH => self.lgk + self.lt + self.ldh,
            Segment::IX => self.lgk + self.lt,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Line {
    pub name: String,
    pub kind: Kind,
    pub segments: Vec<Segment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    pub segment: Segment,
    pub layer: usize,
    pub head: u64,
    pub bits: u32,
    pub offset: u64,
}

#[derive(Debug, Clone)]
pub struct Call {
    pub name: String,
    pub kind: Kind,
    pub shift: u32,
    pub pieces: Vec<Piece>,
    pub total: u64,
    pub n: u32,
    pub k: u32,
}

impl Call {
    pub fn padding(&self) -> u64 {
        (1_u64 << self.n) - self.total
    }

    pub fn spec(&self, t0: u64, padding_key: Fp) -> Result<CallSpec, &'static str> {
        if t0 >= (1_u64 << self.k) {
            return Err("ATT FOREST: padding row out of range");
        }

        Ok(CallSpec {
            n: self.n,
            k: self.k,
            t0,
            padding_key,
        })
    }
}

/// Expand policy call lines and place their pieces.
///
/// The stable sort is part of the proof format:
/// equal-size pieces retain segment/layer/head order.
pub fn expand(geometry: &Geometry, lines: &[Line]) -> Result<Vec<Call>, &'static str> {
    geometry.validate()?;

    let mut seen = BTreeSet::new();
    let mut names = BTreeSet::new();

    for line in lines {
        if line.name.is_empty() || line.segments.is_empty() || !names.insert(&line.name) {
            return Err("ATT FOREST: invalid call line");
        }

        for &s in &line.segments {
            if !line.kind.allows(s) || !seen.insert(s) {
                return Err("ATT FOREST: invalid segment assignment");
            }
        }
    }

    if seen.len() != 7 {
        return Err("ATT FOREST: missing segment");
    }

    let shifts: BTreeSet<_> = geometry.shifts.iter().copied().collect();

    let mut calls = Vec::new();

    for line in lines {
        let expanded: Vec<u32> = if line.kind.by_shift() {
            shifts.iter().copied().collect()
        } else {
            vec![0]
        };

        for sh in expanded {
            let name = if line.kind.by_shift() && shifts.len() > 1 {
                format!("{}{sh}", line.name)
            } else {
                line.name.clone()
            };

            let mut pieces = Vec::new();

            for &segment in &line.segments {
                let bits = geometry.bits(segment);

                if bits > 44 {
                    return Err("ATT FOREST: piece too large");
                }

                for (layer, &ls) in geometry.shifts.iter().enumerate() {
                    if line.kind.by_shift() && ls != sh {
                        continue;
                    }

                    for head in 0..geometry.query_heads() {
                        pieces.push(Piece {
                            segment,
                            layer,
                            head,
                            bits,
                            offset: 0,
                        });
                    }
                }
            }

            // Stable decreasing-size placement.
            pieces.sort_by_key(|p| std::cmp::Reverse(p.bits));

            let mut total = 0_u64;

            for p in &mut pieces {
                let size = 1_u64 << p.bits;

                if total % size != 0 {
                    return Err("ATT FOREST: unaligned piece");
                }

                p.offset = total;

                total = total
                    .checked_add(size)
                    .ok_or("ATT FOREST: key count overflow")?;
            }

            if total == 0 {
                return Err("ATT FOREST: empty expanded call");
            }

            let n = crate::code::ceil_log2(total).max(geometry.nmin);

            if n > 44 {
                return Err("ATT FOREST: call too large");
            }

            let k = if line.kind == Kind::KFD {
                geometry.kfd
            } else {
                16
            };

            calls.push(Call {
                name,
                kind: line.kind,
                shift: sh,
                pieces,
                total,
                n,
                k,
            });
        }
    }

    if calls.len() > 12 {
        return Err("ATT FOREST: too many expanded calls");
    }

    let mut expanded_names = BTreeSet::new();

    if calls.iter().any(|c| !expanded_names.insert(&c.name)) {
        return Err("ATT FOREST: duplicate expanded name");
    }

    Ok(calls)
}

/// Build the existing Forest from independently
/// generated public table padding rows.
///
/// Unlike the layer segment, the attention segment's
/// public padding is the suffix of each call.
pub fn forest(
    calls: &[Call],
    padding_rows: &[(u64, Fp)],
    lid: u32,
) -> Result<Forest, &'static str> {
    if calls.len() != padding_rows.len() {
        return Err("ATT FOREST: padding inventory mismatch");
    }

    let specs = calls
        .iter()
        .zip(padding_rows)
        .map(|(c, &(t0, key))| c.spec(t0, key))
        .collect::<Result<Vec<_>, _>>()?;

    let mut f = Forest::new(&specs, lid)?;

    for (q, c) in calls.iter().enumerate() {
        f.add_padding(q, c.total, c.padding())?;
    }

    f.validate_padding()?;

    let expected = calls.iter().try_fold(f.empty_keys(), |s, c| {
        s.checked_add(c.padding())
            .ok_or("ATT FOREST: padding overflow")
    })?;

    if f.padding_count()? != expected {
        return Err("ATT FOREST: padding total mismatch");
    }

    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Ext3 as E;

    fn geometry() -> Geometry {
        Geometry {
            lt: 6,
            lb: 2,
            lgk: 1,
            ldh: 7,
            heads: 4,
            shifts: vec![6, 8, 6, 8],
            nmin: 20,
            kfd: 16,
        }
    }

    fn lines() -> Vec<Line> {
        vec![
            Line {
                name: "R".into(),
                kind: Kind::KR,
                segments: vec![Segment::RD, Segment::RM],
            },
            Line {
                name: "F".into(),
                kind: Kind::KFD,
                segments: vec![Segment::FM, Segment::FD],
            },
            Line {
                name: "W".into(),
                kind: Kind::R16,
                segments: vec![Segment::WL, Segment::IX],
            },
            Line {
                name: "H".into(),
                kind: Kind::WH,
                segments: vec![Segment::WH],
            },
        ]
    }

    #[test]
    fn exact_segment_dimensions() {
        let g = geometry();

        assert_eq!(g.bits(Segment::RM), 12);
        assert_eq!(g.bits(Segment::RD), 9);
        assert_eq!(g.bits(Segment::FM), 12);
        assert_eq!(g.bits(Segment::FD), 9);
        assert_eq!(g.bits(Segment::WL), 15);
        assert_eq!(g.bits(Segment::WH), 14);
        assert_eq!(g.bits(Segment::IX), 7);
    }

    #[test]
    fn exact_shift_expansion() {
        let c = expand(&geometry(), &lines()).unwrap();

        let names: Vec<_> = c.iter().map(|c| c.name.as_str()).collect();

        assert_eq!(names, ["R6", "R8", "F6", "F8", "W", "H"]);

        assert_eq!(c[0].shift, 6);
        assert_eq!(c[1].shift, 8);
        assert_eq!(c[4].shift, 0);
    }

    #[test]
    fn exact_stable_piece_order() {
        let c = expand(&geometry(), &lines()).unwrap();

        let p = &c[0].pieces;

        assert_eq!(p.len(), 8);

        assert_eq!(p[0].segment, Segment::RM);
        assert_eq!(p[0].layer, 0);
        assert_eq!(p[0].head, 0);
        assert_eq!(p[0].offset, 0);

        assert_eq!(p[1].head, 1);
        assert_eq!(p[1].offset, 4096);

        assert_eq!(p[2].layer, 2);
        assert_eq!(p[2].offset, 8192);

        assert_eq!(p[4].segment, Segment::RD);
        assert_eq!(p[4].offset, 16384);

        assert_eq!(c[0].total, 18432);
        assert_eq!(c[0].n, 20);
    }

    #[test]
    fn exact_suffix_padding() {
        let c = expand(&geometry(), &lines()).unwrap();

        // Synthetic table keys: this test is
        // about geometry, not real KFD tables.
        let pad = vec![(0, Fp::ZERO); c.len()];

        let f = forest(&c, &pad, 24).unwrap();

        for (q, call) in c.iter().enumerate() {
            assert_eq!(f.iota[q], 0);
            assert_eq!(f.public[f.first[q]], call.padding());
        }

        let total: u64 = c.iter().map(Call::padding).sum();

        assert_eq!(f.padding_count().unwrap(), total + f.empty_keys());
    }

    #[test]
    fn padding_factor_matches_call_products() {
        let calls = expand(&geometry(), &lines()).unwrap();

        let rows: Vec<_> = calls
            .iter()
            .enumerate()
            .map(|(i, _)| (0, Fp::from_canonical(i as u64).unwrap()))
            .collect();

        let f = forest(&calls, &rows, 24).unwrap();

        let theta = E::from_base(Fp::from_canonical(17).unwrap());

        let alpha = E::from_base(Fp::from_canonical(31).unwrap());

        use crate::lookup_forest::pow;

        let mut direct = pow(alpha - f.pad_key(0, theta).unwrap(), f.empty_keys());

        for (q, c) in calls.iter().enumerate() {
            direct *= pow(alpha - f.pad_key(q, theta).unwrap(), c.padding());
        }

        assert_eq!(f.padding_factor(theta, alpha).unwrap(), direct);
    }

    #[test]
    fn duplicate_segment_rejected() {
        let mut l = lines();

        l[0].segments.push(Segment::RM);

        assert!(expand(&geometry(), &l).is_err());
    }

    #[test]
    fn wrong_table_kind_rejected() {
        let mut l = lines();

        l[0].kind = Kind::R16;

        assert!(expand(&geometry(), &l).is_err());
    }

    #[test]
    fn missing_segment_rejected() {
        let mut l = lines();

        l[2].segments.pop();

        assert!(expand(&geometry(), &l).is_err());
    }

    #[test]
    fn single_shift_has_no_suffix() {
        let mut g = geometry();

        g.shifts = vec![6; 4];

        let c = expand(&g, &lines()).unwrap();

        assert_eq!(c.len(), 4);
        assert_eq!(c[0].name, "R");
        assert_eq!(c[1].name, "F");
    }

    #[test]
    fn invalid_padding_inventory_rejected() {
        let c = expand(&geometry(), &lines()).unwrap();

        assert!(forest(&c, &[], 24).is_err());

        let rows = vec![(65536, Fp::ZERO); c.len()];

        assert!(forest(&c, &rows, 24).is_err());
    }
}
