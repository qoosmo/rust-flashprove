//! Attention KR and KFD score reductions.
//!
//! Upstream:
//! verifier/src/vf_attention_check.h:
//! Steps 3 and 4, PlaneClaim, KF, sc3Row.
//!
//! Pinned revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! These are outstanding relations.
//! Record-plane and Q/K array ties remain mandatory.

use flashprove_field::Ext3 as E;

use flashprove_iop::attention_forest::{Kind, Segment};

use flashprove_iop::attention_sc::{reduce_sc3, Sc3, Sc3Shape};

use flashprove_iop::hidden::Affine;

use flashprove_iop::lookup_tables::eq_table;

use crate::attention_lookup::{A0Leaves, WeightedPiece};

use crate::lookup_levels::LookupState;
use crate::psc_channel::PscChannel;
use crate::ChainWalk;

#[derive(Debug)]
pub struct PieceWeight {
    pub layer: usize,
    pub head: u64,
    pub weight: E,
}

#[derive(Debug)]
pub struct PlaneClaim {
    pub call: usize,
    pub segment: Segment,
    pub point: Vec<E>,
    pub pieces: Vec<PieceWeight>,
    pub first_slot: u32,
    pub planes: usize,
}

impl PlaneClaim {
    pub fn value(&self, plane: usize) -> Result<Affine, &'static str> {
        if plane >= self.planes {
            return Err("A0 SCORE: plane index");
        }

        Ok(Affine::slot(self.first_slot + plane as u32))
    }
}

#[derive(Debug)]
pub struct ScoreClaim {
    pub plane_claim: usize,
    pub segment: Segment,
    pub first_slot: u32,
    pub zg: Vec<E>,
    pub zp: Vec<E>,
    pub zs: Vec<E>,
    pub zi_tile: Vec<E>,
    pub zi: Vec<E>,
    pub zj: Vec<E>,
    pub wi: Vec<E>,
    pub weights: Vec<E>,
    pub sc: Sc3,
}

pub struct A0Scores {
    pub attention: A0Leaves,
    pub planes: Vec<PlaneClaim>,
    pub scores: Vec<ScoreClaim>,
}

/// Equality MLE between two extension-field points.
pub fn eq_points(x: &[E], y: &[E]) -> Result<E, &'static str> {
    if x.len() != y.len() {
        return Err("A0 SCORE: equality dimension");
    }

    Ok(x.iter().zip(y).fold(E::ONE, |s, (&a, &b)| {
        s * (a * b + (E::ONE - a) * (E::ONE - b))
    }))
}

fn ones(x: &[E]) -> E {
    x.iter().copied().fold(E::ONE, |s, v| s * v)
}

/// AFork::cover(): off-diagonal tile placement.
pub fn cover(nt: usize, p: usize, sg: usize) -> Result<(usize, usize), &'static str> {
    if nt < 4 || !nt.is_power_of_two() || p >= nt / 2 || sg >= nt - 1 {
        return Err("A0 SCORE: invalid tile");
    }

    let (i, j) = if sg < p {
        (p, sg)
    } else {
        (nt - 1 - p, sg - p)
    };

    if i >= nt || j >= i {
        return Err("A0 SCORE: invalid tile image");
    }

    Ok((i, j))
}

pub fn row_tile_weights(zp: &[E], zs: &[E]) -> Result<Vec<E>, &'static str> {
    if zs.len() < 2 || zp.len() + 1 != zs.len() || zs.len() > 16 {
        return Err("A0 SCORE: tile geometry");
    }

    let ep = eq_table(zp)?;
    let es = eq_table(zs)?;

    let nt = es.len();

    let mut wi = vec![E::ZERO; nt];

    for (p, &wp) in ep.iter().enumerate() {
        for (sg, &ws) in es[..nt - 1].iter().enumerate() {
            let (i, _) = cover(nt, p, sg)?;

            wi[i] += wp * ws;
        }
    }

    let total = wi.iter().copied().fold(E::ZERO, |s, v| s + v);

    if total != E::ONE - ones(zs) {
        return Err("A0 SCORE: tile weight partition");
    }

    Ok(wi)
}

struct ScoreGeometry {
    zg: Vec<E>,
    zp: Vec<E>,
    zs: Vec<E>,
    zi_tile: Vec<E>,
    zi: Vec<E>,
    zj: Vec<E>,
    ldh: usize,
}

impl ScoreGeometry {
    fn new(
        point: &[E],
        segment: Segment,
        lgk: usize,
        lnt: usize,
        lb: usize,
        ldh: usize,
    ) -> Result<Self, &'static str> {
        if lnt < 2 {
            return Err("A0 SCORE: tile dimension");
        }

        let nt_bits = match segment {
            Segment::FM => 2 * lnt - 1,
            Segment::FD => lnt,
            _ => return Err("A0 SCORE: wrong segment"),
        };

        if point.len() != lgk + nt_bits + 2 * lb {
            return Err("A0 SCORE: inner point length");
        }

        let zg = point[..lgk].to_vec();

        let mut zp = Vec::new();
        let mut zs = Vec::new();
        let mut zi_tile = Vec::new();

        let mut at = lgk;

        if segment == Segment::FM {
            zp = point[at..at + lnt - 1].to_vec();

            at += lnt - 1;

            zs = point[at..at + lnt].to_vec();

            at += lnt;
        } else {
            zi_tile = point[at..at + lnt].to_vec();

            at += lnt;
        }

        let zi = point[at..at + lb].to_vec();

        at += lb;

        let zj = point[at..].to_vec();

        Ok(Self {
            zg,
            zp,
            zs,
            zi_tile,
            zi,
            zj,
            ldh,
        })
    }

    fn variables(&self) -> usize {
        self.zg.len() + self.zp.len() + self.zs.len() + self.zi_tile.len() + self.ldh
    }

    fn factor(&self, r: &[E]) -> Result<E, &'static str> {
        if r.len() != self.variables() {
            return Err("A0 SCORE: endpoint dimension");
        }

        let g = self.zg.len();

        let mut f = eq_points(&self.zg, &r[..g])?;

        if !self.zs.is_empty() {
            let p = self.zp.len();

            let s = self.zs.len();

            let rp = &r[g..g + p];

            let rs = &r[g + p..g + p + s];

            f *= eq_points(&self.zp, rp)?;

            f *= eq_points(&self.zs, rs)? - ones(&self.zs) * ones(rs);
        } else {
            let i = self.zi_tile.len();

            f *= eq_points(&self.zi_tile, &r[g..g + i])?;
        }

        Ok(f)
    }

    fn wi(&self) -> Result<Vec<E>, &'static str> {
        if !self.zs.is_empty() {
            row_tile_weights(&self.zp, &self.zs)
        } else {
            eq_table(&self.zi_tile)
        }
    }
}

/// Read claimsIn values immediately preceding
/// the next PSC epsilon scalar.
///
/// Several upstream trRead calls can occupy a
/// single physical transcript message.
fn read_prefix(
    context: crate::attention_lookup::AttentionContext,
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    count: usize,
) -> Result<u32, String> {
    let r = chain
        .rounds
        .get(state.at)
        .ok_or("A0 SCORE: missing claim prefix")?;

    if r.name != "PSC epsilon" || r.message_bytes != (count + 1) * 24 {
        return Err(format!(
            "A0 SCORE: round {} expected epsilon with {} prefix scalars, got {} bytes={}",
            r.round, count, r.name, r.message_bytes,
        ));
    }

    let first = state.next_slot;

    let end = r
        .message_offset
        .checked_add(count * 24)
        .ok_or("A0 SCORE: prefix overflow")?;

    let raw = proof
        .get(r.message_offset..end)
        .ok_or("A0 SCORE: prefix bounds")?;

    let values = raw
        .chunks_exact(24)
        .map(|b| E::from_le_bytes(b).map_err(|_| "A0 SCORE: noncanonical claim"))
        .collect::<Result<Vec<_>, _>>()?;

    for (j, v) in values.into_iter().enumerate() {
        state.slots.hide(first + j as u32, v, E::ONE)?;
    }

    state.next_slot += count as u32;

    println!(
        "{}_SCORE_PREFIX round={} first={} count={} next_slot={}",
        context.name(),
        r.round,
        first,
        count,
        state.next_slot,
    );

    Ok(first)
}

fn piece_weights(
    pieces: &[WeightedPiece],
    segment: Segment,
) -> Result<(Vec<E>, Vec<PieceWeight>), String> {
    let mut selected: Vec<_> = pieces.iter().filter(|p| p.segment == segment).collect();

    selected.sort_by_key(|p| (p.layer, p.head));

    let point = selected
        .first()
        .ok_or("A0 SCORE: missing pieces")?
        .point
        .clone();

    let mut weights = Vec::new();

    for p in selected {
        if p.point != point {
            return Err("A0 SCORE: inconsistent inner point".into());
        }

        weights.push(PieceWeight {
            layer: p.layer,
            head: p.head,
            weight: p.weight,
        });
    }

    if weights
        .windows(2)
        .any(|w| (w[0].layer, w[0].head) >= (w[1].layer, w[1].head))
    {
        return Err("A0 SCORE: duplicate piece".into());
    }

    Ok((point, weights))
}

pub fn run(proof: &[u8], chain: &ChainWalk, mut attention: A0Leaves) -> Result<A0Scores, String> {
    let context = attention.lookup.context;

    let state = &mut attention.lookup.state;

    let v = attention.lookup.public.forest.key_variables() as usize;
    let d = attention.lookup.public.forest.table_variables() as usize;
    let initial_slots = 187 + v * (v + 4) + d * (d + 14) + 4 * d + 20;
    let initial_equations = 32 + v + d;
    let initial_at = state.at;
    let mut expected_slots = initial_slots;
    let mut expected_rounds = 0usize;

    if state.next_slot as usize != initial_slots || state.equations.len() != initial_equations {
        return Err("A0 SCORE: invalid entry state".into());
    }

    let public = &attention.lookup.public;

    let g = &public.geometry;

    let lgk = g.lgk as usize;
    let lnt = (g.lt - g.lb) as usize;
    let lb = g.lb as usize;
    let ldh = g.ldh as usize;

    let np = g.shifts.len() * g.query_heads() as usize;

    if np == 0 || np > 1024 {
        return Err("A0 SCORE: pair count".into());
    }

    let mut planes = Vec::new();

    let mut scores = Vec::new();

    // All KR claims precede the first score PSC.
    let mut kr = Vec::new();

    for (q, c) in public.calls.iter().enumerate() {
        if c.kind != Kind::KR {
            continue;
        }

        for segment in [Segment::RM, Segment::RD] {
            if !c.pieces.iter().any(|p| p.segment == segment) {
                continue;
            }

            let (point, pieces) = piece_weights(&attention.call_points[q].pieces, segment)?;

            if pieces.len() != np {
                return Err("A0 SCORE: KR piece inventory".into());
            }

            kr.push((q, segment, point, pieces));
        }
    }

    if kr.len() != 2 {
        return Err("A0 SCORE: KR inventory".into());
    }

    let mut first_score = true;

    for (q, c) in public.calls.iter().enumerate() {
        if c.kind != Kind::KFD {
            continue;
        }

        for segment in [Segment::FM, Segment::FD] {
            if !c.pieces.iter().any(|p| p.segment == segment) {
                continue;
            }

            let (point, pieces) = piece_weights(&attention.call_points[q].pieces, segment)?;

            if pieces.len() != np {
                return Err("A0 SCORE: KFD piece inventory".into());
            }

            let shape = ScoreGeometry::new(&point, segment, lgk, lnt, lb, ldh)?;

            let first_slot = if first_score {
                // KR RM: 3
                // KR RD: 3
                // KFD FM: 7
                // epsilon hiding sum: 1
                let first = read_prefix(context, proof, chain, state, 3 * kr.len() + 7)?;

                for (j, (call, seg, point, pieces)) in kr.drain(..).enumerate() {
                    planes.push(PlaneClaim {
                        call,
                        segment: seg,
                        point,
                        pieces,
                        first_slot: first + 3 * j as u32,
                        planes: 3,
                    });
                }

                first_score = false;

                first + 6
            } else {
                read_prefix(context, proof, chain, state, 7)?
            };

            let variables = shape.variables();

            let expected = lgk
                + ldh
                + if segment == Segment::FM {
                    2 * lnt - 1
                } else {
                    lnt
                };

            expected_slots += 7 + flashprove_iop::attention_sc::sc3_slots(variables, np)?;
            if scores.is_empty() {
                expected_slots += 6;
            }
            expected_rounds += variables + 3;

            if variables != expected {
                return Err("A0 SCORE: variable count".into());
            }

            let start = Affine::slot(first_slot + 6);

            let mut channel = PscChannel::new(proof, chain, state.at)?;

            let mut weights = Vec::new();

            let sc = reduce_sc3(
                &mut channel,
                &mut state.slots,
                state.next_slot,
                &start,
                Sc3Shape {
                    variables,
                    pairs: pieces.len(),
                },
                |r| {
                    let f = shape.factor(r)?;

                    weights = pieces.iter().map(|p| p.weight * f).collect();

                    Ok(weights.clone())
                },
            )?;

            state.next_slot = sc.next_slot;

            state.at = channel.next_index();

            // Keep the PSC relation with its semantic
            // claim object. Do not insert it into the
            // ordered batch before the source-plane
            // and endpoint ties are reconstructed.
            let row = state.slots.materialize(&sc.row)?;

            if row.coefficients.is_empty() {
                return Err("A0 SCORE: empty PSC relation".into());
            }

            let wi = shape.wi()?;

            let plane_claim = planes.len();

            planes.push(PlaneClaim {
                call: q,
                segment,
                point,
                pieces,
                first_slot,
                planes: 5,
            });

            println!("{}_SCORE_SC3 segment={segment:?} vars={} pairs={} first_slot={} endpoint_first={} next_slot={} next_round={} mask_terms={} constant={:?}", context.name(),
                variables,
                np,
                first_slot,
                sc.end_first,
                state.next_slot,
                state.at + 1,
                row.coefficients.len(),
                row.constant,
            );

            let group = context.name();
            if std::env::var_os(format!("FP_MIG01_{group}_SCORE_TRACE")).is_some() {
                let e = scores.len();
                let emit = |kind: &str, j: usize, value: E| {
                    let [a, b, c] = value.0.map(flashprove_field::Fp::value);
                    println!("{group}_SCORE_VALUE {kind} {e} {j} {a} {b} {c}");
                };
                println!(
                    "{group}_SCORE_CURSOR {e} {first_slot} {} {} {} {}",
                    sc.end_first,
                    sc.next_slot,
                    state.at + 1,
                    sc.pairs
                );
                emit("constant", 0, sc.row.constant);
                for (&j, &value) in &sc.row.slots {
                    emit("slot", j as usize, value);
                }
                for (kind, values) in [("point", &sc.point), ("tile", &wi), ("weight", &weights)] {
                    for (j, &value) in values.iter().enumerate() {
                        emit(kind, j, value);
                    }
                }
                for j in sc.end_first..sc.next_slot {
                    emit(
                        "endpoint",
                        (j - sc.end_first) as usize,
                        state.slots.shown(j)?,
                    );
                }
            }

            scores.push(ScoreClaim {
                plane_claim,
                segment,
                first_slot,
                zg: shape.zg,
                zp: shape.zp,
                zs: shape.zs,
                zi_tile: shape.zi_tile,
                zi: shape.zi,
                zj: shape.zj,
                wi,
                weights,
                sc,
            });
        }
    }

    if planes.len() != 4
        || scores.len() != 2
        || state.next_slot as usize != expected_slots
        || state.at != initial_at + expected_rounds
        || state.equations.len() != initial_equations
    {
        return Err(format!(
            "A0 SCORE: final inventory planes={} scores={} slots={} next_round={} equations={}",
            planes.len(),
            scores.len(),
            state.next_slot,
            state.at + 1,
            state.equations.len(),
        ));
    }

    state.slots.require_initialized(state.next_slot as usize)?;

    for p in &planes {
        println!(
            "{}_SCORE_PLANE call={} segment={:?} first={} planes={} pieces={} point_bits={}",
            context.name(),
            p.call,
            p.segment,
            p.first_slot,
            p.planes,
            p.pieces.len(),
            p.point.len(),
        );
    }

    println!(
        "{}_SCORE_HANDOFF planes={} sumchecks={} slots={} next_round={}",
        context.name(),
        planes.len(),
        scores.len(),
        state.next_slot,
        state.at + 1,
    );

    println!("{}_KR_CLAIMS_NATIVE=PASS", context.name());
    println!("{}_KFD_SC3_NATIVE=PASS", context.name());
    println!("{}_SCORE_ARRAY_TIES=PENDING", context.name());

    Ok(A0Scores {
        attention,
        planes,
        scores,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn exact_off_diagonal_cover() {
        for nt in [4, 8, 16, 32] {
            let mut seen = BTreeSet::new();

            for p in 0..nt / 2 {
                for sg in 0..nt - 1 {
                    let (i, j) = cover(nt, p, sg).unwrap();

                    assert!(j < i);
                    assert!(seen.insert((i, j)));
                }
            }

            let expected: BTreeSet<_> = (0..nt).flat_map(|i| (0..i).map(move |j| (i, j))).collect();

            assert_eq!(seen, expected);
        }
    }

    #[test]
    fn invalid_tile_rejected() {
        assert!(cover(3, 0, 0).is_err());
        assert!(cover(4, 2, 0).is_err());
        assert!(cover(4, 0, 3).is_err());
    }

    #[test]
    fn unused_final_slot_excluded() {
        let zp = [E::ONE];
        let zs = [E::ONE, E::ONE];

        let wi = row_tile_weights(&zp, &zs).unwrap();

        assert_eq!(wi, vec![E::ZERO; 4]);
    }

    #[test]
    fn exact_boolean_tile_weights() {
        let zp = [E::ZERO];
        let zs = [E::ZERO, E::ONE];

        let wi = row_tile_weights(&zp, &zs).unwrap();

        assert_eq!(wi, [E::ZERO, E::ZERO, E::ZERO, E::ONE]);
    }

    #[test]
    fn score_dimensions() {
        let m = ScoreGeometry::new(&[E::ZERO; 12], Segment::FM, 1, 2, 4, 7).unwrap();

        let d = ScoreGeometry::new(&[E::ZERO; 11], Segment::FD, 1, 2, 4, 7).unwrap();

        assert_eq!(m.variables(), 11);
        assert_eq!(d.variables(), 10);
    }

    #[test]
    fn equality_dimension_rejected() {
        assert!(eq_points(&[E::ONE], &[E::ONE; 2],).is_err());
    }

    #[test]
    fn score_factor_excludes_final_slot() {
        let mut z = vec![E::ZERO; 12];

        z[2] = E::ONE;
        z[3] = E::ONE;

        let m = ScoreGeometry::new(&z, Segment::FM, 1, 2, 4, 7).unwrap();

        let mut r = vec![E::ZERO; 11];

        r[2] = E::ONE;
        r[3] = E::ONE;

        assert_eq!(m.factor(&r).unwrap(), E::ZERO);
    }
}
