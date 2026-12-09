//! Actual feed-forward projection weight claims.
//!
//! Upstream: vf_layers_check.inc, facRs(), facEw(),
//! weight claims in unsorted panel order.
//!
//! QK and embedding remain explicitly pending.
//! Never renumber the original merge claim indices.

use std::collections::{BTreeMap, BTreeSet};

use flashprove_field::Ext3 as E;

use flashprove_iop::lookup_join::JoinGeometry;

use flashprove_iop::weight_layout::{Claim, Class, Factor, Group, Layout, Shape};

use crate::lookup_public::PlacedCall;
use crate::model_panels::PanelResult;
use crate::model_stack::StackState;
use crate::model_weight_merge::{MergeView, WeightMerge};

fn eq_low(p: &[E], i: usize) -> E {
    p.iter().enumerate().fold(E::ONE, |v, (j, &x)| {
        v * if (i >> j) & 1 == 1 { x } else { E::ONE - x }
    })
}

fn eq_high(p: &[E], i: usize) -> E {
    p.iter().enumerate().fold(E::ONE, |v, (j, &x)| {
        v * if (i >> (p.len() - 1 - j)) & 1 == 1 {
            x
        } else {
            E::ONE - x
        }
    })
}

/// Policy-derived weight layout, independent of model size.
pub fn policy_layout(policy: &[u8]) -> Result<Layout, String> {
    let s = std::str::from_utf8(policy).map_err(|_| "FACTORS: policy encoding")?;

    let mut p = BTreeMap::new();
    let mut lk = None;

    for line in s.lines() {
        let w: Vec<_> = line.split_whitespace().collect();

        if w.first() == Some(&"table") {
            if w.len() != 7 || lk.is_some() {
                return Err("FACTORS: table configuration".into());
            }

            lk = Some(w[6].parse::<usize>().map_err(|e| e.to_string())?);
        } else if w.len() == 2 {
            if let Ok(v) = w[1].parse::<usize>() {
                if p.insert(w[0], v).is_some() {
                    return Err("FACTORS: duplicate policy".into());
                }
            }
        }
    }

    let n = |k: &str| {
        p.get(k)
            .copied()
            .ok_or_else(|| format!("FACTORS: missing {k}"))
    };

    let dh = n("dh")?;

    let shape = Shape {
        d_align: n("D")?,
        layers: n("L")?,
        d: n("d")?,
        dh,
        dkv: n("G")?.checked_mul(dh).ok_or("FACTORS: dkv overflow")?,
        dq: n("H")?.checked_mul(dh).ok_or("FACTORS: dq overflow")?,
        f: n("f")?,
        fe: n("fe")?,
        ne: n("NE")?,
        vocab: n("V")?,
        embedding: true,
    };

    let lk = lk.ok_or("FACTORS: missing table configuration")?;

    Ok(Layout::build(&shape, lk)?)
}

/// Preserve the existing small-model inference geometry gate.
pub fn reference_layout(policy: &[u8]) -> Result<Layout, String> {
    let lay = policy_layout(policy)?;

    if lay.lk != 11 || lay.units.len() != 66 || lay.rows != 59392 {
        return Err("FACTORS: reference weight layout".into());
    }

    Ok(lay)
}

/// Upstream facRs(G, lo0, wtot).
pub fn fr(g: &Group, rs: &[E], lo0: usize, wtot: usize) -> Result<Factor, String> {
    if g.class != Class::E
        || g.z > wtot
        || lo0.checked_add(wtot).is_none_or(|v| v > rs.len())
        || g.odd > (1_usize << (wtot - g.z))
    {
        return Err("FACTORS: FR geometry".into());
    }

    let pt = rs[lo0..lo0 + g.z].iter().rev().copied().collect();

    let p = &rs[lo0 + g.z..lo0 + wtot];

    let hv = (0..g.odd).map(|i| eq_low(p, i)).collect();

    Ok(Factor::E { hv, pt })
}

/// Upstream facEw(G, sn, x0).
pub fn fe(g: &Group, zj: &[E], pos: &[usize], x0: usize) -> Result<Factor, String> {
    if g.class != Class::E || g.z > zj.len() || x0.checked_add(g.r).is_none_or(|v| v > pos.len()) {
        return Err("FACTORS: FE geometry".into());
    }

    let split = zj.len() - g.z;
    let block = 1_usize << g.z;

    let mut hv = Vec::new();

    for h in 0..g.odd {
        let at = x0 + h * block;
        let base = pos[at];

        if base % block != 0
            || base >= (1_usize << zj.len())
            || pos[at..at + block]
                .iter()
                .enumerate()
                .any(|(i, &j)| j != base + i)
        {
            return Err("FACTORS: FE unaligned block".into());
        }

        hv.push(eq_high(&zj[..split], base >> g.z));
    }

    Ok(Factor::E {
        hv,
        pt: zj[split..].to_vec(),
    })
}

#[derive(Debug)]
pub struct IndexedClaim {
    pub index: usize,
    pub slot: u32,
    pub claim: Claim,
}

#[derive(Debug)]
pub struct ProjectionClaims {
    pub layout: Layout,
    pub claims: Vec<IndexedClaim>,
    pub missing: Vec<usize>,
    pub gamma: Vec<E>,
}

pub fn run(
    policy: &[u8],
    placed: &[PlacedCall],
    join: &JoinGeometry,
    panels: &PanelResult,
    stack: &StackState,
    merge: &WeightMerge,
) -> Result<ProjectionClaims, String> {
    run_group(policy, placed, join, panels, stack, merge.view(), 0)
}

pub fn run_group(
    policy: &[u8],
    placed: &[PlacedCall],
    join: &JoinGeometry,
    panels: &PanelResult,
    stack: &StackState,
    merge: MergeView<'_>,
    model_group: usize,
) -> Result<ProjectionClaims, String> {
    merge.validate_group(model_group)?;

    let has_embedding = model_group == 0;
    let total_claims = 32 + usize::from(has_embedding);
    let layer_base = 4 * model_group;

    let lay = policy_layout(policy)?;
    let geo = &stack.geometry;
    if model_group >= geo.layers / 4 || !geo.ne.is_power_of_two() {
        return Err("FACTORS: unsupported model group geometry".into());
    }
    let le = geo.ne.trailing_zeros() as usize;

    if merge.rm.len() != lay.lk
        || merge.claim_slots.len() != total_claims
        || merge.coefficients.len() != total_claims
        || stack.point.len() != geo.bits
    {
        return Err("FACTORS: merge geometry".into());
    }

    println!(
        "MODEL_WEIGHT_DIMENSION_OK lk={} source=policy transcript_match=1",
        lay.lk
    );

    let mut claims = Vec::new();
    let mut missing = Vec::new();
    let mut indices = BTreeSet::new();

    for p in &panels.panels {
        let Some(first) = p.weight_first else {
            continue;
        };

        // Preserve the original four QK positions.
        // They are filled by the RoPE stage.
        if p.name == "QK" {
            missing.extend(first..first + 4);
            continue;
        }

        let call = placed.get(p.call).ok_or("FACTORS: call index")?;

        let seg = call
            .segments
            .iter()
            .find(|s| s.name == p.name)
            .ok_or("FACTORS: segment name")?;

        let zj = &join.calls[p.call].columns;

        for (i, &lam) in p.layers.iter().enumerate() {
            let index = first + i;

            if index >= 32 || !indices.insert(index) {
                return Err("FACTORS: duplicate claim index".into());
            }

            let moe = lam % 2 == 1;

            let x = if p.tri {
                match p.name.as_str() {
                    "G" => 7,
                    "U" => 8,
                    "D" => 10,
                    _ => return Err("FACTORS: routed operation".into()),
                }
            } else {
                match p.name.as_str() {
                    "G" => {
                        if moe {
                            5
                        } else {
                            3
                        }
                    }
                    "U" => {
                        if moe {
                            6
                        } else {
                            4
                        }
                    }
                    "O" => 2,
                    "V" => 1,
                    "D" => 9,
                    "LR" => 11,
                    _ => return Err("FACTORS: ordinary operation".into()),
                }
            };

            let global_layer = layer_base + lam;
            let ui = lay.unit(x, global_layer as u32)?;

            let u = &lay.units[ui];

            if u.layer as usize != global_layer {
                return Err("FACTORS: incorrect global layer".into());
            }

            println!(
                "FF_WEIGHT_UNIT model_group={} index={} local_layer={} global_layer={} unit={} x={} first={} rows={}",
                model_group,
                index,
                lam,
                global_layer,
                ui,
                x,
                u.off,
                u.rows,
            );

            let wk = p.wy;

            let mut factors = Vec::new();

            for g in &u.groups {
                let f = match g.name {
                    "kk" => fr(g, &stack.point, 0, wk)?,

                    "e" => fr(g, &stack.point, wk, le)?,

                    "x" => {
                        let x0 = if p.tri && p.name != "D" { geo.fe } else { 0 };

                        fe(g, zj, &seg.positions, x0)?
                    }

                    _ => return Err("FACTORS: unknown projection group".into()),
                };

                factors.push(f);
            }

            let claim = Claim { unit: ui, factors };

            claim.validate(&lay)?;

            let slot = merge.claim_slots[index];

            if slot != stack.weights + index as u32 {
                return Err("FACTORS: claim slot order".into());
            }

            println!(
                "MODEL_WEIGHT_FACTOR index={} slot={} X={} layer={} unit={} groups={} rows={}",
                index,
                slot,
                x,
                lam,
                ui,
                u.groups.len(),
                u.rows
            );

            claims.push(IndexedClaim { index, slot, claim });
        }
    }

    // Embedding belongs only to G0.
    if has_embedding {
        missing.push(32);
    }

    claims.sort_by_key(|c| c.index);
    missing.sort_unstable();

    let expected_missing: Vec<usize> = (28..total_claims).collect();

    if claims.len() != 28 || missing != expected_missing {
        return Err(format!(
            "FACTORS: claim inventory actual={} missing={missing:?}",
            claims.len()
        ));
    }

    for &i in &missing {
        if !indices.insert(i) {
            return Err("FACTORS: missing-index collision".into());
        }
    }

    if indices.len() != total_claims {
        return Err("FACTORS: incomplete claim partition".into());
    }

    let mut gamma = vec![E::ZERO; lay.rows];

    for c in &claims {
        let reduced = c
            .claim
            .reduce(&lay, merge.rm, merge.coefficients[c.index])?;

        println!(
            "MODEL_WEIGHT_REDUCED index={} unit={} ka={:?}",
            c.index, c.claim.unit, reduced.ka
        );

        reduced.accumulate(&lay, &mut gamma)?;
    }

    let nonzero = gamma.iter().filter(|&&v| v != E::ZERO).count();

    if nonzero == 0 {
        return Err("FACTORS: empty gamma".into());
    }

    println!(
        "MODEL_WEIGHT_FACTORS_OK constructed=28 pending={} total={}",
        missing.len(),
        total_claims,
    );

    println!("MODEL_WEIGHT_PENDING_INDICES={missing:?}");

    println!(
        "MODEL_GAMMA_PARTIAL rows={} nonzero={} claims=28",
        gamma.len(),
        nonzero
    );

    println!(
        "FF_PROJECTION_FACTORS model_group={} layer_base={} constructed={} pending={} total={} rows={} nonzero={}",
        model_group,
        layer_base,
        claims.len(),
        missing.len(),
        total_claims,
        gamma.len(),
        nonzero,
    );

    println!("MODEL_GAMMA_SCOPE=PARTIAL_WEIGHT_FACTORS_PENDING");

    Ok(ProjectionClaims {
        layout: lay,
        claims,
        missing,
        gamma,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use flashprove_field::Fp;

    fn e(n: u64) -> E {
        E::from_base(Fp::from_canonical(n).unwrap())
    }

    #[test]
    fn exact_fr_coordinate_order() {
        let g = Group::new("kk", 4, Class::E, false).unwrap();

        let p = [e(2), e(3), e(5)];

        let Factor::E { hv, pt } = fr(&g, &p, 0, 3).unwrap() else {
            panic!("expected E factor");
        };

        assert_eq!(pt, vec![e(3), e(2)]);
        assert_eq!(hv, vec![E::ONE - e(5)]);
    }

    #[test]
    fn exact_fe_aligned_block() {
        let g = Group::new("x", 4, Class::E, true).unwrap();

        let p = [e(2), e(3), e(5)];

        let Factor::E { hv, pt } = fe(&g, &p, &[4, 5, 6, 7], 0).unwrap() else {
            panic!("expected E factor");
        };

        assert_eq!(hv, vec![e(2)]);
        assert_eq!(pt, vec![e(3), e(5)]);
    }

    #[test]
    fn fe_matches_direct_coordinates() {
        let g = Group::new("x", 8, Class::E, true).unwrap();

        let p = [e(2), e(3), e(5), e(7)];
        let pos: Vec<_> = (8..16).collect();

        let Factor::E { hv, pt } = fe(&g, &p, &pos, 0).unwrap() else {
            panic!("expected E factor");
        };

        for j in 0..8 {
            assert_eq!(hv[0] * eq_high(&pt, j), eq_high(&p, 8 + j));
        }
    }

    #[test]
    fn invalid_fe_alignment_rejected() {
        let g = Group::new("x", 4, Class::E, true).unwrap();

        let p = [e(2), e(3), e(5)];

        assert!(fe(&g, &p, &[1, 2, 3, 4], 0).is_err());

        assert!(fe(&g, &p, &[4, 6, 5, 7], 0).is_err());
    }

    #[test]
    fn invalid_fr_geometry_rejected() {
        let g = Group::new("kk", 8, Class::E, false).unwrap();

        assert!(fr(&g, &[E::ONE; 2], 0, 2).is_err());
    }
}
