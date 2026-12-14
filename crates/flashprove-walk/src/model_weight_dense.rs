//! Dense QK/RoPE and embedding factors.
//!
//! Upstream:
//! cp_verify.cpp: ropeC()
//! vf_layers_check.inc: AH, lfc, kap, embedding
//!
//! RoPE table digest equivalence and authenticated
//! request-token extraction remain external gates.

use flashprove_field::{Ext3 as E, Fp};

use flashprove_iop::lookup_join::JoinGeometry;
use flashprove_iop::lookup_tables::eq_table;
use flashprove_iop::model_access::LayerScales;
use flashprove_iop::weight_layout::{Claim, Factor, Layout};

use crate::lookup_public::PlacedCall;
use crate::model_stack::StackState;
use crate::model_token::TokenState;
use crate::model_weight_factors::{fr, IndexedClaim, ProjectionClaims};
use crate::model_weight_merge::{MergeView, WeightMerge};

fn signed(n: i64) -> E {
    let v = E::from_base(Fp::from_canonical(n.unsigned_abs()).unwrap());

    if n < 0 {
        E::ZERO - v
    } else {
        v
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Rope {
    pub theta0: u64,
    pub cs: u32,
    pub dh: usize,
}

impl Rope {
    pub fn from_policy(policy: &[u8]) -> Result<Self, String> {
        let s = std::str::from_utf8(policy).map_err(|_| "ROPE: policy encoding")?;

        let get = |key: &str| -> Result<u64, String> {
            let mut found = None;

            for line in s.lines() {
                let w: Vec<_> = line.split_whitespace().collect();

                if w.first() == Some(&key) {
                    if w.len() != 2 || found.is_some() {
                        return Err(format!("ROPE: malformed {key}"));
                    }

                    found = Some(w[1].parse::<u64>().map_err(|e| e.to_string())?);
                }
            }

            found.ok_or_else(|| format!("ROPE: missing {key}"))
        };

        let lo = get("theta0_lo")?;
        let hi = get("theta0_hi")?;

        if lo > u64::from(u32::MAX) || hi > u64::from(u32::MAX) {
            return Err("ROPE: theta0 word overflow".into());
        }

        let theta0 = lo | (hi << 32);
        let cs = get("cs")?;
        let dh = get("dh")?;

        if theta0 == 0 || cs > 12 || dh != 128 {
            return Err("ROPE: reference parameters".into());
        }

        Ok(Self {
            theta0,
            cs: cs as u32,
            dh: dh as usize,
        })
    }

    pub fn entry(&self, enabled: bool, t: usize, i: usize, sine: bool) -> Result<i64, String> {
        self.entry_for_context(enabled, t, i, sine, 64)
    }

    fn entry_for_context(
        &self,
        enabled: bool,
        t: usize,
        i: usize,
        sine: bool,
        context: usize,
    ) -> Result<i64, String> {
        if self.theta0 == 0
            || self.cs > 12
            || self.dh == 0
            || self.dh % 2 != 0
            || t >= context
            || i >= self.dh / 2
        {
            return Err("ROPE: invalid table coordinate".into());
        }

        let scale = 1_i64 << self.cs;

        if !enabled {
            return Ok(if sine { 0 } else { scale });
        }

        let ang = (t as f64) * (self.theta0 as f64).powf(-2.0 * (i as f64) / (self.dh as f64));

        let x = if sine { ang.sin() } else { ang.cos() };

        let v = ((scale as f64) * x).round();

        if !v.is_finite() || v.abs() > scale as f64 {
            return Err("ROPE: invalid rounded coefficient".into());
        }

        Ok(v as i64)
    }
}

/// Reconstruct the public table and compare its
/// digest against all eight statement words.
pub fn verify_rope_digest(policy: &[u8], rope: &Rope) -> Result<[u32; 8], String> {
    let text = std::str::from_utf8(policy).map_err(|_| "ROPE_HASH: policy encoding")?;

    let mut expected = [None; 8];

    for line in text.lines() {
        let mut w = line.split_whitespace();

        let Some(key) = w.next() else {
            continue;
        };

        let Some(suffix) = key.strip_prefix("trope") else {
            continue;
        };

        let j = suffix
            .parse::<usize>()
            .map_err(|_| "ROPE_HASH: digest index")?;

        if j >= 8 {
            return Err("ROPE_HASH: digest index bounds".into());
        }

        let x = w
            .next()
            .ok_or("ROPE_HASH: missing word")?
            .parse::<u32>()
            .map_err(|_| "ROPE_HASH: invalid word")?;

        if expected[j].replace(x).is_some() || w.next().is_some() {
            return Err("ROPE_HASH: duplicate or malformed word".into());
        }
    }

    let mut target = [0_u32; 8];

    for (i, x) in expected.into_iter().enumerate() {
        target[i] = x.ok_or("ROPE_HASH: incomplete public digest")?;
    }

    let lt = text
        .lines()
        .find_map(|line| line.strip_prefix("lt "))
        .map(str::parse::<u32>)
        .transpose()
        .map_err(|_| "ROPE_HASH: context")?
        .unwrap_or(6);
    if !(3..=20).contains(&lt) {
        return Err("ROPE_HASH: context bounds".into());
    }
    let context = 1usize << lt;
    let count = context
        .checked_mul(rope.dh)
        .ok_or("ROPE_HASH: size overflow")?;
    let mut words = Vec::with_capacity(count);

    for sine in [false, true] {
        for t in 0..context {
            for i in 0..rope.dh / 2 {
                let x = rope.entry_for_context(true, t, i, sine, context)?;

                words.push(u32::try_from(x + 4096).map_err(|_| "ROPE_HASH: coefficient bounds")?);
            }
        }
    }

    if words.len() != count {
        return Err("ROPE_HASH: table length".into());
    }

    let actual = flashprove_transcript::earlier_hash::digest(72, &words)?;

    println!("MODEL_ROPE_DIGEST_EXPECTED={target:?}");
    println!("MODEL_ROPE_DIGEST_ACTUAL={actual:?}");

    if actual != target {
        return Err("ROPE_HASH: public digest mismatch".into());
    }

    println!(
        "MODEL_ROPE_DIGEST_OK domain=72 words={} bytes={} digest_words=8",
        count,
        count * 4
    );

    Ok(actual)
}

pub fn kap(rope: &Rope, enabled: bool, et: &[E], lfc: &[E]) -> Result<Vec<E>, String> {
    if !et.len().is_power_of_two() || et.len() > (1 << 20) || lfc.len() != rope.dh {
        return Err("ROPE: factor geometry".into());
    }

    let mut out = vec![E::ZERO; rope.dh];

    for i in 0..rope.dh / 2 {
        let mut ct = E::ZERO;
        let mut st = E::ZERO;

        for (t, &w) in et.iter().enumerate() {
            ct += w * signed(rope.entry_for_context(enabled, t, i, false, et.len())?);

            st += w * signed(rope.entry_for_context(enabled, t, i, true, et.len())?);
        }

        out[2 * i] = ct * lfc[2 * i] + st * lfc[2 * i + 1];

        out[2 * i + 1] = ct * lfc[2 * i + 1] - st * lfc[2 * i];
    }

    Ok(out)
}

fn heads(placed: &[PlacedCall], join: &JoinGeometry) -> Result<(Vec<E>, Vec<E>), String> {
    let (q, s) = placed
        .iter()
        .enumerate()
        .find_map(|(q, c)| c.segments.iter().find(|s| s.name == "QK").map(|s| (q, s)))
        .ok_or("ROPE: missing QK segment")?;

    let zj = &join.calls[q].columns;

    if zj.len() < 7
        || s.positions.is_empty()
        || s.positions.len() % 128 != 0
        || s.positions.len() / 128 > 64
    {
        return Err("ROPE: QK geometry".into());
    }

    let split = zj.len() - 7;

    let e = eq_table(&zj[..split])?;
    let lfc = eq_table(&zj[split..])?;

    let mut ah = vec![E::ZERO; 64];

    for (hd, v) in ah.iter_mut().enumerate().take(s.positions.len() / 128) {
        let start = 128 * hd;
        let pos = s.positions[start];

        if pos % 128 != 0
            || s.positions[start..start + 128]
                .iter()
                .enumerate()
                .any(|(i, &j)| j != pos + i)
        {
            return Err("ROPE: head block alignment".into());
        }

        *v = *e.get(pos / 128).ok_or("ROPE: head index")?;
    }

    Ok((ah, lfc))
}

/// Embedding factor from actual token IDs.
/// The caller is responsible for authenticating
/// those IDs against the request digest.
pub fn embedding_claim(
    layout: &Layout,
    layer: u32,
    tokens: &[u32],
    ze: &[E],
    tkh: &[E],
) -> Result<Claim, String> {
    if !tokens.len().is_power_of_two()
        || ze.len() <= tokens.len().trailing_zeros() as usize
        || tkh.is_empty()
    {
        return Err("EMBEDDING: reference point shape".into());
    }

    let ui = layout.unit(12, layer)?;
    let u = &layout.units[ui];

    let split = ze.len() - tokens.len().trailing_zeros() as usize;
    let et = eq_table(&ze[split..])?;

    let mut point = tkh.to_vec();
    point.extend_from_slice(&ze[..split]);

    if point.len()
        != u.groups
            .iter()
            .find(|g| g.name == "x")
            .ok_or("EMBEDDING: feature group")?
            .r
            .next_power_of_two()
            .trailing_zeros() as usize
    {
        return Err("EMBEDDING: feature dimension".into());
    }

    let mut factors = Vec::new();

    for g in &u.groups {
        match g.name {
            "v" => {
                let mut av = vec![E::ZERO; g.r];

                for (&tok, &w) in tokens.iter().zip(&et) {
                    let x = av
                        .get_mut(tok as usize)
                        .ok_or("EMBEDDING: token outside vocabulary")?;

                    *x += w;
                }

                factors.push(Factor::A(av));
            }

            "x" => {
                if g.z > point.len() {
                    return Err("EMBEDDING: factor dimension".into());
                }

                let split = point.len() - g.z;

                let hv = eq_table(&point[..split])?;

                if hv.len() < g.odd {
                    return Err("EMBEDDING: high factor shape".into());
                }

                factors.push(Factor::E {
                    hv: hv[..g.odd].to_vec(),
                    pt: point[split..].to_vec(),
                });
            }

            _ => return Err("EMBEDDING: unexpected group".into()),
        }
    }

    let c = Claim { unit: ui, factors };

    c.validate(layout)?;

    Ok(c)
}

pub struct DenseInputs<'a> {
    pub policy: &'a [u8],
    pub placed: &'a [PlacedCall],
    pub join: &'a JoinGeometry,
    pub scales: &'a LayerScales,
    pub tokens: &'a TokenState,
    pub stack: &'a StackState,
    pub merge: &'a WeightMerge,
}

pub struct GroupDenseInputs<'a> {
    pub policy: &'a [u8],
    pub placed: &'a [PlacedCall],
    pub join: &'a JoinGeometry,
    pub scales: &'a LayerScales,
    pub tokens: &'a TokenState,
    pub stack: &'a StackState,
    pub merge: MergeView<'a>,
    pub model_group: usize,
}

pub fn run(inputs: DenseInputs<'_>, projection: &mut ProjectionClaims) -> Result<(), String> {
    run_group(
        GroupDenseInputs {
            policy: inputs.policy,
            placed: inputs.placed,
            join: inputs.join,
            scales: inputs.scales,
            tokens: inputs.tokens,
            stack: inputs.stack,
            merge: inputs.merge.view(),
            model_group: 0,
        },
        projection,
    )
}

pub fn run_group(
    inputs: GroupDenseInputs<'_>,
    projection: &mut ProjectionClaims,
) -> Result<(), String> {
    let GroupDenseInputs {
        policy,
        placed,
        join,
        scales,
        tokens,
        stack,
        merge,
        model_group,
    } = inputs;

    merge.validate_group(model_group)?;

    let has_embedding = model_group == 0;
    let total_claims = 32 + usize::from(has_embedding);
    let layer_base = 4 * model_group;

    let expected_missing: Vec<usize> = (28..total_claims).collect();

    if projection.claims.len() != 28
        || projection.missing != expected_missing
        || merge.coefficients.len() != total_claims
        || !matches!(tokens.tt.point.len(), 6 | 10)
    {
        return Err("DENSE: initial claim geometry".into());
    }

    let rope = Rope::from_policy(policy)?;
    verify_rope_digest(policy, &rope)?;
    let (ah, lfc) = heads(placed, join)?;

    let et = eq_table(&tokens.tt.point)?;

    let mut new_claims = Vec::new();

    for lam in 0..4 {
        let global_layer = layer_base + lam;

        let enabled = scales.kl(global_layer, 12)? != 0;

        let k = kap(&rope, enabled, &et, &lfc)?;

        if !enabled {
            let scale = signed(1_i64 << rope.cs);

            for (&a, &b) in k.iter().zip(&lfc) {
                if a != scale * b {
                    return Err("ROPE: disabled layer identity".into());
                }
            }
        }

        let ui = projection.layout.unit(0, global_layer as u32)?;

        let u = &projection.layout.units[ui];

        let mut factors = Vec::new();

        for g in &u.groups {
            factors.push(match g.name {
                "hd" => Factor::A(ah.clone()),
                "cd" => Factor::A(k.clone()),
                "kk" => fr(
                    g,
                    &stack.point,
                    0,
                    stack.geometry.d.next_power_of_two().trailing_zeros() as usize,
                )?,
                _ => return Err("ROPE: unknown QK group".into()),
            });
        }

        let claim = Claim { unit: ui, factors };

        claim.validate(&projection.layout)?;

        let index = 28 + lam;

        if u.layer as usize != global_layer || u.x != 0 {
            return Err("ROPE: incorrect global QK unit".into());
        }

        println!(
            "FF_WEIGHT_UNIT model_group={} index={} local_layer={} global_layer={} unit={} x=0 first={} rows={}",
            model_group,
            index,
            lam,
            global_layer,
            ui,
            u.off,
            u.rows,
        );

        println!(
            "FF_ROPE_LAYER model_group={} global_layer={} enabled={}",
            model_group,
            global_layer,
            usize::from(enabled),
        );

        let reduced = claim.reduce(&projection.layout, merge.rm, merge.coefficients[index])?;

        reduced.accumulate(&projection.layout, &mut projection.gamma)?;

        println!(
            "MODEL_QK_FACTOR index={} layer={} unit={} rope={} heads=64 features=128 rows={} ka={:?}",
            index,lam,ui,
            usize::from(enabled),
            u.rows,reduced.ka
        );

        new_claims.push(IndexedClaim {
            index,
            slot: merge.claim_slots[index],
            claim,
        });
    }

    projection.claims.extend(new_claims);
    projection.missing = if has_embedding { vec![32] } else { Vec::new() };

    projection.claims.sort_by_key(|c| c.index);

    let nonzero = projection.gamma.iter().filter(|&&x| x != E::ZERO).count();

    println!(
        "MODEL_QK_FACTORS_OK claims=4 total_constructed=32 pending={}",
        projection.missing.len(),
    );

    println!(
        "MODEL_GAMMA_QK rows={} nonzero={} claims=32",
        projection.gamma.len(),
        nonzero
    );

    println!(
        "FF_QK_FACTORS model_group={} constructed={} pending={} rows={} nonzero={}",
        model_group,
        projection.claims.len(),
        projection.missing.len(),
        projection.gamma.len(),
        nonzero,
    );

    println!("MODEL_GAMMA_SCOPE=ROPE_DIGEST_MATCHED");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_iop::weight_layout::{Class, Group};

    fn rope() -> Rope {
        Rope {
            theta0: 10000,
            cs: 12,
            dh: 128,
        }
    }

    #[test]
    fn exact_reference_rope_policy() {
        let p = b"theta0_lo 10000\n\
                  theta0_hi 0\n\
                  cs 12\n\
                  dh 128\n";

        let r = Rope::from_policy(p).unwrap();

        assert_eq!(r.theta0, 10000);
        assert_eq!(r.cs, 12);
        assert_eq!(r.dh, 128);
    }

    #[test]
    fn exact_two_word_theta() {
        let p = b"theta0_lo 17\n\
                  theta0_hi 1\n\
                  cs 12\n\
                  dh 128\n";

        let r = Rope::from_policy(p).unwrap();

        assert_eq!(r.theta0, (1_u64 << 32) + 17);
    }

    #[test]
    fn malformed_theta_words_rejected() {
        for p in [
            &b"theta0_lo 4294967296\n\
               theta0_hi 0\n\
               cs 12\n\
               dh 128\n"[..],
            &b"theta0_lo 1\n\
               theta0_hi 4294967296\n\
               cs 12\n\
               dh 128\n"[..],
            &b"theta0_lo 0\n\
               theta0_hi 0\n\
               cs 12\n\
               dh 128\n"[..],
            &b"theta0_lo 10000\n\
               cs 12\n\
               dh 128\n"[..],
            &b"theta0_lo 10000\n\
               theta0_lo 10000\n\
               theta0_hi 0\n\
               cs 12\n\
               dh 128\n"[..],
        ] {
            assert!(Rope::from_policy(p).is_err());
        }
    }

    #[test]
    fn exact_public_rope_digest_and_mutations() {
        let policy = b"theta0_lo 10000\n\
                       theta0_hi 0\n\
                       cs 12\n\
                       dh 128\n\
                       trope0 2232934348\n\
                       trope1 2156588140\n\
                       trope2 3599599331\n\
                       trope3 498649753\n\
                       trope4 3675316650\n\
                       trope5 2999201840\n\
                       trope6 1537898906\n\
                       trope7 2900737701\n";

        let r = Rope::from_policy(policy).unwrap();

        let expected = [
            2232934348, 2156588140, 3599599331, 498649753, 3675316650, 2999201840, 1537898906,
            2900737701,
        ];

        assert_eq!(verify_rope_digest(policy, &r).unwrap(), expected);

        let text = std::str::from_utf8(policy).unwrap();

        for (i, word) in expected.iter().enumerate() {
            let mutated = text.replace(
                &format!("trope{i} {word}"),
                &format!("trope{i} {}", word ^ 1),
            );

            assert_eq!(
                verify_rope_digest(mutated.as_bytes(), &r).unwrap_err(),
                "ROPE_HASH: public digest mismatch"
            );
        }

        let wrong_rope = Rope { theta0: 10001, ..r };

        assert_eq!(
            verify_rope_digest(policy, &wrong_rope).unwrap_err(),
            "ROPE_HASH: public digest mismatch"
        );
    }

    #[test]
    fn exact_rope_at_zero() {
        let r = rope();

        for i in 0..64 {
            assert_eq!(r.entry(true, 0, i, false).unwrap(), 4096);

            assert_eq!(r.entry(true, 0, i, true).unwrap(), 0);
        }
    }

    #[test]
    fn disabled_rope_is_identity() {
        let r = rope();
        let et = eq_table(&[signed(2); 6]).unwrap();

        let lfc = eq_table(&[signed(3); 7]).unwrap();

        let k = kap(&r, false, &et, &lfc).unwrap();

        for (&a, &b) in k.iter().zip(&lfc) {
            assert_eq!(a, signed(4096) * b);
        }
    }

    #[test]
    fn rope_pair_rotation_signs() {
        let r = rope();

        let mut et = vec![E::ZERO; 64];
        et[1] = E::ONE;

        let mut lfc = vec![E::ZERO; 128];
        lfc[0] = signed(2);
        lfc[1] = signed(3);

        let c = signed(r.entry(true, 1, 0, false).unwrap());

        let s = signed(r.entry(true, 1, 0, true).unwrap());

        let k = kap(&r, true, &et, &lfc).unwrap();

        assert_eq!(k[0], c * signed(2) + s * signed(3));

        assert_eq!(k[1], c * signed(3) - s * signed(2));
    }

    #[test]
    fn malformed_rope_coordinate_rejected() {
        let r = rope();

        assert!(r.entry(true, 64, 0, false).is_err());

        assert!(r.entry(true, 0, 64, false).is_err());
    }

    fn emb_layout() -> Layout {
        let mut l = Layout::new(11).unwrap();

        l.add(
            12,
            8,
            4,
            vec![
                Group::new("v", 256, Class::A, false).unwrap(),
                Group::new("x", 512, Class::E, true).unwrap(),
            ],
        )
        .unwrap();

        l
    }

    #[test]
    fn repeated_token_histogram() {
        let l = emb_layout();

        let c = embedding_claim(&l, 8, &[7; 64], &[signed(2); 8], &[signed(3); 7]).unwrap();

        let Factor::A(v) = &c.factors[0] else {
            panic!("expected token factor")
        };

        assert_eq!(v[7], E::ONE);

        assert_eq!(v.iter().filter(|&&x| x != E::ZERO).count(), 1);
    }

    #[test]
    fn invalid_embedding_token_rejected() {
        let l = emb_layout();

        let mut tok = [7; 64];
        tok[63] = 256;

        assert!(embedding_claim(&l, 8, &tok, &[E::ONE; 8], &[E::ONE; 7]).is_err());
    }
}
