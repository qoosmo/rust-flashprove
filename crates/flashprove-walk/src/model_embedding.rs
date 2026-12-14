//! Request binding and final embedding weight claim.
//!
//! Upstream:
//! vf_common.h: TH()
//! cp_verify.cpp: parseHeader(), stFromCall()
//! vf_layers_check.inc: embedding weight and stream read.
//!
//! The enclosing proof walk checks the first-query
//! configuration and request-file bindings.

use flashprove_field::Ext3 as E;
use flashprove_transcript::{earlier_hash::digest, first_query::parse_statement};

use flashprove_iop::hidden::Affine;
use flashprove_iop::lookup_tables::eq_table;
use flashprove_iop::lookup_u3::U3Equation;
use flashprove_iop::model_plan::ModelPlan;
use flashprove_iop::weight_layout::Factor;

use crate::model_token::TokenState;
use crate::model_weight_dense::embedding_claim;
use crate::model_weight_factors::{IndexedClaim, ProjectionClaims};
use crate::model_weight_merge::WeightMerge;

const THPW: usize = 128;
const DW: usize = 8;

pub fn tree_hash(words: &[u32]) -> Result<[u32; DW], String> {
    if words.len() < DW {
        return Err("EMBEDDING: tree hash input too short".into());
    }

    let mut level = Vec::new();

    for chunk in words.chunks(THPW) {
        level.extend(digest(10, chunk)?);
    }

    while level.len() > DW {
        let mut next = Vec::new();

        for chunk in level.chunks(THPW) {
            next.extend(digest(11, chunk)?);
        }

        level = next;
    }

    level
        .try_into()
        .map_err(|_| "EMBEDDING: tree hash output geometry".into())
}

fn words(bytes: &[u8]) -> Result<Vec<u32>, String> {
    if bytes.len() % 4 != 0 {
        return Err("EMBEDDING: unaligned word encoding".into());
    }

    Ok(bytes
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .collect())
}

#[derive(Debug)]
pub struct RequestTokens {
    pub tokens: Vec<u32>,
    pub start: u32,
    pub end: u32,
    pub digest: [u32; DW],
}

impl RequestTokens {
    pub fn decode(bytes: &[u8], vocabulary: usize) -> Result<Self, String> {
        Self::decode_for_context(bytes, vocabulary, 6)
    }

    /// Context-aware request parsing, reusing the format crate's canonical parser.
    /// This does not establish verification of the corresponding model proof.
    pub fn decode_for_context(bytes: &[u8], vocabulary: usize, log_t: u32) -> Result<Self, String> {
        if !(3..=20).contains(&log_t) || vocabulary == 0 {
            return Err("EMBEDDING: request context or vocabulary".into());
        }
        let t = 1usize
            .checked_shl(log_t)
            .ok_or("EMBEDDING: context overflow")?;
        if bytes.len() != (t + 2) * 4 {
            return Err("EMBEDDING: request length or vocabulary".into());
        }
        let req = flashprove_format::Request::parse(bytes, t).map_err(|e| e.to_string())?;
        req.validate_window().map_err(|e| e.to_string())?;
        if req.tokens.len() != t || req.tokens.iter().any(|&v| v as usize >= vocabulary) {
            return Err("EMBEDDING: token outside vocabulary or context mismatch".into());
        }
        Ok(Self {
            tokens: req.tokens,
            start: req.r,
            end: req.e,
            digest: tree_hash(&words(bytes)?)?,
        })
    }

    pub fn bind_statement(
        &self,
        request: &[u8],
        statement: &[u8],
        vocabulary: usize,
    ) -> Result<(), String> {
        let items = parse_statement(statement).map_err(|e| e.to_string())?;

        // Match the exact request-file bytes.
        let raw = &items[3].value;

        if raw.len() != request.len() + 8 {
            return Err("EMBEDDING: statement request length".into());
        }

        let n = u64::from_le_bytes(raw[..8].try_into().unwrap());

        if n != request.len() as u64 || &raw[8..] != request {
            return Err("EMBEDDING: statement request mismatch".into());
        }

        // requestH is bytesOfH(stNoReplyH).
        // Inspect the exact header serialization:
        // digest[8], y[1], sec[1], table[4].
        let header = &items[2].value;

        let h = if header.len() >= 8
            && u64::from_le_bytes(header[..8].try_into().unwrap()) == (header.len() - 8) as u64
        {
            words(&header[8..])?
        } else {
            words(header)?
        };

        if h.len() < 28
            || h[0] != 0x4d363100
            || h[3] as usize != self.tokens.len().trailing_zeros() as usize
            || h[13] as usize != vocabulary
        {
            return Err("EMBEDDING: statement header geometry".into());
        }

        let at = h.len() - 14;

        let expected = &h[at..at + 8];

        println!("MODEL_REQUEST_DIGEST_EXPECTED={expected:?}");

        println!("MODEL_REQUEST_DIGEST_ACTUAL={:?}", self.digest);

        if expected != self.digest {
            return Err("EMBEDDING: token digest mismatch".into());
        }

        println!(
            "MODEL_REQUEST_BINDING_OK words={} tokens={} start={} end={} domain=10",
            self.tokens.len() + 2,
            self.tokens.len(),
            self.start,
            self.end
        );

        Ok(())
    }
}

/// Upstream group 12:
///
/// -slot(v_E) + sum_k eq(tkh,k)
///                     xbA(Z_E,k).
pub fn stream_binding(
    plan: &ModelPlan,
    tokens: &TokenState,
    slot: u32,
) -> Result<U3Equation, String> {
    let weights = eq_table(&tokens.tkh)?;

    if plan.s2 == 0
        || plan.xb.width % plan.s2 != 0
        || weights.len() as u64 != plan.xb.width.next_power_of_two() / plan.s2
        || plan.xb.limbs != 5
    {
        return Err("EMBEDDING: stream binding geometry".into());
    }

    let table = plan.table("xbI@Z_E")?;

    let mut row = U3Equation::new(Affine::default());

    row.hidden.add_scaled(&Affine::slot(slot), E::ZERO - E::ONE);

    for (kh, &w) in weights
        .iter()
        .take((plan.xb.width / plan.s2) as usize)
        .enumerate()
    {
        let mut scale = E::ONE;

        let radix = E::from_base(flashprove_field::Fp::from_canonical(256).unwrap());

        for l in 0..5 {
            let cell = plan.xb.cell(l, 0, 0)?;

            let index = table.index(cell / plan.s2 + kh as u64)?;

            row.add_entry(index, w * scale);

            scale *= radix;
        }
    }

    Ok(row)
}

pub fn complete(
    request: &RequestTokens,
    tokens: &TokenState,
    merge: &WeightMerge,
    projection: &mut ProjectionClaims,
) -> Result<(), String> {
    if projection.claims.len() != 32
        || projection.missing != [32]
        || merge.claim_slots.len() != 33
        || merge.coefficients.len() != 33
    {
        return Err("EMBEDDING: incomplete initial claim set".into());
    }

    let layer = projection
        .layout
        .units
        .iter()
        .find(|u| u.x == 12)
        .ok_or("EMBEDDING: missing embedding unit")?
        .layer;
    let claim = embedding_claim(
        &projection.layout,
        layer,
        &request.tokens,
        &tokens.ze,
        &tokens.tkh,
    )?;

    let Factor::A(histogram) = &claim.factors[0] else {
        return Err("EMBEDDING: vocabulary factor".into());
    };

    let sum = histogram.iter().copied().fold(E::ZERO, |a, b| a + b);

    if sum != E::ONE {
        return Err("EMBEDDING: histogram partition".into());
    }

    let active = histogram.iter().filter(|&&x| x != E::ZERO).count();

    let reduced = claim.reduce(&projection.layout, &merge.rm, merge.coefficients[32])?;

    reduced.accumulate(&projection.layout, &mut projection.gamma)?;

    println!(
        "MODEL_EMBEDDING_FACTOR index=32 slot={} unit={} histogram_nonzero={} ka={:?}",
        merge.claim_slots[32], claim.unit, active, reduced.ka
    );

    projection.claims.push(IndexedClaim {
        index: 32,
        slot: merge.claim_slots[32],
        claim,
    });

    projection.missing.clear();

    if projection
        .claims
        .iter()
        .enumerate()
        .any(|(i, c)| c.index != i || c.slot != merge.claim_slots[i])
    {
        return Err("EMBEDDING: final claim ordering".into());
    }

    let nonzero = projection.gamma.iter().filter(|&&x| x != E::ZERO).count();

    println!(
        "MODEL_GAMMA_COMPLETE rows={} nonzero={} claims=33",
        projection.gamma.len(),
        nonzero
    );

    println!("MODEL_WEIGHT_FACTORS_COMPLETE constructed=33 pending=0");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Vec<u8> {
        let mut w: Vec<u32> = (0..64).collect();

        w.extend([60, 64]);

        w.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    #[test]
    fn exact_request_decoding() {
        let b = request();

        let r = RequestTokens::decode(&b, 512).unwrap();

        assert_eq!(r.tokens.len(), 64);
        assert_eq!(r.tokens[63], 63);
        assert_eq!(r.start, 60);
        assert_eq!(r.end, 64);
    }

    #[test]
    fn context_1024_decoding() {
        let mut w: Vec<u32> = (0..1024).collect();
        w.extend([23, 1024]);
        let b: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
        let r = RequestTokens::decode_for_context(&b, 202048, 10).unwrap();
        assert_eq!(r.tokens.len(), 1024);
        assert_eq!((r.start, r.end), (23, 1024));
        assert_eq!(r.digest, tree_hash(&w).unwrap());
        assert!(RequestTokens::decode(&b, 202048).is_err());
        assert!(RequestTokens::decode_for_context(&b, 1023, 10).is_err());
        assert!(RequestTokens::decode_for_context(&b, 202048, 31).is_err());
    }

    #[test]
    fn request_single_leaf_hash() {
        let b = request();

        let w = words(&b).unwrap();

        assert_eq!(tree_hash(&w).unwrap(), digest(10, &w).unwrap());
    }

    #[test]
    fn request_multi_leaf_hash() {
        let w: Vec<u32> = (0..129).collect();

        let mut root = Vec::new();

        root.extend(digest(10, &w[..128]).unwrap());

        root.extend(digest(10, &w[128..]).unwrap());

        assert_eq!(tree_hash(&w).unwrap(), digest(11, &root).unwrap());
    }

    #[test]
    fn invalid_token_rejected() {
        let mut b = request();

        b[..4].copy_from_slice(&512_u32.to_le_bytes());

        assert!(RequestTokens::decode(&b, 512).is_err());
    }

    #[test]
    fn invalid_range_rejected() {
        let mut b = request();

        b[256..260].copy_from_slice(&64_u32.to_le_bytes());

        assert!(RequestTokens::decode(&b, 512).is_err());
    }

    #[test]
    fn malformed_request_length_rejected() {
        let b = request();

        assert!(RequestTokens::decode(&b[..263], 512).is_err());

        assert!(tree_hash(&[0; 7]).is_err());
    }

    #[test]
    fn token_mutation_changes_digest() {
        let b = request();

        let mut c = b.clone();

        c[0] ^= 1;

        let a = RequestTokens::decode(&b, 512).unwrap();

        let d = RequestTokens::decode(&c, 512).unwrap();

        assert_ne!(a.digest, d.digest);
    }
}
