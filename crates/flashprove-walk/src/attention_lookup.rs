//! Native attention lookup reconstruction.
//!
//! Upstream:
//! verifier/src/vf_attention_shape.h
//! verifier/src/vf_attention_check.h: aforkShapeHid
//! verifier/src/vf_lookup_argument.h: forestPad
//!
//! Revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! Restricted H821 policy reconstruction.
//! Outstanding lookup equations are not a verdict.

use std::collections::BTreeMap;

use flashprove_field::{Ext3 as E, Fp};

use flashprove_iop::attention_forest::{self, Call, Geometry, Kind, Line, Segment};

use flashprove_iop::hidden::Affine;
use flashprove_iop::lookup_forest::Forest;

use crate::lookup_levels::{
    default_order, draw_point, eq_index, forest_range_order, level, LookupState, ProductClaim,
};

use crate::ChainWalk;

pub struct PublicAttention {
    pub geometry: Geometry,
    pub calls: Vec<Call>,
    pub forest: Forest,
    pub tables: Vec<Vec<u64>>,
    pub softmax: Vec<u64>,
    pub lmb: u32,
    pub score_bits: usize,
    pub read_bits: usize,
}

fn segment(name: &str) -> Result<Segment, String> {
    match name {
        "RM" => Ok(Segment::RM),
        "RD" => Ok(Segment::RD),
        "FM" => Ok(Segment::FM),
        "FD" => Ok(Segment::FD),
        "WL" => Ok(Segment::WL),
        "WH" => Ok(Segment::WH),
        "IX" => Ok(Segment::IX),
        _ => Err(format!("A0: unknown segment {name}")),
    }
}

fn kind(name: &str) -> Result<Kind, String> {
    match name {
        "KR" => Ok(Kind::KR),
        "KFD" => Ok(Kind::KFD),
        "R16" => Ok(Kind::R16),
        "WH" => Ok(Kind::WH),
        _ => Err(format!("A0: unknown kind {name}")),
    }
}

pub fn softmax_table(s: u32, rx: u32) -> Result<Vec<u64>, &'static str> {
    if !(1..=14).contains(&s) || !(1..=12).contains(&rx) {
        return Err("A0: invalid softmax policy");
    }

    let scale = (1_u64 << s) as f64;
    let rate = (1_u64 << rx) as f64;

    let mut out = Vec::new();

    for u in 0..=(1_u64 << 20) {
        let v = (scale * (-(u as f64) / rate).exp()).round_ties_even() as u64;

        if v == 0 {
            return Ok(out);
        }

        out.push(v);
    }

    Err("A0: excessive softmax table")
}

pub fn table(call: &Call, softmax: &[u64], ldh: u32) -> Result<(u64, Vec<u64>), &'static str> {
    if !(8..=16).contains(&call.k)
        || ldh > 16
        || softmax.is_empty()
        || softmax.len() > (1 << 20)
        || softmax.iter().any(|&v| v == 0 || v > 16384)
    {
        return Err("A0: invalid table geometry");
    }

    let len = 1_u64 << call.k;

    let mut rows = Vec::with_capacity(len as usize);

    let t0 = match call.kind {
        Kind::R16 => {
            rows.extend(0..len);
            0
        }

        Kind::KR => {
            if !(4..=12).contains(&call.shift) {
                return Err("A0: invalid KR shift");
            }

            for t in 0..len {
                rows.push(
                    (t & 255) + ((t >> 8) << 20) + (u64::from(t >= (1_u64 << call.shift)) << 40),
                );
            }

            0
        }

        Kind::WH => {
            for t in 0..len {
                rows.push((t & 255) + ((t >> 8) << 20));
            }

            0
        }

        Kind::KFD => {
            if !(4..=12).contains(&call.shift) {
                return Err("A0: invalid KFD shift");
            }

            let sh = call.shift;

            let u0 = softmax.len() as u64;

            let smax = (1_u64 << ldh) * 2047 * 2047;

            let c = u0 << sh;

            let rho = 65536 - (1_u64 << sh);

            let nh = (4 * smax + 1).div_ceil(rho);

            if len < u0 + nh || len - u0 - nh > nh || c + 65536 > (1_u64 << 24) {
                return Err("A0: invalid KFD coverage");
            }

            for t in 0..len {
                let v = if t < u0 {
                    (t << sh) + (softmax[t as usize] << 33)
                } else if t < u0 + nh {
                    c - (1_u64 << sh) + rho * (t - u0) + (1_u64 << 32)
                } else {
                    c - (1_u64 << sh) + rho * (t - u0 - nh) + rho / 2 + (1_u64 << 32)
                };

                rows.push(v);
            }

            u0
        }
    };

    if rows.len() != len as usize
        || t0 >= len
        || rows.iter().any(|&v| Fp::from_canonical(v).is_err())
    {
        return Err("A0: invalid table values");
    }

    Ok((t0, rows))
}

/// Attention shifts from the H821 public scale file.
///
/// Upstream cp_verify.cpp:1352-1382:
///
/// p3 = NE > 0
/// KW = 13
/// nMoe = p3 ? L/2 : 0
/// KL.size() = KW*L + 3*nMoe
/// klSh(l) = KL[KW*l + 11]
///
/// The appended MoE records do not change
/// the offsets of the standard layer records.
pub fn attention_shifts(
    scales: &[u8],
    layers: usize,
    experts: u64,
    log_group: u32,
    group: usize,
) -> Result<Vec<u32>, &'static str> {
    const WORDS_PER_LAYER: usize = 13;
    const SHIFT_WORD: usize = 11;
    const WORD_BYTES: usize = 4;

    if layers == 0 || log_group > 16 {
        return Err("A0 KL: invalid layer geometry");
    }

    let per_group = 1_usize << log_group;

    if layers % per_group != 0 {
        return Err("A0 KL: incomplete layer group");
    }

    let moe_records = if experts > 0 { layers / 2 } else { 0 };

    let layer_words = layers
        .checked_mul(WORDS_PER_LAYER)
        .ok_or("A0 KL: layer length overflow")?;

    let moe_words = moe_records
        .checked_mul(3)
        .ok_or("A0 KL: MoE length overflow")?;

    let expected = layer_words
        .checked_add(moe_words)
        .and_then(|n| n.checked_mul(WORD_BYTES))
        .ok_or("A0 KL: file length overflow")?;

    if scales.len() != expected {
        return Err("A0 KL: invalid scale-file length");
    }

    if group >= layers / per_group {
        return Err("A0 KL: group index out of bounds");
    }

    let first = group * per_group;

    let mut result = Vec::with_capacity(per_group);

    for layer in first..first + per_group {
        let offset = (WORDS_PER_LAYER * layer + SHIFT_WORD) * WORD_BYTES;

        let bytes: [u8; 4] = scales
            .get(offset..offset + WORD_BYTES)
            .ok_or("A0 KL: missing shift word")?
            .try_into()
            .map_err(|_| "A0 KL: invalid shift word")?;

        let shift = u32::from_le_bytes(bytes);

        if !(4..=12).contains(&shift) {
            return Err("A0 KL: attention shift out of range");
        }

        result.push(shift);
    }

    Ok(result)
}

pub fn reconstruct(policy: &[u8], scales: &[u8], group: usize) -> Result<PublicAttention, String> {
    let source = std::str::from_utf8(policy).map_err(|_| "A0: policy encoding")?;

    let mut words = BTreeMap::new();

    let mut lines = Vec::new();

    for line in source.lines() {
        let w: Vec<_> = line.split_whitespace().collect();

        if w.is_empty() || w[0].starts_with('#') {
            continue;
        }

        if w[0] == "callA" {
            if w.len() < 4 {
                return Err("A0: incomplete callA".into());
            }

            lines.push(Line {
                name: w[1].into(),
                kind: kind(w[2])?,
                segments: w[3..]
                    .iter()
                    .map(|s| segment(s))
                    .collect::<Result<Vec<_>, _>>()?,
            });
        } else if w.len() == 2 {
            if let Ok(n) = w[1].parse::<u64>() {
                if words.insert(w[0], n).is_some() {
                    return Err(format!("A0: duplicate policy key {}", w[0]));
                }
            }
        }
    }

    let get = |key: &str| {
        words
            .get(key)
            .copied()
            .ok_or_else(|| format!("A0: missing policy key {key}"))
    };

    // Deliberately restricted to the known H821
    // policy family until general policy validation
    // is independently implemented.
    let full = match (get("lt")?, get("L")?, get("H")?) {
        (6, 8, 4) => false,
        (10, 48, 40) => true,
        _ => return Err("A0: unsupported model geometry".into()),
    };
    for (key, expected) in [
        ("lt", if full { 10 } else { 6 }),
        ("L", if full { 48 } else { 8 }),
        ("NE", if full { 128 } else { 4 }),
        ("ll", 2),
        ("H", if full { 40 } else { 4 }),
        ("G", if full { 8 } else { 2 }),
        ("dh", 128),
        ("lB", if full { 6 } else { 4 }),
        ("S", 12),
        ("rx", 8),
        ("sh", 8),
        ("kFD", 16),
        ("nmin", 20),
        ("lidb", if full { 28 } else { 24 }),
        ("lmbA", if full { 14 } else { 13 }),
        ("lmS", if full { 16 } else { 11 }),
        ("la", if full { 16 } else { 8 }),
    ] {
        if get(key)? != expected {
            return Err(format!("A0: unsupported policy parameter {key}"));
        }
    }

    let geometry = Geometry {
        lt: get("lt")? as u32,
        lb: get("lB")? as u32,
        lgk: get("G")?.trailing_zeros(),
        ldh: get("dh")?.trailing_zeros(),
        heads: get("H")?,
        shifts: attention_shifts(
            scales,
            usize::try_from(get("L")?).map_err(|_| "A0 KL: layer count overflow")?,
            get("NE")?,
            u32::try_from(get("ll")?).map_err(|_| "A0 KL: group size overflow")?,
            group,
        )?,
        nmin: get("nmin")? as u32,
        kfd: get("kFD")? as u32,
    };

    println!(
        "A0_KL_SHIFTS group={} shifts={:?} source=KL",
        group, geometry.shifts,
    );

    if geometry.shifts.is_empty() || geometry.shifts.iter().any(|&sh| sh != geometry.shifts[0]) {
        return Err("A0 KL: unsupported mixed-shift group".into());
    }

    let calls = attention_forest::expand(&geometry, &lines)?;

    let softmax = softmax_table(get("S")? as u32, get("rx")? as u32)?;

    let mut tables = Vec::new();

    let mut padding_rows = Vec::new();

    for call in &calls {
        let (t0, rows) = table(call, &softmax, geometry.ldh)?;

        let pad = Fp::from_canonical(rows[t0 as usize]).map_err(|_| "A0: padding key")?;

        println!(
            "A0_CALL name={} kind={:?} n={} k={} pieces={} real={} padding={} t0={} pad_key={}",
            call.name,
            call.kind,
            call.n,
            call.k,
            call.pieces.len(),
            call.total,
            call.padding(),
            t0,
            pad.value(),
        );

        padding_rows.push((t0, pad));

        tables.push(rows);
    }

    let forest = attention_forest::forest(&calls, &padding_rows, get("lidb")? as u32)?;

    let lmb = get("lmbA")? as u32;

    let real: u64 = calls.iter().map(|c| c.total).sum();

    if calls.len() != 4 || get("iotaA_0")? != 32 + u64::from(forest.dt) {
        return Err("A0: call or iota inventory mismatch".into());
    }
    forest.plane_columns(lmb)?;
    if !full
        && (forest.nt != 4
            || forest.dt != 20
            || forest.rk != 2
            || forest.key_variables() != 22
            || forest.table_variables() != 18
            || forest.plane_columns(lmb)? != 1024
            || forest.empty_keys() != 0
            || real != 492544
            || forest.padding_count()? != 3701760)
    {
        return Err("A0: reference forest mismatch".into());
    }

    println!(
        "A0_FOREST calls={} dt={} rk={} v={} d={} planes={} real={} padding={}",
        calls.len(),
        forest.dt,
        forest.rk,
        forest.key_variables(),
        forest.table_variables(),
        forest.plane_columns(lmb)?,
        real,
        forest.padding_count()?,
    );

    println!(
        "A0_SOFTMAX u0={} first={} last={}",
        softmax.len(),
        softmax[0],
        softmax[softmax.len() - 1],
    );

    Ok(PublicAttention {
        geometry,
        calls,
        forest,
        tables,
        softmax,
        lmb,
        score_bits: get("lmS")? as usize,
        read_bits: usize::try_from(get("la")?).map_err(|_| "A0: read width overflow")?,
    })
}

/// Reference attention segment coordinates.
///
/// The arithmetic schedule is identical through FOLD
/// for A0 and A1. CS is deliberately excluded from
/// this arithmetic coordinate transformation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttentionContext {
    request_group: usize,
    model_group: usize,
    first_round: usize,
}

impl AttentionContext {
    pub fn reference(request_group: usize, first_round: usize) -> Result<Self, &'static str> {
        let model_group = match (request_group, first_round) {
            (1, 1667 | 1983) => 0,
            (3, 4869) => 1,
            _ => return Err("attention: invalid reference segment"),
        };

        Ok(Self {
            request_group,
            model_group,
            first_round,
        })
    }

    pub(crate) fn from_live_entry(
        request_group: usize,
        first_round: usize,
        policy: &[u8],
    ) -> Result<Self, String> {
        use crate::native_first_metadata::{SegmentKind, SegmentTopology};

        let topology = SegmentTopology::from_policy(policy)?;
        let segment = topology
            .segments
            .get(request_group)
            .ok_or("attention: live segment outside policy topology")?;
        if segment.kind != SegmentKind::Attention || first_round < 1667 {
            return Err("attention: invalid live segment".into());
        }
        Ok(Self {
            request_group,
            model_group: segment.group,
            first_round,
        })
    }

    pub fn request_group(self) -> usize {
        self.request_group
    }

    pub fn model_group(self) -> usize {
        self.model_group
    }

    pub fn first_round(self) -> usize {
        self.first_round
    }

    /// Convert an A0 arithmetic boundary into the
    /// corresponding absolute boundary of this segment.
    ///
    /// The value can be a round number or consumed
    /// round count, provided the caller uses the same
    /// convention as the original A0 guard.
    pub fn arithmetic_at(self, a0: usize) -> Result<usize, &'static str> {
        if !(1666..=3204).contains(&a0) {
            return Err("attention: boundary outside arithmetic segment");
        }

        a0.checked_add(self.first_round - 1667)
            .ok_or("attention: round offset overflow")
    }

    pub fn name(self) -> String {
        format!("A{}", self.model_group)
    }
}

pub struct A0Lookup {
    pub context: AttentionContext,
    pub public: PublicAttention,
    pub state: LookupState,
    pub key: ProductClaim,
    pub table: ProductClaim,
    pub theta: E,
    pub alpha: E,
}

/// Reconstruct root ties and both product forests.
/// Stops before table-leaf and multiplicity-bit PSCs.
pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    policy: &[u8],
    scales: &[u8],
    first_round: usize,
) -> Result<A0Lookup, String> {
    let context = AttentionContext::reference(1, first_round)?;

    run_group(proof, chain, policy, scales, context, 8191)
}

/// Shared attention lookup reconstruction.
/// The context and mask capacity are supplied by
/// the live PSC segment.
pub fn run_group(
    proof: &[u8],
    chain: &ChainWalk,
    policy: &[u8],
    scales: &[u8],
    context: AttentionContext,
    mask_capacity: usize,
) -> Result<A0Lookup, String> {
    if chain.label != 0x46524d01 || mask_capacity == 0 {
        return Err("attention: invalid chain or mask capacity".into());
    }

    let first_round = context.first_round();

    let public = reconstruct(policy, scales, context.model_group())?;

    // ChainWalk indices are zero-based.
    let at = first_round - 1;

    let theta = draw_point(chain, at, "LKP shift", 1)?[0];

    let alpha = draw_point(chain, at + 1, "LKP", 1)?[0];

    let padding = public.forest.padding_factor(theta, alpha)?;

    println!("{}_THETA={theta:?}", context.name());
    println!("{}_ALPHA={alpha:?}", context.name());
    println!("{}_PADDING_FACTOR={padding:?}", context.name());

    let roots =
        crate::lookup_tie::reconstruct_root_ties(proof, chain, at + 2, mask_capacity, 32, padding)?;

    let mut state = LookupState {
        slots: roots.slots,
        equations: roots.equations,
        next_slot: roots.next_slot,
        at: roots.next_index,
        key_root: roots.key_root,
        plane_roots: roots.plane_roots,
    };

    if state.at != at + 95
        || state.next_slot != 187
        || state.equations.len() != 31
        || state.plane_roots.len() != 32
    {
        return Err("A0: root tie inventory".into());
    }

    println!(
        "{}_ROOT_TIES equations={} roots={} slots={} next_round={}",
        context.name(),
        state.equations.len(),
        state.plane_roots.len(),
        state.next_slot,
        state.at + 1,
    );

    let mut plane_point = draw_point(chain, state.at, "JOIN", 5)?;

    state.at += 1;

    plane_point.reverse();

    let mut table_claim = Affine::default();

    for (j, &id) in state.plane_roots.iter().enumerate() {
        table_claim.add_scaled(&Affine::slot(id), eq_index(&plane_point, j));
    }

    let mut table = ProductClaim {
        rho: plane_point,
        claim: table_claim,
    };

    let mut key = ProductClaim {
        rho: Vec::new(),
        claim: Affine::slot(state.key_root),
    };

    let v = public.forest.key_variables() as usize;

    let d = public.forest.table_variables() as usize;

    for mu in 0..v {
        let order = if mu + 1 == v {
            forest_range_order(mu, public.forest.rk as usize)?
        } else {
            default_order(mu)
        };

        key = level(proof, chain, &mut state, &key, &order)?;
    }

    let key_slots = 187 + v * (v + 4);
    if key.rho.len() != v
        || state.next_slot as usize != key_slots
        || state.equations.len() != 31 + v
    {
        return Err("A0: key forest accounting".into());
    }

    println!(
        "{}_KEY_LEVELS levels={} slots={} equations={} next_round={}",
        context.name(),
        v,
        state.next_slot,
        state.equations.len(),
        state.at + 1,
    );

    for l in 0..d {
        let mu = 5 + l;

        table = level(proof, chain, &mut state, &table, &default_order(mu))?;
    }

    let table_slots = key_slots + d * (d + 14);
    if table.rho.len() != d + 5
        || state.next_slot as usize != table_slots
        || state.equations.len() != 31 + v + d
    {
        return Err("A0: table forest accounting".into());
    }

    state.slots.require_initialized(state.next_slot as usize)?;

    if chain.rounds.get(state.at).map(|r| r.name.as_str()) != Some("PSC epsilon") {
        return Err("A0: missing leaf PSC".into());
    }

    println!(
        "{}_TABLE_LEVELS levels={} slots={} equations={} next_round={}",
        context.name(),
        d,
        state.next_slot,
        state.equations.len(),
        state.at + 1,
    );

    // Materialize every outstanding relation.
    let mut mask_terms = 0_usize;

    for (i, eq) in state.equations.iter().enumerate() {
        let row = state.slots.materialize(eq)?;

        if row.coefficients.is_empty() || row.coefficients.keys().any(|&j| j >= state.next_slot) {
            return Err("A0: invalid affine row".into());
        }

        mask_terms += row.coefficients.len();

        println!(
            "{}_FOREST_ROW index={} constant={:?} mask_terms={}",
            context.name(),
            i,
            row.constant,
            row.coefficients.len(),
        );
    }

    println!(
        "{}_FOREST_ROWS equations={} mask_terms={} slots={}",
        context.name(),
        state.equations.len(),
        mask_terms,
        state.next_slot,
    );

    let name = context.name();
    if std::env::var_os(format!("FP_MIG01_{name}_LOOKUP_TRACE")).is_some() {
        let f = &public.forest;
        println!(
            "{name}_FOREST_GEOMETRY {} {} {} {} {} {d} {} {}",
            state.at + 1,
            public.calls.len(),
            f.dt,
            f.rk,
            f.nt,
            state.next_slot,
            state.equations.len(),
        );
        let emit = |kind: &str, row, j, value: E| {
            let [a, b, c] = value.0.map(Fp::value);
            println!("{name}_FOREST_VALUE {kind} {row} {j} {a} {b} {c}");
        };
        emit("theta", 0, 0, theta);
        emit("alpha", 0, 0, alpha);
        emit("padding", 0, 0, padding);
        for (row, point) in [&key.rho, &table.rho].into_iter().enumerate() {
            for (j, &value) in point.iter().enumerate() {
                emit("point", row, j as u64, value);
            }
        }
        for (row, form) in state.equations.iter().enumerate() {
            emit("constant", row, 0, form.constant);
            for (&slot, &value) in &form.slots {
                emit("slot", row, slot.into(), value);
            }
        }
    }

    println!("{}_ROOT_TIES_NATIVE=PASS", context.name());
    println!("{}_PRODUCT_LEVELS_NATIVE=PASS", context.name());
    println!("{}_TABLE_LEAVES=PENDING", context.name());

    Ok(A0Lookup {
        context,
        public,
        state,
        key,
        table,
        theta,
        alpha,
    })
}

/// One attention piece evaluated at its call's key point.
#[derive(Debug)]
pub struct WeightedPiece {
    pub segment: Segment,
    pub layer: usize,
    pub head: u64,
    pub offset: u64,
    pub point: Vec<E>,
    pub weight: E,
}

#[derive(Debug)]
pub struct AttentionCallPoint {
    pub call: usize,
    pub point: Vec<E>,
    pub forest_weight: E,
    pub pieces: Vec<WeightedPiece>,
    pub padding_weight: E,
}

pub struct A0Leaves {
    pub lookup: A0Lookup,
    pub leaves: crate::lookup_leaves::LookupLeaves,
    pub public_mles: Vec<E>,
    pub shifted_table: E,
    pub leaf_array_scale: E,
    pub row_weights: Vec<E>,
    pub column_weights: Vec<E>,
    pub bit_row_weights: Vec<E>,
    pub bit_column_weights: Vec<E>,
    pub count_weights: Vec<E>,
    pub real_keys: u64,
    pub call_points: Vec<AttentionCallPoint>,
}

fn base(n: u64) -> Result<E, &'static str> {
    Ok(E::from_base(
        Fp::from_canonical(n).map_err(|_| "A0 MLE: noncanonical value")?,
    ))
}

/// Evaluate an explicitly constructed public table.
/// Check folding against an equality-weighted sum.
pub fn checked_table_mle(rows: &[u64], point: &[E]) -> Result<E, &'static str> {
    use flashprove_iop::lookup_tables::{eq_table, fold_mle};

    if point.len() > 16 || rows.len() != (1_usize << point.len()) {
        return Err("A0 MLE: table geometry");
    }

    let values = rows
        .iter()
        .map(|&v| base(v))
        .collect::<Result<Vec<_>, _>>()?;

    let folded = fold_mle(values.clone(), point)?;

    let weights = eq_table(point)?;

    let direct = values
        .iter()
        .zip(&weights)
        .fold(E::ZERO, |s, (&v, &w)| s + v * w);

    if folded != direct {
        return Err("A0 MLE: independent arithmetic mismatch");
    }

    if weights.iter().copied().fold(E::ZERO, |s, v| s + v) != E::ONE {
        return Err("A0 MLE: equality partition");
    }

    Ok(folded)
}

/// Derive the point and weight of each attention call,
/// followed by the points and weights of its pieces.
///
/// Upstream forestPad:
/// rho = zx | zy
/// zk = zy[hi..] | zx
/// e_c = eq(zy[..hi], first[c] >> iota[c])
///
/// Upstream AttentionSubProof::run:
/// wp = eq(zk[..n-b], offset >> b)
pub fn attention_points(
    public: &PublicAttention,
    rho: &[E],
) -> Result<Vec<AttentionCallPoint>, String> {
    let f = &public.forest;

    let dt = f.dt as usize;
    let rk = f.rk as usize;

    if rho.len() != dt + rk || public.calls.len() != f.first.len() {
        return Err("A0 POINTS: invalid forest point".into());
    }

    let zx = &rho[..dt];
    let zy = &rho[dt..];

    let mut result = Vec::new();

    for (q, c) in public.calls.iter().enumerate() {
        let iota = f.iota[q] as usize;

        let hi = rk.checked_sub(iota).ok_or("A0 POINTS: invalid iota")?;

        let pre = f.first[q] >> iota;

        if pre >= (1_usize << hi) {
            return Err("A0 POINTS: invalid call prefix".into());
        }

        let forest_weight = eq_index(&zy[..hi], pre);

        let mut point = zy[hi..].to_vec();
        point.extend_from_slice(zx);

        if point.len() != c.n as usize {
            return Err("A0 POINTS: call dimension".into());
        }

        let mut pieces = Vec::new();

        let mut occupied = 0_u64;

        let mut sum = E::ZERO;

        for p in &c.pieces {
            let b = p.bits as usize;

            let prefix = point
                .len()
                .checked_sub(b)
                .ok_or("A0 POINTS: invalid piece size")?;

            let size = 1_u64 << p.bits;

            if p.offset != occupied || p.offset % size != 0 {
                return Err("A0 POINTS: noncanonical placement".into());
            }

            occupied = occupied
                .checked_add(size)
                .ok_or("A0 POINTS: offset overflow")?;

            let index =
                usize::try_from(p.offset >> p.bits).map_err(|_| "A0 POINTS: index overflow")?;

            if index >= (1_usize << prefix) {
                return Err("A0 POINTS: prefix overflow".into());
            }

            let weight = eq_index(&point[..prefix], index);

            sum += weight;

            pieces.push(WeightedPiece {
                segment: p.segment,
                layer: p.layer,
                head: p.head,
                offset: p.offset,
                point: point[prefix..].to_vec(),
                weight,
            });
        }

        if occupied != c.total {
            return Err("A0 POINTS: piece total".into());
        }

        let padding_weight = E::ONE - sum;

        // Independently decompose the padding suffix
        // into aligned binary intervals.
        //
        // No enumeration of 2^20 keys is necessary.
        let mut at = c.total;

        let end = 1_u64 << c.n;

        let mut direct_padding = E::ZERO;

        while at < end {
            let remaining = end - at;

            let alignment = if at == 0 { c.n } else { at.trailing_zeros() };

            let bits = alignment.min(63 - remaining.leading_zeros());

            let prefix = c.n - bits;

            direct_padding += eq_index(&point[..prefix as usize], (at >> bits) as usize);

            at += 1_u64 << bits;
        }

        if padding_weight != direct_padding {
            return Err("A0 POINTS: padding weight mismatch".into());
        }

        result.push(AttentionCallPoint {
            call: q,
            point,
            forest_weight,
            pieces,
            padding_weight,
        });
    }

    // Independent check of the outer forest partition.
    let mut outer = result.iter().fold(E::ZERO, |s, c| s + c.forest_weight);

    for y in f.nt..(1_usize << rk) {
        outer += eq_index(zy, y);
    }

    if outer != E::ONE {
        return Err("A0 POINTS: forest partition".into());
    }

    Ok(result)
}

impl A0Lookup {
    pub fn reduce_leaves(mut self, proof: &[u8], chain: &ChainWalk) -> Result<A0Leaves, String> {
        let context = self.context;
        use flashprove_iop::lookup_planes::{count_weights, real_key_count, PlaneWeights};

        use flashprove_iop::lookup_tables::eq_table;

        let v = self.public.forest.key_variables() as usize;
        let d = self.public.forest.table_variables() as usize;
        let table_slots = 187 + v * (v + 4) + d * (d + 14);
        if self.state.next_slot as usize != table_slots || self.state.equations.len() != 31 + v + d
        {
            return Err("A0 LEAVES: invalid entry state".into());
        }

        let f = &self.public.forest;

        let kt = f.kt as usize;
        let ck = f.ck as usize;
        let d = f.table_variables() as usize;
        let m = d + 5;

        let lm = self.public.lmb as usize;

        if d == 0 || d > 24 {
            return Err("A0 LEAVES: reference geometry".into());
        }

        let leaves =
            crate::lookup_leaves::run_generic(proof, chain, &mut self.state, &self.table, d)?;

        if self.state.next_slot as usize != table_slots + 4 * d + 20
            || self.state.equations.len() != 32 + v + d
            || leaves.bit_slot + 1 != self.state.next_slot
        {
            return Err("A0 LEAVES: final accounting".into());
        }

        let point = &leaves.pending_leaf.point;

        if point.len() != m || leaves.bit_point.len() != m {
            return Err("A0 LEAVES: point inventory".into());
        }

        let call_weights = eq_table(&point[kt..kt + ck])?;

        let mut public_mles = Vec::new();

        let mut shifted_table = E::ZERO;

        for (q, call) in self.public.calls.iter().enumerate() {
            let k = call.k as usize;

            let table = self
                .public
                .tables
                .get(q)
                .ok_or("A0 LEAVES: missing public table")?;

            let value = checked_table_mle(table, &point[kt - k..kt])?;

            public_mles.push(value);

            shifted_table += call_weights[q] * (value + base(q as u64)? * self.theta);

            println!(
                "{}_PUBLIC_MLE call={} name={} value={:?}",
                context.name(),
                q,
                call.name,
                value,
            );
        }

        if public_mles.len() != 4 {
            return Err("A0 LEAVES: table inventory".into());
        }

        let leaves_a = self.alpha - E::ONE - shifted_table;

        let leaf_array_scale = leaves.pending_leaf.array_scale * leaves_a;

        println!("{}_PUBLIC_SHIFTED_TABLE={shifted_table:?}", context.name());

        println!("{}_LEAVES_A={leaves_a:?}", context.name());

        println!("{}_LEAF_ARRAY_SCALE={leaf_array_scale:?}", context.name());

        let leaf_weights = PlaneWeights::new(point, kt, ck, lm)?;

        let bit_weights = PlaneWeights::new(&leaves.bit_point, kt, ck, lm)?;

        let row_weights = leaf_weights.row_weights();

        let column_weights = leaf_weights.column_weights(self.public.calls.len(), ck)?;

        let bit_row_weights = bit_weights.row_weights();

        let bit_column_weights = bit_weights.column_weights(self.public.calls.len(), ck)?;

        let count_weights = count_weights(lm)?;

        for w in [
            &row_weights,
            &column_weights,
            &bit_row_weights,
            &bit_column_weights,
        ] {
            if w.iter().copied().fold(E::ZERO, |s, v| s + v) != E::ONE {
                return Err("A0 PLANES: weight partition".into());
            }
        }

        let plane_columns = f.plane_columns(lm as u32)? as usize;
        if row_weights.len() != 1usize << lm
            || bit_row_weights.len() != 1usize << lm
            || column_weights.len() != plane_columns
            || bit_column_weights.len() != plane_columns
            || count_weights.len() != 1usize << lm
        {
            return Err("A0 PLANES: geometry mismatch".into());
        }

        let real_keys = real_key_count(f.key_variables(), f.padding_count()?)?;

        if real_keys != self.public.calls.iter().map(|c| c.total).sum::<u64>() {
            return Err("A0 PLANES: real key count".into());
        }

        println!(
            "{}_PLANE_WEIGHTS rows={} columns={} count_rows={} real_keys={}",
            context.name(),
            row_weights.len(),
            column_weights.len(),
            count_weights.len(),
            real_keys,
        );

        let call_points = attention_points(&self.public, &self.key.rho)?;

        // Diagnostic-only export of the public
        // main attention lookup state.
        if std::env::var_os("RUSTFLASH_A0_DUMP").is_some() {
            let emit = |name: &str, j: usize, value: E| {
                println!("{}_PUBLIC_RUST {name} {j} {value:?}", context.name());
            };

            emit("theta", 0, self.theta);
            emit("alpha", 0, self.alpha);

            emit(
                "padding_product",
                0,
                f.padding_factor(self.theta, self.alpha)?,
            );

            emit("shifted_table", 0, shifted_table);
            emit("leaves_a", 0, leaves_a);

            for (q, &value) in public_mles.iter().enumerate() {
                emit("table_mle", q, value);

                emit("forest_weight", q, call_points[q].forest_weight);

                emit("padding_key", q, f.pad_key(q, self.theta)?);
            }

            for (y, &count) in f.public.iter().enumerate() {
                emit("padding_count", y, base(count)?);

                println!(
                    "{}_PUBLIC_RUST_TREE {} {} {}",
                    context.name(),
                    y,
                    f.call_of[y],
                    count,
                );
            }

            let dt = f.dt as usize;

            for (j, &value) in self.key.rho[..dt].iter().enumerate() {
                emit("zx", j, value);
            }

            for (j, &value) in self.key.rho[dt..].iter().enumerate() {
                emit("zy", j, value);
            }

            for (j, &value) in point.iter().enumerate() {
                emit("leaf_point", j, value);
            }

            println!("{}_PUBLIC_RUST_END", context.name());
        }

        let mut total_pieces = 0_usize;

        for c in &call_points {
            total_pieces += c.pieces.len();

            println!(
                "{}_CALL_POINT call={} bits={} pieces={} forest_weight={:?} padding_weight={:?}",
                context.name(),
                c.call,
                c.point.len(),
                c.pieces.len(),
                c.forest_weight,
                c.padding_weight,
            );

            for p in &c.pieces {
                println!(
                    "{}_PIECE call={} segment={:?} layer={} head={} offset={} bits={} weight={:?}",
                    context.name(),
                    c.call,
                    p.segment,
                    p.layer,
                    p.head,
                    p.offset,
                    p.point.len(),
                    p.weight,
                );
            }
        }

        if total_pieces
            != self
                .public
                .calls
                .iter()
                .map(|c| c.pieces.len())
                .sum::<usize>()
        {
            return Err("A0 POINTS: reference piece inventory".into());
        }

        self.state
            .slots
            .require_initialized(self.state.next_slot as usize)?;

        println!(
            "{}_LEAVES_COMPLETE slots={} equations={} pending_leaf=1 bit_slot={} next_round={}",
            context.name(),
            self.state.next_slot,
            self.state.equations.len(),
            leaves.bit_slot,
            self.state.at + 1,
        );

        println!("{}_PUBLIC_MLE_DIFFERENTIAL=4/4", context.name());
        println!(
            "{}_PIECE_WEIGHTS={}/{}",
            context.name(),
            total_pieces,
            total_pieces
        );
        println!("{}_PADDING_WEIGHT_DIFFERENTIAL=4/4", context.name());
        println!("{}_TABLE_LEAVES_NATIVE=PASS", context.name());
        println!("{}_MULTIPLICITY_BITS_NATIVE=PASS", context.name());
        println!("{}_PLANE_BINDING=PENDING", context.name());
        println!("{}_KEY_JOIN=PENDING", context.name());

        Ok(A0Leaves {
            lookup: self,
            leaves,
            public_mles,
            shifted_table,
            leaf_array_scale,
            row_weights,
            column_weights,
            bit_row_weights,
            bit_column_weights,
            count_weights,
            real_keys,
            call_points,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kl_fixture(shifts: &[u32], moe: bool) -> Vec<u8> {
        let extra = if moe { 3 * (shifts.len() / 2) } else { 0 };

        let mut bytes = vec![0_u8; 4 * (shifts.len() * 13 + extra)];

        for (layer, &shift) in shifts.iter().enumerate() {
            let at = 4 * (13 * layer + 11);

            bytes[at..at + 4].copy_from_slice(&shift.to_le_bytes());
        }

        bytes
    }

    #[test]
    fn exact_kl_group_selection_with_moe() {
        let kl = kl_fixture(&[4, 5, 6, 7, 9, 10, 11, 12], true);

        assert_eq!(kl.len(), 464);

        assert_eq!(attention_shifts(&kl, 8, 4, 2, 0).unwrap(), [4, 5, 6, 7],);

        assert_eq!(attention_shifts(&kl, 8, 4, 2, 1).unwrap(), [9, 10, 11, 12],);
    }

    #[test]
    fn exact_kl_without_moe() {
        let kl = kl_fixture(&[12; 8], false);

        assert_eq!(kl.len(), 416);

        assert_eq!(attention_shifts(&kl, 8, 0, 2, 0).unwrap(), [12; 4],);
    }

    #[test]
    fn kl_layout_mismatch_rejected() {
        let ordinary = kl_fixture(&[12; 8], false);
        let moe = kl_fixture(&[12; 8], true);

        assert!(attention_shifts(&ordinary, 8, 4, 2, 0).is_err());

        assert!(attention_shifts(&moe, 8, 0, 2, 0).is_err());
    }

    #[test]
    fn kl_truncated_and_extended_rejected() {
        let mut kl = kl_fixture(&[12; 8], true);

        kl.pop();

        assert!(attention_shifts(&kl, 8, 4, 2, 0).is_err());

        kl.extend_from_slice(&[0, 0]);

        assert!(attention_shifts(&kl, 8, 4, 2, 0).is_err());
    }

    #[test]
    fn kl_invalid_group_rejected() {
        let kl = kl_fixture(&[12; 8], true);

        for group in [2, usize::MAX] {
            assert!(attention_shifts(&kl, 8, 4, 2, group).is_err());
        }
    }

    #[test]
    fn kl_invalid_shift_rejected() {
        for invalid in [0, 3, 13, 256, u32::MAX] {
            let kl = kl_fixture(&[12, 12, invalid, 12, 12, 12, 12, 12], true);

            assert!(attention_shifts(&kl, 8, 4, 2, 0).is_err());
        }
    }

    #[test]
    fn kl_shift_mutation_changes_public_tables() {
        let a = kl_fixture(&[12; 8], true);
        let b = kl_fixture(&[8; 8], true);

        let sh_a = attention_shifts(&a, 8, 4, 2, 0).unwrap()[0];

        let sh_b = attention_shifts(&b, 8, 4, 2, 0).unwrap()[0];

        let softmax = softmax_table(12, 8).unwrap();

        let (t0, a) = table(&call(Kind::KFD, sh_a), &softmax, 7).unwrap();

        let (_, b) = table(&call(Kind::KFD, sh_b), &softmax, 7).unwrap();

        assert_ne!(a, b);

        assert_eq!(a[t0 as usize], 4304412672);
        assert_eq!(b[t0 as usize], 4295557632);
    }

    fn call(kind: Kind, shift: u32) -> Call {
        Call {
            name: "test".into(),
            kind,
            shift,
            pieces: Vec::new(),
            total: 1,
            n: 20,
            k: 16,
        }
    }

    #[test]
    fn exact_softmax_fixture() {
        let s = softmax_table(12, 8).unwrap();

        assert_eq!(s[0], 4096);

        assert_eq!(s.last(), Some(&1));

        assert!(s.windows(2).all(|w| w[0] >= w[1]));

        assert_eq!(s.len(), 2307);
    }

    #[test]
    fn exact_kr_rows() {
        let s = softmax_table(12, 8).unwrap();

        let (t0, t) = table(&call(Kind::KR, 8), &s, 7).unwrap();

        assert_eq!(t0, 0);
        assert_eq!(t[0], 0);
        assert_eq!(t[255], 255);

        assert_eq!(t[256], (1_u64 << 20) + (1_u64 << 40));

        assert_eq!(t[65535], 255 + (255_u64 << 20) + (1_u64 << 40));
    }

    #[test]
    fn exact_wh_and_range_tables() {
        let s = softmax_table(12, 8).unwrap();

        let (_, wh) = table(&call(Kind::WH, 0), &s, 7).unwrap();

        let (_, r) = table(&call(Kind::R16, 0), &s, 7).unwrap();

        for i in 0..65536 {
            assert_eq!(r[i], i as u64);

            assert_eq!(wh[i], ((i & 255) + ((i >> 8) << 20)) as u64);
        }
    }

    #[test]
    fn exact_kfd_boundaries() {
        let s = softmax_table(12, 8).unwrap();

        let (t0, t) = table(&call(Kind::KFD, 8), &s, 7).unwrap();

        let c = (s.len() as u64) << 8;

        let rho = 65536_u64 - 256;

        let smax = 128_u64 * 2047 * 2047;

        let nh = (4 * smax + 1).div_ceil(rho);

        assert_eq!(t0, s.len() as u64);

        assert_eq!(t[0], 4096_u64 << 33);

        assert_eq!(t[t0 as usize], c - 256 + (1_u64 << 32));

        assert_eq!(t[(t0 + nh) as usize], c - 256 + rho / 2 + (1_u64 << 32));
    }

    #[test]
    fn invalid_table_parameters_rejected() {
        let s = softmax_table(12, 8).unwrap();

        assert!(softmax_table(0, 8).is_err());
        assert!(softmax_table(12, 13).is_err());

        assert!(table(&call(Kind::KR, 13), &s, 7,).is_err());

        let mut c = call(Kind::KFD, 8);

        c.k = 8;

        assert!(table(&c, &s, 7).is_err());
    }

    #[test]
    fn exact_attention_mle() {
        let point = [base(2).unwrap(), base(3).unwrap()];

        let rows = [1_u64, 4, 9, 16];

        // High-bit-first equality weights:
        // (2, -3, -4, 6).
        // 2 - 12 - 36 + 96 = 50.
        assert_eq!(checked_table_mle(&rows, &point).unwrap(), base(50).unwrap(),);
    }

    #[test]
    fn invalid_attention_mle_rejected() {
        assert!(checked_table_mle(&[1, 2, 3], &[E::ONE; 2],).is_err());

        assert!(checked_table_mle(&[u64::MAX], &[],).is_err());
    }

    #[test]
    fn attention_tables_at_boolean_points() {
        let softmax = softmax_table(12, 8).unwrap();

        for kind in [Kind::KR, Kind::KFD, Kind::R16, Kind::WH] {
            let c = call(kind, 8);

            let (_, rows) = table(&c, &softmax, 7).unwrap();

            for i in [0_usize, 255, 2307, 65535] {
                let point: Vec<E> = (0..16)
                    .rev()
                    .map(|b| if (i >> b) & 1 == 0 { E::ZERO } else { E::ONE })
                    .collect();

                assert_eq!(
                    checked_table_mle(&rows, &point).unwrap(),
                    base(rows[i]).unwrap(),
                );
            }
        }
    }
}

#[cfg(test)]
mod attention_context_tests {
    use super::AttentionContext;

    #[test]
    fn a0_context_preserves_boundaries() {
        let c = AttentionContext::reference(1, 1667).unwrap();

        assert_eq!(c.request_group(), 1);
        assert_eq!(c.model_group(), 0);
        assert_eq!(c.first_round(), 1667);
        assert_eq!(c.name(), "A0");

        for r in 1666..=3204 {
            assert_eq!(c.arithmetic_at(r).unwrap(), r);
        }
    }

    #[test]
    fn a1_context_translates_boundaries() {
        let c = AttentionContext::reference(3, 4869).unwrap();

        assert_eq!(c.request_group(), 3);
        assert_eq!(c.model_group(), 1);
        assert_eq!(c.first_round(), 4869);
        assert_eq!(c.name(), "A1");

        for r in 1666..=3204 {
            assert_eq!(c.arithmetic_at(r).unwrap(), r + 3202);
        }
    }

    #[test]
    fn context_rejects_wrong_group() {
        for g in [0, 2, 4, 5, usize::MAX] {
            assert!(AttentionContext::reference(g, 4869).is_err());
        }
    }

    #[test]
    fn context_rejects_wrong_boundary() {
        for (g, r) in [(1, 4869), (3, 1667), (3, 4870), (1, 0)] {
            assert!(AttentionContext::reference(g, r).is_err());
        }
    }

    #[test]
    fn arithmetic_context_excludes_cs() {
        let c = AttentionContext::reference(3, 4869).unwrap();

        for r in [0, 1665, 3205, 3206, usize::MAX] {
            assert!(c.arithmetic_at(r).is_err());
        }
    }
}
