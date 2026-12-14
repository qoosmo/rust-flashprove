//! H821 output-head public lookup reconstruction.
//!
//! Upstream revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! cp_verify.cpp:1643-1840
//! vf_norm_digit_rows.h:24-52
//! vf_output_head_plan.inc
//!
//! Restricted reference-policy implementation.
//! No lookup equation or token proof is discharged here.

use std::collections::{BTreeMap, BTreeSet};

use flashprove_field::Fp;
use flashprove_iop::lookup_forest::{CallSpec, Forest};

use crate::lookup_public::{PlacedCall, PlacedSegment};

#[derive(Debug)]
pub struct HeadGeometry {
    pub tokens: u64,
    pub channels: u64,
    pub vocabulary: u64,
    pub jv: u64,
    pub jva: u64,
    pub row_digits: u64,
    pub features: u64,
    pub filled: u64,
    pub m: u64,
    pub k: u64,
    pub md: u64,
    pub kd: u64,
    pub mr: u64,
    pub kr: u64,
    pub fill_d: u64,
    pub fill_r: u64,
    pub kb: u64,
}

pub struct PublicHead {
    pub geometry: HeadGeometry,
    pub calls: Vec<PlacedCall>,
    pub forest: Forest,
    pub tables: Vec<Vec<u64>>,
    pub token: u32,
}

/// Exact integer FE recurrence.
/// Upstream cp_verify.cpp:1735-1748.
pub fn exponential_table(st: u32, sh: u32, f: u32) -> Result<Vec<u64>, &'static str> {
    const NQ: [u128; 7] = [
        4034748383, 4162825045, 4228380000, 4261543596, 4278222806, 4286586875, 4290775040,
    ];

    if f != 24 || !(7..=8).contains(&sh) {
        return Err("H FE: invalid policy");
    }

    let n = if st.checked_add(4) == Some(sh) {
        484_u128
    } else {
        let q = st.checked_sub(sh).ok_or("H FE: invalid exponent")?;

        if !(4..=10).contains(&q) {
            return Err("H FE: invalid exponent");
        }

        NQ[(q - 4) as usize]
    };

    let mut g = 1_u128 << (f + 17);

    let mut table = Vec::with_capacity(65536);

    for u in 0_u64..65536 {
        let ex = ((g + 131071) >> 17) as u64;

        if ex == 0 || ex > (1_u64 << f) {
            return Err("H FE: exponential range");
        }

        table.push(u + (ex << 16));

        g = (g * n + 0xffff_ffff) >> 32;
    }

    Ok(table)
}

fn table(kind: &str, fe: &[u64]) -> Result<(u32, u64, Vec<u64>), String> {
    let (k, t0, values) = match kind {
        "R16" => (16, 0, (0..65536_u64).collect()),

        "R8" => (8, 0, (0..256_u64).collect()),

        "FC" => {
            let values = (0..65536_i64)
                .map(|t| {
                    let c = (t - 32768).clamp(-2047, 2047);
                    t as u64 + (((c + 2048) as u64) << 28)
                })
                .collect();

            (16, 32768, values)
        }

        "FE" => (16, 0, fe.to_vec()),

        _ => return Err("H: unsupported lookup kind".into()),
    };

    if values.len() != (1_usize << k) || values.iter().any(|&v| Fp::from_canonical(v).is_err()) {
        return Err("H: invalid lookup table".into());
    }

    Ok((k, t0, values))
}

pub fn reconstruct(policy: &[u8], token: u32, vocabulary: u32) -> Result<PublicHead, String> {
    let source = std::str::from_utf8(policy).map_err(|_| "H: invalid policy encoding")?;

    let mut words = BTreeMap::<&str, u64>::new();
    let mut lines = Vec::new();

    for line in source.lines() {
        let w: Vec<_> = line.split_whitespace().collect();

        if w.is_empty() || w[0].starts_with('#') {
            continue;
        }

        if w[0] == "callH" {
            if w.len() < 4 {
                return Err("H: incomplete callH".into());
            }

            lines.push(w);
        } else if w.len() == 2 {
            if let Ok(n) = w[1].parse::<u64>() {
                if words.insert(w[0], n).is_some() {
                    return Err("H: duplicate policy key".into());
                }
            }
        }
    }

    let get = |key: &str| {
        words
            .get(key)
            .copied()
            .ok_or_else(|| format!("H: missing policy key {key}"))
    };

    // The first implementation deliberately supports
    // the validated H821 reference policy only.
    let full = match (get("lt")?, get("d")?, get("V")?) {
        (6, 512, 512) => false,
        (10, 5120, 202048) => true,
        _ => return Err("H: unsupported model geometry".into()),
    };
    for (key, expected) in [
        ("lt", if full { 10 } else { 6 }),
        ("d", if full { 5120 } else { 512 }),
        ("V", if full { 202048 } else { 512 }),
        ("lB", if full { 6 } else { 4 }),
        ("xl", 5),
        ("la", if full { 16 } else { 8 }),
        ("nmin", 20),
        ("lidb", if full { 28 } else { 24 }),
        ("lmhf", if full { 16 } else { 14 }),
        ("NHf", if full { 4 } else { 1 }),
        ("lmhd", if full { 14 } else { 12 }),
        ("lmhr", if full { 13 } else { 12 }),
        ("lmbH", if full { 15 } else { 13 }),
        ("toksrc", 1),
        ("F", 24),
        ("sT", 4),
        ("sh", 8),
    ] {
        if get(key)? != expected {
            return Err(format!("H: unsupported policy parameter {key}"));
        }
    }

    let nmin_h = words.get("nminH").copied().unwrap_or(get("nmin")?);
    if nmin_h != (if full { 27 } else { 20 }) {
        return Err("H: unsupported nminH override".into());
    }

    let lt = get("lt")? as u32;
    let tokens = 1_u64 << lt;
    let d = get("d")?;
    let v = get("V")?;

    if u64::from(vocabulary) != v || token >= vocabulary {
        return Err("H: invalid client-bound token".into());
    }

    let s2 = 1_u64
        << get("la")?
            .checked_sub(u64::from(lt))
            .ok_or("H: feature block")?;

    let jv = v.div_ceil(s2) * s2;
    let jva = 1_u64 << (64 - (jv - 1).leading_zeros() - 1);

    let row_digits: u64 = 99 + 21;

    let features = 4 * d + 6 * jv;

    let m = 1_u64 << get("lmhf")?;
    let md = 1_u64 << get("lmhd")?;
    let mr = 1_u64 << get("lmhr")?;

    let unit = get("NHf")? * m / tokens;

    let filled = features.div_ceil(unit) * unit;

    let fill_d = (2 * d).div_ceil(md / tokens) * (md / tokens);

    let fill_r = row_digits.div_ceil(mr / tokens) * (mr / tokens);

    let segments = [
        ("NF", "R16", d),
        ("NFH", "R16", d),
        ("HD0", "R16", jv),
        ("HD1", "R16", jv),
        ("ROW", "R8", row_digits),
        ("HD2", "R8", jv),
        ("CNF", "FC", d),
        ("HE0", "FE", jva),
        ("HE1", "FE", jv - jva),
    ];

    let fe = exponential_table(get("sT")? as u32, get("sh")? as u32, get("F")? as u32)?;

    if lines.len() != 6 {
        return Err("H: expected six lookup calls".into());
    }

    let mut seen = BTreeSet::new();
    let mut names = BTreeSet::new();

    let mut calls = Vec::new();
    let mut tables = Vec::new();

    let floor = (nmin_h as u32).checked_sub(lt).ok_or("H: call floor")?;

    for line in lines {
        let name = line[1];
        let kind = line[2];

        if !names.insert(name) {
            return Err("H: duplicate lookup call".into());
        }

        let mut chunks = Vec::<(u64, usize, usize)>::new();
        let mut placed_segments = Vec::new();
        let mut total = 0_u64;

        for &sn in &line[3..] {
            let &(_, sk, count) = segments
                .iter()
                .find(|s| s.0 == sn)
                .ok_or_else(|| format!("H: unknown segment {sn}"))?;

            if sk != kind || !seen.insert(sn) {
                return Err(format!("H: invalid segment {sn}"));
            }

            let segment = placed_segments.len();

            placed_segments.push(PlacedSegment {
                name: sn.into(),
                moe: false,
                positions: vec![usize::MAX; count as usize],
            });

            let mut first = 0_usize;

            for b in (0..=40).rev() {
                if (count >> b) & 1 != 0 {
                    let size = 1_u64 << b;
                    chunks.push((size, segment, first));
                    first += size as usize;
                }
            }

            if first != count as usize {
                return Err("H: segment chunk inventory".into());
            }

            total += count;
        }

        chunks.sort_by_key(|c| std::cmp::Reverse(c.0));

        let lj = (64 - (total - 1).leading_zeros()).max(floor);

        let columns = 1_usize << lj;

        let mut used = vec![0_u8; columns];
        let mut at = 0_usize;

        for (size, segment, first) in chunks {
            let end = at + size as usize;

            if at % size as usize != 0 || end > columns {
                return Err("H: invalid chunk placement".into());
            }

            used[at..end].fill(1);

            for x in 0..size as usize {
                placed_segments[segment].positions[first + x] = at + x;
            }

            at = end;
        }

        let (k, t0, values) = table(kind, &fe)?;

        let pad = values[t0 as usize];

        let spec = CallSpec {
            n: lj + lt,
            k,
            t0,
            padding_key: Fp::from_canonical(pad).map_err(|_| "H: invalid padding key")?,
        };

        println!(
            "H_PUBLIC_CALL name={} kind={} n={} k={} columns={} real_columns={} real_keys={} t0={} pad_key={}",
            name,
            kind,
            spec.n,
            spec.k,
            columns,
            total,
            total * tokens,
            t0,
            pad,
        );

        if !full {
            for seg in &placed_segments {
                for (index, position) in seg.positions.iter().enumerate() {
                    println!(
                        "H_PUBLIC_SEGMENT call={} name={} index={} position={}",
                        name, seg.name, index, position,
                    );
                }
            }

            for (index, value) in values.iter().enumerate() {
                println!(
                    "H_PUBLIC_TABLE call={} index={} value={}",
                    name, index, value,
                );
            }
        }

        calls.push(PlacedCall {
            name: name.into(),
            spec,
            used,
            segments: placed_segments,
        });

        tables.push(values);
    }

    if seen.len() != segments.len() {
        return Err("H: omitted lookup segment".into());
    }

    let specs: Vec<_> = calls.iter().map(|c| c.spec).collect();

    let mut forest = Forest::new(&specs, get("lidb")? as u32)?;

    for (q, c) in calls.iter().enumerate() {
        if u64::from(forest.iota[q]) != get(&format!("iotaH_{q}"))? {
            return Err("H: invalid forest iota".into());
        }

        for (j, &state) in c.used.iter().enumerate() {
            if state == 0 {
                forest.add_padding(q, j as u64 * tokens, tokens)?;
            }
        }

        // Padded vocabulary entries are additional
        // public keys. For this fixture V == JV.
        for seg in &c.segments {
            if seg.name.starts_with('H') {
                let v0 = if seg.name == "HE1" { jva } else { 0 };

                let start = v.saturating_sub(v0);

                for &position in seg.positions.iter().skip(start as usize) {
                    forest.add_padding(q, position as u64 * tokens, tokens)?;
                }
            }
        }
    }

    forest.validate_padding()?;

    if u64::from(forest.dt) < get("la")? {
        return Err("H: forest depth".into());
    }
    let kb = forest.plane_columns(get("lmbH")? as u32)?;

    if !full
        && (forest.dt != 20
            || forest.nt != 6
            || forest.rk != 3
            || forest.key_variables() != 23
            || forest.table_variables() != 19
            || kb != 1536)
    {
        return Err("H: unexpected forest geometry".into());
    }

    for y in 0..forest.nt {
        println!(
            "H_PUBLIC_TREE tree={} call={} padding={}",
            y, calls[forest.call_of[y]].name, forest.public[y],
        );
    }

    println!(
        "H_PUBLIC_GEOMETRY dt={} nt={} rk={} v={} d={} planes={} empty_keys={} padding={}",
        forest.dt,
        forest.nt,
        forest.rk,
        forest.key_variables(),
        forest.table_variables(),
        kb,
        forest.empty_keys(),
        forest.padding_count()?,
    );

    let geometry = HeadGeometry {
        tokens,
        channels: d,
        vocabulary: v,
        jv,
        jva,
        row_digits,
        features,
        filled,
        m,
        k: filled / unit,
        md,
        kd: fill_d / (md / tokens),
        mr,
        kr: fill_r / (mr / tokens),
        fill_d,
        fill_r,
        kb,
    };

    println!("H_PUBLIC_MATRICES {:?}", geometry);

    println!("H_PUBLIC_TOKEN token={} vocabulary={}", token, v);
    println!("H_PUBLIC_LOOKUP_NATIVE=PASS");

    Ok(PublicHead {
        geometry,
        calls,
        forest,
        tables,
        token,
    })
}

/// Outstanding head lookup relations.
/// Upstream vf_lookup_argument.h:206-312.
pub struct HeadLookup {
    pub public: PublicHead,
    pub state: crate::lookup_levels::LookupState,
    pub key: crate::lookup_levels::ProductClaim,
    pub table: crate::lookup_levels::ProductClaim,
    pub leaves: crate::lookup_leaves::LookupLeaves,
    pub theta: flashprove_field::Ext3,
    pub alpha: flashprove_field::Ext3,
}

pub fn reduce(
    proof: &[u8],
    chain: &crate::ChainWalk,
    public: PublicHead,
    first_round: usize,
    capacity: usize,
) -> Result<HeadLookup, String> {
    use crate::lookup_levels::{draw_point, reduce_products, LookupState};

    if chain.label != 0x46524d01 || first_round == 0 || capacity == 0 {
        return Err("H LOOKUP: invalid entry".into());
    }

    let v = public.forest.key_variables();
    let d = public.forest.table_variables();
    let spec = crate::native_model_lookup::LookupSpec::forest(v, d, true);
    let (root_count, _, _) = spec.validate()?;
    let at = first_round - 1;
    let theta = draw_point(chain, at, "LKP shift", 1)?[0];
    let alpha = draw_point(chain, at + 1, "LKP", 1)?[0];
    let padding = public.forest.padding_factor(theta, alpha)?;

    println!("H_LOOKUP_THETA={theta:?}");
    println!("H_LOOKUP_ALPHA={alpha:?}");
    println!("H_LOOKUP_PADDING={padding:?}");

    let roots = crate::lookup_tie::reconstruct_root_ties(
        proof,
        chain,
        at + 2,
        capacity,
        root_count as usize,
        padding,
    )?;
    let mut state = LookupState {
        slots: roots.slots,
        equations: roots.equations,
        next_slot: roots.next_slot,
        at: roots.next_index,
        key_root: roots.key_root,
        plane_roots: roots.plane_roots,
    };
    println!(
        "H_ROOT_TIES roots={root_count} equations={} slots={} next_round={}",
        state.equations.len(),
        state.next_slot,
        state.at + 1,
    );

    let products = reduce_products(proof, chain, &mut state, &public.forest)?;
    if std::env::var_os("FP_MIG01_HEAD_LOOKUP_TRACE").is_some() {
        let forest = &public.forest;
        println!(
            "HEAD_FOREST_GEOMETRY {} {} {} {} {} {} {} {}",
            state.at + 1,
            public.calls.len(),
            forest.dt,
            forest.rk,
            forest.nt,
            d,
            state.next_slot,
            state.equations.len(),
        );
        let emit = |kind: &str, row, index, value: E| {
            let [a, b, c] = value.0.map(Fp::value);
            println!("HEAD_FOREST_VALUE {kind} {row} {index} {a} {b} {c}");
        };
        emit("theta", 0, 0, theta);
        emit("alpha", 0, 0, alpha);
        emit("padding", 0, 0, padding);
        for (row, point) in [&products.key.rho, &products.table.rho]
            .into_iter()
            .enumerate()
        {
            for (index, &value) in point.iter().enumerate() {
                emit("point", row, index, value);
            }
        }
        for (row, form) in state.equations.iter().enumerate() {
            emit("constant", row, 0, form.constant);
            for (&index, &value) in &form.slots {
                emit("slot", row, index as usize, value);
            }
        }
    }
    let leaves =
        crate::lookup_leaves::run_generic(proof, chain, &mut state, &products.table, d as usize)?;
    let key = products.key;
    let table = products.table;

    state.slots.require_initialized(state.next_slot as usize)?;

    let mut mask_terms = 0;

    for eq in &state.equations {
        let row = state.slots.materialize(eq)?;

        if row.coefficients.is_empty() || row.coefficients.keys().any(|&i| i >= state.next_slot) {
            return Err("H LOOKUP: invalid affine row".into());
        }

        mask_terms += row.coefficients.len();
    }

    println!(
        "H_LOOKUP_ROWS equations={} slots={} mask_terms={} pending_leaf=1",
        state.equations.len(),
        state.next_slot,
        mask_terms,
    );

    println!(
        "H_LEAVES slots={} bit_slot={} next_round={}",
        state.next_slot,
        leaves.bit_slot,
        state.at + 1,
    );

    println!("H_KEY_POINT={:?}", key.rho);
    println!("H_TABLE_POINT={:?}", table.rho);
    println!("H_ROOT_TIES_NATIVE=PASS");
    println!("H_PRODUCT_LEVELS_NATIVE=PASS");
    println!("H_LEAVES_NATIVE=PASS");

    Ok(HeadLookup {
        public,
        state,
        key,
        table,
        leaves,
        theta,
        alpha,
    })
}

use flashprove_field::Ext3 as E;
use flashprove_iop::lookup_u3::{PlaneClaims, PlaneOffsets, U3Equation};

/// Head lookup relations awaiting physical settlement.
pub struct HeadPlanes {
    pub lookup: HeadLookup,
    pub public_mles: Vec<E>,
    pub shifted_table: E,
    pub leaves_a: E,
    pub rows0: Vec<E>,
    pub rows1: Vec<E>,
    pub columns0: Vec<E>,
    pub columns1: Vec<E>,
    pub counts: Vec<E>,
    pub claims: PlaneClaims,
    pub offsets: PlaneOffsets,
    pub call_points: Vec<Vec<E>>,
    pub forest_weights: Vec<E>,
    pub padding_weights: Vec<E>,
}

fn head_base(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

fn sum_weights(w: &[E]) -> E {
    w.iter().copied().fold(E::ZERO, |a, b| a + b)
}

/// Reproduce the upstream six-call truncation,
/// without renormalizing active column weights.
#[allow(clippy::too_many_arguments)]
fn head_plane_claims(
    offsets: &PlaneOffsets,
    mask: flashprove_iop::hidden::Affine,
    scale: E,
    bit_slot: u32,
    columns0: &[E],
    columns1: &[E],
    active: (E, E),
    real_keys: u64,
) -> Result<PlaneClaims, String> {
    use flashprove_iop::hidden::Affine;

    let n = offsets.columns as usize;

    if columns0.len() != n
        || columns1.len() != n
        || sum_weights(columns0) != active.0
        || sum_weights(columns1) != active.1
    {
        return Err("H PLANES: invalid active weights".into());
    }

    let mut leaves = U3Equation::new(mask);

    let mut bits = U3Equation::new(Affine::slot(bit_slot));

    let mut count = U3Equation::new(Affine::constant(E::ZERO - head_base(real_keys)));

    for c in 0..n {
        leaves.add_entry(offsets.index(0, c as u64)?, scale * columns0[c]);

        bits.add_entry(offsets.index(1, c as u64)?, E::ZERO - columns1[c]);

        count.add_entry(offsets.index(2, c as u64)?, E::ONE);
    }

    Ok(PlaneClaims {
        leaves,
        bits,
        count,
    })
}

impl HeadLookup {
    pub fn bind_planes(self) -> Result<HeadPlanes, String> {
        if self.state.at + 1 != 7246
            || self.state.next_slot != 1531
            || self.state.equations.len() != 74
            || self.leaves.bit_slot != 1530
        {
            return Err("H PLANES: invalid entry".into());
        }

        self.bind_live_planes(11264, 13)
    }

    pub(crate) fn bind_live_planes(
        self,
        total: u64,
        log_rows: usize,
    ) -> Result<HeadPlanes, String> {
        use flashprove_iop::lookup_planes::{count_weights, real_key_count, PlaneWeights};
        use flashprove_iop::lookup_tables::eq_table;

        let f = &self.public.forest;
        let p0 = &self.leaves.pending_leaf.point;
        let p1 = &self.leaves.bit_point;

        let kt = f.kt as usize;
        let ck = f.ck as usize;
        let n = self.public.calls.len();
        let column_count = self.public.geometry.kb;
        if n == 0
            || n > 1 << ck
            || p0.len() != kt + ck + 5
            || p1.len() != p0.len()
            || self.public.tables.len() != n
            || self.key.rho.len() != f.key_variables() as usize
        {
            return Err("H PLANES: invalid geometry".into());
        }

        // Evaluate all six actual public tables.
        let mut public_mles = Vec::new();

        for (q, call) in self.public.calls.iter().enumerate() {
            let k = call.spec.k as usize;

            let value = crate::attention_lookup::checked_table_mle(
                &self.public.tables[q],
                &p0[kt.checked_sub(k).ok_or("H PLANES: table width")?..kt],
            )?;

            public_mles.push(value);

            println!(
                "H_PUBLIC_MLE call={} name={} value={:?}",
                q, call.name, value,
            );
        }

        let call0 = eq_table(&p0[kt..kt + ck])?;
        let call1 = eq_table(&p1[kt..kt + ck])?;

        let active0 = sum_weights(&call0[..n]);
        let active1 = sum_weights(&call1[..n]);

        // Upstream:
        // of = min(c, NC-1).
        let mut shifted_table = E::ZERO;

        for (c, &weight) in call0.iter().enumerate() {
            let q = c.min(n - 1);

            shifted_table += weight * (public_mles[q] + self.theta * head_base(q as u64));
        }

        let leaves_a = self.alpha - E::ONE - shifted_table;

        let scale = self.leaves.pending_leaf.array_scale * leaves_a;

        let w0 = PlaneWeights::new(p0, kt, ck, log_rows)?;
        let w1 = PlaneWeights::new(p1, kt, ck, log_rows)?;

        let rows0 = w0.row_weights();
        let rows1 = w1.row_weights();

        let columns0 = w0.column_weights(n, ck)?;
        let columns1 = w1.column_weights(n, ck)?;

        let counts = count_weights(log_rows)?;

        if rows0.len() != 1 << log_rows
            || rows1.len() != 1 << log_rows
            || counts.len() != 1 << log_rows
            || columns0.len() as u64 != column_count
            || columns1.len() as u64 != column_count
            || sum_weights(&rows0) != E::ONE
            || sum_weights(&rows1) != E::ONE
            || sum_weights(&columns0) != active0
            || sum_weights(&columns1) != active1
            || sum_weights(&w0.column_weights(1 << ck, ck)?) != E::ONE
            || sum_weights(&w1.column_weights(1 << ck, ck)?) != E::ONE
        {
            return Err("H PLANES: invalid partition".into());
        }

        let real = real_key_count(f.key_variables(), f.padding_count()?)?;

        let offsets = PlaneOffsets::from_tail(total, column_count)?;

        let claims = head_plane_claims(
            &offsets,
            self.leaves.pending_leaf.mask_part.clone(),
            scale,
            self.leaves.bit_slot,
            &columns0,
            &columns1,
            (active0, active1),
            real,
        )?;

        let mut support = BTreeSet::new();

        for (name, eq) in [
            ("leaves", &claims.leaves),
            ("bits", &claims.bits),
            ("count", &claims.count),
        ] {
            let mask = eq.materialize_masks(&self.state.slots)?;

            if eq.entries.len() as u64 != column_count {
                return Err("H PLANES: incomplete support".into());
            }

            for (&j, &value) in &eq.entries {
                if !support.insert(j) || j >= total {
                    return Err("H PLANES: invalid U3 support".into());
                }

                println!("H_PLANE_COEFF name={} index={} value={:?}", name, j, value,);
            }

            println!(
                "H_PLANE_CLAIM name={} terms={} masks={} constant={:?}",
                name,
                eq.entries.len(),
                mask.coefficients.len(),
                mask.constant,
            );
        }

        if support.into_iter().ne(offsets.tb0..total) {
            return Err("H PLANES: noncontiguous U3 tail".into());
        }

        // Reconstruct key-call points and padding weights.
        use crate::lookup_levels::eq_index;

        let (zx, zy) = self.key.rho.split_at(f.dt as usize);

        let mut call_points = Vec::new();
        let mut forest_weights = Vec::new();
        let mut padding_weights = Vec::new();

        for (q, call) in self.public.calls.iter().enumerate() {
            let iota = f.iota[q] as usize;
            let prefix = zy
                .len()
                .checked_sub(iota)
                .ok_or("H POINTS: invalid split")?;
            let outer = eq_index(&zy[..prefix], f.first[q] >> iota);
            let mut z = zy[prefix..].to_vec();
            z.extend_from_slice(zx);
            let column_bits = call.used.len().trailing_zeros() as usize;
            if z.len() != call.spec.n as usize || column_bits > z.len() {
                return Err("H POINTS: invalid point width".into());
            }
            let columns = eq_table(&z[..column_bits])?;

            if columns.len() != call.used.len() {
                return Err("H POINTS: column geometry".into());
            }

            let mut real_weight = E::ZERO;
            let mut pad_weight = E::ZERO;

            for (&used, &weight) in call.used.iter().zip(&columns) {
                match used {
                    0 => pad_weight += weight,
                    1 => real_weight += weight,
                    _ => return Err("H POINTS: invalid occupancy".into()),
                }
            }

            if real_weight + pad_weight != E::ONE {
                return Err("H POINTS: invalid partition".into());
            }

            println!(
                "H_CALL_POINT call={} weight={:?} padding={:?}",
                q, outer, pad_weight,
            );

            call_points.push(z);
            forest_weights.push(outer);
            padding_weights.push(pad_weight);
        }

        let mut outer = sum_weights(&forest_weights);

        for y in f.nt..(1 << f.rk) {
            outer += eq_index(zy, y);
        }

        if outer != E::ONE {
            return Err("H POINTS: outer partition".into());
        }

        println!("H_PUBLIC_SHIFTED_TABLE={shifted_table:?}");
        println!("H_LEAVES_A={leaves_a:?}");
        println!("H_PLANE_ACTIVE0={active0:?}");
        println!("H_PLANE_ACTIVE1={active1:?}");
        println!("H_LEAF_ARRAY_SCALE={scale:?}");

        println!(
            "H_U3_OFFSETS tb0={} tb1={} tp={} total={}",
            offsets.tb0, offsets.tb1, offsets.tp, total,
        );

        println!(
            "H_PLANE_WEIGHTS rows={} columns={column_count} real_keys={real}",
            rows0.len()
        );

        println!("H_PLANE_PARTITION=PASS");
        println!("H_PLANE_CLAIMS_NATIVE=PASS");
        println!("H_KEY_POINTS_NATIVE=PASS");

        if std::env::var_os("FP_MIG01_HEAD_PLANES_TRACE").is_some() {
            let emit = |kind: &str, row, index, value: E| {
                let [a, b, c] = value.0.map(Fp::value);
                println!("HEAD_PLANES_RUST {kind} {row} {index} {a} {b} {c}");
            };
            let affine = |row, form: &flashprove_iop::hidden::Affine| {
                emit("constant", row, 0, form.constant);
                for (&index, &value) in &form.slots {
                    emit("slot", row, u64::from(index), value);
                }
            };
            for (row, point) in [&self.key.rho, &self.table.rho, p0, p1]
                .into_iter()
                .enumerate()
            {
                for (index, &value) in point.iter().enumerate() {
                    emit("point", row, index as u64, value);
                }
            }
            for (row, equation) in self.state.equations.iter().enumerate() {
                affine(row, equation);
            }
            for (offset, equation) in [&claims.leaves, &claims.bits, &claims.count]
                .into_iter()
                .enumerate()
            {
                let row = self.state.equations.len() + offset;
                affine(row, &equation.hidden);
                for (&index, &value) in &equation.entries {
                    emit("u3", row, index, value);
                }
            }
        }

        Ok(HeadPlanes {
            lookup: self,
            public_mles,
            shifted_table,
            leaves_a,
            rows0,
            rows1,
            columns0,
            columns1,
            counts,
            claims,
            offsets,
            call_points,
            forest_weights,
            padding_weights,
        })
    }
}

/// A reconstructed masked head product or token PSC.
/// Endpoint and committed-array ties remain outstanding.
#[derive(Debug)]
pub struct HeadReduction {
    pub point: Vec<E>,
    pub end_first: u32,
    pub ends: Vec<E>,
    pub claim_first: u32,
    pub row: flashprove_iop::hidden::Affine,
}

pub struct HeadNormalization {
    pub planes: HeadPlanes,
    pub pv: Vec<E>,
    pub convolution_first: u32,
    pub convolution_weights: Vec<E>,
    pub products_first: u32,
    pub product_weights: Vec<E>,
    pub norm: HeadReduction,
    pub ledger: HeadReduction,
    pub reciprocal: HeadReduction,
    pub logits: HeadReduction,
}

fn head_products(values: &[E], weights: &[E]) -> Result<E, &'static str> {
    if values.len() != 4 || weights.len() != 7 {
        return Err("H NORM: ledger product geometry");
    }

    let a = values[0];
    let b = values[1];
    let lo = values[2];
    let hi = values[3];

    let products = [a * a, a * b, b * b, lo * a, lo * b, hi * a, hi * b];

    Ok(products
        .iter()
        .zip(weights)
        .fold(E::ZERO, |s, (&x, &w)| s + x * w))
}

/// Shared PSC reduction for the three token
/// sumchecks of the output head.
fn head_token_psc(
    proof: &[u8],
    chain: &crate::ChainWalk,
    state: &mut crate::lookup_levels::LookupState,
    point: &[E],
    shown: usize,
    products: Option<&[E]>,
) -> Result<HeadReduction, String> {
    use crate::model_token::prefix;
    use crate::psc_channel::PscChannel;
    use flashprove_iop::hidden::{reduce_mask_only, Affine};
    use flashprove_iop::psc::{self, Weight};

    if point.is_empty() || !matches!(shown, 2 | 4) || (shown == 4) != products.is_some() {
        return Err("H TOKEN: invalid geometry".into());
    }

    let at = state.at;
    let first = prefix(proof, chain, state, 1, 24)?;

    let start = Affine::slot(first);
    let target = state.slots.public_part(&start)?;

    let weights = point
        .iter()
        .map(|&z| Weight::equality(z, 3))
        .collect::<Result<Vec<_>, _>>()?;

    let mut channel = PscChannel::new(proof, chain, state.at)?;

    let reduction = psc::reduce(&mut channel, &weights, target, shown, 2, 0, |_, v| {
        let value = if let Some(w) = products {
            head_products(v, w)?
        } else {
            v[0] * v[1]
        };

        Ok(vec![value])
    })?;

    let hp = 2 * point.len() + 3;

    if reduction.point.len() != point.len()
        || reduction.fresh_hp.len() != hp
        || reduction.ends.len() != shown
    {
        return Err("H TOKEN: unexpected PSC output".into());
    }

    let end_first = state.next_slot + hp as u32;

    let (row, next) = reduce_mask_only(&mut state.slots, state.next_slot, &start, &reduction)?;

    state.next_slot = next;
    state.at = channel.next_index();

    if state.next_slot != end_first + shown as u32 {
        return Err("H TOKEN: invalid slot accounting".into());
    }

    println!(
        "H_TOKEN_PSC start_round={} vars={} claim={} end_first={} next_slot={} next_round={}",
        at + 1,
        point.len(),
        first,
        end_first,
        state.next_slot,
        state.at + 1,
    );

    Ok(HeadReduction {
        point: reduction.point,
        end_first,
        ends: reduction.ends,
        claim_first: first,
        row,
    })
}

impl HeadPlanes {
    pub fn reduce_normalization(
        mut self,
        proof: &[u8],
        chain: &crate::ChainWalk,
    ) -> Result<HeadNormalization, String> {
        use crate::model_token::{point, powers, prefix};
        use crate::psc_channel::PscChannel;

        use flashprove_iop::hidden::{reduce_mask_only, Affine};

        use flashprove_iop::psc::{self, Weight};
        use flashprove_iop::psc_weights::inverse;

        let geometry = &self.lookup.public.geometry;
        let token_bits = geometry.tokens.ilog2() as usize;
        let channel_bits = geometry.channels.next_power_of_two().ilog2() as usize;
        let norm_bits = token_bits + channel_bits;
        let token_point = |segment: &str| -> Result<Vec<E>, String> {
            let (index, call) = self
                .lookup
                .public
                .calls
                .iter()
                .enumerate()
                .find(|(_, call)| call.segments.iter().any(|part| part.name == segment))
                .ok_or_else(|| format!("H NORM: missing {segment} call"))?;
            let column_bits = call.used.len().ilog2() as usize;
            let z = self
                .call_points
                .get(index)
                .ok_or("H NORM: missing call point")?;
            if z.len() != token_bits + column_bits {
                return Err("H NORM: invalid call point width".into());
            }
            Ok(z[column_bits..].to_vec())
        };
        let reciprocal_point = token_point("NF")?;
        let mut logit_point = token_point("HD0")?;
        let state = &mut self.lookup.state;
        let entry_slots = state.next_slot;
        let entry_equations = state.equations.len();

        let pv = point(chain, state.at, "ZERO", token_bits, 0)?;
        state.at += 1;

        let convolution_first = prefix(proof, chain, state, 9, 0)?;

        let gamma = point(chain, state.at, "BAT-sigma", 1, 9 * 24)?[0];

        state.at += 1;

        let convolution_weights = powers(gamma, 9);

        let half = inverse(head_base(2)).ok_or("H NORM: inverse of two")?;

        let scale = inverse(head_base(1 << channel_bits)).ok_or("H NORM: inverse channel width")?;

        let mut start = Affine::default();

        for (j, &w) in convolution_weights.iter().enumerate() {
            start.add_scaled(&Affine::slot(convolution_first + j as u32), w * scale);
        }

        let mut rho = vec![half; channel_bits];
        rho.extend_from_slice(&pv);

        let weights = rho
            .iter()
            .map(|&z| Weight::equality(z, 3))
            .collect::<Result<Vec<_>, _>>()?;

        let target = state.slots.public_part(&start)?;

        let mut channel = PscChannel::new(proof, chain, state.at)?;

        let reduction = psc::reduce(&mut channel, &weights, target, 2, 2, 0, |_, v| {
            Ok(vec![v[0] * v[1]])
        })?;

        if reduction.point.len() != norm_bits
            || reduction.fresh_hp.len() != 2 * norm_bits + 3
            || reduction.ends.len() != 2
        {
            return Err("H NORM: product geometry".into());
        }

        let end_first = state.next_slot + reduction.fresh_hp.len() as u32;

        let (row, next) = reduce_mask_only(&mut state.slots, state.next_slot, &start, &reduction)?;

        state.next_slot = next;
        state.at = channel.next_index();

        let _line = point(chain, state.at, "LINE", 1, 0)?[0];

        state.at += 1;

        // Upstream orderDefault binds bit mu-1-j.
        // ProductLevel stores its challenge at index j.
        // PSC reduction already preserves transcript order.
        let norm_point = reduction.point;

        let norm = HeadReduction {
            point: norm_point,
            end_first,
            ends: reduction.ends,
            claim_first: convolution_first,
            row,
        };

        state.equations.push(norm.row.clone());

        println!(
            "H_NORM_SQUARES vars={norm_bits} first={} left={} right={} next_slot={} next_round={}",
            convolution_first,
            end_first,
            end_first + 1,
            state.next_slot,
            state.at + 1,
        );

        let products_first = prefix(proof, chain, state, 7, 0)?;

        let omega = point(chain, state.at, "BAT-sigma", 1, 7 * 24)?[0];

        state.at += 1;

        let product_weights = powers(omega, 7);

        let ledger = head_token_psc(proof, chain, state, &pv, 4, Some(&product_weights))?;

        state.equations.push(ledger.row.clone());

        let reciprocal = head_token_psc(proof, chain, state, &reciprocal_point, 2, None)?;
        state.equations.push(reciprocal.row.clone());

        logit_point.extend(std::iter::repeat_n(half, channel_bits));
        let logits = head_token_psc(proof, chain, state, &logit_point, 2, None)?;

        state.equations.push(logits.row.clone());

        state.slots.require_initialized(state.next_slot as usize)?;

        let norm_slots = 2 * norm_bits + 5;
        let ledger_slots = 2 * token_bits + 8;
        let reciprocal_slots = 2 * token_bits + 6;
        let logit_slots = 2 * norm_bits + 6;
        let expected_slots = entry_slots
            + (9 + 7 + norm_slots + ledger_slots + reciprocal_slots + logit_slots) as u32;
        if state.equations.len() != entry_equations + 4 || state.next_slot != expected_slots {
            return Err(format!(
                "H NORM: final accounting slots={} equations={} round={}",
                state.next_slot,
                state.equations.len(),
                state.at + 1,
            ));
        }

        let next = chain
            .rounds
            .get(state.at)
            .ok_or("H NORM: missing U3 boundary")?;

        if next.name != "SEND seed" {
            return Err(format!(
                "H NORM: expected U3 SEND at {}, got {}",
                state.at + 1,
                next.name,
            ));
        }

        println!("H_NORM_PV={pv:?}");
        println!("H_NORM_GAMMA={gamma:?}");
        println!("H_NORM_OMEGA={omega:?}");

        println!("H_NORM_SQUARE_POINT={:?}", norm.point);
        println!("H_NORM_LEDGER_POINT={:?}", ledger.point);
        println!("H_NORM_RECIPROCAL_POINT={:?}", reciprocal.point);
        println!("H_NORM_LOGIT_POINT={:?}", logits.point);

        println!(
            "H_NORM_COMPLETE slots={} equations={} next_round={} token={}",
            state.next_slot,
            state.equations.len(),
            state.at + 1,
            self.lookup.public.token,
        );

        println!("H_NORMALIZATION_NATIVE=PASS");
        println!("H_LOGIT_PSC_NATIVE=PASS");

        if std::env::var_os("FP_MIG01_HEAD_NORM_TRACE").is_some() {
            println!(
                "HEAD_NORM_RUST_GEOMETRY {} {}",
                state.at + 1,
                state.next_slot
            );
            let emit = |kind: &str, row, index, value: E| {
                let [a, b, c] = value.0.map(Fp::value);
                println!("HEAD_NORM_RUST {kind} {row} {index} {a} {b} {c}");
            };
            for (row, values) in [
                &pv,
                &convolution_weights,
                &product_weights,
                &norm.point,
                &ledger.point,
                &reciprocal.point,
                &logits.point,
            ]
            .into_iter()
            .enumerate()
            {
                for (index, &value) in values.iter().enumerate() {
                    emit("point", row, index, value);
                }
            }
            for (row, reduction) in [&norm, &ledger, &reciprocal, &logits]
                .into_iter()
                .enumerate()
            {
                emit("constant", row, 0, reduction.row.constant);
                for (&index, &value) in &reduction.row.slots {
                    emit("slot", row, index as usize, value);
                }
            }
        }

        Ok(HeadNormalization {
            planes: self,
            pv,
            convolution_first,
            convolution_weights,
            products_first,
            product_weights,
            norm,
            ledger,
            reciprocal,
            logits,
        })
    }
}

/// Logical evaluation-table allocation.
/// Row-weight binding is a subsequent obligation.
#[derive(Debug, Clone)]
pub struct HeadTable {
    pub name: &'static str,
    pub matrix: usize,
    pub first: usize,
    pub length: usize,
    pub run: usize,
    pub segments: usize,
}

pub struct HeadSmallness {
    pub norm: HeadNormalization,
    pub tables: Vec<HeadTable>,
    pub smallness: crate::model_smallness::SmallnessState,
}

impl HeadSmallness {
    fn unique_table(&self, name: &str) -> Result<&HeadTable, String> {
        let mut matches = self.tables.iter().filter(|table| table.name == name);
        let table = matches
            .next()
            .ok_or_else(|| format!("H TABLE: missing {name}"))?;
        if matches.next().is_some() {
            return Err(format!("H TABLE: expected one table for {name}"));
        }

        Ok(table)
    }
}

pub(crate) fn head_allocation(
    plan: &flashprove_iop::smallness::Plan,
) -> Result<Vec<HeadTable>, String> {
    head_allocation_for(plan, 1, 256, 64, 11264)
}

fn head_allocation_for(
    plan: &flashprove_iop::smallness::Plan,
    parts: usize,
    feature_run: usize,
    token_run: usize,
    total: usize,
) -> Result<Vec<HeadTable>, String> {
    if parts == 0 || plan.matrices.len() != parts + 4 {
        return Err("H ALLOC: matrix inventory".into());
    }
    let (hd, hr, bits, border) = (parts, parts + 1, parts + 2, parts + 3);
    let mut specs = Vec::new();
    for name in ["hf@Z", "hf@phiZ"] {
        specs.extend((0..parts).map(|matrix| (name, matrix, feature_run)));
    }
    specs.extend([
        ("xbL@Z_V", border, feature_run),
        ("xbL@Y_N", border, feature_run),
        ("hd@zt_FC", hd, token_run),
        ("hd@r_H", hd, token_run),
        ("hr@zt_ROW", hr, token_run),
        ("hr@P_V", hr, token_run),
        ("hr@r_tV", hr, token_run),
        ("hr@rt_N", hr, token_run),
        ("hr@phiC", hr, token_run),
        ("hr@rhoC", hr, token_run),
        ("bH-bits-0", bits, plan.matrices[bits].rows),
        ("bH-bits-1", bits, plan.matrices[bits].rows),
        ("bH-pin", bits, plan.matrices[bits].rows),
    ]);

    let mut first = 0_usize;
    let mut tables = Vec::new();

    for (name, matrix, run) in specs {
        let m = &plan.matrices[matrix];

        if m.rows % run != 0 {
            return Err("H ALLOC: invalid functional run".into());
        }

        let segments = m.rows / run;

        let length = m.columns.checked_mul(segments).ok_or("H ALLOC: overflow")?;

        tables.push(HeadTable {
            name,
            matrix,
            first,
            length,
            run,
            segments,
        });

        first = first
            .checked_add(length)
            .ok_or("H ALLOC: offset overflow")?;
    }

    let mut covered = vec![false; first];

    for t in &tables {
        let m = &plan.matrices[t.matrix];

        for c in 0..m.columns {
            for j in 0..t.segments {
                let i = t.first + c * t.segments + j;

                let x = covered.get_mut(i).ok_or("H ALLOC: bounds")?;

                if *x {
                    return Err("H ALLOC: overlap".into());
                }

                *x = true;
            }
        }
    }

    if covered.iter().any(|&x| !x) || first != total {
        return Err("H ALLOC: incomplete U3 coverage".into());
    }

    Ok(tables)
}

impl HeadNormalization {
    pub(crate) fn receive_full_smallness(
        mut self,
        proof: &[u8],
        chain: &crate::ChainWalk,
        policy: &[u8],
        head_link: usize,
    ) -> Result<HeadSmallness, String> {
        use crate::native_model_smallness::policy_number;
        use flashprove_iop::model_plan::ModelPlan;
        use flashprove_iop::smallness::{Matrix, Plan};

        let model_group = (head_link / 2)
            .checked_sub(1)
            .ok_or("H SMALL: missing border owner")?;
        let model = ModelPlan::reference(policy, model_group)?;
        model.validate_coverage()?;
        let g = &self.planes.lookup.public.geometry;
        let parts = policy_number(policy, "NHf")?;
        let bits_rows = 1_u64
            .checked_shl(policy_number(policy, "lmbH")? as u32)
            .ok_or("H SMALL: invalid multiplicity height")?;
        let feature_run = 1_usize
            .checked_shl(policy_number(policy, "la")? as u32)
            .ok_or("H SMALL: invalid feature run")?;
        let tau = policy_number(policy, "tau")?;
        let geometry = (0..parts)
            .map(|part| (format!("hf{part}"), g.m, g.k))
            .chain([
                ("hd".into(), g.md, g.kd),
                ("hr".into(), g.mr, g.kr),
                ("bH".into(), bits_rows, g.kb),
                ("xbL".into(), model.border.rows, model.border.columns),
            ]);
        let (names, matrices): (Vec<_>, Vec<_>) = geometry
            .map(|(name, rows, columns)| {
                (
                    name,
                    Matrix {
                        rows: rows as usize,
                        columns: columns as usize,
                    },
                )
            })
            .unzip();
        let plan = Plan::new(matrices, tau)?;
        let offsets = &self.planes.offsets;
        let tables = head_allocation_for(
            &plan,
            parts,
            feature_run,
            g.tokens as usize,
            offsets.total as usize,
        )?;
        if tables[tables.len() - 3..]
            .iter()
            .map(|t| t.first as u64)
            .ne([offsets.tb0, offsets.tb1, offsets.tp])
        {
            return Err("H ALLOC: plane offsets disagree".into());
        }

        let state = &mut self.planes.lookup.state;
        let (at, slot, equations) = (state.at, state.next_slot, state.equations.len());
        let trit_count = plan.trit_count()?;
        let smallness = crate::model_smallness::receive(proof, chain, state, plan, names)?;
        if state.at != at + 5
            || state.next_slot != slot
            || smallness.first_slot != slot
            || state.equations.len() != equations
            || smallness.trits.len() != trit_count
        {
            return Err("H SMALL: invalid reception accounting".into());
        }
        if std::env::var_os("FP_MIG01_HEAD_SMALLNESS_TRACE").is_some() {
            let plan = &smallness.plan;
            println!(
                "H_SMALLNESS_TRACE_PLAN {} {} {} {} {}",
                plan.matrices.len(),
                plan.matrix_rows,
                plan.matrix_columns,
                plan.tau,
                trit_count,
            );
            for (i, (name, matrix)) in smallness.names.iter().zip(&plan.matrices).enumerate() {
                println!(
                    "H_SMALLNESS_TRACE_MATRIX {i} {name} {} {} {} {}",
                    matrix.rows, matrix.columns, plan.row_first[i], plan.column_first[i],
                );
            }
            for (i, chunk) in smallness.trits.chunks(4096).enumerate() {
                let digits: String = chunk
                    .iter()
                    .map(|&t| char::from(b'0' + (t + 1) as u8))
                    .collect();
                println!("H_SMALLNESS_TRACE_TRITS {} {digits}", i * 4096);
            }
        }
        Ok(HeadSmallness {
            norm: self,
            tables,
            smallness,
        })
    }

    pub fn receive_smallness(
        mut self,
        proof: &[u8],
        chain: &crate::ChainWalk,
        policy: &[u8],
    ) -> Result<HeadSmallness, String> {
        use flashprove_iop::model_plan::ModelPlan;
        use flashprove_iop::smallness::{Matrix, Plan};

        let state = &mut self.planes.lookup.state;

        if state.at + 1 != 7304 || state.next_slot != 1656 || state.equations.len() != 78 {
            return Err("H SMALL: invalid entry".into());
        }

        let model = ModelPlan::reference(policy, 1)?;

        model.validate_coverage()?;

        let g = &self.planes.lookup.public.geometry;

        let source = std::str::from_utf8(policy).map_err(|_| "H SMALL: policy encoding")?;

        let tau: Vec<_> = source
            .lines()
            .filter_map(|l| {
                let mut w = l.split_whitespace();
                if w.next() == Some("tau") {
                    Some(w.collect::<Vec<_>>())
                } else {
                    None
                }
            })
            .collect();

        if tau != [vec!["128"]] {
            return Err("H SMALL: invalid tau".into());
        }

        let geometry = [
            (g.m, g.k),
            (g.md, g.kd),
            (g.mr, g.kr),
            (8192, g.kb),
            (model.border.rows, model.border.columns),
        ];

        let names = ["hf0", "hd", "hr", "bH", "xbL"]
            .into_iter()
            .map(str::to_string)
            .collect();

        let plan = Plan::new(
            geometry
                .into_iter()
                .map(|(rows, columns)| Matrix {
                    rows: rows as usize,
                    columns: columns as usize,
                })
                .collect(),
            128,
        )?;

        if plan.matrix_rows != 40960
            || plan.matrix_columns != 1594
            || plan.trit_count()? != 204032
            || plan.zz_columns() != 81920
        {
            return Err(format!(
                "H SMALL: invalid geometry rows={} columns={} trits={} zz={}",
                plan.matrix_rows,
                plan.matrix_columns,
                plan.trit_count()?,
                plan.zz_columns(),
            ));
        }

        let tables = head_allocation(&plan)?;

        let reads: usize = tables.iter().map(|t| t.segments).sum();

        // 2*64 + 2*32 + 2*64 + 6*64 + 3.
        if tables.len() != 15 || reads != 707 {
            return Err("H ALLOC: read inventory".into());
        }

        let offsets = &self.planes.offsets;

        if tables[12].first != offsets.tb0 as usize
            || tables[13].first != offsets.tb1 as usize
            || tables[14].first != offsets.tp as usize
        {
            return Err("H ALLOC: plane offsets disagree".into());
        }

        for (i, m) in plan.matrices.iter().enumerate() {
            println!(
                "H_SMALL_MATRIX index={} rows={} columns={}",
                i, m.rows, m.columns,
            );
        }

        for t in &tables {
            println!(
                "H_U3_TABLE name={} matrix={} first={} length={} run={} segments={}",
                t.name, t.matrix, t.first, t.length, t.run, t.segments,
            );
        }

        println!(
            "H_U3_ALLOCATED functions=15 entries=11264 reads={} gaps=0 overlaps=0",
            reads,
        );

        let smallness = crate::model_smallness::receive(proof, chain, state, plan, names)?;

        if state.at + 1 != 7309
            || state.next_slot != 1656
            || smallness.first_slot != 1656
            || smallness.trits.len() != 204032
        {
            return Err("H SMALL: invalid reception accounting".into());
        }

        println!(
            "H_SMALL_HANDOFF next_round={} slots={} trits={} zz_columns={}",
            state.at + 1,
            state.next_slot,
            smallness.trits.len(),
            smallness.plan.zz_columns(),
        );

        println!("H_U3_ALLOCATION_NATIVE=PASS");
        println!("H_SMALLNESS_SEND_RNG_NATIVE=PASS");

        Ok(HeadSmallness {
            norm: self,
            tables,
            smallness,
        })
    }
}

/// Native head digit-forest state.
/// Physical ZZ/BZ bindings remain outstanding.
pub struct HeadDigits {
    pub small: HeadSmallness,
    pub forest: crate::model_smallness_forest::DigitForest,
}

impl HeadSmallness {
    pub fn reduce_digits(
        mut self,
        proof: &[u8],
        chain: &crate::ChainWalk,
        policy: &[u8],
    ) -> Result<HeadDigits, String> {
        let state = &mut self.norm.planes.lookup.state;

        let first_round = state.at;
        let first_slot = state.next_slot;
        let first_equation = state.equations.len();

        let forest =
            crate::model_smallness_forest::run(proof, chain, state, &self.smallness, policy)?;

        let g = &forest.geometry;

        if forest.first_slot != first_slot
            || forest.first_equation != first_equation
            || state.at != first_round + g.rounds()
        {
            return Err(format!(
                "H DIGITS: accounting slots={} equations={} next_round={}",
                state.next_slot,
                state.equations.len(),
                state.at + 1,
            ));
        }

        state.slots.require_initialized(state.next_slot as usize)?;

        let mut terms = 0_usize;

        for eq in &state.equations[first_equation..] {
            let row = state.slots.materialize(eq)?;

            if row.coefficients.is_empty() || row.coefficients.keys().any(|&j| j >= state.next_slot)
            {
                return Err("H DIGITS: invalid affine row".into());
            }

            terms += row.coefficients.len();
        }

        let next = chain
            .rounds
            .get(state.at)
            .ok_or("H DIGITS: missing final batch")?;

        if next.name != "BAT-sigma"
            || next.message_bytes != 0
            || next.round != (state.at + 1) as u64
        {
            return Err(format!(
                "H DIGITS: expected final BAT-sigma, got {} {} bytes={}",
                next.round, next.name, next.message_bytes,
            ));
        }

        println!(
            "H_DIGIT_GEOMETRY dt={} nt={} v={} d={} real={} padded={} padding={}",
            g.dt, g.nt, g.v, g.d, g.real_per_call, g.padded_per_call, g.padding_per_call,
        );

        println!(
            "H_DIGIT_ROWS equations={} slots={} mask_terms={}",
            g.equations(),
            g.slots(),
            terms,
        );

        println!("H_DIGIT_THETA={:?}", forest.theta);
        println!("H_DIGIT_ALPHA={:?}", forest.alpha);
        println!("H_DIGIT_LEAVES_A={:?}", forest.leaves_a);
        println!("H_DIGIT_BIT_COEFFICIENT={:?}", forest.bit_coefficient);

        println!(
            "H_DIGIT_HANDOFF next_round={} slots={} equations={}",
            state.at + 1,
            state.next_slot,
            state.equations.len(),
        );

        forest.trace("H", state);
        println!("H_DIGIT_FOREST_NATIVE=PASS");

        Ok(HeadDigits {
            small: self,
            forest,
        })
    }
}

/// Factorized ZZ/BZ relations awaiting settlement.
pub struct HeadDigitBindings {
    pub digits: HeadDigits,
    pub bindings: Vec<crate::model_smallness_claims::ArrayEquation>,
}

impl HeadDigits {
    pub fn bind_digits(self) -> Result<HeadDigitBindings, String> {
        let state = &self.small.norm.planes.lookup.state;

        let plan = &self.small.smallness.plan;

        let geometry = self.forest.geometry;
        if state.next_slot as usize != self.forest.first_slot as usize + geometry.slots()
            || state.equations.len() != self.forest.first_equation + geometry.equations()
        {
            return Err("H BIND: invalid entry".into());
        }

        let bindings = crate::model_smallness_claims::digit_bindings(
            &self.forest,
            plan.matrix_rows,
            plan.tau,
        )?;

        let expected = [
            ("ZZ join", 2),
            ("BZ leaves", 1),
            ("BZ bits", 1),
            ("BZ count", 1),
        ];

        if bindings.len() != expected.len() {
            return Err("H BIND: equation inventory".into());
        }

        let mut terms = 0_usize;
        let mut cells = 0_usize;

        let exact_trace = std::env::var_os("FP_MIG01_DIGIT_BINDINGS_TRACE").is_some();
        let limbs = |value: E| {
            let [a, b, c] = value.0.map(Fp::value);
            format!("{a} {b} {c}")
        };
        for (equation, (binding, (name, count))) in bindings.iter().zip(expected).enumerate() {
            if binding.name != name || binding.terms.len() != count {
                return Err("H BIND: equation order".into());
            }

            let row = state.slots.materialize(&binding.affine)?;
            if exact_trace {
                println!(
                    "H_BINDING_ROW {equation} {count} {}",
                    limbs(binding.affine.constant)
                );
                for (&slot, &value) in &binding.affine.slots {
                    if value != E::ZERO {
                        println!("H_BINDING_SLOT {equation} {slot} {}", limbs(value));
                    }
                }
            }

            for t in &binding.terms {
                let end = t
                    .first_column
                    .checked_add(t.columns.len())
                    .ok_or("H BIND: column overflow")?;

                match t.array {
                    "ZZ" => {
                        if t.rows.len() != plan.tau
                            || t.columns.len() != plan.matrix_rows
                            || end > plan.zz_columns()
                        {
                            return Err("H BIND: ZZ geometry".into());
                        }
                    }
                    "BZ" => {
                        if t.rows.len() != 32 || t.columns.len() != 2048 || t.first_column != 0 {
                            return Err("H BIND: BZ geometry".into());
                        }
                    }
                    _ => return Err("H BIND: unknown array".into()),
                }

                terms += 1;
                cells += t.rows.len() * t.columns.len();

                println!(
                    "H_DIGIT_TERM equation={} array={} first={} rows={} columns={} scale={:?}",
                    binding.name,
                    t.array,
                    t.first_column,
                    t.rows.len(),
                    t.columns.len(),
                    t.scale,
                );

                if exact_trace {
                    println!(
                        "H_BINDING_TERM {equation} {} {} {} {}",
                        t.array,
                        t.first_column,
                        t.rows.len(),
                        t.columns.len(),
                    );
                    for &value in &t.rows {
                        println!("H_BINDING_R {}", limbs(value));
                    }
                    for &value in &t.columns {
                        println!("H_BINDING_C {}", limbs(t.scale * value));
                    }
                }
            }

            println!(
                "H_DIGIT_BINDING name={} terms={} masks={} constant={:?}",
                binding.name,
                binding.terms.len(),
                row.coefficients.len(),
                row.constant,
            );
        }

        if terms != 5
            || bindings[0].terms[0].first_column != 0
            || bindings[0].terms[1].first_column != plan.matrix_rows
        {
            return Err("H BIND: physical inventory".into());
        }

        let count = state.slots.materialize(&bindings[3].affine)?;

        let real = 2 * geometry.real_per_call;
        if !count.coefficients.is_empty() || count.constant != E::ZERO - head_base(real as u64) {
            return Err("H BIND: multiplicity count".into());
        }

        println!(
            "H_DIGIT_COUNT real={real} padding={}",
            2 * geometry.padding_per_call
        );

        println!("H_DIGIT_BINDINGS_CONSTRUCTED equations=4 terms=5 logical_cells={cells}");

        println!("H_DIGIT_BINDINGS_NATIVE=PASS");

        Ok(HeadDigitBindings {
            digits: self,
            bindings,
        })
    }
}

/// Request-independent functional coefficients.
/// Three cost-dependent families are deliberately
/// excluded until request coverage is reconstructed.
pub struct HeadFunctionalWeights {
    pub bindings: HeadDigitBindings,
    pub functions: Vec<flashprove_iop::smallness_reads::Functional>,
    pub pending: Vec<&'static str>,
}

impl HeadDigitBindings {
    pub fn bind_functional_weights(self) -> Result<HeadFunctionalWeights, String> {
        use crate::model_smallness_reads::{long_phi, long_point};
        use flashprove_iop::lookup_tables::eq_table;
        use flashprove_iop::smallness_reads::Functional;

        let small = &self.digits.small;
        let norm = &small.norm;
        let planes = &norm.planes;
        let token_bits = planes.lookup.public.geometry.tokens.ilog2() as usize;
        let table = small
            .tables
            .first()
            .ok_or("H FUNCTIONAL: missing feature table")?;
        let feature_bits = table.run.ilog2() as usize;
        let token_suffix = |p: &[E]| -> Result<Vec<E>, String> {
            let first = p
                .len()
                .checked_sub(token_bits)
                .ok_or("H FUNCTIONAL: token width")?;
            Ok(p[first..].to_vec())
        };
        let key = &planes.lookup.key.rho[..planes.lookup.public.forest.dt as usize];
        let first = key
            .len()
            .checked_sub(feature_bits)
            .ok_or("H FUNCTIONAL: feature width")?;
        let zl = &key[first..];
        if feature_bits <= token_bits
            || planes.call_points.iter().any(|p| !p.ends_with(zl))
            || norm.ledger.point.len() != token_bits
            || norm.reciprocal.point.len() != token_bits
            || norm.pv.len() != token_bits
            || norm.logits.point.len() < token_bits
        {
            return Err("H FUNCTIONAL: point geometry".into());
        }
        let zt = token_suffix(zl)?;
        let first = norm
            .norm
            .point
            .len()
            .checked_sub(feature_bits)
            .ok_or("H FUNCTIONAL: normalization width")?;
        let zv = &norm.norm.point[first..];
        let yn = long_point(&zl[..feature_bits - token_bits], &norm.reciprocal.point)?;

        let pending = vec!["hf@phiZ", "hr@phiC", "hr@rhoC"];

        let mut functions = Vec::new();
        let mut coefficients = 0_usize;
        let mut entries = 0_usize;
        let mut reads = 0_usize;

        for table in &small.tables {
            let phi = match table.name {
                "hf@Z" => long_phi(zl)?,

                "xbL@Z_V" => long_phi(zv)?,

                "xbL@Y_N" => long_phi(&yn)?,

                "hd@zt_FC" => eq_table(&zt)?,

                "hd@r_H" => eq_table(&norm.logits.point[..token_bits])?,

                "hr@zt_ROW" => eq_table(&zt)?,

                "hr@P_V" => eq_table(&norm.pv)?,

                "hr@r_tV" => eq_table(&norm.ledger.point)?,

                "hr@rt_N" => eq_table(&norm.reciprocal.point)?,

                "bH-bits-0" => planes.rows0.clone(),

                "bH-bits-1" => planes.rows1.clone(),

                "bH-pin" => planes.counts.clone(),

                name if pending.contains(&name) => {
                    println!("H_FUNCTIONAL_PENDING name={name} reason=request_coverage");
                    continue;
                }

                _ => return Err("H FUNCTIONAL: unknown table".into()),
            };

            if phi.len() != table.run || phi.iter().all(|&x| x == E::ZERO) {
                return Err(format!("H FUNCTIONAL: invalid weights {}", table.name,));
            }

            if table.name != "bH-pin" && sum_weights(&phi) != E::ONE {
                return Err(format!("H FUNCTIONAL: invalid partition {}", table.name,));
            }

            if table.name == "bH-pin" {
                // Count weights include binary powers;
                // they are not equality weights.
                if phi != planes.counts {
                    return Err("H FUNCTIONAL: count weights mismatch".into());
                }
            }

            println!(
                "H_FUNCTIONAL name={} matrix={} first={} run={} entries={} reads={}",
                table.name, table.matrix, table.first, table.run, table.length, table.segments,
            );

            coefficients += phi.len();
            entries += table.length;
            reads += table.segments;

            functions.push(Functional {
                name: table.name.into(),
                matrix: table.matrix,
                first: table.first,
                phi,
            });
        }

        println!(
            "H_FUNCTIONAL_INVENTORY functions={} coefficients={coefficients} entries={entries} reads={reads} pending={}",
            functions.len(), pending.len(),
        );

        println!("H_FUNCTIONAL_PUBLIC_NATIVE=PASS");

        Ok(HeadFunctionalWeights {
            bindings: self,
            functions,
            pending,
        })
    }
}

/// Upstream stFromCall and output-head coverage.
/// Authentication remains an independent obligation.
#[derive(Debug)]
pub struct HeadCoverage {
    pub tokens: Vec<u32>,
    pub first: usize,
    pub end: usize,
    pub on: Vec<bool>,
    pub cost: Vec<bool>,
    pub win: Vec<u32>,
    pub count: usize,
}

impl HeadCoverage {
    pub fn parse(request: &[u8], token: u32, vocabulary: u32) -> Result<Self, String> {
        Self::parse_for(request, token, vocabulary, 64)
    }

    fn parse_for(
        request: &[u8],
        token: u32,
        vocabulary: u32,
        positions: usize,
    ) -> Result<Self, String> {
        if request.len() != 4 * (positions + 2) || vocabulary == 0 || token >= vocabulary {
            return Err("H COVER: statement geometry".into());
        }

        let words: Vec<u32> = request
            .chunks_exact(4)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
            .collect();

        let tokens = words[..positions].to_vec();
        let first = words[positions] as usize;
        let end = words[positions + 1] as usize;

        if first >= end
            || end > positions
            || (end < positions && token != 0)
            || tokens.iter().any(|&x| x >= vocabulary)
        {
            return Err("H COVER: invalid statement".into());
        }

        let mut on = vec![false; positions];
        let mut cost = vec![false; positions];
        let mut win = vec![0_u32; positions];

        for t in first..end {
            on[t] = true;
            cost[t] = t + 1 < positions;

            win[t] = if t + 1 < positions {
                tokens[t + 1]
            } else {
                token
            };
        }

        let count = cost.iter().filter(|&&x| x).count();

        Ok(Self {
            tokens,
            first,
            end,
            on,
            cost,
            win,
            count,
        })
    }
}

pub struct HeadCoveredWeights {
    pub functional: HeadFunctionalWeights,
    pub coverage: HeadCoverage,
    pub phi_c: Vec<E>,
    pub rho_c: Vec<E>,
    pub erc: E,
}

impl HeadFunctionalWeights {
    pub fn bind_coverage(mut self, request: &[u8]) -> Result<HeadCoveredWeights, String> {
        use flashprove_iop::lookup_tables::eq_table;
        use flashprove_iop::smallness_reads::Functional;

        let small = &self.bindings.digits.small;
        let planes = &small.norm.planes;
        let state = &planes.lookup.state;

        let positions = planes.lookup.public.geometry.tokens as usize;
        let coverage = HeadCoverage::parse_for(
            request,
            planes.lookup.public.token,
            planes.lookup.public.geometry.vocabulary as u32,
            positions,
        )?;
        let logit_call = planes
            .lookup
            .public
            .calls
            .iter()
            .position(|call| call.segments.iter().any(|part| part.name == "HD0"))
            .ok_or("H COVER: missing HD0 call")?;
        let point = &planes.call_points[logit_call];
        let token_bits = positions.ilog2() as usize;
        let first = point
            .len()
            .checked_sub(token_bits)
            .ok_or("H COVER: token width")?;
        let mut phi_c = eq_table(&point[first..])?;
        let mut rho_c = vec![E::ZERO; positions];
        for t in 0..positions {
            if coverage.cost[t] {
                rho_c[t] = E::ONE;
            } else {
                phi_c[t] = E::ZERO;
            }
        }

        let erc = sum_weights(&phi_c);

        if sum_weights(&rho_c) != head_base(coverage.count as u64) {
            return Err("H COVER: cost count".into());
        }

        let run = small
            .tables
            .iter()
            .find(|table| table.name == "hf@phiZ")
            .ok_or("H COVER: missing cost feature table")?
            .run;
        if run % positions != 0 {
            return Err("H COVER: feature run".into());
        }
        let feature_count = run / positions;
        let phi_z = phi_c.repeat(feature_count);

        if sum_weights(&phi_z) != head_base(feature_count as u64) * erc {
            return Err("H COVER: long projection".into());
        }

        for table in &small.tables {
            let phi = match table.name {
                "hf@phiZ" => phi_z.clone(),
                "hr@phiC" => phi_c.clone(),
                "hr@rhoC" => rho_c.clone(),
                _ => continue,
            };

            if phi.len() != table.run {
                return Err("H COVER: functional geometry".into());
            }

            self.functions.push(Functional {
                name: table.name.into(),
                matrix: table.matrix,
                first: table.first,
                phi,
            });
        }

        self.functions.sort_by_key(|f| f.first);

        let mut next = 0_usize;
        let mut reads = 0_usize;
        let mut coefficients = 0_usize;

        if self.functions.len() != small.tables.len() {
            return Err("H COVER: functional count".into());
        }

        for (f, t) in self.functions.iter().zip(&small.tables) {
            if f.name != t.name || f.first != next || f.matrix != t.matrix || f.phi.len() != t.run {
                return Err("H COVER: allocation mismatch".into());
            }

            next += t.length;
            reads += t.segments;
            coefficients += f.phi.len();
        }

        if next as u64 != planes.offsets.total {
            return Err("H COVER: final inventory".into());
        }

        self.pending.clear();

        if std::env::var_os("FP_MIG01_HEAD_FUNCTIONAL_TRACE").is_some() {
            let limbs = |value: E| {
                let [a, b, c] = value.0.map(Fp::value);
                format!("{a} {b} {c}")
            };
            for (index, (table, function)) in small.tables.iter().zip(&self.functions).enumerate() {
                println!(
                    "H_FUNCTIONAL_TRACE_TABLE {index} {} {} {} {} {} {}",
                    table.name, table.matrix, table.first, table.length, table.run, table.segments,
                );
                for (j, &value) in function.phi.iter().enumerate() {
                    println!("H_FUNCTIONAL_TRACE_PHI {index} {j} {}", limbs(value));
                }
            }
            for t in 0..positions {
                println!(
                    "H_FUNCTIONAL_TRACE_COST {t} {} {} {} {}",
                    coverage.tokens[t],
                    u8::from(coverage.on[t]),
                    u8::from(coverage.cost[t]),
                    coverage.win[t],
                );
            }
            println!("H_FUNCTIONAL_TRACE_ERC {}", limbs(erc));
            let at = state.at - self.bindings.digits.forest.geometry.rounds() - 5;
            println!(
                "H_FUNCTIONAL_TRACE_HANDOFF {} {}",
                at + 1,
                small.smallness.first_slot
            );
        }

        println!(
            "H_COVERAGE first={} end={} cost_count={} token={}",
            coverage.first, coverage.end, coverage.count, planes.lookup.public.token,
        );

        println!("H_COST_ERC={erc:?}");

        println!(
            "H_FUNCTIONAL_COMPLETE functions={} coefficients={coefficients} entries={next} reads={reads}",
            self.functions.len(),
        );

        println!("H_REQUEST_COVERAGE_NATIVE=PASS");
        println!("H_U3_ROW_WEIGHTS_NATIVE=PASS");

        Ok(HeadCoveredWeights {
            functional: self,
            coverage,
            phi_c,
            rho_c,
            erc,
        })
    }
}

/// Head normalization endpoint equations.
/// Claim order is recorded separately from construction.
pub struct HeadEndpointBindings {
    pub covered: HeadCoveredWeights,
    pub equations: Vec<(&'static str, U3Equation)>,
}

/// Decode a five-limb residual stream from one long evaluation table.
fn head_stream_form(
    table: &HeadTable,
    weights: &[E],
    limb_weights: &[E],
) -> Result<U3Equation, String> {
    use flashprove_iop::hidden::Affine;

    if !matches!(table.name, "xbL@Z_V" | "xbL@Y_N")
        || weights.is_empty()
        || limb_weights.len() != 5
        || weights.len().checked_mul(limb_weights.len()) != Some(table.length)
    {
        return Err("H END: stream geometry".into());
    }

    let mut out = U3Equation::new(Affine::default());

    for (limb, &scale) in limb_weights.iter().enumerate() {
        for (channel, &weight) in weights.iter().enumerate() {
            let index = table.first + limb * weights.len() + channel;
            out.add_entry(index as u64, weight * scale);
        }
    }

    Ok(out)
}

/// Equality weights for the covered low-feature blocks of the NF segment.
fn head_nf_block_weights(
    covered: &HeadCoveredWeights,
    feature_block: usize,
) -> Result<Vec<E>, String> {
    use flashprove_iop::lookup_tables::eq_table;

    let planes = &covered.functional.bindings.digits.small.norm.planes;
    let geometry = &planes.lookup.public.geometry;
    let (index, segment) = planes
        .lookup
        .public
        .calls
        .iter()
        .enumerate()
        .find_map(|(i, call)| {
            call.segments
                .iter()
                .find(|segment| segment.name == "NF")
                .map(|segment| (i, segment))
        })
        .ok_or("H END: missing NF segment")?;

    if segment.positions.len() as u64 != geometry.channels
        || !feature_block.is_power_of_two()
        || segment.positions.len() % feature_block != 0
    {
        return Err("H END: NF width".into());
    }

    let point = planes
        .call_points
        .get(index)
        .ok_or("H END: missing NF point")?;
    let low_bits = feature_block.ilog2() + geometry.tokens.ilog2();
    let high = point
        .len()
        .checked_sub(low_bits as usize)
        .ok_or("H END: NF point width")?;
    let equality = eq_table(&point[..high])?;
    let mut weights = Vec::with_capacity(segment.positions.len() / feature_block);

    for block in segment.positions.chunks_exact(feature_block) {
        if block[0] % feature_block != 0
            || block
                .iter()
                .enumerate()
                .any(|(i, &index)| index != block[0] + i)
        {
            return Err("H END: NF alignment".into());
        }
        let index = block[0] / feature_block;
        weights.push(*equality.get(index).ok_or("H END: NF index")?);
    }

    Ok(weights)
}

fn trace_head_equations(group: &str, equations: &[(&str, U3Equation)]) {
    if std::env::var_os("FP_MIG01_HEAD_ENDPOINT_LEDGER_TRACE").is_none() {
        return;
    }
    for (row, (_, equation)) in equations.iter().enumerate() {
        let emit = |kind: &str, index: u64, value: E| {
            let [a, b, c] = value.0.map(Fp::value);
            println!("H_NORM_EQUATION_TRACE {group} {row} {kind} {index} {a} {b} {c}");
        };
        emit("constant", 0, equation.hidden.constant);
        for (&index, &value) in &equation.hidden.slots {
            emit("slot", u64::from(index), value);
        }
        for (&index, &value) in &equation.entries {
            emit("u3", index, value);
        }
    }
}

impl HeadCoveredWeights {
    pub fn bind_endpoints(self) -> Result<HeadEndpointBindings, String> {
        use flashprove_iop::hidden::Affine;
        use flashprove_iop::lookup_tables::eq_table;

        let small = &self.functional.bindings.digits.small;
        let norm = &small.norm;
        let state = &norm.planes.lookup.state;
        let geometry = &norm.planes.lookup.public.geometry;
        let square_table = small.unique_table("xbL@Z_V")?;
        let reciprocal_table = small.unique_table("xbL@Y_N")?;
        let tokens = geometry.tokens as usize;

        if !self.functional.pending.is_empty()
            || self.functional.functions.len() != small.tables.len()
            || !square_table.run.is_power_of_two()
            || !tokens.is_power_of_two()
            || square_table.run % tokens != 0
            || square_table.run != reciprocal_table.run
        {
            return Err("H END: invalid entry".into());
        }

        let feature_block = square_table.run / tokens;
        if geometry.channels as usize % feature_block != 0 {
            return Err("H END: stream channel width".into());
        }
        let channels = geometry.channels as usize / feature_block;

        let mut equations = Vec::new();

        // 1. Equality of the two square operands.
        let mut equal = Affine::slot(norm.norm.end_first);

        equal.add_scaled(&Affine::slot(norm.norm.end_first + 1), E::ZERO - E::ONE);

        equations.push(("square-endpoints-equal", U3Equation::new(equal)));

        // 2. Read the square operand from xbL@Z_V.
        // Upstream hiTab(wpl.r,la,lPd-ls).
        let high_bits = norm
            .norm
            .point
            .len()
            .checked_sub(square_table.run.ilog2() as usize)
            .ok_or("H END: norm point width")?;
        if norm.convolution_weights.len() != 9 {
            return Err("H END: norm geometry".into());
        }

        let hi = eq_table(&norm.norm.point[..high_bits])?;
        let channel_weights = hi.get(..channels).ok_or("H END: square weight width")?;
        let stream = head_stream_form(
            square_table,
            channel_weights,
            &norm.convolution_weights[..5],
        )?;

        let mut square = U3Equation::new(Affine::slot(norm.norm.end_first));

        square.add_scaled(&stream, E::ZERO - E::ONE);

        equations.push(("square-stream-binding", square));

        // 3. Aggregation of the seven ledger products.
        let mut ledger = Affine::slot(norm.ledger.claim_first);

        if norm.product_weights.len() != 7 {
            return Err("H END: product weights".into());
        }

        for (j, &w) in norm.product_weights.iter().enumerate() {
            ledger.add_scaled(&Affine::slot(norm.products_first + j as u32), E::ZERO - w);
        }

        equations.push(("ledger-product-aggregation", U3Equation::new(ledger)));

        // 4. Bind the residual-stream endpoint
        // of the normalization token sumcheck.
        let wh = head_nf_block_weights(&self, feature_block)?;

        let radix = [
            head_base(1),
            head_base(256),
            head_base(65536),
            head_base(16777216),
            head_base(4294967296),
        ];

        let stream = head_stream_form(reciprocal_table, &wh, &radix)?;

        let mut reciprocal = U3Equation::new(Affine::slot(norm.reciprocal.end_first + 1));

        reciprocal.add_scaled(&stream, E::ZERO - E::ONE);

        equations.push(("reciprocal-stream-binding", reciprocal));

        for (name, eq) in &equations {
            let masks = eq.materialize_masks(&state.slots)?;

            if masks.coefficients.is_empty()
                || masks.coefficients.keys().any(|&j| j >= state.next_slot)
                || eq.entries.keys().any(|&j| j >= norm.planes.offsets.total)
            {
                return Err(format!("H END: invalid equation {name}"));
            }

            for (&j, &v) in &eq.entries {
                println!("H_ENDPOINT_U3 name={} index={} value={:?}", name, j, v,);
            }

            for (&j, &v) in &masks.coefficients {
                println!("H_ENDPOINT_MASK name={} index={} value={:?}", name, j, v,);
            }

            println!(
                "H_ENDPOINT name={} entries={} masks={} constant={:?}",
                name,
                eq.entries.len(),
                masks.coefficients.len(),
                masks.constant,
            );
        }

        if equations.len() != 4
            || equations[1].1.entries.len() != square_table.length
            || equations[3].1.entries.len() != reciprocal_table.length
        {
            return Err("H END: equation inventory".into());
        }

        println!(
            "H_ENDPOINT_INVENTORY equations=4 u3_coefficients={} next_round={}",
            square_table.length + reciprocal_table.length,
            state.at + 1,
        );

        trace_head_equations("endpoint", &equations);
        println!("H_ENDPOINT_BINDINGS_PARTIAL_NATIVE=PASS");

        Ok(HeadEndpointBindings {
            covered: self,
            equations,
        })
    }
}

/// All five-limb normalization ledger relations.
pub struct HeadLedgerBindings {
    pub endpoints: HeadEndpointBindings,
    pub equations: Vec<(&'static str, U3Equation)>,
}

fn head_slot(slot: u32) -> U3Equation {
    U3Equation::new(flashprove_iop::hidden::Affine::slot(slot))
}

fn head_constant(value: E) -> U3Equation {
    U3Equation::new(flashprove_iop::hidden::Affine::constant(value))
}

fn head_norm_row(table: &HeadTable) -> Result<flashprove_iop::model_norm::NormRow, String> {
    use flashprove_iop::model_norm::NormRow;

    if !matches!(table.name, "hr@P_V" | "hr@r_tV" | "hr@rt_N") || table.length < 99 {
        return Err("H LEDGER: invalid table".into());
    }
    let first = table.first as u64;

    let digits = (0..99)
        .map(|j| {
            let mut a = head_constant(head_base(128));

            a.add_entry(first + j, E::ONE);

            a
        })
        .collect();

    Ok(NormRow::from_digits(digits)?)
}

fn head_norm_parameters(policy: &[u8]) -> Result<(u64, u64), String> {
    let text = std::str::from_utf8(policy).map_err(|_| "H LEDGER: policy encoding")?;

    let read = |name: &str| -> Result<u64, String> {
        let mut values = text.lines().filter_map(|l| {
            let mut w = l.split_whitespace();

            if w.next() == Some(name) {
                Some(w.collect::<Vec<_>>())
            } else {
                None
            }
        });

        let v = values
            .next()
            .ok_or_else(|| format!("H LEDGER: missing {name}"))?;

        if v.len() != 1 || values.next().is_some() {
            return Err(format!("H LEDGER: duplicate or malformed {name}"));
        }

        v[0].parse::<u64>()
            .map_err(|_| format!("H LEDGER: malformed {name}"))
    };

    let mf = read("MF")?;
    let kf = read("KF")?;

    let lo = read("epsF_lo")?;
    let hi = read("epsF_hi")?;

    if lo > u32::MAX as u64 || hi > u32::MAX as u64 {
        return Err("H LEDGER: epsilon encoding".into());
    }

    let eps = lo | (hi << 32);

    if !(24..=47).contains(&mf)
        || !(17..=32).contains(&kf)
        || kf + 14 < mf
        || eps == 0
        || eps >= 1_u64 << 48
        || read("xl")? != 5
    {
        return Err("H LEDGER: unsafe norm parameters".into());
    }

    Ok((mf, eps))
}

impl HeadEndpointBindings {
    pub fn bind_ledger(self, policy: &[u8]) -> Result<HeadLedgerBindings, String> {
        let small = &self.covered.functional.bindings.digits.small;
        let norm = &small.norm;
        let state = &norm.planes.lookup.state;

        if self.equations.len() != 4
            || norm.convolution_weights.len() != 9
            || norm.product_weights.len() != 7
            || norm.ledger.ends.len() != 4
            || norm.reciprocal.ends.len() != 2
        {
            return Err("H LEDGER: invalid entry".into());
        }

        let (mf, eps) = head_norm_parameters(policy)?;
        let q_table = small.unique_table("hr@P_V")?;
        let r_table = small.unique_table("hr@r_tV")?;
        let n_table = small.unique_table("hr@rt_N")?;
        let q = head_norm_row(q_table)?;
        let r = head_norm_row(r_table)?;
        let n = head_norm_row(n_table)?;

        let mut equations = Vec::new();

        // Four endpoint bindings:
        // a, b, Rlo, Rhi at r_tV.
        for (j, (name, value)) in [
            ("ledger-end-a", &r.a),
            ("ledger-end-b", &r.b),
            ("ledger-end-rlo", &r.rlo),
            ("ledger-end-rhi", &r.rhi),
        ]
        .into_iter()
        .enumerate()
        {
            let mut a = head_slot(norm.ledger.end_first + j as u32);

            a.add_scaled(value, E::ZERO - E::ONE);

            equations.push((name, a));
        }

        // Nine carry equations:
        // W_s + c_s - Dg_s - 256*c_(s+1).
        for (j, name) in [
            "carry-0", "carry-1", "carry-2", "carry-3", "carry-4", "carry-5", "carry-6", "carry-7",
            "carry-8",
        ]
        .into_iter()
        .enumerate()
        {
            let mut a = head_slot(norm.convolution_first + j as u32);

            a.add_scaled(&q.carries[j], E::ONE);

            a.add_scaled(&q.digits[j], E::ZERO - E::ONE);

            a.add_scaled(&q.carries[j + 1], E::ZERO - head_base(256));

            equations.push((name, a));
        }

        let p: Vec<_> = (0..7).map(|j| head_slot(norm.products_first + j)).collect();

        // E0: P1 - Blo - 2^23 Bhi.
        let mut a = p[1].clone();

        a.add_scaled(&q.blo, E::ZERO - E::ONE);

        a.add_scaled(&q.bhi, E::ZERO - head_base(1 << 23));

        equations.push(("ledger-E0", a));

        // E1:
        // Vlo + eps - P0 - 2^25 Blo - l1 + 2^48 kappa.
        let mut a = q.vlo.clone();

        a.hidden.constant += head_base(eps);

        a.add_scaled(&p[0], E::ZERO - E::ONE);

        a.add_scaled(&q.blo, E::ZERO - head_base(1 << 25));

        a.add_scaled(&q.l1, E::ZERO - E::ONE);

        a.add_scaled(&q.kappa, head_base(1_u64 << 48));

        equations.push(("ledger-E1", a));

        // E2: Vhi - Bhi - P2 - kappa.
        let mut a = q.vhi.clone();

        a.add_scaled(&q.bhi, E::ZERO - E::ONE);
        a.add_scaled(&p[2], E::ZERO - E::ONE);
        a.add_scaled(&q.kappa, E::ZERO - E::ONE);

        equations.push(("ledger-E2", a));

        // E3: l1 + h1 - 2 sigma.
        let mut a = q.l1.clone();

        a.add_scaled(&q.h1, E::ONE);

        a.add_scaled(&q.sigma, E::ZERO - head_base(2));

        equations.push(("ledger-E3", a));

        // R1: P4 + P5 - q1.
        let mut a = p[4].clone();

        a.add_scaled(&p[5], E::ONE);
        a.add_scaled(&q.q1, E::ZERO - E::ONE);

        equations.push(("ledger-R1", a));

        // R2: P6 = 0.
        equations.push(("ledger-R2", p[6].clone()));

        // R3:
        // 2^(MF+1) + sigma - s0 - 2 P3
        // - 2^25 q1 - 2 rr.
        let mut a = head_constant(head_base(1_u64 << (mf + 1)));

        a.add_scaled(&q.sigma, E::ONE);
        a.add_scaled(&q.s0, E::ZERO - E::ONE);

        a.add_scaled(&p[3], E::ZERO - head_base(2));

        a.add_scaled(&q.q1, E::ZERO - head_base(1 << 25));

        a.add_scaled(&q.rr, E::ZERO - head_base(2));

        equations.push(("ledger-R3", a));

        // R4: rr + rq - sigma + 1.
        let mut a = q.rr.clone();

        a.add_scaled(&q.rq, E::ONE);

        a.add_scaled(&q.sigma, E::ZERO - E::ONE);

        a.hidden.constant += E::ONE;

        equations.push(("ledger-R4", a));

        // Reciprocal endpoint at rt_N.
        let mut a = head_slot(norm.reciprocal.end_first);

        a.add_scaled(&n.reciprocal, E::ZERO - E::ONE);

        equations.push(("reciprocal-ledger-binding", a));

        if equations.len() != 22 {
            return Err("H LEDGER: equation inventory".into());
        }

        let first_columns = [q_table, r_table, n_table].map(|table| table.first as u64);
        for (name, a) in &equations {
            let m = a.materialize_masks(&state.slots)?;

            if m.coefficients.keys().any(|&j| j >= state.next_slot)
                || a.entries.keys().any(|&j| {
                    !first_columns
                        .iter()
                        .any(|&first| (first..first + 99).contains(&j))
                })
            {
                return Err(format!("H LEDGER: invalid support {name}"));
            }

            for (&j, &v) in &a.entries {
                println!("H_LEDGER_U3 name={} index={} value={:?}", name, j, v,);
            }

            for (&j, &v) in &m.coefficients {
                println!("H_LEDGER_MASK name={} index={} value={:?}", name, j, v,);
            }

            println!(
                "H_LEDGER_EQUATION name={} entries={} masks={} constant={:?}",
                name,
                a.entries.len(),
                m.coefficients.len(),
                m.constant,
            );
        }

        println!("H_LEDGER_PARAMETERS mf={mf} epsilon={eps}");

        println!("H_LEDGER_INVENTORY endpoints=4 carries=9 lines=8 reciprocal=1 total=22");

        trace_head_equations("ledger", &equations);
        println!("H_LEDGER_NATIVE=PASS");

        Ok(HeadLedgerBindings {
            endpoints: self,
            equations,
        })
    }
}

/// Four acceptance-policy equations.
/// These are outstanding claims, not a verdict.
pub struct HeadPolicyBindings {
    pub ledger: HeadLedgerBindings,
    pub equations: Vec<(&'static str, U3Equation)>,
}

/// LEDG from vf_norm_digit_rows.h.
/// c, b, u, k, z, zs.
const HEAD_GAPS: [(u64, u32); 6] = [(0, 5), (5, 1), (6, 5), (11, 5), (16, 2), (18, 3)];

fn head_gap(first: u64, number: usize, wsum: E) -> Result<U3Equation, String> {
    let &(offset, n) = HEAD_GAPS.get(number).ok_or("H POLICY: gap number")?;

    let mut a = head_constant(E::ZERO);

    for j in 0..n {
        let scale = head_base(1_u64 << (8 * j));

        a.add_entry(first + 99 + offset + j as u64, scale);

        a.hidden.constant += head_base(128) * wsum * scale;
    }

    Ok(a)
}

fn head_policy_words(policy: &[u8]) -> Result<(u64, u64, u64, u64), String> {
    let text = std::str::from_utf8(policy).map_err(|_| "H POLICY: encoding")?;

    let read = |name: &str| -> Result<u64, String> {
        let mut values = text.lines().filter_map(|l| {
            let mut w = l.split_whitespace();

            if w.next() == Some(name) {
                Some(w.collect::<Vec<_>>())
            } else {
                None
            }
        });

        let v = values
            .next()
            .ok_or_else(|| format!("H POLICY: missing {name}"))?;

        if v.len() != 1 || values.next().is_some() {
            return Err(format!("H POLICY: malformed {name}"));
        }

        v[0].parse::<u64>()
            .map_err(|_| format!("H POLICY: invalid {name}"))
    };

    let clip = read("C")?;
    let theta = read("theta")?;
    let cap = read("cap")?;
    let f = read("F")?;

    if theta > clip || cap > 64 || clip >= 1_u64 << 40 || f != 24 {
        return Err("H POLICY: unsupported bounds".into());
    }

    Ok((clip, theta, cap, f))
}

impl HeadLedgerBindings {
    pub fn bind_policy(self, policy: &[u8]) -> Result<HeadPolicyBindings, String> {
        let covered = &self.endpoints.covered;
        let norm = &covered.functional.bindings.digits.small.norm;
        let state = &norm.planes.lookup.state;
        let g = &norm.planes.lookup.public.geometry;

        if self.equations.len() != 22 || self.endpoints.equations.len() != 4 {
            return Err("H POLICY: invalid entry".into());
        }
        let tables = &covered.functional.bindings.digits.small.tables;
        let find = |name: &str| {
            tables
                .iter()
                .find(|table| table.name == name)
                .ok_or_else(|| format!("H POLICY: missing {name}"))
        };
        let phi_c = find("hr@phiC")?;
        let rho_c = find("hr@rhoC")?;
        let feature = find("hf@phiZ")?;
        let block = feature.run as u64 / g.tokens;
        if block == 0
            || feature.run as u64 % g.tokens != 0
            || g.jv % block != 0
            || phi_c.length < 120
            || rho_c.length < 120
        {
            return Err("H POLICY: invalid table geometry".into());
        }
        let feature_end = tables
            .iter()
            .filter(|table| table.name == "hf@phiZ")
            .map(|table| (table.first + table.length) as u64)
            .max()
            .ok_or("H POLICY: missing feature span")?;
        let (clip, theta, cap, f) = head_policy_words(policy)?;

        let count = covered.coverage.count as u64;
        let r = head_base(count);
        let erc = covered.erc;

        let mut equations = Vec::new();

        // B2: c + C*b + u - theta*hRC.
        let mut b2 = head_gap(rho_c.first as u64, 0, r)?;

        b2.add_scaled(&head_gap(rho_c.first as u64, 1, r)?, head_base(clip));

        b2.add_scaled(&head_gap(rho_c.first as u64, 2, r)?, E::ONE);

        b2.hidden.constant -= r * head_base(theta);

        equations.push(("policy-B2", b2));

        // B3: b + z - cap.
        let mut b3 = head_gap(rho_c.first as u64, 1, r)?;

        b3.add_scaled(&head_gap(rho_c.first as u64, 4, r)?, E::ONE);

        b3.hidden.constant -= head_base(if count == 0 { 0 } else { cap });

        equations.push(("policy-B3", b3));

        // B4: c + k - C, projected by phiC.
        let mut b4 = head_gap(phi_c.first as u64, 0, erc)?;

        b4.add_scaled(&head_gap(phi_c.first as u64, 3, erc)?, E::ONE);

        b4.hidden.constant -= erc * head_base(clip);

        equations.push(("policy-B4", b4));

        // Z: zs + sum_v ex_v - 2^F.
        // oE = 4*d + 3*JV.
        let mut z = head_gap(phi_c.first as u64, 5, erc)?;

        let off_e = 128 * ((1_u64 << 24) - 1) / 255 + 1;
        let oe = 4 * g.channels + 3 * g.jv;

        z.hidden.constant +=
            erc * (head_base(off_e) * head_base(g.jv) - head_base((g.jv - g.vocabulary + 1) << f));

        for l in 0..3_u64 {
            let scale = head_base(1_u64 << (8 * l));

            for xh in 0..g.jv / block {
                let j = feature.first as u64 + (oe + l * g.jv) / block + xh;

                if !(feature.first as u64..feature_end).contains(&j) {
                    return Err("H POLICY: exponential table bounds".into());
                }

                z.add_entry(j, scale);
            }
        }

        equations.push(("policy-Z", z));

        let expected = [11, 3, 10, 3 + 3 * (g.jv / block) as usize];

        for ((name, a), n) in equations.iter().zip(expected) {
            let m = a.materialize_masks(&state.slots)?;

            if !m.coefficients.is_empty() || a.entries.len() != n {
                return Err(format!("H POLICY: invalid equation {name}"));
            }

            for (&j, &v) in &a.entries {
                println!("H_POLICY_U3 name={} index={} value={:?}", name, j, v,);
            }

            println!(
                "H_POLICY_EQUATION name={} entries={} masks={} constant={:?}",
                name,
                a.entries.len(),
                m.coefficients.len(),
                m.constant,
            );
        }

        println!(
            "H_POLICY_PARAMETERS clip={} theta={} cap={} f={} cost_count={}",
            clip, theta, cap, f, count,
        );

        println!(
            "H_POLICY_INVENTORY equations=4 coefficients={}",
            expected.iter().sum::<usize>()
        );
        trace_head_equations("policy", &equations);

        println!("H_POLICY_EQUATIONS_NATIVE=PASS");

        Ok(HeadPolicyBindings {
            ledger: self,
            equations,
        })
    }
}

/// Head lookup key forms and forest join.
pub struct HeadJoin {
    pub policy: HeadPolicyBindings,
    pub lines: Vec<(String, U3Equation)>,
    pub keys: Vec<U3Equation>,
    pub join: U3Equation,
}

/// Exact segment projection on complete
/// four-feature blocks, upstream ewh().
fn head_block_projection(
    columns: &[E],
    positions: &[usize],
    block: usize,
) -> Result<Vec<E>, String> {
    if positions.len() % block != 0 {
        return Err("H LINE: block width".into());
    }

    let mut out = Vec::new();

    for p in positions.chunks_exact(block) {
        if p[0] % block != 0 || p.iter().enumerate().any(|(j, &x)| x != p[0] + j) {
            return Err("H LINE: block alignment".into());
        }

        out.push(*columns.get(p[0] / block).ok_or("H LINE: column bounds")?);
    }

    Ok(out)
}

/// Sl(sn, OFF, nl, J) from
/// vf_output_head_check.inc.
fn head_short_line(
    weights: &[E],
    offset: u64,
    limbs: u64,
    width: u64,
    block: u64,
    span: std::ops::Range<u64>,
) -> Result<U3Equation, String> {
    if offset % block != 0
        || width % block != 0
        || weights.len() as u64 > width / block
        || !(1..=3).contains(&limbs)
    {
        return Err("H LINE: tensor geometry".into());
    }

    let mut a = head_constant(E::ZERO);

    for l in 0..limbs {
        let scale = head_base(1_u64 << (8 * l));

        for (j, &w) in weights.iter().enumerate() {
            let index = span.start + (offset + l * width) / block + j as u64;

            if !span.contains(&index) {
                return Err("H LINE: hf table bounds".into());
            }

            a.add_entry(index, w * scale);
        }
    }

    Ok(a)
}

impl HeadPolicyBindings {
    pub fn bind_lookup_lines(self, policy: &[u8]) -> Result<HeadJoin, String> {
        use crate::lookup_levels::eq_index;
        use flashprove_iop::lookup_tables::eq_table;
        use flashprove_iop::model_norm::digit_multiplier;

        let c = &self.ledger.endpoints.covered;
        let norm = &c.functional.bindings.digits.small.norm;
        let p = &norm.planes;
        let l = &p.lookup;

        if self.equations.len() != 4 || l.public.calls.len() != p.call_points.len() {
            return Err("H LINE: invalid entry".into());
        }
        let geometry = &l.public.geometry;
        let tables = &c.functional.bindings.digits.small.tables;
        let find = |name: &str| {
            tables
                .iter()
                .find(|table| table.name == name)
                .ok_or_else(|| format!("H LINE: missing {name}"))
        };
        let feature = find("hf@Z")?;
        let hf_end = tables
            .iter()
            .filter(|table| table.name == "hf@Z")
            .map(|table| (table.first + table.length) as u64)
            .max()
            .ok_or("H LINE: missing feature span")?;
        let hf_span = feature.first as u64..hf_end;
        let phi_c = find("hr@phiC")?.first as u64;
        let row_start = find("hr@zt_ROW")?.first as u64;
        let hd_start = find("hd@zt_FC")?.first as u64;
        let token_bits = geometry.tokens.ilog2() as usize;
        let block = feature.run as u64 / geometry.tokens;
        if block == 0 || !block.is_power_of_two() || feature.run as u64 % geometry.tokens != 0 {
            return Err("H LINE: feature block".into());
        }
        let block_bits = block.ilog2() as usize;
        let vocab = geometry.vocabulary as usize;

        let source = std::str::from_utf8(policy).map_err(|_| "H LINE: policy encoding")?;

        let read = |name: &str| -> Result<u64, String> {
            let mut found = None;

            for line in source.lines() {
                let mut w = line.split_whitespace();

                if w.next() != Some(name) {
                    continue;
                }

                let n = w
                    .next()
                    .ok_or("H LINE: missing value")?
                    .parse::<u64>()
                    .map_err(|_| "H LINE: invalid value")?;

                if found.replace(n).is_some() || w.next().is_some() {
                    return Err("H LINE: duplicate parameter".into());
                }
            }

            found.ok_or_else(|| format!("H LINE: missing {name}"))
        };

        let kf = read("KF")?;
        let sh = read("sh")?;

        if !(17..=32).contains(&kf) || sh != 8 {
            return Err("H LINE: unsupported shifts".into());
        }

        let pw = |n: u64| head_base(1_u64 << n);

        // Inverse of 2^(sh+15) in Goldilocks.
        // Fermat exponentiation in the base field.
        let mut inverse = E::ONE;
        let mut base = pw(sh + 15);
        let mut n = 18446744069414584319_u64;

        while n != 0 {
            if n & 1 != 0 {
                inverse *= base;
            }

            base *= base;
            n >>= 1;
        }

        if inverse * pw(sh + 15) != E::ONE {
            return Err("H LINE: inverse".into());
        }

        let d = geometry.channels;
        let jv = geometry.jv;

        let oaw = 0_u64;
        let ora = 2 * d;
        let od1 = 4 * d;
        let od2 = 4 * d + 2 * jv;
        let oe = 4 * d + 3 * jv;

        let o1 = head_base(128);
        let o2 = head_base(32896);
        let offe = head_base(8421505);

        let mut lines = Vec::new();
        let mut keys = Vec::new();

        for (q, call) in l.public.calls.iter().enumerate() {
            let point = &p.call_points[q];

            let columns = point
                .len()
                .checked_sub(token_bits)
                .ok_or("H LINE: token width")?;
            let high_columns = columns
                .checked_sub(block_bits)
                .ok_or("H LINE: column width")?;
            let ec = eq_table(&point[..columns])?;
            let eh = eq_table(&point[..high_columns])?;
            let et = eq_table(&point[columns..])?;

            let on_sum = et
                .iter()
                .enumerate()
                .filter(|(t, _)| c.coverage.on[*t])
                .fold(E::ZERO, |s, (_, x)| s + *x);

            // Upstream tauAt(t0): use the canonical
            // padding key from the reconstructed lookup table.
            let pad_key = E::from_base(call.spec.padding_key);

            let mut key = head_constant(p.padding_weights[q] * pad_key);

            let mut occupied = vec![false; ec.len()];

            for seg in &call.segments {
                let sn = seg.name.as_str();

                let ew = seg
                    .positions
                    .iter()
                    .map(|&j| ec.get(j).copied().ok_or("H LINE: segment index"))
                    .collect::<Result<Vec<_>, _>>()?;

                for &j in &seg.positions {
                    if occupied[j] {
                        return Err("H LINE: overlap".into());
                    }

                    occupied[j] = true;
                }

                let w = sum_weights(&ew);
                let v0 = if sn == "HE1" {
                    geometry.jva as usize
                } else {
                    0
                };
                let active = if matches!(sn, "HD0" | "HD1" | "HD2" | "HE0" | "HE1") {
                    sum_weights(&ew[..ew.len().min(vocab.saturating_sub(v0))])
                } else {
                    w
                };
                let wr = active * on_sum;

                let wh = if sn == "ROW" {
                    Vec::new()
                } else {
                    head_block_projection(&eh, &seg.positions, block as usize)?
                };

                let sl = |off, n, j| head_short_line(&wh, off, n, j, block, hf_span.clone());

                let a = match sn {
                    "NF" => {
                        let mut a = head_constant(w * (pw(kf - 1) - pw(16) * o2));

                        a.add_scaled(&sl(oaw, 2, d)?, E::ZERO - pw(kf));

                        a.add_scaled(&sl(ora, 2, d)?, E::ZERO - pw(16));

                        a
                    }

                    "NFH" => {
                        let scale = pw(32 - kf);

                        let mut a = head_constant(o2 * w * scale);

                        a.add_scaled(&sl(ora, 2, d)?, scale);

                        a
                    }

                    "HD1" => {
                        let mut a = head_constant(o2 * wr);

                        a.add_scaled(&sl(od1, 2, jv)?, E::ONE);

                        a
                    }

                    "HD2" => {
                        let mut a = head_constant(o1 * wr);

                        a.add_scaled(&sl(od2, 1, jv)?, E::ONE);

                        a
                    }

                    "HD0" => {
                        if ew.len() != jv as usize {
                            return Err("H LINE: HD0 width".into());
                        }

                        let mut prefix = vec![E::ZERO; vocab];

                        for v in 1..vocab {
                            prefix[v] = prefix[v - 1] + ew[v - 1];
                        }

                        let mut place = E::ZERO;

                        for (t, &e) in et.iter().enumerate() {
                            if c.coverage.on[t] {
                                place += e * prefix[c.coverage.win[t] as usize];
                            }
                        }

                        let mut a = head_constant(E::ZERO - place - o2 * wr * pw(sh) - o1 * wr);

                        a.add_scaled(
                            &head_slot(norm.logits.claim_first),
                            head_base(d.next_power_of_two()),
                        );

                        a.add_scaled(&head_gap(phi_c, 0, c.erc)?, active);

                        a.add_scaled(&head_gap(phi_c, 1, c.erc)?, active * pw(37));

                        a.add_scaled(&sl(od1, 2, jv)?, E::ZERO - pw(sh));

                        a.add_scaled(&sl(od2, 1, jv)?, E::ZERO - E::ONE);

                        let mut out = head_constant(E::ZERO);

                        out.add_scaled(&a, inverse);

                        out
                    }

                    "HE0" | "HE1" => {
                        let v0 = v0 as u64;

                        let mut a = head_constant(o2 * wr + offe * w * pw(16));

                        a.add_scaled(&sl(od1 + v0, 2, jv)?, E::ONE);

                        a.add_scaled(&sl(oe + v0, 3, jv)?, pw(16));

                        a
                    }

                    "ROW" => {
                        if ew.len() != 120 {
                            return Err("H LINE: ROW width".into());
                        }

                        let mut a = head_constant(E::ZERO);

                        for (j, &w) in ew.iter().enumerate() {
                            let mu = if j < 99 { digit_multiplier(j)? } else { 1 };

                            let scale = w * head_base(mu);

                            a.add_entry(row_start + j as u64, scale);

                            a.hidden.constant += o1 * scale;
                        }

                        a
                    }

                    "CNF" => {
                        if ew.len() != d as usize {
                            return Err("H LINE: CNF width".into());
                        }

                        let mut a = head_constant(w * (pw(15) + pw(39)));

                        a.add_scaled(&sl(oaw, 2, d)?, E::ONE);

                        for (j, &w) in ew.iter().enumerate() {
                            a.add_entry(hd_start + j as u64, w * pw(28));

                            a.add_entry(hd_start + d + j as u64, w * pw(36));
                        }

                        a
                    }

                    _ => return Err(format!("H LINE: unknown segment {sn}")),
                };

                if a.entries.keys().any(|&j| j >= p.offsets.total) {
                    return Err("H LINE: U3 bounds".into());
                }

                println!(
                    "H_LINE name={} call={} entries={} hidden_slots={}",
                    sn,
                    q,
                    a.entries.len(),
                    a.hidden.slots.len(),
                );

                key.add_scaled(&a, E::ONE);

                if sn == "NF" {
                    key.add_scaled(&head_slot(norm.reciprocal.claim_first), E::ONE);
                }

                lines.push((sn.to_string(), a));
            }

            if occupied
                .iter()
                .zip(&call.used)
                .any(|(&x, &y)| x != (y != 0))
            {
                return Err("H LINE: occupancy mismatch".into());
            }

            let pad = occupied
                .iter()
                .zip(&ec)
                .filter(|(x, _)| !**x)
                .fold(E::ZERO, |s, (_, w)| s + *w);

            if pad != p.padding_weights[q] {
                return Err("H LINE: padding mismatch".into());
            }

            println!(
                "H_KEY_FORM call={} entries={} hidden_slots={}",
                q,
                key.entries.len(),
                key.hidden.slots.len(),
            );

            keys.push(key);
        }

        // forestJoin() from vf_lookup_argument.h.
        let mut join = head_constant(E::ZERO);

        for (q, key) in keys.iter().enumerate() {
            let w = p.forest_weights[q];

            join.hidden.constant += w * (l.alpha - head_base(q as u64) * l.theta);

            join.add_scaled(key, E::ZERO - w);
        }

        for y in l.public.forest.nt..(1 << l.public.forest.rk) {
            join.hidden.constant += eq_index(&l.key.rho[l.public.forest.dt as usize..], y)
                * (l.alpha - E::from_base(l.public.calls[0].spec.padding_key));
        }

        join.hidden.add_scaled(&l.key.claim, E::ZERO - E::ONE);

        trace_head_equations("join", &[("lookup-join", join.clone())]);
        let masks = join.materialize_masks(&l.state.slots)?;

        if lines.len() != 9
            || keys.len() != 6
            || masks.coefficients.is_empty()
            || join.entries.is_empty()
        {
            return Err("H LINE: final inventory".into());
        }

        for (&j, &v) in &join.entries {
            println!("H_JOIN_U3 index={} value={:?}", j, v,);
        }

        for (&j, &v) in &masks.coefficients {
            println!("H_JOIN_MASK index={} value={:?}", j, v,);
        }

        println!("H_JOIN_CONSTANT={:?}", masks.constant,);

        println!(
            "H_JOIN_INVENTORY lines=9 calls=6 equations=1 entries={} masks={}",
            join.entries.len(),
            masks.coefficients.len(),
        );

        println!("H_LOOKUP_LINES_NATIVE=PASS");
        println!("H_FOREST_JOIN_NATIVE=PASS");

        Ok(HeadJoin {
            policy: self,
            lines,
            keys,
            join,
        })
    }
}

/// Output-head weight functional and activation tie.
/// The outgoing weight mask is not allocated locally.
pub struct HeadWeightBindings {
    pub join: HeadJoin,
    pub activation: U3Equation,
    pub claim: flashprove_iop::weight_layout::Claim,
    pub merge: crate::model_weight_merge::MergeCore,
    pub pending: crate::model_weight_pending::PendingWeight,
}

/// Vocabulary factor of the output weight claim.
///
/// AV[v] = -sR*ew[v]
///         + wx*sum_{t: win[t]=v} eH[t].
fn head_vocabulary_factor(ew: &[E], eh: &[E], coverage: &HeadCoverage) -> Result<Vec<E>, String> {
    if ew.is_empty() || eh.len() != coverage.on.len() || eh.len() != coverage.win.len() {
        return Err("H WEIGHT: vocabulary geometry".into());
    }

    let wx = sum_weights(ew);

    let sr = eh
        .iter()
        .zip(&coverage.on)
        .filter(|(_, on)| **on)
        .fold(E::ZERO, |s, (&w, _)| s + w);

    let mut av: Vec<_> = ew.iter().map(|&w| E::ZERO - sr * w).collect();

    for (t, &weight) in eh.iter().enumerate() {
        if !coverage.on[t] {
            continue;
        }

        let v = coverage.win[t] as usize;

        let entry = av.get_mut(v).ok_or("H WEIGHT: token bounds")?;

        *entry += wx * weight;
    }

    if sum_weights(&av) != E::ZERO {
        return Err("H WEIGHT: vocabulary conservation".into());
    }

    Ok(av)
}

fn head_activation_form(
    point: &[E],
    slot: u32,
    first: u64,
    channels: u64,
) -> Result<U3Equation, String> {
    use flashprove_iop::lookup_tables::eq_table;

    if channels == 0 || point.len() != channels.next_power_of_two().ilog2() as usize {
        return Err("H LOGIT: channel point".into());
    }

    // point is highest-bit first, matching
    // reversed storage in upstream st.rs.
    let weights = eq_table(point)?;

    let mut a = head_slot(slot);

    for (k, &w) in weights.iter().take(channels as usize).enumerate() {
        a.add_entry(first + k as u64, E::ZERO - w);

        a.add_entry(first + channels + k as u64, E::ZERO - head_base(256) * w);
    }

    Ok(a)
}

impl HeadJoin {
    pub fn bind_weights(
        mut self,
        proof: &[u8],
        chain: &crate::ChainWalk,
        policy: &[u8],
    ) -> Result<HeadWeightBindings, String> {
        use flashprove_iop::lookup_tables::eq_table;
        use flashprove_iop::weight_layout::{Claim, Class, Factor};

        let covered = &mut self.policy.ledger.endpoints.covered;

        let small = &mut covered.functional.bindings.digits.small;
        let activation_start = small
            .tables
            .iter()
            .find(|table| table.name == "hd@r_H")
            .ok_or("H WEIGHT: missing activation table")?
            .first as u64;
        let norm = &mut small.norm;
        let planes = &norm.planes;
        let geometry = &planes.lookup.public.geometry;
        let token_bits = geometry.tokens.ilog2() as usize;
        let channels = geometry.channels;
        let vocabulary = geometry.vocabulary as usize;
        if norm.logits.point.len() != token_bits + channels.next_power_of_two().ilog2() as usize
            || self.lines.len() != 9
            || self.keys.len() != 6
        {
            return Err("H WEIGHT: invalid entry".into());
        }
        let (rt, channel_point) = norm.logits.point.split_at(token_bits);
        let eh = eq_table(rt)?;

        let mut hd0 = None;

        for (q, call) in planes.lookup.public.calls.iter().enumerate() {
            if let Some(seg) = call.segments.iter().find(|s| s.name == "HD0") {
                if hd0.is_some() {
                    return Err("H WEIGHT: duplicate HD0".into());
                }

                let point = &planes.call_points[q];
                let ec = eq_table(&point[..point.len() - token_bits])?;

                let ew = seg
                    .positions
                    .iter()
                    .map(|&j| ec.get(j).copied().ok_or("H WEIGHT: segment bounds"))
                    .collect::<Result<Vec<_>, _>>()?;

                hd0 = Some(ew);
            }
        }

        let ew = hd0.ok_or("H WEIGHT: missing HD0")?;

        let active = ew.get(..vocabulary).ok_or("H WEIGHT: vocabulary span")?;
        let av = head_vocabulary_factor(active, &eh, &covered.coverage)?;

        let activation = head_activation_form(
            channel_point,
            norm.logits.end_first,
            activation_start,
            channels,
        )?;

        let lay = crate::model_weight_factors::policy_layout(policy)?;

        let layers = crate::native_model_smallness::policy_number(policy, "L")?;
        let ui = lay.unit(
            13,
            u32::try_from(layers).map_err(|_| "H WEIGHT: layer count overflow")?,
        )?;

        if ui + 1 != lay.units.len() {
            return Err("H WEIGHT: layout geometry".into());
        }

        let unit = &lay.units[ui];

        if unit.groups.len() != 2
            || unit.groups[0].name != "x"
            || unit.groups[0].class != Class::A
            || unit.groups[0].r != vocabulary
            || unit.groups[1].name != "kk"
            || unit.groups[1].class != Class::E
        {
            return Err("H WEIGHT: factor geometry".into());
        }

        let group = &unit.groups[1];
        let split = channel_point
            .len()
            .checked_sub(group.z)
            .ok_or("H WEIGHT: invalid channel split")?;
        let hv = eq_table(&channel_point[..split])?;
        let hv = hv
            .get(..group.odd)
            .ok_or("H WEIGHT: invalid odd channel count")?
            .to_vec();

        let claim = Claim {
            unit: ui,
            factors: vec![
                Factor::A(av.clone()),
                Factor::E {
                    hv,
                    pt: channel_point[split..].to_vec(),
                },
            ],
        };

        claim.validate(&lay)?;

        let state = &mut norm.planes.lookup.state;

        let activation_masks = activation.materialize_masks(&state.slots)?;

        if activation.entries.len() as u64 != 2 * channels
            || activation_masks.coefficients.len() != 1
        {
            return Err("H LOGIT: activation tie geometry".into());
        }

        let merge = crate::model_weight_merge::run_head(
            proof,
            chain,
            state,
            norm.logits.end_first + 1,
            lay.lk,
        )?;

        let reduced = claim.reduce(&lay, &merge.rm, E::ONE)?;

        let mut gamma = vec![E::ZERO; lay.rows];

        reduced.accumulate(&lay, &mut gamma)?;

        let pending = crate::model_weight_pending::PendingWeight::from_parts(
            &gamma,
            unit.off,
            unit.off + unit.rows,
            &merge.rm,
            merge.beta,
            merge.fvp,
        )?;

        if pending.matrix_rows() != lay.rows
            || pending.psi().len() != lay.lk
            || pending.target() != merge.fvp
            || pending.values().iter().all(|&x| x == E::ZERO)
        {
            return Err("H WEIGHT: pending functional".into());
        }

        if std::env::var_os("FP_MIG01_HEAD_WEIGHT_TRACE").is_some() {
            for (j, &value) in av.iter().enumerate() {
                println!("H_WEIGHT_AV index={} value={:?}", j, value,);
            }

            for (j, &value) in channel_point.iter().enumerate() {
                println!("H_WEIGHT_CHANNEL index={} value={:?}", j, value,);
            }

            for (&j, &value) in &activation.entries {
                println!("H_ACTIVATION_U3 index={} value={:?}", j, value,);
            }

            for (j, &value) in pending.values().iter().enumerate() {
                println!(
                    "H_WEIGHT_GAMMA index={} value={:?}",
                    pending.first() + j,
                    value,
                );
            }

            for (j, &value) in pending.psi().iter().enumerate() {
                println!("H_WEIGHT_PSI index={} value={:?}", j, value,);
            }
        }

        println!(
            "H_ACTIVATION_BINDING entries={} masks=1 slot={} constant={:?}",
            activation.entries.len(),
            norm.logits.end_first,
            activation_masks.constant,
        );

        println!(
            "H_WEIGHT_UNIT X=13 layer={layers} unit={} first={} rows={}",
            ui, unit.off, unit.rows,
        );

        println!(
            "H_WEIGHT_PENDING first={} last={} matrix_rows={} columns={} external_slot={}",
            pending.first(),
            pending.last(),
            pending.matrix_rows(),
            1_u64 << lay.lk,
            merge.outgoing_slot,
        );

        println!("H_WEIGHT_TARGET={:?}", pending.target());
        println!("H_WEIGHT_BETA={:?}", pending.beta());

        println!("H_LOGIT_ENDPOINT_NATIVE=PASS");
        println!("H_WEIGHT_FACTORS_NATIVE=PASS");
        println!("H_WEIGHT_FUNCTIONAL_NATIVE=PASS");

        Ok(HeadWeightBindings {
            join: self,
            activation,
            claim,
            merge,
            pending,
        })
    }
}

/// H settlement plan in the original C++ claim order.
#[derive(Debug)]
pub struct HeadClaimPlan {
    pub sections: Vec<(&'static str, usize, usize)>,
    pub total: usize,
}

impl HeadClaimPlan {
    pub fn reference() -> Self {
        Self::from_geometry(74, 67, 5, 707)
    }

    fn from_geometry(main_forest: usize, digit_forest: usize, ties: usize, reads: usize) -> Self {
        let inventory = [
            ("main-forest", main_forest),
            ("square-psc", 1),
            ("square-endpoints", 2),
            ("ledger-aggregation", 1),
            ("ledger-psc", 1),
            ("ledger-endpoints", 4),
            ("ledger-carries", 9),
            ("ledger-lines", 8),
            ("reciprocal-psc", 1),
            ("reciprocal-endpoints", 2),
            ("main-key-join", 1),
            ("acceptance-policy", 4),
            ("main-planes", 3),
            ("digit-forest", digit_forest),
            ("digit-bindings", 4),
            ("matrix-ties", ties),
            ("functional-reads", reads),
            ("logit-psc", 1),
            ("activation-endpoint", 1),
            ("weight-merge", 1),
        ];

        let mut total = 0;
        let mut sections = Vec::new();

        for (name, n) in inventory {
            sections.push((name, total, n));
            total += n;
        }

        Self { sections, total }
    }

    pub fn section(&self, name: &str) -> Result<(usize, usize), String> {
        self.sections
            .iter()
            .find(|s| s.0 == name)
            .map(|s| (s.1, s.2))
            .ok_or_else(|| format!("H SETTLE: missing section {name}"))
    }
}

pub struct HeadSettlement {
    pub weight: HeadWeightBindings,
    pub chi: E,
    pub claims: HeadClaimPlan,
    pub ordinary: Vec<U3Equation>,
    pub digit_rows: Vec<U3Equation>,
    pub ties: Vec<flashprove_iop::smallness_ties::MatrixTie>,
    pub reads: flashprove_iop::smallness_reads::Reads,
    pub suffix: Vec<U3Equation>,
}

impl HeadWeightBindings {
    pub fn prepare_settlement(
        mut self,
        chain: &crate::ChainWalk,
    ) -> Result<HeadSettlement, String> {
        use crate::lookup_levels::draw_point;
        use flashprove_iop::smallness_reads;
        use flashprove_iop::smallness_ties::MatrixTie;

        let covered = &self.join.policy.ledger.endpoints.covered;

        let bound = &covered.functional.bindings;

        let small = &bound.digits.small;

        let norm = &small.norm;

        let state = &norm.planes.lookup.state;

        let digit_start = bound.digits.forest.first_equation;
        let main_count = digit_start
            .checked_sub(4)
            .ok_or("H SETTLE: normalization inventory")?;
        let digit_count = bound.digits.forest.geometry.equations();
        let read_count = small
            .tables
            .iter()
            .map(|table| table.segments)
            .sum::<usize>();
        let u3_size = norm.planes.offsets.total as usize;
        if state.next_slot != self.merge.outgoing_slot + 1
            || state.equations.len() != digit_start + digit_count
            || covered.functional.functions.len() != small.tables.len()
            || bound.bindings.len() != 4
            || self.join.policy.ledger.equations.len() != 22
            || self.join.policy.ledger.endpoints.equations.len() != 4
        {
            return Err("H SETTLE: invalid entry".into());
        }

        let claims = HeadClaimPlan::from_geometry(
            main_count,
            digit_count,
            small.smallness.plan.matrices.len(),
            read_count,
        );

        let mut ordinary = Vec::new();

        // Main forest only: the four normalization
        // PSC rows follow at positions 74..78.
        for row in &state.equations[..main_count] {
            ordinary.push(U3Equation::new(row.clone()));
        }

        let endpoints = &self.join.policy.ledger.endpoints.equations;

        let ledger = &self.join.policy.ledger.equations;

        // Exact upstream order.
        ordinary.push(U3Equation::new(norm.norm.row.clone()));

        ordinary.push(endpoints[0].1.clone());
        ordinary.push(endpoints[1].1.clone());

        ordinary.push(endpoints[2].1.clone());

        ordinary.push(U3Equation::new(norm.ledger.row.clone()));

        for (_, a) in &ledger[..21] {
            ordinary.push(a.clone());
        }

        ordinary.push(U3Equation::new(norm.reciprocal.row.clone()));

        ordinary.push(ledger[21].1.clone());
        ordinary.push(endpoints[3].1.clone());

        ordinary.push(self.join.join.clone());

        for (_, a) in &self.join.policy.equations {
            ordinary.push(a.clone());
        }

        ordinary.push(norm.planes.claims.leaves.clone());
        ordinary.push(norm.planes.claims.bits.clone());
        ordinary.push(norm.planes.claims.count.clone());

        let (digit_first, digit_count) = claims.section("digit-forest")?;

        if ordinary.len() != digit_first {
            return Err(format!(
                "H SETTLE: ordinary count actual={} expected={digit_first}",
                ordinary.len(),
            ));
        }

        let digit_rows: Vec<_> = state.equations[digit_start..]
            .iter()
            .cloned()
            .map(U3Equation::new)
            .collect();

        if digit_rows.len() != digit_count {
            return Err("H SETTLE: digit row count".into());
        }

        let suffix = vec![
            U3Equation::new(norm.logits.row.clone()),
            self.activation.clone(),
            U3Equation::new(self.merge.row.clone()),
        ];

        let chi = draw_point(chain, state.at, "BAT-sigma", 1)?[0];

        if chi == E::ZERO {
            return Err("H SETTLE: zero challenge".into());
        }

        let next = chain
            .rounds
            .get(state.at + 1)
            .ok_or("H SETTLE: missing BAT")?;

        if next.name != "BAT" || next.message_bytes != 0 || next.round != (state.at + 2) as u64 {
            return Err("H SETTLE: BAT boundary".into());
        }

        let plan = &small.smallness.plan;
        let trits = &small.smallness.trits;

        let radix = head_base(1_u64 << 20);

        let mut ties = Vec::new();

        for (mu, name) in small.smallness.names.iter().enumerate() {
            let tie = MatrixTie::build(plan, mu, trits, chi, radix, claims.total)?;

            println!(
                "H_MATRIX_TIE index={} name={} exponent={} zz_first={} digit_columns={} packed_rows={} symbol_columns={} constant={:?}",
                mu,name,tie.first_exponent,tie.zz_first,
                tie.low_weights.len(),
                tie.symbol_rows.len(),
                tie.symbol_columns.len(),
                tie.constant,
            );

            ties.push(tie);
        }

        let reads = smallness_reads::build(
            plan,
            &covered.functional.functions,
            trits,
            chi,
            claims.total,
            u3_size,
        )?;

        if ties.len() != plan.matrices.len()
            || reads.rows.len() != read_count
            || reads.covered_entries != u3_size
            || reads.combination_weights.len() != plan.tau
        {
            return Err("H SETTLE: smallness inventory".into());
        }

        let base = claims.total + plan.equation_first[plan.matrices.len()];

        for (q, r) in reads.rows.iter().enumerate() {
            if r.exponent != base + q * plan.step
                || r.u3_indices.len() != r.u3_weights.len()
                || r.u3_indices.iter().any(|&j| j >= u3_size)
            {
                return Err("H SETTLE: functional read order".into());
            }
        }

        if reads.next_exponent != base + read_count * plan.step {
            return Err("H SETTLE: final exponent".into());
        }

        let actual = ordinary.len()
            + digit_rows.len()
            + bound.bindings.len()
            + ties.len()
            + reads.rows.len()
            + suffix.len();

        if actual != claims.total {
            return Err("H SETTLE: complete claim count".into());
        }

        for &(name, first, count) in &claims.sections {
            println!(
                "H_CLAIM_SECTION name={} first={} count={} end={}",
                name,
                first,
                count,
                first + count,
            );
        }

        for (i, a) in ordinary.iter().enumerate() {
            let m = a.materialize_masks(&state.slots)?;

            if m.coefficients.contains_key(&self.merge.outgoing_slot)
                || a.entries.keys().any(|&j| j >= u3_size as u64)
            {
                return Err("H SETTLE: ordinary support".into());
            }

            println!(
                "H_ORDINARY_CLAIM index={} entries={} masks={} constant={:?}",
                i,
                a.entries.len(),
                m.coefficients.len(),
                m.constant,
            );
        }

        println!("H_SETTLEMENT_CHI={chi:?}");

        println!(
            "H_CLAIM_INVENTORY ordinary={} digit={} bindings=4 ties={} reads={read_count} suffix=3 total={}",
            ordinary.len(),
            digit_rows.len(),
            ties.len(),
            claims.total,
        );

        println!(
            "H_FUNCTIONAL_READS reads={} entries={} first_exponent={} next_exponent={}",
            reads.rows.len(),
            reads.covered_entries,
            base,
            reads.next_exponent,
        );

        if std::env::var_os("FP_MIG01_HEAD_READ_TRACE").is_some() {
            println!(
                "H_READ_PLAN {} {} {}",
                state.at + 1,
                state.next_slot,
                claims.total
            );
            let [a, b, c] = chi.0.map(Fp::value);
            println!("H_READ_CHI {a} {b} {c}");
            crate::model_smallness_reads::trace_reads("H", &small.smallness, &ties, &reads);
        }

        let state = &mut self
            .join
            .policy
            .ledger
            .endpoints
            .covered
            .functional
            .bindings
            .digits
            .small
            .norm
            .planes
            .lookup
            .state;

        state.at += 1;

        println!(
            "H_SETTLEMENT_READY claims={} slots={} next_round={}",
            claims.total,
            state.next_slot,
            state.at + 1,
        );

        println!("H_CLAIM_ORDER_NATIVE=PASS");
        println!("H_SMALLNESS_TIES_NATIVE=PASS");
        println!("H_FUNCTIONAL_READS_NATIVE=PASS");

        Ok(HeadSettlement {
            weight: self,
            chi,
            claims,
            ordinary,
            digit_rows,
            ties,
            reads,
            suffix,
        })
    }
}

pub struct HeadBatch {
    pub settlement: HeadSettlement,
    pub batch: crate::model_segment_batch::Batch,
    pub masks: flashprove_iop::hidden::MaskEquation,
    pub target: E,
}

impl HeadSettlement {
    pub fn settle(self) -> Result<HeadBatch, String> {
        use crate::model_segment_batch::{check_free_slot, Batch};

        let bound = &self
            .weight
            .join
            .policy
            .ledger
            .endpoints
            .covered
            .functional
            .bindings;

        let state = &bound.digits.small.norm.planes.lookup.state;

        let outgoing = self.weight.merge.outgoing_slot;
        let u3_size = bound.digits.small.norm.planes.offsets.total;
        if state.next_slot != outgoing + 1
            || self.ordinary.len() != self.claims.section("digit-forest")?.0
            || self.digit_rows.len() != self.claims.section("digit-forest")?.1
            || self.ties.len() != self.claims.section("matrix-ties")?.1
            || self.reads.rows.len() != self.claims.section("functional-reads")?.1
            || self.suffix.len() != 3
        {
            return Err("H BATCH: invalid entry".into());
        }

        let mut batch = Batch::head(self.chi)?;

        for row in &self.ordinary {
            batch.equation(row, E::ONE);
        }

        batch.boundary(self.claims.section("digit-forest")?.0, "H-ordinary")?;

        for row in &self.digit_rows {
            batch.equation(row, E::ONE);
        }

        batch.boundary(self.claims.section("digit-bindings")?.0, "H-digit-forest")?;

        for claim in &bound.bindings {
            batch.affine(&claim.affine);
        }

        batch.boundary(self.claims.section("matrix-ties")?.0, "H-digit-bindings")?;

        for tie in &self.ties {
            batch.prebatched_constant(tie.constant);
        }

        batch.boundary(self.claims.section("functional-reads")?.0, "H-matrix-ties")?;

        for read in &self.reads.rows {
            batch.prebatched_read(read);
        }

        batch.boundary(self.claims.section("logit-psc")?.0, "H-functional-reads")?;

        for row in &self.suffix {
            batch.equation(row, E::ONE);
        }

        batch.boundary(self.claims.total, "H-final-suffix")?;

        if batch.power != (0..self.claims.total).fold(E::ONE, |p, _| p * self.chi)
            || batch.row.entries.keys().any(|&j| j >= u3_size)
        {
            return Err("H BATCH: power or U3 bounds".into());
        }

        let masks = check_free_slot(
            &batch.row.hidden,
            &state.slots,
            state.next_slot,
            self.weight.merge.outgoing_slot,
        )?;

        if masks.coefficients.len() != outgoing as usize
            || masks.coefficients.contains_key(&outgoing)
        {
            return Err("H BATCH: mask inventory".into());
        }

        let target = E::ZERO - masks.constant;

        println!("H_DIFF chi {:?}", self.chi);

        println!("H_RAW_CONSTANT {:?}", batch.row.hidden.constant,);

        println!(
            "H_SETTLEMENT_SHIFT {:?}",
            masks.constant - batch.row.hidden.constant,
        );

        if u3_size == 11264 {
            for j in 0..state.next_slot {
                let w = masks.coefficients.get(&j).copied().unwrap_or(E::ZERO);
                println!("H_DIFF mask {} {:?}", j, w);
            }
            for j in 0..u3_size {
                let w = batch.row.entries.get(&j).copied().unwrap_or(E::ZERO);
                println!("H_DIFF u3 {} {:?}", j, w);
            }
        }

        if std::env::var_os("FP_MIG01_HEAD_BATCH_TRACE").is_some() {
            let emit = |kind: &str, index, value: E| {
                let [a, b, c] = value.0.map(Fp::value);
                println!("H_BATCH_VALUE {kind} {index} {a} {b} {c}");
            };
            println!(
                "H_BATCH_INVENTORY {} {}",
                self.claims.total, state.next_slot
            );
            emit("chi", 0, self.chi);
            emit("raw", 0, batch.row.hidden.constant);
            emit("shift", 0, masks.constant - batch.row.hidden.constant);
            emit("constant", 0, masks.constant);
            emit("target", 0, target);
            for j in 0..state.next_slot {
                emit(
                    "mask",
                    j as u64,
                    masks.coefficients.get(&j).copied().unwrap_or(E::ZERO),
                );
            }
            println!("H_BATCH_U3_LENGTH {u3_size}");
            for j in 0..u3_size {
                emit(
                    "u3",
                    j,
                    batch.row.entries.get(&j).copied().unwrap_or(E::ZERO),
                );
            }
        }

        println!("H_DIFF constant {:?}", masks.constant);
        println!("H_DIFF target {:?}", target);

        println!(
            "H_BATCH_SUMMARY claims={} slots={} masks={} u3_nonzero={} u3_domain={u3_size}",
            self.claims.total,
            state.next_slot,
            masks.coefficients.len(),
            batch.row.entries.len(),
        );

        println!("H_FREE_SLOT={outgoing}");
        println!("H_BATCH_TARGET={target:?}");
        println!("H_AFFINE_BATCH_NATIVE=PASS");

        Ok(HeadBatch {
            settlement: self,
            batch,
            masks,
            target,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_claim_plan_contiguous() {
        let p = HeadClaimPlan::reference();

        let mut at = 0;

        for &(_, first, n) in &p.sections {
            assert_eq!(first, at);
            assert!(n > 0);
            at += n;
        }

        assert_eq!(p.total, at);
        assert_eq!(p.section("main-forest").unwrap(), (0, 74),);
        assert_eq!(p.section("weight-merge").unwrap(), (p.total - 1, 1),);
    }

    #[test]
    fn head_activation_boolean_point() {
        let mut point = vec![E::ZERO; 9];

        // Channel index 5.
        point[6] = E::ONE;
        point[8] = E::ONE;

        let a = head_activation_form(&point, 1654, 4864, 512).unwrap();

        assert_eq!(a.entries.len(), 2);

        assert_eq!(a.entries[&4869], E::ZERO - E::ONE,);

        assert_eq!(a.entries[&5381], E::ZERO - head_base(256),);

        assert!(head_activation_form(&point[..8], 1654, 4864, 512).is_err());
    }

    #[test]
    fn head_vocabulary_factor_conserves_mass() {
        let mut words = vec![0_u32; 66];
        words[64] = 63;
        words[65] = 64;

        let request: Vec<u8> = words.iter().flat_map(|x| x.to_le_bytes()).collect();

        let c = HeadCoverage::parse(&request, 199, 512).unwrap();

        let mut eh = vec![E::ZERO; 64];
        eh[63] = E::ONE;

        let ew = vec![E::ONE; 512];

        let av = head_vocabulary_factor(&ew, &eh, &c).unwrap();

        assert_eq!(av[199], head_base(511));
        assert_eq!(av[198], E::ZERO - E::ONE);
        assert_eq!(sum_weights(&av), E::ZERO);
    }

    #[test]
    fn head_line_block_projection() {
        let columns = [head_base(3), head_base(7), head_base(11)];

        assert_eq!(
            head_block_projection(&columns, &[4, 5, 6, 7], 4).unwrap(),
            vec![head_base(7)],
        );

        assert!(head_block_projection(&columns, &[4, 6, 5, 7], 4).is_err());
    }

    #[test]
    fn head_line_limb_indexing() {
        let a = head_short_line(&[E::ONE; 128], 2048, 2, 512, 4, 0..1280).unwrap();

        assert_eq!(a.entries.len(), 256);
        assert_eq!(a.entries[&512], E::ONE);
        assert_eq!(a.entries[&640], head_base(256));

        assert!(head_short_line(&[E::ONE; 128], 5120, 2, 512, 4, 0..1280).is_err());
    }

    #[test]
    fn head_policy_gap_exact() {
        let a = head_gap(6400, 5, head_base(3)).unwrap();

        assert_eq!(a.entries.len(), 3);
        assert_eq!(a.entries[&6517], E::ONE);
        assert_eq!(a.entries[&6518], head_base(256));
        assert_eq!(a.entries[&6519], head_base(65536));

        assert_eq!(a.hidden.constant, head_base(3 * 128 * (1 + 256 + 65536)),);

        let relocated = head_gap(60288, 5, head_base(3)).unwrap();
        assert_eq!(relocated.hidden.constant, a.hidden.constant);
        assert!(a.entries.iter().zip(&relocated.entries).all(
            |((&index, &value), (&at, &actual))| at == index - 6400 + 60288 && value == actual
        ));
        assert!(head_gap(6400, 6, E::ONE).is_err());
    }

    #[test]
    fn head_policy_bounds() {
        assert_eq!(
            head_policy_words(b"C 256\ntheta 256\ncap 0\nF 24\n").unwrap(),
            (256, 256, 0, 24),
        );

        assert!(head_policy_words(b"C 256\ntheta 257\ncap 0\nF 24\n").is_err());

        assert!(head_policy_words(b"C 256\ntheta 256\ncap 65\nF 24\n").is_err());
    }

    #[test]
    fn head_ledger_row_indices() {
        let mut table = HeadTable {
            name: "hr@rt_N",
            matrix: 2,
            first: 6272,
            length: 128,
            run: 64,
            segments: 64,
        };
        let r = head_norm_row(&table).unwrap();

        assert_eq!(r.reciprocal.entries.len(), 6);

        for j in 0..6_u64 {
            assert_eq!(
                r.reciprocal.entries[&(6272 + 80 + j)],
                head_base(1_u64 << (8 * j)),
            );
        }

        assert_eq!(r.carries[9].entries[&(6272 + 9)], E::ONE,);

        table.length = 98;
        assert!(head_norm_row(&table).is_err());
    }

    #[test]
    fn head_ledger_policy_rejects_invalid_parameters() {
        let policy = b"MF 43\nKF 30\nepsF_lo 1\nepsF_hi 0\nxl 5\n";

        assert_eq!(head_norm_parameters(policy).unwrap(), (43, 1),);

        let mut bad = policy.to_vec();
        bad.extend_from_slice(b"MF 43\n");

        assert!(head_norm_parameters(&bad).is_err());

        assert!(head_norm_parameters(b"MF 48\nKF 32\nepsF_lo 1\nepsF_hi 0\nxl 5\n").is_err());

        assert!(head_norm_parameters(b"MF 43\nKF 30\nepsF_lo 0\nepsF_hi 0\nxl 5\n").is_err());
    }

    #[test]
    fn head_stream_five_limb_indexing() {
        let weights = vec![E::ONE; 128];

        let limbs = [
            head_base(1),
            head_base(256),
            head_base(65536),
            head_base(16777216),
            head_base(4294967296),
        ];

        let mut table = HeadTable {
            name: "xbL@Z_V",
            matrix: 4,
            first: 2560,
            length: 640,
            run: 256,
            segments: 32,
        };
        let a = head_stream_form(&table, &weights, &limbs).unwrap();

        assert_eq!(a.entries.len(), 640);

        for (l, &scale) in limbs.iter().enumerate() {
            for j in 0..128 {
                assert_eq!(a.entries[&((2560 + 128 * l + j) as u64)], scale,);
            }
        }

        assert!(head_stream_form(&table, &weights[..127], &limbs).is_err());
        assert!(head_stream_form(&table, &weights, &limbs[..4]).is_err());
        table.name = "hr@rt_N";
        assert!(head_stream_form(&table, &weights, &limbs).is_err());
    }

    #[test]
    fn head_request_coverage_exact() {
        let mut words: Vec<u32> = (0..64).collect();
        words.extend([60, 64]);

        let bytes: Vec<u8> = words.iter().flat_map(|x| x.to_le_bytes()).collect();

        let c = HeadCoverage::parse(&bytes, 199, 512).unwrap();

        assert_eq!(c.count, 3);
        assert_eq!(c.win[60..], [61, 62, 63, 199]);
        assert!(!c.on[59]);
        assert!(c.on[63]);
        assert!(!c.cost[63]);
    }

    #[test]
    fn head_request_rejects_invalid_inputs() {
        let mut words = vec![0_u32; 66];
        words[65] = 64;

        let encode = |w: &[u32]| -> Vec<u8> { w.iter().flat_map(|x| x.to_le_bytes()).collect() };

        assert!(HeadCoverage::parse(&encode(&words), 512, 512,).is_err());

        assert!(HeadCoverage::parse(&encode(&words)[..263], 199, 512,).is_err());

        words[64] = 64;

        assert!(HeadCoverage::parse(&encode(&words), 199, 512,).is_err());

        words[64] = 0;
        words[65] = 63;

        assert!(HeadCoverage::parse(&encode(&words), 199, 512,).is_err());

        assert!(HeadCoverage::parse(&encode(&words), 0, 512,).is_ok());

        words[0] = 512;

        assert!(HeadCoverage::parse(&encode(&words), 0, 512,).is_err());
    }

    #[test]
    fn head_u3_allocation_exact() {
        use flashprove_iop::smallness::{Matrix, Plan};

        let plan = Plan::new(
            [(16384, 20), (4096, 16), (4096, 2), (8192, 1536), (8192, 20)]
                .into_iter()
                .map(|(rows, columns)| Matrix { rows, columns })
                .collect(),
            128,
        )
        .unwrap();

        let t = head_allocation(&plan).unwrap();

        assert_eq!(t.len(), 15);

        assert_eq!(t.iter().map(|x| x.length).sum::<usize>(), 11264,);

        assert_eq!(t.iter().map(|x| x.segments).sum::<usize>(), 707,);

        assert_eq!(t[12].first, 6656);
        assert_eq!(t[13].first, 8192);
        assert_eq!(t[14].first, 9728);

        assert_eq!(plan.trit_count().unwrap(), 204032);
        assert_eq!(plan.zz_columns(), 81920);
    }

    #[test]
    fn head_ledger_product_order() {
        let values = [head_base(2), head_base(3), head_base(5), head_base(7)];

        let expected = [4, 6, 9, 10, 15, 14, 21];

        for (j, &v) in expected.iter().enumerate() {
            let mut weights = vec![E::ZERO; 7];
            weights[j] = E::ONE;

            assert_eq!(head_products(&values, &weights).unwrap(), head_base(v),);
        }

        assert!(head_products(&values[..3], &[E::ONE; 7]).is_err());
    }

    #[test]
    fn head_planes_accept_truncated_partition() {
        use flashprove_iop::hidden::Affine;

        let offsets = PlaneOffsets::from_tail(11264, 1536).unwrap();

        let w0 = vec![head_base(2); 1536];
        let w1 = vec![head_base(3); 1536];

        let a = sum_weights(&w0);
        let b = sum_weights(&w1);

        assert_ne!(a, E::ONE);

        let claims = head_plane_claims(
            &offsets,
            Affine::default(),
            head_base(7),
            1530,
            &w0,
            &w1,
            (a, b),
            237056,
        )
        .unwrap();

        assert_eq!(claims.leaves.entries.len(), 1536);
        assert_eq!(claims.bits.entries.len(), 1536);
        assert_eq!(claims.count.entries.len(), 1536);

        assert_eq!(claims.leaves.entries[&6656], head_base(14),);

        assert_eq!(claims.bits.entries[&8192], E::ZERO - head_base(3),);

        assert_eq!(claims.count.entries[&9728], E::ONE,);

        assert!(head_plane_claims(
            &offsets,
            Affine::default(),
            head_base(7),
            1530,
            &w0,
            &w1,
            (a + E::ONE, b),
            237056,
        )
        .is_err());
    }

    #[test]
    fn fe_special_case_is_exact() {
        let t = exponential_table(4, 8, 24).unwrap();

        assert_eq!(t.len(), 65536);
        assert_eq!(t[0], 1_u64 << 40);
        assert_eq!(t[1], 1 + (2_u64 << 16));
        assert_eq!(t[2], 2 + (1_u64 << 16));
        assert_eq!(t[65535], 65535 + (1_u64 << 16));
    }

    #[test]
    fn fe_general_integer_recurrence() {
        let t = exponential_table(12, 8, 24).unwrap();

        assert_eq!(t.len(), 65536);
        assert_eq!(t[0], 1_u64 << 40);

        for w in t.windows(2) {
            assert!(w[1] >> 16 <= w[0] >> 16);
            assert!(w[1] >> 16 >= 1);
        }
    }

    #[test]
    fn fe_rejects_invalid_parameters() {
        for (st, sh, f) in [(5, 8, 24), (11, 8, 24), (19, 8, 24), (4, 6, 24), (4, 8, 23)] {
            assert!(exponential_table(st, sh, f).is_err());
        }
    }

    #[test]
    fn clamp_table_boundaries() {
        let (_, t0, t) = table("FC", &[]).unwrap();

        assert_eq!(t0, 32768);

        assert_eq!(t[0], 1_u64 << 28);

        assert_eq!(t[32768], 32768 + (2048_u64 << 28),);

        assert_eq!(t[65535], 65535 + (4095_u64 << 28),);
    }

    #[test]
    fn range_tables() {
        for (kind, size) in [("R8", 256), ("R16", 65536)] {
            let (_, t0, t) = table(kind, &[]).unwrap();

            assert_eq!(t0, 0);
            assert_eq!(t.len(), size);

            for (i, &x) in t.iter().enumerate() {
                assert_eq!(x, i as u64);
            }
        }
    }

    #[test]
    fn malformed_policy_rejected() {
        assert!(reconstruct(b"", 199, 512).is_err());

        assert!(reconstruct(b"lt 6\nlt 6\n", 199, 512).is_err());
    }
}
