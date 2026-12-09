//! Norm and token semantic bindings for group zero.
//!
//! Upstream:
//! vf_norm_digit_rows.h: ledCarry5(), ledLines5()
//! vf_layers_check.inc: final claim list.
//!
//! Logical affine equations, not discharged claims.

use flashprove_field::{Ext3 as E, Fp};

use flashprove_iop::hidden::Affine;
use flashprove_iop::lookup_tables::eq_table;
use flashprove_iop::lookup_u3::U3Equation as A;
use flashprove_iop::model_access::{self, LayerScales};
use flashprove_iop::model_norm::NormRow;
use flashprove_iop::model_plan::ModelPlan;

use crate::lookup_levels::LookupState;
use crate::model_token::TokenState;

fn e(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

fn pw(k: u32) -> E {
    e(1_u64 << k)
}

fn zero() -> A {
    A::new(Affine::default())
}

fn constant(x: E) -> A {
    A::new(Affine::constant(x))
}

fn slot(j: u32) -> A {
    A::new(Affine::slot(j))
}

fn add(mut a: A, b: &A) -> A {
    a.add_scaled(b, E::ONE);
    a
}

fn sub(mut a: A, b: &A) -> A {
    a.add_scaled(b, E::ZERO - E::ONE);
    a
}

fn mul(a: &A, k: E) -> A {
    let mut b = zero();
    b.add_scaled(a, k);
    b
}

fn bind(j: u32, form: &A) -> A {
    sub(slot(j), form)
}

fn powers(x: E, n: usize) -> Vec<E> {
    let mut out = Vec::with_capacity(n);
    let mut p = E::ONE;

    for _ in 0..n {
        out.push(p);
        p *= x;
    }

    out
}

/// Exactly ledCarry5().
pub fn carry(r: &NormRow, s: usize, ws: &A) -> Result<A, String> {
    if s >= 9 || r.carries.len() != 10 || r.digits.len() != 99 {
        return Err("SEMANTICS: carry geometry".into());
    }

    Ok(sub(
        sub(add(ws.clone(), &r.carries[s]), &r.digits[s]),
        &mul(&r.carries[s + 1], e(256)),
    ))
}

/// Exactly ledLines5(), preserving
/// the upstream order and signs.
pub fn ledger(r: &NormRow, p: &[A], eps: E, m: u32) -> Result<[A; 8], String> {
    if p.len() != 7 || m > 47 {
        return Err("SEMANTICS: ledger geometry".into());
    }

    let e0 = sub(sub(p[1].clone(), &r.blo), &mul(&r.bhi, pw(23)));

    let mut e1 = r.vlo.clone();

    e1.hidden.constant += eps;

    e1.add_scaled(&p[0], E::ZERO - E::ONE);
    e1.add_scaled(&r.blo, E::ZERO - pw(25));
    e1.add_scaled(&r.l1, E::ZERO - E::ONE);
    e1.add_scaled(&r.kappa, pw(48));

    let e2 = sub(sub(sub(r.vhi.clone(), &r.bhi), &p[2]), &r.kappa);

    let e3 = sub(add(r.l1.clone(), &r.h1), &mul(&r.sigma, e(2)));

    let e4 = sub(add(p[4].clone(), &p[5]), &r.q1);

    let e5 = p[6].clone();

    let mut e6 = constant(pw(m + 1));

    e6.add_scaled(&r.sigma, E::ONE);
    e6.add_scaled(&r.s0, E::ZERO - E::ONE);
    e6.add_scaled(&p[3], E::ZERO - e(2));
    e6.add_scaled(&r.q1, E::ZERO - pw(25));
    e6.add_scaled(&r.rr, E::ZERO - e(2));

    let mut e7 = sub(add(r.rr.clone(), &r.rq), &r.sigma);

    e7.hidden.constant += E::ONE;

    Ok([e0, e1, e2, e3, e4, e5, e6, e7])
}

fn short(
    plan: &ModelPlan,
    name: &str,
    point: &str,
    instance: usize,
    feature: usize,
) -> Result<A, String> {
    let x = plan.tensor(name)?;

    let matrix = ["af", "ad", "ar", "qa"][x.matrix];

    Ok(model_access::short(
        plan.table(&format!("{matrix}@{point}"))?,
        &x.tensor,
        instance as u64,
        feature as u64,
    )?)
}

/// The squared vector is the stream's
/// five signed limbs combined under gamma.
///
/// Do not use radix-256 reconstruction here:
/// the coefficients must be gamma^l.
fn norm_stream(plan: &ModelPlan, tokens: &TokenState) -> Result<A, String> {
    let p = &tokens.norm.point;

    let xs = plan.tensor("xs")?;
    let width = plan.xb.width;
    let block = plan.s2;
    let instances = xs.tensor.count + 1;
    if xs.tensor.limbs != 5
        || plan.xb.limbs != 5
        || !block.is_power_of_two()
        || width < block
        || width % block != 0
        || !instances.is_power_of_two()
    {
        return Err("SEMANTICS: stream shape".into());
    }
    let active = (width / block) as usize;
    let stride = (width.next_power_of_two() / block) as usize;
    let high_bits = (instances as usize * stride).trailing_zeros() as usize;
    let block_bits = block.trailing_zeros() as usize;
    if p.len() != high_bits + block_bits + tokens.pv.len() {
        return Err("SEMANTICS: norm point geometry".into());
    }
    let hi = eq_table(&p[..high_bits])?;
    let gp = powers(tokens.norm.gamma, 5);

    let mut out = slot(tokens.norm.left);

    for i in 0..instances {
        let (tensor, table, instance) = if i == 0 {
            (&plan.xb, plan.table("xbI@Z_V")?, 0)
        } else {
            (&xs.tensor, plan.table("af@Z_V")?, i - 1)
        };

        for kh in 0..active {
            let w = hi[i as usize * stride + kh];

            for (l, &gamma) in gp.iter().enumerate() {
                let cell = tensor.cell(l as u64, instance as u64, 0)?;

                let index = table.index(cell / plan.s2 + kh as u64)?;

                out.add_entry(index, E::ZERO - w * gamma);
            }
        }
    }

    if out.entries.len() != instances as usize * active * gp.len() {
        return Err("SEMANTICS: norm stream coefficient count".into());
    }

    Ok(out)
}

fn read_eps(policy: &[u8]) -> Result<[E; 2], String> {
    let text = std::str::from_utf8(policy).map_err(|_| "SEMANTICS: policy encoding")?;

    let mut words = [None; 4];

    for line in text.lines() {
        let mut w = line.split_whitespace();

        let Some(key) = w.next() else {
            continue;
        };

        let idx = match key {
            "eps1_lo" => 0,
            "eps1_hi" => 1,
            "eps2_lo" => 2,
            "eps2_hi" => 3,
            _ => continue,
        };

        let v = w
            .next()
            .ok_or("SEMANTICS: missing epsilon")?
            .parse::<u32>()
            .map_err(|_| "SEMANTICS: epsilon word")?;

        if words[idx].replace(v).is_some() || w.next().is_some() {
            return Err("SEMANTICS: duplicate or malformed epsilon".into());
        }
    }

    let mut out = [E::ZERO; 2];

    for i in 0..2 {
        let lo = words[2 * i].ok_or("SEMANTICS: missing low word")?;

        let hi = words[2 * i + 1].ok_or("SEMANTICS: missing high word")?;

        let v = (u64::from(hi) << 32) | u64::from(lo);

        if v >= 1_u64 << 48 {
            return Err("SEMANTICS: no-wrap-ledger-eps".into());
        }

        out[i] = e(v);
    }

    Ok(out)
}

#[derive(Debug)]
pub struct SemanticRows {
    pub norm_equal: A,
    pub norm_stream: A,
    pub norm_batch: A,
    pub tv_reads: Vec<A>,
    pub carries: Vec<A>,
    pub ledger: Vec<A>,
    pub tt_reads: Vec<A>,
    pub selectors: Vec<A>,
}

impl SemanticRows {
    pub fn all(&self) -> Vec<&A> {
        let mut out = vec![&self.norm_equal, &self.norm_stream, &self.norm_batch];

        out.extend(&self.tv_reads);
        out.extend(&self.carries);
        out.extend(&self.ledger);
        out.extend(&self.tt_reads);
        out.extend(&self.selectors);

        out
    }
}

pub fn run(
    plan: &ModelPlan,
    policy: &[u8],
    scales: &LayerScales,
    tokens: &TokenState,
    state: &LookupState,
) -> Result<SemanticRows, String> {
    run_group(plan, policy, scales, tokens, state, 0)
}

/// Reconstruct semantic equations for either
/// feed-forward model group.
pub fn run_group(
    plan: &ModelPlan,
    policy: &[u8],
    scales: &LayerScales,
    tokens: &TokenState,
    state: &LookupState,
    model_group: usize,
) -> Result<SemanticRows, String> {
    if model_group >= scales.layers() / 4 {
        return Err("SEMANTICS: invalid model group".into());
    }

    let layer_base = 4 * model_group;

    let experts = plan.tensor("sel")?.tensor.width as usize;
    let token_ends = 10 + 2 * experts;
    if tokens.norm.product_weights.len() != 56
        || tokens.tv.ends.len() != 32
        || tokens.tt.ends.len() != token_ends
    {
        return Err("SEMANTICS: initial geometry".into());
    }

    let eps = read_eps(policy)?;

    let norm_equal = sub(slot(tokens.norm.left), &slot(tokens.norm.right));

    let norm_stream = norm_stream(plan, tokens)?;

    // Batch of the 56 row products:
    // tV.sCl - sum_j omV[j] P_j.
    let mut norm_batch = slot(tokens.tv.claim_slot);

    for (j, &w) in tokens.norm.product_weights.iter().enumerate() {
        norm_batch.add_scaled(&slot(tokens.norm.products_first + j as u32), E::ZERO - w);
    }

    let mut tv_reads = Vec::new();
    let mut carries = Vec::new();
    let mut ledger_rows = Vec::new();
    let mut tt_reads = Vec::new();

    for i in 0..8 {
        let r = NormRow::read(plan, "r_tV", i as u64)?;

        for (j, form) in [&r.a, &r.b, &r.rlo, &r.rhi].into_iter().enumerate() {
            tv_reads.push(bind(tokens.tv.end_first + (4 * i + j) as u32, form));
        }
    }

    // Upstream orders all carries before
    // all ledger lines.
    for i in 0..8 {
        let r = NormRow::read(plan, "P_V", i as u64)?;

        for s in 0..9 {
            carries.push(carry(
                &r,
                s,
                &slot(tokens.norm.convolution_first + (9 * i + s) as u32),
            )?);
        }

        let pr: Vec<A> = (0..7)
            .map(|j| slot(tokens.norm.products_first + (7 * i + j) as u32))
            .collect();

        let n = i % 2;

        let m = scales.kl(layer_base + i / 2, if n == 0 { 7 } else { 9 })?;

        ledger_rows.extend(ledger(&r, &pr, eps[n], m)?);
    }

    // Second token PSC: eight reciprocals.
    for i in 0..8 {
        let r = NormRow::read(plan, "rt", i as u64)?;

        tt_reads.push(bind(tokens.tt.end_first + i as u32, &r.reciprocal));
    }

    // Then two scores.
    for lm in 0..2 {
        tt_reads.push(bind(
            tokens.tt.end_first + 8 + lm as u32,
            &short(plan, "sc", "rt", lm, 0)?,
        ));
    }

    // Then eight selector entries.
    for lm in 0..2 {
        for j in 0..experts {
            tt_reads.push(bind(
                tokens.tt.end_first + 10 + (experts * lm + j) as u32,
                &short(plan, "sel", "rt", lm, j)?,
            ));
        }
    }

    let mut selectors = Vec::new();

    for lm in 0..2 {
        let mut a = constant(E::ZERO - E::ONE);

        for j in 0..experts {
            a.add_scaled(&short(plan, "sel", "zt", lm, j)?, E::ONE);
        }

        selectors.push(a);
    }

    let rows = SemanticRows {
        norm_equal,
        norm_stream,
        norm_batch,
        tv_reads,
        carries,
        ledger: ledger_rows,
        tt_reads,
        selectors,
    };

    if rows.tv_reads.len() != 32
        || rows.carries.len() != 72
        || rows.ledger.len() != 64
        || rows.tt_reads.len() != token_ends
        || rows.selectors.len() != 2
        || rows.all().len() != 173 + token_ends
    {
        return Err("SEMANTICS: equation inventory".into());
    }

    let mut array_terms = 0;
    let mut mask_terms = 0;

    for (i, row) in rows.all().into_iter().enumerate() {
        if row.entries.keys().any(|&j| j >= plan.total) {
            return Err("SEMANTICS: U3 address overflow".into());
        }

        if model_group == 0 && std::env::var_os("FP_MIG01_SEMANTICS_TRACE").is_some() {
            let emit = |kind: &str, j: u64, value: E| {
                let [a, b, c] = value.0.map(|x| x.value());
                println!("SEMANTICS_RUST {i} {kind} {j} {a} {b} {c}");
            };
            emit("constant", 0, row.hidden.constant);
            for (&j, &value) in &row.entries {
                emit("array", j, value);
            }
            for (&j, &value) in &row.hidden.slots {
                if value != E::ZERO {
                    emit("slot", j as u64, value);
                }
            }
        }

        let mask = row.materialize_masks(&state.slots)?;

        array_terms += row.entries.len();
        mask_terms += mask.coefficients.len();

        println!(
            "MODEL_SEMANTIC_ROW id={} array_terms={} mask_terms={} constant={:?}",
            i,
            row.entries.len(),
            mask.coefficients.len(),
            mask.constant
        );
    }

    println!("MODEL_NORM_BINDINGS equal=1 stream=1 batch=1 token_reads=32 carries=72 ledger=64");

    println!(
        "MODEL_TOKEN_BINDINGS reciprocals=8 scores=2 selectors={} one_hot=2",
        2 * experts
    );

    println!(
        "MODEL_SEMANTICS_OK equations={} array_terms={} mask_terms={} next_slot={} next_round={}",
        rows.all().len(),
        array_terms,
        mask_terms,
        state.next_slot,
        state.at + 1
    );

    println!(
        "FF_SEMANTICS model_group={} layer_base={} equations={} array_terms={} mask_terms={} next_slot={} next_round={}",
        model_group,
        layer_base,
        rows.all().len(),
        array_terms,
        mask_terms,
        state.next_slot,
        state.at + 1,
    );

    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symbolic_row() -> NormRow {
        let digits = (0..99)
            .map(|j| {
                let mut a = zero();
                a.add_entry(j, E::ONE);
                a
            })
            .collect();

        NormRow::from_digits(digits).unwrap()
    }

    #[test]
    fn exact_first_carry() {
        let r = symbolic_row();

        let a = carry(&r, 0, &slot(10)).unwrap();

        assert_eq!(a.hidden.slots[&10], E::ONE);

        assert_eq!(a.entries[&0], E::ZERO - E::ONE);

        assert_eq!(a.entries[&10], E::ZERO - e(256));

        assert_eq!(a.hidden.constant, pw(55));
    }

    #[test]
    fn exact_last_carry() {
        let r = symbolic_row();

        let a = carry(&r, 8, &slot(10)).unwrap();

        assert_eq!(a.entries[&9], E::ZERO - e(256));

        assert_eq!(a.entries[&8], E::ZERO - E::ONE);
    }

    #[test]
    fn exact_product_coefficients() {
        let r = symbolic_row();

        let p: Vec<_> = (0..7).map(slot).collect();

        let a = ledger(&r, &p, E::ONE, 43).unwrap();

        assert_eq!(a.len(), 8);

        assert_eq!(a[0].hidden.slots[&1], E::ONE);

        assert_eq!(a[1].hidden.slots[&0], E::ZERO - E::ONE);

        assert_eq!(a[2].hidden.slots[&2], E::ZERO - E::ONE);

        assert_eq!(a[4].hidden.slots[&4], E::ONE);

        assert_eq!(a[4].hidden.slots[&5], E::ONE);

        assert_eq!(a[5].hidden.slots[&6], E::ONE);

        assert_eq!(a[6].hidden.slots[&3], E::ZERO - e(2));
    }

    #[test]
    fn exact_ledger_zero_product() {
        let r = symbolic_row();

        let p: Vec<_> = (0..7).map(slot).collect();

        let a = ledger(&r, &p, E::ONE, 43).unwrap();

        assert!(a[5].entries.is_empty());
        assert_eq!(a[5].hidden.slots.len(), 1);
    }

    #[test]
    fn malformed_ledger_rejected() {
        let r = symbolic_row();

        assert!(ledger(&r, &[], E::ONE, 43).is_err());

        assert!(ledger(&r, &vec![zero(); 7], E::ONE, 48).is_err());

        assert!(carry(&r, 9, &zero()).is_err());
    }

    #[test]
    fn exact_epsilon_decoding() {
        let data = b"eps1_lo 1\n\
            eps1_hi 0\n\
            eps2_lo 2\n\
            eps2_hi 1\n";

        let p = read_eps(data).unwrap();

        assert_eq!(p[0], E::ONE);
        assert_eq!(p[1], e((1_u64 << 32) + 2));
    }

    #[test]
    fn invalid_epsilon_rejected() {
        assert!(read_eps(b"eps1_lo 1\n").is_err());

        let data = b"eps1_lo 1\n\
            eps1_hi 65536\n\
            eps2_lo 1\n\
            eps2_hi 0\n";

        assert!(read_eps(data).is_err());
    }
}
