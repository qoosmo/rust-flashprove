//! Final A0 affine and U3 settlement.
//!
//! Upstream:
//! verifier/src/vf_attention_check.h
//! lines 669-968.
//!
//! verifier/src/vf_subproof_engine.h
//! batchBy, settle.
//!
//! All hidden slots must be constrained.
//!
//! This constructs the affine/U3 components
//! of the outstanding REQ equation.
//! Physical array assembly and discharge
//! are separate mandatory stages.

use flashprove_field::Ext3 as E;

use flashprove_iop::hidden::{Affine, HiddenSlots, MaskEquation};

use crate::attention_endpoints::A0Endpoints;
use crate::model_segment_batch::Batch;

/// Attention has no outgoing unconstrained slot.
///
/// Check both the formal affine coefficients
/// and the materialized mask coefficients.
pub fn settle_all(affine: &Affine, slots: &HiddenSlots, used: u32) -> Result<MaskEquation, String> {
    if used == 0 {
        return Err("A0 BATCH: empty hidden inventory".into());
    }

    slots.require_initialized(used as usize)?;

    if affine.slots.keys().any(|&j| j >= used) {
        return Err("A0 BATCH: hidden index bounds".into());
    }

    let free: Vec<_> = (0..used)
        .filter(|j| affine.slots.get(j).copied().unwrap_or(E::ZERO) == E::ZERO)
        .collect();

    println!("A0_FREE_SLOTS count={} slots={free:?}", free.len(),);

    if !free.is_empty() {
        return Err(format!("A0 BATCH: unconstrained slots {free:?}"));
    }

    let masks = slots.materialize(affine)?;

    if masks.coefficients.len() != used as usize {
        return Err("A0 BATCH: materialized support".into());
    }

    for j in 0..used {
        if masks.coefficients.get(&j).copied().unwrap_or(E::ZERO) == E::ZERO {
            return Err(format!("A0 BATCH: zero mask coefficient {j}"));
        }
    }

    Ok(masks)
}

pub struct A0Batch {
    pub endpoints: A0Endpoints,
    pub batch: Batch,
    pub masks: MaskEquation,
    pub target: E,
}

pub fn run(
    endpoints: A0Endpoints,
) -> Result<(A0Batch, flashprove_iop::req_equation::ReqEquation), String> {
    let context = endpoints
        .u3
        .settlement
        .bound
        .digits
        .small
        .reads
        .maxima
        .values
        .scores
        .attention
        .lookup
        .context;

    let a = &endpoints.u3.settlement;

    let state = &a
        .bound
        .digits
        .small
        .reads
        .maxima
        .values
        .scores
        .attention
        .lookup
        .state;

    let total = endpoints.u3.tables.total;
    if endpoints.ordered.rows.len() != a.claims.ordinary || !endpoints.ordered.missing().is_empty()
    {
        return Err("A0 BATCH: invalid initial inventory".into());
    }

    let mut batch = Batch::attention_group(a.chi, context.model_group())?;

    // Claims 0..278:
    // Complete ordinary attention equations.
    for row in &endpoints.ordered.rows {
        let row = row.as_ref().ok_or("A0 BATCH: missing ordinary claim")?;

        batch.equation(row, E::ONE);
    }

    batch.boundary(a.claims.ordinary, &format!("{}-ordinary", context.name()))?;

    // Claims 278..344:
    // Range-check digit forest.
    for row in &state.equations[a.bound.digits.forest.first_equation..] {
        batch.affine(row);
    }

    batch.boundary(
        a.claims.section("digit-forest")?.end(),
        &format!("{}-digit-forest", context.name()),
    )?;

    // Claims 344..348:
    // ZZ and BZ binding affine parts.
    // Physical factors remain in bindings.
    for row in &a.bound.bindings {
        batch.affine(&row.affine);
    }

    batch.boundary(
        a.claims.section("digit-bindings")?.end(),
        &format!("{}-digit-bindings", context.name()),
    )?;

    // Claims 348..353:
    // Matrix-fold relations already carry
    // the internal leadF batching powers.
    for tie in &a.ties {
        batch.prebatched_constant(tie.constant);
    }

    batch.boundary(
        a.claims.section("matrix-ties")?.end(),
        &format!("{}-matrix-ties", context.name()),
    )?;

    // Claims 353..1191:
    // Functional reads already contain
    // their final leadF powers.
    for read in &a.reads.rows {
        batch.prebatched_read(read);
    }

    batch.boundary(
        a.claims.section("functional-reads")?.end(),
        &format!("{}-functional-reads", context.name()),
    )?;

    if batch.next != a.claims.total {
        return Err("A0 BATCH: claim count".into());
    }

    // Independently recompute the final
    // ordinary batching power.
    let expected_power = (0..a.claims.total).fold(E::ONE, |p, _| p * a.chi);

    if batch.power != expected_power {
        return Err("A0 BATCH: final power mismatch".into());
    }

    if batch.row.entries.keys().any(|&j| j >= total as u64) {
        return Err("A0 BATCH: U3 address bounds".into());
    }

    let masks = settle_all(&batch.row.hidden, &state.slots, state.next_slot)?;

    let target = E::ZERO - masks.constant;

    // These records are diagnostic only.
    // No verifier decision reads them.
    if std::env::var_os(format!("RUSTFLASH_{}_DUMP", context.name(),)).is_some() {
        println!("{}_DIFF chi {:?}", context.name(), a.chi,);

        println!(
            "{}_RAW_CONSTANT {:?}",
            context.name(),
            batch.row.hidden.constant,
        );

        println!(
            "{}_SETTLEMENT_SHIFT {:?}",
            context.name(),
            masks.constant - batch.row.hidden.constant,
        );

        for j in 0..state.next_slot {
            let coefficient = masks.coefficients.get(&j).copied().unwrap_or(E::ZERO);

            println!("{}_DIFF mask {} {:?}", context.name(), j, coefficient,);
        }

        // Export the entire logical U3 vector,
        // including any zero coefficients.
        for j in 0..total as u64 {
            let coefficient = batch.row.entries.get(&j).copied().unwrap_or(E::ZERO);

            println!("{}_DIFF u3 {} {:?}", context.name(), j, coefficient,);
        }

        println!("{}_DIFF constant {:?}", context.name(), masks.constant,);

        println!("{}_DIFF target {:?}", context.name(), target,);
    }

    println!(
        "{}_BATCH_INVENTORY claims={} slots={} masks={} u3_nonzero={} u3_domain={}",
        context.name(),
        batch.next,
        state.next_slot,
        masks.coefficients.len(),
        batch.row.entries.len(),
        total,
    );

    println!(
        "{}_BATCH_RAW_CONSTANT={:?}",
        context.name(),
        batch.row.hidden.constant,
    );

    println!(
        "{}_BATCH_SETTLED_CONSTANT={:?}",
        context.name(),
        masks.constant,
    );

    println!("{}_BATCH_TARGET={target:?}", context.name());

    println!("{}_BATCH_ORDER_NATIVE=PASS", context.name());
    println!("{}_ALL_SLOT_COVERAGE=PASS", context.name());
    println!("{}_AFFINE_U3_SETTLEMENT_NATIVE=PASS", context.name());

    println!("{}_CPP_DIFFERENTIAL=PENDING", context.name());
    let result = A0Batch {
        endpoints,
        batch,
        masks,
        target,
    };

    let eq = if context.request_group() == 1 {
        crate::model_physical_req::assemble_a0(&result)?
    } else {
        crate::model_physical_req::assemble_a1(&result)?
    };

    if context.request_group() == 1 {
        crate::model_physical_req::export_a0_physical(&eq, &result.endpoints.u3.settlement)?;
    } else {
        crate::model_physical_req::export_a1_physical(&eq, &result.endpoints.u3.settlement)?;
    }

    println!(
        "{}_PHYSICAL_REQ terms={} masks={} target={:?}",
        context.name(),
        eq.terms.len(),
        eq.on_masks.len(),
        eq.target,
    );

    println!("{}_PHYSICAL_REQ_ASSEMBLY=PASS", context.name());
    println!("{}_PHYSICAL_EXACT_DIFFERENTIAL=PENDING", context.name());
    println!("{}_REQ_DISCHARGE=PENDING", context.name());

    Ok((result, eq))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(x: u64) -> E {
        E::from_base(Fp::from_canonical(x).unwrap())
    }

    fn slots() -> HiddenSlots {
        let mut s = HiddenSlots::new(3);

        s.hide(0, e(5), e(3)).unwrap();
        s.hide(1, e(11), e(7)).unwrap();
        s.hide(2, e(17), e(2)).unwrap();

        s
    }

    #[test]
    fn exact_all_slot_settlement() {
        let s = slots();

        let mut a = Affine::constant(e(19));

        a.add_scaled(&Affine::slot(0), e(4));

        a.add_scaled(&Affine::slot(1), e(5));

        a.add_scaled(&Affine::slot(2), e(6));

        let m = settle_all(&a, &s, 3).unwrap();

        assert_eq!(m.constant, e(196),);

        assert_eq!(m.coefficients[&0], E::ZERO - e(12),);

        assert_eq!(m.coefficients[&1], E::ZERO - e(35),);

        assert_eq!(m.coefficients[&2], E::ZERO - e(12),);
    }

    #[test]
    fn missing_slot_rejected() {
        let s = slots();

        let mut a = Affine::slot(0);

        a.add_scaled(&Affine::slot(2), E::ONE);

        assert!(settle_all(&a, &s, 3).is_err());
    }

    #[test]
    fn cancelled_slot_rejected() {
        let s = slots();

        let mut a = Affine::slot(0);

        a.add_scaled(&Affine::slot(1), E::ONE);

        a.add_scaled(&Affine::slot(1), E::ZERO - E::ONE);

        a.add_scaled(&Affine::slot(2), E::ONE);

        assert!(settle_all(&a, &s, 3).is_err());
    }

    #[test]
    fn foreign_slot_rejected() {
        let s = slots();

        let mut a = Affine::slot(0);

        for j in 1..4 {
            a.add_scaled(&Affine::slot(j), E::ONE);
        }

        assert!(settle_all(&a, &s, 3).is_err());
    }

    #[test]
    fn uninitialized_slot_rejected() {
        let mut s = HiddenSlots::new(3);

        s.hide(0, e(3), e(5)).unwrap();

        let mut a = Affine::slot(0);

        a.add_scaled(&Affine::slot(1), E::ONE);

        a.add_scaled(&Affine::slot(2), E::ONE);

        assert!(settle_all(&a, &s, 3).is_err());
    }

    #[test]
    fn prebatched_suffix_not_scaled_twice() {
        let mut b = Batch::attention(e(7)).unwrap();

        b.affine(&Affine::constant(e(3)));

        b.prebatched_constant(e(11));

        assert_eq!(b.row.hidden.constant, e(14),);

        assert_eq!(b.next, 2);
        assert_eq!(b.power, e(49));
    }

    #[test]
    fn zero_batch_challenge_rejected() {
        assert!(Batch::attention(E::ZERO).is_err());
    }
}
