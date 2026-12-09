//! Ordered G0 claim assembly.
//!
//! Upstream:
//! vf_layers_check.inc: claim order
//! vf_subproof_engine.h: batchBy, kap, settle
//! vf_smallness_test_members.inc: leadF
//!
//! This layer reconstructs the affine and U3
//! components. Physical array placement remains
//! external. It does not accept a proof.

use flashprove_field::Ext3 as E;
use flashprove_iop::hidden::{Affine, HiddenSlots, MaskEquation};
use flashprove_iop::lookup_u3::U3Equation;

use crate::lookup_levels::LookupState;
use crate::model_semantics::SemanticRows;
use crate::model_smallness_claims::SmallnessClaims;
use crate::model_smallness_forest::DigitForest;
use flashprove_iop::smallness_reads::Reads;

#[derive(Debug)]
pub struct Batch {
    pub row: U3Equation,
    pub next: usize,
    pub power: E,
    pub chi: E,
    diagnostic_prefix: &'static str,
}

impl Batch {
    pub fn new(chi: E) -> Result<Self, String> {
        if chi == E::ZERO {
            return Err("SEGMENT_BATCH: zero challenge".into());
        }

        Ok(Self {
            row: U3Equation::new(Affine::default()),
            next: 0,
            power: E::ONE,
            chi,
            diagnostic_prefix: "G0",
        })
    }

    pub fn attention(chi: E) -> Result<Self, String> {
        Self::attention_group(chi, 0)
    }

    /// Select the diagnostic namespace independently
    /// of the arithmetic batching state.
    pub fn attention_group(chi: E, model_group: usize) -> Result<Self, String> {
        let mut batch = Self::new(chi)?;

        batch.diagnostic_prefix = match model_group {
            0 => "A0",
            1 => "A1",
            _ => return Err("SEGMENT_BATCH: invalid attention group".into()),
        };

        Ok(batch)
    }

    pub fn feed_forward(chi: E, model_group: usize) -> Result<Self, String> {
        let mut batch = Self::new(chi)?;

        batch.diagnostic_prefix = match model_group {
            0 => "G0",
            1 => "G1",
            _ => return Err("SEGMENT_BATCH: invalid model group".into()),
        };

        Ok(batch)
    }

    pub fn head(chi: E) -> Result<Self, String> {
        let mut b = Self::new(chi)?;
        b.diagnostic_prefix = "H";
        Ok(b)
    }

    fn advance(&mut self) {
        let enabled = match self.diagnostic_prefix {
            "A0" => std::env::var_os("RUSTFLASH_A0_DUMP").is_some(),
            "H" => std::env::var_os("RUSTFLASH_H_DUMP").is_some(),
            "A1" => std::env::var_os("RUSTFLASH_A1_DUMP").is_some(),
            "G1" => std::env::var_os("RUSTFLASH_G1_DUMP").is_some(),
            _ => std::env::var_os("RUSTFLASH_G0_DUMP").is_some(),
        };

        if enabled {
            println!(
                "{}_CONST_PREFIX {} {:?}",
                self.diagnostic_prefix, self.next, self.row.hidden.constant
            );
        }
        self.next += 1;
        self.power *= self.chi;
    }

    pub fn affine(&mut self, a: &Affine) {
        self.row.hidden.add_scaled(a, self.power);

        self.advance();
    }

    pub fn equation(&mut self, a: &U3Equation, sign: E) {
        self.row.add_scaled(a, self.power * sign);

        self.advance();
    }

    /// The caller has already applied leadF
    /// and the ordinary claim power.
    pub fn prebatched_constant(&mut self, c: E) {
        self.row.hidden.constant += c;

        self.advance();
    }

    pub fn prebatched_read(&mut self, read: &flashprove_iop::smallness_reads::Read) {
        self.row.hidden.constant += read.constant;

        for (&j, &w) in read.u3_indices.iter().zip(&read.u3_weights) {
            self.row.add_entry(j as u64, w);
        }

        self.advance();
    }

    pub fn boundary(&self, expected: usize, name: &str) -> Result<(), String> {
        if self.next != expected {
            return Err(format!(
                "SEGMENT_BATCH: {name} expected={expected} actual={}",
                self.next
            ));
        }

        println!(
            "MODEL_BATCH_BOUNDARY name={} next_claim={}",
            name, self.next
        );

        Ok(())
    }
}

pub struct Inputs<'a> {
    pub state: &'a LookupState,
    pub semantics: &'a SemanticRows,
    pub gated: &'a [U3Equation; 6],
    pub planes: [&'a U3Equation; 3],
    pub embedding: &'a U3Equation,
    pub digit_forest: &'a DigitForest,
    pub smallness: &'a SmallnessClaims,
    pub reads: &'a Reads,
    pub stack: &'a U3Equation,
    pub endpoint_a: &'a U3Equation,
    pub endpoint_b: &'a U3Equation,
    pub merge: &'a Affine,
    pub outgoing_slot: u32,
}

pub struct GroupInputs<'a> {
    pub state: &'a LookupState,
    pub semantics: &'a SemanticRows,
    pub gated: &'a [U3Equation; 6],
    pub planes: [&'a U3Equation; 3],
    pub embedding: Option<&'a U3Equation>,
    pub digit_forest: &'a DigitForest,
    pub smallness: &'a SmallnessClaims,
    pub reads: &'a Reads,
    pub stack: &'a U3Equation,
    pub endpoint_a: &'a U3Equation,
    pub endpoint_b: &'a U3Equation,
    pub merge: &'a Affine,
    pub outgoing_slot: u32,
    pub model_group: usize,
}

pub fn check_free_slot(
    a: &Affine,
    slots: &HiddenSlots,
    used: u32,
    outgoing: u32,
) -> Result<MaskEquation, String> {
    if outgoing >= used {
        return Err("SEGMENT_BATCH: outgoing slot bounds".into());
    }

    slots.require_initialized(used as usize)?;

    if a.slots.keys().any(|&j| j >= used) {
        return Err("SEGMENT_BATCH: affine slot bounds".into());
    }

    let free: Vec<u32> = (0..used)
        .filter(|j| a.slots.get(j).copied().unwrap_or(E::ZERO) == E::ZERO)
        .collect();

    println!("MODEL_BATCH_FREE_SLOTS count={} slots={free:?}", free.len());

    if free != [outgoing] {
        return Err(format!(
            "SEGMENT_BATCH: free-slot mismatch expected={outgoing} actual={free:?}"
        ));
    }

    let masks = slots.materialize(a)?;

    if masks.coefficients.len() != used as usize - 1 || masks.coefficients.contains_key(&outgoing) {
        return Err("SEGMENT_BATCH: materialized mask support".into());
    }

    Ok(masks)
}

pub fn run(p: Inputs<'_>) -> Result<Batch, String> {
    run_group(GroupInputs {
        state: p.state,
        semantics: p.semantics,
        gated: p.gated,
        planes: p.planes,
        embedding: Some(p.embedding),
        digit_forest: p.digit_forest,
        smallness: p.smallness,
        reads: p.reads,
        stack: p.stack,
        endpoint_a: p.endpoint_a,
        endpoint_b: p.endpoint_b,
        merge: p.merge,
        outgoing_slot: p.outgoing_slot,
        model_group: 0,
    })
}

/// Ordered settlement shared by G0 and G1.
///
/// The optional embedding relation is a genuine
/// protocol branch, not a zero-valued placeholder.
pub fn run_group(p: GroupInputs<'_>) -> Result<Batch, String> {
    if p.model_group >= 2 {
        return Err("SEGMENT_BATCH: invalid model group".into());
    }

    let g = p.model_group;
    let has_embedding = g == 0;

    if p.embedding.is_some() != has_embedding {
        return Err("SEGMENT_BATCH: embedding branch mismatch".into());
    }

    let s = p.state;
    let f = p.digit_forest;
    let sm = p.smallness;
    let sem = p.semantics;
    let one = E::ONE;
    let expected_slots = f.first_slot.checked_add(f.geometry.slots() as u32)
        .ok_or("SEGMENT_BATCH: slot overflow")?;
    let expected_total = sm.plan.total;
    let expected_reads = sm.plan.reads;
    let expected_u3 = p.reads.covered_entries as u64;
    let main = f.first_equation.checked_sub(2).ok_or("SEGMENT_BATCH: norm inventory")?;
    let ordinary = main + 5 + sem.tv_reads.len() + sem.carries.len()
        + sem.ledger.len() + sem.tt_reads.len() + p.gated.len()
        + sem.selectors.len() + p.planes.len() + usize::from(has_embedding) + 4;
    if s.next_slot != expected_slots
        || p.outgoing_slot.checked_add(1) != Some(f.first_slot)
        || s.equations.len() != f.first_equation + f.geometry.equations()
        || sm.plan.ordinary != ordinary
        || sm.plan.forest != f.geometry.equations()
        || sm.plan.bindings != 4 || sm.plan.ties != 9
        || sm.bindings.len() != 4 || sm.ties.len() != 9
        || p.reads.rows.len() != expected_reads
        || expected_total != ordinary + sm.plan.forest + sm.plan.bindings + sm.plan.ties + expected_reads
    {
        return Err(format!(
            "SEGMENT_BATCH: initial inventory equations={} digit_start={} slots={} round={} ordinary={} planned={}",
            s.equations.len(), f.first_equation, s.next_slot, s.at + 1, ordinary, sm.plan.ordinary
        ));
    }

    let mut b = Batch::feed_forward(sm.chi, g)?;

    for row in &s.equations[..main] {
        b.affine(row);
    }

    b.boundary(main, "main-forest")?;

    b.affine(&s.equations[main]);

    b.equation(&sem.norm_equal, one);
    b.equation(&sem.norm_stream, one);
    b.equation(&sem.norm_batch, one);

    b.affine(&s.equations[main+1]);

    b.boundary(main+5, "norm-psc")?;

    for row in &sem.tv_reads {
        b.equation(row, one);
    }

    b.boundary(main+5+sem.tv_reads.len(), "norm-reads")?;

    for row in &sem.carries {
        b.equation(row, one);
    }

    b.boundary(main+5+sem.tv_reads.len()+sem.carries.len(), "carries")?;

    for row in &sem.ledger {
        b.equation(row, one);
    }

    b.boundary(main+5+sem.tv_reads.len()+sem.carries.len()+sem.ledger.len(), "ledger")?;

    for row in &sem.tt_reads {
        b.equation(row, one);
    }

    b.boundary(main+5+sem.tv_reads.len()+sem.carries.len()+sem.ledger.len()+sem.tt_reads.len(), "second-token-reads")?;

    for row in p.gated {
        b.equation(row, one);
    }

    for row in &sem.selectors {
        b.equation(row, one);
    }

    for row in p.planes {
        b.equation(row, one);
    }

    if let Some(embedding) = p.embedding {
        b.equation(embedding, one);
    }

    b.boundary(ordinary - 4, "ordinary-prefix")?;

    for row in &s.equations[f.first_equation..] {
        b.affine(row);
    }

    b.boundary(ordinary - 4 + sm.plan.forest, "digit-forest")?;

    // Keep array terms in SmallnessClaims.
    // Their ordinary claim indices start here.
    for row in &sm.bindings {
        b.affine(&row.affine);
    }

    b.boundary(ordinary - 4 + sm.plan.forest + sm.plan.bindings, "digit-bindings")?;

    // Already batched with the final leadF
    // exponent. Never multiply by power again.
    for row in &sm.ties {
        b.prebatched_constant(row.constant);
    }

    b.boundary(ordinary - 4 + sm.plan.forest + sm.plan.bindings + sm.plan.ties, "matrix-ties")?;

    for row in &p.reads.rows {
        b.prebatched_read(row);
    }

    b.boundary(expected_total - 4, "functional-reads")?;

    b.equation(p.stack, one);

    // Existing endpoint objects are Alin-slot
    // and Blin-slot. Upstream uses the opposite.
    b.equation(p.endpoint_a, E::ZERO - one);
    b.equation(p.endpoint_b, E::ZERO - one);

    b.affine(p.merge);

    b.boundary(expected_total, "weight-merge")?;

    if b.row.entries.keys().any(|&j| j >= expected_u3) {
        return Err("SEGMENT_BATCH: U3 address bounds".into());
    }

    let masks = check_free_slot(&b.row.hidden, &s.slots, s.next_slot, p.outgoing_slot)?;

    if g == 1
        && (b.row.entries.len() as u64 != expected_u3
            || b.row.entries.values().any(|&v| v == E::ZERO))
    {
        return Err("SEGMENT_BATCH: incomplete G1 U3 support".into());
    }

    println!(
        "FF_ORDERED_SETTLEMENT model_group={} claims={} slots={} masks={} free={} u3={} next_round={}",
        g,
        b.next,
        s.next_slot,
        masks.coefficients.len(),
        p.outgoing_slot,
        b.row.entries.len(),
        s.at + 1,
    );

    println!(
        "MODEL_SEGMENT_AFFINE_BATCH_OK claims={} hidden_slots={} mask_coefficients={} u3_coefficients={}",
        b.next,
        s.next_slot,
        masks.coefficients.len(),
        b.row.entries.len(),
    );

    // Test-only differential export.
    // No verification decision reads these records.
    if g == 0 && std::env::var_os("RUSTFLASH_G0_DUMP").is_some() {
        println!("G0_DIFF chi {:?}", sm.chi);
        println!("G0_RAW_CONSTANT {:?}", b.row.hidden.constant);
        println!(
            "G0_SETTLEMENT_SHIFT {:?}",
            masks.constant - b.row.hidden.constant
        );

        for j in 0..s.next_slot {
            let coefficient = masks.coefficients.get(&j).copied().unwrap_or(E::ZERO);

            println!("G0_DIFF mask {} {:?}", j, coefficient);
        }

        println!("G0_DIFF constant {:?}", masks.constant);
        println!("G0_DIFF target {:?}", E::ZERO - masks.constant);
    }

    if g == 1 && std::env::var_os("RUSTFLASH_G1_DUMP").is_some() {
        println!("G1_DIFF chi {:?}", sm.chi);

        println!("G1_RAW_CONSTANT {:?}", b.row.hidden.constant);

        println!(
            "G1_SETTLEMENT_SHIFT {:?}",
            masks.constant - b.row.hidden.constant
        );

        for j in 0..s.next_slot {
            let coefficient = masks.coefficients.get(&j).copied().unwrap_or(E::ZERO);

            println!("G1_DIFF mask {} {:?}", j, coefficient,);
        }

        for j in 0..expected_u3 {
            let coefficient = b.row.entries.get(&j).copied().unwrap_or(E::ZERO);

            println!("G1_DIFF u3 {} {:?}", j, coefficient,);
        }

        println!("G1_DIFF constant {:?}", masks.constant);

        println!("G1_DIFF target {:?}", E::ZERO - masks.constant);
    }

    println!("MODEL_SEGMENT_SETTLED_CONSTANT={:?}", masks.constant);

    println!(
        "MODEL_SEGMENT_REQ_TARGET_CANDIDATE={:?}",
        E::ZERO - masks.constant
    );

    println!("MODEL_SEGMENT_SCOPE=AFFINE_AND_U3_BATCHED_PHYSICAL_ARRAYS_PENDING");

    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(n: u64) -> E {
        E::from_base(Fp::from_canonical(n).unwrap())
    }

    #[test]
    fn exact_ordered_batch() {
        let mut b = Batch::new(e(7)).unwrap();

        b.affine(&Affine::slot(0));
        b.affine(&Affine::slot(1));
        b.affine(&Affine::slot(0));

        assert_eq!(b.row.hidden.slots[&0], e(50));

        assert_eq!(b.row.hidden.slots[&1], e(7));

        assert_eq!(b.next, 3);
        assert_eq!(b.power, e(343));
    }

    #[test]
    fn no_double_batching() {
        let mut b = Batch::new(e(7)).unwrap();

        b.affine(&Affine::constant(e(2)));
        b.prebatched_constant(e(11));

        assert_eq!(b.row.hidden.constant, e(13));

        assert_eq!(b.next, 2);
        assert_eq!(b.power, e(49));
    }

    #[test]
    fn signed_array_equation() {
        let mut b = Batch::new(e(7)).unwrap();

        let mut a = U3Equation::new(Affine::slot(0));

        a.add_entry(4, e(5));

        b.affine(&Affine::default());
        b.equation(&a, E::ZERO - E::ONE);

        assert_eq!(b.row.hidden.slots[&0], E::ZERO - e(7));

        assert_eq!(b.row.entries[&4], E::ZERO - e(35));
    }

    #[test]
    fn exact_free_slot_and_settlement() {
        let mut slots = HiddenSlots::new(3);

        slots.hide(0, e(5), e(3)).unwrap();
        slots.hide(1, e(11), e(7)).unwrap();
        slots.hide(2, e(17), e(2)).unwrap();

        let mut a = Affine::constant(e(19));

        a.add_scaled(&Affine::slot(0), e(4));
        a.add_scaled(&Affine::slot(2), e(6));

        let m = check_free_slot(&a, &slots, 3, 1).unwrap();

        assert_eq!(m.constant, e(141));

        assert_eq!(m.coefficients[&0], E::ZERO - e(12));

        assert_eq!(m.coefficients[&2], E::ZERO - e(12));
    }

    #[test]
    fn missing_hidden_constraint_rejected() {
        let mut slots = HiddenSlots::new(3);

        for j in 0..3 {
            slots.hide(j, e(5), e(3)).unwrap();
        }

        let a = Affine::slot(0);

        assert!(check_free_slot(&a, &slots, 3, 1).is_err());
    }

    #[test]
    fn constrained_outgoing_slot_rejected() {
        let mut slots = HiddenSlots::new(2);

        for j in 0..2 {
            slots.hide(j, e(5), e(3)).unwrap();
        }

        let mut a = Affine::slot(0);

        a.add_scaled(&Affine::slot(1), E::ONE);

        assert!(check_free_slot(&a, &slots, 2, 1).is_err());
    }

    #[test]
    fn zero_batching_challenge_rejected() {
        assert!(Batch::new(E::ZERO).is_err());
    }
}

#[cfg(test)]
mod attention_namespace_tests {
    use super::*;

    #[test]
    fn attention_diagnostic_namespace() {
        let a0 = Batch::attention_group(E::ONE, 0).unwrap();
        let a1 = Batch::attention_group(E::ONE, 1).unwrap();

        assert_eq!(a0.diagnostic_prefix, "A0");
        assert_eq!(a1.diagnostic_prefix, "A1");

        assert_eq!(Batch::attention(E::ONE).unwrap().diagnostic_prefix, "A0",);
    }

    #[test]
    fn attention_namespace_rejects_invalid_group() {
        for group in [2, 3, usize::MAX] {
            assert!(Batch::attention_group(E::ONE, group).is_err());
        }
    }

    #[test]
    fn attention_namespace_preserves_arithmetic() {
        let mut a0 = Batch::attention_group(E::ONE, 0).unwrap();

        let mut a1 = Batch::attention_group(E::ONE, 1).unwrap();

        let relation = Affine::constant(E::ONE);

        for _ in 0..1191 {
            a0.affine(&relation);
            a1.affine(&relation);
        }

        assert_eq!(a0.next, a1.next);
        assert_eq!(a0.power, a1.power);
        assert_eq!(a0.row.hidden.constant, a1.row.hidden.constant,);
        assert_eq!(a0.row.hidden.slots, a1.row.hidden.slots,);
    }
}
