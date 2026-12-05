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
        let mut batch = Self::new(chi)?;

        batch.diagnostic_prefix = "A0";

        Ok(batch)
    }

    fn advance(&mut self) {
        let enabled = match self.diagnostic_prefix {
            "A0" => std::env::var_os("RUSTFLASH_A0_DUMP").is_some(),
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
    let s = p.state;
    let f = p.digit_forest;
    let sm = p.smallness;
    let sem = p.semantics;
    let one = E::ONE;

    if s.at != 1653
        || s.next_slot != 3204
        || p.outgoing_slot != 2005
        || s.equations.len() != 144
        || f.first_equation != 77
        || sm.plan.total != 1549
        || p.reads.rows.len() != 1187
    {
        return Err(format!(
            "SEGMENT_BATCH: initial inventory equations={} digit_start={} slots={} round={}",
            s.equations.len(),
            f.first_equation,
            s.next_slot,
            s.at + 1
        ));
    }

    let mut b = Batch::new(sm.chi)?;

    for row in &s.equations[..75] {
        b.affine(row);
    }

    b.boundary(75, "main-forest")?;

    b.affine(&s.equations[75]);

    b.equation(&sem.norm_equal, one);
    b.equation(&sem.norm_stream, one);
    b.equation(&sem.norm_batch, one);

    b.affine(&s.equations[76]);

    b.boundary(80, "norm-psc")?;

    for row in &sem.tv_reads {
        b.equation(row, one);
    }

    b.boundary(112, "norm-reads")?;

    for row in &sem.carries {
        b.equation(row, one);
    }

    b.boundary(184, "carries")?;

    for row in &sem.ledger {
        b.equation(row, one);
    }

    b.boundary(248, "ledger")?;

    for row in &sem.tt_reads {
        b.equation(row, one);
    }

    b.boundary(266, "second-token-reads")?;

    for row in p.gated {
        b.equation(row, one);
    }

    for row in &sem.selectors {
        b.equation(row, one);
    }

    for row in p.planes {
        b.equation(row, one);
    }

    b.equation(p.embedding, one);

    b.boundary(278, "ordinary-prefix")?;

    for row in &s.equations[f.first_equation..] {
        b.affine(row);
    }

    b.boundary(345, "digit-forest")?;

    // Keep array terms in SmallnessClaims.
    // Their ordinary claim indices start here.
    for row in &sm.bindings {
        b.affine(&row.affine);
    }

    b.boundary(349, "digit-bindings")?;

    // Already batched with the final leadF
    // exponent. Never multiply by power again.
    for row in &sm.ties {
        b.prebatched_constant(row.constant);
    }

    b.boundary(358, "matrix-ties")?;

    for row in &p.reads.rows {
        b.prebatched_read(row);
    }

    b.boundary(1545, "functional-reads")?;

    b.equation(p.stack, one);

    // Existing endpoint objects are Alin-slot
    // and Blin-slot. Upstream uses the opposite.
    b.equation(p.endpoint_a, E::ZERO - one);
    b.equation(p.endpoint_b, E::ZERO - one);

    b.affine(p.merge);

    b.boundary(1549, "weight-merge")?;

    if b.row.entries.keys().any(|&j| j >= 167328) {
        return Err("SEGMENT_BATCH: U3 address bounds".into());
    }

    let masks = check_free_slot(&b.row.hidden, &s.slots, s.next_slot, p.outgoing_slot)?;

    println!(
        "MODEL_SEGMENT_AFFINE_BATCH_OK claims={} hidden_slots={} mask_coefficients={} u3_coefficients={}",
        b.next,
        s.next_slot,
        masks.coefficients.len(),
        b.row.entries.len(),
    );

    // Test-only differential export.
    // No verification decision reads these records.
    if std::env::var_os("RUSTFLASH_G0_DUMP").is_some() {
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
