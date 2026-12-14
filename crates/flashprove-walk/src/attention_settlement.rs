//! Attention claim ordering and smallness suffix.
//!
//! Upstream revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! verifier/src/vf_attention_check.h:
//! claims 1-10, lines 727-951.
//!
//! verifier/src/vf_smallness_test_members.inc:
//! objectsF(), powersF(), leadF().
//!
//! Ordinary attention U3 bindings and
//! physical oracle placement remain pending.

use flashprove_field::{Ext3 as E, Fp};

use flashprove_iop::smallness_reads::{self, Reads};
use flashprove_iop::smallness_ties::MatrixTie;

use crate::attention_smallness::A0DigitBindings;
use crate::lookup_levels::draw_point;
use crate::ChainWalk;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub name: &'static str,
    pub first: usize,
    pub count: usize,
}

impl Section {
    pub fn end(&self) -> usize {
        self.first + self.count
    }
}

#[derive(Debug)]
pub struct ClaimPlan {
    pub sections: Vec<Section>,
    pub ordinary: usize,
    pub total: usize,
}

impl ClaimPlan {
    pub fn new(
        layers: usize,
        ha: usize,
        lt: usize,
        main_forest: usize,
        digit_forest: usize,
        matrices: usize,
        reads: usize,
    ) -> Result<Self, String> {
        let supported = match (layers, ha, lt) {
            (4, 2, 6) => (main_forest, digit_forest, reads) == (72, 66, 838),
            (4, 5, 10) => main_forest > 0 && digit_forest > 0 && reads > 0,
            _ => false,
        };
        if !supported || matrices != 5 {
            return Err("A0 SETTLEMENT: unsupported geometry".into());
        }

        let np = layers * ha;

        let mut sections = Vec::new();

        let mut at = 0_usize;

        let mut add = |name, count| {
            sections.push(Section {
                name,
                first: at,
                count,
            });

            at += count;
            at - count
        };

        // Claims 1 and 2.
        add("main-forest", main_forest);

        // Claim 3: RM and RD, three planes each.
        add("KR-planes", 2 * 3);

        // Claim 4: FM and FD.
        // Five planes, one maximum binding,
        // one SC3 row, two endpoints per pair.
        add("KFD-FM", 5 + 1 + 1 + 2 * np);
        add("KFD-FD", 5 + 1 + 1 + 2 * np);

        // Claim 5:
        // ZC RH RHP, lt index bits,
        // RH2 RHP2, SC3-E, two endpoints
        // per pair.
        add("division-output", 3 + lt + 2 + 1 + 2 * np);

        // A-J.
        add("main-key-join", 1);

        // Claim 6.
        add("value-balance", 1);
        add("value-VPM", 1 + 2 * np);
        add("value-VPD", 1 + 2 * np);

        // Claim 7.
        add("maximum-values", np);
        add("maximum-SC3", 1 + np);
        add("selected-key-SCD", 1 + layers + np * lt);

        // Claim 8.
        add("index-Booleanity", 1 + 2 * np);

        // Claim 9.
        add("main-multiplicities", 3);

        // Claim 10.
        let ordinary = add("digit-forest", digit_forest);
        add("digit-bindings", 4);
        add("matrix-ties", matrices);
        add("functional-reads", reads);

        let plan = Self {
            sections,
            ordinary,
            total: at,
        };

        plan.validate()?;

        Ok(plan)
    }

    pub fn section(&self, name: &str) -> Result<&Section, String> {
        self.sections
            .iter()
            .find(|s| s.name == name)
            .ok_or_else(|| format!("A0 SETTLEMENT: missing section {name}"))
    }

    pub fn validate(&self) -> Result<(), String> {
        let mut at = 0;

        for (i, section) in self.sections.iter().enumerate() {
            if section.first != at
                || section.count == 0
                || self.sections[..i].iter().any(|s| s.name == section.name)
            {
                return Err("A0 SETTLEMENT: invalid claim order".into());
            }

            at = section.end();
        }

        if at != self.total {
            return Err("A0 SETTLEMENT: incomplete claim coverage".into());
        }

        Ok(())
    }
}

pub struct A0Settlement {
    pub bound: A0DigitBindings,
    pub chi: E,
    pub claims: ClaimPlan,
    pub ties: Vec<MatrixTie>,
    pub reads: Reads,
}

pub fn run(chain: &ChainWalk, mut bound: A0DigitBindings) -> Result<A0Settlement, String> {
    let a = &bound.digits.small;
    let context = a.reads.maxima.values.scores.attention.lookup.context;

    let state = &a.reads.maxima.values.scores.attention.lookup.state;

    let g = &a
        .reads
        .maxima
        .values
        .scores
        .attention
        .lookup
        .public
        .geometry;

    let forest = &bound.digits.forest;
    if state.next_slot as usize != forest.first_slot as usize + forest.geometry.slots()
        || state.equations.len() != forest.first_equation + forest.geometry.equations()
        || bound.bindings.len() != 4
    {
        return Err("A0 SETTLEMENT: invalid initial state".into());
    }

    let claims = ClaimPlan::new(
        g.shifts.len(),
        g.query_heads() as usize,
        g.lt as usize,
        bound.digits.forest.first_equation,
        bound.digits.forest.geometry.equations(),
        a.smallness.plan.matrices.len(),
        a.allocation.reads,
    )?;

    for s in &claims.sections {
        println!(
            "{}_CLAIM_SECTION name={} first={} count={} end={}",
            context.name(),
            s.name,
            s.first,
            s.count,
            s.end(),
        );
    }

    let chi = draw_point(chain, state.at, "BAT-sigma", 1)?[0];

    if chi == E::ZERO {
        return Err("A0 SETTLEMENT: zero challenge".into());
    }

    let next = chain
        .rounds
        .get(state.at + 1)
        .ok_or("A0 SETTLEMENT: missing BAT")?;

    if next.name != "BAT" || next.message_bytes != 0 || next.round != (state.at + 2) as u64 {
        return Err("A0 SETTLEMENT: BAT boundary".into());
    }

    let plan = &a.smallness.plan;

    let trits = &a.smallness.trits;

    let radix = E::from_base(Fp::from_canonical(1_u64 << 20).unwrap());

    let mut ties = Vec::new();

    let mut digit_cells = 0;
    let mut symbol_columns = 0;
    let mut packed_rows = 0;

    // MatrixTie already includes leadF.
    // Do not batch the result a second time.
    if a.smallness.names.len() != plan.matrices.len() {
        return Err("attention settlement: matrix/name inventory".into());
    }

    for (mu, name) in a.smallness.names.iter().enumerate() {
        let tie = MatrixTie::build(plan, mu, trits, chi, radix, claims.total)?;

        digit_cells += tie.low_weights.len();
        symbol_columns += tie.symbol_columns.len();
        packed_rows += tie.symbol_rows.len();

        println!("{}_MATRIX_TIE index={} name={} exponent={} zz_first={} digit_columns={} packed_rows={} symbol_columns={} constant={:?}", context.name(),
            mu,
            name,
            tie.first_exponent,
            tie.zz_first,
            tie.low_weights.len(),
            tie.symbol_rows.len(),
            tie.symbol_columns.len(),
            tie.constant,
        );

        ties.push(tie);
    }

    let expected_packed: usize = plan.matrices.iter().map(|m| m.rows.div_ceil(3)).sum();

    if ties.len() != 5
        || digit_cells != plan.matrix_rows
        || symbol_columns != plan.matrix_columns
        || packed_rows != expected_packed
    {
        return Err("A0 SETTLEMENT: matrix tie inventory".into());
    }

    // Existing generic functional-read kernel.
    let reads = smallness_reads::build(
        plan,
        &a.allocation.functions,
        trits,
        chi,
        claims.total,
        a.allocation.total,
    )?;

    if reads.rows.len() != claims.section("functional-reads")?.count
        || reads.covered_entries != a.allocation.total
        || reads.combination_weights.len() != plan.tau
    {
        return Err("A0 SETTLEMENT: read inventory".into());
    }

    let base = claims.total + plan.equation_first[plan.matrices.len()];

    for (q, r) in reads.rows.iter().enumerate() {
        if r.exponent != base + q * plan.step
            || r.u3_indices.len() != r.u3_weights.len()
            || r.u3_indices.iter().any(|&j| j >= a.allocation.total)
        {
            return Err("A0 SETTLEMENT: functional read order".into());
        }
    }

    if reads.next_exponent != base + reads.rows.len() * plan.step {
        return Err("A0 SETTLEMENT: final exponent".into());
    }

    println!(
        "{}_CLAIM_PLAN ordinary={} total={} sections={}",
        context.name(),
        claims.ordinary,
        claims.total,
        claims.sections.len(),
    );

    println!(
        "{}_SMALLNESS_TIES matrices={} digit_cells={} packed_rows={} symbol_columns={}",
        context.name(),
        ties.len(),
        digit_cells,
        packed_rows,
        symbol_columns,
    );

    println!(
        "{}_FUNCTIONAL_READS reads={} entries={} first_exponent={} next_exponent={}",
        context.name(),
        reads.rows.len(),
        reads.covered_entries,
        base,
        reads.next_exponent,
    );

    if context.name() == "A1" && std::env::var_os("FP_MIG01_DIGIT_BINDINGS_TRACE").is_some() {
        let qa = plan.matrices.last().ok_or("A1 SETTLEMENT: missing qa")?;
        println!(
            "A1_BINDING_PLAN {} {} {} {}",
            qa.columns,
            plan.matrices.len(),
            reads.rows.len(),
            claims.total,
        );
    }

    println!("{}_SETTLEMENT_CHI={chi:?}", context.name());

    let state = &mut bound
        .digits
        .small
        .reads
        .maxima
        .values
        .scores
        .attention
        .lookup
        .state;

    state.at += 1;

    println!(
        "{}_SETTLEMENT_HANDOFF claims={} slots={} next_round={}",
        context.name(),
        claims.total,
        state.next_slot,
        state.at + 1,
    );

    println!("{}_CLAIM_PLAN_NATIVE=PASS", context.name());
    println!("{}_SMALLNESS_TIES_NATIVE=PASS", context.name());
    println!("{}_FUNCTIONAL_READS_NATIVE=PASS", context.name());

    println!("{}_ORDINARY_U3_BINDINGS=PENDING", context.name());
    println!("{}_FINAL_AFFINE_BATCH=PENDING", context.name());
    println!("{}_REQ_EQUATION=PENDING", context.name());

    Ok(A0Settlement {
        bound,
        chi,
        claims,
        ties,
        reads,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> ClaimPlan {
        ClaimPlan::new(4, 2, 6, 72, 66, 5, 838).unwrap()
    }

    #[test]
    fn exact_attention_claim_boundaries() {
        let p = plan();

        assert_eq!(p.ordinary, 278);
        assert_eq!(p.total, 1191);

        let expected = [
            ("main-forest", 0, 72),
            ("KR-planes", 72, 78),
            ("KFD-FM", 78, 101),
            ("KFD-FD", 101, 124),
            ("division-output", 124, 152),
            ("main-key-join", 152, 153),
            ("value-balance", 153, 154),
            ("value-VPM", 154, 171),
            ("value-VPD", 171, 188),
            ("maximum-values", 188, 196),
            ("maximum-SC3", 196, 205),
            ("selected-key-SCD", 205, 258),
            ("index-Booleanity", 258, 275),
            ("main-multiplicities", 275, 278),
            ("digit-forest", 278, 344),
            ("digit-bindings", 344, 348),
            ("matrix-ties", 348, 353),
            ("functional-reads", 353, 1191),
        ];

        assert_eq!(p.sections.len(), expected.len());

        for (s, (name, first, end)) in p.sections.iter().zip(expected) {
            assert_eq!(s.name, name);
            assert_eq!(s.first, first);
            assert_eq!(s.end(), end);
        }
    }

    #[test]
    fn missing_claim_rejected() {
        let mut p = plan();

        p.sections.remove(3);

        assert!(p.validate().is_err());
    }

    #[test]
    fn reordered_claim_rejected() {
        let mut p = plan();

        p.sections.swap(2, 3);

        assert!(p.validate().is_err());
    }

    #[test]
    fn duplicate_claim_rejected() {
        let mut p = plan();

        p.sections[2].name = p.sections[1].name;

        assert!(p.validate().is_err());
    }

    #[test]
    fn wrong_reference_geometry_rejected() {
        assert!(ClaimPlan::new(2, 4, 6, 72, 66, 5, 838,).is_err());

        assert!(ClaimPlan::new(4, 2, 6, 72, 66, 5, 837,).is_err());
    }

    #[test]
    fn exact_attention_packed_rows() {
        let rows = [2048_usize, 4096, 8192, 8192, 8192];

        let packed: usize = rows.iter().map(|r| r.div_ceil(3)).sum();

        assert_eq!(packed, 10242);
    }
}
