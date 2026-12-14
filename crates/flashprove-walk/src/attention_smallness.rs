//! Attention smallness geometry and U3 allocation.
//!
//! Upstream:
//! verifier/src/cp_verify.cpp
//! verifier/src/vf_attention_shape.h
//! verifier/src/vf_attention_check.h: add, addAs
//! verifier/src/vf_smallness_test_members.inc
//!
//! Revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! Restricted H821 reference geometry.
//! Commitments and sample equations remain
//! outstanding verification obligations.

use std::collections::BTreeMap;

use flashprove_iop::smallness::{Matrix, Plan};
use flashprove_iop::smallness_reads::Functional;

use crate::attention_reads::{A0Reads, MatrixFamily, WeightFamily};

use crate::model_smallness::{self, SmallnessState};

use crate::ChainWalk;

pub struct Allocation {
    pub functions: Vec<Functional>,
    pub total: usize,
    pub reads: usize,
}

pub struct A0Smallness {
    pub reads: A0Reads,
    pub allocation: Allocation,
    pub smallness: SmallnessState,
}

fn policy(source: &[u8]) -> Result<BTreeMap<&str, usize>, String> {
    let source = std::str::from_utf8(source).map_err(|_| "A0 SMALL: policy encoding")?;

    let mut out = BTreeMap::new();

    for line in source.lines() {
        let w: Vec<_> = line.split_whitespace().collect();

        if w.len() != 2 {
            continue;
        }

        if let Ok(n) = w[1].parse::<usize>() {
            if out.insert(w[0], n).is_some() {
                return Err(format!("A0 SMALL: duplicate key {}", w[0]));
            }
        }
    }

    Ok(out)
}

pub fn geometry(
    source: &[u8],
    qa_rows: usize,
    qa_columns: usize,
    b_columns: usize,
) -> Result<(Plan, Vec<String>), String> {
    let p = policy(source)?;

    let get = |key: &str| {
        p.get(key)
            .copied()
            .ok_or_else(|| format!("A0 SMALL: missing {key}"))
    };

    let full = match (get("lt")?, get("H")?, get("G")?) {
        (6, 4, 2) => false,
        (10, 40, 8) => true,
        _ => return Err("A0 SMALL: unsupported model geometry".into()),
    };
    for (key, expected) in [
        ("lt", if full { 10 } else { 6 }),
        ("ll", 2),
        ("H", if full { 40 } else { 4 }),
        ("G", if full { 8 } else { 2 }),
        ("dh", 128),
        ("lB", if full { 6 } else { 4 }),
        ("la", if full { 16 } else { 8 }),
        ("lmS", if full { 16 } else { 11 }),
        ("NAs", 1),
        ("lmh", if full { 13 } else { 12 }),
        ("lmo", if full { 16 } else { 13 }),
        ("lmbA", if full { 14 } else { 13 }),
        ("lmq", if full { 16 } else { 13 }),
        ("tau", 128),
    ] {
        if get(key)? != expected {
            return Err(format!("A0 SMALL: unsupported {key}"));
        }
    }

    if (qa_rows, qa_columns, b_columns)
        != (if full {
            (65536, 1536, 512)
        } else {
            (8192, 96, 1024)
        })
    {
        return Err("A0 SMALL: inherited geometry".into());
    }

    let t = 1_usize << get("lt")?;
    let layers = 1_usize << get("ll")?;
    let h = get("H")?;
    let g = get("G")?;
    let dh = get("dh")?;
    let ha = h / g;

    let lgk = g.trailing_zeros() as usize;

    let nm = lgk + 2 * get("lt")? - 1;

    let nd = lgk + get("lt")? + get("lB")?;

    let as_rows = 1_usize << get("lmS")?;

    let as_parts = get("NAs")?;

    let score_cells = 5 * layers * ha * ((1_usize << nm) + (1_usize << nd));

    let as_columns = score_cells.div_ceil(as_rows * as_parts);

    let ah_rows = 1_usize << get("lmh")?;

    let ao_rows = 1_usize << get("lmo")?;

    let wc_h = ah_rows / t;

    let wc_o = ao_rows / t;

    let feat_h = layers * h * (8 + get("lt")?);

    let dq = h * dh;

    let feat_o = 2 * layers * dq;

    let ah_columns = feat_h.div_ceil(wc_h);

    let ao_columns = feat_o.div_ceil(wc_o);

    let mut matrices = Vec::new();

    let mut names = Vec::new();

    let mut add = |name: String, rows: usize, columns: usize| {
        names.push(name);

        matrices.push(Matrix { rows, columns });
    };

    for part in 0..as_parts {
        add(format!("as{part}"), as_rows, as_columns);
    }

    add("ah".into(), ah_rows, ah_columns);
    add("ao".into(), ao_rows, ao_columns);

    add("bA".into(), 1_usize << get("lmbA")?, b_columns);

    add("qa".into(), qa_rows, qa_columns);

    let plan = Plan::new(matrices, get("tau")?)?;

    Ok((plan, names))
}

/// Matrix order follows attention tails:
/// as parts, ah, ao, bA, inherited qa.
fn family_matrix(family: MatrixFamily) -> usize {
    match family {
        MatrixFamily::As => 0,
        MatrixFamily::Ah => 1,
        MatrixFamily::Ao => 2,
        MatrixFamily::Ba => 3,
        MatrixFamily::Qa => 4,
    }
}

/// Allocate the functional tables in their
/// original insertion order.
///
/// Smallness equation ordering is separate:
/// matrix ascending, functional order,
/// segment ascending.
pub fn allocate(plan: &Plan, families: &[WeightFamily]) -> Result<Allocation, String> {
    allocate_group(
        plan,
        families,
        crate::attention_lookup::AttentionContext::reference(1, 1667)?,
    )
}

fn allocate_group(
    plan: &Plan,
    families: &[WeightFamily],
    context: crate::attention_lookup::AttentionContext,
) -> Result<Allocation, String> {
    if plan.matrices.len() != 5 || families.len() != 24 {
        return Err("A0 ALLOC: unsupported inventory".into());
    }

    let mut functions = Vec::new();

    let mut first = 0_usize;

    let mut reads = 0_usize;

    for f in families {
        let mu = family_matrix(f.matrix);

        let m = &plan.matrices[mu];

        let l = f.phi.len();

        if l == 0 || m.rows % l != 0 {
            return Err(format!("A0 ALLOC: invalid run {}", f.name));
        }

        if functions.iter().any(|x: &Functional| x.name == f.name) {
            return Err("A0 ALLOC: duplicate name".into());
        }

        let segments = m.rows / l;

        let length = m
            .columns
            .checked_mul(segments)
            .ok_or("A0 ALLOC: size overflow")?;

        println!(
            "{}_U3_TABLE index={} name={} matrix={} first={} length={} run={} segments={}",
            context.name(),
            functions.len(),
            f.name,
            mu,
            first,
            length,
            l,
            segments,
        );

        functions.push(Functional {
            name: f.name.clone(),
            matrix: mu,
            first,
            phi: f.phi.clone(),
        });

        first = first
            .checked_add(length)
            .ok_or("A0 ALLOC: offset overflow")?;

        reads = reads
            .checked_add(segments)
            .ok_or("A0 ALLOC: read overflow")?;
    }

    // Independently enumerate the physical
    // column/segment indices of every table.
    let mut covered = vec![false; first];

    for f in &functions {
        let m = &plan.matrices[f.matrix];

        let segments = m.rows / f.phi.len();

        for c in 0..m.columns {
            for s in 0..segments {
                let at = f.first + c * segments + s;

                let used = covered.get_mut(at).ok_or("A0 ALLOC: bounds")?;

                if *used {
                    return Err("A0 ALLOC: overlap".into());
                }

                *used = true;
            }
        }
    }

    if covered.iter().any(|&v| !v) {
        return Err("A0 ALLOC: incomplete coverage".into());
    }

    Ok(Allocation {
        functions,
        total: first,
        reads,
    })
}

pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    source: &[u8],
    mut reads: A0Reads,
) -> Result<A0Smallness, String> {
    let a = &reads.maxima.values.scores.attention;
    let context = a.lookup.context;

    let model = flashprove_iop::model_plan::ModelPlan::reference(source, context.model_group())?;
    let qa = model.matrices[3];
    let (plan, names) = geometry(
        source,
        qa.rows as usize,
        qa.columns as usize,
        a.column_weights.len(),
    )?;
    let expected_trits = plan.trit_count()?;

    for (i, m) in plan.matrices.iter().enumerate() {
        println!("{}_SMALL_MATRIX index={} name={} rows={} columns={} row_first={} column_first={} equation_first={}", context.name(),
            i,
            names[i],
            m.rows,
            m.columns,
            plan.row_first[i],
            plan.column_first[i],
            plan.equation_first[i],
        );
    }

    let allocation = allocate_group(&plan, &reads.families, context)?;

    println!(
        "{}_U3_ALLOCATED functions={} entries={} reads={} gaps=0 overlaps=0",
        context.name(),
        allocation.functions.len(),
        allocation.total,
        allocation.reads,
    );

    let state = &mut reads.maxima.values.scores.attention.lookup.state;

    let first_round = state.at;
    let first_slot = state.next_slot;
    let first_equation = state.equations.len();
    let smallness = model_smallness::receive(proof, chain, state, plan, names)?;

    if state.at != first_round + 5
        || state.next_slot != first_slot
        || state.equations.len() != first_equation
        || smallness.first_slot != first_slot
        || smallness.trits.len() != expected_trits
    {
        return Err("A0 SMALL: final accounting".into());
    }

    println!(
        "{}_SMALL_RNG trits={} tau={} matrix_columns={}",
        context.name(),
        smallness.trits.len(),
        smallness.plan.tau,
        smallness.plan.matrix_columns,
    );

    println!(
        "{}_SMALL_HANDOFF entries={} reads={} slots={} next_round={}",
        context.name(),
        allocation.total,
        allocation.reads,
        state.next_slot,
        state.at + 1,
    );

    println!("{}_U3_ALLOCATION_NATIVE=PASS", context.name());
    println!("{}_SMALLNESS_SEND_RNG_NATIVE=PASS", context.name());

    println!("{}_SMALLNESS_FOREST=PENDING", context.name());
    println!("{}_SAMPLE_BINDING=PENDING", context.name());

    if context.name() == "A1" && std::env::var_os("FP_MIG01_SMALLNESS_TRACE").is_some() {
        let plan = &smallness.plan;
        println!(
            "A1_SMALLNESS_TRACE_PLAN {} {} {} {} {}",
            plan.matrices.len(),
            plan.matrix_rows,
            plan.matrix_columns,
            plan.tau,
            smallness.trits.len(),
        );
        for (i, (name, matrix)) in smallness.names.iter().zip(&plan.matrices).enumerate() {
            println!(
                "A1_SMALLNESS_TRACE_MATRIX {i} {name} {} {} {} {}",
                matrix.rows, matrix.columns, plan.row_first[i], plan.column_first[i],
            );
        }
        for (i, chunk) in smallness.trits.chunks(4096).enumerate() {
            let digits: String = chunk
                .iter()
                .map(|&t| char::from(b'0' + (t + 1) as u8))
                .collect();
            println!("A1_SMALLNESS_TRACE_TRITS {} {digits}", i * 4096);
        }
    }

    Ok(A0Smallness {
        reads,
        allocation,
        smallness,
    })
}

pub struct A0Digits {
    pub small: A0Smallness,
    pub forest: crate::model_smallness_forest::DigitForest,
}

impl A0Smallness {
    pub fn reduce_digits(
        mut self,
        proof: &[u8],
        chain: &ChainWalk,
        policy: &[u8],
    ) -> Result<A0Digits, String> {
        let context = self.reads.maxima.values.scores.attention.lookup.context;

        let state = &mut self.reads.maxima.values.scores.attention.lookup.state;

        let first_round = state.at;
        let first_slot = state.next_slot;
        let first_equation = state.equations.len();

        let forest =
            crate::model_smallness_forest::run(proof, chain, state, &self.smallness, policy)?;

        if state.at != first_round + forest.geometry.rounds()
            || forest.first_slot != first_slot
            || forest.first_equation != first_equation
            || state.next_slot as usize != first_slot as usize + forest.geometry.slots()
            || state.equations.len() != first_equation + forest.geometry.equations()
        {
            return Err(format!(
                "A0 DIGITS: final accounting slots={} equations={} next_round={}",
                state.next_slot,
                state.equations.len(),
                state.at + 1,
            ));
        }

        let next = chain
            .rounds
            .get(state.at)
            .ok_or("A0 DIGITS: missing final batch")?;

        if next.name != "BAT-sigma"
            || next.message_bytes != 0
            || next.round != (state.at + 1) as u64
        {
            return Err(format!(
                "A0 DIGITS: expected final BAT-sigma at {}, got {} {}",
                state.at + 1,
                next.round,
                next.name,
            ));
        }

        state.slots.require_initialized(state.next_slot as usize)?;

        let mut terms = 0_usize;

        for eq in &state.equations[forest.first_equation..] {
            let row = state.slots.materialize(eq)?;

            if row.coefficients.is_empty() || row.coefficients.keys().any(|&j| j >= state.next_slot)
            {
                return Err("A0 DIGITS: invalid affine row".into());
            }

            terms += row.coefficients.len();
        }

        println!("{}_DIGIT_GEOMETRY calls=2 key_levels={} table_levels={} real_per_call={} padded_per_call={} padding_per_call={}", context.name(),
            forest.geometry.v,
            forest.geometry.d,
            forest.geometry.real_per_call,
            forest.geometry.padded_per_call,
            forest.geometry.padding_per_call,
        );

        println!(
            "{}_DIGIT_ROWS equations={} mask_terms={} new_slots={}",
            context.name(),
            forest.geometry.equations(),
            terms,
            forest.geometry.slots(),
        );

        println!(
            "{}_DIGIT_HANDOFF slots={} equations={} next_round={}",
            context.name(),
            state.next_slot,
            state.equations.len(),
            state.at + 1,
        );

        println!("{}_DIGIT_FOREST_NATIVE=PASS", context.name());
        println!("{}_DIGIT_BINDINGS=PENDING", context.name());
        println!("{}_FUNCTIONAL_SETTLEMENT=PENDING", context.name());

        Ok(A0Digits {
            small: self,
            forest,
        })
    }
}

pub struct A0DigitBindings {
    pub digits: A0Digits,
    pub bindings: Vec<crate::model_smallness_claims::ArrayEquation>,
}

impl A0Digits {
    pub fn bind_digits(self) -> Result<A0DigitBindings, String> {
        let context = self
            .small
            .reads
            .maxima
            .values
            .scores
            .attention
            .lookup
            .context;

        let state = &self.small.reads.maxima.values.scores.attention.lookup.state;

        let plan = &self.small.smallness.plan;

        let bindings = crate::model_smallness_claims::digit_bindings(
            &self.forest,
            plan.matrix_rows,
            plan.tau,
        )?;

        if bindings.len() != 4 {
            return Err("A0 BIND: equation inventory".into());
        }

        let expected = [
            ("ZZ join", 2),
            ("BZ leaves", 1),
            ("BZ bits", 1),
            ("BZ count", 1),
        ];

        let mut term_count = 0_usize;

        let trace =
            context.name() == "A1" && std::env::var_os("FP_MIG01_DIGIT_BINDINGS_TRACE").is_some();
        let limbs = |value: flashprove_field::Ext3| {
            let [a, b, c] = value.0.map(flashprove_field::Fp::value);
            format!("{a} {b} {c}")
        };

        for (i, (binding, (name, count))) in bindings.iter().zip(expected).enumerate() {
            if binding.name != name || binding.terms.len() != count {
                return Err("A0 BIND: equation order".into());
            }

            let row = state.slots.materialize(&binding.affine)?;

            if trace {
                println!(
                    "A1_BINDING_ROW {i} {count} {}",
                    limbs(binding.affine.constant)
                );
                for (&j, &value) in &binding.affine.slots {
                    if value != flashprove_field::Ext3::ZERO {
                        println!("A1_BINDING_SLOT {i} {j} {}", limbs(value));
                    }
                }
            }

            for t in &binding.terms {
                term_count += 1;

                let end = t
                    .first_column
                    .checked_add(t.columns.len())
                    .ok_or("A0 BIND: column overflow")?;

                match t.array {
                    "ZZ" => {
                        if t.rows.len() != plan.tau
                            || t.columns.len() != plan.matrix_rows
                            || end > plan.zz_columns()
                        {
                            return Err("A0 BIND: ZZ dimensions".into());
                        }
                    }
                    "BZ" => {
                        if t.rows.len() != 32 || t.columns.len() != 2048 || t.first_column != 0 {
                            return Err("A0 BIND: BZ dimensions".into());
                        }
                    }
                    _ => return Err("A0 BIND: unknown array".into()),
                }

                if trace {
                    println!(
                        "A1_BINDING_TERM {i} {} {} {} {}",
                        t.array,
                        t.first_column,
                        t.rows.len(),
                        t.columns.len(),
                    );
                    for &value in &t.rows {
                        println!("A1_BINDING_R {}", limbs(value));
                    }
                    for &value in &t.columns {
                        println!("A1_BINDING_C {}", limbs(t.scale * value));
                    }
                }

                println!(
                    "{}_DIGIT_TERM equation={} array={} first={} rows={} columns={} scale={:?}",
                    context.name(),
                    binding.name,
                    t.array,
                    t.first_column,
                    t.rows.len(),
                    t.columns.len(),
                    t.scale,
                );
            }

            println!(
                "{}_DIGIT_BINDING name={} terms={} masks={} constant={:?}",
                context.name(),
                binding.name,
                binding.terms.len(),
                row.coefficients.len(),
                row.constant,
            );
        }

        if term_count != 5
            || bindings[0].terms[0].first_column != 0
            || bindings[0].terms[1].first_column != plan.matrix_rows
        {
            return Err("A0 BIND: physical offset inventory".into());
        }

        println!(
            "{}_DIGIT_BINDINGS_CONSTRUCTED equations=4 terms=5",
            context.name()
        );

        println!(
            "{}_DIGIT_COUNT real={} padding={}",
            context.name(),
            2 * self.forest.geometry.real_per_call,
            2 * self.forest.geometry.padding_per_call,
        );

        println!("{}_DIGIT_BINDINGS_NATIVE=PASS", context.name());
        println!("{}_DIGIT_COMMITMENT_DISCHARGE=PENDING", context.name());

        Ok(A0DigitBindings {
            digits: self,
            bindings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Ext3 as E;

    const POLICY: &[u8] = b"lt 6
ll 2
H 4
G 2
dh 128
lB 4
la 8
lmS 11
NAs 1
lmh 12
lmo 13
lmbA 13
lmq 13
tau 128
";

    fn families() -> Vec<WeightFamily> {
        let mut f = Vec::new();

        for (family, count, l) in [
            (MatrixFamily::As, 3, 2048),
            (MatrixFamily::Ah, 8, 64),
            (MatrixFamily::Ao, 1, 256),
            (MatrixFamily::Qa, 9, 256),
            (MatrixFamily::Ba, 3, 8192),
        ] {
            for j in 0..count {
                f.push(WeightFamily {
                    name: format!("{family:?}-{j}"),
                    matrix: family,
                    phi: vec![E::ONE; l],
                });
            }
        }

        f
    }

    #[test]
    fn exact_attention_matrix_geometry() {
        let (p, names) = geometry(POLICY, 8192, 96, 1024).unwrap();

        assert_eq!(names, ["as0", "ah", "ao", "bA", "qa"]);

        let dims: Vec<_> = p.matrices.iter().map(|m| (m.rows, m.columns)).collect();

        assert_eq!(
            dims,
            [(2048, 120), (4096, 4), (8192, 32), (8192, 1024), (8192, 96),]
        );

        assert_eq!(p.matrix_rows, 30720);
        assert_eq!(p.matrix_columns, 1276);
        assert_eq!(p.zz_columns(), 61440);
        assert_eq!(p.zz_columns().next_power_of_two(), 65536);
        assert_eq!(p.trit_count().unwrap(), 163328);
    }

    #[test]
    fn exact_u3_allocation() {
        let (p, _) = geometry(POLICY, 8192, 96, 1024).unwrap();

        let a = allocate(&p, &families()).unwrap();

        assert_eq!(a.functions.len(), 24);
        assert_eq!(a.total, 34152);
        assert_eq!(a.reads, 838);
        assert_eq!(a.functions[0].first, 0);
        assert_eq!(a.functions[1].first, 120);
        assert_eq!(a.functions[2].first, 240);
        assert_eq!(a.functions[3].first, 360);
        assert_eq!(a.functions[11].first, 2408);
        assert_eq!(a.functions[12].first, 3432);
        assert_eq!(a.functions[21].first, 31080);
    }

    #[test]
    fn invalid_inherited_geometry_rejected() {
        assert!(geometry(POLICY, 4096, 96, 1024).is_err());

        assert!(geometry(POLICY, 8192, 95, 1024).is_err());
    }

    #[test]
    fn invalid_functional_run_rejected() {
        let (p, _) = geometry(POLICY, 8192, 96, 1024).unwrap();

        let mut f = families();

        f[0].phi.push(E::ONE);

        assert!(allocate(&p, &f).is_err());
    }

    #[test]
    fn duplicate_functional_rejected() {
        let (p, _) = geometry(POLICY, 8192, 96, 1024).unwrap();

        let mut f = families();

        f[1].name = f[0].name.clone();

        assert!(allocate(&p, &f).is_err());
    }

    #[test]
    fn duplicate_policy_rejected() {
        let mut p = POLICY.to_vec();

        p.extend_from_slice(b"lt 6\n");

        assert!(geometry(&p, 8192, 96, 1024).is_err());
    }
}
