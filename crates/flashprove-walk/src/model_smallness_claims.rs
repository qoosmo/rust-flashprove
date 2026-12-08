//! Actual smallness equations for the first G0 segment.
//!
//! Upstream:
//! vf_layers_plan.inc: nLin, nX4
//! vf_smallness_packing.h: RADB
//! vf_smallness_test.h: linJoin9, linBits9
//! vf_smallness_test_members.inc: objectsF
//!
//! These are factorized committed-array equations.
//! Matrix ties already include their final powers
//! of the segment batching challenge.

use flashprove_field::{Ext3 as E, Fp};
use flashprove_iop::hidden::Affine;
use flashprove_iop::lookup_tables::eq_table;
use flashprove_iop::model_plan::ModelPlan;
use flashprove_iop::smallness_ties::MatrixTie;

use crate::lookup_levels::{draw_point, LookupState};
use crate::model_smallness::SmallnessState;
use crate::model_smallness_forest::DigitForest;
use crate::ChainWalk;

fn e(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

#[derive(Debug)]
pub struct ClaimPlan {
    pub ordinary: usize,
    pub forest: usize,
    pub bindings: usize,
    pub ties: usize,
    pub reads: usize,
    pub total: usize,
}


/// Pure functional-read count from native evaluation
/// table geometry. No proof or transcript is required.
pub fn functional_read_count(
    model: &ModelPlan,
) -> Result<usize, String> {
        let mut reads = 0_usize;

        // Each table's length divided by the
        // physical matrix width gives the total
        // number of its row-segment reads.
        //
        // For af this includes every part.
        for name in &model.order {
            let table = model.table(name)?;

            let k = if name.starts_with("af@") {
                model.matrices[0].columns
            } else if name.starts_with("ad@") {
                model.matrices[1].columns
            } else if name.starts_with("ar@") {
                model.matrices[2].columns
            } else if name.starts_with("qa@") {
                model.matrices[3].columns
            } else if name.starts_with("xbI@") || name.starts_with("xbO@") {
                model.border.columns
            } else if name == "b-bits-0" || name == "b-bits-1" || name == "b-pin" {
                table.len // one full-row functional for each plane
            } else {
                return Err(format!("SMALLNESS_CLAIMS: unknown table {name}"));
            };

            if k == 0 || table.len % k != 0 {
                return Err(format!("SMALLNESS_CLAIMS: read shape {name}"));
            }

            let n = (table.len / k) as usize;

            reads = reads.checked_add(n)
                .ok_or("SMALLNESS_CLAIMS: read overflow")?;


        }


    Ok(reads)
}

impl ClaimPlan {
    pub fn reference(
        model: &ModelPlan,
        small: &SmallnessState,
        forest: &DigitForest,
    ) -> Result<Self, String> {
        let has_embedding = model.table("xbI@Z_E").is_ok();

        let reads = functional_read_count(model)?;

        // vf_layers_plan.inc, lin:
        //
        // Main forest: 75
        // Norm product and two bindings: 3
        // Norm TSC: 2
        // Per instance:
        //   shown reads: 4
        //   carries: 9
        //   ledger: 8
        //   instances: 8
        // Second TSC shown reads: 18
        // Dense gated: 3
        // Routed gated: 3
        // Selectors: 2
        // Main multiplicity planes: 3
        // Embedding stream: 1
        // Stack and endpoints: 3
        // Weight merge: 1
        let ordinary =
            75 + 3 + 2 + (4 + 9 + 8) * 8 + 18 + 3 + 3 + 2 + 3 + usize::from(has_embedding) + 3 + 1;

        let forest = forest.geometry.equations();
        let bindings = 4;
        let ties = small.plan.matrices.len();

        let total = ordinary + forest + bindings + ties + reads;

        let (expected_ordinary, expected_reads, expected_total) = if has_embedding {
            (282, 1187, 1549)
        } else {
            (281, 1155, 1516)
        };

        if ordinary != expected_ordinary
            || forest != 67
            || ties != 9
            || reads != expected_reads
            || total != expected_total
        {
            return Err(format!(
                "SMALLNESS_CLAIMS: planned counts ordinary={ordinary} forest={forest} ties={ties} reads={reads} total={total}"
            ));
        }

        println!(
            "FF_CLAIM_PLAN embedding={} ordinary={} forest={} bindings={} ties={} reads={} total={}",
            usize::from(has_embedding),
            ordinary,
            forest,
            bindings,
            ties,
            reads,
            total,
        );

        Ok(Self {
            ordinary,
            forest,
            bindings,
            ties,
            reads,
            total,
        })
    }
}

/// A logical factorized term on a physical
/// committed matrix, before oracle placement.
#[derive(Debug)]
pub struct ArrayTerm {
    pub array: &'static str,
    pub first_column: usize,
    pub rows: Vec<E>,
    pub columns: Vec<E>,
    pub scale: E,
}

#[derive(Debug)]
pub struct ArrayEquation {
    pub name: &'static str,
    pub affine: Affine,
    pub terms: Vec<ArrayTerm>,
}

pub struct SmallnessClaims {
    pub chi: E,
    pub plan: ClaimPlan,
    pub bindings: Vec<ArrayEquation>,
    pub ties: Vec<MatrixTie>,
}

/// Restrict the padded Boolean column cube
/// to the actual committed columns.
///
/// The omitted columns represent public zero
/// padding, not additional witness columns.
pub fn real_column_weights(point: &[E], rows: usize) -> Result<Vec<E>, String> {
    if rows == 0
        || point.len() > 24
        || rows.checked_next_power_of_two() != Some(1_usize << point.len())
    {
        return Err("SMALLNESS_CLAIMS: real-column geometry".into());
    }

    let mut weights = eq_table(point)?;

    weights.truncate(rows);

    Ok(weights)
}

/// Logical offsets of the two digit blocks.
pub fn digit_offsets(rows: usize) -> Result<(usize, usize, usize), String> {
    if rows == 0 {
        return Err("SMALLNESS_CLAIMS: zero rows".into());
    }

    let end = rows
        .checked_mul(2)
        .ok_or("SMALLNESS_CLAIMS: width overflow")?;

    Ok((0, rows, end))
}

pub fn digit_bindings(
    forest: &DigitForest,
    rows: usize,
    tau: usize,
) -> Result<Vec<ArrayEquation>, String> {
    if !matches!(rows, 65536 | 30720 | 40960)
        || tau != 128
        || forest.leaves.pending_leaf.point.len() != 16
        || forest.leaves.bit_point.len() != 16
    {
        return Err("SMALLNESS_CLAIMS: binding geometry".into());
    }

    let padded = rows.next_power_of_two();
    let row_bits = tau.trailing_zeros() as usize;
    let col_bits = padded.trailing_zeros() as usize;

    if forest.key.rho.len() != row_bits + col_bits + 1
        || forest.geometry.real_per_call != rows * tau
        || forest.geometry.padded_per_call != padded * tau
        || forest.geometry.rk != 1
    {
        return Err("SMALLNESS_CLAIMS: forest geometry".into());
    }

    // Upstream forest coordinate order:
    // key coordinates followed by tree coordinates.
    let z = &forest.key.rho;
    // Upstream forest point: (zx | zy).
    // The final coordinate selects the digit call.
    let select = z[row_bits + col_bits];

    let row = eq_table(&z[..row_bits])?;

    let col = real_column_weights(&z[row_bits..row_bits + col_bits], rows)?;

    if row.len() != tau || col.len() != rows {
        return Err("SMALLNESS_CLAIMS: physical dimensions".into());
    }

    let mut join = Affine::constant(forest.alpha - select * forest.theta);

    join.add_scaled(&forest.key.claim, E::ZERO - E::ONE);

    let (low_first, high_first, _) = digit_offsets(rows)?;

    let mut out = vec![ArrayEquation {
        name: "ZZ join",
        affine: join,
        terms: vec![
            ArrayTerm {
                array: "ZZ",
                first_column: low_first,
                rows: row.clone(),
                columns: col.clone(),
                scale: select - E::ONE,
            },
            ArrayTerm {
                array: "ZZ",
                first_column: high_first,
                rows: row,
                columns: col,
                scale: E::ZERO - select,
            },
        ],
    }];

    // Follow linBits9's physical point split:
    // first five coordinates on BZ rows,
    // remaining eleven on BZ columns.
    let p = &forest.leaves.pending_leaf.point;

    out.push(ArrayEquation {
        name: "BZ leaves",
        affine: forest.leaves.pending_leaf.mask_part.clone(),
        terms: vec![ArrayTerm {
            array: "BZ",
            first_column: 0,
            rows: eq_table(&p[..5])?,
            columns: eq_table(&p[5..])?,
            scale: forest.bit_coefficient,
        }],
    });

    let p = &forest.leaves.bit_point;

    out.push(ArrayEquation {
        name: "BZ bits",
        affine: Affine::slot(forest.leaves.bit_slot),
        terms: vec![ArrayTerm {
            array: "BZ",
            first_column: 0,
            rows: eq_table(&p[..5])?,
            columns: eq_table(&p[5..])?,
            scale: E::ZERO - E::ONE,
        }],
    });

    out.push(ArrayEquation {
        name: "BZ count",
        affine: Affine::constant(E::ZERO - e((2 * rows * tau) as u64)),
        terms: vec![ArrayTerm {
            array: "BZ",
            first_column: 0,
            rows: vec![E::ONE; 32],
            columns: (0..2048).map(|x| e(1_u64 << (x & 31))).collect(),
            scale: E::ONE,
        }],
    });

    Ok(out)
}

pub fn run(
    chain: &ChainWalk,
    state: &mut LookupState,
    model: &ModelPlan,
    small: &SmallnessState,
    forest: &DigitForest,
) -> Result<SmallnessClaims, String> {
    if state.at != 1652 {
        return Err("SMALLNESS_CLAIMS: G0 transcript boundary".into());
    }

    run_group(chain, state, model, small, forest, 0)
}

/// Shared final batching challenge and smallness
/// equations for either feed-forward segment.
pub fn run_group(
    chain: &ChainWalk,
    state: &mut LookupState,
    model: &ModelPlan,
    small: &SmallnessState,
    forest: &DigitForest,
    model_group: usize,
) -> Result<SmallnessClaims, String> {
    if model_group >= 2 {
        return Err("SMALLNESS_CLAIMS: invalid group".into());
    }

    let expected_slots = 3204_u32 - model_group as u32;

    if state.next_slot != expected_slots
        || state.equations.len() != 144
        || forest.first_slot + forest.geometry.slots() as u32 != expected_slots
        || model.table("xbI@Z_E").is_ok() != (model_group == 0)
    {
        return Err("SMALLNESS_CLAIMS: segment geometry".into());
    }

    let start_at = state.at;

    let plan = ClaimPlan::reference(model, small, forest)?;

    let chi = draw_point(chain, state.at, "BAT-sigma", 1)?[0];

    if chi == E::ZERO {
        return Err("SMALLNESS_CLAIMS: zero batching challenge".into());
    }

    state.at += 1;

    let next = chain
        .rounds
        .get(state.at)
        .ok_or("SMALLNESS_CLAIMS: missing REQ batch")?;

    if next.name != "BAT" || next.message_bytes != 0 {
        return Err("SMALLNESS_CLAIMS: missing REQ batch boundary".into());
    }

    println!(
        "MODEL_SEGMENT_BATCH_OK round={} slots={} claims={} reads={} chi={chi:?}",
        start_at + 1,
        state.next_slot,
        plan.total,
        plan.reads
    );

    let bindings = digit_bindings(forest, small.plan.matrix_rows, small.plan.tau)?;

    let mut array_terms = 0_usize;

    for b in &bindings {
        let masks = state.slots.materialize(&b.affine)?;

        for t in &b.terms {
            array_terms += 1;

            println!(
                "MODEL_SMALLNESS_ARRAY name={} array={} first_column={} rows={} columns={}",
                b.name,
                t.array,
                t.first_column,
                t.rows.len(),
                t.columns.len(),
            );
        }

        println!(
            "MODEL_SMALLNESS_BINDING name={} terms={} mask_terms={} constant={:?}",
            b.name,
            b.terms.len(),
            masks.coefficients.len(),
            masks.constant
        );
    }

    let radix = e(1_u64 << 20);

    let mut ties = Vec::new();

    let mut digit_cells = 0_usize;
    let mut symbol_columns = 0_usize;
    let mut packed_rows = 0_usize;

    for mu in 0..small.plan.matrices.len() {
        let tie = MatrixTie::build(&small.plan, mu, &small.trits, chi, radix, plan.total)?;

        digit_cells += tie.low_weights.len();
        symbol_columns += tie.symbol_columns.len();
        packed_rows += tie.symbol_rows.len();

        println!(
            "MODEL_SMALLNESS_TIE matrix={} name={} exponent={} zz_first={} digit_columns={} packed_rows={} symbol_columns={} constant={:?}",
            mu,
            small.names[mu],
            tie.first_exponent,
            tie.zz_first,
            tie.low_weights.len(),
            tie.symbol_rows.len(),
            tie.symbol_columns.len(),
            tie.constant
        );

        ties.push(tie);
    }

    if digit_cells != 65536
        || symbol_columns != 3099
        || packed_rows != 21849
        || bindings.len() != 4
        || array_terms != 5
    {
        return Err(format!(
            "SMALLNESS_CLAIMS: physical dimensions digits={digit_cells} columns={symbol_columns} packed_rows={packed_rows}"
        ));
    }

    println!(
        "MODEL_SMALLNESS_TIES_OK matrices=9 radix=1048576 digit_cells={} packed_rows={} symbol_columns={}",
        digit_cells,packed_rows,symbol_columns
    );

    println!("MODEL_SMALLNESS_BINDINGS_OK equations=4 array_terms=5");

    println!(
        "MODEL_SMALLNESS_CLAIMS_SCOPE=TIES_PREBATCHED_BINDINGS_UNBATCHED_ORACLE_PLACEMENT_PENDING"
    );

    if state.at != start_at + 1 || state.next_slot != expected_slots || state.equations.len() != 144
    {
        return Err("SMALLNESS_CLAIMS: cursor accounting".into());
    }

    println!(
        "FF_SMALLNESS_CLAIMS model_group={} round={} next_round={} slots={} claims={} bindings={} terms={} ties={}",
        model_group,
        start_at + 1,
        state.at + 1,
        state.next_slot,
        plan.total,
        bindings.len(),
        array_terms,
        ties.len(),
    );

    Ok(SmallnessClaims {
        chi,
        plan,
        bindings,
        ties,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_head_digit_offsets_and_count() {
        assert_eq!(digit_offsets(40960).unwrap(), (0, 40960, 81920),);

        assert_eq!(2_u64 * 40960 * 128, 10485760,);
    }

    #[test]
    fn head_padding_columns_excluded() {
        let mut point = vec![E::ZERO; 16];

        // Boolean column 40960: first padding column.
        for (j, x) in point.iter_mut().enumerate() {
            *x = e((40960_u64 >> (15 - j)) & 1);
        }

        let w = real_column_weights(&point, 40960).unwrap();

        assert_eq!(w.len(), 40960);
        assert!(w.iter().all(|&x| x == E::ZERO));

        // Last real column must be retained.
        for (j, x) in point.iter_mut().enumerate() {
            *x = e((40959_u64 >> (15 - j)) & 1);
        }

        let w = real_column_weights(&point, 40960).unwrap();

        assert_eq!(w[40959], E::ONE);

        assert_eq!(w.iter().copied().fold(E::ZERO, |s, x| s + x), E::ONE,);
    }

    #[test]
    fn exact_packing_radix() {
        let b = 1_u128 << 20;
        let beta = 1_u128 << 17;
        let p = (1_u128 << 64) - (1_u128 << 32) + 1;

        assert!(b >= 4 * beta - 1);
        assert!((4 * beta - 2) * (1 + b + b * b) < p);
    }

    #[test]
    fn exact_packed_row_count() {
        let rows = [8192_usize, 8192, 8192, 4096, 4096, 8192, 8192, 8192, 8192];

        assert_eq!(rows.iter().sum::<usize>(), 65536);

        assert_eq!(rows.iter().map(|r| r.div_ceil(3)).sum::<usize>(), 21849);
    }

    #[test]
    fn exact_reference_claim_count() {
        let reads = 480 + 32 + 160 + 128 + 256 + 128 + 3;

        let ordinary = 75 + 3 + 2 + 21 * 8 + 18 + 3 + 3 + 2 + 3 + 1 + 3 + 1;

        assert_eq!(reads, 1187);
        assert_eq!(ordinary, 282);
        assert_eq!(ordinary + 67 + 4 + 9 + reads, 1549);
    }

    #[test]
    fn digit_join_call_partition() {
        let z = e(17);

        assert_eq!((z - E::ONE) + (E::ZERO - z), E::ZERO - E::ONE);
    }

    #[test]
    fn exact_attention_digit_offsets() {
        assert_eq!(digit_offsets(30720).unwrap(), (0, 30720, 61440),);

        assert_eq!(digit_offsets(65536).unwrap(), (0, 65536, 131072),);
    }

    #[test]
    fn real_columns_match_cube_prefix() {
        let point = [e(2), e(3), e(5)];

        let full = eq_table(&point).unwrap();

        let real = real_column_weights(&point, 6).unwrap();

        assert_eq!(real, full[..6]);

        let total: E = real.iter().copied().fold(E::ZERO, |s, w| s + w);

        let padding: E = full[6..].iter().copied().fold(E::ZERO, |s, w| s + w);

        assert_eq!(total + padding, E::ONE,);
    }

    #[test]
    fn padded_boolean_column_excluded() {
        // Boolean index 7 is outside
        // the logical six-column matrix.
        let point = [E::ONE; 3];

        let real = real_column_weights(&point, 6).unwrap();

        assert_eq!(real, vec![E::ZERO; 6],);
    }

    #[test]
    fn last_real_boolean_column_retained() {
        // Index 5 is the final real column.
        let point = [E::ONE, E::ZERO, E::ONE];

        let real = real_column_weights(&point, 6).unwrap();

        assert_eq!(real, [E::ZERO, E::ZERO, E::ZERO, E::ZERO, E::ZERO, E::ONE,],);
    }

    #[test]
    fn invalid_digit_geometry_rejected() {
        assert!(real_column_weights(&[E::ONE; 3], 0).is_err());

        assert!(real_column_weights(&[E::ONE; 3], 9).is_err());

        assert!(real_column_weights(&[E::ONE; 3], 4).is_err());

        assert!(digit_offsets(0).is_err());
    }

    #[test]
    fn attention_count_excludes_padding() {
        let real = 2_u64 * 30720 * 128;
        let padded = 2_u64 * 32768 * 128;

        assert_eq!(real, 7864320);
        assert_eq!(padded, 8388608);
        assert_eq!(padded - real, 524288);
    }
}
