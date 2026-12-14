//! Actual U3 functional inventory for G0.
//!
//! Upstream:
//! vf_attention_shape.h: blockRows, longPhi
//! vf_layers_check.inc: addFun, laterPhi
//! vf_smallness_test_members.inc: objectsF
//!
//! Read equations include their final batching
//! powers. No second batching is required.

use flashprove_field::Ext3 as E;
use flashprove_iop::lookup_tables::eq_table;
use flashprove_iop::model_plan::ModelPlan;
use flashprove_iop::smallness::Plan;
use flashprove_iop::smallness_reads::{self, Functional, Reads};

use crate::model_gated::GatedState;
use crate::model_smallness::SmallnessState;
use crate::model_smallness_claims::SmallnessClaims;
use crate::model_token::TokenState;

fn last(point: &[E], n: usize) -> Result<&[E], String> {
    let first = point
        .len()
        .checked_sub(n)
        .ok_or("MODEL_READS: point length")?;

    Ok(&point[first..])
}

/// longPhi(p, ls=2, lt=6).
pub fn long_phi(point: &[E]) -> Result<Vec<E>, String> {
    if !matches!(point.len(), 8 | 16) {
        return Err("MODEL_READS: long point length".into());
    }

    let ls = if point.len() == 8 { 2 } else { 6 };
    let feature = eq_table(&point[..ls])?;
    let token = eq_table(&point[ls..])?;

    let mut out = Vec::with_capacity(1 << point.len());

    for &a in &feature {
        for &b in &token {
            out.push(a * b);
        }
    }

    Ok(out)
}

fn short_phi(point: &[E]) -> Result<Vec<E>, String> {
    if !matches!(point.len(), 6 | 10) {
        return Err("MODEL_READS: short point length".into());
    }

    Ok(eq_table(point)?)
}

pub fn long_point(feature: &[E], token: &[E]) -> Result<Vec<E>, String> {
    if !matches!((feature.len(), token.len()), (2, 6) | (6, 10)) {
        return Err("MODEL_READS: combined point shape".into());
    }

    let mut out = feature.to_vec();

    out.extend_from_slice(token);

    Ok(out)
}

pub struct Points<'a> {
    /// Coordinates within a lookup tree, excluding the tree selector.
    pub tree_key: &'a [E],
    pub tokens: &'a TokenState,
    pub gated: &'a GatedState,
    pub bits0: &'a [E],
    pub bits1: &'a [E],
    pub pin: &'a [E],
}

/// Matrix indices follow tails[g].mats:
/// af0, af1, af2, ad0, ar, b, qa, xbO, xbI.
fn family(name: &str) -> Result<(usize, usize), String> {
    if name.starts_with("af@") {
        Ok((0, 3))
    } else if name.starts_with("ad@") {
        Ok((3, 1))
    } else if name.starts_with("ar@") {
        Ok((4, 1))
    } else if name.starts_with("b-") {
        Ok((5, 1))
    } else if name.starts_with("qa@") {
        Ok((6, 1))
    } else if name.starts_with("xbO@") {
        Ok((7, 1))
    } else if name.starts_with("xbI@") {
        Ok((8, 1))
    } else {
        Err(format!("MODEL_READS: unknown family {name}"))
    }
}

fn coefficients(name: &str, p: &Points<'_>, ls: usize, lt: usize) -> Result<Vec<E>, String> {
    let la = ls + lt;
    let z = last(p.tree_key, la)?;

    match name {
        "b-bits-0" => Ok(p.bits0.to_vec()),
        "b-bits-1" => Ok(p.bits1.to_vec()),
        "b-pin" => Ok(p.pin.to_vec()),
        _ => {
            let (_, suffix) = name
                .split_once('@')
                .ok_or("MODEL_READS: missing point name")?;

            match suffix {
                "Z" => long_phi(z),

                "zt" => short_phi(&z[ls..]),

                "Z_V" => long_phi(last(&p.tokens.norm.point, la)?),

                "P_V" => short_phi(&p.tokens.pv),

                "r_tV" => short_phi(&p.tokens.tv.point),

                "rt" => short_phi(&p.tokens.tt.point),

                "Z_E" => long_phi(&p.tokens.ze),

                "Y" => long_phi(&long_point(&z[..ls], &p.tokens.tt.point)?),

                "Z_a" => long_phi(last(&p.gated.h1.point, la)?),

                "Z_b" => long_phi(last(&p.gated.h2.point, la)?),

                _ => Err(format!("MODEL_READS: unknown point {suffix}")),
            }
        }
    }
}

fn add_family(
    out: &mut Vec<Functional>,
    plan: &Plan,
    name: &str,
    first: usize,
    length: usize,
    phi: &[E],
) -> Result<(), String> {
    let (m0, parts) = family(name)?;

    if phi.is_empty() {
        return Err("MODEL_READS: empty functional".into());
    }

    let mut at = first;

    for part in 0..parts {
        let mu = m0 + part;

        let m = plan.matrices.get(mu).ok_or("MODEL_READS: missing matrix")?;

        if m.rows % phi.len() != 0 {
            return Err("MODEL_READS: functional run shape".into());
        }

        let n = m
            .columns
            .checked_mul(m.rows / phi.len())
            .ok_or("MODEL_READS: table size overflow")?;

        out.push(Functional {
            name: format!("{name}.{part}"),
            matrix: mu,
            first: at,
            phi: phi.to_vec(),
        });

        at = at
            .checked_add(n)
            .ok_or("MODEL_READS: table offset overflow")?;
    }

    if at.checked_sub(first) != Some(length) {
        return Err(format!("MODEL_READS: family coverage {name}"));
    }

    Ok(())
}

pub fn inventory(
    model: &ModelPlan,
    small: &Plan,
    points: &Points<'_>,
) -> Result<Vec<Functional>, String> {
    let has_embedding = model.table("xbI@Z_E").is_ok();

    let model_group = usize::from(!has_embedding);

    let expected_families = 21 - model_group;

    let expected_functions = 31 - model_group;

    let lt = points.tokens.tt.point.len();
    let ls = model.s2.trailing_zeros() as usize;
    if !matches!((ls, lt), (2, 6) | (6, 10))
        || points.tree_key.len() < ls + lt
        || !model.s2.is_power_of_two()
    {
        return Err("MODEL_READS: key geometry".into());
    }

    if model.order.len() != expected_families
        || small.matrices.len() != 9
        || (has_embedding && points.tokens.ze.len() != ls + lt)
        || (!has_embedding && !points.tokens.ze.is_empty())
    {
        return Err("MODEL_READS: reference inventory shape".into());
    }

    let mut functions = Vec::new();
    let mut next = 0_usize;

    for name in &model.order {
        let table = model.table(name)?;

        let first = usize::try_from(table.first).map_err(|_| "MODEL_READS: table offset")?;

        let length = usize::try_from(table.len).map_err(|_| "MODEL_READS: table length")?;

        if first != next {
            return Err("MODEL_READS: table allocation gap".into());
        }

        let phi = coefficients(name, points, ls, lt)?;

        let before = functions.len();

        add_family(&mut functions, small, name, first, length, &phi)?;

        next = next
            .checked_add(length)
            .ok_or("MODEL_READS: allocation overflow")?;

        println!(
            "MODEL_FUNCTIONAL_FAMILY name={} first={} length={} run={} parts={}",
            name,
            first,
            length,
            phi.len(),
            functions.len() - before,
        );
    }

    if next != model.total as usize || functions.len() != expected_functions {
        return Err("MODEL_READS: incomplete inventory".into());
    }

    println!(
        "MODEL_FUNCTIONAL_INVENTORY_OK families={} functions={} entries={}",
        expected_families, expected_functions, model.total,
    );

    println!(
        "FF_FUNCTIONAL_INVENTORY model_group={} families={} functions={} entries={} embedding={}",
        model_group,
        expected_families,
        expected_functions,
        model.total,
        usize::from(has_embedding),
    );

    Ok(functions)
}

pub fn run(
    model: &ModelPlan,
    small: &SmallnessState,
    claims: &SmallnessClaims,
    points: Points<'_>,
) -> Result<Reads, String> {
    let functions = inventory(model, &small.plan, &points)?;

    let has_embedding = model.table("xbI@Z_E").is_ok();

    let model_group = usize::from(!has_embedding);

    let expected_reads = crate::model_smallness_claims::functional_read_count(model)?;

    let expected_entries = model.total as usize;

    let reads = smallness_reads::build(
        &small.plan,
        &functions,
        &small.trits,
        claims.chi,
        claims.plan.total,
        model.total as usize,
    )?;

    let mut read_count = [0_usize; 9];
    let mut entry_count = [0_usize; 9];

    for r in &reads.rows {
        read_count[r.matrix] += 1;
        entry_count[r.matrix] += r.u3_indices.len();

        if r.u3_weights.len() != r.u3_indices.len() || r.u3_weights.contains(&E::ZERO) {
            return Err("MODEL_READS: invalid U3 coefficients".into());
        }

        let expected = small.plan.row_first[r.matrix] + r.segment * r.zz_low.len();

        if r.zz_first != expected {
            return Err("MODEL_READS: digit run offset".into());
        }
    }

    for mu in 0..9 {
        println!(
            "MODEL_FUNCTIONAL_MATRIX index={} name={} reads={} entries={}",
            mu, small.names[mu], read_count[mu], entry_count[mu],
        );
    }

    if reads.rows.len() != claims.plan.reads
        || reads.rows.len() != expected_reads
        || reads.covered_entries != expected_entries
        || entry_count.iter().sum::<usize>() != expected_entries
        || reads.combination_weights.len() != 128
    {
        return Err("MODEL_READS: coverage accounting".into());
    }

    let first = claims.plan.total + small.plan.equation_first[9];

    let next = first + reads.rows.len() * small.plan.step;

    if reads.next_exponent != next {
        return Err("MODEL_READS: exponent accounting".into());
    }

    for (q, r) in reads.rows.iter().enumerate() {
        if r.exponent != first + q * small.plan.step {
            return Err("MODEL_READS: exponent order".into());
        }
    }

    println!(
        "MODEL_FUNCTIONAL_EXPONENTS first={} last={} next={} step={}",
        first,
        reads.rows.last().unwrap().exponent,
        next,
        small.plan.step,
    );

    println!(
        "MODEL_FUNCTIONAL_READS_OK functions={} reads={} entries={} gaps=0 overlaps=0 zero_weights=0",
        functions.len(),
        reads.rows.len(),
        reads.covered_entries,
    );

    println!("MODEL_FUNCTIONAL_SCOPE=ALL_READ_EQUATIONS_CONSTRUCTED_PHYSICAL_BINDING_PENDING");

    println!(
        "FF_FUNCTIONAL_READS model_group={} functions={} reads={} entries={} first_exponent={} next_exponent={} step={}",
        model_group,
        functions.len(),
        reads.rows.len(),
        reads.covered_entries,
        first,
        reads.next_exponent,
        small.plan.step,
    );

    Ok(reads)
}

pub(crate) fn trace_body(
    group: &str,
    small: &SmallnessState,
    claims: &SmallnessClaims,
    reads: &Reads,
) {
    trace_reads(group, small, &claims.ties, reads);
}

pub(crate) fn trace_reads(
    group: &str,
    small: &SmallnessState,
    ties: &[flashprove_iop::smallness_ties::MatrixTie],
    reads: &Reads,
) {
    let emit = |kind: &str, values: &[E]| {
        for &value in values {
            let [a, b, c] = value.0.map(flashprove_field::Fp::value);
            println!("{group}_READ_VALUE {kind} {a} {b} {c}");
        }
    };
    let plane_width = small.plan.matrix_rows;
    emit("combination", &reads.combination_weights);
    for tie in ties {
        println!(
            "{group}_READ_TIE {} {} {} {} {} {} {}",
            tie.matrix,
            tie.first_exponent,
            tie.zz_first,
            plane_width + tie.zz_first,
            tie.low_weights.len(),
            tie.symbol_rows.len(),
            tie.symbol_columns.len(),
        );
        emit("constant", &[tie.constant]);
        emit("low", &tie.low_weights);
        emit("high", &tie.high_weights);
        emit("symbol_row", &tie.symbol_rows);
        emit("symbol_col", &tie.symbol_columns);
    }
    for (i, read) in reads.rows.iter().enumerate() {
        println!(
            "{group}_READ_ROW {i} {} {} {} {} {} {} {}",
            read.matrix,
            read.segment,
            read.exponent,
            read.zz_first,
            plane_width + read.zz_first,
            read.zz_low.len(),
            read.u3_indices.len(),
        );
        emit("constant", &[read.constant]);
        emit("low", &read.zz_low);
        emit("high", &read.zz_high);
        for (&index, &value) in read.u3_indices.iter().zip(&read.u3_weights) {
            let [a, b, c] = value.0.map(flashprove_field::Fp::value);
            println!("{group}_READ_U3 {index} {a} {b} {c}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;
    use flashprove_iop::smallness::Matrix;

    fn e(n: u64) -> E {
        E::from_base(Fp::from_canonical(n).unwrap())
    }

    #[test]
    fn exact_long_phi_tensor_product() {
        let point = [e(2), e(3), e(5), e(7), e(11), e(13), e(17), e(19)];

        assert_eq!(long_phi(&point).unwrap(), eq_table(&point).unwrap());
    }

    #[test]
    fn exact_long_phi_boolean_rows() {
        for n in 0..256 {
            let point: Vec<_> = (0..8).rev().map(|b| e((n >> b) & 1)).collect();

            let phi = long_phi(&point).unwrap();

            for (i, &w) in phi.iter().enumerate() {
                assert_eq!(w, if i == n as usize { E::ONE } else { E::ZERO });
            }
        }
    }

    #[test]
    fn exact_long_point_order() {
        let z = long_point(&[e(2), e(3)], &[e(5), e(7), e(11), e(13), e(17), e(19)]).unwrap();

        assert_eq!(z, [e(2), e(3), e(5), e(7), e(11), e(13), e(17), e(19)]);
    }

    #[test]
    fn exact_matrix_family_mapping() {
        assert_eq!(family("af@Z").unwrap(), (0, 3));
        assert_eq!(family("ad@zt").unwrap(), (3, 1));
        assert_eq!(family("ar@rt").unwrap(), (4, 1));
        assert_eq!(family("b-pin").unwrap(), (5, 1));
        assert_eq!(family("qa@Z").unwrap(), (6, 1));
        assert_eq!(family("xbO@Z").unwrap(), (7, 1));
        assert_eq!(family("xbI@Y").unwrap(), (8, 1));

        assert!(family("bad").is_err());
    }

    #[test]
    fn exact_part_offsets() {
        let p = Plan::new(
            vec![
                Matrix {
                    rows: 8,
                    columns: 3,
                },
                Matrix {
                    rows: 8,
                    columns: 3,
                },
                Matrix {
                    rows: 8,
                    columns: 3,
                },
            ],
            4,
        )
        .unwrap();

        let mut f = Vec::new();

        add_family(&mut f, &p, "af@Z", 100, 18, &[E::ONE; 4]).unwrap();

        assert_eq!(f.len(), 3);
        assert_eq!(f[0].first, 100);
        assert_eq!(f[1].first, 106);
        assert_eq!(f[2].first, 112);

        assert_eq!(f[2].matrix, 2);
    }

    #[test]
    fn malformed_functionals_rejected() {
        assert!(long_phi(&[E::ONE; 7]).is_err());

        assert!(short_phi(&[E::ONE; 5]).is_err());

        assert!(long_point(&[E::ONE; 3], &[E::ONE; 6]).is_err());
    }
}
