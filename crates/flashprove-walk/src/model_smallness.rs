//! Smallness-test fold list and native RNG execution.
//!
//! Upstream:
//! cp_verify.cpp: tails[g].mats
//! vf_smallness_test_members.inc: transcriptF()
//! blocks/chain/rounds.h: BitsDraw::trits()
//!
//! Commitment reception here is structural.
//! Sample equations must subsequently be discharged.

use flashprove_field::Ext3 as E;
use flashprove_iop::model_plan::ModelPlan;
use flashprove_iop::smallness::{Matrix, Plan};
use flashprove_transcript::RoundKind;

use crate::lookup_levels::LookupState;
use crate::ChainWalk;

#[derive(Debug)]
pub struct SmallnessState {
    pub plan: Plan,
    pub names: Vec<String>,
    pub trits: Vec<i8>,
    pub u3_root: [u8; 32],
    pub digit_root: [u8; 32],
    pub u3_answer: E,
    pub digit_answer: E,
    pub first_slot: u32,
}

fn policy_number(policy: &[u8], key: &str) -> Result<usize, String> {
    let s = std::str::from_utf8(policy).map_err(|_| "SMALLNESS: policy encoding")?;

    let mut found = None;

    for line in s.lines() {
        let mut words = line.split_whitespace();

        if words.next() != Some(key) {
            continue;
        }

        let n = words
            .next()
            .ok_or("SMALLNESS: missing parameter value")?
            .parse::<usize>()
            .map_err(|e| e.to_string())?;

        if found.replace(n).is_some() || words.next().is_some() {
            return Err(format!("SMALLNESS: malformed {key}"));
        }
    }

    found.ok_or_else(|| format!("SMALLNESS: missing {key}"))
}

pub(crate) fn geometry(
    model: &ModelPlan,
    policy: &[u8],
    b_columns: usize,
) -> Result<(Plan, Vec<String>), String> {
    let tau = policy_number(policy, "tau")?;
    let lmb = policy_number(policy, "lmb")?;

    let expected_b = model.table("b-bits-0")?.len;
    if tau != 128 || !matches!(lmb, 13 | 16) || b_columns as u64 != expected_b {
        return Err("SMALLNESS: unsupported reference geometry".into());
    }

    let mut matrices = Vec::new();
    let mut names = Vec::new();

    let mut push = |name: String, rows: u64, cols: u64| {
        names.push(name);

        matrices.push(Matrix {
            rows: rows as usize,
            columns: cols as usize,
        });
    };

    for (i, prefix) in [(0, "af"), (1, "ad")] {
        let m = &model.matrices[i];

        for part in 0..m.parts {
            push(format!("{prefix}{part}"), m.rows, m.columns);
        }
    }

    let ar = &model.matrices[2];

    push("ar".into(), ar.rows, ar.columns);

    push("b".into(), 1_u64 << lmb, b_columns as u64);

    let qa = &model.matrices[3];

    push("qa".into(), qa.rows, qa.columns);

    for name in ["xbO", "xbI"] {
        push(name.into(), model.border.rows, model.border.columns);
    }

    let plan = Plan::new(matrices, tau)?;

    Ok((plan, names))
}

fn message<'a>(
    proof: &'a [u8],
    chain: &ChainWalk,
    at: usize,
    name: &str,
    kind: RoundKind,
    size: usize,
) -> Result<&'a [u8], String> {
    let r = chain.rounds.get(at).ok_or("SMALLNESS: missing round")?;

    if r.round != (at + 1) as u64 || r.name != name || r.kind != kind || r.message_bytes != size {
        return Err(format!(
            "SMALLNESS: unexpected round {}: {}",
            at + 1,
            r.name
        ));
    }

    let end = r
        .message_offset
        .checked_add(size)
        .ok_or("SMALLNESS: message overflow")?;

    proof
        .get(r.message_offset..end)
        .ok_or_else(|| "SMALLNESS: truncated message".into())
}

fn root(proof: &[u8], chain: &ChainWalk, at: usize) -> Result<[u8; 32], String> {
    let raw = message(proof, chain, at, "SEND seed", RoundKind::Seed, 32)?;

    let value: [u8; 32] = raw.try_into().map_err(|_| "SMALLNESS: root encoding")?;

    if !chain.roots.contains(&value) {
        return Err("SMALLNESS: unrecorded commitment".into());
    }

    Ok(value)
}

fn answer(proof: &[u8], chain: &ChainWalk, at: usize) -> Result<E, String> {
    let raw = message(proof, chain, at, "SEND answer", RoundKind::Empty, 24)?;

    E::from_le_bytes(raw).map_err(|_| "SMALLNESS: noncanonical answer".into())
}

/// Direct transcription of the upstream C++
//  bit formula, separate from Draw::trits().
fn upstream_trit(w: u64) -> i8 {
    ((w & 1) as i8) - ((w & (w << 1) & 2) as i8)
}

fn compare_trits(chain: &ChainWalk, round: u64, actual: &[i8]) -> Result<(), String> {
    let mut draw = chain
        .draw(round)
        .ok_or("SMALLNESS: missing reference draw")?;

    for chunk in actual.chunks(32) {
        let mut word = draw.word().map_err(|e| e.to_string())?;

        for &value in chunk {
            if value != upstream_trit(word) {
                return Err("SMALLNESS: trit decoder mismatch".into());
            }

            word >>= 2;
        }
    }

    Ok(())
}

pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    model: &ModelPlan,
    policy: &[u8],
    b_columns: usize,
) -> Result<SmallnessState, String> {
    run_group(proof, chain, state, model, policy, b_columns, 0)
}

/// Feed-forward smallness entry.
///
/// The matrix geometry is shared. G1 has no
/// embedding scalar in its local mask inventory.
pub fn run_group(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    model: &ModelPlan,
    policy: &[u8],
    b_columns: usize,
    model_group: usize,
) -> Result<SmallnessState, String> {
    let layers = policy_number(policy, "L")?;
    if layers % 4 != 0 || model_group >= layers / 4 || chain.label != 0x46524d01 {
        return Err("SMALLNESS: initial segment geometry".into());
    }
    let start_equations = state.equations.len();
    let has_embedding = model.table("xbI@Z_E").is_ok();

    if has_embedding != (model_group == 0) {
        return Err("SMALLNESS: embedding allocation mismatch".into());
    }

    let start_at = state.at;
    let start_slot = state.next_slot;

    state.slots.require_initialized(start_slot as usize)?;

    let (plan, names) = geometry(model, policy, b_columns)?;

    let trit_count = plan.trit_count()?;
    if plan.matrices.len() != names.len() || plan.matrices.len() != 9 {
        return Err("SMALLNESS: matrix inventory".into());
    }

    for (i, m) in plan.matrices.iter().enumerate() {
        println!(
            "MODEL_SMALLNESS_MATRIX index={} name={} rows={} columns={} row_first={} column_first={} equation_first={}",
            i,names[i],
            m.rows,m.columns,
            plan.row_first[i],
            plan.column_first[i],
            plan.equation_first[i],
        );
    }

    println!(
        "MODEL_SMALLNESS_PLAN_OK matrices=9 rows={} columns={} tau={} zz_columns={}",
        plan.matrix_rows,
        plan.matrix_columns,
        plan.tau,
        plan.zz_columns()
    );

    let result = receive(proof, chain, state, plan, names)?;

    if state.at != start_at + 5
        || state.next_slot != start_slot
        || result.first_slot != start_slot
        || state.equations.len() != start_equations
        || result.trits.len() != trit_count
    {
        return Err("SMALLNESS: relative accounting mismatch".into());
    }

    println!(
        "FF_SMALLNESS model_group={} start_round={} next_round={} first_slot={} matrices={} rows={} columns={} trits={} tau={} zz_columns={} u3_length={}",
        model_group,
        start_at + 1,
        state.at + 1,
        result.first_slot,
        result.plan.matrices.len(),
        result.plan.matrix_rows,
        result.plan.matrix_columns,
        result.trits.len(),
        result.plan.tau,
        result.plan.zz_columns(),
        model.total,
    );

    if model_group != 0 && std::env::var_os("FP_MIG01_SMALLNESS_TRACE").is_some() {
        let plan = &result.plan;
        println!(
            "G{model_group}_SMALLNESS_TRACE_PLAN {} {} {} {} {}",
            plan.matrices.len(),
            plan.matrix_rows,
            plan.matrix_columns,
            plan.tau,
            result.trits.len(),
        );
        for (i, (name, matrix)) in result.names.iter().zip(&plan.matrices).enumerate() {
            println!(
                "G{model_group}_SMALLNESS_TRACE_MATRIX {i} {name} {} {} {} {}",
                matrix.rows, matrix.columns, plan.row_first[i], plan.column_first[i],
            );
        }
        for (i, chunk) in result.trits.chunks(4096).enumerate() {
            let digits: String = chunk
                .iter()
                .map(|&t| char::from(b'0' + (t + 1) as u8))
                .collect();
            println!("G{model_group}_SMALLNESS_TRACE_TRITS {} {digits}", i * 4096);
        }
    }

    Ok(result)
}

/// Common SEND/RNG/SEND reception for a
/// caller-derived smallness matrix plan.
///
/// This does not discharge either sample equation.
pub fn receive(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    plan: Plan,
    names: Vec<String>,
) -> Result<SmallnessState, String> {
    if names.len() != plan.matrices.len() {
        return Err("SMALLNESS: matrix name inventory".into());
    }

    let at = state.at;

    // First: U3 commitment and sample answer.
    let u3_root = root(proof, chain, at)?;
    let u3_answer = answer(proof, chain, at + 1)?;

    println!(
        "MODEL_SMALLNESS_U3_RECEIVED seed_round={} answer_round={}",
        at + 1,
        at + 2
    );

    // Second: the actual RNG round.
    message(proof, chain, at + 2, "RNG", RoundKind::Bits, 0)?;

    let count = plan.trit_count()?;

    let mut draw = chain
        .draw((at + 3) as u64)
        .ok_or("SMALLNESS: missing RNG draw")?;

    let trits = draw.trits(count).map_err(|e| e.to_string())?;

    compare_trits(chain, (at + 3) as u64, &trits)?;

    let mut histogram = [0_usize; 3];

    for &t in &trits {
        if !(-1..=1).contains(&t) {
            return Err("SMALLNESS: invalid ternary value".into());
        }

        histogram[(t + 1) as usize] += 1;
    }

    println!(
        "MODEL_SMALLNESS_RNG_OK round={} trits={} negative={} zero={} positive={}",
        at + 3,
        count,
        histogram[0],
        histogram[1],
        histogram[2]
    );

    println!("MODEL_SMALLNESS_TRIT_FORMULA_MATCH count={}", count);

    println!("MODEL_SMALLNESS_RNG_PREFIX={:?}", &trits[..40]);

    // Third: common commitment message
    // containing the ZZ and BZ arrays.
    let digit_root = root(proof, chain, at + 3)?;
    let digit_answer = answer(proof, chain, at + 4)?;

    println!(
        "MODEL_SMALLNESS_DIGITS_RECEIVED seed_round={} answer_round={}",
        at + 4,
        at + 5
    );

    // Check the next round without consuming it.
    message(proof, chain, at + 5, "LKP shift", RoundKind::Algebraic, 0)?;

    state.at += 5;

    println!(
        "MODEL_SMALLNESS_READY next_round={} first_slot={}",
        state.at + 1,
        state.next_slot
    );

    println!("MODEL_SMALLNESS_SCOPE=RNG_RECONSTRUCTED_SAMPLE_EQUATIONS_PENDING");

    Ok(SmallnessState {
        plan,
        names,
        trits,
        u3_root,
        digit_root,
        u3_answer,
        digit_answer,
        first_slot: state.next_slot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_upstream_trit_mapping() {
        assert_eq!((0..4).map(upstream_trit).collect::<Vec<_>>(), [0, 1, 0, -1]);
    }

    #[test]
    fn exhaustive_byte_trit_mapping() {
        for w in 0_u64..256 {
            for j in 0..4 {
                let b = w >> (2 * j);

                let expected = match b & 3 {
                    1 => 1,
                    3 => -1,
                    _ => 0,
                };

                assert_eq!(upstream_trit(b), expected);
            }
        }
    }

    #[test]
    fn exact_reference_fold_geometry() {
        let p = Plan::new(
            [
                (8192, 247),
                (8192, 247),
                (8192, 247),
                (4096, 160),
                (4096, 14),
                (8192, 2048),
                (8192, 96),
                (8192, 20),
                (8192, 20),
            ]
            .into_iter()
            .map(|(rows, columns)| Matrix { rows, columns })
            .collect(),
            128,
        )
        .unwrap();

        assert_eq!(p.matrix_rows, 65536);
        assert_eq!(p.matrix_columns, 3099);
        assert_eq!(p.zz_columns(), 131072);
        assert_eq!(p.trit_count().unwrap(), 396672);

        assert_eq!(
            p.column_first,
            [0, 247, 494, 741, 901, 915, 2963, 3059, 3079, 3099]
        );
    }

    #[test]
    fn invalid_policy_parameters_rejected() {
        assert!(policy_number(b"tau 128\n", "tau").is_ok());

        for p in [
            &b"tau 128\ntau 128\n"[..],
            &b"tau\n"[..],
            &b"tau invalid\n"[..],
            &b"tau 128 extra\n"[..],
        ] {
            assert!(policy_number(p, "tau").is_err());
        }
    }
}
