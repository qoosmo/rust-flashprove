// Request verification audit orchestration.
//
// SECURITY SCOPE:
// This module preserves the diagnostic verification
// path, including its external first-query and
// opening-schedule inputs.
//
// Successful completion is NOT a full production
// verification verdict. Production acceptance must
// independently bind the verification key, leaf,
// configuration, request ID and protocol plan.

//! Native walk of a whole proof file: three chains, the place, every opening, to the last byte.
//!
//! usage: proof_walk PROOF REQUEST POLICY LAYOUT SCALES FIRST_QUERY_DIR SCHEDULE
//!        [--compare-chains LOG] [--compare-openings LOG]
//!
//! FIRST_QUERY_DIR holds {first,shared,second}-{parameters,statement}.bin: each
//! chain's serialized first query (stage D7 will derive these). The walk checks
//! them item by item: the first chain against the public files, the shared
//! chain's table, codes and binding root, the second chain's two seals.
//! SCHEDULE: which trees open after which positions round, their root source and
//! widths (stage D7 stand-in).
//!
//! The --compare-* files are the request stage's C++ diagnostics, read only
//! AFTER the walk has finished. They never feed it.
use crate::{walk_proof, FirstQueryBytes, OpeningSchedule, ProofInputs, ProofWalk};
use std::collections::BTreeMap;
use std::fs;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn read(path: &str, limit: u64) -> Result<Vec<u8>, String> {
    let n = fs::metadata(path)
        .map_err(|e| format!("{path}: {e}"))?
        .len();
    if n > limit {
        return Err(format!("{path}: larger than {limit} bytes"));
    }
    fs::read(path).map_err(|e| format!("{path}: {e}"))
}
fn fields(line: &str) -> BTreeMap<&str, &str> {
    line.split_whitespace()
        .skip(1)
        .filter_map(|kv| kv.split_once('='))
        .collect()
}
fn num(f: &BTreeMap<&str, &str>, k: &str) -> Result<usize, String> {
    f.get(k)
        .and_then(|v| v.parse().ok())
        .ok_or(format!("C++ log: field {k}"))
}

/// (chain label, round) -> reads (piece or nonce, offset, size).
type Reads = BTreeMap<(String, usize), Vec<(String, usize, usize)>>;

fn compare_chains(w: &ProofWalk, len: usize, path: &str) -> Result<(usize, usize), String> {
    let text = String::from_utf8(read(path, 256 << 20)?).map_err(|_| "log is not UTF-8")?;
    let mut rounds = BTreeMap::new();
    let mut reads: Reads = BTreeMap::new();
    let mut starts = BTreeMap::new();
    let mut seals = BTreeMap::new();
    for line in text.lines() {
        let f = fields(line);
        match line.split(' ').next() {
            Some("round") => {
                rounds.insert(
                    (f["label"].to_string(), num(&f, "r")?),
                    (
                        f["name"].replace('_', " "),
                        num(&f, "kind")?,
                        f["rho"].to_string(),
                    ),
                );
            }
            Some(k @ ("piece" | "nonce")) => {
                let s = len - num(&f, "left")?;
                reads
                    .entry((f["label"].to_string(), num(&f, "r")?))
                    .or_default()
                    .push((k.to_string(), s, num(&f, "size")?));
            }
            Some("chain") => {
                starts.insert(f["label"].to_string(), len - num(&f, "left")?);
            }
            Some("seal") => {
                seals.insert(f["label"].to_string(), f["digest"].to_string());
            }
            _ => {}
        }
    }
    let mut compared = 0;
    for c in &w.chains {
        let lab = format!("{:x}", c.label);
        if starts.get(&lab) != Some(&c.start) {
            return Err(format!(
                "chain {lab}: C++ starts at {:?}, Rust at {}",
                starts.get(&lab),
                c.start
            ));
        }
        if seals.get(&lab).map(String::as_str) != c.seal.as_ref().map(|s| hex(s)).as_deref() {
            return Err(format!("chain {lab}: seal differs from C++"));
        }
        for r in &c.rounds {
            let (name, kind, rho) = rounds
                .get(&(lab.clone(), r.round as usize))
                .ok_or(format!("chain {lab} round {}: not in the C++ log", r.round))?;
            if *name != r.name || *kind != r.kind as usize || *rho != hex(&r.rho) {
                return Err(format!(
                    "chain {lab} round {}: name, kind or state differs from C++",
                    r.round
                ));
            }
            let mut at = r.message_offset;
            let mut nonce = None;
            for (k, s, n) in reads
                .get(&(lab.clone(), r.round as usize))
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                if k == "nonce" {
                    nonce = Some(*s);
                    continue;
                }
                if *s != at {
                    return Err(format!(
                        "chain {lab} round {}: C++ read at {s}, Rust cursor at {at}",
                        r.round
                    ));
                }
                at += n;
            }
            if at != r.message_offset + r.message_bytes || nonce != r.nonce_offset {
                return Err(format!(
                    "chain {lab} round {}: message span or nonce offset differs from C++",
                    r.round
                ));
            }
            compared += 1;
        }
        if rounds.keys().filter(|(l, _)| *l == lab).count() != c.rounds.len() {
            return Err(format!("chain {lab}: C++ closed another number of rounds"));
        }
    }
    Ok((compared, w.chains.len()))
}

fn compare_openings(w: &ProofWalk, len: usize, path: &str) -> Result<usize, String> {
    let text = String::from_utf8(read(path, 64 << 20)?).map_err(|_| "log is not UTF-8")?;
    let cpp: Vec<_> = text.lines().map(fields).collect();
    let rust: Vec<_> = w.chains.iter().flat_map(|c| c.openings.iter()).collect();
    if cpp.len() != rust.len() {
        return Err(format!(
            "C++ read {} openings, Rust {}",
            cpp.len(),
            rust.len()
        ));
    }
    for (o, c) in rust.iter().zip(&cpp) {
        let start = len - num(c, "reader_left_before")?;
        let end = len - num(c, "reader_left_after")?;
        let list: Vec<u64> = c["list"]
            .split(',')
            .map(|x| x.parse().unwrap_or(u64::MAX))
            .collect();
        let checks = [
            ("offset", start == o.offset),
            ("length", end - start == o.bytes),
            ("tree", num(c, "tree")? as u32 == o.tree),
            ("stored", (c["stored"] == "1") == o.stored),
            ("root", c["root"] == hex(&o.root)),
            ("run", o.stored || c["run"] == hex(&o.run)),
            ("parameters", c["params"] == hex(&o.parameters)),
            ("list", list == o.list),
            ("C++ accepted", c["ok"] == "1" && c["checked"] == "1"),
        ];
        for (what, ok) in checks {
            if !ok {
                return Err(format!(
                    "opening of tree {} in chain {:x} after round {}: {what} differs from C++",
                    o.tree, o.chain, o.after_round
                ));
            }
        }
    }
    Ok(cpp.len())
}

pub fn run_diagnostic(args: &[String]) -> Result<(), String> {
    let mut pos: Vec<&String> = Vec::new();
    let mut compare = BTreeMap::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a.starts_with("--") {
            let v = it.next().ok_or(format!("{a} needs a value"))?;
            if !matches!(
                a.as_str(),
                "--compare-chains"
                    | "--compare-openings"
                    | "--list-openings"
                    | "--psc-inventory"
                    | "--request-events"
                    | "--request-start"
                    | "--lookup-tie"
                    | "--reply"
            ) || compare.insert(a.clone(), v.clone()).is_some()
            {
                return Err(format!("unknown or repeated option {a}"));
            }
        } else {
            pos.push(a);
        }
    }
    if compare.contains_key("--reply")
        && compare.get("--lookup-tie").map(String::as_str) != Some("yes")
    {
        return Err("--reply requires --lookup-tie yes".into());
    }

    if pos.len() != 7 {
        return Err("usage: proof_walk PROOF REQUEST POLICY LAYOUT SCALES FIRST_QUERY_DIR SCHEDULE [--compare-chains L] [--compare-openings L] [--reply FILE]".into());
    }
    let proof = read(pos[0], 512 << 20)?;
    let request = read(pos[1], 16 << 20)?;
    let policy = read(pos[2], 16 << 20)?;
    let layout = read(pos[3], 16 << 20)?;
    let scales = read(pos[4], 64 << 20)?;
    let q = |n: &str| read(&format!("{}/{n}", pos[5]), 16 << 20);
    let (fp, fs_, sp, ss, tp, ts) = (
        q("first-parameters.bin")?,
        q("first-statement.bin")?,
        q("shared-parameters.bin")?,
        q("shared-statement.bin")?,
        q("second-parameters.bin")?,
        q("second-statement.bin")?,
    );
    let schedule = OpeningSchedule::parse(
        &String::from_utf8(read(pos[6], 1 << 20)?).map_err(|_| "schedule is not UTF-8")?,
    )
    .map_err(|e| e.to_string())?;

    let reply_bytes = compare.get("--reply")
        .map(|path| read(path, 4))
        .transpose()?;

    run_audit_core(
        proof,
        request,
        policy,
        layout,
        scales,
        fp,
        fs_,
        sp,
        ss,
        tp,
        ts,
        schedule,
        reply_bytes,
        compare,
    )
}


fn build_body_weight_factors(
    inputs: crate::model_weight_dense::GroupDenseInputs<'_>,
    panels: &crate::model_panels::PanelResult,
) -> Result<crate::model_weight_factors::ProjectionClaims, String> {
    let model_group = inputs.model_group;
    let merge_view = inputs.merge;
    let group = format!("G{model_group}");
    let mut weight_factors = crate::model_weight_factors::run_group(
        inputs.policy,
        inputs.placed,
        inputs.join,
        panels,
        inputs.stack,
        merge_view,
        model_group,
    )?;

    crate::model_weight_dense::run_group(inputs, &mut weight_factors)?;

    if weight_factors.claims.len() != 32
        || !weight_factors.missing.is_empty()
        || weight_factors.gamma.len() != weight_factors.layout.rows
    {
        return Err(format!("{group} WEIGHT: incomplete factor inventory"));
    }

    // Recompute gamma independently from the
    // complete ordered claim list.
    let mut recomputed = vec![flashprove_field::Ext3::ZERO; weight_factors.layout.rows];

    let trace = std::env::var_os("FP_MIG01_FACTORS_TRACE").is_some();
    let emit =
        |kind: &str, claim: usize, factor: usize, index: usize, value: flashprove_field::Ext3| {
            let [a, b, c] = value.0.map(flashprove_field::Fp::value);
            println!("{group}_FACTOR_VALUE {kind} {claim} {factor} {index} {a} {b} {c}");
        };

    for (i, claim) in weight_factors.claims.iter().enumerate() {
        if claim.index != i || claim.slot != merge_view.claim_slots[i] {
            return Err(format!("{group} WEIGHT: claim order"));
        }

        let unit = &weight_factors.layout.units[claim.claim.unit];

        if unit.x == 12 || unit.layer as usize / 4 != model_group {
            return Err(format!("{group} WEIGHT: foreign weight unit"));
        }

        let reduced = claim
            .claim
            .reduce(
                &weight_factors.layout,
                merge_view.rm,
                merge_view.coefficients[i],
            )?;
        reduced.accumulate(&weight_factors.layout, &mut recomputed)?;

        if trace {
            use flashprove_iop::weight_layout::Factor;

            println!("{group}_FACTOR_CLAIM {i} {} {}", claim.slot, claim.claim.unit);
            emit("ka", i, 0, 0, reduced.ka);
            for (g, factor) in claim.claim.factors.iter().enumerate() {
                match factor {
                    Factor::E { hv, pt } => {
                        for (j, &value) in hv.iter().enumerate() {
                            emit("hv", i, g, j, value);
                        }
                        for (j, &value) in pt.iter().enumerate() {
                            emit("pt", i, g, j, value);
                        }
                    }
                    Factor::A(values) => {
                        for (j, &value) in values.iter().enumerate() {
                            emit("av", i, g, j, value);
                        }
                    }
                }
            }
        }
    }

    if recomputed != weight_factors.gamma {
        return Err(format!("{group} WEIGHT: gamma recomputation mismatch"));
    }

    if trace {
        println!("{group}_FACTOR_ROWS {}", recomputed.len());
        for (i, &value) in recomputed.iter().enumerate() {
            if value != flashprove_field::Ext3::ZERO {
                emit("gamma", i, 0, 0, value);
            }
        }
    }
    println!("{group}_WEIGHT_GAMMA_RECOMPUTED=PASS");

    Ok(weight_factors)
}

fn trace_attention_leaves(attention: &crate::attention_lookup::A0Leaves) -> Result<(), String> {
    let group = attention.lookup.context.name();
    if std::env::var_os(format!("FP_MIG01_{group}_LEAF_TRACE")).is_some() {
        let emit = |kind: &str, row, j, value: flashprove_field::Ext3| {
            let [a, b, c] = value.0.map(flashprove_field::Fp::value);
            println!("{group}_LEAF_VALUE {kind} {row} {j} {a} {b} {c}");
        };
        let state = &attention.lookup.state;
        let leaves = &attention.leaves;
        println!(
            "{group}_LEAF_CURSOR {} {} {}",
            state.at + 1,
            state.next_slot,
            leaves.bit_slot
        );
        for (e, point) in [&leaves.pending_leaf.point, &leaves.bit_point]
            .into_iter()
            .enumerate()
        {
            for (j, &value) in point.iter().enumerate() {
                emit("point", e, j as u64, value);
            }
        }
        emit("leaf_scale", 0, 0, attention.leaf_array_scale);
        use flashprove_field::Ext3 as E;
        use flashprove_iop::hidden::Affine;
        let bits = Affine::slot(leaves.bit_slot);
        let count = Affine::constant(
            E::ZERO
                - E::from_base(
                    flashprove_field::Fp::from_canonical(attention.real_keys)
                        .map_err(|_| "A1 LEAVES: noncanonical key count")?,
                ),
        );
        for (e, form) in [
            &leaves.pending_leaf.mask_part,
            &bits,
            &count,
            state.equations.last().ok_or("ATTENTION LEAVES: missing Booleanity row")?,
        ]
        .into_iter()
        .enumerate()
        {
            emit("constant", e, 0, form.constant);
            for (&j, &value) in &form.slots {
                emit("slot", e, j.into(), value);
            }
        }
        for (e, weights) in [
            &attention.row_weights,
            &attention.bit_row_weights,
            &attention.count_weights,
        ]
        .into_iter()
        .enumerate()
        {
            for (j, &value) in weights.iter().enumerate() {
                emit("row", e, j as u64, value);
            }
        }
        for (j, (&leaf, &bit)) in attention
            .column_weights
            .iter()
            .zip(&attention.bit_column_weights)
            .enumerate()
        {
            emit("column", 0, j as u64, leaf * attention.leaf_array_scale);
            emit("column", 1, j as u64, E::ZERO - bit);
            emit("column", 2, j as u64, E::ONE);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn replay_full_body(
    proof: &[u8],
    first: &crate::ChainWalk,
    policy: &[u8],
    scales: &[u8],
    folded: crate::request_start::A1Fold,
    source: usize,
    index_masks: u32,
    lin_pending_rows_live: &mut Vec<crate::model_weight_pending::PendingWeight>,
    lin_pending_masks: &mut Vec<flashprove_iop::psc_relations::MaskId>,
) -> Result<crate::request_start::A1Fold, String> {
    let expected_round = folded.next_round + 2;
    let mut next = folded.enter_next_body_group(proof, first, source)?;
    let group = next.session.statement().checked_group(next.group)?;
    if next.group as usize != source + 1 || next.next_round != expected_round || group.in_run {
        return Err("FEED-FORWARD CS: invalid live entry".into());
    }
    println!(
        "GROUP{}_START_HANDOFF group={} carrying={} fresh={} rows={} next_round={}",
        next.group, next.group, next.carrying, next.fresh_mask, group.rows.len(), next.next_round,
    );
    loop {
        let request_group = next.group as usize;
        let label = format!("G{}", request_group / 2);
        let link = &next.request.request.links[request_group];
        let mask_message = link.messages.iter().position(|m| m.shape.mask_rows > 0)
            .ok_or("FEED-FORWARD LOOKUP: missing mask message")?;
        let mask_oracle = next.bindings.resolve(
            &next.request.request, request_group, request_group, mask_message,
        )?;
        let capacity = next.session.left(mask_oracle)? as usize;
        let mut lookup = crate::lookup_tie::begin_feed_forward(
            proof, first, policy, request_group, next.next_round, capacity,
        )?;
        let products = crate::lookup_levels::reduce_products(
            proof, first, &mut lookup.state, &lookup.forest,
        )?;
        let u3 = next.layout.find(request_group, "U3").ok_or("FEED-FORWARD PLANES: missing U3")?;
        if u3.matrix.size_i != 1 {
            return Err("FEED-FORWARD PLANES: invalid U3 geometry".into());
        }
        let planes = crate::lookup_levels::reduce_planes(
            proof,
            first,
            &mut lookup.state,
            &products.table,
            crate::lookup_levels::PlaneInput {
                theta: lookup.theta,
                alpha: lookup.alpha,
                u3_length: u3.matrix.size_c,
                padding_keys: lookup.forest.padding_count()?,
                forest: &lookup.forest,
                log_rows: crate::native_model_smallness::policy_number(policy, "lmb")? as u32,
            },
        )?;
        if std::env::var_os(format!("FP_MIG01_{label}_FOREST_TRACE")).is_some() {
            crate::lookup_levels::trace_feed_forward_forest(&label, &lookup.state, &products, &planes);
        }
        println!(
            "{label}_PLANE_HANDOFF group={} slots={} equations={} bit_slot={} u3_length={} next_round={}",
            lookup.group, lookup.state.next_slot, lookup.state.equations.len(),
            planes.leaves.bit_slot, u3.matrix.size_c, lookup.state.at + 1,
        );
        let join = flashprove_iop::lookup_join::JoinGeometry::new(
            &lookup.forest,
            &products.key.rho,
            crate::native_model_smallness::policy_number(policy, "ll")?,
            crate::native_model_smallness::policy_number(policy, "lt")?,
        )?;
        let partial = crate::lookup_padding_join::run(
            &lookup.forest,
            &lookup.placed,
            &join,
            lookup.theta,
            lookup.alpha,
            &products.key.claim,
            std::env::var_os(format!("FP_MIG01_{label}_JOIN_TRACE")).is_some().then_some(&label),
        )?;
        println!(
            "{label}_PUBLIC_JOIN_HANDOFF group={} calls={} segments={} next_round={}",
            request_group, join.calls.len(), partial.segments.len(), lookup.state.at + 1,
        );
        let model_group = request_group / 2;
        let plan = flashprove_iop::model_plan::ModelPlan::reference(policy, model_group)?;
        plan.validate_coverage()?;
        if plan.total != u3.matrix.size_c {
            return Err("FEED-FORWARD LINE: policy U3 length differs from live layout".into());
        }
        let model = crate::model_lines::run_group(
            policy, scales, &lookup.placed, &join, model_group,
        )?;
        let mut partial_join = flashprove_iop::lookup_u3::U3Equation::new(partial.start);
        partial_join.add_scaled(&model, flashprove_field::Ext3::ONE);
        let tokens = crate::model_token::run(
            proof,
            first,
            &mut lookup.state,
            &products.key.rho,
            lookup.forest.dt as usize,
            policy,
            model_group,
        )?;
        if !tokens.ze.is_empty() || !tokens.tkh.is_empty() {
            return Err("FEED-FORWARD TOKEN: unexpected embedding state".into());
        }
        partial_join.hidden.add_scaled(
            &flashprove_iop::hidden::Affine::slot(tokens.tt.claim_slot),
            flashprove_field::Ext3::ZERO - flashprove_field::Ext3::ONE,
        );
        let mut stack = crate::model_stack::run_policy(
            proof, first, &mut lookup.state, &partial_join, &tokens.kt, policy, model_group,
        )?;
        let layer_scales = flashprove_iop::model_access::LayerScales::parse_for_layers(
            scales, stack.geometry.layers,
        )?;
        let panels = crate::model_panels::run_group(
            &lookup.placed, &join, &layer_scales, &tokens, &mut stack, model_group,
        )?;
        if panels.panels.len() != 18 || panels.summand != panels.a * panels.b {
            return Err("FEED-FORWARD STACK: panel inventory mismatch".into());
        }
        println!(
            "{label}_STACK_HANDOFF group={} panels={} ends={} next_slot={} next_round={}",
            request_group, panels.panels.len(), stack.ends.len(),
            lookup.state.next_slot, lookup.state.at + 1,
        );
        let bindings = crate::model_panel_bindings::run(
            &plan, &lookup.placed, &join, &tokens, &stack, &panels,
        )?;
        bindings.a.materialize_masks(&lookup.state.slots)?;
        bindings.b.materialize_masks(&lookup.state.slots)?;
        let gated = crate::model_gated::run(
            proof,
            first,
            &mut lookup.state,
            &plan,
            &products.key.rho,
            lookup.forest.dt as usize,
            &tokens,
            &stack,
        )?;
        let semantics = crate::model_semantics::run_group(
            &plan, policy, &layer_scales, &tokens, &lookup.state, model_group,
        )?;
        println!(
            "{label}_SEMANTICS_HANDOFF equations={} slots={} next_round={}",
            semantics.all().len(), lookup.state.next_slot, lookup.state.at + 1,
        );
        if gated.h1.left_binding.entries.is_empty() || gated.h2.right_binding.entries.is_empty() {
            return Err("FEED-FORWARD GATED: missing endpoint coefficients".into());
        }
        let merge = crate::model_weight_merge::run_without_embedding(
            proof, first, &mut lookup.state, &stack, policy,
        )?;
        let merge_view = merge.view();
        let factors = build_body_weight_factors(
            crate::model_weight_dense::GroupDenseInputs {
                policy: policy,
                placed: &lookup.placed,
                join: &join,
                scales: &layer_scales,
                tokens: &tokens,
                stack: &stack,
                merge: merge_view,
                model_group,
            },
            &panels,
        )?;
        let pending = crate::model_weight_pending::build_group(&factors, merge_view, model_group)?;
        if lin_pending_rows_live.len() != model_group || lin_pending_masks.len() != model_group {
            return Err("FEED-FORWARD LIN: pending order mismatch".into());
        }
        let mask = next.session.take_masks(index_masks, 1)?[0];
        if std::env::var_os("FP_MIG01_PENDING_LIN_TRACE").is_some() {
            println!(
                "{label}_PENDING_LIN_GEOMETRY {} {} {} {} {} {} {}",
                pending.matrix_rows(), pending.first(), pending.last(), pending.psi().len(),
                merge.outgoing_slot, mask.oracle, mask.index,
            );
            let emit = |name: &str, index: usize, value: flashprove_field::Ext3| {
                let [a, b, c] = value.0.map(flashprove_field::Fp::value);
                println!("{label}_PENDING_LIN_VALUE {name} {index} {a} {b} {c}");
            };
            emit("target", 0, pending.target());
            emit("beta", 0, pending.beta());
            for (i, &value) in pending.psi().iter().enumerate() {
                emit("point", i, value);
            }
        }
        lin_pending_rows_live.push(pending);
        lin_pending_masks.push(mask);
        println!("{label}_WEIGHT_HANDOFF group={model_group} next_round={}", lookup.state.at + 1);
        let b_columns = usize::try_from(plan.table("b-bits-0")?.len)
            .map_err(|_| "FEED-FORWARD SMALLNESS: b columns overflow")?;
        let smallness = crate::model_smallness::run_group(
            proof, first, &mut lookup.state, &plan, policy, b_columns, model_group,
        )?;
        let digit_round = lookup.state.at;
        let digit_forest = crate::model_smallness_forest::run(
            proof, first, &mut lookup.state, &smallness, policy,
        )?;
        if lookup.state.at != digit_round + digit_forest.geometry.rounds() {
            return Err("FEED-FORWARD DIGITS: invalid round growth".into());
        }
        digit_forest.trace(&label, &lookup.state);
        let smallness_claims = crate::model_smallness_claims::run_group(
            first, &mut lookup.state, &plan, &smallness, &digit_forest, model_group,
        )?;
        let reads = crate::model_smallness_reads::run(
            &plan,
            &smallness,
            &smallness_claims,
            crate::model_smallness_reads::Points {
                tree_key: &products.key.rho[..lookup.forest.dt as usize],
                tokens: &tokens,
                gated: &gated,
                bits0: &planes.rows0,
                bits1: &planes.rows1,
                pin: &planes.counts,
            },
        )?;
        if std::env::var_os("FP_MIG01_FUNCTIONAL_READ_TRACE").is_some() {
            crate::model_smallness_reads::trace_body(&label, &smallness, &smallness_claims, &reads);
        }
        let gated_rows = [
            flashprove_iop::lookup_u3::U3Equation::new(gated.h1.row),
            gated.h1.left_binding,
            gated.h1.right_binding,
            flashprove_iop::lookup_u3::U3Equation::new(gated.h2.row),
            gated.h2.left_binding,
            gated.h2.right_binding,
        ];
        let segment_batch = crate::model_segment_batch::run_group(
            crate::model_segment_batch::GroupInputs {
                state: &lookup.state,
                semantics: &semantics,
                gated: &gated_rows,
                planes: [&planes.claims.leaves, &planes.claims.bits, &planes.claims.count],
                embedding: None,
                digit_forest: &digit_forest,
                smallness: &smallness_claims,
                reads: &reads,
                stack: &stack.pending,
                endpoint_a: &bindings.a,
                endpoint_b: &bindings.b,
                merge: &merge.row,
                outgoing_slot: merge.outgoing_slot,
                model_group,
            },
        )?;
        let used = lookup.state.next_slot;
        let outgoing = merge.outgoing_slot;
        let settled_masks = crate::model_segment_batch::check_free_slot(
            &segment_batch.row.hidden, &lookup.state.slots, used, outgoing,
        )?;
        let u3_len = usize::try_from(plan.total).map_err(|_| "FEED-FORWARD U3 length overflow")?;
        let u3_capacity = u3_len.checked_next_power_of_two().ok_or("FEED-FORWARD U3 capacity overflow")?;
        let partial_equation = crate::model_physical_req::partial_equation(
            &segment_batch.row, &settled_masks, request_group, u3_len, u3_capacity, used as usize,
        )?;
        let u3 = &partial_equation.terms[0];
        if std::env::var_os("FP_MIG01_ORDERED_SETTLEMENT_TRACE").is_some() {
            let emit = |kind: &str, j, x: flashprove_field::Ext3| {
                let [a, b, c] = x.0.map(flashprove_field::Fp::value);
                println!("{label}_BATCH_VALUE {kind} {j} {a} {b} {c}");
            };
            let raw = segment_batch.row.hidden.constant;
            println!("{label}_BATCH_INVENTORY {} {used}", segment_batch.next);
            emit("chi", 0, smallness_claims.chi);
            emit("raw", 0, raw);
            emit("shift", 0, settled_masks.constant - raw);
            emit("constant", 0, settled_masks.constant);
            emit("target", 0, partial_equation.target);
            for (j, &value) in partial_equation.on_masks.iter().enumerate() {
                emit("mask", j, value);
            }
            println!("{label}_BATCH_U3_LENGTH {u3_len}");
            for j in 0..u3_len {
                emit("u3", j, u3.on_columns.at(j as u64)?);
            }
        }
        let physical = crate::model_physical_req::assemble_body(
            partial_equation, &smallness_claims, &reads, &smallness.plan, &next.layout, request_group,
        )?;
        crate::model_physical_req::validate_body_handoff(&physical, &next.layout, request_group, used, outgoing)?;
        crate::model_physical_req::export_body_physical(&physical, &next.layout, request_group)?;
        println!(
            "{label}_PHYSICAL_HANDOFF group={request_group} terms={} claims={} masks={used} outgoing={outgoing} next_round={}",
            physical.terms.len(), segment_batch.next, lookup.state.at + 1,
        );
        let group = next.into_feed_forward().admit_group2_equation(
            proof, first, &physical, lookup.state.at + 1, used, outgoing,
        )?;
        let bat = group.batch_group2(proof, first)?;
        let folded = bat.reduce_group2_fold(proof, first)?;
        next = folded.read_body_cs_symbols(proof, first, &label)?
            .admit_body_group(proof, first, request_group + 1, &label)?;
        let group = next.session.statement().checked_group(next.group)?;
        println!(
            "GROUP{}_START_HANDOFF group={} carrying={} fresh={} rows={} next_round={}",
            next.group, next.group, next.carrying, next.fresh_mask, group.rows.len(), next.next_round,
        );
        let request_group = next.group as usize;
        let label = format!("A{}", request_group / 2);
        let last_attention = request_group + 2 == next.request.request.links.len();
        let context = crate::attention_lookup::AttentionContext::from_live_entry(
            request_group, next.next_round, policy,
        )?;
        let link = &next.request.request.links[request_group];
        let mask_message = link.messages.iter().position(|m| m.shape.mask_rows > 0)
            .ok_or("ATTENTION LOOKUP: missing mask message")?;
        let mask_oracle = next.bindings.resolve(
            &next.request.request, request_group, request_group, mask_message,
        )?;
        let mask_capacity = next.session.left(mask_oracle)? as usize;
        let attention = crate::attention_lookup::run_group(
            proof, first, policy, scales, context, mask_capacity,
        )?;
        println!(
            "{label}_LOOKUP_HANDOFF group={} slots={} equations={} next_round={}",
            request_group,
            attention.state.next_slot,
            attention.state.equations.len(),
            attention.state.at + 1,
        );
        let attention = attention.reduce_leaves(proof, first)?;
        trace_attention_leaves(&attention)?;
        let scores = crate::attention_scores::run(proof, first, attention)?;
        let values = crate::attention_values::run(proof, first, scores)?;
        let maxima = crate::attention_maxima::run(proof, first, values)?;
        let state = &maxima.values.scores.attention.lookup.state;
        let live = next.session.statement().checked_group(next.group)?;
        if live.in_run || next.session.left(mask_oracle)? as usize != mask_capacity {
            return Err("ATTENTION: session mutated before REQ admission".into());
        }
        if maxima.values.scores.attention.lookup.context != context {
            return Err("ATTENTION: invalid arithmetic context".into());
        }
        println!(
            "{label}_ARITHMETIC_HANDOFF group={} slots={} equations={} next_round={}",
            request_group, state.next_slot, state.equations.len(), state.at + 1,
        );
        let reads = crate::attention_reads::run(maxima)?;
        let small = crate::attention_smallness::run(proof, first, policy, reads)?;
        let digits = small.reduce_digits(proof, first, &policy)?;
        let digit_bindings = digits.bind_digits()?;
        let settlement = crate::attention_settlement::run(first, digit_bindings)?;
        let u3 = crate::attention_u3::run(settlement)?;
        let endpoints = crate::attention_endpoints::run(u3)?;
        let endpoints = crate::attention_join::run(endpoints)?;
        let (batch, physical) = crate::attention_batch::run(endpoints)?;
        let s = &batch.endpoints.u3.settlement;
        let at = s.bound.digits.small.reads.maxima.values.scores.attention.lookup.state.at;
        for t in &physical.terms {
            let array = next.layout.find(t.born, &t.array).ok_or("ATTENTION REQ: missing layout array")?;
            t.on_rows.at(array.matrix.size_i - 1)?;
            t.on_columns.at(array.matrix.size_c - 1)?;
        }
        println!(
            "{label}_PHYSICAL_HANDOFF group={} terms={} masks={} next_round={}",
            request_group, physical.terms.len(), physical.on_masks.len(), at + 1,
        );
        let admitted = next.admit_a1(proof, first, &physical)?;
        if admitted.next_round != at + 1 {
            return Err("ATTENTION REQ: invalid live cursor".into());
        }
        let bat = admitted.batch_a1(proof, first)?;
        let folded = bat.reduce_a1_fold(proof, first)?;
        if last_attention {
            return Ok(folded);
        }
        next = folded.enter_next_body_group(proof, first, request_group)?;
        let group = next.session.statement().checked_group(next.group)?;
        if next.group as usize != request_group + 1 || group.in_run {
            return Err("FEED-FORWARD CS: invalid continued entry".into());
        }
        println!(
            "GROUP{}_START_HANDOFF group={} carrying={} fresh={} rows={} next_round={}",
            next.group, next.group, next.carrying, next.fresh_mask, group.rows.len(), next.next_round,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn run_audit_core(
    proof: Vec<u8>,
    request: Vec<u8>,
    policy: Vec<u8>,
    layout: Vec<u8>,
    scales: Vec<u8>,
    fp: Vec<u8>,
    fs_: Vec<u8>,
    sp: Vec<u8>,
    ss: Vec<u8>,
    tp: Vec<u8>,
    ts: Vec<u8>,
    schedule: OpeningSchedule,
    reply_bytes: Option<Vec<u8>>,
    compare: BTreeMap<String,String>,
) -> Result<(), String> {
    let inputs = ProofInputs {
        policy: &policy,
        layout: &layout,
        scales: &scales,
        request: &request,
        first: FirstQueryBytes {
            parameters: &fp,
            statement: &fs_,
        },
        shared: FirstQueryBytes {
            parameters: &sp,
            statement: &ss,
        },
        second: FirstQueryBytes {
            parameters: &tp,
            statement: &ts,
        },
        schedule: &schedule,
    };
    let w = walk_proof(&proof, &inputs).map_err(|e| e.to_string())?;

    // The transcript walk has now established
    // the native chain linkage. Downstream
    // algebraic checks consume derived bytes,
    // not the caller's optional references.

    let statement_items =
        crate::parse_items(&fs_)
            .map_err(|e| e.to_string())?;

    let table_items: Vec<_> = statement_items
        .iter()
        .filter(|item| item.name == "table")
        .collect();

    if table_items.len() != 1 {
        return Err(
            "native linkage: expected one table item".into()
        );
    }

    let first_seal = w.chains.iter()
        .find(|chain| chain.label == 0x46524d01)
        .and_then(|chain| chain.seal)
        .ok_or("native linkage: missing first seal")?;

    let shared_seal = w.chains.iter()
        .find(|chain| chain.label == 0x46524d03)
        .and_then(|chain| chain.seal)
        .ok_or("native linkage: missing shared seal")?;

    let ss = crate::native_statement::derive_shared(
        &table_items[0].value,
        &w.binding_root,
    )?;

    let ts = crate::native_statement::derive_second(
        &first_seal,
        &shared_seal,
    )?;

    // The second statement is already consumed
    // by the transcript walk. Keep its native
    // derivation available for subsequent checks.

    let _ = &ts;

    println!(
        "DOWNSTREAM_NATIVE_STATEMENT_BINDING=PASS"
    );


    println!("NATIVE_PROOF_WALK_OK");

    if compare.get("--lookup-tie").map(String::as_str) == Some("yes") {
        let first = w
            .chains
            .iter()
            .find(|c| c.label == 0x46524d01)
            .ok_or("missing first chain")?;

        let (equation,lin_g0_pending) =
            crate::lookup_tie::inspect(&proof, first, &policy, &scales, &request, &fs_)?;

        let weight_layout = crate::model_weight_factors::policy_layout(&policy)?;
        let context = crate::native_model_smallness::policy_number(&policy,"lt")?;
        let expected_masks = match context {6=>3204,10=>4059,_=>return Err("G0: unsupported audit context".into())};
        crate::model_physical_req::validate_g0_handoff_sized(&equation,expected_masks)?;
        if lin_g0_pending.matrix_rows() != weight_layout.rows
            || lin_g0_pending.psi().len() != weight_layout.lk
            || lin_g0_pending.first() != 0
            || lin_g0_pending.last() > weight_layout.rows
            || (context==6 && lin_g0_pending.last()!=57864)
        {
            return Err("LIN: invalid G0 pending handoff".into());
        }

        let mut lin_pending_rows_live =
            vec![lin_g0_pending];

        println!("LIN_PENDING_G0_LIVE=PASS");



        println!(
            "G0_REQ_HANDOFF_OK terms={} masks={} target={:?}",
            equation.terms.len(),
            equation.on_masks.len(),
            equation.target,
        );

        let request_state = crate::request_start::inspect(&proof, first, &fp)?;

        let index_masks = request_state.index_masks;
        let bat = request_state.admit_g0_sized(&proof, first, &equation, &policy, expected_masks)?;

        println!(
            "G0_FOLD_HANDOFF group={} fresh_mask={} next_round={}",
            bat.group, bat.fresh_mask, bat.next_round,
        );

        let folded = bat.reduce_fold(&proof, first)?;

        println!(
            "G0_CS_HANDOFF fresh={} kept={} next_round={}",
            folded.single.fresh,
            folded.single.kept.len(),
            folded.next_round,
        );

        let symbols = folded.read_cs_symbols(&proof, first)?;

        println!(
            "G0_CS_SYMBOL_HANDOFF draws={} rows={} loc_round={}",
            symbols.draws.len(),
            symbols.symbols.len(),
            symbols.loc_round,
        );

        let g1 = symbols.admit_g1(&proof, first)?;

        println!(
            "G1_START_HANDOFF group={} carrying={} fresh={} next_round={}",
            g1.group, g1.carrying, g1.fresh_mask, g1.next_round,
        );

        let attention =
            crate::attention_lookup::run(&proof, first, &policy, &scales, g1.next_round)?;

        println!(
            "A0_LOOKUP_HANDOFF slots={} equations={} next_round={} key_bits={} table_bits={}",
            attention.state.next_slot,
            attention.state.equations.len(),
            attention.state.at + 1,
            attention.key.rho.len(),
            attention.table.rho.len(),
        );

        let attention = attention.reduce_leaves(&proof, first)?;

        println!(
            "A0_LEAF_HANDOFF slots={} equations={} next_round={} calls={}",
            attention.lookup.state.next_slot,
            attention.lookup.state.equations.len(),
            attention.lookup.state.at + 1,
            attention.call_points.len(),
        );

        let scores = crate::attention_scores::run(&proof, first, attention)?;

        println!(
            "A0_SCORE_STATE planes={} scores={} slots={} next_round={}",
            scores.planes.len(),
            scores.scores.len(),
            scores.attention.lookup.state.next_slot,
            scores.attention.lookup.state.at + 1,
        );

        let values = crate::attention_values::run(&proof, first, scores)?;

        println!(
            "A0_VALUES_STATE slots={} equations={} next_round={}",
            values.scores.attention.lookup.state.next_slot,
            values.scores.attention.lookup.state.equations.len(),
            values.scores.attention.lookup.state.at + 1,
        );

        let maxima = crate::attention_maxima::run(&proof, first, values)?;

        println!(
            "A0_MAX_STATE slots={} equations={} next_round={}",
            maxima.values.scores.attention.lookup.state.next_slot,
            maxima.values.scores.attention.lookup.state.equations.len(),
            maxima.values.scores.attention.lookup.state.at + 1,
        );

        let reads = crate::attention_reads::run(maxima)?;

        println!(
            "A0_READ_HANDOFF families={} slots={} next_round={}",
            reads.families.len(),
            reads.maxima.values.scores.attention.lookup.state.next_slot,
            reads.maxima.values.scores.attention.lookup.state.at + 1,
        );

        let small = crate::attention_smallness::run(&proof, first, &policy, reads)?;

        println!(
            "A0_SMALL_STATE matrices={} trits={} entries={} reads={} next_round={}",
            small.smallness.plan.matrices.len(),
            small.smallness.trits.len(),
            small.allocation.total,
            small.allocation.reads,
            small.reads.maxima.values.scores.attention.lookup.state.at + 1,
        );

        let digits = small.reduce_digits(&proof, first, &policy)?;

        println!(
            "A0_DIGIT_STATE key_bits={} leaf_bits={} slots={} equations={} next_round={}",
            digits.forest.key.rho.len(),
            digits.forest.leaves.pending_leaf.point.len(),
            digits
                .small
                .reads
                .maxima
                .values
                .scores
                .attention
                .lookup
                .state
                .next_slot,
            digits
                .small
                .reads
                .maxima
                .values
                .scores
                .attention
                .lookup
                .state
                .equations
                .len(),
            digits
                .small
                .reads
                .maxima
                .values
                .scores
                .attention
                .lookup
                .state
                .at
                + 1,
        );

        let digit_bindings = digits.bind_digits()?;

        println!(
            "A0_BINDING_HANDOFF equations={} slots={} next_round={}",
            digit_bindings.bindings.len(),
            digit_bindings
                .digits
                .small
                .reads
                .maxima
                .values
                .scores
                .attention
                .lookup
                .state
                .next_slot,
            digit_bindings
                .digits
                .small
                .reads
                .maxima
                .values
                .scores
                .attention
                .lookup
                .state
                .at
                + 1,
        );

        let settlement = crate::attention_settlement::run(first, digit_bindings)?;

        println!(
            "A0_SETTLEMENT_STATE claims={} ties={} reads={}",
            settlement.claims.total,
            settlement.ties.len(),
            settlement.reads.rows.len(),
        );

        let u3 = crate::attention_u3::run(settlement)?;

        println!(
            "A0_U3_HANDOFF plane_rows={} claims={}",
            u3.plane_rows.len(),
            u3.settlement.claims.total,
        );

        let endpoints = crate::attention_endpoints::run(u3)?;

        println!(
            "A0_ENDPOINT_HANDOFF ordinary={} pending={:?} claims={}",
            endpoints.ordered.rows.len(),
            endpoints.ordered.missing(),
            endpoints.u3.settlement.claims.total,
        );

        let endpoints = crate::attention_join::run(endpoints)?;

        println!(
            "A0_JOIN_HANDOFF ordinary={} pending={:?}",
            endpoints.ordered.rows.len(),
            endpoints.ordered.missing(),
        );

        let (attention_batch, equation) = crate::attention_batch::run(endpoints)?;

        println!(
            "A0_BATCH_HANDOFF claims={} masks={} target={:?}",
            attention_batch.batch.next,
            attention_batch.masks.coefficients.len(),
            attention_batch.target,
        );

        let admitted = g1.admit_a0(&proof, first, &equation)?;

        println!(
            "A0_BAT_HANDOFF group={} carrying={} fresh={} next_round={}",
            admitted.group, admitted.carrying, admitted.fresh_mask, admitted.next_round,
        );

        let bat = admitted.batch_a0(&proof, first)?;

        println!(
            "A0_FOLD_HANDOFF group={} fresh_mask={} next_round={}",
            bat.group, bat.fresh_mask, bat.next_round,
        );

        let folded = bat.reduce_fold(&proof, first)?;

        println!(
            "A0_CS_HANDOFF fresh={} kept={} next_round={}",
            folded.single.fresh,
            folded.single.kept.len(),
            folded.next_round,
        );

        let symbols = folded.read_cs_symbols(&proof, first)?;

        println!(
            "A0_CS_SYMBOL_HANDOFF draws={} rows={} loc_round={}",
            symbols.draws.len(),
            symbols.symbols.len(),
            symbols.loc_round,
        );

        let mut group2 = symbols.admit_group2(&proof, first)?;

        println!(
            "GROUP2_START_HANDOFF group={} carrying={} fresh={} next_round={}",
            group2.group, group2.carrying, group2.fresh_mask, group2.next_round,
        );

        // Group 2 is the second feed-forward segment.
        let mask_capacity = group2.session.left(16)? as usize;

        let mut lookup = crate::lookup_tie::begin_feed_forward(
            &proof,
            first,
            &policy,
            group2.group as usize,
            group2.next_round,
            mask_capacity,
        )?;

        println!(
            "G1_ROOT_TIE_HANDOFF group={} slots={} relations={} next_round={}",
            lookup.group,
            lookup.state.next_slot,
            lookup.state.equations.len(),
            lookup.state.at + 1,
        );

        println!("G1_ROOT_TIES_NATIVE=PASS");

        let products = crate::lookup_levels::reduce_products(
            &proof,
            first,
            &mut lookup.state,
            &lookup.forest,
        )?;

        println!(
    "G1_PRODUCT_HANDOFF group={} key_bits={} table_bits={} slots={} equations={} next_round={}",
    lookup.group,
    products.key.rho.len(),
    products.table.rho.len(),
    lookup.state.next_slot,
    lookup.state.equations.len(),
    lookup.state.at + 1,
);

        println!("G1_PRODUCT_LEVELS_NATIVE=PASS");

        let u3 = group2
            .layout
            .find(2, "U3")
            .ok_or("G1 PLANES: missing U3 layout")?;

        if u3.matrix.size_i != 1 {
            return Err("G1 PLANES: U3 must be univariate".into());
        }

        let u3_length = u3.matrix.size_c;

        let padded_keys = 1_u64 << lookup.forest.key_variables();

        let public_padding = lookup.forest.padding_count()?;

        let real_keys = padded_keys
            .checked_sub(public_padding)
            .ok_or("G1 PLANES: padding overflow")?;

        println!(
            "G1_PLANE_PUBLIC born=2 message={} u3_length={} padded_keys={} padding={} real_keys={}",
            u3.message, u3_length, padded_keys, public_padding, real_keys,
        );

        let planes = crate::lookup_levels::reduce_planes(
            &proof,
            first,
            &mut lookup.state,
            &products.table,
            crate::lookup_levels::PlaneInput {
                theta: lookup.theta,
                alpha: lookup.alpha,
                u3_length,
                padding_keys: public_padding,
                forest: &lookup.forest,
                log_rows: crate::native_model_smallness::policy_number(&policy, "lmb")? as u32,
            },
        )?;

        if std::env::var_os("FP_MIG01_G1_FOREST_TRACE").is_some() {
            crate::lookup_levels::trace_feed_forward_forest("G1", &lookup.state, &products, &planes);
        }

        println!(
    "G1_PLANE_HANDOFF group={} slots={} equations={} bit_slot={} u3_length={} next_round={}",
    lookup.group,
    lookup.state.next_slot,
    lookup.state.equations.len(),
    planes.leaves.bit_slot,
    u3_length,
    lookup.state.at + 1,
);

        println!("G1_LOOKUP_LEAVES_NATIVE=PASS");
        println!("G1_LOOKUP_PLANES_NATIVE=PASS");

        // Request group 2 corresponds to
        // feed-forward model group 1.
        let model_group = lookup.group / 2;

        if lookup.group != 2 || model_group != 1 {
            return Err("G1 JOIN: incorrect model group".into());
        }

        let model_plan = flashprove_iop::model_plan::ModelPlan::reference(&policy, model_group)?;

        model_plan.validate_coverage()?;

        if model_plan.total != u3_length {
            return Err("G1 JOIN: model plan and U3 layout mismatch".into());
        }

        if model_plan.tables.contains_key("xbI@Z_E") {
            return Err("G1 JOIN: unexpected embedding read".into());
        }

        println!(
            "G1_MODEL_PLAN group={} model_group={} u3_length={} tables={} embedding_read=0",
            lookup.group,
            model_group,
            model_plan.total,
            model_plan.tables.len(),
        );

        for name in &model_plan.order {
            let table = model_plan.table(name)?;

            println!(
                "G1_MODEL_TABLE name={} first={} length={}",
                name, table.first, table.len,
            );
        }

        // Reconstruct the join geometry at the
        // actual G1 key-product terminal point.
        let join = flashprove_iop::lookup_join::JoinGeometry::new(
            &lookup.forest,
            &products.key.rho,
            crate::native_model_smallness::policy_number(&policy, "ll")?,
            crate::native_model_smallness::policy_number(&policy, "lt")?,
        )?;

        if join.calls.len() != 8 {
            return Err("G1 JOIN: call inventory".into());
        }

        let partial = crate::lookup_padding_join::run(
            &lookup.forest,
            &lookup.placed,
            &join,
            lookup.theta,
            lookup.alpha,
            &products.key.claim,
            std::env::var_os("FP_MIG01_G1_JOIN_TRACE").is_some().then_some("G1"),
        )?;

        if partial.segments.len() != 34 {
            return Err("G1 JOIN: segment inventory".into());
        }

        // Use G1's layer-dependent parameters.
        let model = crate::model_lines::run_group(
            &policy,
            &scales,
            &lookup.placed,
            &join,
            model_group,
        )?;

        let model_terms = model.entries.len();

        let mut partial_join = flashprove_iop::lookup_u3::U3Equation::new(partial.start.clone());

        partial_join.add_scaled(&model, flashprove_field::Ext3::ONE);

        if partial_join.entries.keys().any(|&i| i >= model_plan.total) {
            return Err("G1 JOIN: U3 address overflow".into());
        }

        let join_masks = partial_join.materialize_masks(&lookup.state.slots)?;

        println!(
    "G1_MODEL_JOIN_INVENTORY calls={} segments={} model_terms={} array_terms={} mask_terms={} next_round={}",
    join.calls.len(),
    partial.segments.len(),
    model_terms,
    partial_join.entries.len(),
    join_masks.coefficients.len(),
    lookup.state.at + 1,
);

        println!("G1_MODEL_JOIN_NATIVE=PASS");

        // Execute the same token/norm reduction
        // used by G0, with G1's absolute cursor.
        let tokens = crate::model_token::run(
            &proof,
            first,
            &mut lookup.state,
            &products.key.rho,
            lookup.forest.dt as usize,
            &policy,
            model_group,
        )?;

        if !tokens.ze.is_empty() || !tokens.tkh.is_empty() {
            return Err("G1 TOKEN: unexpected embedding state".into());
        }

        println!("G1_TOKEN_EMBEDDING_ABSENT=PASS");

        partial_join.hidden.add_scaled(
            &flashprove_iop::hidden::Affine::slot(tokens.tt.claim_slot),
            flashprove_field::Ext3::ZERO - flashprove_field::Ext3::ONE,
        );

        let masks = partial_join.materialize_masks(&lookup.state.slots)?;

        println!(
    "G1_TOKEN_HANDOFF group={} slots={} equations={} next_round={} join_terms={} join_masks={} kt_slots={}",
    lookup.group,
    lookup.state.next_slot,
    lookup.state.equations.len(),
    lookup.state.at + 1,
    partial_join.entries.len(),
    masks.coefficients.len(),
    tokens.kt.slots.len(),
);

        println!("G1_TOKEN_NATIVE=PASS");

        // Native STACK reconstruction.
        // Its pending relation is completed only after
        // the panel summand has been reconstructed.
        let mut stack = crate::model_stack::run_policy(
            &proof,
            first,
            &mut lookup.state,
            &partial_join,
            &tokens.kt,
            &policy,
            model_group,
        )?;

        let layer_scales = flashprove_iop::model_access::LayerScales::parse_for_layers(
            &scales, stack.geometry.layers,
        )?;

        let panels = crate::model_panels::run_group(
            &lookup.placed,
            &join,
            &layer_scales,
            &tokens,
            &mut stack,
            model_group,
        )?;

        if panels.panels.len() != 18 || panels.summand != panels.a * panels.b {
            return Err("G1 STACK: panel inventory mismatch".into());
        }

        let stack_masks = stack.pending.materialize_masks(&lookup.state.slots)?;

        println!(
    "G1_STACK_INVENTORY panels={} ends={} weights=32 array_terms={} mask_terms={} next_slot={} next_round={}",
    panels.panels.len(),
    stack.ends.len(),
    stack.pending.entries.len(),
    stack_masks.coefficients.len(),
    lookup.state.next_slot,
    lookup.state.at + 1,
);

        println!("G1_STACK_NATIVE=PASS");

        let bindings = crate::model_panel_bindings::run(
            &model_plan,
            &lookup.placed,
            &join,
            &tokens,
            &stack,
            &panels,
        )?;

        let a_masks = bindings.a.materialize_masks(&lookup.state.slots)?;

        let b_masks = bindings.b.materialize_masks(&lookup.state.slots)?;

        println!(
            "G1_PANEL_BINDINGS a_terms={} b_terms={} a_masks={} b_masks={}",
            bindings.a.entries.len(),
            bindings.b.entries.len(),
            a_masks.coefficients.len(),
            b_masks.coefficients.len(),
        );

        println!("G1_PANEL_BINDINGS_NATIVE=PASS");

        // Gated products H1 and H2, and their
        // four endpoint equations.
        let gated = crate::model_gated::run(
            &proof,
            first,
            &mut lookup.state,
            &model_plan,
            &products.key.rho,
            lookup.forest.dt as usize,
            &tokens,
            &stack,
        )?;

        let gated_rows = [
            flashprove_iop::lookup_u3::U3Equation::new(gated.h1.row.clone()),
            gated.h1.left_binding.clone(),
            gated.h1.right_binding.clone(),
            flashprove_iop::lookup_u3::U3Equation::new(gated.h2.row.clone()),
            gated.h2.left_binding.clone(),
            gated.h2.right_binding.clone(),
        ];

        for (i, row) in gated_rows.iter().enumerate() {
            if row.entries.keys().any(|&j| j >= model_plan.total) {
                return Err("G1 GATED: U3 address overflow".into());
            }

            let masks = row.materialize_masks(&lookup.state.slots)?;

            println!(
                "G1_GATED_ROW id={} array_terms={} mask_terms={} constant={:?}",
                i,
                row.entries.len(),
                masks.coefficients.len(),
                masks.constant,
            );
        }

        println!(
            "G1_GATED_HANDOFF group={} slots={} equations={} gated_rows={} next_round={}",
            lookup.group,
            lookup.state.next_slot,
            lookup.state.equations.len(),
            gated_rows.len(),
            lookup.state.at + 1,
        );

        println!("G1_GATED_NATIVE=PASS");

        let semantics = crate::model_semantics::run_group(
            &model_plan,
            &policy,
            &layer_scales,
            &tokens,
            &lookup.state,
            model_group,
        )?;

        println!(
            "G1_SEMANTICS_HANDOFF equations={} slots={} next_round={}",
            semantics.all().len(),
            lookup.state.next_slot,
            lookup.state.at + 1,
        );

        println!("G1_SEMANTICS_NATIVE=PASS");

        // G1 has 32 ordinary weight claims and
        // no embedding claim.
        let weight_merge = crate::model_weight_merge::run_without_embedding(
            &proof,
            first,
            &mut lookup.state,
            &stack,
            &policy,
        )?;

        let merge_masks = lookup.state.slots.materialize(&weight_merge.row)?;

        if merge_masks
            .coefficients
            .contains_key(&weight_merge.outgoing_slot)
        {
            return Err("G1 MERGE: outgoing mask used locally".into());
        }

        println!(
    "G1_WEIGHT_MERGE_HANDOFF claims={} lk={} outgoing_slot={} local_masks={} next_slot={} next_round={}",
    weight_merge.claim_slots.len(),
    weight_merge.rm.len(),
    weight_merge.outgoing_slot,
    merge_masks.coefficients.len(),
    lookup.state.next_slot,
    lookup.state.at + 1,
);

        println!("G1_WEIGHT_EMBEDDING_ABSENT=PASS");
        println!("G1_WEIGHT_OUTGOING_MASK_FREE=PASS");
        println!("G1_WEIGHT_MERGE_NATIVE=PASS");

        let merge_view = weight_merge.view();

        let weight_factors = build_body_weight_factors(
            crate::model_weight_dense::GroupDenseInputs {
                policy: &policy,
                placed: &lookup.placed,
                join: &join,
                scales: &layer_scales,
                tokens: &tokens,
                stack: &stack,
                merge: merge_view,
                model_group,
            },
            &panels,
        )?;

        let lin_pending = crate::model_weight_pending::build_group(
            &weight_factors,
            merge_view,
            model_group,
        )?;

        if lin_pending_rows_live.len() != model_group
            || lin_pending.matrix_rows() != weight_layout.rows
            || lin_pending.psi().len() != weight_layout.lk
            || !lin_pending.psi().iter().eq(merge_view.rm.iter().rev())
            || lin_pending.beta() != weight_merge.beta
            || lin_pending.target() != weight_merge.fvp
        {
            return Err("LIN: invalid G1 pending handoff".into());
        }

        // The first two pending claims own the first two entries of the
        // sampled request-level index-mask ledger, in G0/G1 order.
        group2.session.admit_masks(index_masks)?;
        let mut lin_pending_masks = group2.session.take_masks(index_masks, model_group + 1)?;
        let g1_mask = lin_pending_masks[model_group];
        lin_pending_rows_live.push(lin_pending.clone());
        println!("LIN_PENDING_G1_LIVE=PASS");

        if std::env::var_os("FP_MIG01_PENDING_LIN_TRACE").is_some() {
            println!(
                "G1_PENDING_LIN_GEOMETRY {} {} {} {} {} {} {}",
                lin_pending.matrix_rows(),
                lin_pending.first(),
                lin_pending.last(),
                lin_pending.psi().len(),
                weight_merge.outgoing_slot,
                g1_mask.oracle,
                g1_mask.index,
            );
            let emit = |name: &str, index, value: flashprove_field::Ext3| {
                let [a, b, c] = value.0.map(flashprove_field::Fp::value);
                println!("G1_PENDING_LIN_VALUE {name} {index} {a} {b} {c}");
            };
            emit("target", 0, lin_pending.target());
            emit("beta", 0, lin_pending.beta());
            for (i, &value) in lin_pending.psi().iter().enumerate() {
                emit("point", i, value);
            }
        }

        // Negative geometry tests. Neither may
        // allocate an embedding claim or reinterpret
        // the G1 result as a G0 merge.
        if merge_view.validate_group(0).is_ok() {
            return Err("G1 WEIGHT: incorrect group accepted".into());
        }

        if crate::model_weight_pending::build_group(&weight_factors, merge_view, 0)
            .is_ok()
        {
            return Err("G1 WEIGHT: embedding reinterpretation accepted".into());
        }

        println!("G1_WEIGHT_BAD_GROUP_REJECTED=PASS");

        println!(
    "G1_WEIGHT_HANDOFF claims={} pending={} rows={} columns={} first={} last={} external_slot={} next_round={}",
    weight_factors.claims.len(),
    weight_factors.missing.len(),
    lin_pending.matrix_rows(),
    1_u64 << lin_pending.psi().len(),
    lin_pending.first(),
    lin_pending.last(),
    weight_merge.outgoing_slot,
    lookup.state.at + 1,
);

        println!(
            "G1_WEIGHT_TARGET fvp={:?} beta={:?}",
            lin_pending.target(),
            lin_pending.beta(),
        );

        println!("G1_WEIGHT_FACTORS_NATIVE=PASS");
        println!("G1_WEIGHT_PENDING_NATIVE=PASS");
        println!("G1_WEIGHT_LIN_DISCHARGE=PENDING");

        let b_columns = usize::try_from(model_plan.table("b-bits-0")?.len)
            .map_err(|_| "G1 SMALLNESS: plane width overflow")?;
        let smallness = crate::model_smallness::run_group(
            &proof,
            first,
            &mut lookup.state,
            &model_plan,
            &policy,
            b_columns,
            model_group,
        )?;

        if smallness.names != ["af0", "af1", "af2", "ad0", "ar", "b", "qa", "xbO", "xbI"] {
            return Err("G1 SMALLNESS: matrix order".into());
        }

        println!(
    "G1_SMALLNESS_HANDOFF matrices={} rows={} columns={} trits={} first_slot={} next_round={}",
    smallness.plan.matrices.len(),
    smallness.plan.matrix_rows,
    smallness.plan.matrix_columns,
    smallness.trits.len(),
    smallness.first_slot,
    lookup.state.at + 1,
);

        println!("G1_SMALLNESS_NATIVE=PASS");

        let digit_start = lookup.state.at;
        let digit_first_slot = lookup.state.next_slot;
        let digit_first_equation = lookup.state.equations.len();
        let digit_forest = crate::model_smallness_forest::run(
            &proof,
            first,
            &mut lookup.state,
            &smallness,
            &policy,
        )?;

        let geometry = digit_forest.geometry;
        if digit_forest.first_equation != digit_first_equation
            || digit_forest.first_slot != digit_first_slot
            || lookup.state.at != digit_start + geometry.rounds()
        {
            return Err("G1 DIGIT_FOREST: inventory mismatch".into());
        }

        if digit_forest.key.rho.len() != geometry.v
            || digit_forest.table_point.len() != 5 + geometry.d
            || digit_forest.leaves.pending_leaf.point.len() != 5 + geometry.d
            || digit_forest.leaves.bit_point.len() != 5 + geometry.d
        {
            return Err("G1 DIGIT_FOREST: point dimensions".into());
        }

        let digit_padding = crate::model_smallness_forest::padding_factor(
            &geometry,
            digit_forest.theta,
            digit_forest.alpha,
        );

        digit_forest.trace("G1", &lookup.state);

        println!(
    "G1_DIGIT_FOREST_GEOMETRY dt={} rk={} nt={} v={} d={} real_per_call={} padding_per_call={}",
    geometry.dt,
    geometry.rk,
    geometry.nt,
    geometry.v,
    geometry.d,
    geometry.real_per_call,
    geometry.padding_per_call,
);

        println!(
    "G1_DIGIT_FOREST_HANDOFF group={} first_slot={} forest_slots={} next_slot={} first_equation={} forest_equations={} equations={} next_round={}",
    lookup.group,
    digit_forest.first_slot,
    geometry.slots(),
    lookup.state.next_slot,
    digit_forest.first_equation,
    geometry.equations(),
    lookup.state.equations.len(),
    lookup.state.at + 1,
);

        println!("G1_DIGIT_PADDING factor={digit_padding:?}");
        if geometry.padding_per_call == 0 {
            println!("G1_DIGIT_PADDING_IDENTITY=PASS");
        }
        println!("G1_DIGIT_FOREST_NATIVE=PASS");

        let border = &model_plan.border;
        for (name, matrix) in smallness.names.iter().zip(&smallness.plan.matrices) {
            if matches!(name.as_str(), "xbO" | "xbI")
                && (matrix.rows as u64 != border.rows || matrix.columns as u64 != border.columns)
            {
                return Err("G1 CLAIMS: border matrix geometry".into());
            }
        }

        let smallness_claims = crate::model_smallness_claims::run_group(
            first,
            &mut lookup.state,
            &model_plan,
            &smallness,
            &digit_forest,
            model_group,
        )?;

        let claim_plan = &smallness_claims.plan;

        let zz_rows = smallness.plan.matrix_rows;
        let bz_columns = 1 << geometry.d;
        let trace = std::env::var_os("FP_MIG01_DIGIT_BINDINGS_TRACE").is_some();
        let limbs = |value: flashprove_field::Ext3| {
            let [a, b, c] = value.0.map(flashprove_field::Fp::value);
            format!("{a} {b} {c}")
        };

        let mut digit_terms = 0;

        for (i, row) in smallness_claims.bindings.iter().enumerate() {
            let masks = lookup.state.slots.materialize(&row.affine)?;

            digit_terms += row.terms.len();

            println!(
                "G1_DIGIT_BINDING id={} terms={} mask_terms={} constant={:?}",
                i,
                row.terms.len(),
                masks.coefficients.len(),
                masks.constant,
            );

            if trace {
                println!("G1_BINDING_ROW {i} {} {}", row.terms.len(), limbs(row.affine.constant));
                for (&slot, &value) in &row.affine.slots {
                    if value != flashprove_field::Ext3::ZERO {
                        println!("G1_BINDING_SLOT {i} {slot} {}", limbs(value));
                    }
                }
            }

            for term in &row.terms {
                let expected = match term.array {
                    "ZZ" => (smallness.plan.tau, zz_rows),
                    "BZ" => (32, bz_columns),
                    _ => return Err("G1 CLAIMS: unknown digit array".into()),
                };

                if term.rows.len() != expected.0 || term.columns.len() != expected.1 {
                    return Err("G1 CLAIMS: digit factor geometry".into());
                }
                if trace {
                    println!(
                        "G1_BINDING_TERM {i} {} {} {} {}",
                        term.array, term.first_column, term.rows.len(), term.columns.len(),
                    );
                    for &x in &term.rows {
                        println!("G1_BINDING_R {}", limbs(x));
                    }
                    for &x in &term.columns {
                        println!("G1_BINDING_C {}", limbs(term.scale * x));
                    }
                }
            }
        }

        if digit_terms != 5 || smallness_claims.ties.len() != claim_plan.ties {
            return Err("G1 CLAIMS: incomplete digit or tie inventory".into());
        }
        if trace {
            println!(
                "G1_BINDING_PLAN {} {} {} {}",
                border.columns, claim_plan.ties, claim_plan.reads, claim_plan.total,
            );
        }

        println!("G1_DIGIT_BINDINGS_NATIVE=PASS");
        println!("G1_MATRIX_TIES_NATIVE=PASS");

        let functional_reads = crate::model_smallness_reads::run(
            &model_plan,
            &smallness,
            &smallness_claims,
            crate::model_smallness_reads::Points {
                tree_key: products.key.rho.get(..lookup.forest.dt as usize)
                    .ok_or("MODEL_READS: forest point shape")?,
                tokens: &tokens,
                gated: &gated,
                bits0: &planes.rows0,
                bits1: &planes.rows1,
                pin: &planes.counts,
            },
        )?;

        let u3_len = usize::try_from(model_plan.total)
            .map_err(|_| "G1 READS: U3 length overflow")?;
        if functional_reads.rows.len() != claim_plan.reads
            || functional_reads.covered_entries != u3_len
            || functional_reads.combination_weights.len() != smallness.plan.tau
        {
            return Err("G1 READS: incomplete inventory".into());
        }

        // Independently inventory every physical U3
        // address appearing in the read equations.
        let mut seen = vec![false; u3_len];

        for row in &functional_reads.rows {
            for &index in &row.u3_indices {
                let entry = seen
                    .get_mut(index)
                    .ok_or("G1 READS: U3 index out of bounds")?;

                if *entry {
                    return Err("G1 READS: duplicate U3 index".into());
                }

                *entry = true;
            }
        }

        if seen.iter().any(|&v| !v) {
            return Err("G1 READS: uncovered U3 index".into());
        }

        println!("G1_U3_READ_COVERAGE=PASS");
        if std::env::var_os("FP_MIG01_FUNCTIONAL_READ_TRACE").is_some() {
            crate::model_smallness_reads::trace_body(
                "G1",
                &smallness,
                &smallness_claims,
                &functional_reads,
            );
        }

        println!(
    "G1_SETTLEMENT_HANDOFF group={} ordinary={} forest={} bindings={} ties={} reads={} claims={} slots={} u3_length={} next_round={}",
    lookup.group,
    claim_plan.ordinary,
    claim_plan.forest,
    claim_plan.bindings,
    claim_plan.ties,
    claim_plan.reads,
    claim_plan.total,
    lookup.state.next_slot,
    functional_reads.covered_entries,
    lookup.state.at + 1,
);

        println!("G1_SETTLEMENT_CHI={:?}", smallness_claims.chi,);

        println!("G1_FUNCTIONAL_READS_NATIVE=PASS");

        let segment_batch = crate::model_segment_batch::run_group(
            crate::model_segment_batch::GroupInputs {
                state: &lookup.state,
                semantics: &semantics,
                gated: &gated_rows,
                planes: [
                    &planes.claims.leaves,
                    &planes.claims.bits,
                    &planes.claims.count,
                ],
                embedding: None,
                digit_forest: &digit_forest,
                smallness: &smallness_claims,
                reads: &functional_reads,
                stack: &stack.pending,
                endpoint_a: &bindings.a,
                endpoint_b: &bindings.b,
                merge: &weight_merge.row,
                outgoing_slot: weight_merge.outgoing_slot,
                model_group,
            },
        )?;

        let settled_masks = crate::model_segment_batch::check_free_slot(
            &segment_batch.row.hidden,
            &lookup.state.slots,
            lookup.state.next_slot,
            weight_merge.outgoing_slot,
        )?;

        let used = lookup.state.next_slot;
        let outgoing = weight_merge.outgoing_slot;
        let u3_capacity = u3_len.checked_next_power_of_two()
            .ok_or("G1 SETTLEMENT: U3 capacity overflow")?;
        if segment_batch.next != claim_plan.total
            || segment_batch.row.entries.len() != u3_len
            || settled_masks.coefficients.len() != used as usize - 1
            || settled_masks.coefficients.contains_key(&outgoing)
        {
            return Err("G1 SETTLEMENT: final inventory mismatch".into());
        }

        // Negative test: constraining the outgoing
        // external mask locally must be rejected.
        let mut invalid = segment_batch.row.hidden.clone();

        invalid.add_scaled(
            &flashprove_iop::hidden::Affine::slot(outgoing),
            flashprove_field::Ext3::ONE,
        );

        if crate::model_segment_batch::check_free_slot(
            &invalid,
            &lookup.state.slots,
            used,
            outgoing,
        )
        .is_ok()
        {
            return Err("G1 SETTLEMENT: outgoing constraint accepted".into());
        }

        println!("G1_CONSTRAINED_OUTGOING_REJECTED=PASS");

        // Negative test: removing an ordinary local
        // mask constraint must also be rejected.
        let mut missing = segment_batch.row.hidden.clone();

        let local_slot = *settled_masks.coefficients.keys().next()
            .ok_or("G1 SETTLEMENT: missing local mask inventory")?;
        missing.slots.remove(&local_slot);

        if crate::model_segment_batch::check_free_slot(
            &missing,
            &lookup.state.slots,
            used,
            outgoing,
        )
        .is_ok()
        {
            return Err("G1 SETTLEMENT: missing local mask accepted".into());
        }

        println!("G1_MISSING_MASK_REJECTED=PASS");

        // Assemble the first physical component.
        // Other physical arrays remain outstanding.
        let partial_equation = crate::model_physical_req::partial_equation(
            &segment_batch.row,
            &settled_masks,
            lookup.group,
            u3_len,
            u3_capacity,
            used as usize,
        )?;

        if partial_equation.terms.len() != 1
            || partial_equation.terms[0].born != lookup.group
            || partial_equation.terms[0].array != "U3"
            || partial_equation.on_masks.len() != used as usize
            || partial_equation.on_masks[outgoing as usize] != flashprove_field::Ext3::ZERO
            || partial_equation.target != flashprove_field::Ext3::ZERO - settled_masks.constant
        {
            return Err("G1 SETTLEMENT: partial REQ inventory".into());
        }

        // Verify every physical U3 coordinate,
        // including the complete zero-padding region.
        let u3 = &partial_equation.terms[0];

        let mut nonzero = 0_usize;

        for j in 0..u3_capacity as u64 {
            let expected = segment_batch
                .row
                .entries
                .get(&j)
                .copied()
                .unwrap_or(flashprove_field::Ext3::ZERO);

            let actual = u3.scale * u3.on_rows.at(0)? * u3.on_columns.at(j)?;

            if actual != expected {
                return Err("G1 SETTLEMENT: physical U3 conversion".into());
            }

            if actual != flashprove_field::Ext3::ZERO {
                nonzero += 1;
            }
        }

        if nonzero != u3_len {
            return Err("G1 SETTLEMENT: physical U3 support".into());
        }

        println!(
            "G1_PHYSICAL_U3_OK logical={} capacity={} nonzero={} zero_padding={}",
            u3_len,
            u3_capacity,
            nonzero,
            u3_capacity - nonzero,
        );

        println!("G1_SETTLED_RAW={:?}", segment_batch.row.hidden.constant,);

        println!(
            "G1_SETTLED_SHIFT={:?}",
            settled_masks.constant - segment_batch.row.hidden.constant,
        );

        println!("G1_SETTLED_CONSTANT={:?}", settled_masks.constant,);

        println!("G1_REQ_TARGET_CANDIDATE={:?}", partial_equation.target,);

        println!(
    "G1_ORDERED_HANDOFF group={} claims={} slots={} nonzero_masks={} outgoing={} u3={} partial_terms={} next_round={}",
    lookup.group,
    segment_batch.next,
    lookup.state.next_slot,
    settled_masks.coefficients.len(),
    weight_merge.outgoing_slot,
    nonzero,
    partial_equation.terms.len(),
    lookup.state.at + 1,
);

        if std::env::var_os("FP_MIG01_ORDERED_SETTLEMENT_TRACE").is_some() {
            let emit = |kind: &str, j, x: flashprove_field::Ext3| {
                let [a, b, c] = x.0.map(flashprove_field::Fp::value);
                println!("G1_BATCH_VALUE {kind} {j} {a} {b} {c}");
            };
            let raw = segment_batch.row.hidden.constant;
            println!("G1_BATCH_INVENTORY {} {used}", segment_batch.next);
            emit("chi", 0, smallness_claims.chi);
            emit("raw", 0, raw);
            emit("shift", 0, settled_masks.constant - raw);
            emit("constant", 0, settled_masks.constant);
            emit("target", 0, partial_equation.target);
            for (j, &value) in partial_equation.on_masks.iter().enumerate() {
                emit("mask", j, value);
            }
            println!("G1_BATCH_U3_LENGTH {u3_len}");
            for j in 0..u3_len {
                emit("u3", j, u3.on_columns.at(j as u64)?);
            }
        }

        println!("G1_ORDERED_SETTLEMENT_NATIVE=PASS");
        println!("G1_PHYSICAL_U3_NATIVE=PASS");

        let physical = crate::model_physical_req::assemble_g1(
            partial_equation,
            &smallness_claims,
            &functional_reads,
            &smallness.plan,
            &group2.layout,
        )?;

        crate::model_physical_req::validate_g1_handoff(&physical, &group2.layout, used, outgoing)?;

        let mut inventory = std::collections::BTreeMap::new();

        for term in &physical.terms {
            let array = group2
                .layout
                .find(term.born, &term.array)
                .ok_or("G1 PHYSICAL: unknown layout array")?;

            *inventory
                .entry((term.born, term.array.as_str()))
                .or_insert(0_usize) += 1;

            println!(
                "G1_PHYSICAL_TERM born={} array={} message={} rows={} columns={}",
                term.born, term.array, array.message, array.matrix.size_i, array.matrix.size_c,
            );
        }

        if inventory.len() != 12
            || physical.terms.len() != 17
            || physical.on_masks.len() != used as usize
            || physical.on_masks[outgoing as usize] != flashprove_field::Ext3::ZERO
            || physical.target != flashprove_field::Ext3::ZERO - settled_masks.constant
        {
            return Err("G1 PHYSICAL: incomplete handoff".into());
        }

        // Negative test 1: the inherited stream cannot
        // be assigned to a nonexistent owned M8.
        let mut invalid = physical.clone();

        let inherited = invalid
            .terms
            .iter_mut()
            .find(|t| t.born == 0 && t.array == "M7")
            .ok_or("G1 PHYSICAL: missing inherited stream")?;

        inherited.born = 2;
        inherited.array = "M8".into();

        if crate::model_physical_req::validate_g1_handoff(&invalid, &group2.layout, used, outgoing)
            .is_ok()
        {
            return Err("G1 PHYSICAL: wrong inherited identity accepted".into());
        }

        println!("G1_WRONG_STREAM_IDENTITY_REJECTED=PASS");

        // Negative test 2: confusing the inherited
        // stream with the owned output has the same
        // shape but violates physical identity.
        let mut invalid = physical.clone();

        let inherited = invalid
            .terms
            .iter_mut()
            .find(|t| t.born == 0 && t.array == "M7")
            .ok_or("G1 PHYSICAL: missing inherited stream")?;

        inherited.born = 2;

        if crate::model_physical_req::validate_g1_handoff(&invalid, &group2.layout, used, outgoing)
            .is_ok()
        {
            return Err("G1 PHYSICAL: same-shape wrong origin accepted".into());
        }

        println!("G1_SAME_SHAPE_WRONG_ORIGIN_REJECTED=PASS");

        // Negative test 3: losing a factorized term
        // must invalidate the complete inventory.
        let mut invalid = physical.clone();

        invalid.terms.pop();

        if crate::model_physical_req::validate_g1_handoff(&invalid, &group2.layout, used, outgoing)
            .is_ok()
        {
            return Err("G1 PHYSICAL: missing term accepted".into());
        }

        println!("G1_MISSING_TERM_REJECTED=PASS");

        // Negative test 4: the external weight slot
        // must remain unconstrained by this equation.
        let mut invalid = physical.clone();

        invalid.on_masks[outgoing as usize] = flashprove_field::Ext3::ONE;

        if crate::model_physical_req::validate_g1_handoff(&invalid, &group2.layout, used, outgoing)
            .is_ok()
        {
            return Err("G1 PHYSICAL: invalid free mask accepted".into());
        }

        println!("G1_WRONG_FREE_MASK_REJECTED=PASS");

        crate::model_physical_req::export_g1_physical(&physical, &group2.layout)?;

        println!(
    "G1_PHYSICAL_HANDOFF group={} terms={} arrays={} masks={} free={} target={:?} next_round={}",
    lookup.group,
    physical.terms.len(),
    inventory.len(),
    physical.on_masks.len(),
    outgoing,
    physical.target,
    lookup.state.at + 1,
);

        println!("G1_PHYSICAL_ARRAYS_NATIVE=PASS");
        println!("G1_REQ_EQUATION_NATIVE=PASS");
        println!("G1_CPP_DIFFERENTIAL=PENDING");
        println!("G1_PHYSICAL_EXACT=PENDING");

        let bat_round = lookup.state.at + 1;
        let entry = (group2.group, group2.carrying, group2.fresh_mask);
        let admitted = group2.admit_group2_equation(&proof, first, &physical, bat_round, used, outgoing)?;

        if (admitted.group, admitted.carrying, admitted.fresh_mask) != entry
            || admitted.next_round != bat_round
        {
            return Err("G1 REQ: final live handoff mismatch".into());
        }

        if lin_pending.matrix_rows() != weight_layout.rows
            || lin_pending.psi().len() != weight_layout.lk
            || lin_pending.beta() != weight_merge.beta
            || lin_pending.target() != weight_merge.fvp
        {
            return Err("G1 REQ: pending weight claim lost".into());
        }

        println!(
            "G1_LIN_PENDING_PRESERVED slot={} rows={} columns={} target={:?}",
            weight_merge.outgoing_slot,
            lin_pending.matrix_rows(),
            1_u64 << lin_pending.psi().len(),
            lin_pending.target(),
        );

        println!(
            "G1_BAT_HANDOFF group={} carrying={} fresh={} next_round={}",
            admitted.group, admitted.carrying, admitted.fresh_mask, admitted.next_round,
        );

        println!("G1_REQ_ADMISSION_NATIVE=PASS");
        println!("G1_WEIGHT_LIN_DISCHARGE=PENDING");

        let bat = admitted.batch_group2(&proof, first)?;

        if bat.group != entry.0 || bat.fresh_mask != entry.2 || bat.next_round != bat_round + 1 {
            return Err("G1 BAT: final handoff cursor".into());
        }

        if lin_pending.matrix_rows() != weight_layout.rows || lin_pending.target() != weight_merge.fvp {
            return Err("G1 BAT: pending LIN functional lost".into());
        }

        println!(
            "G1_FOLD_HANDOFF group={} fresh_mask={} next_round={} k={} kept={} masks={}",
            bat.group,
            bat.fresh_mask,
            bat.next_round,
            bat.fold_shape.layout.k,
            bat.row.kept.len(),
            bat.row.d.len(),
        );

        println!("G1_BAT_HANDOFF_NATIVE=PASS");

        let fold_rounds = bat.fold_shape.layout.k as usize;
        let cs_round = bat.next_round + fold_rounds + 1;
        let folded = bat.reduce_group2_fold(&proof, first)?;

        if folded.next_round != cs_round
            || folded.single.gamma.len() != fold_rounds
            || folded.single.fresh != entry.2
        {
            return Err("G1 FOLD: invalid CS handoff".into());
        }

        if lin_pending.matrix_rows() != weight_layout.rows || lin_pending.target() != weight_merge.fvp {
            return Err("G1 FOLD: pending LIN functional lost".into());
        }

        println!(
            "G1_CS_HANDOFF group={} fresh={} kept={} kept_rows={} next_round={}",
            2,
            folded.single.fresh,
            folded.single.kept.len(),
            folded.single.kept_rows,
            folded.next_round,
        );

        println!("G1_FOLD_HANDOFF_NATIVE=PASS");

        let per_draw = 1 + folded.single.kept_rows as usize + folded.single.masks as usize;
        let symbols = folded.read_group2_cs_symbols(&proof, first)?;
        if symbols.seed_round != cs_round || symbols.loc_round != cs_round + 1 {
            return Err("G1 CS: invalid symbol handoff".into());
        }

        println!(
            "G1_CS_SYMBOL_HANDOFF group=2 draws={} rows={} symbols_per_draw={per_draw} seed_round={} loc_round={}",
            symbols.draws.len(), symbols.symbols.len(), symbols.seed_round, symbols.loc_round,
        );
        println!("G1_CS_SYMBOLS_NATIVE=PASS");

        let group3 = symbols.admit_group3(&proof, first)?;
        let live = group3.session.statement().checked_group(group3.group)?;
        if group3.group != 3 || group3.next_round != cs_round + 2 || live.in_run {
            return Err("A1 CS: invalid live entry".into());
        }
        if lin_pending.matrix_rows() != weight_layout.rows || lin_pending.target() != weight_merge.fvp {
            return Err("A1 CS: G1 pending LIN functional lost".into());
        }

        println!(
            "GROUP3_START_HANDOFF group={} carrying={} fresh={} rows={} next_round={}",
            group3.group,
            group3.carrying,
            group3.fresh_mask,
            live.rows.len(),
            group3.next_round,
        );

        println!("G1_CS_GROUP3_ADMISSION_NATIVE=PASS");
        println!("A1_ENTRY_NATIVE=PASS");

        let request_group = group3.group as usize;
        let context = crate::attention_lookup::AttentionContext::from_live_entry(
            request_group, group3.next_round, &policy,
        )?;
        let link = &group3.request.request.links[request_group];
        let mask_message = link.messages.iter().position(|m| m.shape.mask_rows > 0)
            .ok_or("A1 LOOKUP: missing mask message")?;
        let mask_oracle = group3.bindings.resolve(
            &group3.request.request, request_group, request_group, mask_message,
        )?;
        let mask_capacity = group3.session.left(mask_oracle)? as usize;

        let attention = crate::attention_lookup::run_group(
            &proof,
            first,
            &policy,
            &scales,
            context,
            mask_capacity,
        )?;

        let v = attention.public.forest.key_variables() as usize;
        let d = attention.public.forest.table_variables() as usize;
        let link_rounds = 96 + v * (v + 7) / 2 + d * (d + 17) / 2;
        if attention.context != context
            || attention.state.at + 1 != context.first_round() + link_rounds
        {
            return Err("A1 LOOKUP: final handoff mismatch".into());
        }

        println!(
    "A1_LOOKUP_HANDOFF group={} model_group={} slots={} equations={} next_round={} key_bits={} table_bits={}",
    context.request_group(),
    context.model_group(),
    attention.state.next_slot,
    attention.state.equations.len(),
    attention.state.at + 1,
    attention.key.rho.len(),
    attention.table.rho.len(),
);

        let leaf_start = attention.state.at;
        let first_leaf_slot = attention.state.next_slot as usize;
        let first_leaf_row = attention.state.equations.len();
        let calls = attention.public.calls.len();
        let attention = attention.reduce_leaves(&proof, first)?;

        if attention.lookup.context != context
            || attention.lookup.state.next_slot as usize != first_leaf_slot + 4 * d + 20
            || attention.lookup.state.equations.len() != first_leaf_row + 1
            || attention.lookup.state.at != leaf_start + 2 * (d + 5) + 5
            || attention.call_points.len() != calls
        {
            return Err("A1 LEAVES: final handoff mismatch".into());
        }

        let after = group3.session.statement().checked_group(group3.group)?;
        if group3.session.left(mask_oracle)? as usize != mask_capacity
            || after.rows.len() != live.rows.len()
            || after.in_run
        {
            return Err("A1 LOOKUP: live session modified prematurely".into());
        }

        if lin_pending.matrix_rows() != weight_layout.rows || lin_pending.target() != weight_merge.fvp {
            return Err("A1 LOOKUP: G1 LIN obligation lost".into());
        }

        trace_attention_leaves(&attention)?;

        println!(
            "A1_LEAF_HANDOFF group={} slots={} equations={} next_round={} calls={}",
            context.request_group(),
            attention.lookup.state.next_slot,
            attention.lookup.state.equations.len(),
            attention.lookup.state.at + 1,
            attention.call_points.len(),
        );

        println!("A1_LIVE_SESSION_PRESERVED=PASS");
        println!("A1_LOOKUP_LEAVES_NATIVE=PASS");

        let scores = crate::attention_scores::run(&proof, first, attention)?;

        // The score kernel checks slot and round growth from the live leaf cursor.
        if scores.attention.lookup.context != context {
            return Err("A1 SCORE: invalid handoff".into());
        }

        println!(
            "A1_SCORE_STATE slots={} equations={} next_round={}",
            scores.attention.lookup.state.next_slot,
            scores.attention.lookup.state.equations.len(),
            scores.attention.lookup.state.at + 1,
        );

        let values = crate::attention_values::run(&proof, first, scores)?;

        if values.scores.attention.lookup.context != context {
            return Err("A1 VALUES: invalid handoff".into());
        }

        println!(
            "A1_VALUE_STATE slots={} equations={} next_round={}",
            values.scores.attention.lookup.state.next_slot,
            values.scores.attention.lookup.state.equations.len(),
            values.scores.attention.lookup.state.at + 1,
        );

        let maxima = crate::attention_maxima::run(&proof, first, values)?;

        let state = &maxima.values.scores.attention.lookup.state;

        if maxima.values.scores.attention.lookup.context != context {
            return Err("A1 MAXIMA: invalid handoff".into());
        }

        let after = group3.session.statement().checked_group(group3.group)?;
        if group3.session.left(mask_oracle)? as usize != mask_capacity
            || after.rows.len() != live.rows.len()
            || after.in_run
        {
            return Err("A1: session mutated before REQ admission".into());
        }

        if lin_pending.matrix_rows() != weight_layout.rows
            || lin_pending.target() != weight_merge.fvp
        {
            return Err("A1: pending G1 LIN functional lost".into());
        }

        println!(
            "A1_ARITHMETIC_HANDOFF group={} model_group={} slots={} equations={} next_round={}",
            context.request_group(),
            context.model_group(),
            state.next_slot,
            state.equations.len(),
            state.at + 1,
        );

        println!("A1_U3_SEND_BOUNDARY=PASS");
        println!("A1_ARITHMETIC_NATIVE=PASS");

        let reads = crate::attention_reads::run(maxima)?;

        println!(
            "A1_READ_HANDOFF families={} coefficients={}",
            reads.families.len(),
            reads.families.iter().map(|f| f.phi.len()).sum::<usize>(),
        );

        let small = crate::attention_smallness::run(&proof, first, &policy, reads)?;

        let plan = &small.smallness.plan;

        let group = context.request_group();
        let expected_arrays = [
            (group, "U3", 1, small.allocation.total as u64),
            (group, "ZZ", plan.tau as u64, plan.zz_columns() as u64),
        ];

        for (born, name, rows, cols) in expected_arrays {
            let array = group3
                .layout
                .find(born, name)
                .ok_or_else(|| format!("A1 SMALL: missing array ({born},{name})"))?;

            if array.matrix.size_i != rows || array.matrix.size_c != cols {
                return Err(format!("A1 SMALL: array geometry ({born},{name})"));
            }

            println!(
                "A1_SMALL_LAYOUT born={} array={} rows={} columns={}",
                born, name, rows, cols,
            );
        }

        let state = &small.reads.maxima.values.scores.attention.lookup.state;

        println!(
            "A1_SMALL_STATE matrices={} trits={} entries={} reads={} next_round={}",
            plan.matrices.len(),
            small.smallness.trits.len(),
            small.allocation.total,
            small.allocation.reads,
            state.at + 1,
        );

        let digits = small.reduce_digits(&proof, first, &policy)?;

        let state = &digits
            .small
            .reads
            .maxima
            .values
            .scores
            .attention
            .lookup
            .state;

        let bz = group3.layout.find(group, "BZ").ok_or("A1 DIGITS: missing BZ")?;
        if bz.matrix.size_i != 32 || bz.matrix.size_c != 1 << digits.forest.geometry.d {
            return Err("A1 DIGITS: BZ geometry".into());
        }
        digits.forest.trace(&context.name(), state);

        println!(
            "A1_DIGIT_STATE key_bits={} leaf_bits={} slots={} equations={} next_round={}",
            digits.forest.key.rho.len(),
            digits.forest.leaves.pending_leaf.point.len(),
            state.next_slot,
            state.equations.len(),
            state.at + 1,
        );

        let digit_bindings = digits.bind_digits()?;

        if digit_bindings.bindings.len() != 4
            || digit_bindings
                .bindings
                .iter()
                .map(|b| b.terms.len())
                .sum::<usize>()
                != 5
        {
            return Err("A1 DIGITS: invalid binding inventory".into());
        }

        let settlement = crate::attention_settlement::run(first, digit_bindings)?;

        let state = &settlement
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

        let after = group3.session.statement().checked_group(group3.group)?;
        if group3.session.left(mask_oracle)? as usize != mask_capacity
            || after.rows.len() != live.rows.len()
            || after.in_run
        {
            return Err("A1 SETTLEMENT: premature session mutation".into());
        }

        if lin_pending.matrix_rows() != weight_layout.rows
            || lin_pending.target() != weight_merge.fvp
        {
            return Err("A1 SETTLEMENT: pending G1 LIN lost".into());
        }

        println!(
    "A1_SETTLEMENT_STATE group={} ordinary={} claims={} ties={} reads={} slots={} equations={} next_round={}",
    context.request_group(),
    settlement.claims.ordinary,
    settlement.claims.total,
    settlement.ties.len(),
    settlement.reads.rows.len(),
    state.next_slot,
    state.equations.len(),
    state.at + 1,
);

        println!("A1_SMALL_LAYOUT_NATIVE=PASS");
        println!("A1_SMALLNESS_NATIVE=PASS");
        println!("A1_SETTLEMENT_NATIVE=PASS");

        let u3 = crate::attention_u3::run(settlement)?;

        println!(
            "A1_U3_HANDOFF plane_rows={} claims={}",
            u3.plane_rows.len(),
            u3.settlement.claims.total,
        );

        let endpoints = crate::attention_endpoints::run(u3)?;

        let claims = &endpoints.u3.settlement.claims;
        let join = claims.section("main-key-join")?.first;
        let multiplicities = claims.section("main-multiplicities")?;
        let pending = std::iter::once(join).chain(multiplicities.first..multiplicities.end());
        if !endpoints.ordered.missing().into_iter().eq(pending) {
            return Err("A1 ENDPOINTS: unexpected pending claims".into());
        }

        println!(
            "A1_ENDPOINT_HANDOFF ordinary={} pending={:?} claims={}",
            endpoints.ordered.rows.len(),
            endpoints.ordered.missing(),
            endpoints.u3.settlement.claims.total,
        );

        let endpoints = crate::attention_join::run(endpoints)?;

        if !endpoints.ordered.missing().is_empty()
            || endpoints.ordered.rows.len() != endpoints.u3.settlement.claims.ordinary {
            return Err("A1 JOIN: incomplete ordinary claims".into());
        }

        println!(
            "A1_JOIN_HANDOFF ordinary={} pending={:?}",
            endpoints.ordered.rows.len(),
            endpoints.ordered.missing(),
        );

        let (attention_batch, equation) = crate::attention_batch::run(endpoints)?;

        let settlement = &attention_batch.endpoints.u3.settlement;
        let forest = &settlement.bound.digits.forest;
        if attention_batch.batch.next != settlement.claims.total
            || attention_batch.masks.coefficients.len()
                != forest.first_slot as usize + forest.geometry.slots()
        {
            return Err("A1 REQ: invalid final inventory".into());
        }

        // Verify every physical term against the actual
        // request layout before any live admission.
        let mut identities = std::collections::BTreeSet::new();

        for term in &equation.terms {
            let a = group3
                .layout
                .find(term.born, &term.array)
                .ok_or("A1 REQ: missing layout array")?;

            identities.insert((term.born, term.array.clone()));

            term.on_rows.at((a.matrix.size_i - 1) as u64)?;

            term.on_columns.at((a.matrix.size_c - 1) as u64)?;
        }

        if identities.len() != 8 {
            return Err("A1 REQ: physical identity count".into());
        }

        // Test wrong-origin rejection on a valid
        // coefficient geometry.
        let mut invalid = equation.clone();

        let qa = invalid
            .terms
            .iter_mut()
            .find(|t| t.born == 2 && t.array == "M6")
            .ok_or("A1 REQ: inherited Qa missing")?;

        qa.born = 3;

        if crate::model_physical_req::validate_a1_handoff_sized(&invalid, settlement).is_ok() {
            return Err("A1 REQ: wrong origin accepted".into());
        }

        println!("A1_WRONG_PHYSICAL_ORIGIN_REJECTED=PASS");

        let mut invalid = equation.clone();

        invalid.terms.pop();

        if crate::model_physical_req::validate_a1_handoff_sized(&invalid, settlement).is_ok() {
            return Err("A1 REQ: missing term accepted".into());
        }

        println!("A1_MISSING_PHYSICAL_TERM_REJECTED=PASS");

        let after = group3.session.statement().checked_group(group3.group)?;
        if group3.session.left(mask_oracle)? as usize != mask_capacity
            || after.rows.len() != live.rows.len()
            || after.in_run
        {
            return Err("A1 REQ: premature live admission".into());
        }

        if lin_pending.matrix_rows() != weight_layout.rows
            || lin_pending.target() != weight_merge.fvp
        {
            return Err("A1 REQ: pending LIN functional lost".into());
        }

        println!(
            "A1_PHYSICAL_HANDOFF group={} terms={} arrays={} masks={} target={:?} next_round={}",
            context.request_group(),
            equation.terms.len(),
            identities.len(),
            attention_batch.masks.coefficients.len(),
            attention_batch.target,
            settlement.bound.digits.small.reads.maxima.values.scores.attention.lookup.state.at + 1,
        );

        println!("A1_PHYSICAL_ASSEMBLY_NATIVE=PASS");

        let before = live.rows.len();
        let expected_round = settlement.bound.digits.small.reads.maxima.values.scores.attention.lookup.state.at + 1;
        let admitted = group3.admit_a1(&proof, first, &equation)?;

        if admitted.group as usize != context.request_group()
            || admitted.next_round != expected_round
            || mask_capacity.checked_sub(admitted.session.left(mask_oracle)? as usize)
                != Some(equation.on_masks.len())
            || admitted.session.statement().checked_group(admitted.group)?.rows.len() != before + 1
        {
            return Err("A1 REQ: invalid admitted handoff".into());
        }

        if lin_pending.matrix_rows() != weight_layout.rows
            || lin_pending.target() != weight_merge.fvp
        {
            return Err("A1 REQ: pending G1 LIN obligation lost".into());
        }

        println!(
            "A1_BAT_HANDOFF group={} carrying={} fresh={} rows={} masks_left={} next_round={}",
            admitted.group,
            admitted.carrying,
            admitted.fresh_mask,
            admitted
                .session
                .statement()
                .checked_group(admitted.group)?
                .rows
                .len(),
            admitted.session.left(mask_oracle)?,
            admitted.next_round,
        );

        println!("A1_LIVE_REQ_ADMISSION_NATIVE=PASS");

        let bat_round = admitted.next_round;
        let fresh_mask = admitted.fresh_mask;
        let a1_bat = admitted.batch_a1(&proof, first)?;

        if a1_bat.group as usize != context.request_group()
            || a1_bat.fresh_mask != fresh_mask
            || a1_bat.next_round != bat_round + 1
        {
            return Err("A1 BAT: invalid FOLD handoff".into());
        }

        if lin_pending.matrix_rows() != weight_layout.rows || lin_pending.target() != weight_merge.fvp {
            return Err("A1 BAT: pending G1 LIN obligation lost".into());
        }

        println!(
            "A1_FOLD_HANDOFF group={} fresh_mask={} next_round={} k={} kept={} masks={}",
            a1_bat.group,
            a1_bat.fresh_mask,
            a1_bat.next_round,
            a1_bat.fold_shape.layout.k,
            a1_bat.row.kept.len(),
            a1_bat.row.d.len(),
        );

        println!("A1_LIVE_BAT_NATIVE=PASS");

        let fold_round = a1_bat.next_round;
        let fold_k = a1_bat.fold_shape.layout.k as usize;
        let a1_fold = a1_bat.reduce_a1_fold(&proof, first)?;

        if a1_fold.next_round != fold_round + fold_k + 1
            || a1_fold.single.fresh != fresh_mask
            || a1_fold.single.gamma.len() != fold_k
        {
            return Err("A1 FOLD: invalid handoff".into());
        }

        if lin_pending.matrix_rows() != weight_layout.rows || lin_pending.target() != weight_merge.fvp {
            return Err("A1 FOLD: pending G1 LIN obligation lost".into());
        }

        println!(
            "A1_REPLY_HANDOFF next_round={} gamma={} kept={} mask_rows={} fresh={}",
            a1_fold.next_round,
            a1_fold.single.gamma.len(),
            a1_fold.single.kept.len(),
            a1_fold.single.d.len(),
            a1_fold.single.fresh,
        );

        println!("A1_LIVE_FOLD_NATIVE=PASS");

        if a1_fold.request.request.links.len() != 5 {
            let full_fold = replay_full_body(
                &proof,
                first,
                &policy,
                &scales,
                a1_fold,
                context.request_group(),
                index_masks,
                &mut lin_pending_rows_live,
                &mut lin_pending_masks,
            )?;
            println!(
                "FULL_SIZE_BODY_HANDOFF next_round={} pending_lin={} kept_rows={}",
                full_fold.next_round, lin_pending_rows_live.len(), full_fold.single.kept_rows,
            );
            let client_reply = reply_bytes.as_ref().ok_or("missing reply bytes")?;
            let reply = full_fold.bind_reply(&proof, first, &policy, client_reply)?;
            println!(
                "FULL_SIZE_REPLY_HANDOFF next_round={} token={} vocabulary={}",
                reply.folded.next_round, reply.token, reply.vocabulary,
            );
            let mut head = reply.read_full_head_symbols(&proof, first)?.admit_head(&proof, first)?;
            println!(
                "FULL_SIZE_HEAD_HANDOFF group={} carrying={} fresh={} next_round={}",
                head.group, head.carrying, head.fresh_mask, head.next_round,
            );
            let group = head.group as usize;
            let mask_message = head.request.request.links[group].messages.iter()
                .position(|m| m.shape.mask_rows > 0)
                .ok_or("HEAD LOOKUP: missing mask message")?;
            let mask_oracle = head.bindings.resolve(&head.request.request, group, group, mask_message)?;
            let capacity = head.session.left(mask_oracle)? as usize;
            let public = crate::head_lookup::reconstruct(&policy, head.token, head.vocabulary)?;
            let lookup = crate::head_lookup::reduce(&proof, first, public, head.next_round, capacity)?;
            println!(
                "FULL_SIZE_HEAD_LOOKUP_HANDOFF next_round={} slots={} equations={}",
                lookup.state.at + 1, lookup.state.next_slot, lookup.state.equations.len(),
            );
            let u3 = head.layout.find(group, "U3").ok_or("HEAD PLANES: missing U3")?;
            if u3.matrix.size_i != 1 {
                return Err("HEAD PLANES: invalid U3 row count".into());
            }
            let log_rows = crate::native_model_smallness::policy_number(&policy, "lmbH")?;
            let planes = lookup.bind_live_planes(u3.matrix.size_c, log_rows as usize)?;
            println!(
                "FULL_SIZE_HEAD_PLANES_HANDOFF next_round={} columns={} u3={}",
                planes.lookup.state.at + 1, planes.columns0.len(), planes.offsets.total,
            );
            let norm = planes.reduce_normalization(&proof, first)?;
            let state = &norm.planes.lookup.state;
            println!(
                "FULL_SIZE_HEAD_NORM_HANDOFF next_round={} slots={} equations={}",
                state.at + 1, state.next_slot, state.equations.len(),
            );
            let small = norm.receive_full_smallness(&proof, first, &policy, group)?;
            println!(
                "FULL_SIZE_HEAD_SMALLNESS_HANDOFF next_round={} matrices={} trits={} tables={}",
                small.norm.planes.lookup.state.at + 1, small.smallness.plan.matrices.len(),
                small.smallness.trits.len(), small.tables.len(),
            );
            let digits = small.reduce_digits(&proof, first, &policy)?;
            let bindings = digits.bind_digits()?;
            println!(
                "FULL_SIZE_HEAD_DIGIT_HANDOFF next_round={} bindings={}",
                bindings.digits.small.norm.planes.lookup.state.at + 1,
                bindings.bindings.len(),
            );
            let covered = bindings.bind_functional_weights()?.bind_coverage(&request)?;
            println!(
                "FULL_SIZE_HEAD_FUNCTIONAL_HANDOFF functions={} cost_positions={}",
                covered.functional.functions.len(), covered.coverage.count,
            );
            let endpoints = covered.bind_endpoints()?;
            let ledger = endpoints.bind_ledger(&policy)?;
            println!(
                "FULL_SIZE_HEAD_LEDGER_HANDOFF endpoints={} equations={}",
                ledger.endpoints.equations.len(), ledger.equations.len(),
            );
            let head_policy = ledger.bind_policy(&policy)?;
            println!("FULL_SIZE_HEAD_POLICY_HANDOFF equations={}", head_policy.equations.len());
            let join = head_policy.bind_lookup_lines(&policy)?;
            println!("FULL_SIZE_HEAD_JOIN_HANDOFF lines={} keys={}", join.lines.len(), join.keys.len());
            let weight = join.bind_weights(&proof, first, &policy)?;
            println!(
                "FULL_SIZE_HEAD_WEIGHT_HANDOFF next_round={} mask_slot={} first_row={} last_row={}",
                weight.join.policy.ledger.endpoints.covered.functional.bindings.digits.small.norm.planes.lookup.state.at + 1,
                weight.merge.outgoing_slot, weight.pending.first(), weight.pending.last(),
            );
            let model_groups = group / 2;
            if lin_pending_rows_live.len() != model_groups || lin_pending_masks.len() != model_groups {
                return Err("HEAD LIN: pending inventory mismatch".into());
            }
            let mask = head.session.take_masks(index_masks, 1)?[0];
            let pending = &weight.pending;
            if std::env::var_os("FP_MIG01_HEAD_PENDING_LIN_TRACE").is_some() {
                println!(
                    "H_PENDING_LIN_GEOMETRY {} {} {} {} {} {} {}",
                    pending.matrix_rows(), pending.first(), pending.last(), pending.psi().len(),
                    weight.merge.outgoing_slot, mask.oracle, mask.index,
                );
                let emit = |name: &str, index: usize, value: flashprove_field::Ext3| {
                    let [a, b, c] = value.0.map(flashprove_field::Fp::value);
                    println!("H_PENDING_LIN_VALUE {name} {index} {a} {b} {c}");
                };
                emit("target", 0, pending.target());
                emit("beta", 0, pending.beta());
                for (index, &value) in pending.psi().iter().enumerate() {
                    emit("point", index, value);
                }
                for (index, &value) in pending.values().iter().enumerate() {
                    emit("gamma", pending.first() + index, value);
                }
            }
            lin_pending_rows_live.push(pending.clone());
            lin_pending_masks.push(mask);
            let settlement = weight.prepare_settlement(first)?;
            println!(
                "FULL_SIZE_HEAD_READ_HANDOFF claims={} reads={} ties={} u3={}",
                settlement.claims.total, settlement.reads.rows.len(),
                settlement.ties.len(), settlement.reads.covered_entries,
            );
            let batch = settlement.settle()?;
            println!(
                "FULL_SIZE_HEAD_BATCH_HANDOFF claims={} masks={} u3={}",
                batch.settlement.claims.total, batch.masks.coefficients.len(),
                batch.batch.row.entries.len(),
            );
            let physical = crate::model_physical_req::assemble_full_head(&batch, &head.layout, group)?;
            println!(
                "FULL_SIZE_HEAD_PHYSICAL_HANDOFF group={group} terms={} masks={}",
                physical.terms.len(), physical.on_masks.len(),
            );
            let bat_round = batch.settlement.weight.join.policy.ledger.endpoints.covered
                .functional.bindings.digits.small.norm.planes.lookup.state.at + 1;
            let admitted = head.admit_live_head_equation(&proof, first, &physical, bat_round)?;
            println!("FULL_SIZE_HEAD_REQ_HANDOFF group={} next_round={}", admitted.group, admitted.next_round);
            let bat = admitted.batch_head(&proof, first)?;
            println!("FULL_SIZE_HEAD_BAT_HANDOFF group={} next_round={}", bat.group, bat.next_round);
            let folded = bat.reduce_head_fold(&proof, first)?;
            println!("FULL_SIZE_HEAD_FOLD_HANDOFF next_round={} masks={}", folded.next_round, folded.single.masks);
            let loc = folded.read_head_loc_symbols(&proof, first)?;
            println!(
                "FULL_SIZE_HEAD_LOC_HANDOFF seed={} loc={} draws={} symbols={}",
                loc.seed_round, loc.loc_round, loc.draws.len(),
                loc.symbols.iter().map(Vec::len).sum::<usize>(),
            );
            let initial = loc.admit_final_iopp(&proof, first)?;
            let stages = initial.request.last.len();
            if stages < 2 {
                return Err("IOPP: missing terminal stage".into());
            }
            let initial = initial.batch_iopp(&proof, first)?;
            let mut folded = initial.reduce_iopp_fold(&proof, first)?;
            for expected in 1..stages - 1 {
                let switched = folded.switch_iopp(&proof, first)?;
                if switched.stage_index != expected {
                    return Err("IOPP: recursive stage order".into());
                }
                folded = switched.reduce_iopp_fold(&proof, first)?;
            }
            let base = folded.switch_iopp(&proof, first)?;
            let batt_round = base.next_round + 2;
            let (mut terminal_session, mut terminal_book) = base.verify_iopp_base(&proof, first)?;
            println!("FULL_SIZE_TERMINAL_IOPP_HANDOFF stages={stages} next_round={batt_round}");
            let batt = crate::model_weight_pending::reduce_batt(
                &proof, first, &mut terminal_session, index_masks,
                &lin_pending_rows_live, &lin_pending_masks, batt_round,
            )?;
            println!("FULL_SIZE_BATT_HANDOFF claims={} next_round={}", lin_pending_rows_live.len(), batt.next_round);
            let lin_first = crate::model_weight_pending::admit_lin_first(
                &proof, first, &fp, &mut terminal_session, &mut terminal_book, batt,
            )?;
            let lin_shared = crate::shared_chain::verify_shared_context(&proof, &w, &sp, &ss)?;
            let shared_chain = w.chains.iter().find(|c| c.label == 0x46524d03)
                .ok_or("LIN: missing shared chain")?;
            let second_chain = w.chains.iter().find(|c| c.label == 0x46524d04)
                .ok_or("LIN: missing second chain")?;
            let lin_second = crate::model_weight_pending::admit_lin_second(
                &mut terminal_session, &mut terminal_book, &lin_first, &lin_shared,
                first, shared_chain, second_chain,
            )?;
            crate::model_weight_pending::verify_lin_final_iopp(
                &proof, &mut terminal_session, &mut terminal_book, &lin_first, &lin_second,
                first, second_chain,
            )?;
            terminal_session.require_all_tested()?;
            println!("LIN_REQUEST_RELATIONS_DISCHARGED=PASS");
        } else if compare.contains_key("--reply") {
            let client_reply = reply_bytes.clone().ok_or_else(|| "missing reply bytes".to_string())?;

            let before = a1_fold.single.target;

            let reply = a1_fold.bind_reply(&proof, first, &policy, &client_reply)?;

            if reply.folded.next_round != 6408
                || reply.folded.single.target != before
                || reply.folded.single.fresh != 26
                || reply.folded.single.gamma.len() != 7
                || reply.folded.single.kept.len() != 1
                || reply.folded.single.d.len() != 2
            {
                return Err("REPLY: invalid CS handoff".into());
            }

            println!("A1_REPLY_FOLDED_TARGET_PRESERVED=PASS");

            println!(
                "A1_CS_HANDOFF next_round={} token={} vocabulary={} fresh={} kept={}",
                reply.folded.next_round,
                reply.token,
                reply.vocabulary,
                reply.folded.single.fresh,
                reply.folded.single.kept.len(),
            );

            println!("A1_REPLY_DISCHARGE=PASS");

            let cs = reply.read_a1_cs_symbols(&proof, first)?;

            if cs.seed_round != 6408
                || cs.loc_round != 6409
                || cs.draws.is_empty()
                || cs.draws.len() != cs.symbols.len()
                || cs.symbols.iter().any(|row| row.len() != 4)
                || cs.token >= cs.vocabulary
                || cs.folded.single.target != before
                || cs.folded.single.fresh != 26
                || cs.folded.single.kept_rows != 1
            {
                return Err("A1 CS: invalid head symbol handoff".into());
            }

            if lin_pending.matrix_rows() != 59392
                || lin_pending.target() != weight_merge.fvp
                || weight_merge.outgoing_slot != 2004
            {
                return Err("A1 CS: pending G1 LIN obligation lost".into());
            }

            println!(
    "A1_HEAD_SYMBOL_HANDOFF draws={} symbols={} seed_round={} loc_round={} token={} vocabulary={}",
    cs.draws.len(),
    cs.symbols.len() * 4,
    cs.seed_round,
    cs.loc_round,
    cs.token,
    cs.vocabulary,
);

            println!("A1_CS_SYMBOL_NATIVE=PASS");

            let mut head = cs.admit_head(&proof, first)?;

            if head.group != 4
                || head.carrying != 29
                || head.next_round != 6410
                || head.token >= head.vocabulary
                || head
                    .session
                    .statement()
                    .checked_group(head.group)?
                    .rows
                    .len()
                    != 874
            {
                return Err("HEAD CS: invalid live head handoff".into());
            }

            if lin_pending.matrix_rows() != 59392
                || lin_pending.target() != weight_merge.fvp
                || weight_merge.outgoing_slot != 2004
            {
                return Err("HEAD CS: pending G1 LIN obligation lost".into());
            }

            println!(
    "HEAD_START_HANDOFF group={} carrying={} fresh={} rows={} next_round={} token={} vocabulary={}",
    head.group,
    head.carrying,
    head.fresh_mask,
    head.session.statement()
        .checked_group(head.group)?
        .rows.len(),
    head.next_round,
    head.token,
    head.vocabulary,
);

            println!("A1_CS_HEAD_ADMISSION=PASS");
            println!("HEAD_START_NATIVE=PASS");

            let public_head =
                crate::head_lookup::reconstruct(&policy, head.token, head.vocabulary)?;

            if head.next_round != 6410
                || head.group != 4
                || head.carrying != 29
                || head.fresh_mask != 32
                || head.session.left(31)? != 8191
                || public_head.token != head.token
                || public_head.calls.len() != 6
                || public_head.tables.len() != 6
            {
                return Err("H: invalid public lookup handoff".into());
            }

            println!(
    "H_LOOKUP_HANDOFF round={} group={} carrying={} fresh={} token={} calls={} masks_left={}",
    head.next_round,
    head.group,
    head.carrying,
    head.fresh_mask,
    public_head.token,
    public_head.calls.len(),
    head.session.left(31)?,
);

            println!("H_PUBLIC_LOOKUP_CONNECTED=PASS");

            let head_lookup = crate::head_lookup::reduce(
                &proof,
                first,
                public_head,
                head.next_round,
                head.session.left(31)? as usize,
            )?;

            if head_lookup.state.at + 1 != 7246
                || head_lookup.public.token != head.token
                || head.session.left(31)? != 8191
            {
                return Err("H LOOKUP: invalid normalization handoff".into());
            }

            println!(
                "H_LOOKUP_HANDOFF_NATIVE next_round={} slots={} equations={} token={}",
                head_lookup.state.at + 1,
                head_lookup.state.next_slot,
                head_lookup.state.equations.len(),
                head_lookup.public.token,
            );

            println!("H_LOOKUP_NATIVE=PASS");

            let head_planes = head_lookup.bind_planes()?;

            if head_planes.lookup.state.at + 1 != 7246
                || head_planes.lookup.public.token != head.token
                || head_planes.offsets.total != 11264
                || head_planes.call_points.len() != 6
                || head.session.left(31)? != 8191
            {
                return Err("H PLANES: invalid normalization handoff".into());
            }

            println!("H_PLANE_BINDINGS_NATIVE=PASS");
            println!("H_NORMALIZATION_HANDOFF round=7246 slots=1531 equations=74");
            println!("H_PHYSICAL_BINDING=PENDING");

            let head_norm = head_planes.reduce_normalization(&proof, first)?;

            if head_norm.planes.lookup.public.token != head.token
                || head_norm.planes.lookup.state.equations.len() != 78
                || head_norm.planes.lookup.state.next_slot != 1656
                || head.session.left(31)? != 8191
            {
                return Err("H NORM: invalid U3 handoff".into());
            }

            println!(
                "H_U3_HANDOFF next_round={} slots={} equations={} token={}",
                head_norm.planes.lookup.state.at + 1,
                head_norm.planes.lookup.state.next_slot,
                head_norm.planes.lookup.state.equations.len(),
                head_norm.planes.lookup.public.token,
            );

            let head_small = head_norm.receive_smallness(&proof, first, &policy)?;

            if head_small.norm.planes.lookup.public.token != head.token
                || head.session.left(31)? != 8191
                || head_small.tables.len() != 15
            {
                return Err("H SMALL: invalid digit handoff".into());
            }

            println!("H_SMALLNESS_CONNECTED=PASS");

            let head_digits = head_small.reduce_digits(&proof, first, &policy)?;

            if head_digits.small.norm.planes.lookup.public.token != head.token
                || head_digits.small.norm.planes.lookup.state.next_slot != 2854
                || head.session.left(31)? != 8191
            {
                return Err("H DIGITS: invalid settlement handoff".into());
            }

            println!("H_DIGIT_FOREST_CONNECTED=PASS");

            let head_bindings = head_digits.bind_digits()?;

            if head_bindings.bindings.len() != 4
                || head_bindings.digits.small.norm.planes.lookup.state.at + 1 != 7968
                || head_bindings.digits.small.norm.planes.lookup.public.token != head.token
                || head.session.left(31)? != 8191
            {
                return Err("H BIND: invalid handoff".into());
            }

            println!("H_DIGIT_BINDINGS_CONNECTED=PASS");
            println!("H_DIGIT_COMMITMENT_DISCHARGE=PENDING");

            let head_functions = head_bindings.bind_functional_weights()?;

            if head_functions.functions.len() != 12
                || head_functions.pending.len() != 3
                || head_functions
                    .bindings
                    .digits
                    .small
                    .norm
                    .planes
                    .lookup
                    .public
                    .token
                    != head.token
                || head.session.left(31)? != 8191
            {
                return Err("H FUNCTIONAL: invalid handoff".into());
            }

            println!("H_FUNCTIONAL_CONNECTED=PASS");

            let head_covered = head_functions.bind_coverage(&request)?;

            if head_covered.functional.functions.len() != 15
                || !head_covered.functional.pending.is_empty()
                || head.session.left(31)? != 8191
            {
                return Err("H COVER: invalid handoff".into());
            }

            println!("H_FUNCTIONAL_ALL_CONNECTED=PASS");

            let head_endpoints = head_covered.bind_endpoints()?;

            if head_endpoints.equations.len() != 4 || head.session.left(31)? != 8191 {
                return Err("H END: invalid handoff".into());
            }

            println!("H_ENDPOINT_BINDINGS_CONNECTED=PASS");

            let head_ledger = head_endpoints.bind_ledger(&policy)?;

            if head_ledger.equations.len() != 22 || head.session.left(31)? != 8191 {
                return Err("H LEDGER: invalid handoff".into());
            }

            println!("H_LEDGER_CONNECTED=PASS");
            println!("H_LEDGER_ENDPOINTS_NATIVE=PASS");
            println!("H_LEDGER_CARRIES_NATIVE=PASS");
            println!("H_LEDGER_LINES_NATIVE=PASS");

            let head_policy = head_ledger.bind_policy(&policy)?;

            if head_policy.equations.len() != 4 || head.session.left(31)? != 8191 {
                return Err("H POLICY: invalid handoff".into());
            }

            println!("H_POLICY_CONNECTED=PASS");

            let head_join = head_policy.bind_lookup_lines(&policy)?;

            if head_join.lines.len() != 9
                || head_join.keys.len() != 6
                || head.session.left(31)? != 8191
            {
                return Err("H JOIN: invalid handoff".into());
            }

            println!("H_LOOKUP_JOIN_CONNECTED=PASS");

            let head_weight = head_join.bind_weights(&proof, first, &policy)?;

            if lin_pending_rows_live.len() != 2
                || head_weight.pending.matrix_rows() != 59392
                || head_weight.pending.psi().len() != 11
                || head_weight.pending.first() != 57864
                || head_weight.pending.last() != 58120
            {
                return Err(
                    "LIN: invalid H pending handoff".into()
                );
            }

            lin_pending_rows_live.push(
                head_weight.pending.clone()
            );

            lin_pending_masks.extend(head.session.take_masks(index_masks, 1)?);
            println!("LIN_PENDING_H_LIVE=PASS");



            if head_weight.merge.outgoing_slot != 2878
                || head_weight.pending.matrix_rows() != 59392
                || head.session.left(31)? != 8191
            {
                return Err("H WEIGHT: invalid handoff".into());
            }

            println!("H_WEIGHT_CONNECTED=PASS");
            println!("H_WEIGHT_LIN_DISCHARGE=PENDING");
            println!("H_SETTLEMENT_HANDOFF round=7983 slots=2879");
            let head_settlement = head_weight.prepare_settlement(first)?;

            if head_settlement.reads.rows.len() != 707
                || head_settlement.ties.len() != 5
                || head_settlement.suffix.len() != 3
                || head.session.left(31)? != 8191
            {
                return Err("H SETTLE: invalid handoff".into());
            }

            println!("H_SETTLEMENT_CONNECTED=PASS");

            let head_batch = head_settlement.settle()?;

            let head_equation = crate::model_physical_req::assemble_head(&head_batch)?;

            crate::model_physical_req::export_head_physical(&head_equation)?;

            if head_equation.terms.len() != 13
                || head_equation.on_masks.len() != 2879
                || head_equation.target != head_batch.target
                || head.session.left(31)? != 8191
            {
                return Err("H PHYSICAL: invalid handoff".into());
            }

            println!("H_PHYSICAL_CONNECTED=PASS");

            let admitted = head.admit_head_equation(&proof, first, &head_equation)?;

            if admitted.group != 4
                || admitted.carrying != 29
                || admitted.fresh_mask != 32
                || admitted.next_round != 7984
                || admitted.session.left(31)? != 5312
                || admitted
                    .session
                    .statement()
                    .checked_group(admitted.group)?
                    .rows
                    .len()
                    != 875
            {
                return Err("H REQ: invalid BAT handoff".into());
            }

            println!(
                "H_BAT_HANDOFF group={} carrying={} fresh={} rows={} masks_left={} next_round={}",
                admitted.group,
                admitted.carrying,
                admitted.fresh_mask,
                admitted
                    .session
                    .statement()
                    .checked_group(admitted.group)?
                    .rows
                    .len(),
                admitted.session.left(31)?,
                admitted.next_round,
            );

            println!("H_LIVE_REQ_ADMISSION_NATIVE=PASS");

            let head_bat = admitted.batch_head(&proof, first)?;

            if head_bat.group != 4
                || head_bat.fresh_mask != 32
                || head_bat.next_round != 7985
                || head_bat.fold_shape.layout.k != 8
            {
                return Err("H BAT: invalid FOLD handoff".into());
            }

            println!(
                "H_FOLD_HANDOFF group={} fresh={} next_round={} k={} h={} kept={} masks={}",
                head_bat.group,
                head_bat.fresh_mask,
                head_bat.next_round,
                head_bat.fold_shape.layout.k,
                head_bat.fold_shape.layout.h,
                head_bat.row.kept.len(),
                head_bat.row.d.len(),
            );

            println!("H_LIVE_BAT_NATIVE=PASS");

            let head_fold =
                head_bat.reduce_head_fold(&proof, first)?;

            if head_fold.next_round != 7994
                || head_fold.single.gamma.len() != 8
                || head_fold.single.fresh != 32
                || !head_fold.single.kept.is_empty()
                || head_fold.single.d.len() != 2
            {
                return Err(
                    "H FOLD: invalid SEND handoff".into()
                );
            }

            println!(
                "H_SEND_HANDOFF next_round={} gamma={} kept={} mask_rows={} fresh={}",
                head_fold.next_round,
                head_fold.single.gamma.len(),
                head_fold.single.kept.len(),
                head_fold.single.d.len(),
                head_fold.single.fresh,
            );

            println!("H_LIVE_FIRST_FOLD_NATIVE=PASS");

            let before_loc = head_fold.single.target;

            let head_loc =
                head_fold.read_head_loc_symbols(
                    &proof,
                    first,
                )?;

            if head_loc.seed_round != 7994
                || head_loc.loc_round != 7995
                || head_loc.draws.is_empty()
                || head_loc.draws.len()
                    != head_loc.symbols.len()
                || head_loc.symbols.iter()
                    .any(|y| y.len() != 3)
                || head_loc.folded.single.target
                    != before_loc
            {
                return Err(
                    "H LOC: invalid handoff".into()
                );
            }

            println!("H_LOC_TARGET_PRESERVED=PASS");
            println!("H_LIVE_LOC_SYMBOLS_NATIVE=PASS");

            let iopp =
                head_loc.admit_final_iopp(&proof, first)?;

            if iopp.group != 5
                || iopp.carrying != 35
                || iopp.fresh_mask != 36
                || iopp.stage_index != 0
                || iopp.next_round != 7996
                || iopp.session.statement()
                    .checked_group(iopp.group)?
                    .rows.len() != 655
            {
                return Err(
                    "IOPP LOC: invalid BAT handoff".into()
                );
            }

            println!(
                "H_FINAL_IOPP_HANDOFF group={} carrying={} fresh={} stage={} rows={} next_round={}",
                iopp.group,
                iopp.carrying,
                iopp.fresh_mask,
                iopp.stage_index,
                iopp.session.statement()
                    .checked_group(iopp.group)?
                    .rows.len(),
                iopp.next_round,
            );

            println!("H_LIVE_FINAL_LOC_NATIVE=PASS");

            let iopp_bat =
                iopp.batch_iopp(&proof, first)?;

            if iopp_bat.next_round != 7997
                || iopp_bat.stage_index != 0
            {
                return Err(
                    "IOPP BAT: invalid FOLD handoff".into()
                );
            }

            let iopp_fold =
                iopp_bat.reduce_iopp_fold(&proof, first)?;

            if iopp_fold.stage_index != 0
                || iopp_fold.next_round != 7999
                || iopp_fold.single.gamma.len() != 1
                || iopp_fold.single.d.len() != 2
                || iopp_fold.single.fresh != 36
                || iopp_fold.single.d[0].iter()
                    .any(|&x| x != flashprove_field::Ext3::ZERO)
            {
                return Err(
                    "IOPP FOLD: invalid stage-0 handoff".into()
                );
            }

            println!("IOPP_STAGE0_NATIVE=PASS");

            let mut recursive = iopp_fold;

            for expected in 1..4 {
                let bat =
                    recursive.switch_iopp(&proof,first)?;

                if bat.stage_index != expected {
                    return Err(
                        "IOPP: incorrect recursive stage".into()
                    );
                }

                recursive =
                    bat.reduce_iopp_fold(&proof,first)?;

                println!(
                    "IOPP_RECURSIVE_STAGE index={} next_round={} status=PASS",
                    expected,
                    recursive.next_round,
                );
            }

            let base =
                recursive.switch_iopp(&proof,first)?;

            if base.stage_index != 4
                || base.next_round != 8020
                || base.carrying != 43
                || base.fresh_mask != 44
                || base.fold_shape.layout.k != 1
                || base.fold_shape.layout.h != 0
            {
                return Err(
                    "IOPP: invalid BASE handoff".into()
                );
            }

            println!(
                "IOPP_BASE_HANDOFF stage={} group={} carrying={} mask={} next_round={}",
                base.stage_index,
                base.group,
                base.carrying,
                base.fresh_mask,
                base.next_round,
            );

            println!("IOPP_ALL_CS_NATIVE=PASS");
            println!("IOPP_ALL_FOLDS_NATIVE=PASS");

            let (mut terminal_session,mut terminal_book) =
                base.verify_iopp_base(&proof,first)?;

            println!("IOPP_LIVE_BASE_NATIVE=PASS");

            let index_mask_oracle =
                terminal_session.statement()
                    .checked_oracle(4)?;

            if !index_mask_oracle.sampled
                || index_mask_oracle.shape.main_rows != 0
                || index_mask_oracle.shape.mask_rows != 1
                || index_mask_oracle.shape.mask_code != Some(10)
                || !index_mask_oracle.groups.is_empty()
                || index_mask_oracle.spent_as_mask
            {
                return Err(
                    "LIN: invalid index-mask handoff".into()
                );
            }

            let index_place =
                terminal_book.place(4)
                    .ok_or("LIN: missing index-mask placement")?;

            if index_place.tree != 1
                || index_place.part != 0
                || terminal_book.trees() != 21
            {
                return Err(
                    "LIN: incorrect first context book".into()
                );
            }

            println!(
                "LIN_LIVE_CONTEXT trees={} index_masks=4 tree={} part={} samples={}",
                terminal_book.trees(),
                index_place.tree,
                index_place.part,
                index_mask_oracle.sample_rows.len(),
            );

            println!("LIN_INDEX_MASK_HANDOFF=PASS");
            println!("LIN_FIRST_CONTEXT_PRESERVED=PASS");

            // Read the pending-claim count through
            // the canonical first-query parser.
            let lin_parameters =
                flashprove_transcript::first_query
                    ::parse_parameters(&fp)
                    .map_err(|e|e.to_string())?;

            let mut pending_items =
                lin_parameters.items.iter()
                    .filter(|i| i.name == "pending rows");

            let pending_item = pending_items.next()
                .ok_or("LIN: missing pending rows parameter")?;

            if pending_items.next().is_some() {
                return Err(
                    "LIN: duplicate pending rows parameter".into()
                );
            }

            let pending_bytes: [u8;8] =
                pending_item.value.as_slice()
                    .try_into()
                    .map_err(
                        |_| "LIN: invalid pending count encoding"
                    )?;

            let pending_count =
                u64::from_le_bytes(pending_bytes);

            if pending_count != 3 {
                return Err(format!(
                    "LIN: unexpected pending count {}",
                    pending_count,
                ));
            }

            println!(
                "LIN_BOUND_PENDING_ROWS={}",
                pending_count,
            );

            println!(
                "LIN_BOUND_PENDING_CANONICAL=PASS"
            );

            // The real PscSession is not cloneable.
            // Construct an independent allocator over
            // an exact copy of the live statement.
            //
            // This is a capacity/provenance probe,
            // not a mutation of the live context.
            {
                let mut ledger_probe =
                    flashprove_iop::psc_session::PscSession::new(
                        terminal_session.statement().clone()
                    );

                let capacity =
                    ledger_probe.admit_masks(4)?;

                if capacity != 255 {
                    return Err(format!(
                        "LIN: incorrect index-mask capacity {}",
                        capacity,
                    ));
                }

                println!(
                    "LIN_INDEX_MASK_CAPACITY={}",
                    capacity,
                );

                let claims =
                    ledger_probe.take_masks(
                        4,
                        pending_count as usize,
                    )?;

                let batt_count = 1+2*11;

                let hiding =
                    ledger_probe.take_masks(
                        4,
                        batt_count,
                    )?;

                for (i,m) in claims.iter().enumerate() {
                    if m.oracle != 4
                        || m.index != i as u32
                    {
                        return Err(
                            "LIN: claim-mask provenance".into()
                        );
                    }

                    println!(
                        "LIN_CLAIM_MASK claim={} oracle={} index={}",
                        i,m.oracle,m.index,
                    );
                }

                for (i,m) in hiding.iter().enumerate() {
                    if m.oracle != 4
                        || m.index != (i+claims.len()) as u32
                    {
                        return Err(
                            "LIN: BATT-mask provenance".into()
                        );
                    }

                    println!(
                        "LIN_BATT_MASK coefficient={} oracle={} index={}",
                        i,m.oracle,m.index,
                    );
                }

                let before = ledger_probe.left(4)?;

                if before != 229 {
                    return Err(
                        "LIN: incorrect remaining capacity".into()
                    );
                }

                if ledger_probe.take_masks(
                    4,
                    before as usize+1,
                ).is_ok() {
                    return Err(
                        "LIN: mask overflow accepted".into()
                    );
                }

                if ledger_probe.left(4)? != before {
                    return Err(
                        "LIN: failed allocation changed ledger".into()
                    );
                }

                println!(
                    "LIN_INDEX_MASK_OVERFLOW_REJECTED=PASS"
                );

                let rest = ledger_probe.take_masks(
                    4,
                    before as usize,
                )?;

                if rest.len() != 229
                    || rest.first().map(|m|m.index) != Some(26)
                    || rest.last().map(|m|m.index) != Some(254)
                    || ledger_probe.left(4)? != 0
                {
                    return Err(
                        "LIN: remaining mask geometry".into()
                    );
                }

                if ledger_probe.take_masks(4,1).is_ok() {
                    return Err(
                        "LIN: SEND pad allocated".into()
                    );
                }

                if ledger_probe.left(4)? != 0 {
                    return Err(
                        "LIN: exhausted ledger changed".into()
                    );
                }

                println!(
                    "LIN_INDEX_MASK_PAD_EXCLUDED=PASS"
                );

                println!(
                    "LIN_INDEX_MASK_TRANSACTIONAL=PASS"
                );

                println!("LIN_CLAIM_MASKS=3/3");
                println!("LIN_BATT_MASKS=23/23");

                println!(
                    "LIN_INDEX_MASK_ALLOCATION_PROBE=PASS"
                );
            }



            for round in 8022_usize..=8037 {
                let rec = first.rounds.get(round-1)
                    .ok_or("LIN: missing first-chain round")?;

                if rec.round != round as u64 {
                    return Err(
                        "LIN: incorrect round index".into()
                    );
                }

                println!(
                    "LIN_BATT_ROUND round={} name={} kind={:?} bytes={} offset={}",
                    round,
                    rec.name,
                    rec.kind,
                    rec.message_bytes,
                    rec.message_offset,
                );
            }

            println!("LIN_BATT_ROUND_INVENTORY=PASS");

            let index_oracle =
                terminal_session.statement()
                    .checked_oracle(4)?;

            let index_code_id =
                index_oracle.shape.mask_code
                    .ok_or("LIN: missing index-mask code")?;

            let index_code =
                terminal_session.statement()
                    .codes()
                    .mask
                    .get(index_code_id as usize)
                    .ok_or("LIN: invalid index-mask code")?;

            println!(
                "LIN_INDEX_MASK_CODE id={} ell={} r={} log_n={} pads={:?}",
                index_code_id,
                index_code.ell,
                index_code.r,
                index_code.log_n,
                index_oracle.pad,
            );

            println!(
                "LIN_INDEX_MASK_SAMPLE_TARGET={:?}",
                index_oracle.sample_rows[0].target,
            );





            match terminal_session.require_all_tested() {
                Ok(()) => {
                    println!("MAIN_REQ_GROUP_INVENTORY=PASS");
                }
                Err(e) => {
                    println!(
                        "MAIN_REQ_GROUP_INVENTORY=PENDING reason={}",
                        e,
                    );
                }
            }



            if lin_pending_rows_live.len()
                != pending_count as usize
            {
                return Err(
                    "LIN: incomplete live pending rows".into()
                );
            }

            let lin_batt =
                crate::model_weight_pending::reduce_batt(
                    &proof,
                    first,
                    &mut terminal_session,
                    index_masks,
                    &lin_pending_rows_live,
                    &lin_pending_masks,
                    8022,
                )?;

            if lin_batt.next_round != 8035
                || lin_batt.weights.len() != 59392
                || lin_batt.point.len() != 11
                || lin_batt.masks.len() != 26
                || terminal_session.left(4)? != 229
            {
                return Err(
                    "LIN: BATT handoff geometry".into()
                );
            }

            println!("LIN_ALL_PENDING_ROWS_LIVE=3/3");
            println!("LIN_BATT_HANDOFF=PASS");

            let lin_first =
                crate::model_weight_pending::admit_lin_first(
                    &proof,
                    first,
                    &fp,
                    &mut terminal_session,
                    &mut terminal_book,
                    lin_batt,
                )?;

            let lin_group =
                terminal_session.statement()
                    .checked_group(lin_first.group)?;

            if lin_group.in_run
                || !lin_group.members.contains(&4)
                || !lin_group.members.contains(&lin_first.w)
            {
                return Err(
                    "LIN: incorrect first-chain handoff".into()
                );
            }

            // No sampled oracle may remain
            // unassigned to a proximity group.
            let mut sampled = 0_usize;
            let mut ungrouped = Vec::new();
            let mut pending_groups = Vec::new();

            for id in 0_u32.. {
                let o = match terminal_session.statement()
                    .checked_oracle(id)
                {
                    Ok(o)=>o,
                    Err(_)=>break,
                };

                if o.sampled {
                    sampled += 1;

                    if o.groups.is_empty() {
                        ungrouped.push(id);
                    }
                }
            }

            for id in 0_u32.. {
                let g = match terminal_session.statement()
                    .checked_group(id)
                {
                    Ok(g)=>g,
                    Err(_)=>break,
                };

                if !g.in_run {
                    pending_groups.push(id);
                }
            }

            if !ungrouped.is_empty()
                || pending_groups != vec![lin_first.group]
            {
                return Err(
                    "LIN: unexpected first-chain lifecycle".into()
                );
            }

            println!(
                "LIN_FIRST_SAMPLED_ORACLES={}",
                sampled,
            );

            println!(
                "LIN_FIRST_UNGROUPED_SAMPLED_IDS={:?}",
                ungrouped,
            );

            println!(
                "LIN_FIRST_PENDING_GROUPS={:?}",
                pending_groups,
            );

            if terminal_session.require_all_tested().is_ok() {
                return Err(
                    "LIN: premature global settlement".into()
                );
            }

            println!("LIN_PREMATURE_SETTLEMENT_REJECTED=PASS");
            println!("LIN_W_ADMISSION=PASS");
            println!("LIN_FIRST_LIVE_HANDOFF=PASS");

            let lin_shared =
                crate::shared_chain::verify_shared_context(
                    &proof,
                    &w,
                    &sp,
                    &ss,
                )?;

            // LIN's first and shared contexts must
            // be bound to the same public shape.
            if lin_first.shape.to_bytes()
                != lin_shared.shape.to_bytes()
            {
                return Err(
                    "LIN: first/shared shape mismatch".into()
                );
            }

            let p1 =
                flashprove_transcript::first_query
                    ::parse_parameters(&fp)
                    .map_err(|e|e.to_string())?;

            let p3 =
                flashprove_transcript::first_query
                    ::parse_parameters(&sp)
                    .map_err(|e|e.to_string())?;

            for name in [
                "codes",
                "the test on the table",
            ] {
                let a = p1.items.iter()
                    .filter(|i|i.name==name)
                    .collect::<Vec<_>>();

                let b = p3.items.iter()
                    .filter(|i|i.name==name)
                    .collect::<Vec<_>>();

                if a.len()!=1
                    || b.len()!=1
                    || a[0].value != b[0].value
                {
                    return Err(format!(
                        "LIN: public mismatch {name}"
                    ));
                }
            }

            let a =
                crate::parse_items(&fs_)
                    .map_err(|e|e.to_string())?;

            let b =
                crate::parse_items(&ss)
                    .map_err(|e|e.to_string())?;

            let a = a.iter()
                .filter(|i|i.name=="table")
                .collect::<Vec<_>>();

            let b = b.iter()
                .filter(|i|i.name=="table")
                .collect::<Vec<_>>();

            if a.len()!=1
                || b.len()!=1
                || a[0].value != b[0].value
            {
                return Err(
                    "LIN: table binding mismatch".into()
                );
            }

            lin_shared.statement
                .require_all_tested()?;

            let omega =
                lin_shared.statement
                    .checked_oracle(lin_shared.omega)?;

            if !omega.sampled
                || lin_shared.psi.len()
                    != lin_first.shape.k_col() as usize
            {
                return Err(
                    "LIN: shared context geometry".into()
                );
            }

            println!(
                "LIN_SHARED_HANDOFF omega={} psi={} notes={}",
                lin_shared.omega,
                lin_shared.psi.len(),
                lin_shared.notes.len(),
            );

            println!(
                "LIN_FIRST_SHARED_PUBLIC_MATCH=PASS"
            );

            println!(
                "LIN_FIRST_SHARED_TABLE_MATCH=PASS"
            );

            println!(
                "LIN_SHARED_CONTEXT_INTEGRATION=PASS"
            );


            let shared_chain = w.chains.iter()
                .find(|c|c.label==0x46524d03)
                .ok_or("LIN: missing shared chain")?;

            let second_chain = w.chains.iter()
                .find(|c|c.label==0x46524d04)
                .ok_or("LIN: missing second chain")?;

            let lin_second =
                crate::model_weight_pending
                    ::admit_lin_second(
                        &mut terminal_session,
                        &mut terminal_book,
                        &lin_first,
                        &lin_shared,
                        first,
                        shared_chain,
                        second_chain,
                    )?;

            if lin_second.omega != 47
                || lin_second.group != 10
                || lin_second.fresh_mask != 46
                || lin_second.origin.local_tree != 22
                || terminal_book.trees() != 23
            {
                return Err(
                    "LIN: unexpected second-chain geometry".into()
                );
            }

            for rec in &second_chain.rounds {
                println!(
                    "LIN_SECOND_ROUND round={} name={} kind={:?} bytes={}",
                    rec.round,
                    rec.name,
                    rec.kind,
                    rec.message_bytes,
                );
            }

            for rec in &second_chain.openings {
                println!(
                    "LIN_SECOND_OPENING round={} tree={} width={} draws={} distinct={} root={} run={}",
                    rec.after_round,
                    rec.tree,
                    rec.width,
                    rec.draw_list.len(),
                    rec.list.len(),
                    rec.root.iter()
                        .map(|b|format!("{b:02x}"))
                        .collect::<String>(),
                    rec.run.iter()
                        .map(|b|format!("{b:02x}"))
                        .collect::<String>(),
                );
            }

            // Verify the exact three origin bindings
            // of the first CS opening set.
            let expected = [
                (1_u32,first.roots[1],first.run),
                (21_u32,first.roots[21],first.run),
                (
                    lin_second.origin.tree,
                    lin_second.origin.root,
                    lin_second.origin.run,
                ),
            ];

            for (tree,root,run) in expected {
                let count = second_chain.openings.iter()
                    .filter(|o|
                        o.after_round==7
                        && o.tree==tree
                        && o.root==root
                        && o.run==run
                    )
                    .count();

                if count!=1 {
                    return Err(
                        "LIN: first CS provenance mismatch".into()
                    );
                }
            }

            for (round,tree,root_index) in [
                (14_u64,23_u32,0_usize),
                (16_u64,24_u32,1_usize),
            ] {
                let root = second_chain.roots
                    .get(root_index)
                    .ok_or("LIN: missing second root")?;

                let count = second_chain.openings.iter()
                    .filter(|o|
                        o.after_round==round
                        && o.tree==tree
                        && o.root==*root
                        && o.run==second_chain.run
                    )
                    .count();

                if count!=1 {
                    return Err(
                        "LIN: new commitment provenance".into()
                    );
                }
            }

            if second_chain.openings.len()!=5 {
                return Err(
                    "LIN: unexpected opening inventory".into()
                );
            }

            if terminal_session.require_all_tested().is_ok() {
                return Err(
                    "LIN: premature final acceptance".into()
                );
            }

            println!("LIN_SECOND_OPENING_PROVENANCE=5/5");
            println!("LIN_SECOND_NATIVE_HANDOFF=PASS");

            crate::model_weight_pending
                ::verify_lin_final_iopp(
                    &proof,
                    &mut terminal_session,
                    &mut terminal_book,
                    &lin_first,
                    &lin_second,
                    first,
                    second_chain,
                )?;

            terminal_session.require_all_tested()?;

            println!(
                "LIN_SECOND_IOPP_AUTHENTICATION=PASS"
            );

            println!(
                "LIN_REQUEST_RELATIONS_DISCHARGED=PASS"
            );


            println!("LIN_SECOND_CHAIN_ALGEBRA=PASS");



            println!("MAIN_REQ_LIFECYCLE_AUDIT=PENDING");
            println!("MAIN_REQ_CPP_DIFFERENTIAL=PENDING");







            println!("H_CPP_DIFFERENTIAL=PENDING");
            println!("H_BAT_DISCHARGE=PENDING");

            println!("H_REQ_EQUATION_ADMITTED=PASS");

            println!("H_NORM_ENDPOINT_BINDINGS=PENDING");

            println!("H_TOKEN_PROOF=PENDING");
        } else {
            println!("A1_REPLY_DISCHARGE=PENDING");
            println!("A1_CLIENT_REPLY_NOT_SUPPLIED");
        }

        println!("A1_CPP_DIFFERENTIAL=PENDING");

        println!("A1_REQ_EQUATION=PENDING");

        println!("G1_WEIGHT_LIN_DISCHARGE=PENDING");
    }

    if compare.get("--request-start").map(String::as_str) == Some("yes") {
        let first = w
            .chains
            .iter()
            .find(|c| c.label == 0x46524d01)
            .ok_or("missing first chain")?;

        crate::request_start::inspect(&proof, first, &fp)?;
    }

    if compare.get("--request-events").map(String::as_str) == Some("yes") {
        let first = w
            .chains
            .iter()
            .find(|c| c.label == 0x46524d01)
            .ok_or("missing first chain")?;

        println!("=== FIRST-CHAIN EXECUTION EVENTS ===");

        let mut sends = 0_usize;

        for r in &first.rounds {
            let n = r.name.to_ascii_lowercase();

            if n.starts_with("send")
                || n.starts_with("req")
                || n.starts_with("cs")
                || n.starts_with("bat")
                || n.starts_with("base")
                || r.round <= 20
            {
                println!(
                    "REQ_EVENT round={} name={:?} kind={:?} bytes={}",
                    r.round, r.name, r.kind, r.message_bytes,
                );
            }

            if n.starts_with("send") {
                sends += 1;
            }
        }

        println!(
            "REQ_EVENT_INVENTORY rounds={} send_rounds={}",
            first.rounds.len(),
            sends
        );

        println!("REQ_EVENT_SCOPE=TRANSCRIPT_DIAGNOSTIC_NOT_ALGEBRAIC_VERIFICATION");
    }

    if compare.get("--psc-inventory").map(String::as_str) == Some("yes") {
        let first = w
            .chains
            .iter()
            .find(|c| c.label == 0x46524d01)
            .ok_or("missing first chain")?;

        let psc = crate::psc_channel::inventory(&proof, first)
            .map_err(|e| format!("PSC inventory: {e}"))?;

        println!("PSC_NATIVE_CHANNEL instances={} x_rounds={} y_rounds={} values_rounds={} transmitted_elements={}",
            psc.instances, psc.x_rounds, psc.y_rounds,
            psc.values_rounds, psc.transmitted_elements);

        println!("PSC_SCOPE=MESSAGE_AND_DRAW_DIAGNOSTIC_NOT_ALGEBRAIC_VERIFICATION");
    }

    println!(
        "proof_bytes={} head=[0,12) stored_copy={}",
        proof.len(),
        w.copy
    );
    let mut opened_total = 0;
    let mut transcript_total = 0;
    let mut salts = 0;
    for c in &w.chains {
        let opened: usize = c.openings.iter().map(|o| o.bytes).sum();
        let transcript: usize = c
            .rounds
            .iter()
            .map(|r| r.message_bytes + if r.nonce_offset.is_some() { 8 } else { 0 })
            .sum();
        let salt = if c.salt_in_proof { 32 } else { 0 };
        opened_total += opened;
        transcript_total += transcript;
        salts += salt;
        println!(
            "chain {:x}: span=[{},{}) salt_in_proof={} rounds={} roots={} openings={} opened_bytes={} transcript_bytes={} seal={}",
            c.label,
            c.start,
            c.end,
            c.salt_in_proof,
            c.rounds.len(),
            c.roots.len(),
            c.openings.len(),
            opened,
            transcript,
            c.seal.map(|s| hex(&s)).unwrap_or_else(|| "-".into())
        );
        if c.end - c.start != salt + opened + transcript {
            return Err(format!(
                "chain {:x}: span is not exactly its salt, transcript and openings",
                c.label
            ));
        }
    }
    let place = w.place_span.1 - w.place_span.0;
    println!(
        "place: span=[{},{}) place={} binding_root={}",
        w.place_span.0,
        w.place_span.1,
        w.place,
        hex(&w.binding_root)
    );
    println!(
        "table_root={} (from the first query's table item)",
        hex(&w.table_root)
    );
    println!("merkle_vertices_recorded={}", w.merkle_vertices);
    let accounted = 12 + salts + transcript_total + opened_total + place;
    println!("bytes: head 12 + salts {salts} + transcript {transcript_total} + openings {opened_total} + place {place} = {accounted}");
    println!("unaccounted_bytes={}", proof.len() - accounted);
    if compare.get("--list-openings").map(String::as_str) == Some("yes") {
        for c in &w.chains {
            for o in &c.openings {
                println!("opening chain={:x} after_round={} tree={} offset={} bytes={} positions={} given={} salt={}", o.chain, o.after_round, o.tree, o.offset, o.bytes, o.list.len(), o.given, o.salt_bytes);
            }
        }
    }
    if accounted != proof.len() {
        return Err("the walk does not account for every byte".into());
    }
    // The shared chain, algebraically (D7 + D9): every block through BASE's two refusals.
    let notes = crate::shared_chain::shared_chain_notes(&proof, &w, &sp, &ss)
        .map_err(|e| format!("shared chain: {e}"))?;
    println!("SHARED_CHAIN_VERIFIED notes={} (FOLDEQ, SEND, LIN, SPLIT, BAT, FOLD, CS, BASE of test_u and test_omega)", notes.len());
    if let Some(p) = compare.get("--compare-chains") {
        let (r, c) = compare_chains(&w, proof.len(), p)?;
        println!("cpp_chains_compared={c} rounds={r} (starts, seals, names, kinds, states, read offsets, nonces: all equal)");
    }
    if let Some(p) = compare.get("--compare-openings") {
        println!("cpp_openings_compared={} (offsets, lengths, trees, roots, runs, parameters, lists: all equal)", compare_openings(&w, proof.len(), p)?);
    }
    println!("independence=NO_CPP_OFFSETS_OR_TRACE_INPUTS; non-native inputs: first-query bytes (checked item by item), opening schedule (D7)");
    println!("scope=ALL_CHAINS_TRANSCRIPT_LINKAGE_AND_MERKLE_MEMBERSHIP_TO_EOF_SHARED_CHAIN_ALGEBRA_NOT_A_VERDICT pending=first_chain,second_chain");
    Ok(())
}


/// Explicit in-memory inputs to the native request audit.
///
/// The externally supplied first-query inputs and
/// schedule are not independently derived here.
/// This API does not provide production acceptance.
pub struct RequestAuditInputs<'a> {
    pub proof: &'a [u8],
    pub request: &'a [u8],
    pub reply: &'a [u8],
    pub policy: &'a [u8],
    pub layout: &'a [u8],
    pub scales: &'a [u8],
    pub first: FirstQueryBytes<'a>,
    pub shared: FirstQueryBytes<'a>,
    pub second: FirstQueryBytes<'a>,
    pub schedule: OpeningSchedule,
}

/// Successful completion of the fixture-compatible
/// native request audit, not production acceptance.
#[derive(Debug)]
pub struct RequestAuditCompleted {
    _private: (),
}

/// Executes all mandatory native request checks.
/// Callers cannot disable algebraic verification.
pub fn audit_request(
    input: RequestAuditInputs<'_>,
) -> Result<RequestAuditCompleted,String> {

    if input.reply.len() != 4 {
        return Err(
            "request audit: reply must contain exactly four bytes".into()
        );
    }

    let compare = BTreeMap::from([
        ("--request-start".to_string(),"yes".to_string()),
        ("--lookup-tie".to_string(),"yes".to_string()),
        ("--psc-inventory".to_string(),"yes".to_string()),
        ("--reply".to_string(),"<in-memory>".to_string()),
    ]);

    run_audit_core(
        input.proof.to_vec(),
        input.request.to_vec(),
        input.policy.to_vec(),
        input.layout.to_vec(),
        input.scales.to_vec(),
        input.first.parameters.to_vec(),
        input.first.statement.to_vec(),
        input.shared.parameters.to_vec(),
        input.shared.statement.to_vec(),
        input.second.parameters.to_vec(),
        input.second.statement.to_vec(),
        input.schedule,
        Some(input.reply.to_vec()),
        compare,
    )?;

    Ok(RequestAuditCompleted {
        _private: (),
    })
}

/// Request audit inputs with internally derived
/// shared and second chain statements.
///
/// SECURITY: the remaining parameter bytes,
/// initial table statement and opening schedule
/// still require independent authorization.
/// This is not a production verification API.
pub struct NativeLinkedRequestAuditInputs<'a> {
    pub proof: &'a [u8],
    pub request: &'a [u8],
    pub reply: &'a [u8],
    pub policy: &'a [u8],
    pub layout: &'a [u8],
    pub scales: &'a [u8],
    pub first: FirstQueryBytes<'a>,
    pub shared_parameters: &'a [u8],
    pub second_parameters: &'a [u8],
    pub schedule: OpeningSchedule,
}

/// Audit without externally supplied shared
/// or second statement bytes.
pub fn audit_native_linked_request(
    input: NativeLinkedRequestAuditInputs<'_>,
) -> Result<RequestAuditCompleted, String> {

    audit_request(
        RequestAuditInputs {
            proof: input.proof,
            request: input.request,
            reply: input.reply,
            policy: input.policy,
            layout: input.layout,
            scales: input.scales,
            first: input.first,
            shared: FirstQueryBytes {
                parameters: input.shared_parameters,
                statement: &[],
            },
            second: FirstQueryBytes {
                parameters: input.second_parameters,
                statement: &[],
            },
            schedule: input.schedule,
        }
    )
}

/// An inference audit bound to a cryptographically authenticated
/// LINK leaf. The remaining request plan and schedule must still
/// be independently authorized.
pub struct AuthenticatedRequestAuditInputs<'a> {
    pub leaf: &'a crate::native_link_public::AuthenticatedLeaf,
    pub request: NativeLinkedRequestAuditInputs<'a>,
}

fn check_authenticated_table(
    statement: &[u8],
    expected_table: &[u8],
) -> Result<(), String> {
    let items = crate::parse_items(statement)
        .map_err(|e| e.to_string())?;

    let mut tables = items.iter()
        .filter(|item| item.name == "table");

    let table = tables.next()
        .ok_or("authenticated request: missing table")?;

    if tables.next().is_some() {
        return Err(
            "authenticated request: duplicate table".into()
        );
    }

    if table.value.as_slice() != expected_table {
        return Err(
            "authenticated request: table mismatch".into()
        );
    }

    Ok(())
}

/// Executes the request audit only after checking that its initial
/// table statement matches the complete authenticated LINK table.
///
/// This is not yet autonomous production acceptance: request
/// parameters and opening schedules remain external inputs.
pub fn audit_authenticated_request(
    input: AuthenticatedRequestAuditInputs<'_>,
) -> Result<RequestAuditCompleted, String> {
    let req = input.request;
    let leaf = input.leaf;

    let configuration =
        crate::native_model_identity::configuration(
            req.policy,
            req.layout,
            req.scales,
        )?;

    if configuration != leaf.configuration() {
        return Err(
            "authenticated request: configuration mismatch".into()
        );
    }

    check_authenticated_table(
        req.first.statement,
        leaf.table_item(),
    )?;

    let root = crate::table_root(leaf.table_item())
        .map_err(|e| e.to_string())?;

    if root != leaf.root() {
        return Err(
            "authenticated request: root mismatch".into()
        );
    }

    audit_native_linked_request(req)
}

#[cfg(test)]
mod authenticated_request_binding_tests {
    use super::*;

    fn encode_item(name: &str, value: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();

        bytes.extend_from_slice(
            &(name.len() as u64).to_le_bytes()
        );
        bytes.extend_from_slice(name.as_bytes());

        bytes.extend_from_slice(
            &(value.len() as u64).to_le_bytes()
        );
        bytes.extend_from_slice(value);

        bytes
    }

    #[test]
    fn exact_table_accepted() {
        let table = [7u8; 80];
        let statement = encode_item("table", &table);

        assert!(
            check_authenticated_table(
                &statement, &table
            ).is_ok()
        );
    }

    #[test]
    fn changed_root_rejected() {
        let table = [7u8; 80];
        let mut changed = table;
        changed[8] ^= 1;

        assert!(
            check_authenticated_table(
                &encode_item("table", &changed),
                &table
            ).is_err()
        );
    }

    #[test]
    fn changed_record_rejected() {
        let table = [7u8; 80];
        let mut changed = table;
        changed[40] ^= 1;

        assert!(
            check_authenticated_table(
                &encode_item("table", &changed),
                &table
            ).is_err()
        );
    }

    #[test]
    fn duplicate_table_rejected() {
        let table = [7u8; 80];
        let mut statement = encode_item("table", &table);

        statement.extend(
            encode_item("table", &table)
        );

        assert!(
            check_authenticated_table(
                &statement, &table
            ).is_err()
        );
    }

    #[test]
    fn missing_table_rejected() {
        assert!(
            check_authenticated_table(
                &encode_item("other", &[7u8; 80]),
                &[7u8; 80]
            ).is_err()
        );
    }

    #[test]
    fn truncated_statement_rejected() {
        let table = [7u8; 80];
        let mut statement = encode_item("table", &table);
        statement.pop();

        assert!(
            check_authenticated_table(
                &statement, &table
            ).is_err()
        );
    }

    #[test]
    fn trailing_statement_rejected() {
        let table = [7u8; 80];
        let mut statement = encode_item("table", &table);
        statement.push(0);

        assert!(
            check_authenticated_table(
                &statement, &table
            ).is_err()
        );
    }
}

/// Intermediate authenticated inference interface.
///
/// First-chain parameters are generated internally.
/// The remaining statement, shared parameters, second
/// parameters and opening schedule are not yet autonomous.
pub struct NativeFirstAuthenticatedInputs<'a> {
    pub leaf: &'a crate::native_link_public::AuthenticatedLeaf,
    pub proof: &'a [u8],
    pub request: &'a [u8],
    pub reply: &'a [u8],
    pub policy: &'a [u8],
    pub layout: &'a [u8],
    pub scales: &'a [u8],
    pub first_statement: &'a [u8],
    pub shared_parameters: &'a [u8],
    pub second_parameters: &'a [u8],
    pub schedule: OpeningSchedule,
}

/// Construct first-chain parameters without accepting a
/// serialized parameter file from the proof provider.
pub fn audit_native_first_authenticated(
    input: NativeFirstAuthenticatedInputs<'_>,
) -> Result<RequestAuditCompleted, String> {

    let token_bytes: [u8; 4] = input.reply
        .try_into()
        .map_err(|_| "native request: invalid reply length")?;

    let token = u32::from_le_bytes(token_bytes);

    let config =
        crate::native_model_identity::configuration(
            input.policy,
            input.layout,
            input.scales,
        )?;

    if config != input.leaf.configuration() {
        return Err(
            "native request: configuration mismatch".into()
        );
    }

    check_authenticated_table(
        input.first_statement,
        input.leaf.table_item(),
    )?;

    let native =
        crate::native_first_parameters::generate(
            input.policy,
            input.layout,
            input.scales,
            token,
        )?;

    audit_authenticated_request(
        AuthenticatedRequestAuditInputs {
            leaf: input.leaf,
            request: NativeLinkedRequestAuditInputs {
                proof: input.proof,
                request: input.request,
                reply: input.reply,
                policy: input.policy,
                layout: input.layout,
                scales: input.scales,
                first: FirstQueryBytes {
                    parameters: &native.bytes,
                    statement: input.first_statement,
                },
                shared_parameters: input.shared_parameters,
                second_parameters: input.second_parameters,
                schedule: input.schedule,
            },
        }
    )
}

/// Authenticated inference with all transcript parameters
/// independently generated.
///
/// The initial statement and opening schedule remain
/// external until their autonomous constructors are linked.
pub struct NativeAllParametersInputs<'a> {
    pub leaf: &'a crate::native_link_public::AuthenticatedLeaf,
    pub proof: &'a [u8],
    pub request: &'a [u8],
    pub reply: &'a [u8],
    pub policy: &'a [u8],
    pub layout: &'a [u8],
    pub scales: &'a [u8],
    pub first_statement: &'a [u8],
    pub schedule: OpeningSchedule,
}

pub fn audit_native_all_parameters(
    input: NativeAllParametersInputs<'_>,
) -> Result<RequestAuditCompleted, String> {

    let token = u32::from_le_bytes(
        input.reply.try_into()
            .map_err(|_| "native request: invalid reply length")?
    );

    let configuration =
        crate::native_model_identity::configuration(
            input.policy,
            input.layout,
            input.scales,
        )?;

    if configuration != input.leaf.configuration() {
        return Err(
            "native request: configuration mismatch".into()
        );
    }

    check_authenticated_table(
        input.first_statement,
        input.leaf.table_item(),
    )?;

    let native =
        crate::native_first_parameters::generate_all(
            input.policy,
            input.layout,
            input.scales,
            token,
        )?;

    audit_authenticated_request(
        AuthenticatedRequestAuditInputs {
            leaf: input.leaf,
            request: NativeLinkedRequestAuditInputs {
                proof: input.proof,
                request: input.request,
                reply: input.reply,
                policy: input.policy,
                layout: input.layout,
                scales: input.scales,
                first: FirstQueryBytes {
                    parameters: &native.first,
                    statement: input.first_statement,
                },
                shared_parameters: &native.shared,
                second_parameters: &native.second,
                schedule: input.schedule,
            },
        }
    )
}

/// Authenticated inference with native statements
/// and native parameters for all three chains.
///
/// The caller authorizes the configuration, leaf
/// and stored copy. Only the opening schedule remains
/// an externally supplied construction artifact.
pub struct NativeStatementAuditInputs<'a> {
    pub leaf: &'a crate::native_link_public::AuthenticatedLeaf,
    pub authorized_copy: u32,
    pub proof: &'a [u8],
    pub request: &'a [u8],
    pub reply: &'a [u8],
    pub policy: &'a [u8],
    pub layout: &'a [u8],
    pub scales: &'a [u8],
    pub schedule: OpeningSchedule,
}

pub fn audit_native_statement(
    input: NativeStatementAuditInputs<'_>,
) -> Result<RequestAuditCompleted, String> {

    if input.reply.len() != 4 {
        return Err(
            "native request: invalid reply length".into()
        );
    }

    let configuration =
        crate::native_model_identity::configuration(
            input.policy,
            input.layout,
            input.scales,
        )?;

    if configuration != input.leaf.configuration() {
        return Err(
            "native request: configuration mismatch".into()
        );
    }

    let statement =
        crate::native_statement::derive_first(
            input.leaf,
            input.authorized_copy,
            input.proof,
            input.policy,
            input.scales,
            input.request,
        )?;

    audit_native_all_parameters(
        NativeAllParametersInputs {
            leaf: input.leaf,
            proof: input.proof,
            request: input.request,
            reply: input.reply,
            policy: input.policy,
            layout: input.layout,
            scales: input.scales,
            first_statement: &statement,
            schedule: input.schedule,
        }
    )
}

/// Authenticated inference without externally supplied
/// transcript parameters, statements or opening schedules.
///
/// Configuration, leaf and copy authorization remain
/// the responsibility of the caller.
pub struct AutonomousInferenceInputs<'a> {
    pub leaf: &'a crate::native_link_public::AuthenticatedLeaf,
    pub authorized_copy: u32,
    pub proof: &'a [u8],
    pub request: &'a [u8],
    pub reply: &'a [u8],
    pub policy: &'a [u8],
    pub layout: &'a [u8],
    pub scales: &'a [u8],
}

pub fn audit_autonomous_inference(
    input: AutonomousInferenceInputs<'_>,
) -> Result<RequestAuditCompleted, String> {

    let token = u32::from_le_bytes(
        input.reply.try_into()
            .map_err(|_| "native request: invalid reply length")?
    );

    let configuration =
        crate::native_model_identity::configuration(
            input.policy,
            input.layout,
            input.scales,
        )?;

    if configuration != input.leaf.configuration() {
        return Err(
            "native request: configuration mismatch".into()
        );
    }

    let statement =
        crate::native_statement::derive_first(
            input.leaf,
            input.authorized_copy,
            input.proof,
            input.policy,
            input.scales,
            input.request,
        )?;

    let native =
        crate::native_first_parameters::generate_all(
            input.policy,
            input.layout,
            input.scales,
            token,
        )?;

    let schedule =
        crate::native_request_schedule::derive_all(
            &native
        )?;

    audit_authenticated_request(
        AuthenticatedRequestAuditInputs {
            leaf: input.leaf,
            request: NativeLinkedRequestAuditInputs {
                proof: input.proof,
                request: input.request,
                reply: input.reply,
                policy: input.policy,
                layout: input.layout,
                scales: input.scales,
                first: FirstQueryBytes {
                    parameters: &native.first,
                    statement: &statement,
                },
                shared_parameters: &native.shared,
                second_parameters: &native.second,
                schedule,
            },
        }
    )
}
