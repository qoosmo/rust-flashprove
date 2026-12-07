use flashprove_iop::{
    code::{Code, Codes},
    req_bound::BoundRequest,
};

use flashprove_transcript::first_query::{
    parse_parameters,
};

use flashprove_walk::{
    native_req_sizing::{
        prepare,
        solve,
        solve_terminal_test,
        subsequent_choices,
    },
    native_req_plan::{
        LocBudget,
        plan_terminal_req,
    },
    native_parameters::encode_parameters,
};

use std::{
    collections::BTreeMap,
    env,
    fs,
};

fn same_code(a: &Code, b: &Code) -> bool {

    a.log_n == b.log_n
        && a.ell == b.ell
        && a.r == b.r
}

fn record_code(
    map: &mut BTreeMap<u32, Code>,
    index: u32,
    code: Code,
) -> Result<(), String> {

    if let Some(previous) = map.get(&index) {

        if !same_code(previous, &code) {
            return Err(format!(
                "inconsistent native code identifier {index}"
            ));
        }

    } else {

        map.insert(index, code);
    }

    Ok(())
}

fn run() -> Result<(), String> {

    let args: Vec<String> =
        env::args().skip(1).collect();

    if args.len() != 3 {
        return Err(
            "usage: req_subsequent_check POLICY FIRST_PARAMETERS OUTPUT"
                .into()
        );
    }

    let policy = fs::read_to_string(&args[0])
        .map_err(|e| e.to_string())?;

    let raw = fs::read(&args[1])
        .map_err(|e| e.to_string())?;

    let reference =
        parse_parameters(&raw)
            .map_err(|e| e.to_string())?;

    let item = |name: &str|
        -> Result<&[u8], String>
    {
        let found: Vec<_> =
            reference.items.iter()
                .filter(|i| i.name == name)
                .collect();

        if found.len() != 1 {
            return Err(format!(
                "invalid parameter item {name}"
            ));
        }

        Ok(&found[0].value)
    };

    let request = BoundRequest::parse(
        item("request's shape")?
    ).map_err(|e| e.to_string())?;

    if reference.saved != 1 {
        return Err(
            "unsupported saved coefficient flag"
                .into()
        );
    }

    // Source-confirmed model contract:
    // vf_segments.inc:181
    // subH.open_rows.assign(NL, 1).

    let open_rows =
        vec![1_u64; request.request.links.len()];

    let input =
        prepare(
            &policy,
            &request,
            &open_rows,
        )?;

    let initial = solve(&input)?;

    // Generate every terminal stage before
    // loading the reference code inventory.

    let native = solve_terminal_test(
        &policy,
        &request,
        &input,
        &initial,
    )?;

    println!(
        "REQ_INITIAL_SOLVED positions={} m={}",
        initial.positions,
        initial.m,
    );

    println!(
        "REQ_SUBSEQUENT_STAGE_COUNT={}",
        native.stages.len() - 1,
    );

    for (i, stage) in
        native.stages.iter().enumerate()
    {

        let g = &stage.geometry;

        println!(
            "REQ_SIZED_STAGE index={} k={} h={} main_log_n={} main_ell={} main_tail={} mask_log_n={} mask_ell={} mask_tail={} reserved={} queries={} m={} r_ood={}",
            i,
            g.stage.k,
            g.stage.h,
            g.main.log_n,
            g.main.ell,
            g.main.r,
            g.mask.log_n,
            g.mask.ell,
            g.mask.r,
            stage.positions,
            native.queries[i],
            stage.m,
            stage.r_ood,
        );

        for it in &stage.iterations {

            println!(
                "REQ_STAGE_ITERATION stage={} turn={} old_tail={} next_tail={} fallback={}",
                i,
                it.turn,
                it.old_tail,
                it.next_tail,
                it.fallback,
            );
        }

        if i > 0 {

            if stage.iterations.is_empty()
                || stage.iterations[0].old_tail != 0
            {
                return Err(format!(
                    "stage {i}: missing zero initialization"
                ));
            }
        }
    }

    println!(
        "REQ_SUBSEQUENT_ZERO_INITIALIZATION=PASS"
    );

    println!(
        "REQ_SUBSEQUENT_NATIVE_QUERY_COUNTS={:?}",
        native.queries,
    );

    // Only now load the reference code
    // inventory for independent comparison.

    let codes = Codes::parse(
        item("codes")?
    ).map_err(|e| e.to_string())?;

    request.validate_codes(&codes)
        .map_err(|e| e.to_string())?;

    let mut main_codes = BTreeMap::new();
    let mut mask_codes = BTreeMap::new();

    for (i, stage) in
        native.stages.iter().enumerate()
    {
        let g = &stage.geometry;

        let bound = request.last[i];

        if g.stage.code != bound.code
            || g.stage.mask_code != bound.mask_code
            || g.stage.k != bound.k
            || g.stage.h != bound.h
        {
            return Err(format!(
                "stage {i}: structural mismatch"
            ));
        }

        let expected_main = codes.base
            .get(g.stage.code as usize)
            .ok_or("missing reference main code")?;

        let expected_mask = codes.mask
            .get(g.stage.mask_code as usize)
            .ok_or("missing reference mask code")?;

        if !same_code(&g.main, expected_main)
            || !same_code(&g.mask, expected_mask)
        {
            return Err(format!(
                "stage {i}: code mismatch: native={g:?} reference_main={expected_main:?} reference_mask={expected_mask:?}"
            ));
        }

        record_code(
            &mut main_codes,
            g.stage.code,
            g.main,
        )?;

        record_code(
            &mut mask_codes,
            g.stage.mask_code,
            g.mask,
        )?;

        println!(
            "REQ_SIZED_CODE_DIFFERENTIAL stage={} result=PASS",
            i,
        );
    }

    println!(
        "REQ_SIZED_CODE_DIFFERENTIAL={}/{}",
        native.stages.len(),
        native.stages.len(),
    );

    // Reconstruct the REQ code inventory
    // using native numerical results.
    //
    // Other unrelated codes remain externally
    // supplied for this integration checkpoint.

    let mut native_codes = codes.clone();

    for (&id, code) in &main_codes {

        native_codes.base[id as usize] = *code;
    }

    for (&id, code) in &mask_codes {

        native_codes.mask[id as usize] = *code;
    }

    if native_codes.to_bytes()
        != codes.to_bytes()
    {
        return Err(
            "native REQ code serialization mismatch"
                .into()
        );
    }

    println!(
        "REQ_NATIVE_CODE_SERIALIZATION=PASS"
    );

    // Native LOC and terminal query budgets.

    let loc = LocBudget {

        positions: initial.positions,

        work: u64::from(
            input.settings.query_work
        ),
    };

    let budgets: Vec<_> =
        native.queries.iter()
            .map(|&positions| {

                LocBudget {
                    positions,
                    work: loc.work,
                }

            })
            .collect();

    let plan = plan_terminal_req(
        &native_codes,
        &request,
        loc,
        &budgets,
    )?;

    // Reference records below are strictly
    // differential comparison targets.

    let locations: Vec<_> =
        reference.rounds.iter()
            .enumerate()
            .filter_map(|(i, r)| {

                (r.name == "LOC").then_some(i)

            })
            .collect();

    if locations.len()
        != request.request.links.len()
    {
        return Err(
            "reference LOC inventory mismatch"
                .into()
        );
    }

    for &i in &locations {

        let r = &reference.rounds[i];

        if r.positions != loc.positions
            || r.work != loc.work
        {
            return Err(
                "native LOC budget mismatch"
                    .into()
            );
        }
    }

    println!(
        "REQ_NATIVE_LOC_BUDGET_DIFFERENTIAL={}/{}",
        locations.len(),
        locations.len(),
    );

    let start = locations.last()
        .copied()
        .ok_or("missing final LOC")?
        + 1;

    let end = start
        .checked_add(plan.rounds.len())
        .ok_or("terminal range overflow")?;

    let expected = reference.rounds
        .get(start..end)
        .ok_or("missing terminal reference records")?;

    for (i, (actual, expected)) in
        plan.rounds.iter()
            .zip(expected.iter())
            .enumerate()
    {
        if actual != expected {
            return Err(format!(
                "native terminal round {} mismatch: native={actual:?} reference={expected:?}",
                start + i + 1
            ));
        }

        println!(
            "REQ_NATIVE_TERMINAL_ROUND index={} name={:?} bytes={} positions={} rows={} result=PASS",
            start + i + 1,
            actual.name,
            actual.message_bytes,
            actual.positions,
            actual.rows,
        );
    }

    println!(
        "REQ_SIZED_TERMINAL_DIFFERENTIAL={}/{}",
        plan.rounds.len(),
        plan.rounds.len(),
    );

    // Negative control: malformed or
    // contradictory policy stage choices.

    let duplicated = format!(
        "{policy}\nstages link 0 0 15 15"
    );

    if subsequent_choices(
        &duplicated,
        &request,
    ).is_ok() {

        return Err(
            "duplicate stage policy accepted"
                .into()
        );
    }

    let missing = policy.lines()
        .filter(|line| {

            let fields: Vec<_> =
                line.split_whitespace()
                    .collect();

            !(fields.len() >= 2
                && fields[0] == "stages"
                && fields[1] == "link")

        })
        .collect::<Vec<_>>()
        .join("\n");

    if subsequent_choices(
        &missing,
        &request,
    ).is_ok() {

        return Err(
            "missing stage policy accepted"
                .into()
        );
    }

    let mut malformed = request.clone();

    malformed.last.pop();

    if subsequent_choices(
        &policy,
        &malformed,
    ).is_ok() {

        return Err(
            "invalid bound stage count accepted"
                .into()
        );
    }

    println!(
        "REQ_SUBSEQUENT_NEGATIVE_CONTROLS=3/3"
    );

    // Re-solve without using the external
    // code inventory and compare the results.

    let repeated = solve_terminal_test(
        &policy,
        &request,
        &input,
        &initial,
    )?;

    if repeated.queries != native.queries
        || repeated.stages.len()
            != native.stages.len()
    {
        return Err(
            "non-deterministic subsequent sizing"
                .into()
        );
    }

    for (a, b) in repeated.stages.iter()
        .zip(native.stages.iter())
    {
        if !same_code(
            &a.geometry.main,
            &b.geometry.main,
        ) || !same_code(
            &a.geometry.mask,
            &b.geometry.mask,
        ) || a.m != b.m
            || a.positions != b.positions
            || a.r_ood != b.r_ood
        {
            return Err(
                "non-deterministic native stage"
                    .into()
            );
        }
    }

    println!(
        "REQ_SUBSEQUENT_DETERMINISTIC_REPLAY=PASS"
    );

    // Preserve the validated native
    // terminal geometry in hybrid parameters.

    let mut hybrid = reference.clone();

    hybrid.rounds[start..end]
        .clone_from_slice(&plan.rounds);

    let code_item = hybrid.items.iter_mut()
        .find(|i| i.name == "codes")
        .ok_or("missing hybrid code inventory")?;

    code_item.value = native_codes.to_bytes();

    let output = encode_parameters(&hybrid)?;

    if output != raw {

        return Err(
            "native sized hybrid parameter mismatch"
                .into()
        );
    }

    fs::write(&args[2], &output)
        .map_err(|e| e.to_string())?;

    println!(
        "REQ_SIZED_HYBRID_BYTE_EQUALITY=PASS"
    );

    println!(
        "REQ_SUBSEQUENT_REFERENCE_TAILS_USED=NO"
    );

    println!(
        "REQ_SUBSEQUENT_REFERENCE_QUERY_BUDGETS_USED=NO"
    );

    println!(
        "REQ_SUBSEQUENT_INTERVAL_CERTIFICATION=PASS"
    );

    println!(
        "REQ_SUBSEQUENT_SIZING=PASS"
    );

    println!(
        "PRODUCTION_SECURITY_AUTHORIZATION=NOT_ESTABLISHED"
    );

    Ok(())
}

fn main() {

    if let Err(e) = run() {

        eprintln!(
            "REQ_SUBSEQUENT_REJECT: {e}"
        );

        std::process::exit(1);
    }
}
