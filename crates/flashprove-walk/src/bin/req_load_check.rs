use flashprove_iop::{
    code::Codes,
    req_bound::BoundRequest,
};

use flashprove_transcript::first_query::{
    parse_parameters,
};

use flashprove_walk::{
    native_req_load::load_from_bound_codes,
    native_req_plan::{
        LocBudget,
        plan_transition,
        segment_initial_samples,
        segment_later_samples,
    },
};

use std::{env, fs};

fn run() -> Result<(), String> {

    let args: Vec<String> =
        env::args().skip(1).collect();

    if args.len() != 1 {

        return Err(
            "usage: req_load_check FIRST_PARAMETERS".into()
        );
    }

    let raw = fs::read(&args[0])
        .map_err(|e| e.to_string())?;

    let parameters =
        parse_parameters(&raw)
            .map_err(|e| e.to_string())?;

    let item = |name: &str|
        -> Result<&[u8], String>
    {

        let found: Vec<_> =
            parameters.items.iter()
                .filter(|i| i.name == name)
                .collect();

        if found.len() != 1 {

            return Err(format!(
                "invalid parameter item {name}"
            ));
        }

        Ok(&found[0].value)
    };

    let codes = Codes::parse(
        item("codes")?
    ).map_err(|e| e.to_string())?;

    let request = BoundRequest::parse(
        item("request's shape")?
    ).map_err(|e| e.to_string())?;

    let n = request.request.links.len();

    // Explicit model contract:
    // verifier/src/vf_segments.inc:
    // subH.open_rows.assign(NL, 1);
    //
    // Do not infer from reference BAT rounds.

    let open_rows = vec![1_u64; n];

    let (load, entries) =
        load_from_bound_codes(
            &codes,
            &request,
            &open_rows,
        )?;

    for e in &entries {

        println!(
            "REQ_LOAD_GROUP index={} k={} h={} kept_before={} kept_here={} slots={} rows={} rows_a_draw={} cube_bits={}",
            e.index,
            e.k,
            e.h,
            e.kept_before,
            e.kept_here,
            e.slots,
            e.rows,
            e.rows_a_draw,
            e.cube_bits,
        );
    }

    println!(
        "REQ_GLOBAL_LOAD k={} slots={} cube_bits={} rows={} rows_a_draw={}",
        load.k,
        load.slots,
        load.cube_bits,
        load.rows,
        load.rows_a_draw,
    );

    for t in [0, 1, 100, 218, 4096] {

        println!(
            "REQ_LOAD_AT positions={} batched_rows={}",
            t,
            load.batched_rows(t)?,
        );
    }

    // Verify every local affine row formula
    // against native transition/sample inventories.
    //
    // 218 is a differential test input here,
    // not a derived security result.

    let t = 218_u64;

    let budget = LocBudget {

        positions:t,

        work:20,
    };

    let mut max_actual = 0_u64;

    for e in &entries {

        let index = e.index;

        let carried = if index == 0 {

            0

        } else {

            plan_transition(
                &codes,
                &request,
                index,
                budget,
            )?.carried
        };

        let initial =
            segment_initial_samples(
                &codes,
                &request,
                index,
            )?;

        let later = if index < n {

            segment_later_samples(
                &codes,
                &request,
                index,
            )?

        } else {

            0
        };

        let opened =
            open_rows.get(index)
                .copied()
                .unwrap_or(0);

        let actual = carried
            .checked_add(initial)
            .and_then(
                |v| v.checked_add(later)
            )
            .and_then(
                |v| v.checked_add(opened)
            )
            .ok_or(
                "actual closing rows overflow"
            )?;

        let formula = e.rows
            .checked_add(
                e.rows_a_draw
                    .checked_mul(t)
                    .ok_or("formula overflow")?
            )
            .ok_or("formula overflow")?;

        if actual != formula {

            return Err(format!(
                "group {index}: actual={actual} formula={formula}"
            ));
        }

        max_actual = max_actual.max(actual);

        println!(
            "REQ_LOCAL_LOAD_DIFFERENTIAL group={} native={} formula={} result=PASS",
            index,
            actual,
            formula,
        );
    }

    if max_actual > load.batched_rows(t)? {

        return Err(
            "global load does not bound local rows".into()
        );
    }

    println!(
        "REQ_LOCAL_MAX_ROWS={max_actual}"
    );

    println!(
        "REQ_GLOBAL_BOUND_AT_218={}",
        load.batched_rows(t)?,
    );

    // Negative controls.

    if load_from_bound_codes(
        &codes,
        &request,
        &open_rows[..n-1],
    ).is_ok() {

        return Err(
            "missing model open rows accepted".into()
        );
    }

    let mut changed = open_rows.clone();

    changed[0] = u64::MAX;

    if load_from_bound_codes(
        &codes,
        &request,
        &changed,
    ).is_ok() {

        return Err(
            "open-row overflow accepted".into()
        );
    }

    // Verify that changing an open-row count
    // changes its local load, without relying
    // on that group being the global maximum.

    let mut changed = open_rows.clone();

    changed[0] += 1;

    let (_, changed_entries) =
        load_from_bound_codes(
            &codes,
            &request,
            &changed,
        )?;

    if changed_entries[0].rows
        != entries[0].rows + 1
    {

        return Err(
            "model row mutation not reflected".into()
        );
    }

    println!(
        "REQ_LOAD_NEGATIVE_CONTROLS=3/3"
    );

    println!(
        "REQ_LOAD_LOCAL_DIFFERENTIAL={}/{}",
        entries.len(),
        entries.len(),
    );

    println!(
        "REQ_LOAD_RANDOMNESS_TAILS_USED_IN_ARITHMETIC=NO"
    );

    println!(
        "REQ_LOAD_REFERENCE_ROUNDS_CONSUMED=NO"
    );

    println!(
        "REQ_OPEN_ROWS_SOURCE=MODEL_CONTRACT"
    );

    println!(
        "REQ_STRUCTURAL_LOAD=PASS"
    );

    println!(
        "PRODUCTION_SECURITY_AUTHORIZATION=NOT_ESTABLISHED"
    );

    Ok(())
}

fn main() {

    if let Err(e) = run() {

        eprintln!(
            "REQ_LOAD_REJECT: {e}"
        );

        std::process::exit(1);
    }
}
