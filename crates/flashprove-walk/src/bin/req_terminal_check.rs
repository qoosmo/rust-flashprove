use flashprove_iop::{
    code::Codes,
    req_bound::BoundRequest,
};

use flashprove_transcript::first_query::{
    parse_parameters,
};

use flashprove_walk::{
    native_parameters::encode_parameters,
    native_req_plan::{
        LocBudget,
        plan_terminal_req,
    },
};

use std::{env, fs};

fn run() -> Result<(), String> {

    let args: Vec<String> =
        env::args().skip(1).collect();

    if args.len() != 2 {

        return Err(
            "usage: req_terminal_check FIRST_PARAMETERS OUTPUT"
                .into()
        );

    }

    let raw = fs::read(&args[0])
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

    let codes = Codes::parse(
        item("codes")?
    ).map_err(|e| e.to_string())?;

    let request = BoundRequest::parse(
        item("request's shape")?
    ).map_err(|e| e.to_string())?;

    request.validate_codes(&codes)
        .map_err(|e| e.to_string())?;

    if reference.saved != 1 {

        return Err(
            "unsupported saved coefficient setting"
                .into()
        );

    }

    // Reference records are used to locate
    // the differential window and supply
    // numerical query budgets.
    //
    // No payload geometry or fold-round
    // records are passed into the planner.

    let locations: Vec<_> =
        reference.rounds.iter()
            .enumerate()
            .filter_map(|(i, r)| {

                (r.name == "LOC").then_some(i)

            })
            .collect();

    let n_links =
        request.request.links.len();

    if locations.len() != n_links
        || n_links == 0
    {

        return Err(
            "unexpected REQ LOC inventory".into()
        );

    }

    let loc_index =
        locations[n_links - 1];

    let loc =
        &reference.rounds[loc_index];

    let preceding = LocBudget {

        positions: loc.positions,

        work: loc.work,

    };

    let start = loc_index + 1;

    let terminal_count = request.last.len();

    let mut budgets = Vec::new();

    let mut end = None;

    for (i, r) in reference.rounds
        .iter()
        .enumerate()
        .skip(start)
    {

        if r.name == "CS"
            || r.name == "BASE"
        {

            budgets.push(LocBudget {

                positions: r.positions,

                work: r.work,

            });

            if r.name == "BASE" {

                end = Some(i + 1);

                break;

            }

        }

    }

    let end =
        end.ok_or("missing terminal REQ BASE")?;

    if budgets.len() != terminal_count {

        return Err(
            "terminal REQ numerical budget mismatch"
                .into()
        );

    }

    let generated =
        plan_terminal_req(
            &codes,
            &request,
            preceding,
            &budgets,
        )?;

    println!(
        "TERMINAL_REQ_INITIAL_ROWS={} CARRIED={} SAMPLES={}",
        generated.initial_rows,
        generated.carried_rows,
        generated.sample_rows,
    );

    println!(
        "TERMINAL_REQ_WINDOW={}..{}",
        start + 1,
        end,
    );

    for (i, g) in generated.geometries
        .iter()
        .enumerate()
    {

        println!(
            "TERMINAL_REQ_STAGE index={} k={} h={} main={:?} mask={:?} cube_bits={} positions={} work={}",
            i,
            g.stage.k,
            g.stage.h,
            g.main,
            g.mask,
            g.cube_bits()?,
            budgets[i].positions,
            budgets[i].work,
        );

    }

    if generated.rounds.len() != end - start {

        return Err(format!(
            "terminal REQ round count mismatch: native={} reference={}",
            generated.rounds.len(),
            end-start,
        ));

    }

    for (i, actual) in generated.rounds
        .iter()
        .enumerate()
    {

        let expected =
            &reference.rounds[start + i];

        println!(
            "NATIVE_TERMINAL_REQ_ROUND index={} name={:?} bytes={} roots={} answers={} draw_e={} nonzero={} positions={} log_n={} rows={} work={}",
            start + i + 1,
            actual.name,
            actual.message_bytes,
            actual.roots,
            actual.answers,
            actual.draw_e,
            actual.nonzero,
            actual.positions,
            actual.log_n,
            actual.rows,
            actual.work,
        );

        if actual != expected {

            return Err(format!(
                "terminal REQ round {} mismatch: native={actual:?} reference={expected:?}",
                start+i+1,
            ));

        }

    }

    let count =
        generated.rounds.len();

    println!(
        "TERMINAL_REQ_ROUND_DIFFERENTIAL={count}/{count}"
    );

    // Negative control 1:
    // a missing stage budget must be rejected.

    if plan_terminal_req(
        &codes,
        &request,
        preceding,
        &budgets[..budgets.len()-1],
    ).is_ok()
    {

        return Err(
            "missing stage budget accepted".into()
        );

    }

    // Negative control 2:
    // a zero query budget must be rejected.

    let mut bad = budgets.clone();

    bad[0].positions = 0;

    if plan_terminal_req(
        &codes,
        &request,
        preceding,
        &bad,
    ).is_ok()
    {

        return Err(
            "zero query budget accepted".into()
        );

    }

    // Negative control 3:
    // a query count beyond the randomness
    // capacity must not be serialized.

    let mut bad = budgets.clone();

    bad[0].positions = u64::MAX;

    if plan_terminal_req(
        &codes,
        &request,
        preceding,
        &bad,
    ).is_ok()
    {

        return Err(
            "excess query budget accepted".into()
        );

    }

    println!(
        "TERMINAL_REQ_NEGATIVE_CONTROLS=3/3"
    );

    let mut hybrid =
        reference.clone();

    hybrid.rounds[start..end]
        .clone_from_slice(
            &generated.rounds
        );

    let bytes =
        encode_parameters(&hybrid)?;

    if bytes != raw {

        return Err(
            "terminal REQ hybrid byte mismatch".into()
        );

    }

    fs::write(
        &args[1],
        &bytes,
    ).map_err(|e| e.to_string())?;

    println!(
        "TERMINAL_REQ_HYBRID_BYTE_EQUALITY=PASS"
    );

    println!(
        "TERMINAL_REQ_INITIAL_RELATION_COUNT=NATIVE"
    );

    println!(
        "TERMINAL_REQ_ROUND_GEOMETRY=NATIVE"
    );

    println!(
        "TERMINAL_REQ_CODES=BOUND_CONFIGURATION"
    );

    println!(
        "TERMINAL_REQ_QUERY_BUDGETS=EXPLICIT_REFERENCE_INPUT"
    );

    println!(
        "TERMINAL_REQ_REFERENCE_PAYLOAD_GEOMETRY_CONSUMED=NO"
    );

    println!(
        "PRODUCTION_SECURITY_AUTHORIZATION=NOT_ESTABLISHED"
    );

    Ok(())
}

fn main() {

    if let Err(e) = run() {

        eprintln!(
            "TERMINAL_REQ_REJECT: {e}"
        );

        std::process::exit(1);

    }

}
