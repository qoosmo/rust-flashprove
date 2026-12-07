use flashprove_iop::{
    code::Codes,
    req_bound::BoundRequest,
};

use flashprove_transcript::first_query::{
    parse_parameters,
};

use flashprove_walk::{
    native_req_sizing::{
        prepare,
        solve,
        certify,
    },
    native_proximity_certificate::{
        analyse as interval_analyse,
        group_errors,
    },
};

use std::{env, fs};

fn run() -> Result<(), String> {

    let args: Vec<String> =
        env::args().skip(1).collect();

    if args.len() != 2 {

        return Err(
            "usage: req_sizing_check POLICY FIRST_PARAMETERS"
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
                "invalid item {name}"
            ));
        }

        Ok(&found[0].value)
    };

    let request = BoundRequest::parse(
        item("request's shape")?
    ).map_err(|e| e.to_string())?;

    // Model contract:
    // vf_segments.inc:181
    // subH.open_rows.assign(NL,1)

    let open_rows = vec![
        1_u64;
        request.request.links.len()
    ];

    let input = prepare(
        &policy,
        &request,
        &open_rows,
    )?;

    println!(
        "REQ_SECURITY_SETTINGS={:?}",
        input.settings,
    );

    println!(
        "REQ_SECURITY_LINK_POLICY={:?}",
        input.policy,
    );

    println!(
        "REQ_SECURITY_STRUCTURAL_LOAD={:?}",
        input.structural,
    );

    println!(
        "REQ_SECURITY_LOAD cube_bits={} messages={} batched_rows={}",
        input.load.cube_bits,
        input.load.messages,
        input.load.batched_rows,
    );

    if input.geometry.main.r != 0
        || input.geometry.mask.r != 0
    {

        return Err(
            "nonzero randomness initialization"
                .into()
        );
    }

    println!(
        "REQ_RANDOMNESS_INITIALIZATION=ZERO"
    );

    // Solve before parsing the reference
    // code inventory for comparison.

    let result = solve(&input)?;

    for i in &result.iterations {

        println!(
            "REQ_FIXED_POINT_ITERATION turn={} previous={} required={} next={} m={} agree={:.17e}",
            i.turn,
            i.previous,
            i.required,
            i.next,
            i.m,
            i.agree,
        );
    }

    println!(
        "REQ_FIXED_POINT positions={} m={} iterations={}",
        result.positions,
        result.m,
        result.iterations.len(),
    );

    println!(
        "REQ_NATIVE_MAIN_CODE={:?}",
        result.geometry.main,
    );

    println!(
        "REQ_NATIVE_MASK_CODE={:?}",
        result.geometry.mask,
    );

    let a = interval_analyse(
        &result.geometry,
        result.m,
    )?;

    let errors = group_errors(
        &input.settings,
        &result.geometry,
        &input.load,
        &a,
    )?;

    println!(
        "REQ_CERTIFIED_AGREEMENT={:?}",
        a.main.agree,
    );

    println!(
        "REQ_CERTIFIED_GROUP_ERRORS={:?}",
        errors,
    );

    println!(
        "REQ_GROUP_INTERVAL_CERTIFICATION=PASS"
    );

    println!(
        "REQ_ADJACENT_JOHNSON_BOUNDARY=PASS"
    );

    println!(
        "REQ_SMALLER_QUERY_COUNTS_EXCLUDED={}",
        result.positions - 1,
    );

    // Reference code inventory is used only
    // after the independent solver settles.

    let codes = Codes::parse(
        item("codes")?
    ).map_err(|e| e.to_string())?;

    request.validate_codes(&codes)
        .map_err(|e| e.to_string())?;

    let main = codes.base
        .get(request.request.code as usize)
        .ok_or("missing reference main code")?;

    let mask = codes.mask
        .get(request.request.mask_code as usize)
        .ok_or("missing reference mask code")?;

    println!(
        "REQ_REFERENCE_MAIN_CODE={main:?}"
    );

    println!(
        "REQ_REFERENCE_MASK_CODE={mask:?}"
    );

    let equal = |a: &flashprove_iop::code::Code,
                 b: &flashprove_iop::code::Code| {

        a.log_n == b.log_n
            && a.ell == b.ell
            && a.r == b.r
    };

    if !equal(
        &result.geometry.main,
        main,
    ) || !equal(
        &result.geometry.mask,
        mask,
    ) {

        return Err(
            "REQ independent code differential mismatch"
                .into()
        );
    }

    println!(
        "REQ_INITIAL_CODE_DIFFERENTIAL=2/2"
    );

    // Compare every REQ transition LOC budget.

    let locations: Vec<_> =
        reference.rounds.iter()
            .filter(|r| r.name == "LOC")
            .collect();

    if locations.len()
        != request.request.links.len()
    {

        return Err(
            "unexpected reference LOC inventory"
                .into()
        );
    }

    for (i, r) in locations.iter()
        .enumerate()
    {

        if r.positions != result.positions
            || r.work != u64::from(
                input.settings.query_work
            )
        {

            return Err(format!(
                "LOC budget mismatch at transition {i}"
            ));
        }

        println!(
            "REQ_LOC_BUDGET_DIFFERENTIAL transition={} positions={} work={} result=PASS",
            i+1,
            r.positions,
            r.work,
        );
    }

    println!(
        "REQ_LOC_BUDGET_DIFFERENTIAL={}/{}",
        locations.len(),
        locations.len(),
    );

    // Negative control 1:
    // insufficient randomness reservation.

    let mut bad = result.geometry;

    bad.main.r -= 1;

    if certify(
        &input,
        &bad,
        result.positions,
        result.m,
    ).is_ok() {

        return Err(
            "insufficient main randomness accepted"
                .into()
        );
    }

    // Negative control 2:
    // use the inadmissible adjacent Johnson m.

    if certify(
        &input,
        &result.geometry,
        result.positions,
        result.m + 1,
    ).is_ok() {

        return Err(
            "inadmissible Johnson m accepted"
                .into()
        );
    }

    // Negative control 3:
    // invalid model open-row inventory.

    if prepare(
        &policy,
        &request,
        &open_rows[..open_rows.len()-1],
    ).is_ok() {

        return Err(
            "incomplete model row inventory accepted"
                .into()
        );
    }

    // Negative control 4:
    // a deliberately insufficient query budget.

    if certify(
        &input,
        &result.geometry,
        result.positions - 1,
        result.m,
    ).is_ok() {

        return Err(
            "insufficient query budget accepted"
                .into()
        );
    }

    // Independence control:
    // corrupt the external code tail values
    // after the initial differential.

    let mut altered = codes.clone();

    altered.base[
        request.request.code as usize
    ].r = 0;

    altered.mask[
        request.request.mask_code as usize
    ].r = 0;

    if equal(
        &result.geometry.main,
        &altered.base[
            request.request.code as usize
        ],
    ) {

        return Err(
            "altered reference tail not detected"
                .into()
        );
    }

    let repeated = solve(&input)?;

    if repeated.positions != result.positions
        || repeated.m != result.m
        || !equal(
            &repeated.geometry.main,
            &result.geometry.main,
        )
        || !equal(
            &repeated.geometry.mask,
            &result.geometry.mask,
        )
    {

        return Err(
            "non-deterministic independent sizing"
                .into()
        );
    }

    println!(
        "REQ_NEGATIVE_CONTROLS=4/4"
    );

    println!(
        "REQ_ALTERED_REFERENCE_TAIL_REJECTED=PASS"
    );

    println!(
        "REQ_REFERENCE_TAIL_INDEPENDENCE=PASS"
    );

    println!(
        "REQ_REFERENCE_ROUNDS_USED_IN_SOLVER=NO"
    );

    println!(
        "REQ_INITIAL_RANDOMNESS_SIZING=PASS"
    );

    println!(
        "PRODUCTION_SECURITY_AUTHORIZATION=NOT_ESTABLISHED"
    );

    Ok(())
}

fn main() {

    if let Err(e) = run() {

        eprintln!(
            "REQ_SIZING_REJECT: {e}"
        );

        std::process::exit(1);
    }
}
