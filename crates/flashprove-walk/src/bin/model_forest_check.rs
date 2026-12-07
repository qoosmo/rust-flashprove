use flashprove_iop::req_bound::BoundRequest;

use flashprove_transcript::first_query::{
    parse_parameters,
};

use flashprove_walk::{
    native_model_lookup::{
        initial_model_forest,
        plan_forest,
    },
    native_parameters::encode_parameters,
};

use std::{env, fs};

fn vocabulary(policy: &[u8])
    -> Result<u32, String>
{
    let text = std::str::from_utf8(policy)
        .map_err(|e| e.to_string())?;

    let mut values = Vec::new();

    for line in text.lines() {

        let fields: Vec<_> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();

        if fields.first() == Some(&"V") {

            if fields.len() != 2 {
                return Err(
                    "invalid vocabulary policy".into()
                );
            }

            values.push(
                fields[1].parse::<u32>()
                    .map_err(|e| e.to_string())?
            );
        }
    }

    if values.len() != 1 || values[0] == 0 {
        return Err(
            "missing or invalid vocabulary".into()
        );
    }

    Ok(values[0])
}

fn run() -> Result<(), String> {

    let args: Vec<_> =
        env::args().skip(1).collect();

    if args.len() != 4 {

        return Err(
            "usage: model_forest_check POLICY SCALES FIRST_PARAMETERS OUTPUT"
                .into()
        );
    }

    let policy = fs::read(&args[0])
        .map_err(|e| e.to_string())?;

    let scales = fs::read(&args[1])
        .map_err(|e| e.to_string())?;

    let raw = fs::read(&args[2])
        .map_err(|e| e.to_string())?;

    let reference = parse_parameters(&raw)
        .map_err(|e| e.to_string())?;

    if reference.saved != 1 {
        return Err(
            "unsupported saved coefficient flag".into()
        );
    }

    let shapes: Vec<_> =
        reference.items.iter()
            .filter(|i| {
                i.name == "request's shape"
            })
            .collect();

    if shapes.len() != 1 {
        return Err(
            "invalid request shape inventory".into()
        );
    }

    let request = BoundRequest::parse(
        &shapes[0].value
    ).map_err(|e| e.to_string())?;

    let n = request.request.links.len();

    // Current model: G0, A0, G1, A1, H.

    if n != 5 {
        return Err(
            "unsupported model topology".into()
        );
    }

    let vocab = vocabulary(&policy)?;

    // Independently generate every initial
    // forest before inspecting reference
    // transcript round boundaries.

    let mut plans = Vec::new();

    for group in 0..n {

        let forest = initial_model_forest(
            &policy,
            &scales,
            group,
            n,
            0,
            vocab,
        )?;

        let plan = plan_forest(
            &forest,
            true,
        )?;

        let bytes = plan.rounds.iter()
            .try_fold(0_u64, |sum, r| {

                sum.checked_add(
                    r.message_bytes
                ).ok_or("payload overflow")

            })?;

        let draws = plan.rounds.iter()
            .try_fold(0_u64, |sum, r| {

                sum.checked_add(
                    r.draw_e
                ).ok_or("draw overflow")

            })?;

        println!(
            "MODEL_FOREST group={} dt={} rk={} kt={} ck={} nt={} calls={} v={} d={} shifted={} records={} bytes={} draws={}",
            group,
            forest.dt,
            forest.rk,
            forest.kt,
            forest.ck,
            forest.nt,
            forest.iota.len(),
            forest.key_variables(),
            forest.table_variables(),
            forest.iota.len() > 1,
            plan.rounds.len(),
            bytes,
            draws,
        );

        for (c, &iota) in
            forest.iota.iter().enumerate()
        {

            println!(
                "MODEL_FOREST_CALL group={} call={} key_variables={} first_tree={} trees={}",
                group,
                c,
                forest.dt+iota,
                forest.first[c],
                1_u64 << iota,
            );
        }

        plans.push(plan);
    }

    println!(
        "MODEL_FORESTS_GENERATED_BEFORE_DIFFERENTIAL=5/5"
    );

    // Head geometry must not depend on the
    // particular valid token representative.

    let other_head = initial_model_forest(
        &policy,
        &scales,
        n-1,
        n,
        vocab-1,
        vocab,
    )?;

    let other_plan = plan_forest(
        &other_head,
        true,
    )?;

    if other_plan.rounds
        != plans[n-1].rounds
    {
        return Err(
            "head lookup round plan depends on token"
                .into()
        );
    }

    println!(
        "HEAD_TOKEN_PLAN_DIFFERENTIAL=PASS"
    );

    // Negative control: invalid token.

    if initial_model_forest(
        &policy,
        &scales,
        n-1,
        n,
        vocab,
        vocab,
    ).is_ok()
    {
        return Err(
            "out-of-range token accepted".into()
        );
    }

    // Negative control: invalid segment.

    if initial_model_forest(
        &policy,
        &scales,
        n,
        n,
        0,
        vocab,
    ).is_ok()
    {
        return Err(
            "invalid segment accepted".into()
        );
    }

    println!(
        "MODEL_FOREST_NEGATIVE_CONTROLS=2/2"
    );

    // From here onwards the reference
    // round records are comparison targets.

    let locs: Vec<_> =
        reference.rounds.iter()
            .enumerate()
            .filter_map(|(i,r)| {

                (r.name=="LOC").then_some(i)

            })
            .collect();

    if locs.len()!=n {

        return Err(
            "unexpected LOC inventory".into()
        );
    }

    let mut hybrid = reference.clone();

    let mut total = 0_usize;

    for (group,plan) in
        plans.iter().enumerate()
    {

        let start = if group==0 {

            2

        } else {

            locs[group-1]+1

        };

        let end = start
            .checked_add(plan.rounds.len())
            .ok_or("lookup window overflow")?;

        let expected = reference.rounds
            .get(start..end)
            .ok_or("missing lookup records")?;

        if end > locs[group] {

            return Err(
                "lookup crosses segment boundary".into()
            );
        }

        for (i,(a,b)) in plan.rounds.iter()
            .zip(expected.iter())
            .enumerate()
        {

            if a != b {

                return Err(format!(
                    "group {group}, lookup round {}: native={a:?} reference={b:?}",
                    start+i+1
                ));
            }
        }

        hybrid.rounds[start..end]
            .clone_from_slice(&plan.rounds);

        total += plan.rounds.len();

        let next = reference.rounds.get(end)
            .ok_or("missing next model round")?;

        println!(
            "MODEL_LOOKUP_DIFFERENTIAL group={} start={} end={} records={} next={:?} result=PASS",
            group,
            start+1,
            end,
            plan.rounds.len(),
            next.name,
        );
    }

    println!(
        "MODEL_LOOKUP_DIFFERENTIAL=5/5"
    );

    println!(
        "MODEL_LOOKUP_NATIVE_RECORDS={total}"
    );

    let coverage = 130_usize
        .checked_add(total)
        .ok_or("coverage overflow")?;

    println!(
        "FIRST_CHAIN_NATIVE_RECORDS={}/{}",
        coverage,
        reference.rounds.len(),
    );

    let remaining = reference.rounds.len()
        .checked_sub(coverage)
        .ok_or("invalid coverage")?;

    println!(
        "FIRST_CHAIN_REMAINING_RECORDS={remaining}"
    );

    let bytes = encode_parameters(&hybrid)?;

    if bytes != raw {

        return Err(
            "model lookup hybrid mismatch".into()
        );
    }

    fs::write(&args[3], &bytes)
        .map_err(|e| e.to_string())?;

    println!(
        "MODEL_LOOKUP_HYBRID_BYTE_EQUALITY=PASS"
    );

    println!(
        "MODEL_LOOKUP_DIMENSIONS_SOURCE=NATIVE_POLICY_GEOMETRY"
    );

    println!(
        "MODEL_LOOKUP_REFERENCE_ROUNDS_USED_IN_GENERATION=NO"
    );

    println!(
        "NATIVE_MODEL_FOREST_PLANNER=PASS"
    );

    println!(
        "PRODUCTION_SECURITY_AUTHORIZATION=NOT_ESTABLISHED"
    );

    Ok(())
}

fn main() {

    if let Err(e)=run() {

        eprintln!(
            "MODEL_FOREST_REJECT: {e}"
        );

        std::process::exit(1);
    }
}
