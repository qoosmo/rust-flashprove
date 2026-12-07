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
        SubproofInventory,
        plan_transition,
        plan_closing,
        segment_initial_samples,
        segment_later_samples,
    },
};

use std::{env, fs};

fn run() -> Result<(), String> {

    let args: Vec<String> =
        env::args().skip(1).collect();

    if args.len() != 2 {
        return Err(
            "usage: req_closing_check FIRST_PARAMETERS OUTPUT".into()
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
        let matches: Vec<_> =
            reference.items.iter()
                .filter(|i| i.name == name)
                .collect();

        if matches.len() != 1 {
            return Err(format!(
                "invalid item {name}"
            ));
        }

        Ok(&matches[0].value)
    };

    let codes = Codes::parse(
        item("codes")?
    ).map_err(|e| e.to_string())?;

    let request = BoundRequest::parse(
        item("request's shape")?
    ).map_err(|e| e.to_string())?;

    request.validate_codes(&codes)
        .map_err(|e| e.to_string())?;

    if reference.saved > 1 {
        return Err(
            "invalid saved coefficient setting".into()
        );
    }

    let groups = request.groups()
        .map_err(|e| e.to_string())?;

    let n = request.request.links.len();

    let locations: Vec<usize> =
        reference.rounds.iter()
            .enumerate()
            .filter_map(|(i, r)| {

                if r.name == "LOC" {
                    Some(i)
                } else {
                    None
                }

            })
            .collect();

    if locations.len() < n {
        return Err(
            "missing LOC inventory".into()
        );
    }

    let budgets: Vec<_> = locations.iter()
        .take(n)
        .map(|&i| LocBudget {
            positions:
                reference.rounds[i].positions,
            work:
                reference.rounds[i].work,
        })
        .collect();

    let mut hybrid = reference.clone();

    let mut covered =
        vec![false; reference.rounds.len()];

    let mut generated = 0_usize;

    for index in 0..n {

        let g = &groups[index];

        let next_transition =
            plan_transition(
                &codes,
                &request,
                index + 1,
                budgets[index],
            )?;

        let end =
            (locations[index] + 1)
                .checked_sub(
                    next_transition.rounds.len()
                )
                .ok_or("invalid transition boundary")?;

        let count =
            3_usize + g.k as usize;

        let start = end
            .checked_sub(count)
            .ok_or("invalid closing boundary")?;

        let sigma =
            &reference.rounds[start];

        let bat =
            &reference.rounds[start + 1];

        if sigma.name != "BAT-sigma"
            || bat.name != "BAT"
        {
            return Err(format!(
                "group {index}: invalid closing boundary"
            ));
        }

        let previous = if index == 0 {

            None

        } else {

            Some(budgets[index - 1])

        };

        let carried = if let Some(budget) =
            previous
        {

            plan_transition(
                &codes,
                &request,
                index,
                budget,
            )?.carried

        } else {

            0

        };

        let initial =
            segment_initial_samples(
                &codes,
                &request,
                index,
            )?;

        let later =
            segment_later_samples(
                &codes,
                &request,
                index,
            )?;

        let native_rows = carried
            .checked_add(initial)
            .and_then(|v| v.checked_add(later))
            .ok_or("sample inventory overflow")?;

        // Diagnostic decomposition only.
        //
        // Open-row count is inferred from the
        // reference BAT inventory. It is not
        // independently established in this
        // checkpoint.
        //
        // This dependency is reported explicitly.

        let open_rows = bat.rows
            .checked_sub(native_rows)
            .ok_or_else(|| format!(
                "group {index}: native sample inventory exceeds reference BAT count: native={native_rows} reference={}",
                bat.rows
            ))?;

        let inventory = SubproofInventory {
            sigma_rows: sigma.rows,
            open_rows,
        };

        let plan = plan_closing(
            &codes,
            &request,
            index,
            previous,
            inventory,
            reference.saved == 1,
        )?;

        if plan.rounds.len() != count {
            return Err(
                "closing round count mismatch".into()
            );
        }

        println!(
            "CLOSING_INVENTORY group={} k={} h={} carried={} initial_samples={} later_samples={} open_rows={} bat_rows={} sigma_rows={}",
            index,
            plan.k,
            plan.h,
            plan.carried,
            plan.initial_samples,
            plan.later_samples,
            plan.open_rows,
            plan.bat_rows,
            plan.sigma_rows,
        );

        for (j, actual) in
            plan.rounds.iter().enumerate()
        {

            let at = start + j;

            if covered[at] {
                return Err(
                    "overlapping closing windows".into()
                );
            }

            let expected =
                &reference.rounds[at];

            if actual != expected {

                return Err(format!(
                    "closing group {index} round {} mismatch: native={actual:?} reference={expected:?}",
                    at + 1,
                ));
            }

            hybrid.rounds[at] =
                actual.clone();

            covered[at] = true;

            generated += 1;

            println!(
                "NATIVE_CLOSING_ROUND group={} round={} name={:?} bytes={} rows={} draw_e={}",
                index,
                at + 1,
                actual.name,
                actual.message_bytes,
                actual.rows,
                actual.draw_e,
            );
        }

        // Negative control: one additional
        // open relation must change BAT.

        let bad = plan_closing(
            &codes,
            &request,
            index,
            previous,
            SubproofInventory {
                sigma_rows:
                    inventory.sigma_rows,
                open_rows:
                    inventory.open_rows
                        .checked_add(1)
                        .ok_or("overflow")?,
            },
            reference.saved == 1,
        )?;

        if bad.rounds[1]
            == plan.rounds[1]
        {
            return Err(
                "BAT relation mutation not reflected".into()
            );
        }

        println!(
            "CLOSING_DIFFERENTIAL group={} start={} end={} records={} result=PASS",
            index,
            start + 1,
            end,
            count,
        );
    }

    let bytes =
        encode_parameters(&hybrid)?;

    if bytes != raw {
        return Err(
            "closing hybrid byte mismatch".into()
        );
    }

    fs::write(&args[1], &bytes)
        .map_err(|e| e.to_string())?;

    println!(
        "REQ_CLOSING_DIFFERENTIAL={n}/{n}"
    );

    println!(
        "REQ_CLOSING_ROUNDS_GENERATED={generated}"
    );

    println!(
        "REQ_CLOSING_ROW_MUTATION_SENSITIVITY={n}/{n}"
    );

    println!(
        "REQ_CLOSING_HYBRID_BYTE_EQUALITY=PASS"
    );

    println!(
        "FOLD_GEOMETRY=NATIVE"
    );

    println!(
        "CARRIED_AND_SAMPLE_INVENTORY=NATIVE"
    );

    println!(
        "MODEL_SIGMA_ROWS=EXPLICIT_REFERENCE_INPUT"
    );

    println!(
        "MODEL_OPEN_ROWS=REFERENCE_RESIDUAL"
    );

    println!(
        "LOC_BUDGET=EXPLICIT_REFERENCE_INPUT"
    );

    println!(
        "PRODUCTION_SECURITY_AUTHORIZATION=NOT_ESTABLISHED"
    );

    Ok(())
}

fn main() {

    if let Err(e) = run() {

        eprintln!(
            "REQ_CLOSING_REJECT: {e}"
        );

        std::process::exit(1);
    }
}
