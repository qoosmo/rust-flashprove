use flashprove_iop::{
    code::Codes,
    req_bound::BoundRequest,
    req_layout::ReqLayout,
};

use flashprove_transcript::first_query::{
    parse_parameters,
};

use flashprove_walk::{
    native_req_plan::{
        plan_transition,
        later_send,
        LocBudget,
    },
    native_parameters::encode_parameters,
};

use std::{env,fs};

fn run() -> Result<(),String> {

    let args:Vec<String> =
        env::args().skip(1).collect();

    if args.len()!=2 {

        return Err(
            "usage: req_transition_check FIRST_PARAMETERS OUTPUT"
                .into()
        );

    }

    let raw=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let reference=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let item=|name:&str|
        ->Result<&[u8],String>
    {

        let found:Vec<_>=reference.items
            .iter()
            .filter(|i|i.name==name)
            .collect();

        if found.len()!=1 {

            return Err(format!(
                "invalid item {name}"
            ));

        }

        Ok(&found[0].value)

    };

    let codes=Codes::parse(
        item("codes")?
    ).map_err(|e|e.to_string())?;

    let request=BoundRequest::parse(
        item("request's shape")?
    ).map_err(|e|e.to_string())?;

    request.validate_codes(&codes)
        .map_err(|e|e.to_string())?;

    let layout=ReqLayout::parse(
        item("layout")?
    )?;

    layout.validate(
        &request.request,
        &codes,
    )?;

    let groups=request.groups()
        .map_err(|e|e.to_string())?;

    let n=request.request.links.len();

    // Reference positions are used exclusively
    // to locate the differential windows.
    //
    // LOC positions/work are explicit numerical
    // inputs, not independently generated here.

    let locations:Vec<usize> =
        reference.rounds.iter()
            .enumerate()
            .filter_map(|(i,r)| {

                if r.name=="LOC" {
                    Some(i)
                } else {
                    None
                }

            })
            .collect();

    if locations.len()<n {

        return Err(
            "missing REQ transition LOC inventory"
                .into()
        );

    }

    let mut hybrid=reference.clone();

    let mut transition_records=0_usize;

    let mut covered=
        vec![false;reference.rounds.len()];

    let mut boundaries=Vec::new();

    for l in 1..=n {

        let at=locations[l-1];

        let loc=&reference.rounds[at];

        let budget=LocBudget {

            positions:loc.positions,

            work:loc.work,

        };

        let plan=plan_transition(
            &codes,
            &request,
            l,
            budget,
        )?;

        let start=(at+1)
            .checked_sub(plan.rounds.len())
            .ok_or(
                "invalid transition boundary"
            )?;

        for (j,actual) in plan.rounds
            .iter().enumerate()
        {

            let index=start+j;

            let expected=
                &reference.rounds[index];

            if covered[index] {

                return Err(
                    "overlapping transition records"
                        .into()
                );

            }

            println!(
                "TRANSITION_ROUND group={} round={} native={:?}",
                l,index+1,actual,
            );

            if actual!=expected {

                return Err(format!(
                    "transition group {l} round {} mismatch: native={actual:?} reference={expected:?}",
                    index+1,
                ));

            }

            hybrid.rounds[index]=actual.clone();

            covered[index]=true;

            transition_records+=1;

        }

        println!(
            "REQ_TRANSITION group={} seed_round={} loc_round={} roots={} answers={} cube_bits={} positions={} kept_rows={} old_samples={} carried={} current_samples={}",
            l,
            at,
            at+1,
            plan.commitment.roots,
            plan.commitment.answers,
            plan.commitment.cube_bits,
            budget.positions,
            plan.kept_rows,
            plan.old_samples,
            plan.carried,
            plan.current_samples,
        );

        if l==1 && plan.carried!=1529 {

            return Err(
                "first carried relation differential mismatch"
                    .into()
            );

        }

        for (i,t) in plan.commitment.trees
            .iter().enumerate()
        {

            println!(
                "TRANSITION_TREE group={} local_tree={} log_n={} log_n_zk={} main_width={} mask_width={}",
                l,
                i,
                t.log_n,
                t.log_n_zk,
                t.main_width,
                t.mask_width,
            );

        }

        boundaries.push((start,at));

    }

    println!(
        "REQ_TRANSITION_ROUNDS_GENERATED={transition_records}"
    );

    println!(
        "REQ_TRANSITION_DIFFERENTIAL={n}/{n}"
    );

    // Independently regenerate later SEND
    // rounds inside each segment.
    //
    // Their placement is located by the
    // reference's segment boundaries and
    // commitment names. The round records
    // themselves come from later_send().

    let mut later=0_usize;

    for (l,link) in request.request.links
        .iter().enumerate()
    {

        let start=if l==0 {

            2

        } else {

            boundaries[l-1].1+1

        };

        let end=boundaries[l].0;

        if start>end {

            return Err(
                "invalid segment interval".into()
            );

        }

        let candidates:Vec<usize>=
            (start..end)
                .filter(|&i| {

                    reference.rounds[i].name
                        =="SEND seed"

                })
                .collect();

        let moments=link.messages.iter()
            .map(|m|m.moment)
            .max()
            .ok_or("empty link")?;

        if candidates.len()!=moments as usize {

            return Err(format!(
                "link {l}: expected {moments} later commitments, found {}",
                candidates.len(),
            ));

        }

        for (j,&at) in candidates.iter()
            .enumerate()
        {

            let moment=(j+1) as u32;

            let plan=later_send(
                &codes,
                &request,
                l,
                moment,
            )?;

            for (k,actual) in plan.rounds
                .iter().enumerate()
            {

                let index=at+k;

                if index>=end
                    ||covered[index]
                {

                    return Err(
                        "later SEND overlaps another window"
                            .into()
                    );

                }

                let expected=
                    &reference.rounds[index];

                if actual!=expected {

                    return Err(format!(
                        "link {l} moment {moment} round {} mismatch: native={actual:?} reference={expected:?}",
                        index+1,
                    ));

                }

                hybrid.rounds[index]=actual.clone();

                covered[index]=true;

            }

            println!(
                "LATER_SEND_DIFFERENTIAL link={} moment={} seed_round={} answer_round={} result=PASS",
                l,
                moment,
                at+1,
                at+2,
            );

            later+=1;

        }

        println!(
            "REQ_SEGMENT_BOUNDARY link={} subproof_start={} transition_start={} k={} h={}",
            l,
            start+1,
            end+1,
            groups[l].k,
            groups[l].h,
        );

    }

    println!(
        "REQ_LATER_SEND_DIFFERENTIAL={later}/{later}"
    );

    println!(
        "REQ_LATER_ROUNDS_GENERATED={}",
        later*2,
    );

    if plan_transition(
        &codes,
        &request,
        0,
        LocBudget {
            positions:218,
            work:20,
        },
    ).is_ok() {

        return Err(
            "invalid initial transition accepted".into()
        );

    }

    if plan_transition(
        &codes,
        &request,
        n+1,
        LocBudget {
            positions:218,
            work:20,
        },
    ).is_ok() {

        return Err(
            "nonexistent transition accepted".into()
        );

    }

    if plan_transition(
        &codes,
        &request,
        1,
        LocBudget {
            positions:0,
            work:20,
        },
    ).is_ok() {

        return Err(
            "zero LOC budget accepted".into()
        );

    }

    println!(
        "TRANSITION_NEGATIVE_CONTROLS=3/3"
    );

    let output=encode_parameters(&hybrid)?;

    if output!=raw {

        return Err(
            "transition hybrid byte mismatch".into()
        );

    }

    fs::write(&args[1],&output)
        .map_err(|e|e.to_string())?;

    println!(
        "REQ_TRANSITION_HYBRID_BYTE_EQUALITY=PASS"
    );

    println!(
        "NEW_NATIVE_ROUND_RECORDS={}",
        covered.iter().filter(|v|**v).count(),
    );

    println!(
        "TRANSITION_SEND_GEOMETRY=NATIVE"
    );

    println!(
        "LOC_QUERY_BUDGET=EXPLICIT_REFERENCE_INPUT"
    );

    println!(
        "TRANSCRIPT_PLACEMENT=DIFFERENTIAL_BOUNDARIES"
    );

    println!(
        "PRODUCTION_SECURITY_AUTHORIZATION=NOT_ESTABLISHED"
    );

    Ok(())

}

fn main() {

    if let Err(e)=run() {

        eprintln!(
            "REQ_TRANSITION_REJECT: {e}"
        );

        std::process::exit(1);

    }

}
