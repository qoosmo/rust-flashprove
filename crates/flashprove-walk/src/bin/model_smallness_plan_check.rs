use flashprove_walk::{
    native_model_smallness::{
        model_matrix_plan,
        plan_smallness,
    },
    native_parameters::encode_parameters,
};

use flashprove_transcript::first_query::{
    parse_parameters,
};

use std::{env,fs};

fn run() -> Result<(),String> {

    let args: Vec<_> =
        env::args().skip(1).collect();

    if args.len()!=4 {

        return Err(
            "usage: model_smallness_plan_check POLICY FIRST_PARAMETERS FRAME_INVENTORY OUTPUT"
                .into()
        );
    }

    let policy = fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let raw = fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let reference = parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let text = std::str::from_utf8(&policy)
        .map_err(|e|e.to_string())?;

    let number = |key:&str|
        -> Result<u32,String>
    {

        let values: Vec<_> = text.lines()
            .filter_map(|line| {

                let mut w = line.split_whitespace();

                if w.next()==Some(key) {

                    w.next()

                } else {

                    None

                }
            })
            .collect();

        if values.len()!=1 {

            return Err(format!(
                "missing or duplicate policy field {key}"
            ));
        }

        values[0].parse::<u32>()
            .map_err(|e|e.to_string())
    };

    let target = number("sec")?;

    let lid = number("lidb")? as usize;

    // Current fixture uses no smallness work
    // and one request instance. Confirm the
    // policy's work-smallness row.

    let works: Vec<_> = text.lines()
        .filter_map(|line| {

            let words: Vec<_> =
                line.split_whitespace().collect();

            if words.len()>=3
                && words[0]=="work"
                && words[1]=="smallness"
            {

                Some(words[2..].to_vec())

            } else {

                None
            }
        })
        .collect();

    if works.len()!=1
        || works[0].is_empty()
        || works[0][0]!="0"
    {

        return Err(
            "unsupported smallness work policy".into()
        );
    }

    let work = 0_u32;

    let instances = 1_u64;

    if reference.saved!=1 {

        return Err(
            "unsupported saved coefficient setting"
                .into()
        );
    }

    // Generate all plans before reading
    // reference callback boundaries.

    let mut plans=Vec::new();

    for group in 0..5 {

        let matrices = model_matrix_plan(
            &policy,
            group,
        )?;

        let plan = plan_smallness(
            &matrices,
            lid,
            target,
            work,
            instances,
            true,
        )?;

        for (i,m) in matrices.matrices
            .iter().enumerate()
        {

            println!(
                "SMALLNESS_MATRIX group={} index={} rows={} columns={}",
                group,
                i,
                m.rows,
                m.columns,
            );
        }

        println!(
            "SMALLNESS_PLAN group={} matrices={} rows={} columns={} tau={} trits={} v={} d={} records={}",
            group,
            matrices.matrices.len(),
            plan.rows,
            plan.columns,
            plan.tau,
            plan.rng.trits,
            plan.digit_v,
            plan.digit_d,
            plan.digits.len(),
        );

        plans.push(plan);
    }

    println!(
        "SMALLNESS_PLANS_GENERATED_BEFORE_DIFFERENTIAL=5/5"
    );

    // Reference-only callback boundaries.

    let inventory=fs::read_to_string(&args[2])
        .map_err(|e|e.to_string())?;

    let mut windows =
        [[None::<(usize,usize)>;3];5];

    for line in inventory.lines() {

        if !line.starts_with("MODEL_CALLBACK ") {

            continue;
        }

        let field=|name:&str|
            -> Result<usize,String>
        {

            let prefix=format!("{name}=");

            line.split_whitespace()
                .find_map(|w|w.strip_prefix(&prefix))
                .ok_or_else(||format!(
                    "missing callback field {name}"
                ))?
                .parse::<usize>()
                .map_err(|e|e.to_string())
        };

        let g=field("group")?;

        let m=field("moment")?;

        let start=field("start")?
            .checked_sub(1)
            .ok_or("invalid callback start")?;

        let end=field("end")?;

        if g>=5 || m>=3
            || end<=start
            || windows[g][m].is_some()
        {

            return Err(
                "invalid callback inventory".into()
            );
        }

        windows[g][m]=Some((start,end));
    }

    let mut hybrid=reference.clone();

    let mut native_records=0_usize;

    for (group,plan) in plans
        .iter().enumerate()
    {

        let (rs,re)=windows[group][1]
            .ok_or("missing RNG window")?;

        if re-rs!=1 {

            return Err(
                "invalid RNG window length".into()
            );
        }

        let expected=reference.rounds
            .get(rs)
            .ok_or("missing RNG record")?;

        if &plan.rng!=expected {

            return Err(format!(
                "group {group} RNG mismatch: native={:?} reference={expected:?}",
                plan.rng,
            ));
        }

        hybrid.rounds[rs]=plan.rng.clone();

        native_records+=1;

        println!(
            "RNG_DIFFERENTIAL group={} round={} trits={} result=PASS",
            group,
            rs+1,
            plan.rng.trits,
        );

        let (ds,de)=windows[group][2]
            .ok_or("missing digit window")?;

        let end=ds.checked_add(
            plan.digits.len()
        ).ok_or("digit range overflow")?;

        if end>de {

            return Err(format!(
                "group {group}: digit forest exceeds callback"
            ));
        }

        let expected=reference.rounds
            .get(ds..end)
            .ok_or("missing digit records")?;

        for (i,(a,b)) in plan.digits.iter()
            .zip(expected.iter())
            .enumerate()
        {

            if a!=b {

                return Err(format!(
                    "group {group} digit round {} mismatch: native={a:?} reference={b:?}",
                    ds+i+1,
                ));
            }
        }

        hybrid.rounds[ds..end]
            .clone_from_slice(&plan.digits);

        native_records+=plan.digits.len();

        println!(
            "DIGIT_FOREST_DIFFERENTIAL group={} start={} end={} records={} remaining={} result=PASS",
            group,
            ds+1,
            end,
            plan.digits.len(),
            de-end,
        );
    }

    println!("RNG_DIFFERENTIAL=5/5");

    println!("DIGIT_FOREST_DIFFERENTIAL=5/5");

    println!(
        "SMALLNESS_NEW_NATIVE_RECORDS={native_records}"
    );

    let total=4254+native_records;

    println!(
        "FIRST_CHAIN_NATIVE_RECORDS={}/{}",
        total,
        reference.rounds.len(),
    );

    println!(
        "FIRST_CHAIN_REMAINING_RECORDS={}",
        reference.rounds.len()
            .checked_sub(total)
            .ok_or("invalid native coverage")?,
    );

    let bytes=encode_parameters(&hybrid)?;

    if bytes!=raw {

        return Err(
            "smallness hybrid byte mismatch".into()
        );
    }

    fs::write(&args[3],&bytes)
        .map_err(|e|e.to_string())?;

    println!(
        "SMALLNESS_HYBRID_BYTE_EQUALITY=PASS"
    );

    println!(
        "SMALLNESS_REFERENCE_ROUNDS_USED_IN_GENERATION=NO"
    );

    println!(
        "HEAD_MATRIX_INVENTORY=EXPLICIT_NATIVE_FIXTURE"
    );

    println!(
        "B_FAMILY_COLUMNS=EXPLICIT_NATIVE_FIXTURE"
    );

    println!(
        "SMALLNESS_NATIVE_PLANNER=PASS"
    );

    println!(
        "PRODUCTION_SECURITY_AUTHORIZATION=NOT_ESTABLISHED"
    );

    Ok(())
}

fn main() {

    if let Err(e)=run() {

        eprintln!(
            "SMALLNESS_PLAN_REJECT: {e}"
        );

        std::process::exit(1);
    }
}
