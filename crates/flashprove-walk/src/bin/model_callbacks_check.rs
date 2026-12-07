use flashprove_walk::native_model_callbacks::{
    CallbackConfiguration,
    plan_model_callbacks,
};

use flashprove_transcript::first_query::parse_parameters;
use std::{env,fs};

fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();

    if args.len()!=4 {
        return Err(
            "usage: POLICY SCALES FIRST_PARAMETERS FRAME_INVENTORY".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let scales=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let cfg=CallbackConfiguration::from_policy(
        &policy
    )?;

    // Generate the complete model before
    // reading any reference parameters.
    let model=plan_model_callbacks(
        &policy,&scales,&cfg,0,
    )?;

    let mut total=0_usize;
    let mut sigma_total=0_u64;

    for p in &model {
        total+=p.records();

        sigma_total=sigma_total.checked_add(
            p.inventory.sigma_rows
        ).ok_or("sigma total overflow")?;

        println!(
            "CALLBACK_NATIVE group={} m0={} m1={} m2={} total={} reads={} sigma={}",
            p.group,
            p.moment0.len(),
            p.moment1.len(),
            p.moment2.len(),
            p.records(),
            p.sigma.reads,
            p.inventory.sigma_rows,
        );
    }

    println!("ALL_CALLBACKS_GENERATED_BEFORE_REFERENCE=PASS");
    println!("MODEL_CALLBACK_NATIVE_RECORDS={total}");
    println!("MODEL_CALLBACK_SIGMA_TOTAL={sigma_total}");

    if total!=7907 {
        return Err(
            "unexpected fixture callback count".into()
        );
    }

    // Reference inputs enter only here.
    let raw=fs::read(&args[2])
        .map_err(|e|e.to_string())?;

    let reference=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let inventory=fs::read_to_string(&args[3])
        .map_err(|e|e.to_string())?;

    let mut visited=[[false;3];5];
    let mut checked=0_usize;

    for line in inventory.lines() {
        if !line.starts_with("MODEL_CALLBACK ") {
            continue;
        }

        let field=|name:&str|
            ->Result<usize,String>
        {
            let prefix=format!("{name}=");

            line.split_whitespace()
                .find_map(
                    |w|w.strip_prefix(&prefix)
                )
                .ok_or_else(|| {
                    format!("missing {name}")
                })?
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
            || visited[g][m]
            || end<=start
        {
            return Err(
                "invalid callback window".into()
            );
        }

        let native=model[g].moment(m as u32)?;

        let expected=reference.rounds.get(
            start..end
        ).ok_or(
            "missing reference window"
        )?;

        if native.len()!=expected.len() {
            return Err(format!(
                "group={g} moment={m} native={} expected={}",
                native.len(),expected.len(),
            ));
        }

        for (i,(a,b)) in native.iter()
            .zip(expected.iter())
            .enumerate()
        {
            if a!=b {
                return Err(format!(
                    "group={g} moment={m} round={} native={a:?} reference={b:?}",
                    start+i+1,
                ));
            }
        }

        checked+=native.len();
        visited[g][m]=true;

        println!(
            "CALLBACK_DIFFERENTIAL group={} moment={} records={} result=PASS",
            g,m,native.len(),
        );
    }

    if checked!=7907
        || visited.iter().flatten().any(|&x|!x)
    {
        return Err(
            "incomplete callback differential".into()
        );
    }

    let expected_sigma=[
        4347789_u64,
        2074535,
        4343660,
        2074535,
        2712833,
    ];

    for (p,expected) in model.iter()
        .zip(expected_sigma)
    {
        if p.inventory.sigma_rows!=expected
            || p.inventory.open_rows!=1
        {
            return Err(
                "callback relation inventory mismatch".into()
            );
        }
    }

    if model[0].moment(3).is_ok() {
        return Err(
            "invalid moment accepted".into()
        );
    }

    if plan_model_callbacks(
        &policy,&scales,&cfg,cfg.vocabulary,
    ).is_ok() {
        return Err(
            "invalid token accepted".into()
        );
    }

    println!("MODEL_CALLBACK_NEGATIVE_CONTROLS=2/2");
    println!("MODEL_CALLBACK_DIFFERENTIAL=15/15");
    println!("MODEL_CALLBACK_RECORD_DIFFERENTIAL=7907/7907");
    println!("MODEL_CALLBACK_SIGMA_DIFFERENTIAL=5/5");
    println!("REFERENCE_CALLBACK_RECORDS_USED_IN_GENERATION=NO");
    println!("UNIFIED_MODEL_CALLBACK_PLANNER=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("MODEL_CALLBACK_REJECT: {e}");
        std::process::exit(1);
    }
}
