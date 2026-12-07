use flashprove_walk::{
    native_wf_model,
    native_lin_geometry::derive_lin_geometry,
    native_code_inventory::joint_settings,
    native_lin_randomness::{solve,Counts},
    native_recorded_table::{
        TableSecurity,proximity,point_error,
    },
    native_interval::{
        Interval,Decision,error_goal,query_decision,
    },
};

use std::{env,fs};

fn words<'a>(
    policy:&'a str,
    prefix:&[&str],
)->Result<Vec<&'a str>,String> {
    let mut result=None;

    for line in policy.lines() {
        let w:Vec<_>=line.split_whitespace().collect();

        if w.starts_with(prefix) {
            if result.is_some() {
                return Err(format!(
                    "duplicate policy line {prefix:?}"
                ));
            }

            result=Some(w[prefix.len()..].to_vec());
        }
    }

    result.ok_or_else(||format!(
        "missing policy line {prefix:?}"
    ))
}

fn work(policy:&str,name:&str)->Result<u32,String> {
    let w=words(policy,&["work",name])?;

    if w.len()!=3 {
        return Err("invalid work policy".into());
    }

    w[2].parse::<u32>()
        .map_err(|e|e.to_string())
}

fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();

    if args.len()!=1 {
        return Err("usage: POLICY".into());
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let text=std::str::from_utf8(&policy)
        .map_err(|e|e.to_string())?;

    let wf=native_wf_model::derive(&policy)?;

    if wf.index_mask_rows!=1 {
        return Err(
            "unsupported ONCE input-mask geometry".into()
        );
    }

    // Reuse the existing structural templates
    // only when the ONCE and inference geometry
    // declarations are identical.
    for name in ["folded","omega","own"] {
        let once=format!("once-{name}");

        for kind in ["group","stages"] {
            let a=words(text,&[kind,name])?;
            let b=words(text,&[kind,&once])?;

            if a!=b {
                return Err(format!(
                    "ONCE geometry differs: {kind} {name}"
                ));
            }
        }
    }

    println!("ONCE_TEMPLATE_COMPATIBILITY=PASS");

    let geometry=derive_lin_geometry(
        &policy,wf.rows
    )?;

    if !geometry.split {
        return Err(
            "unsupported unsplit ONCE profile".into()
        );
    }

    let table=TableSecurity::from_policy(&policy)?;

    // Previously certified fixture parameter.
    // Recheck both sides of its point-error boundary.
    let m=82_u64;

    let p=proximity(&table,m)?;
    let next=proximity(&table,m+1)?;

    let target=error_goal(
        table.target,
        table.closeness_once,
        1,
    )?;

    let current=point_error(&table,&p,1)?;
    let following=point_error(&table,&next,1)?;

    if current.upper()>target.lower()
        ||following.lower()<=target.upper()
    {
        return Err(
            "ONCE Johnson boundary unresolved".into()
        );
    }

    let record_target=error_goal(
        table.target,0,1
    )?;

    if p.record_error.upper()>record_target.lower() {
        return Err(
            "ONCE record error exceeds target".into()
        );
    }

    println!("ONCE_M={m}");
    println!("ONCE_LIST={}",p.list);
    println!("ONCE_JOHNSON_BOUNDARY=PASS");
    println!("ONCE_RECORD_BOUND=PASS");

    let query_work=work(text,"positions")?;

    let query_target=error_goal(
        table.target,query_work,1
    )?;

    let zero=Interval::exact(0.0)?;
    let mut columns=None;

    for t in 1..=4096_u64 {
        let decision=query_decision(
            p.agree,t,zero,query_target
        )?;

        if decision==Decision::Proven {
            columns=Some(t);
            break;
        }

        // A candidate that cannot be certified
        // either way must not be skipped.
        if decision!=Decision::Disproven {
            return Err(format!(
                "ONCE query decision unresolved at {t}: {decision:?}"
            ));
        }
    }

    let columns=columns.ok_or(
        "ONCE column count not found"
    )?;

    println!("ONCE_COLUMNS={columns}");
    println!("ONCE_COLUMN_MINIMALITY=PASS");

    // Existing inference settings, unchanged.
    let baseline=joint_settings(
        text,&geometry,53
    )?;

    let previous=solve(
        &baseline,&geometry.templates
    )?;

    if previous.counts!=(Counts {
        a:101,b:55,c:59
    }) {
        return Err(
            "inference fixed point changed".into()
        );
    }

    println!(
        "INFERENCE_BASELINE={:?}",
        previous.counts
    );

    println!("INFERENCE_BASELINE_PRESERVED=PASS");

    // Independent ONCE settings.
    let mut settings=joint_settings(
        text,&geometry,columns
    )?;

    settings.requests=1;

    for s in [&mut settings.shared,&mut settings.own] {
        s.instances=1;
        s.field_work=work(text,"field")?;
        s.sample_work=work(text,"sample")?;
        s.closeness_work=work(text,"closeness")?;
        s.query_work=query_work;
    }

    let native=solve(
        &settings,&geometry.templates
    )?;

    println!("ONCE_SHARED_SETTINGS={:?}",settings.shared);
    println!("ONCE_OWN_SETTINGS={:?}",settings.own);

    for step in &native.iterations {
        println!("ONCE_ITERATION={step:?}");
    }

    let Counts{a,b,c}=native.counts;

    if a==0 || b==0 || c==0 {
        return Err(
            "empty ONCE fixed point".into()
        );
    }

    println!("ONCE_FOLDED_POSITIONS={a}");
    println!("ONCE_OMEGA_POSITIONS={b}");
    println!("ONCE_OWN_POSITIONS={c}");

    println!(
        "ONCE_FOLDED_MAIN_TAIL={}",
        native.tails.folded_main
    );

    println!(
        "ONCE_SHARED_MASK_TAIL={}",
        native.tails.shared_mask
    );

    println!(
        "ONCE_OMEGA_MAIN_TAIL={}",
        native.tails.omega_main
    );

    println!(
        "ONCE_OWN_MASK_TAIL={}",
        native.tails.own_mask
    );

    if native.tails.folded_main!=a
        ||native.tails.shared_mask!=a+b
        ||native.tails.omega_main!=b+c
        ||native.tails.own_mask!=c
    {
        return Err(
            "ONCE random-coordinate demand mismatch".into()
        );
    }

    println!("ONCE_RANDOMNESS_DEMAND=PASS");

    println!("ONCE_FOLDED_GEOMETRY={:?}",native.folded);
    println!("ONCE_OMEGA_GEOMETRY={:?}",native.omega);
    println!("ONCE_OWN_GEOMETRY={:?}",native.own);
    println!("ONCE_JOHNSON_PARAMETERS={:?}",native.m);

    // Recompute independently for determinism.
    let repeat=solve(
        &settings,&geometry.templates
    )?;

    if repeat.counts!=native.counts
        ||repeat.m!=native.m
        ||format!("{:?}",repeat.tails)
            !=format!("{:?}",native.tails)
    {
        return Err(
            "ONCE repeat sizing mismatch".into()
        );
    }

    println!("ONCE_REPEAT_DETERMINISM=PASS");
    println!("ONCE_NATIVE_FIXED_POINT=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("ONCE_SIZING_REJECT: {e}");
        std::process::exit(1);
    }
}
