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

    if args.len()!=2 {
        return Err("usage: POLICY OUTPUT_DIR".into());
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
    let recorded =
        flashprove_walk::native_recorded_table
            ::derive(&policy)?;

    let m=recorded.once.m;

    println!("ONCE_RADIUS_AUTONOMOUS=PASS");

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

    use flashprove_iop::code::Codes;

    // KEY-specific subsequent stage sizing.
    use flashprove_walk::native_stage_sizing::solve_test;

    use flashprove_walk::native_code_inventory::{
        stage_choices,
        allocate_test,
    };

    use flashprove_walk::native_shape_plan::StageGeometry;

    use flashprove_iop::shapes::{
        IndexShape,
        FoldeqShape,
        OracleShape,
        LinShape,
    };

    let folded=solve_test(
        &settings.shared,
        native.folded,
        native.counts.a,
        native.m[0],
        &stage_choices(text,"once-folded")?,
    )?;

    let omega=solve_test(
        &settings.shared,
        native.omega.ok_or(
            "missing ONCE Omega"
        )?,
        native.counts.b,
        native.m[1],
        &stage_choices(text,"once-omega")?,
    )?;

    let own=solve_test(
        &settings.own,
        native.own,
        native.counts.c,
        native.m[2],
        &stage_choices(text,"once-own")?,
    )?;

    let mut total=0_usize;

    for (name,test) in [
        ("folded",&folded),
        ("omega",&omega),
        ("own",&own),
    ] {
        if test.stages.len()!=3 {
            return Err(format!(
                "unexpected ONCE stage count: {name}"
            ));
        }

        total+=test.stages.len();

        for (i,stage) in test.stages.iter().enumerate() {
            let g=&stage.geometry;

            println!(
                "ONCE_STAGE group={} index={} k={} h={} main=({},{},{}) mask=({},{},{}) reserved={} m={} r_ood={}",
                name,i,g.stage.k,g.stage.h,
                g.main.log_n,g.main.ell,g.main.r,
                g.mask.log_n,g.mask.ell,g.mask.r,
                stage.positions,stage.m,stage.r_ood
            );
        }

        println!(
            "ONCE_QUERIES group={} {:?}",
            name,test.queries
        );
    }

    if total!=9 {
        return Err("ONCE stage count mismatch".into());
    }

    println!("ONCE_STAGE_COUNT={total}");
    println!("ONCE_SUBSEQUENT_SIZING=PASS");

    // Independent KEY code namespace.
    let mut codes=Codes {
        base:Vec::new(),
        mask:Vec::new(),
    };

    let folded_ids=allocate_test(
        &mut codes,&folded
    )?;

    let omega_ids=allocate_test(
        &mut codes,&omega
    )?;

    let own_ids=allocate_test(
        &mut codes,&own
    )?;

    let f=folded_ids[0];
    let o=omega_ids[0];
    let w=own_ids[0];

    if f.code==o.code
        ||o.code!=w.code
        ||f.mask_code!=o.mask_code
    {
        return Err(
            "ONCE shared code mismatch".into()
        );
    }

    for (name,ids,test) in [
        ("folded",&folded_ids,&folded),
        ("omega",&omega_ids,&omega),
        ("own",&own_ids,&own),
    ] {
        for (i,(id,stage)) in ids.iter()
            .zip(&test.stages)
            .enumerate()
        {
            let actual=StageGeometry::from_stage(
                &codes,*id
            )?;

            let expected=&stage.geometry;

            if format!("{:?}",actual.main)
                !=format!("{:?}",expected.main)
                ||format!("{:?}",actual.mask)
                !=format!("{:?}",expected.mask)
                ||actual.stage.k!=expected.stage.k
                ||actual.stage.h!=expected.stage.h
            {
                return Err(
                    "allocated ONCE code mismatch".into()
                );
            }

            println!(
                "ONCE_STAGE_ID group={} index={} code={} mask={} k={} h={}",
                name,i,id.code,id.mask_code,id.k,id.h
            );
        }
    }

    let code_bytes=codes.to_bytes();

    let decoded=Codes::parse(&code_bytes)
        .map_err(|e|e.to_string())?;

    if decoded.to_bytes()!=code_bytes {
        return Err(
            "ONCE codes roundtrip mismatch".into()
        );
    }

    println!("ONCE_BASE_CODES={}",codes.base.len());
    println!("ONCE_MASK_CODES={}",codes.mask.len());
    println!("ONCE_CODE_BYTES={}",code_bytes.len());

    println!("ONCE_CODE_INVENTORY=PASS");

    // Same structural geometry as the previously
    // validated split LIN profile, with independent
    // ONCE numerical codes and table columns.

    let g=&geometry;
    let samples=g.table.samples;

    let oracle=|
        code:u32,
        rows:u64,
        mask_code:u32,
        mask_rows:u64,
    | OracleShape {
        code:(rows>0).then_some(code),
        main_rows:rows,
        main_deg:if rows>0 {3} else {1},
        mask_rows,
        mask_code:(mask_rows>0)
            .then_some(mask_code),
        answers:samples,
    };

    let empty=OracleShape {
        code:None,
        main_rows:0,
        main_deg:1,
        mask_rows:0,
        mask_code:None,
        answers:samples,
    };

    let index=IndexShape {
        code:g.table.code,
        v:g.table.v,
        answers:samples,
        salt_bytes:g.table.salt_bytes,
    };

    let shape=LinShape {
        fold:FoldeqShape {
            index,
            u:oracle(
                f.code,g.folded_rows,
                f.mask_code,0
            ),
            rows_high:true,
            leaf_class:0,
            columns,
        },
        k_lo:g.table.k_lo,
        matrix_rows:g.matrix_rows,

        omega:oracle(
            o.code,g.omega_rows,
            o.mask_code,0
        ),

        w:oracle(
            w.code,g.w_rows,
            w.mask_code,g.w_mask_rows
        ),

        omega_rows_high:true,
        w_rows_high:true,

        shared_split:oracle(
            f.code,0,f.mask_code,1
        ),

        own_split:empty,

        omega_leaf_class:1,
        shared_split_leaf_class:2,
        w_leaf_class:0,
        own_split_leaf_class:3,

        shared_mask_code:f.mask_code,
        own_mask_code:w.mask_code,

        masks_ahead:true,

        test_u:folded_ids,
        test_omega:omega_ids,
        test_own:own_ids,
        test_own_omega:Vec::new(),

        masks_ride:true,
    };

    if let Some(fault)=shape.fault_with(&codes) {
        return Err(format!(
            "ONCE LIN fault: {fault}"
        ));
    }

    let lin_bytes=shape.to_bytes();

    let decoded=LinShape::parse(&lin_bytes)
        .map_err(|e|e.to_string())?;

    if decoded!=shape {
        return Err(
            "ONCE LIN roundtrip mismatch".into()
        );
    }

    println!("ONCE_LIN_BYTES={}",lin_bytes.len());
    println!("ONCE_LIN_STRUCTURAL_VALIDATION=PASS");

    let output=std::path::Path::new(&args[1]);

    fs::write(
        output.join("once-codes.bin"),
        &code_bytes
    ).map_err(|e|e.to_string())?;

    fs::write(
        output.join("once-lin-shape.bin"),
        &lin_bytes
    ).map_err(|e|e.to_string())?;

    println!("ONCE_NATIVE_STAGES=PASS");
    println!("ONCE_NATIVE_LIN_METADATA=PASS");

    // Optional KEY transcript composition.
    // All reference files remain outside the constructor.
    if let Ok(dir)=std::env::var("FP_KEY_FIXED_DIR") {
        let dir=std::path::Path::new(&dir);

        let read=|name:&str| {
            std::fs::read(dir.join(name))
                .map_err(|e|e.to_string())
        };

        let config:[u8;32]=read("configuration.bin")?
            .try_into()
            .map_err(|_|"invalid KEY configuration")?;

        let full_codes_bytes=read("codes.bin")?;

        let full_codes=Codes::parse(
            &full_codes_bytes
        ).map_err(|e|e.to_string())?;

        if full_codes.to_bytes()!=full_codes_bytes {
            return Err("noncanonical KEY codes".into());
        }

        let full_shape_bytes=read("lin.bin")?;

        if shape.to_bytes()!=full_shape_bytes {
            return Err(
                "KEY LIN reconstruction mismatch".into()
            );
        }

        if full_codes.base.len()<codes.base.len()
            ||full_codes.mask.len()<codes.mask.len()
        {
            return Err(
                "KEY code inventory truncated".into()
            );
        }

        for (a,b) in codes.base.iter()
            .zip(&full_codes.base)
        {
            if format!("{a:?}")!=format!("{b:?}") {
                return Err(
                    "KEY base namespace mismatch".into()
                );
            }
        }

        for (a,b) in codes.mask.iter()
            .zip(&full_codes.mask)
        {
            if format!("{a:?}")!=format!("{b:?}") {
                return Err(
                    "KEY mask namespace mismatch".into()
                );
            }
        }

        let shared=flashprove_walk
            ::native_shared_plan
            ::shared_parameter_bytes(
                config,
                &full_codes,
                &shape,
                &settings.shared,
                &folded,
                &omega,
                &full_codes_bytes,
                &full_shape_bytes,
            )?;

        let second=flashprove_walk
            ::native_stage_sizing
            ::second_bytes_from_sized_test(
                config,
                &settings.own,
                &own,
            )?;

        let target=std::env::var(
            "FP_KEY_TRANSCRIPT_OUT"
        ).map_err(|e|e.to_string())?;

        let target=std::path::Path::new(&target);

        std::fs::write(
            target.join("key.shared.parameters"),
            &shared
        ).map_err(|e|e.to_string())?;

        std::fs::write(
            target.join("key.second.parameters"),
            &second
        ).map_err(|e|e.to_string())?;

        println!(
            "KEY_NATIVE_SHARED_BYTES={}",
            shared.len()
        );

        println!(
            "KEY_NATIVE_SECOND_BYTES={}",
            second.len()
        );

        println!("KEY_SHARED_NATIVE_COMPOSITION=PASS");
        println!("KEY_SECOND_NATIVE_COMPOSITION=PASS");
    }



    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("ONCE_SIZING_REJECT: {e}");
        std::process::exit(1);
    }
}
