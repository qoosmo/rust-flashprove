use flashprove_iop::{
    code::Codes,
    shapes::LinShape,
};

use flashprove_transcript::first_query::{
    parse_parameters,
};

use flashprove_walk::{
    native_shape_plan::StageGeometry,
    native_security_sizing::{
        Settings,
        request_settings_from_policy,
    },
    native_lin_randomness::{
        JointSettings,Templates,
        solve,compare,erase_tails,
    },
};

use std::{env,fs};

fn scalar(
    policy:&str,
    name:&str,
)->Result<u64,String> {

    let lines:Vec<Vec<&str>>=policy.lines()
        .map(|line|line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect())
        .filter(|v:&Vec<&str>|!v.is_empty())
        .filter(|v|v[0]==name)
        .collect();

    if lines.len()!=1 || lines[0].len()!=2 {
        return Err(format!("invalid scalar {name}"));
    }

    lines[0][1].parse()
        .map_err(|_|format!("invalid integer {name}"))
}

fn work(
    policy:&str,
    name:&str,
)->Result<u32,String> {

    let lines:Vec<Vec<&str>>=policy.lines()
        .map(|line|line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect())
        .filter(|v:&Vec<&str>|
            v.len()>=2
            &&v[0]=="work"
            &&v[1]==name)
        .collect();

    if lines.len()!=1 || lines[0].len()!=5 {
        return Err(format!("invalid work {name}"));
    }

    lines[0][3].parse()
        .map_err(|_|format!("invalid work integer {name}"))
}

fn run()->Result<(),String> {

    let args:Vec<String>=env::args()
        .skip(1).collect();

    if args.len()!=2 && args.len()!=5 && args.len()!=6 {
        return Err(
            "usage: lin_randomness_check POLICY FIRST_PARAMETERS [LAYOUT SCALES SECOND_OUTPUT [SHARED_OUTPUT]]"
                .into()
        );
    }

    let policy=fs::read_to_string(&args[0])
        .map_err(|e|e.to_string())?;

    let own=request_settings_from_policy(&policy)?;

    let shared=Settings {
        target:own.target,
        samples:own.samples,
        instances:1,
        field_work:work(&policy,"field")?,
        sample_work:work(&policy,"sample")?,
        closeness_work:work(&policy,"closeness")?,
        query_work:work(&policy,"positions")?,
    };

    let raw=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let first=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let item=|name:&str|->Result<&[u8],String> {

        let matches:Vec<_>=first.items.iter()
            .filter(|i|i.name==name)
            .collect();

        if matches.len()!=1 {
            return Err(format!(
                "invalid item {name}"
            ));
        }

        Ok(&matches[0].value)
    };


    let configuration: Option<[u8;32]> =
        if args.len()>=5 {

            let layout=fs::read(&args[2])
                .map_err(|e|e.to_string())?;

            let scales=fs::read(&args[3])
                .map_err(|e|e.to_string())?;

            let digest=
                flashprove_transcript
                    ::configuration_digest(
                        &[
                            policy.as_bytes(),
                            &layout,
                            &scales,
                        ]
                    )
                    .map_err(|e|e.to_string())?;

            if item("configuration")? != digest {

                return Err(
                    "configuration mismatch".into()
                );

            }

            println!(
                "SIZED_PLAN_CONFIGURATION_BINDING=PASS"
            );

            Some(digest)

        } else {

            None

        };


    let mut sized_folded:
        Option<flashprove_walk::native_stage_sizing::SizedTest>
        =None;

    let mut sized_omega:
        Option<flashprove_walk::native_stage_sizing::SizedTest>
        =None;

    let mut generated_second:
        Option<Vec<u8>>=None;

    let codes=Codes::parse(item("codes")?)
        .map_err(|e|format!("{e:?}"))?;

    let shape=LinShape::parse(
        item("the test on the table")?
    ).map_err(|e|format!("{e:?}"))?;

    let split=shape.shared_split_needed();

    println!(
        "LIN_CONFIGURATION shared_split={} own_split={} masks_ahead={} masks_ride={}",
        split,
        shape.own_split_needed(),
        shape.masks_ahead,
        shape.masks_ride,
    );

    println!(
        "LIN_CODE_IDS folded={:?} omega={:?} own={:?}",
        shape.fold.u.code,
        shape.omega.code,
        shape.w.code,
    );

    println!(
        "LIN_STAGE_COUNTS folded={} omega={} own={}",
        shape.test_u.len(),
        shape.test_omega.len(),
        shape.test_own.len(),
    );

    if shape.own_split_needed()
        ||!shape.masks_ahead
        ||!shape.masks_ride
    {
        return Err(
            "unsupported own-split or mask configuration".into()
        );
    }

    if first.samples!=own.samples {
        return Err("sample count mismatch".into());
    }

    let folded=StageGeometry::from_stage(
        &codes,
        *shape.test_u.first()
            .ok_or("missing folded test")?,
    )?;

    let omega=if split {
        Some(StageGeometry::from_stage(
            &codes,
            *shape.test_omega.first()
                .ok_or("missing Omega test")?,
        )?)
    } else {
        if !shape.test_omega.is_empty() {
            return Err(
                "unexpected Omega split test".into()
            );
        }

        None
    };

    let own_geometry=StageGeometry::from_stage(
        &codes,
        *shape.test_own.first()
            .ok_or("missing own test")?,
    )?;

    let reference=Templates {
        folded,
        omega,
        own:own_geometry,
    };

    println!(
        "REFERENCE_INITIAL_GEOMETRY={reference:?}"
    );

    let settings=JointSettings {
        shared,
        own,
        requests:scalar(&policy,"slots")?,
        table_answers:u64::from(
            shape.fold.index.answers
        ),
        table_columns:shape.fold.columns,
    };

    println!(
        "JOINT_SETTINGS={settings:?}"
    );

    let erased=erase_tails(reference);

    println!(
        "REFERENCE_RANDOMNESS_TAILS_CONSUMED_BY_SOLVER=NO"
    );

    let result=solve(&settings,&erased)?;

    for i in &result.iterations {

        println!(
            "JOINT_ITERATION turn={} a={} b={} c={} folded_r={} shared_mask_r={} omega_r={} next_a={} next_b={} next_c={} fallback={:?}",
            i.turn,
            i.old.a,
            i.old.b,
            i.old.c,
            i.tails.folded_main,
            i.tails.shared_mask,
            i.tails.omega_main,
            i.next.a,
            i.next.b,
            i.next.c,
            i.fallback,
        );
    }

    println!(
        "JOINT_FIXED_POINT a={} b={} c={} omega_tail={} shared_mask_tail={}",
        result.counts.a,
        result.counts.b,
        result.counts.c,
        result.tails.omega_main,
        result.tails.shared_mask,
    );

    println!(
        "JOINT_PROXIMITY_M={:?}",
        result.m,
    );

    println!(
        "DERIVED_FOLDED={:?}",
        result.folded,
    );

    println!(
        "DERIVED_OMEGA={:?}",
        result.omega,
    );

    println!(
        "DERIVED_OWN={:?}",
        result.own,
    );

    compare(&result,&reference)?;

    // The initial code dimensions come from
    // the independent joint solver.
    //
    // Subsequent reference stages provide
    // only structural choices. Their ell
    // and r values are not solver inputs.

    use flashprove_walk::native_stage_sizing::{
        StageChoice,
        solve_test,
        compare_test,
    };

    let reference_test = |stages: &[_]|
        -> Result<Vec<StageGeometry>,String>
    {

        stages.iter()
            .map(|stage| {
                StageGeometry::from_stage(
                    &codes,*stage,
                )
            })
            .collect()

    };

    let ref_folded =
        reference_test(&shape.test_u)?;

    let ref_own =
        reference_test(&shape.test_own)?;

    let ref_omega =
        reference_test(&shape.test_omega)?;

    let mut inventory=vec![
        (
            "folded",
            &settings.shared,
            result.folded,
            result.counts.a,
            result.m[0],
            ref_folded,
        ),
        (
            "own",
            &settings.own,
            result.own,
            result.counts.c,
            result.m[2],
            ref_own,
        ),
    ];

    if let Some(g)=result.omega {

        inventory.push((
            "omega",
            &settings.shared,
            g,
            result.counts.b,
            result.m[1],
            ref_omega,
        ));

    }

    let mut total_stages=0_usize;

    let mut total_subsequent=0_usize;

    for (name,security,initial,t,m,reference_stages)
        in inventory
    {

        let choices:Vec<_>=reference_stages
            .iter()
            .skip(1)
            .map(StageChoice::from_geometry)
            .collect();

        let solved=solve_test(
            security,
            initial,
            t,
            m,
            &choices,
        )?;

        for (i,stage) in solved.stages.iter()
            .enumerate()
        {

            let g=&stage.geometry;

            println!(
                "NATIVE_STAGE group={} index={} k={} h={} main_log_n={} main_ell={} main_r={} mask_log_n={} mask_ell={} mask_r={} reserved={} actual={} m={} pad={}",
                name,
                i,
                g.stage.k,
                g.stage.h,
                g.main.log_n,
                g.main.ell,
                g.main.r,
                g.mask.log_n,
                g.mask.ell,
                g.mask.r,
                stage.positions,
                solved.queries[i],
                stage.m,
                stage.r_ood,
            );

            for step in &stage.iterations {

                println!(
                    "STAGE_ITERATION group={} index={} turn={} old={} next={} fallback={}",
                    name,
                    i,
                    step.turn,
                    step.old_tail,
                    step.next_tail,
                    step.fallback,
                );

            }

        }


        if name=="own" {

            if let Some(configuration)=configuration {

                use flashprove_walk
                    ::native_stage_sizing
                    ::second_bytes_from_sized_test;

                let generated=
                    second_bytes_from_sized_test(
                        configuration,
                        security,
                        &solved,
                    )?;

                // Negative control: a query count
                // exceeding reserved randomness
                // must not serialize.

                let mut bad=solved.clone();

                bad.queries[0]=
                    bad.stages[0].positions
                        .checked_add(1)
                        .ok_or(
                            "negative control overflow"
                        )?;

                if second_bytes_from_sized_test(
                    configuration,
                    security,
                    &bad,
                ).is_ok() {

                    return Err(
                        "excess query reservation accepted".into()
                    );

                }

                println!(
                    "EXCESS_QUERY_RESERVATION_REJECTED=PASS"
                );

                // Negative control: truncate one
                // later code's randomness inventory.

                let mut bad=solved.clone();

                bad.stages[1].geometry.main.r=
                    bad.stages[1].geometry.main.r
                        .checked_sub(1)
                        .ok_or(
                            "negative tail underflow"
                        )?;

                if second_bytes_from_sized_test(
                    configuration,
                    security,
                    &bad,
                ).is_ok() {

                    return Err(
                        "inconsistent sized randomness accepted".into()
                    );

                }

                println!(
                    "INCONSISTENT_SIZED_RANDOMNESS_REJECTED=PASS"
                );

                generated_second=Some(generated);

                println!(
                    "SECOND_PLAN_INPUT=NATIVE_SIZED_TEST"
                );

                println!(
                    "SECOND_PLAN_REFERENCE_GEOMETRY_MAPPER=NOT_USED"
                );

            }

        }


        if name=="folded" {
            sized_folded=Some(solved.clone());
        }

        if name=="omega" {
            sized_omega=Some(solved.clone());
        }

        compare_test(
            &solved,
            &reference_stages,
        )?;

        println!(
            "STAGE_DIFFERENTIAL group={} count={} result=PASS",
            name,
            solved.stages.len(),
        );

        total_stages+=solved.stages.len();

        total_subsequent+=solved.stages.len()-1;

    }

    println!(
        "ALL_NATIVE_STAGE_GEOMETRIES={total_stages}"
    );

    println!(
        "SUBSEQUENT_NATIVE_STAGE_GEOMETRIES={total_subsequent}"
    );

    println!(
        "SUBSEQUENT_REFERENCE_MESSAGE_DIMENSIONS_CONSUMED=NO"
    );

    println!(
        "SUBSEQUENT_REFERENCE_RANDOMNESS_TAILS_CONSUMED=NO"
    );

    println!(
        "SUBSEQUENT_STAGE_INTERVAL_CERTIFICATION=PASS"
    );

    println!(
        "SUBSEQUENT_STAGE_SIZING=PASS"
    );



    println!(
        "JOINT_INITIAL_CODE_DIFFERENTIAL=PASS"
    );

    println!(
        "JOINT_FINAL_INTERVAL_CERTIFICATION=PASS"
    );

    let mut altered=reference;

    altered.own.main.r=altered.own.main.r
        .checked_add(1)
        .ok_or("negative control overflow")?;

    let second=solve(&settings,&altered)?;

    if second.counts!=result.counts
        ||second.tails.omega_main
            !=result.tails.omega_main
    {
        return Err(
            "solver depends on external tails".into()
        );
    }

    if compare(&second,&altered).is_ok() {
        return Err(
            "altered reference code accepted".into()
        );
    }

    println!("EXTERNAL_TAIL_INDEPENDENCE=PASS");
    println!("ALTERED_REFERENCE_TAIL_REJECTION=PASS");
    println!("JOINT_RANDOMNESS_FROM_ZERO=PASS");

    if args.len()>=5 {

        let bytes=generated_second
            .ok_or(
                "missing native sized second parameters"
            )?;

        let digest=
            flashprove_transcript::first_query
                ::parameters_digest(&bytes)
                .map_err(|e|e.to_string())?;

        let hex:String=digest.iter()
            .map(|x|format!("{x:02x}"))
            .collect();

        fs::write(&args[4],&bytes)
            .map_err(|e|e.to_string())?;

        println!(
            "NATIVE_SIZED_SECOND_PARAMETER_BYTES={}",
            bytes.len(),
        );

        println!(
            "NATIVE_SIZED_SECOND_PARAMETER_DIGEST={hex}"
        );

        println!(
            "NATIVE_SIZED_SECOND_PARAMETER_GENERATION=PASS"
        );

    }


    if args.len()==6 {

        let configuration=configuration
            .ok_or("missing configuration binding")?;

        let folded=sized_folded.as_ref()
            .ok_or("missing native folded test")?;

        let omega=sized_omega.as_ref()
            .ok_or("missing native Omega test")?;

        let bytes=
            flashprove_walk::native_shared_plan
                ::shared_parameter_bytes(
                    configuration,
                    &codes,
                    &shape,
                    &settings.shared,
                    folded,
                    omega,
                    item("codes")?,
                    item("the test on the table")?,
                )?;

        let parsed=
            flashprove_transcript::first_query
                ::parse_parameters(&bytes)
                .map_err(|e|e.to_string())?;

        let digest=
            flashprove_transcript::first_query
                ::parameters_digest(&bytes)
                .map_err(|e|e.to_string())?;

        let hex:String=digest.iter()
            .map(|x|format!("{x:02x}"))
            .collect();

        fs::write(&args[5],&bytes)
            .map_err(|e|e.to_string())?;

        for (i,r) in parsed.rounds.iter()
            .enumerate()
        {

            println!(
                "NATIVE_SHARED_ROUND round={} name={:?} bytes={} roots={} answers={} draw_e={} nonzero={} positions={} log_n={} rows={} work={}",
                i+1,
                r.name,
                r.message_bytes,
                r.roots,
                r.answers,
                r.draw_e,
                r.nonzero,
                r.positions,
                r.log_n,
                r.rows,
                r.work,
            );

        }

        println!(
            "NATIVE_SHARED_ROUNDS={}",
            parsed.rounds.len(),
        );

        println!(
            "NATIVE_SHARED_PARAMETER_BYTES={}",
            bytes.len(),
        );

        println!(
            "NATIVE_SHARED_PARAMETER_DIGEST={hex}"
        );

        println!(
            "SHARED_PLAN_INPUT=NATIVE_SIZED_TESTS"
        );

        println!(
            "SHARED_REFERENCE_ROUND_RECORDS_CONSUMED=NO"
        );

        println!(
            "NATIVE_SHARED_PARAMETER_GENERATION=PASS"
        );

    }

    println!("PRODUCTION_SECURITY_AUTHORIZATION=NOT_ESTABLISHED");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("LIN_RANDOMNESS_REJECT: {e}");
        std::process::exit(1);
    }
}
