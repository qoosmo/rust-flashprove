use flashprove_iop::code::{Code,Codes};

use flashprove_walk::{
    native_wf_model,
    native_shape_plan::StageGeometry,
    native_security_sizing::{
        Settings,Load,size_group,positions,
    },
    native_stage_sizing::solve_test,
    native_code_inventory::{
        stage_choices,allocate_test,
    },
    native_interval::{
        Interval,Decision,error_goal,query_decision,
    },
};

use std::{env,fs,path::Path};

fn words<'a>(
    policy:&'a str,
    prefix:&[&str],
)->Result<Vec<&'a str>,String> {
    let rows:Vec<Vec<&str>>=policy.lines()
        .map(|l|l.split('#').next().unwrap_or(""))
        .map(|l|l.split_whitespace().collect())
        .filter(|w: &Vec<&str>|w.starts_with(prefix))
        .collect();

    if rows.len()!=1 {
        return Err(format!(
            "missing or duplicate policy {prefix:?}"
        ));
    }

    Ok(rows[0][prefix.len()..].to_vec())
}

fn scalar(policy:&str,key:&str)->Result<u64,String> {
    let w=words(policy,&[key])?;

    if w.len()!=1 {
        return Err(format!("invalid scalar {key}"));
    }

    w[0].parse::<u64>().map_err(|e|e.to_string())
}

fn work(policy:&str,key:&str)->Result<u32,String> {
    let w=words(policy,&["work",key])?;

    if w.len()!=3 {
        return Err(format!("invalid work {key}"));
    }

    w[2].parse::<u32>().map_err(|e|e.to_string())
}

fn pow(k:u32)->Result<u64,String> {
    1_u64.checked_shl(k)
        .ok_or("WF power overflow".into())
}

fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();

    if args.len()!=3 {
        return Err(
            "usage: POLICY ONCE_CODES OUTPUT_DIR".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let text=std::str::from_utf8(&policy)
        .map_err(|e|e.to_string())?;

    let wf=native_wf_model::derive(&policy)?;

    let settings=Settings {
        target:u32::try_from(scalar(text,"sec")?)
            .map_err(|_|"invalid target")?,
        samples:scalar(text,"answers")?,
        instances:1,
        field_work:work(text,"field")?,
        sample_work:work(text,"sample")?,
        closeness_work:work(text,"closeness")?,
        query_work:work(text,"positions")?,
    };

    settings.validate()?;

    let w=words(text,&["group","once-ranges"])?;

    if w.len()!=5 ||w[0]!="1" {
        return Err(
            "unsupported WF group policy".into()
        );
    }

    let n=w[1].parse::<u32>()
        .map_err(|e|e.to_string())?;

    let ell=w[2].parse::<u32>()
        .map_err(|e|e.to_string())?;

    let nz=w[3].parse::<u32>()
        .map_err(|e|e.to_string())?;

    let ellz=w[4].parse::<u32>()
        .map_err(|e|e.to_string())?;

    let h=flashprove_walk::native_wf_geometry
        ::ceil_log2(wf.own_mask_rows)?;

    let k=flashprove_walk::native_wf_geometry
        ::ceil_log2(wf.main_rows)?
        .max(h).max(1);

    let mut geometry=StageGeometry {
        stage:flashprove_iop::shapes::IoppStage {
            code:0,
            mask_code:0,
            k,h,
        },
        main:Code {
            log_n:n,
            ell:pow(ell)?,
            r:0,
        },
        mask:Code {
            log_n:nz,
            ell:pow(ellz)?,
            r:0,
        },
    };

    let load=Load {
        cube_bits:geometry.cube_bits()?,
        messages:1,
        batched_rows:wf.batched_rows,
    };

    println!("WF_INITIAL_GEOMETRY={geometry:?}");
    println!("WF_NUMERICAL_LOAD={load:?}");
    println!("WF_ONCE_SETTINGS={settings:?}");

    let goal=2_f64.powi(
        settings.query_work as i32
        -settings.target as i32
    );

    let margin=2_f64.powi(
        -(settings.target as i32)-30
    );

    let mut t=0_u64;
    let mut settled=None;

    for turn in 0..32 {
        geometry.main.r=t;
        geometry.mask.r=t;

        if !geometry.main.ok() ||!geometry.mask.ok() {
            return Err(
                "WF random coordinates exceed code".into()
            );
        }

        let a=size_group(
            &settings,&geometry,&load
        )?;

        let required=positions(
            a.main.agree,goal,margin
        ).ok_or("WF query sizing failed")?;

        if required==0 ||required>1_000_000 {
            return Err(
                "WF query count outside supported limit".into()
            );
        }

        let next=t.max(required);

        println!(
            "WF_ITERATION turn={turn} old={t} required={required} next={next} m={} agree={:.17e}",
            a.m,a.main.agree
        );

        if next==t {
            settled=Some(a.m);
            break;
        }

        t=next;
    }

    let m=settled.ok_or(
        "WF numerical fixed point did not settle"
    )?;

    // Reuse the interval analysis to certify the
    // final position budget independently of the
    // floating-point fixed-point search.

    let certified=flashprove_walk
        ::native_proximity_certificate
        ::analyse(&geometry,m)?;

    let target=error_goal(
        settings.target,
        settings.query_work,
        1,
    )?;

    let extra=Interval::pow2(
        -(settings.target as i32)-30
    )?;

    if query_decision(
        certified.main.agree,t,extra,target
    )?!=Decision::Proven {
        return Err(
            "WF query bound not certified".into()
        );
    }

    println!("WF_INITIAL_POSITIONS={t}");
    println!("WF_INITIAL_JOHNSON_M={m}");
    println!("WF_INITIAL_MAIN_TAIL={}",geometry.main.r);
    println!("WF_INITIAL_MASK_TAIL={}",geometry.mask.r);
    println!("WF_QUERY_BOUND_CERTIFIED=PASS");
    println!("WF_NATIVE_FIXED_POINT=PASS");

    let choices=stage_choices(text,"once-ranges")?;

    let test=solve_test(
        &settings,geometry,t,m,&choices
    )?;

    if test.stages.len()!=4 {
        return Err(
            "unexpected WF stage count".into()
        );
    }

    for (i,stage) in test.stages.iter().enumerate() {
        println!(
            "WF_STAGE index={i} geometry={:?} positions={} m={} r_ood={}",
            stage.geometry,
            stage.positions,
            stage.m,
            stage.r_ood
        );
    }

    println!("WF_QUERIES={:?}",test.queries);
    println!("WF_STAGE_COUNT={}",test.stages.len());

    // Append WF to the already generated ONCE
    // LIN namespace, preserving all prior IDs.

    let old=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let mut codes=Codes::parse(&old)
        .map_err(|e|e.to_string())?;

    let base_before=codes.base.clone();
    let mask_before=codes.mask.clone();

    let ids=allocate_test(
        &mut codes,&test
    )?;

    for (i,c) in base_before.iter().enumerate() {
        if format!("{c:?}")!=format!("{:?}",codes.base[i]) {
            return Err(
                "existing base code changed".into()
            );
        }
    }

    for (i,c) in mask_before.iter().enumerate() {
        if format!("{c:?}")!=format!("{:?}",codes.mask[i]) {
            return Err(
                "existing mask code changed".into()
            );
        }
    }

    for (i,(id,stage)) in ids.iter()
        .zip(&test.stages).enumerate()
    {
        let actual=StageGeometry::from_stage(
            &codes,*id
        )?;

        if format!("{:?}",actual.main)
            !=format!("{:?}",stage.geometry.main)
            ||format!("{:?}",actual.mask)
            !=format!("{:?}",stage.geometry.mask)
            ||actual.stage.k!=stage.geometry.stage.k
            ||actual.stage.h!=stage.geometry.stage.h
        {
            return Err(
                "WF allocated geometry mismatch".into()
            );
        }

        println!(
            "WF_STAGE_ID index={i} code={} mask={} k={} h={}",
            id.code,id.mask_code,id.k,id.h
        );
    }

    let bytes=codes.to_bytes();

    let decoded=Codes::parse(&bytes)
        .map_err(|e|e.to_string())?;

    if decoded.to_bytes()!=bytes {
        return Err(
            "KEY code serialization mismatch".into()
        );
    }

    let mut stage_bytes=Vec::new();

    stage_bytes.extend_from_slice(
        &(ids.len() as u64).to_le_bytes()
    );

    for id in &ids {
        for word in [
            id.code,id.mask_code,id.k,id.h
        ] {
            stage_bytes.extend_from_slice(
                &u64::from(word).to_le_bytes()
            );
        }
    }

    let output=Path::new(&args[2]);

    fs::write(
        output.join("key-codes.bin"),&bytes
    ).map_err(|e|e.to_string())?;

    fs::write(
        output.join("wf-stages.bin"),&stage_bytes
    ).map_err(|e|e.to_string())?;

    println!("KEY_BASE_CODES={}",codes.base.len());
    println!("KEY_MASK_CODES={}",codes.mask.len());
    println!("KEY_CODE_BYTES={}",bytes.len());

    println!("WF_STAGE_BYTES={}",stage_bytes.len());
    println!("ONCE_CODE_PREFIX_PRESERVED=PASS");
    println!("WF_NATIVE_STAGES=PASS");

    if let Ok(dir)=std::env::var("FP_KEY_FIXED_DIR") {
        use flashprove_transcript::first_query::{
            Parameters,Item,Round,
        };

        use flashprove_iop::shapes::{
            LinShape,OracleShape,
        };

        use flashprove_walk::{
            native_first_plan::{
                FirstPlanner,terminal_rounds,
            },
            native_model_lookup::{
                LookupSpec,plan_lookup,
            },
            native_shared_plan::{
                oracle_cube_bits,sized_iopp_rounds,
            },
            native_parameters::encode_parameters,
        };

        let dir=std::path::Path::new(&dir);

        let read=|name:&str| {
            std::fs::read(dir.join(name))
                .map_err(|e|e.to_string())
        };

        let config=read("configuration.bin")?;
        let code_item=read("codes.bin")?;
        let lin_item=read("lin.bin")?;
        let index_item=read("index-masks.bin")?;
        let ranges_item=read("ranges.bin")?;
        let binding_item=read("binding.bin")?;

        if config.len()!=32
            ||code_item!=codes.to_bytes()
        {
            return Err(
                "KEY fixed inventory mismatch".into()
            );
        }

        let shape=LinShape::parse(&lin_item)
            .map_err(|e|e.to_string())?;

        if shape.to_bytes()!=lin_item {
            return Err(
                "KEY LIN canonical encoding mismatch".into()
            );
        }

        let model=flashprove_walk
            ::native_wf_model::derive(
                std::fs::read(&args[0])
                    .map_err(|e|e.to_string())?
                    .as_slice()
            )?;

        if model.rows!=shape.matrix_rows {
            return Err(
                "KEY WF matrix mismatch".into()
            );
        }

        let samples=settings.samples;

        // 1. RECORD.
        // Draw the table sample point and its
        // nonzero masking coefficient.

        let record_draws=samples
            .checked_mul(
                u64::from(
                    shape.fold.index.code.log_ell()
                )
                +1
            )
            .ok_or("RECORD draw overflow")?;

        let mut record_planner=FirstPlanner::new(true);

        record_planner.challenge(
            "RECORD",record_draws
        )?;

        let mut rounds:Vec<Round>=
            record_planner.into_rounds();

        rounds[0].nonzero=samples;

        println!("KEY_ONCE_RECORDS_RECORD={}",rounds.len());

        // 2. Index-mask SEND.

        let index_shape=OracleShape {
            code:None,
            main_rows:0,
            main_deg:1,
            mask_rows:model.index_mask_rows,
            mask_code:Some(shape.own_mask_code),
            answers:samples as u32,
        };

        let mut p=FirstPlanner::new(true);

        p.send(
            1,
            oracle_cube_bits(
                &codes,&index_shape
            )?,
            samples,
            1,
        )?;

        let index_rounds=p.into_rounds();

        println!(
            "KEY_ONCE_RECORDS_INDEX_SEND={}",
            index_rounds.len()
        );

        rounds.extend(index_rounds);

        // 3. WF multiplicity SEND.
        // The initial fresh mask rides with
        // the multiplicity message.

        let first=ids[0];

        let wf_shape=OracleShape {
            code:Some(first.code),
            main_rows:model.main_rows,
            main_deg:1,
            mask_rows:model.own_mask_rows,
            mask_code:Some(first.mask_code),
            answers:samples as u32,
        };

        // Mixed WF SEND geometry.
        // This is the sampled message cube,
        // not the full IOPP group cube.

        let main_code=codes.base
            .get(first.code as usize)
            .ok_or("missing WF main code")?;

        let mask_code=codes.mask
            .get(first.mask_code as usize)
            .ok_or("missing WF mask code")?;

        let main_entries=wf_shape.main_rows
            .checked_mul(main_code.ell)
            .ok_or("WF main capacity overflow")?;

        let mask_entries=wf_shape.mask_rows
            .checked_mul(mask_code.ell)
            .ok_or("WF mask capacity overflow")?;

        let entries=main_entries
            .checked_add(mask_entries)
            .ok_or("WF SEND capacity overflow")?;

        if entries==0 {
            return Err("empty WF SEND message".into());
        }

        let ceil_log2=|n:u64| -> Result<u32,String> {
            if n==0 {
                return Err("empty SEND dimension".into());
            }

            Ok(64-(n-1).leading_zeros())
        };

        // Exact upstream Send::cube():
        // independently padded main and mask cubes,
        // followed by one part-selection variable.

        let main_bits=ceil_log2(wf_shape.main_rows)?
            .checked_add(main_code.log_ell())
            .ok_or("main cube overflow")?;

        let mask_bits=ceil_log2(wf_shape.mask_rows)?
            .checked_add(mask_code.log_ell())
            .ok_or("mask cube overflow")?;

        let cube=main_bits.max(mask_bits)
            .checked_add(1)
            .ok_or("mixed cube overflow")?;

        println!("WF_SEND_MAIN_ENTRIES={main_entries}");
        println!("WF_SEND_MASK_ENTRIES={mask_entries}");
        println!("WF_SEND_TOTAL_ENTRIES={entries}");
        println!("WF_SEND_CUBE_BITS={cube}");

        let mut p=FirstPlanner::new(true);

        p.send(
            1,
            cube,
            samples,
            1,
        )?;

        let wf_send=p.into_rounds();

        println!(
            "KEY_ONCE_RECORDS_WF_SEND={}",
            wf_send.len()
        );

        rounds.extend(wf_send);

        // 4. Independently derive both lookup
        // plans from the native WF declarations.

        for l in &model.lookups {
            let parts:Vec<u32>=l.parts.iter()
                .map(|p| {
                    p.log_places.checked_add(
                        model.k_col
                    ).ok_or(
                        "lookup dimension overflow"
                    )
                })
                .collect::<Result<Vec<_>,_>>()?;

            let spec=LookupSpec {
                v:0,
                d:l.d,
                mu:l.planes.mu,
                shifted:false,
                live:u64::from(l.planes.live),
                parts,
            };

            let lookup=plan_lookup(
                &spec,true
            )?;

            println!(
                "KEY_ONCE_LOOKUP name={} start={} records={}",
                l.name,
                rounds.len(),
                lookup.rounds.len()
            );

            rounds.extend(lookup.rounds);
        }

        // 5. WF proximity test.

        let wf_iopp=sized_iopp_rounds(
            &test,
            &settings,
            model.batched_rows,
            0,
        )?;

        println!(
            "KEY_ONCE_RECORDS_WF_IOPP={}",
            wf_iopp.len()
        );

        rounds.extend(wf_iopp);

        // 6. Pending matrix claims:
        // BATT, first LIN message and SEAL.

        let suffix=terminal_rounds(
            &codes,
            &shape,
            samples,
            true,
            model.pending,
        )?;

        println!(
            "KEY_ONCE_RECORDS_SUFFIX={}",
            suffix.len()
        );

        rounds.extend(suffix);

        // 7. Canonical parameter binding order.
        // This differs from KeyFixed serialization.

        let items=vec![
            Item {
                name:"configuration".into(),
                value:config,
            },
            Item {
                name:"index-mask message".into(),
                value:index_item,
            },
            Item {
                name:"ranges".into(),
                value:ranges_item,
            },
            Item {
                name:"binding tree".into(),
                value:binding_item,
            },
            Item {
                name:"codes".into(),
                value:code_item,
            },
            Item {
                name:"the test on the table".into(),
                value:lin_item,
            },
        ];

        let p=Parameters {
            field:2,
            hash:1,
            salt_bytes:40,
            nonce_bytes:8,
            position_bytes:0,
            samples,
            saved:1,
            rounds,
            items,
        };

        let bytes=encode_parameters(&p)?;

        let out=std::env::var(
            "FP_KEY_TRANSCRIPT_OUT"
        ).map_err(|e|e.to_string())?;

        std::fs::write(
            std::path::Path::new(&out)
                .join("key.once.parameters"),
            &bytes
        ).map_err(|e|e.to_string())?;

        println!(
            "KEY_ONCE_NATIVE_ROUNDS={}",
            p.rounds.len()
        );

        println!(
            "KEY_ONCE_NATIVE_BYTES={}",
            bytes.len()
        );

        println!("KEY_ONCE_NATIVE_COMPOSITION=PASS");
    }

    println!("KEY_NATIVE_CODE_INVENTORY=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("WF_SIZING_REJECT: {e}");
        std::process::exit(1);
    }
}
