use flashprove_walk::native_key_verify::{
    verify_key,KeyVerificationError,
};

use std::{env,fs,time::Instant};

fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();

    if args.len()!=4 {
        return Err(
            "usage: KEY POLICY LAYOUT SCALES".into()
        );
    }

    let read=|i:usize| {
        fs::read(&args[i])
            .map_err(|e|e.to_string())
    };

    let proof=read(0)?;
    let policy=read(1)?;
    let layout=read(2)?;
    let scales=read(3)?;

    let id_hex=
        "79a5a2bc7a469b40df73dedf40abeb740\
         671e8ae8077738bd3743897aeb22183";

    let mut id=[0_u8;32];

    for j in 0..32 {
        id[j]=u8::from_str_radix(
            &id_hex[2*j..2*j+2],16
        ).map_err(|e|e.to_string())?;
    }

    let verify=|p:&[u8],identity:[u8;32]| {
        verify_key(
            p,&policy,&layout,&scales,identity
        )
    };

    let t=Instant::now();

    let tested=verify(&proof,id)
        .map_err(|e|format!("{e:?}"))?;

    if tested.identity()!=id {
        return Err("authenticated identity mismatch".into());
    }

    if tested.root().as_slice()!=&proof[8..40] {
        return Err("authenticated root mismatch".into());
    }

    let expected_configuration=
        flashprove_walk::native_model_identity
            ::configuration(
                &policy,&layout,&scales
            )?;

    if tested.configuration()!=expected_configuration {
        return Err("authenticated configuration mismatch".into());
    }

    if tested.record()!=&proof[40..6184] {
        return Err("authenticated record mismatch".into());
    }

    if tested.name().len()!=112 {
        return Err("authenticated table name mismatch".into());
    }

    println!("KEY_TESTED_TABLE_IDENTITY=PASS");
    println!("KEY_TESTED_TABLE_ROOT=PASS");
    println!("KEY_TESTED_TABLE_CONFIGURATION=PASS");
    println!("KEY_TESTED_TABLE_RECORD=PASS");
    println!("KEY_TESTED_TABLE_NAME=PASS");

    println!("KEY_PUBLIC_API_HONEST=PASS");

    println!(
        "KEY_PUBLIC_API_HONEST_MS={}",
        t.elapsed().as_millis()
    );

    let mut negatives=0;
    let mut panic_rejections=0;

    let mut reject=|
        name:&str,p:&[u8],identity:[u8;32]
    |->Result<(),String> {
        match verify(p,identity) {
            Ok(_)=>Err(format!(
                "invalid KEY accepted: {name}"
            )),

            Err(e)=>{
                if e==KeyVerificationError::InternalPanic {
                    panic_rejections+=1;
                }

                negatives+=1;

                println!(
                    "KEY_NEGATIVE name={name} rejected={e:?}"
                );

                Ok(())
            }
        }
    };

    let mut wrong=id;
    wrong[0]^=1;

    reject("wrong_identity",&proof,wrong)?;

    reject("empty",&[],id)?;
    reject("truncated_header",&proof[..7],id)?;
    reject("truncated_record",&proof[..1024],id)?;

    reject(
        "truncated_final",
        &proof[..proof.len()-1],
        id,
    )?;

    let mut bad=proof.clone();

    bad[0]^=1;
    reject("header",&bad,id)?;

    bad=proof.clone();
    bad[8]^=1;
    reject("anchor_root",&bad,id)?;

    bad=proof.clone();
    bad[40..48].fill(255);
    reject("noncanonical_record",&bad,id)?;

    bad=proof.clone();
    bad[proof.len()/2]^=1;
    reject("proof_body",&bad,id)?;

    bad=proof.clone();
    bad[proof.len()-1]^=1;
    reject("final_byte",&bad,id)?;

    bad=proof.clone();
    bad.push(0);
    reject("trailing_byte",&bad,id)?;

    println!(
        "KEY_PUBLIC_API_NEGATIVES={negatives}/11"
    );

    println!(
        "KEY_CONTAINED_PANIC_REJECTIONS={panic_rejections}"
    );

    println!("KEY_PUBLIC_API_NEGATIVE_SUITE=PASS");

    // Verify once more after all rejection paths.
    verify(&proof,id)
        .map_err(|e|format!("{e:?}"))?;

    println!("KEY_POST_NEGATIVE_HONEST=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("KEY_API_CHECK_FAILED: {e}");
        std::process::exit(1);
    }
}
