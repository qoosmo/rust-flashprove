use flashprove_walk::native_model_identity::{
    TableRole,
    configuration,
    public_shape,
    read_unproved_table,
    record_seed_bytes,
    published_payload,
    candidate_id,
    identify_anchor,
};

use std::{env,fs,path::Path};

fn hex(bytes:&[u8])->String {
    bytes.iter()
        .map(|x|format!("{x:02x}"))
        .collect()
}

fn digest(raw:&[u8])->Result<[u8;32],String> {
    raw.try_into()
        .map_err(|_|"invalid expected ID".into())
}

fn run()->Result<(),String> {
    let args:Vec<_>=env::args()
        .skip(1).collect();

    if args.len()!=7 {
        return Err(
            "usage: POLICY LAYOUT SCALES KEY LEAF EXPECTED_ID OUTPUT_DIR".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let layout=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let scales=fs::read(&args[2])
        .map_err(|e|e.to_string())?;

    let key=fs::read(&args[3])
        .map_err(|e|e.to_string())?;

    let leaf=fs::read(&args[4])
        .map_err(|e|e.to_string())?;

    let config=configuration(
        &policy,&layout,&scales
    )?;

    let shape=public_shape(&policy)?;

    let anchor=read_unproved_table(
        &key,
        TableRole::Anchor,
        config,
        shape.clone(),
    )?;

    let copy=read_unproved_table(
        &leaf,
        TableRole::Leaf,
        config,
        shape.clone(),
    )?;

    let seeds=record_seed_bytes(&anchor)?;
    let payload=published_payload(&anchor)?;
    let native_id=candidate_id(&anchor)?;
    let leaf_id=candidate_id(&copy)?;

    println!(
        "NATIVE_CONFIGURATION={}",
        hex(&config),
    );

    println!(
        "NATIVE_ANCHOR_ROOT={}",
        hex(&anchor.root()),
    );

    println!(
        "NATIVE_LEAF_ROOT={}",
        hex(&copy.root()),
    );

    println!(
        "NATIVE_ANCHOR_PROOF_OFFSET={}",
        anchor.proof_offset(),
    );

    println!(
        "NATIVE_LEAF_PROOF_OFFSET={}",
        copy.proof_offset(),
    );

    println!(
        "NATIVE_TABLE_NAME_BYTES={}",
        anchor.name().len(),
    );

    println!(
        "NATIVE_RECORD_SEED_BYTES={}",
        seeds.len(),
    );

    println!(
        "NATIVE_PUBLISHED_PAYLOAD_BYTES={}",
        payload.len(),
    );

    println!(
        "NATIVE_PUBLISHED_ID={}",
        hex(&native_id),
    );

    println!(
        "LEAF_CANDIDATE_ID={}",
        hex(&leaf_id),
    );

    println!(
        "PUBLISHED_ID_GENERATED_BEFORE_EXPECTED_ID_READ=PASS"
    );

    // The expected model identity enters only
    // after native identifier generation.
    let expected=digest(
        &fs::read(&args[5])
            .map_err(|e|e.to_string())?
    )?;

    let identified=identify_anchor(
        anchor.clone(),&expected
    )?;

    if identified.id()!=native_id {
        return Err(
            "identified anchor mismatch".into()
        );
    }

    if leaf_id==native_id {
        return Err(
            "anchor and leaf ID collision".into()
        );
    }

    println!("PUBLISHED_ID_BYTE_EQUALITY=PASS");
    println!("ANCHOR_LEAF_ID_DISTINCTION=PASS");

    // 1. Wrong independently expected ID.
    let mut wrong_id=expected;
    wrong_id[0]^=1;

    if identify_anchor(
        anchor.clone(),&wrong_id
    ).is_ok() {
        return Err(
            "wrong expected ID accepted".into()
        );
    }

    println!("NEGATIVE_WRONG_EXPECTED_ID=PASS");

    // 2. Root mutation.
    let mut bad=key.clone();
    bad[8]^=1;

    let mutated=read_unproved_table(
        &bad,TableRole::Anchor,
        config,shape.clone(),
    )?;

    if identify_anchor(
        mutated,&expected
    ).is_ok() {
        return Err(
            "mutated root accepted".into()
        );
    }

    println!("NEGATIVE_ANCHOR_ROOT=PASS");

    // 3. Canonical record mutation.
    let mut bad=key.clone();

    let x=u64::from_le_bytes(
        bad[40..48].try_into().unwrap()
    );

    let y=if x==0 {1} else {x-1};

    bad[40..48].copy_from_slice(
        &y.to_le_bytes()
    );

    let mutated=read_unproved_table(
        &bad,TableRole::Anchor,
        config,shape.clone(),
    )?;

    if identify_anchor(
        mutated,&expected
    ).is_ok() {
        return Err(
            "mutated record accepted".into()
        );
    }

    println!("NEGATIVE_ANCHOR_RECORD=PASS");

    // 4. Noncanonical record element.
    let mut bad=key.clone();

    bad[40..48].copy_from_slice(
        &18446744069414584321_u64
            .to_le_bytes()
    );

    if read_unproved_table(
        &bad,TableRole::Anchor,
        config,shape.clone(),
    ).is_ok() {
        return Err(
            "noncanonical record accepted".into()
        );
    }

    println!("NEGATIVE_NONCANONICAL_RECORD=PASS");

    // 5. Configuration mutation.
    let mut wrong_config=config;
    wrong_config[0]^=1;

    let mutated=read_unproved_table(
        &key,TableRole::Anchor,
        wrong_config,shape.clone(),
    )?;

    if identify_anchor(
        mutated,&expected
    ).is_ok() {
        return Err(
            "foreign configuration accepted".into()
        );
    }

    println!("NEGATIVE_CONFIGURATION=PASS");

    // 6. Leaf substitution, even with its own ID.
    if identify_anchor(
        copy.clone(),&leaf_id
    ).is_ok() {
        return Err(
            "leaf authorized as anchor".into()
        );
    }

    println!("NEGATIVE_LEAF_SUBSTITUTION=PASS");

    // 7. Wrong physical envelope.
    if read_unproved_table(
        &leaf,TableRole::Anchor,
        config,shape.clone(),
    ).is_ok() {
        return Err(
            "leaf envelope parsed as key".into()
        );
    }

    println!("NEGATIVE_WRONG_ENVELOPE=PASS");

    // 8. Truncated record.
    if read_unproved_table(
        &key[..anchor.proof_offset()-1],
        TableRole::Anchor,
        config,shape.clone(),
    ).is_ok() {
        return Err(
            "truncated record accepted".into()
        );
    }

    println!("NEGATIVE_TRUNCATED_RECORD=PASS");

    // 9. The ID deliberately does not bind the
    // key proof body. Confirm this distinction.
    let mut proof_mutation=key.clone();
    proof_mutation[anchor.proof_offset()]^=1;

    let unproved=read_unproved_table(
        &proof_mutation,
        TableRole::Anchor,
        config,shape,
    )?;

    if candidate_id(&unproved)?!=native_id {
        return Err(
            "published ID unexpectedly covers key proof".into()
        );
    }

    println!("KEY_PROOF_BODY_EXCLUDED_FROM_ID=PASS");

    let out=Path::new(&args[6]);

    for (name,bytes) in [
        ("anchor-name.bin",anchor.name()),
        ("anchor-record-seeds.bin",seeds),
        ("published-id-payload.bin",payload),
        ("published-id.bin",native_id.to_vec()),
        ("anchor-table-item.bin",anchor.table_item()),
        ("leaf-table-item.bin",copy.table_item()),
    ] {
        fs::write(out.join(name),bytes)
            .map_err(|e|e.to_string())?;
    }

    println!("MODEL_ID_NEGATIVE_CONTROLS=8/8");
    println!("NATIVE_PUBLISHED_ID=PASS");
    println!("KEY_CRYPTOGRAPHIC_VERIFICATION=NOT_ESTABLISHED");
    println!("LEAF_CRYPTOGRAPHIC_VERIFICATION=NOT_ESTABLISHED");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("MODEL_ID_REJECT: {e}");
        std::process::exit(1);
    }
}
