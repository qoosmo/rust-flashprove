use flashprove_walk::{
    native_first_metadata::{
        FirstHeader,
        configuration_item,
        pending_rows_item,
        pending_rows,
    },
    native_parameters::encode_parameters,
};

use flashprove_transcript::first_query::{
    parse_parameters,
    Item,
};

use std::{env,fs};

fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();

    if args.len()!=5 {
        return Err(
            "usage: POLICY LAYOUT SCALES REFERENCE OUTPUT".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let layout=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let scales=fs::read(&args[2])
        .map_err(|e|e.to_string())?;

    // Generate before opening reference.
    let header=FirstHeader::from_policy(&policy)?;

    let configuration=configuration_item(
        &policy,&layout,&scales,
    )?;

    let pending=pending_rows_item(&policy)?;

    println!("FIRST_NATIVE_HEADER={header:?}");

    println!(
        "NATIVE_CONFIGURATION_DIGEST={}",
        configuration.value.iter()
            .map(|x|format!("{x:02x}"))
            .collect::<String>(),
    );

    println!(
        "NATIVE_PENDING_ROWS={}",
        pending_rows(&policy)?,
    );

    println!(
        "NATIVE_METADATA_GENERATED_BEFORE_REFERENCE=PASS"
    );

    // Configuration mutation tests.
    let mut p=policy.clone();
    p.push(b' ');

    let mut l=layout.clone();
    l.push(b'\n');

    let mut s=scales.clone();
    s[0]^=1;

    let mutations=[
        configuration_item(&p,&layout,&scales)?,
        configuration_item(&policy,&l,&scales)?,
        configuration_item(&policy,&layout,&s)?,
        configuration_item(&layout,&policy,&scales)?,
    ];

    for (i,m) in mutations.iter().enumerate() {
        if m.value==configuration.value {
            return Err(format!(
                "configuration mutation {i} not bound"
            ));
        }
    }

    if configuration_item(
        b"",&layout,&scales,
    ).is_ok() {
        return Err(
            "empty configuration accepted".into()
        );
    }

    println!("CONFIGURATION_NEGATIVE_CONTROLS=5/5");

    // Reference opened only for differential.
    let raw=fs::read(&args[3])
        .map_err(|e|e.to_string())?;

    let reference=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    header.validate_reference(&reference)?;

    println!("FIRST_HEADER_DIFFERENTIAL=7/7");

    let native=[configuration,pending];

    for n in &native {
        let matches:Vec<_>=reference.items.iter()
            .filter(|i|i.name==n.name)
            .collect();

        if matches.len()!=1
            || matches[0].value!=n.value
        {
            return Err(format!(
                "metadata mismatch: {}",n.name
            ));
        }

        println!(
            "METADATA_DIFFERENTIAL name={:?} bytes={} result=PASS",
            n.name,n.value.len(),
        );
    }

    // Construct a new typed Parameters object.
    // Six metadata items and round records
    // remain comparison-harness inputs here.
    let mut items:Vec<Item>=Vec::new();

    for old in &reference.items {
        if let Some(n)=native.iter()
            .find(|n|n.name==old.name)
        {
            items.push(n.clone());
        } else {
            items.push(old.clone());
        }
    }

    let p=header.parameters(
        reference.rounds.clone(),
        items,
    );

    let output=encode_parameters(&p)?;

    if output!=raw {
        return Err(
            "metadata serialization mismatch".into()
        );
    }

    fs::write(&args[4],output)
        .map_err(|e|e.to_string())?;

    println!("NATIVE_METADATA_DIFFERENTIAL=2/2");
    println!("NATIVE_METADATA_BYTE_EQUALITY=PASS");
    println!("REFERENCE_HEADER_USED_IN_GENERATION=NO");
    println!("REFERENCE_CONFIGURATION_DIGEST_USED=NO");
    println!("REFERENCE_PENDING_ROWS_USED=NO");
    println!("EXTERNAL_METADATA_ITEMS_REMAINING=6");
    println!("NATIVE_FIRST_METADATA=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("FIRST_METADATA_REJECT: {e}");
        std::process::exit(1);
    }
}
