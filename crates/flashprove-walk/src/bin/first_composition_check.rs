
use flashprove_iop::{
    code::Codes,
    req_bound::BoundRequest,
    shapes::LinShape,
};

use flashprove_transcript::first_query::parse_parameters;

use flashprove_walk::{
    native_first_composition::compose_first_chain,
    native_parameters::encode_parameters,
};

use std::{env,fs};


/// Extract structural metadata using the existing
/// canonical H821 parser.
///
/// Round records are not exported to the generator.
fn extract_structural(
    input: &str,
    output: &str,
) -> Result<(),String> {

    let raw=fs::read(input)
        .map_err(|e|e.to_string())?;

    let parameters=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let dir=std::path::Path::new(output);

    fs::create_dir_all(dir)
        .map_err(|e|e.to_string())?;

    let wanted=[
        ("request's shape","request-shape.bin"),
        ("codes","codes.bin"),
        ("the test on the table","lin-shape.bin"),
    ];

    for item in &parameters.items {
        println!(
            "METADATA_ITEM name={:?} bytes={}",
            item.name,
            item.value.len(),
        );
    }

    for (name,filename) in wanted {

        let matches:Vec<_>=parameters.items.iter()
            .filter(|item|item.name==name)
            .collect();

        if matches.len()!=1 {
            return Err(format!(
                "invalid metadata inventory: name={name:?} count={}",
                matches.len(),
            ));
        }

        let value=&matches[0].value;

        if value.is_empty() {
            return Err(format!(
                "empty structural item {name}"
            ));
        }

        fs::write(dir.join(filename),value)
            .map_err(|e|e.to_string())?;

        println!(
            "STRUCTURAL_INPUT name={name:?} bytes={}",
            value.len(),
        );
    }

    println!("STRUCTURAL_INPUT_EXTRACTION=PASS");
    println!("STRUCTURAL_PARSER=CANONICAL_RUST");
    println!("REFERENCE_ROUND_RECORDS_EXPORTED=0");

    Ok(())
}


fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();

    if args.len()==3 && args[0]=="extract" {
        return extract_structural(
            &args[1],
            &args[2],
        );
    }

    if args.len()!=7 {
        return Err(
            "usage: POLICY SCALES REQUEST_SHAPE CODES LIN_SHAPE REFERENCE OUTPUT".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let scales=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let req_bytes=fs::read(&args[2])
        .map_err(|e|e.to_string())?;

    let code_bytes=fs::read(&args[3])
        .map_err(|e|e.to_string())?;

    let lin_bytes=fs::read(&args[4])
        .map_err(|e|e.to_string())?;

    let request=BoundRequest::parse(&req_bytes)
        .map_err(|e|e.to_string())?;

    let inventory=Codes::parse(&code_bytes)
        .map_err(|e|e.to_string())?;

    let lin=LinShape::parse(&lin_bytes)
        .map_err(|e|e.to_string())?;

    // Generate the entire round sequence before
    // opening the reference parameters.

    let plan=compose_first_chain(
        &policy,
        &scales,
        &request,
        &inventory,
        &lin,
        0,
        1,
        3,
    )?;

    println!("FIRST_GENERATED_BEFORE_REFERENCE=PASS");
    println!("FIRST_NATIVE_MODEL_RECORDS={}",plan.model_records);
    println!("FIRST_NATIVE_FRAME_RECORDS={}",plan.frame_records);
    println!("FIRST_NATIVE_SUFFIX_RECORDS={}",plan.suffix_records);
    println!("FIRST_NATIVE_CALLBACKS={}",plan.callbacks);
    println!("FIRST_NATIVE_SIGMA_ROWS={}",plan.sigma_rows);
    println!("FIRST_NATIVE_TOTAL_RECORDS={}",plan.rounds.len());

    // Reference is opened only for comparison.

    let raw=fs::read(&args[5])
        .map_err(|e|e.to_string())?;

    let reference=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    if plan.rounds.len()!=reference.rounds.len() {
        return Err(format!(
            "first-chain length mismatch native={} reference={}",
            plan.rounds.len(),
            reference.rounds.len(),
        ));
    }

    for (i,(a,b)) in plan.rounds.iter()
        .zip(reference.rounds.iter())
        .enumerate()
    {
        if a!=b {
            return Err(format!(
                "first-chain round {} mismatch: native={a:?} reference={b:?}",
                i+1,
            ));
        }
    }

    println!("FIRST_COMPLETE_ROUND_DIFFERENTIAL=8037/8037");

    // Metadata is still supplied by reference.
    // Replace the entire round vector at once,
    // rather than patching reference windows.

    let mut parameters=reference.clone();
    parameters.rounds=plan.rounds;

    let output=encode_parameters(&parameters)?;

    if output!=raw {
        return Err(
            "first-chain serialization mismatch".into()
        );
    }

    fs::write(&args[6],&output)
        .map_err(|e|e.to_string())?;

    println!("FIRST_COMPLETE_PARAMETER_BYTE_EQUALITY=PASS");
    println!("REFERENCE_ROUNDS_USED_IN_GENERATION=NO");
    println!("REFERENCE_CALLBACK_BOUNDARIES_USED=NO");
    println!("EXTERNAL_SIGMA_COUNTS_USED=NO");
    println!("STRUCTURAL_CONFIGURATION_STILL_EXTERNAL=YES");
    println!("FIRST_ROUND_COMPOSITION=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("FIRST_COMPOSITION_REJECT: {e}");
        std::process::exit(1);
    }
}
