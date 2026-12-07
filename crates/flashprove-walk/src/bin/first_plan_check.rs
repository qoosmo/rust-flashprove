use flashprove_iop::{
    code::Codes,
    shapes::LinShape,
};

use flashprove_transcript::first_query::{
    parse_parameters,
};

use flashprove_walk::{
    native_first_plan::terminal_rounds,
    native_parameters::encode_parameters,
};

use std::{env,fs};

fn run()->Result<(),String> {

    let args:Vec<String>=env::args()
        .skip(1).collect();

    if args.len()!=3 {

        return Err(
            "usage: first_plan_check FIRST_PARAMETERS PENDING_ROWS OUTPUT"
                .into()
        );

    }

    let raw=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let reference=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let item=|name:&str|
        ->Result<&[u8],String>
    {

        let found:Vec<_>=reference.items.iter()
            .filter(|i|i.name==name)
            .collect();

        if found.len()!=1 {

            return Err(format!(
                "invalid parameter item {name}"
            ));

        }

        Ok(&found[0].value)

    };

    let codes=Codes::parse(
        item("codes")?
    ).map_err(|e|format!("{e:?}"))?;

    let shape=LinShape::parse(
        item("the test on the table")?
    ).map_err(|e|format!("{e:?}"))?;

    let pending_rows=args[1]
        .parse::<u64>()
        .map_err(|e|e.to_string())?;

    if reference.saved>1 {

        return Err(
            "invalid saved coefficient flag".into()
        );

    }

    // The terminal planner does not consume
    // any reference round records.

    let generated=terminal_rounds(
        &codes,
        &shape,
        reference.samples,
        reference.saved==1,
        pending_rows,
    )?;

    let n=generated.len();

    let start=reference.rounds.len()
        .checked_sub(n)
        .ok_or("missing terminal rounds")?;

    println!(
        "TERMINAL_START_ROUND={}",
        start+1,
    );

    println!(
        "TERMINAL_GENERATED_ROUNDS={n}"
    );

    for (i,(actual,expected)) in generated
        .iter()
        .zip(&reference.rounds[start..])
        .enumerate()
    {

        println!(
            "FIRST_TERMINAL_ROUND round={} name={:?} bytes={} roots={} answers={} draw_e={} nonzero={} rows={}",
            start+i+1,
            actual.name,
            actual.message_bytes,
            actual.roots,
            actual.answers,
            actual.draw_e,
            actual.nonzero,
            actual.rows,
        );

        if actual!=expected {

            return Err(format!(
                "terminal round {} mismatch: native={actual:?} reference={expected:?}",
                start+i+1,
            ));

        }

    }

    println!(
        "FIRST_TERMINAL_ROUND_DIFFERENTIAL={n}/{n}"
    );

    // Replace only the terminal sequence.
    //
    // The preceding prefix and parameter
    // items remain reference-driven.
    //
    // This is not a complete native first plan.

    let mut hybrid=reference.clone();

    hybrid.rounds.truncate(start);

    hybrid.rounds.extend(generated);

    let bytes=encode_parameters(&hybrid)?;

    if bytes!=raw {

        return Err(
            "hybrid first parameter byte mismatch".into()
        );

    }

    fs::write(&args[2],&bytes)
        .map_err(|e|e.to_string())?;

    println!(
        "FIRST_HYBRID_PARAMETER_BYTES={}",
        bytes.len(),
    );

    println!(
        "FIRST_HYBRID_PARAMETER_EQUALITY=PASS"
    );

    println!(
        "FIRST_TERMINAL_REFERENCE_ROUNDS_CONSUMED=NO"
    );

    println!(
        "FIRST_PREFIX_REFERENCE_DRIVEN=YES"
    );

    println!(
        "PENDING_ROWS_AUTHORITY=EXPLICIT_TEST_INPUT"
    );

    println!(
        "PRODUCTION_SECURITY_AUTHORIZATION=NOT_ESTABLISHED"
    );

    Ok(())
}

fn main() {

    if let Err(e)=run() {

        eprintln!(
            "FIRST_PLAN_REJECT: {e}"
        );

        std::process::exit(1);

    }

}
