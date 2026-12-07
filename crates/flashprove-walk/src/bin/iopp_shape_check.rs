//! Structural planning differential.
//!
//! Consumes the first chain's bound Codes and
//! LinShape items, not second-chain round records.
//! Their authorization remains pending.

use flashprove_iop::{
    code::Codes,
    shapes::LinShape,
};

use flashprove_transcript::{
    configuration_digest,
    first_query::{
        parse_parameters,
        parameters_digest,
    },
};

use flashprove_walk::{
    native_iopp_plan::second_parameter_bytes,
    native_shape_plan::{
        derive_second_spec,
        QueryBudget,
        StageGeometry,
    },
};

use std::{env,fs};

fn run() -> Result<(),String> {

    let args: Vec<String> =
        env::args().skip(1).collect();

    if args.len()!=5 {
        return Err(
            "usage: iopp_shape_check POLICY LAYOUT SCALES FIRST_PARAMETERS OUTPUT".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let layout=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let scales=fs::read(&args[2])
        .map_err(|e|e.to_string())?;

    let configuration=configuration_digest(
        &[&policy,&layout,&scales]
    ).map_err(|e|e.to_string())?;

    let first=parse_parameters(
        &fs::read(&args[3])
            .map_err(|e|e.to_string())?
    ).map_err(|e|e.to_string())?;

    let item=|name: &str|
        -> Result<&[u8],String>
    {
        let found: Vec<_> = first.items.iter()
            .filter(|i|i.name==name)
            .collect();

        if found.len()!=1 {
            return Err(format!(
                "missing or repeated parameter {name}"
            ));
        }

        Ok(&found[0].value)
    };

    if item("configuration")? != configuration {
        return Err(
            "configuration mismatch".into()
        );
    }

    let codes=Codes::parse(
        item("codes")?
    ).map_err(|e|format!("{e:?}"))?;

    let shape=LinShape::parse(
        item("the test on the table")?
    ).map_err(|e|format!("{e:?}"))?;

    println!(
        "LIN_SHAPE rows={} columns={} masks_ahead={} masks_ride={} own_split={}",
        shape.matrix_rows,
        1_u64.checked_shl(shape.k_col())
            .ok_or("column overflow")?,
        shape.masks_ahead,
        shape.masks_ride,
        shape.own_split_needed(),
    );

    // Explicit security-budget fixture.
    // This is the remaining sizing obligation.
    let budgets=[
        QueryBudget {
            positions:59,
            work:20,
        },
        QueryBudget {
            positions:75,
            work:20,
        },
        QueryBudget {
            positions:73,
            work:20,
        },
    ];

    for (i,s) in shape.test_own.iter()
        .enumerate()
    {
        let g=StageGeometry::from_stage(
            &codes,*s,
        )?;

        println!(
            "STAGE={} code={} mask_code={} k={} h={} main_log_n={} main_ell={} main_r={} mask_log_n={} mask_ell={} mask_r={} cube_bits={}",
            i,
            s.code,
            s.mask_code,
            s.k,
            s.h,
            g.main.log_n,
            g.main.ell,
            g.main.r,
            g.mask.log_n,
            g.mask.ell,
            g.mask.r,
            g.cube_bits()?,
        );
    }

    let spec=derive_second_spec(
        &codes,
        &shape,
        first.samples,
        5,
        &budgets,
    )?;

    for (i,f) in spec.folds.iter()
        .enumerate()
    {
        println!(
            "DERIVED_FOLD={} k={} h={} next_cube={} positions={} log_n={}",
            i,
            f.k,
            f.h,
            f.next_cube_bits,
            f.positions,
            f.log_n,
        );
    }

    println!(
        "DERIVED_BASE main_ell={} mask_ell={} main_tail={} mask_tail={} log_n={}",
        spec.base.main_ell,
        spec.base.mask_ell,
        spec.base.main_tail,
        spec.base.mask_tail,
        spec.base.log_n,
    );

    let bytes=second_parameter_bytes(
        configuration,
        &spec,
    )?;

    let digest=parameters_digest(&bytes)
        .map_err(|e|e.to_string())?;

    let hex:String=digest.iter()
        .map(|x|format!("{x:02x}"))
        .collect();

    fs::write(&args[4],&bytes)
        .map_err(|e|e.to_string())?;

    println!(
        "SHAPE_DERIVED_PARAMETER_BYTES={}",
        bytes.len(),
    );

    println!(
        "SHAPE_DERIVED_PARAMETER_DIGEST={hex}"
    );

    println!(
        "SECOND_REFERENCE_PLAN_CONSUMED=NO"
    );

    println!(
        "SECURITY_BUDGETS=EXPLICIT_TEST_INPUTS"
    );

    println!(
        "INITIAL_BAT_ROWS=EXPLICIT_TEST_INPUT"
    );

    println!(
        "NATIVE_SHAPE_TO_PLAN=PASS"
    );

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("IOPP_SHAPE_REJECT: {e}");
        std::process::exit(1);
    }
}
