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
        StageGeometry,
    },
};

use flashprove_walk::native_security_sizing::{
    derive_query_budgets,
    request_settings_from_policy,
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

    let settings =
        request_settings_from_policy(
            std::str::from_utf8(&policy)
                .map_err(|e| e.to_string())?
        )?;

    if settings.samples != first.samples {
        return Err(
            "policy and plan sample count differ".into()
        );
    }

    let stages = shape.test_own.iter()
        .map(|stage| {
            StageGeometry::from_stage(
                &codes,
                *stage,
            )
        })
        .collect::<Result<Vec<_>,_>>()?;

    // Exact upstream LIN relation count.
    let initial_batched_rows =
        flashprove_walk::native_security_sizing
            ::own_lin_batched_rows(settings.samples)?;

    let (budgets, analyses) =
        derive_query_budgets(
            &settings,
            &stages,
            initial_batched_rows,
        )?;

    let (conservative, _) =
        derive_query_budgets(
            &settings,
            &stages,
            1 << 20,
        )?;

    for (i, b) in budgets.iter().enumerate() {
        let a = &analyses[i];

        println!(
            "DERIVED_SECURITY_BUDGET stage={} m={} positions={} work={} list={:.0}",
            i,
            a.m,
            b.positions,
            b.work,
            a.list,
        );

        if b.positions != conservative[i].positions
            || b.work != conservative[i].work
        {
            return Err(
                "query counts depend on unresolved initial load".into()
            );
        }
    }

    println!(
        "INITIAL_LOAD_SENSITIVITY=PASS"
    );

    println!(
        "SECURITY_BUDGETS_DERIVED_NUMERICALLY=PASS"
    );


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


    let certificates =
        flashprove_walk::native_proximity_certificate
            ::certify(
                &settings,
                &stages,
                initial_batched_rows,
                &analyses,
                &budgets,
            )?;

    for (i,c) in certificates.iter().enumerate() {

        println!(
            "INTERVAL_CERTIFICATE stage={} m={} positions={} list={} agree_lo={:.17e} agree_hi={:.17e}",
            i,
            c.m,
            c.positions,
            c.list,
            c.agree.lower(),
            c.agree.upper(),
        );

        println!(
            "INTERVAL_ERRORS stage={} closeness_lo={:.17e} closeness_hi={:.17e} sample_hi={:.17e} field_hi={:.17e}",
            i,
            c.closeness.lower(),
            c.closeness.upper(),
            c.sample.upper(),
            c.field.upper(),
        );

        println!(
            "INTERVAL_M_BOUNDARY stage={} current=PROVEN next=DISPROVEN",
            i,
        );

        println!(
            "INTERVAL_QUERY_MINIMALITY stage={} smaller_counts={} result=PASS",
            i,
            c.positions-1,
        );

    }

    println!(
        "INTERVAL_PROXIMITY_CERTIFICATION=PASS"
    );

    println!(
        "INTERVAL_QUERY_CERTIFICATION=PASS"
    );

    println!(
        "NUMERICAL_CERTIFICATE_SCOPE=FIXED_CODE_GEOMETRY"
    );

    let spec=derive_second_spec(
        &codes,
        &shape,
        first.samples,
        initial_batched_rows,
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
        "SECURITY_BUDGETS=INTERVAL_CERTIFIED_CANDIDATES"
    );

    println!(
        "INITIAL_BAT_ROWS=NATIVE_LIN_FORMULA"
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
