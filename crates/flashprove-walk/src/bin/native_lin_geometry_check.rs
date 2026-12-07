use flashprove_walk::{
    native_lin_geometry::{
        TableGeometry,
        derive_lin_geometry,
    },
    native_shape_plan::StageGeometry,
};

use flashprove_iop::{
    code::Codes,
    shapes::LinShape,
    req_bound::BoundRequest,
};

use flashprove_transcript::first_query::parse_parameters;

use std::{env,fs};

fn same_template(
    name:&str,
    a:&StageGeometry,
    b:&StageGeometry,
)->Result<(),String> {
    // Compare structural geometry only.
    // Code allocation and randomness tails
    // are deliberately excluded.
    let actual=[
        u64::from(a.stage.k),
        u64::from(a.stage.h),
        u64::from(a.main.log_n),
        a.main.ell,
        u64::from(a.mask.log_n),
        a.mask.ell,
    ];

    let expected=[
        u64::from(b.stage.k),
        u64::from(b.stage.h),
        u64::from(b.main.log_n),
        b.main.ell,
        u64::from(b.mask.log_n),
        b.mask.ell,
    ];

    if actual!=expected {
        return Err(format!(
            "LIN geometry {name}: native={actual:?} expected={expected:?}"
        ));
    }

    if a.main.r!=0 || a.mask.r!=0 {
        return Err(
            "template consumed randomness tails".into()
        );
    }

    println!(
        "LIN_TEMPLATE group={name} k={} h={} main_log_n={} main_ell={} mask_log_n={} mask_ell={} result=PASS",
        a.stage.k,a.stage.h,
        a.main.log_n,a.main.ell,
        a.mask.log_n,a.mask.ell,
    );

    Ok(())
}

fn run()->Result<(),String> {
    let args:Vec<_>=env::args()
        .skip(1).collect();

    if args.len()!=3 {
        return Err(
            "usage: POLICY REFERENCE BINDING_OUTPUT".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    // Policy-only objects are generated before
    // opening reference parameters.
    let table=TableGeometry::from_policy(
        &policy
    )?;

    let binding=table.binding_item()?;

    println!("NATIVE_TABLE={table:?}");

    println!(
        "NATIVE_FOLDED_ENTRIES={}",
        table.folded_entries()?,
    );

    println!(
        "BINDING_GENERATED_BEFORE_REFERENCE=PASS"
    );

    let raw=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let p=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let item=|name:&str| {
        p.items.iter()
            .find(|i|i.name==name)
            .ok_or_else(||format!(
                "missing {name}"
            ))
    };

    if binding.value!=item("binding tree")?.value {
        return Err(
            "binding metadata mismatch".into()
        );
    }

    println!("NATIVE_BINDING_BYTE_EQUALITY=PASS");

    let lin=LinShape::parse(
        &item("the test on the table")?.value
    ).map_err(|e|e.to_string())?;

    let codes=Codes::parse(
        &item("codes")?.value
    ).map_err(|e|e.to_string())?;

    let req=BoundRequest::parse(
        &item("request's shape")?.value
    ).map_err(|e|e.to_string())?;

    // Explicit external structural seam.
    // The next constructor must derive this
    // from the native weight layout.
    let g=derive_lin_geometry(
        &policy,lin.matrix_rows
    )?;

    println!(
        "EXTERNAL_WEIGHT_MATRIX_ROWS={}",
        g.matrix_rows,
    );

    println!(
        "NATIVE_FOLDED_ROWS={}",
        g.folded_rows,
    );

    println!(
        "NATIVE_OMEGA_ROWS={}",
        g.omega_rows,
    );

    println!(
        "NATIVE_W_ROWS={}",
        g.w_rows,
    );

    println!(
        "NATIVE_W_MASK_ROWS={}",
        g.w_mask_rows,
    );

    println!(
        "NATIVE_RIDER_ENTRIES={}",
        g.rider_entries,
    );

    println!(
        "NATIVE_RIDER_ROWS={}",
        g.rider_rows,
    );

    println!(
        "REFERENCE_TABLE_COLUMNS={}",
        lin.fold.columns,
    );

    if table.v!=lin.fold.index.v
        || table.k_lo!=lin.k_lo
        || table.code.log_n!=lin.fold.index.code.log_n
        || table.code.ell!=lin.fold.index.code.ell
        || table.code.r!=lin.fold.index.code.r
        || table.samples!=lin.fold.index.answers
    {
        return Err(
            "table geometry mismatch".into()
        );
    }

    if g.folded_rows!=lin.fold.u.main_rows
        || g.omega_rows!=lin.omega.main_rows
        || g.w_rows!=lin.w.main_rows
        || g.w_mask_rows!=lin.w.mask_rows
        || g.split!=lin.shared_split_needed()
    {
        return Err(
            "LIN oracle row geometry mismatch".into()
        );
    }

    if req.riders.len()!=1
        || req.riders[0].shape.mask_rows
            !=g.rider_rows
    {
        return Err(
            "rider allocation mismatch".into()
        );
    }

    println!("NATIVE_TABLE_GEOMETRY=PASS");
    println!("NATIVE_LIN_ORACLE_GEOMETRY=PASS");
    println!("NATIVE_RIDER_ALLOCATION=PASS");

    same_template(
        "folded",
        &g.templates.folded,
        &StageGeometry::from_stage(
            &codes,lin.test_u[0]
        )?,
    )?;

    match &g.templates.omega {
        Some(o)=>{
            same_template(
                "omega",o,
                &StageGeometry::from_stage(
                    &codes,lin.test_omega[0]
                )?,
            )?;
        }

        None=>{
            if !lin.test_omega.is_empty() {
                return Err(
                    "missing Omega template".into()
                );
            }
        }
    }

    same_template(
        "own",
        &g.templates.own,
        &StageGeometry::from_stage(
            &codes,lin.test_own[0]
        )?,
    )?;

    fs::write(&args[2],&binding.value)
        .map_err(|e|e.to_string())?;

    println!("NATIVE_LIN_TEMPLATE_DIFFERENTIAL=3/3");
    println!("REFERENCE_RANDOMNESS_TAILS_USED=NO");
    println!("NATIVE_LIN_GEOMETRY=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("LIN_GEOMETRY_REJECT: {e}");
        std::process::exit(1);
    }
}
