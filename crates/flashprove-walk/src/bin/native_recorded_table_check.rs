use flashprove_walk::{
    native_recorded_table::{
        derive,
        point_error,
        proximity,
    },
    native_code_inventory::{
        construct_from_policy,
        native_lin_shape,
    },
    native_interval::error_goal,
    native_request_packing::{
        LayoutLines,
        RequestCodeAllocation,
        native_bound_request,
    },
};

use flashprove_transcript
    ::first_query::parse_parameters;

use std::{env,fs,path::Path};

fn run()->Result<(),String> {
    let args:Vec<_>=env::args()
        .skip(1).collect();

    if args.len()!=4 {
        return Err(
            "usage: POLICY LAYOUT REFERENCE OUTPUT_DIR".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let layout=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let s=derive(&policy)?;

    println!(
        "NATIVE_RS_RATE_NUMERATOR={}",
        s.security.rate_numerator()?,
    );

    println!("NATIVE_TABLE_M_ONCE={}",s.once.m);

    println!(
        "NATIVE_TABLE_M_LATER_UNCAPPED={}",
        s.later_uncapped,
    );

    println!("NATIVE_TABLE_M_LATER={}",s.later.m);
    println!("NATIVE_TABLE_LIST={}",s.later.list);
    println!("NATIVE_TABLE_COLUMNS={}",s.columns);

    for (name,x) in [
        ("ONCE_POINT",s.once_point_ratio),
        ("ONCE_NEXT",s.once_next_ratio),
        ("RECORD",s.record_ratio),
        ("QUERY",s.query_ratio),
        ("PREVIOUS_QUERY",s.previous_query_ratio),
    ] {
        println!(
            "CERTIFIED_RATIO {name} lower={:.17e} upper={:.17e}",
            x.lower(),x.upper(),
        );
    }

    if s.once_point_ratio.upper()>1.0
        ||s.once_next_ratio.lower()<=1.0
        ||s.record_ratio.upper()>1.0
        ||s.query_ratio.upper()>1.0
        ||s.previous_query_ratio.lower()<=1.0
    {
        return Err(
            "recorded-table boundary certificate failed".into()
        );
    }

    // Independently check the later scope's
    // admissible/rejected Johnson boundary.
    let goal=error_goal(
        s.security.target,
        s.security.closeness_shared,
        1,
    )?;

    let p=proximity(
        &s.security,s.later_uncapped
    )?;

    let next=proximity(
        &s.security,s.later_uncapped+1
    )?;

    if point_error(
        &s.security,&p,s.security.table.slots
    )?.upper()>goal.lower()
        ||point_error(
            &s.security,&next,s.security.table.slots
        )?.lower()<=goal.upper()
    {
        return Err(
            "later scope boundary not certified".into()
        );
    }

    println!("ONCE_JOHNSON_BOUNDARY=PASS");
    println!("LATER_JOHNSON_BOUNDARY=PASS");
    println!("RECORD_SECURITY_BOUND=PASS");
    println!("TABLE_COLUMN_MINIMALITY=PASS");

    // The caller does not supply 53 or any
    // reference code/shape descriptors.
    let native=construct_from_policy(
        &policy,&layout
    )?;

    let lin=native_lin_shape(&native)?;

    if native.table_columns!=s.columns
        ||lin.fold.columns!=s.columns
    {
        return Err(
            "native table integration mismatch".into()
        );
    }

    let request=native_bound_request(
        &policy,
        &LayoutLines::parse(&layout)?,
        RequestCodeAllocation {
            first_main:native.req_ids[0].code,
            first_mask:native.req_ids[0].mask_code,
            rider_mask:lin.own_mask_code,
            rider_rows:native.geometry.rider_rows,
            rider_class:1,
        },
        native.geometry.table.samples,
    )?;

    request.validate_codes(&native.codes)
        .map_err(|e|e.to_string())?;

    let items=[
        (
            "codes",
            "codes.bin",
            native.codes.to_bytes(),
        ),
        (
            "the test on the table",
            "lin-shape.bin",
            lin.to_bytes(),
        ),
        (
            "request's shape",
            "request-shape.bin",
            request.to_bytes(),
        ),
    ];

    println!(
        "TABLE_AND_STRUCTURES_GENERATED_BEFORE_REFERENCE=PASS"
    );

    // Reference opened exclusively for differential.
    let raw=fs::read(&args[2])
        .map_err(|e|e.to_string())?;

    let reference=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let out=Path::new(&args[3]);

    for (name,file,bytes) in items {
        let expected=reference.items.iter()
            .find(|x|x.name==name)
            .ok_or_else(||format!(
                "missing reference item {name}"
            ))?;

        if expected.value!=bytes {
            return Err(format!(
                "policy-only differential mismatch: {name}"
            ));
        }

        fs::write(out.join(file),&bytes)
            .map_err(|e|e.to_string())?;

        println!(
            "POLICY_DERIVED_ITEM={file} bytes={} PASS",
            bytes.len(),
        );
    }

    println!("POLICY_DERIVED_STRUCTURAL_ITEMS=3/3");

    println!("EXPLICIT_TABLE_COLUMN_COUNT_REMAINS=NO");
    println!("RECORDED_TABLE_INTERVAL_CERTIFICATION=PASS");
    println!("NATIVE_RECORDED_TABLE=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("RECORDED_TABLE_REJECT: {e}");
        std::process::exit(1);
    }
}
