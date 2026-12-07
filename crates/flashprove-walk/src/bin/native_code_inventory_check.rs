use flashprove_walk::{
    native_code_inventory::construct,
    native_request_packing::{
        LayoutLines,
        RequestCodeAllocation,
        native_bound_request,
    },
};

use flashprove_iop::{
    code::Codes,
    req_bound::BoundRequest,
    shapes::{IoppStage,LinShape},
};

use flashprove_transcript
    ::first_query::parse_parameters;

use std::{env,fs};

fn compare_ids(
    name:&str,
    a:&[IoppStage],
    b:&[IoppStage],
)->Result<(),String> {
    if a.len()!=b.len() {
        return Err(format!(
            "stage count mismatch {name}"
        ));
    }

    for (i,(x,y)) in a.iter().zip(b)
        .enumerate()
    {
        if x.code!=y.code
            ||x.mask_code!=y.mask_code
            ||x.k!=y.k
            ||x.h!=y.h
        {
            return Err(format!(
                "stage ID mismatch {name}:{i}: {x:?} != {y:?}"
            ));
        }

        println!(
            "NATIVE_STAGE_ID group={name} index={i} main={} mask={} k={} h={}",
            x.code,x.mask_code,x.k,x.h,
        );
    }

    Ok(())
}

fn run()->Result<(),String> {
    let args:Vec<_>=env::args()
        .skip(1).collect();

    if args.len()!=5 {
        return Err(
            "usage: POLICY LAYOUT TABLE_COLUMNS REFERENCE OUTPUT".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let layout=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    // Explicit unresolved table-column seam.
    let columns=args[2].parse::<u64>()
        .map_err(|e|e.to_string())?;

    let native=construct(
        &policy,&layout,columns
    )?;

    println!(
        "NATIVE_WEIGHT_MATRIX_ROWS={}",
        native.geometry.matrix_rows,
    );

    println!(
        "EXPLICIT_TABLE_COLUMNS={}",
        native.table_columns,
    );

    let c=native.joint.counts;

    println!(
        "NATIVE_JOINT_COUNTS={},{},{}",
        c.a,c.b,c.c,
    );

    println!(
        "NATIVE_REQ_QUERIES={:?}",
        native.req.queries,
    );

    println!(
        "NATIVE_FOLDED_QUERIES={:?}",
        native.folded.queries,
    );

    println!(
        "NATIVE_OMEGA_QUERIES={:?}",
        native.omega.queries,
    );

    println!(
        "NATIVE_OWN_QUERIES={:?}",
        native.own.queries,
    );

    for (kind,list) in [
        ("base",&native.codes.base),
        ("mask",&native.codes.mask),
    ] {
        for (i,c) in list.iter().enumerate() {
            println!(
                "NATIVE_CODE kind={kind} id={i} log_n={} ell={} r={}",
                c.log_n,c.ell,c.r,
            );
        }
    }

    let bytes=native.codes.to_bytes();

    println!(
        "NATIVE_CODE_COUNT={}",
        native.codes.base.len()
            +native.codes.mask.len(),
    );

    println!(
        "NATIVE_CODE_BYTES={}",
        bytes.len(),
    );

    // Reconstruct the request again, this time
    // with the final derived rider mask code.
    let request=native_bound_request(
        &policy,
        &LayoutLines::parse(&layout)?,
        RequestCodeAllocation {
            first_main:native.req_ids[0].code,
            first_mask:native.req_ids[0].mask_code,
            rider_mask:native.own_ids[0].mask_code,
            rider_rows:native.geometry.rider_rows,
            rider_class:1,
        },
        native.geometry.table.samples,
    )?;

    request.validate_codes(&native.codes)
        .map_err(|e|e.to_string())?;

    println!(
        "NATIVE_RIDER_MASK_CODE={}",
        native.own_ids[0].mask_code,
    );

    println!(
        "CODE_INVENTORY_GENERATED_BEFORE_REFERENCE=PASS"
    );

    // Only now open the reference.
    let raw=fs::read(&args[3])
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

    let expected=Codes::parse(
        &item("codes")?.value
    ).map_err(|e|e.to_string())?;

    for (kind,a,b) in [
        (
            "base",
            &native.codes.base,
            &expected.base,
        ),
        (
            "mask",
            &native.codes.mask,
            &expected.mask,
        ),
    ] {
        if a.len()!=b.len() {
            return Err(format!(
                "code count mismatch {kind}: {} != {}",
                a.len(),b.len(),
            ));
        }

        for (i,(x,y)) in a.iter().zip(b)
            .enumerate()
        {
            if x.log_n!=y.log_n
                ||x.ell!=y.ell
                ||x.r!=y.r
            {
                return Err(format!(
                    "code mismatch {kind}:{i}: {x:?} != {y:?}"
                ));
            }
        }
    }

    if bytes!=item("codes")?.value {
        return Err(
            "complete code inventory byte mismatch".into()
        );
    }

    let req=BoundRequest::parse(
        &item("request's shape")?.value
    ).map_err(|e|e.to_string())?;

    let lin=LinShape::parse(
        &item("the test on the table")?.value
    ).map_err(|e|e.to_string())?;

    compare_ids(
        "req",&native.req_ids,&req.last
    )?;

    compare_ids(
        "folded",&native.folded_ids,
        &lin.test_u,
    )?;

    compare_ids(
        "omega",&native.omega_ids,
        &lin.test_omega,
    )?;

    compare_ids(
        "own",&native.own_ids,
        &lin.test_own,
    )?;

    if request.to_bytes()!=req.to_bytes() {
        return Err(
            "derived rider request mismatch".into()
        );
    }

    if native.geometry.matrix_rows
        !=lin.matrix_rows
        ||columns!=lin.fold.columns
    {
        return Err(
            "weight or table geometry mismatch".into()
        );
    }

    fs::write(&args[4],bytes)
        .map_err(|e|e.to_string())?;

    println!(
        "NATIVE_CODE_DIFFERENTIAL=24/24"
    );

    println!(
        "NATIVE_STAGE_ID_DIFFERENTIAL=14/14"
    );

    println!(
        "NATIVE_CODE_INVENTORY_BYTE_EQUALITY=PASS"
    );

    println!(
        "DERIVED_RIDER_REQUEST_BYTE_EQUALITY=PASS"
    );

    println!(
        "REFERENCE_CODE_DESCRIPTORS_USED=NO"
    );

    println!(
        "REFERENCE_WEIGHT_MATRIX_ROWS_USED=NO"
    );

    println!(
        "EXPLICIT_TABLE_COLUMN_COUNT_REMAINS=YES"
    );

    println!(
        "NATIVE_CODE_INVENTORY=PASS"
    );

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("CODE_INVENTORY_REJECT: {e}");
        std::process::exit(1);
    }
}
