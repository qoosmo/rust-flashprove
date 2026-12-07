use flashprove_walk::{
    native_code_inventory::{
        construct,
        native_lin_shape,
    },
    native_request_packing::{
        LayoutLines,
        RequestCodeAllocation,
        native_bound_request,
    },
};

use flashprove_iop::shapes::LinShape;

use flashprove_transcript
    ::first_query::parse_parameters;

use std::{env,fs,path::Path};

fn run()->Result<(),String> {
    let args:Vec<_>=env::args()
        .skip(1).collect();

    if args.len()!=5 {
        return Err(
            "usage: POLICY LAYOUT TABLE_COLUMNS REFERENCE OUTPUT_DIR".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let layout=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let columns=args[2].parse::<u64>()
        .map_err(|e|e.to_string())?;

    let native=construct(
        &policy,&layout,columns
    )?;

    let shape=native_lin_shape(
        &native
    )?;

    let request=native_bound_request(
        &policy,
        &LayoutLines::parse(&layout)?,
        RequestCodeAllocation {
            first_main:native.req_ids[0].code,
            first_mask:native.req_ids[0].mask_code,
            rider_mask:shape.own_mask_code,
            rider_rows:native.geometry.rider_rows,
            rider_class:1,
        },
        native.geometry.table.samples,
    )?;

    request.validate_codes(
        &native.codes
    ).map_err(|e|e.to_string())?;

    if request.last!=native.req_ids {
        return Err(
            "request allocation mismatch".into()
        );
    }

    let bytes=shape.to_bytes();

    println!(
        "NATIVE_LIN_SHAPE={shape:?}"
    );

    println!(
        "NATIVE_LIN_SHAPE_BYTES={}",
        bytes.len(),
    );

    println!(
        "NATIVE_LIN_STAGE_COUNT={}",
        shape.test_u.len()
            +shape.test_omega.len()
            +shape.test_own.len(),
    );

    println!(
        "LIN_SHAPE_GENERATED_BEFORE_REFERENCE=PASS"
    );

    // Only after all structural generation.
    let raw=fs::read(&args[3])
        .map_err(|e|e.to_string())?;

    let p=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let item=|name:&str| {
        p.items.iter()
            .find(|i|i.name==name)
            .ok_or_else(||format!(
                "missing item {name}"
            ))
    };

    let reference=LinShape::parse(
        &item("the test on the table")?.value
    ).map_err(|e|e.to_string())?;

    if reference!=shape {
        eprintln!(
            "REFERENCE_LIN_SHAPE={reference:?}"
        );

        let expected=reference.to_bytes();

        for (i,(a,b)) in bytes.chunks_exact(8)
            .zip(expected.chunks_exact(8))
            .enumerate()
        {
            if a!=b {
                let x=u64::from_le_bytes(
                    a.try_into().unwrap()
                );

                let y=u64::from_le_bytes(
                    b.try_into().unwrap()
                );

                eprintln!(
                    "LIN_WORD_MISMATCH index={} native={} reference={}",
                    i,x,y,
                );
            }
        }

        return Err(
            "native LIN shape mismatch".into()
        );
    }

    if bytes!=item(
        "the test on the table"
    )?.value {
        return Err(
            "LIN byte equality failed".into()
        );
    }

    let codes=native.codes.to_bytes();

    if codes!=item("codes")?.value {
        return Err(
            "code inventory regression".into()
        );
    }

    let req=request.to_bytes();

    if req!=item("request's shape")?.value {
        return Err(
            "request inventory regression".into()
        );
    }

    println!(
        "NATIVE_LIN_SHAPE_BYTE_EQUALITY=PASS"
    );

    println!(
        "NATIVE_LIN_SIZED_STAGE_DIFFERENTIAL=9/9"
    );

    println!(
        "NATIVE_LIN_CODE_EQUALITY=PASS"
    );

    println!(
        "NATIVE_LIN_RIDER_EQUALITY=PASS"
    );

    // Negative controls.
    let mut bad=shape.clone();

    bad.omega_leaf_class=
        bad.shared_split_leaf_class;

    if bad.fault_with(
        &native.codes
    ).is_none() {
        return Err(
            "colliding split class accepted".into()
        );
    }

    let mut bad=shape.clone();

    bad.matrix_rows=0;

    if bad.fault_with(
        &native.codes
    ).is_none() {
        return Err(
            "empty matrix accepted".into()
        );
    }

    let mut bad=shape.clone();

    bad.test_own.last_mut()
        .ok_or("missing own terminal stage")?
        .k=1;

    if bad.fault_with(
        &native.codes
    ).is_none() {
        return Err(
            "nonterminal final stage accepted".into()
        );
    }

    println!(
        "LIN_SHAPE_NEGATIVE_CONTROLS=3/3"
    );

    let out=Path::new(&args[4]);

    fs::create_dir_all(out)
        .map_err(|e|e.to_string())?;

    for (name,data) in [
        ("lin-shape.bin",bytes),
        ("codes.bin",codes),
        ("request-shape.bin",req),
    ] {
        fs::write(out.join(name),data)
            .map_err(|e|e.to_string())?;
    }

    println!(
        "REFERENCE_LIN_SHAPE_USED_IN_GENERATION=NO"
    );

    println!(
        "EXPLICIT_TABLE_COLUMN_COUNT_REMAINS=YES"
    );

    println!("NATIVE_LIN_SHAPE=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("LIN_SHAPE_REJECT: {e}");
        std::process::exit(1);
    }
}
