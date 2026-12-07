use flashprove_walk::{
    native_first_metadata::{
        FirstHeader,
        SegmentTopology,
    },
    native_request_packing::{
        LayoutLines,
        RequestCodeAllocation,
        native_bound_request,
        terminal_stage_policy,
        pack_messages,
        native_array_inventory,
        pack_arrays,
    },
    native_req_sizing::{
        prepare,
        solve,
        solve_terminal_test,
        subsequent_choices,
    },
};

use flashprove_iop::{
    code::Codes,
    req_bound::BoundRequest,
};

use flashprove_transcript::first_query::parse_parameters;

use std::{env,fs};

fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();

    if args.len()!=4 {
        return Err(
            "usage: POLICY LAYOUT REFERENCE OUTPUT".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let raw_layout=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let text=std::str::from_utf8(&policy)
        .map_err(|e|e.to_string())?;

    let header=FirstHeader::from_policy(&policy)?;

    let topology=SegmentTopology::from_policy(
        &policy
    )?;

    let layout=LayoutLines::parse(&raw_layout)?;

    // Explicit supported profile allocation.
    // No values are read from reference files.
    let allocation=RequestCodeAllocation {
        first_main:0,
        first_mask:0,
        rider_mask:10,
        rider_rows:1,
        rider_class:1,
    };

    let answers=header.samples as u32;

    let native=native_bound_request(
        &policy,
        &layout,
        allocation,
        answers,
    )?;

    let bytes=native.to_bytes();

    let decoded=BoundRequest::parse(&bytes)
        .map_err(|e|e.to_string())?;

    if decoded.to_bytes()!=bytes {
        return Err(
            "native request roundtrip mismatch".into()
        );
    }

    println!(
        "NATIVE_BOUND_REQUEST_LINKS={}",
        native.request.links.len(),
    );

    println!(
        "NATIVE_BOUND_REQUEST_RIDERS={}",
        native.riders.len(),
    );

    println!(
        "NATIVE_BOUND_REQUEST_STAGES={}",
        native.last.len(),
    );

    for (i,s) in native.last.iter().enumerate() {
        println!(
            "NATIVE_REQ_STAGE index={} main={} mask={} k={} h={}",
            i,s.code,s.mask_code,s.k,s.h,
        );
    }

    let input=prepare(
        text,
        &native,
        &topology.open_rows(),
    )?;

    let initial=solve(&input)?;

    let terminal=solve_terminal_test(
        text,
        &native,
        &input,
        &initial,
    )?;

    println!(
        "NATIVE_REQ_INITIAL_POSITIONS={}",
        initial.positions,
    );

    println!(
        "NATIVE_REQ_TERMINAL_QUERIES={:?}",
        terminal.queries,
    );

    let stage_policy=terminal_stage_policy(&policy)?;

    let choices=subsequent_choices(
        text,&native,
    )?;

    if choices.len()!=stage_policy.len() {
        return Err(
            "incomplete native stage policy".into()
        );
    }

    for (i,(a,b)) in stage_policy.iter()
        .zip(&choices).enumerate()
    {
        if a.main_log_n!=b.main_log_n
            || a.mask_log_n!=b.mask_log_n
            || a.k!=b.stage.k
            || a.h!=b.stage.h
        {
            return Err(format!(
                "stage policy disagreement index={i}"
            ));
        }
    }

    println!(
        "NATIVE_STAGE_POLICY_CONSISTENCY=PASS"
    );

    // Construct physical layout from the
    // independent native declarations too.
    let packed=pack_messages(
        &topology,
        &layout,
        allocation.first_main,
        allocation.first_mask,
        answers,
    )?;

    let declarations=native_array_inventory(
        &policy
    )?;

    let physical=pack_arrays(
        &packed,&layout,&declarations,
    )?;

    println!("NATIVE_BOUND_REQUEST_BYTES={}",bytes.len());

    println!(
        "BOUND_REQUEST_GENERATED_BEFORE_REFERENCE=PASS"
    );

    // Differential reference opened only now.
    let raw=fs::read(&args[2])
        .map_err(|e|e.to_string())?;

    let reference=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let item=|name:&str| {
        reference.items.iter()
            .find(|i|i.name==name)
            .ok_or_else(||format!("missing {name}"))
    };

    let expected=BoundRequest::parse(
        &item("request's shape")?.value
    ).map_err(|e|e.to_string())?;

    if bytes!=expected.to_bytes() {
        return Err(format!(
            "bound request mismatch native={native:?} expected={expected:?}"
        ));
    }

    println!("BOUND_REQUEST_BYTE_EQUALITY=PASS");

    // Code inventory is still external to
    // the generation API at this checkpoint.
    let codes=Codes::parse(
        &item("codes")?.value
    ).map_err(|e|e.to_string())?;

    native.validate_codes(&codes)
        .map_err(|e|e.to_string())?;

    physical.validate(
        &native.request,
        &codes,
    ).map_err(|e|e.to_string())?;

    if physical.to_bytes()!=item("layout")?.value {
        return Err(
            "native layout equality lost".into()
        );
    }

    println!("BOUND_REQUEST_CODE_VALIDATION=PASS");
    println!("BOUND_REQUEST_LAYOUT_VALIDATION=PASS");

    if initial.positions!=218
        || terminal.queries!=vec![218,55,44,44,73]
    {
        return Err(
            "REQ sizing differential mismatch".into()
        );
    }

    println!("NATIVE_REQ_SIZING_DIFFERENTIAL=PASS");

    // Negative control 1:
    // invalid terminal policy.
    let bad=b"stages link 1 2 17 17";

    if terminal_stage_policy(bad).is_ok() {
        return Err(
            "invalid terminal stage policy accepted".into()
        );
    }

    // Negative control 2:
    // rider class must not collide.
    let mut bad=allocation;
    bad.rider_class=0;

    if native_bound_request(
        &policy,&layout,bad,answers
    ).is_ok() {
        return Err(
            "colliding rider class accepted".into()
        );
    }

    // Negative control 3:
    // rider must have positive rows.
    let mut bad=allocation;
    bad.rider_rows=0;

    if native_bound_request(
        &policy,&layout,bad,answers
    ).is_ok() {
        return Err(
            "empty rider accepted".into()
        );
    }

    println!("BOUND_REQUEST_NEGATIVE_CONTROLS=3/3");

    fs::write(&args[3],&bytes)
        .map_err(|e|e.to_string())?;

    println!("REFERENCE_REQUEST_SHAPE_USED=NO");
    println!("EXPLICIT_RIDER_ALLOCATION_REMAINS=YES");
    println!("NATIVE_BOUND_REQUEST=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("BOUND_REQUEST_REJECT: {e}");
        std::process::exit(1);
    }
}
