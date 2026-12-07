use flashprove_iop::{
    code::Codes,
    req_bound::BoundRequest,
    req_layout::ReqLayout,
};

use flashprove_transcript::first_query::{
    parse_parameters,
};

use flashprove_walk::{
    native_req_plan::{
        initial_send,
        later_send,
        carried_rows,
    },
    native_parameters::encode_parameters,
};

use std::{env,fs};

fn run()->Result<(),String> {

    let args:Vec<String>=env::args()
        .skip(1)
        .collect();

    if args.len()!=2 {

        return Err(
            "usage: req_plan_check FIRST_PARAMETERS OUTPUT"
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
                "invalid item {name}"
            ));

        }

        Ok(&found[0].value)

    };

    let codes=Codes::parse(
        item("codes")?
    ).map_err(|e|e.to_string())?;

    let request=BoundRequest::parse(
        item("request's shape")?
    ).map_err(|e|e.to_string())?;

    request.validate_codes(&codes)
        .map_err(|e|e.to_string())?;

    let layout=ReqLayout::parse(
        item("layout")?
    )?;

    layout.validate(
        &request.request,
        &codes,
    )?;

    let groups=request.groups()
        .map_err(|e|e.to_string())?;

    println!(
        "REQ_LINKS={}",
        request.request.links.len(),
    );

    println!(
        "REQ_GROUPS={}",
        groups.len(),
    );

    println!(
        "REQ_RIDERS={}",
        request.riders.len(),
    );

    let plan=initial_send(
        &codes,
        &request,
    )?;

    println!(
        "REQ_INITIAL_SEND oracles={} roots={} answers={} cube_bits={} samples={}",
        plan.notices.len(),
        plan.roots,
        plan.answers,
        plan.cube_bits,
        plan.samples,
    );

    for (i,notice) in plan.notices.iter()
        .enumerate()
    {

        println!(
            "REQ_INITIAL_NOTICE index={} class={} shape={:?}",
            i,
            notice.leaf_class,
            notice.shape,
        );

    }

    for (i,t) in plan.trees.iter()
        .enumerate()
    {

        println!(
            "REQ_INITIAL_TREE tree={} log_n={} log_n_zk={} main_width={} mask_width={}",
            i,
            t.log_n,
            t.log_n_zk,
            t.main_width,
            t.mask_width,
        );

    }

    if reference.rounds.len()
        <plan.rounds.len()
    {

        return Err(
            "truncated reference round inventory"
                .into()
        );

    }

    // All generated round fields are compared,
    // not just payload lengths.

    for (i,r) in plan.rounds.iter()
        .enumerate()
    {

        let expected=&reference.rounds[i];

        println!(
            "REQ_NATIVE_ROUND index={} {:?}",
            i+1,
            r,
        );

        if r!=expected {

            return Err(format!(
                "REQ round {} mismatch: native={r:?} reference={expected:?}",
                i+1,
            ));

        }

    }

    println!(
        "REQ_INITIAL_ROUND_DIFFERENTIAL=2/2"
    );

    // Inventory all later commitment points.
    // These records are generated but not yet
    // inserted into the complete REQ schedule.

    let mut later_count=0_usize;

    for (l,link) in request.request.links
        .iter()
        .enumerate()
    {

        println!(
            "REQ_LINK index={} name={:?} messages={} plain={}",
            l,
            link.name,
            link.messages.len(),
            link.plain,
        );

        let last=link.messages.iter()
            .map(|m|m.moment)
            .max()
            .ok_or("empty request link")?;

        for (i,m) in link.messages
            .iter()
            .enumerate()
        {

            println!(
                "REQ_MESSAGE link={} index={} moment={} life={} leaf_class={} shape={:?}",
                l,
                i,
                m.moment,
                m.life,
                m.leaf_class,
                m.shape,
            );

        }

        for moment in 1..=last {

            let send=later_send(
                &codes,
                &request,
                l,
                moment,
            )?;

            println!(
                "REQ_LATER_SEND link={} moment={} roots={} answers={} cube_bits={} samples={}",
                l,
                moment,
                send.roots,
                send.answers,
                send.cube_bits,
                send.samples,
            );

            later_count+=1;

        }

    }

    for (i,g) in groups.iter()
        .enumerate()
    {

        println!(
            "REQ_GROUP index={} k={} h={} kept={} main_rows={} mask_rows={}",
            i,
            g.k,
            g.h,
            g.kept.len(),
            g.main_rows_used,
            g.mask_rows_used,
        );

        for k in &g.kept {

            println!(
                "REQ_KEPT group={} target={:?}",
                i,k,
            );

        }

    }

    println!(
        "REQ_LATER_COMMITMENTS_GENERATED={later_count}"
    );

    // Negative controls.

    if later_send(
        &codes,
        &request,
        0,
        0,
    ).is_ok()
    {

        return Err(
            "invalid later moment accepted".into()
        );

    }

    if later_send(
        &codes,
        &request,
        usize::MAX,
        1,
    ).is_ok()
    {

        return Err(
            "invalid segment accepted".into()
        );

    }

    if carried_rows(
        u64::MAX,1,0,
    ).is_ok()
    {

        return Err(
            "carried relation overflow accepted".into()
        );

    }

    println!("REQ_NEGATIVE_CONTROLS=3/3");

    let mut hybrid=reference.clone();

    let count=plan.rounds.len();

    hybrid.rounds[..count]
        .clone_from_slice(
            &plan.rounds
        );

    let output=encode_parameters(&hybrid)?;

    if output!=raw {

        return Err(
            "REQ hybrid parameters differ".into()
        );

    }

    fs::write(
        &args[1],
        &output,
    ).map_err(|e|e.to_string())?;

    println!(
        "REQ_INITIAL_REFERENCE_ROUNDS_CONSUMED=NO"
    );

    println!(
        "REQ_INITIAL_HYBRID_BYTE_EQUALITY=PASS"
    );

    println!(
        "REQ_FULL_FRAME_PLANNER=PENDING"
    );

    println!(
        "PRODUCTION_SECURITY_AUTHORIZATION=NOT_ESTABLISHED"
    );

    Ok(())
}

fn main() {

    if let Err(e)=run() {

        eprintln!(
            "REQ_PLAN_REJECT: {e}"
        );

        std::process::exit(1);

    }

}
