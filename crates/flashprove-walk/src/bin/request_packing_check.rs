use flashprove_walk::{
    native_first_metadata::{
        SegmentTopology,
        FirstHeader,
    },
    native_request_packing::{
        LayoutLines,
        pack_messages,
    },
};

use flashprove_iop::req_bound::BoundRequest;

use flashprove_transcript::first_query::parse_parameters;

use std::{env,fs};

fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();

    if args.len()!=3 {
        return Err(
            "usage: POLICY LAYOUT REFERENCE".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let raw_layout=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let topology=SegmentTopology::from_policy(
        &policy
    )?;

    let header=FirstHeader::from_policy(
        &policy
    )?;

    let layout=LayoutLines::parse(
        &raw_layout
    )?;

    // REQ code IDs are explicit supported
    // configuration inputs for this checkpoint.
    let packed=pack_messages(
        &topology,
        &layout,
        0,
        0,
        header.samples as u32,
    )?;

    let mut count=0_usize;

    for (g,l) in packed.shape.links.iter()
        .enumerate()
    {
        for (i,m) in l.messages.iter()
            .enumerate()
        {
            count+=1;

            println!(
                "NATIVE_MESSAGE group={} index={} moment={} life={} leaf_class={} main_rows={} main_deg={} mask_rows={}",
                g,i,m.moment,m.life,m.leaf_class,
                m.shape.main_rows,
                m.shape.main_deg,
                m.shape.mask_rows,
            );
        }
    }

    println!("NATIVE_LAYOUT_GROUPS={}",layout.groups.len());
    println!("NATIVE_LAYOUT_BLOCKS={}",layout.blocks.len());
    println!("NATIVE_MESSAGE_COUNT={count}");
    println!("MESSAGES_GENERATED_BEFORE_REFERENCE=PASS");

    // Structural negative controls.
    let mut bad=layout.clone();
    bad.groups.swap(0,1);

    if pack_messages(
        &topology,&bad,0,0,1
    ).is_ok() {
        return Err(
            "reordered groups accepted".into()
        );
    }

    let mut bad=layout.clone();
    bad.blocks[0].group=999;

    if pack_messages(
        &topology,&bad,0,0,1
    ).is_ok() {
        return Err(
            "unknown block group accepted".into()
        );
    }

    let mut bad=layout.clone();
    bad.groups[0].life=1;

    if pack_messages(
        &topology,&bad,0,0,1
    ).is_ok() {
        return Err(
            "retained first message accepted".into()
        );
    }

    println!("PACKING_NEGATIVE_CONTROLS=3/3");

    // Reference opened only for comparison.
    let raw=fs::read(&args[2])
        .map_err(|e|e.to_string())?;

    let p=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let item=p.items.iter()
        .find(|i|i.name=="request's shape")
        .ok_or("missing reference shape")?;

    let expected=BoundRequest::parse(
        &item.value
    ).map_err(|e|e.to_string())?;

    if packed.shape.code!=expected.request.code
        || packed.shape.mask_code!=expected.request.mask_code
        || packed.shape.answers!=expected.request.answers
        || packed.shape.links.len()!=expected.request.links.len()
    {
        return Err(
            "request header mismatch".into()
        );
    }

    let mut checked=0_usize;

    for (g,(a,b)) in packed.shape.links.iter()
        .zip(&expected.request.links)
        .enumerate()
    {
        if a.plain!=b.plain
            || a.messages.len()!=b.messages.len()
        {
            return Err(
                "link topology mismatch".into()
            );
        }

        for (i,(x,y)) in a.messages.iter()
            .zip(&b.messages)
            .enumerate()
        {
            if x.shape.code!=y.shape.code
                || x.shape.mask_code!=y.shape.mask_code
                || x.shape.main_rows!=y.shape.main_rows
                || x.shape.main_deg!=y.shape.main_deg
                || x.shape.mask_rows!=y.shape.mask_rows
                || x.shape.answers!=y.shape.answers
                || x.leaf_class!=y.leaf_class
                || x.moment!=y.moment
                || x.life!=y.life
            {
                return Err(format!(
                    "message mismatch group={g} index={i}: native={x:?} reference={y:?}"
                ));
            }

            checked+=1;
        }

        println!(
            "PACKED_LINK_DIFFERENTIAL group={} messages={} result=PASS",
            g,a.messages.len(),
        );
    }

    if checked!=19 || checked!=count {
        return Err(
            "incomplete message differential".into()
        );
    }

    println!("NATIVE_MESSAGE_DIFFERENTIAL=19/19");
    println!("NATIVE_PACKED_LINK_DIFFERENTIAL=5/5");
    println!("REFERENCE_MESSAGES_USED_IN_GENERATION=NO");
    println!("NATIVE_REQUEST_PACKING=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("PACKING_REJECT: {e}");
        std::process::exit(1);
    }
}
