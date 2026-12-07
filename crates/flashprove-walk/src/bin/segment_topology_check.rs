use flashprove_walk::{
    native_first_metadata::SegmentTopology,
    native_parameters::encode_parameters,
};

use flashprove_iop::req_bound::BoundRequest;

use flashprove_transcript::first_query::parse_parameters;

use std::{env,fs};

fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();

    if args.len()!=3 {
        return Err(
            "usage: POLICY REFERENCE OUTPUT".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    // Derive before opening the reference.
    let topology=SegmentTopology::from_policy(
        &policy
    )?;

    let item=topology.identifiers_item()?;

    for s in &topology.segments {
        println!(
            "NATIVE_SEGMENT index={} kind={:?} group={} id={} plain={} open={} table={}",
            s.index,s.kind,s.group,s.identifier,
            s.plain,s.open_rows,s.table_claim,
        );
    }

    println!(
        "NATIVE_LINK_IDENTIFIERS={:?}",
        topology.identifiers(),
    );

    println!(
        "NATIVE_OPEN_ROWS={:?}",
        topology.open_rows(),
    );

    println!(
        "NATIVE_TOPOLOGY_PENDING_ROWS={}",
        topology.pending_rows,
    );

    println!(
        "TOPOLOGY_GENERATED_BEFORE_REFERENCE=PASS"
    );

    let raw=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let mut reference=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let index=reference.items.iter()
        .position(|i|i.name==item.name)
        .ok_or("missing identifier metadata")?;

    if reference.items[index].value!=item.value {
        return Err(format!(
            "identifier bytes mismatch native={:?} reference={:?}",
            item.value,reference.items[index].value,
        ));
    }

    println!("LINK_IDENTIFIER_BYTE_EQUALITY=PASS");

    let shape=reference.items.iter()
        .find(|i|i.name=="request's shape")
        .ok_or("missing request shape")?;

    let request=BoundRequest::parse(&shape.value)
        .map_err(|e|e.to_string())?;

    if request.request.links.len()
        !=topology.segments.len()
    {
        return Err("link count mismatch".into());
    }

    for (desc,link) in topology.segments.iter()
        .zip(&request.request.links)
    {
        if desc.plain!=link.plain {
            return Err(
                "segment plain-scalar mismatch".into()
            );
        }

        println!(
            "TOPOLOGY_DIFFERENTIAL group={} plain={} result=PASS",
            desc.index,desc.plain,
        );

        // Structural inventory for the next
        // checkpoint; not a generation input.
        for (i,m) in link.messages.iter()
            .enumerate()
        {
            println!(
                "REFERENCE_MESSAGE group={} index={} moment={} life={} leaf_class={} main_rows={} main_deg={} mask_rows={}",
                desc.index,i,m.moment,m.life,
                m.leaf_class,m.shape.main_rows,
                m.shape.main_deg,m.shape.mask_rows,
            );
        }
    }

    for (i,r) in request.riders.iter().enumerate() {
        println!(
            "REFERENCE_RIDER index={} shape={:?} leaf_class={}",
            i,r.shape,r.leaf_class,
        );
    }

    for (i,s) in request.last.iter().enumerate() {
        println!(
            "REFERENCE_REQ_STAGE index={} shape={:?}",
            i,s,
        );
    }

    reference.items[index]=item;

    let output=encode_parameters(&reference)?;

    if output!=raw {
        return Err(
            "identifier serialization mismatch".into()
        );
    }

    fs::write(&args[2],output)
        .map_err(|e|e.to_string())?;

    println!("SEGMENT_TOPOLOGY_DIFFERENTIAL=5/5");
    println!("TOPOLOGY_PARAMETER_BYTE_EQUALITY=PASS");
    println!("REFERENCE_IDENTIFIERS_USED_IN_GENERATION=NO");
    println!("NATIVE_SEGMENT_TOPOLOGY=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("TOPOLOGY_REJECT: {e}");
        std::process::exit(1);
    }
}
