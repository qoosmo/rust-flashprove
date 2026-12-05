//! Diagnostic reconstruction of request geometry from
//! the serialized first-query public parameters.
//! Not an independent reconstruction from policy/layout.
//! Not an algebraic proof verdict.

use flashprove_iop::code::Codes;
use flashprove_iop::req_bound::BoundRequest;
use flashprove_transcript::first_query::parse_parameters;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: request_geometry PARAMETERS")?;

    let bytes = std::fs::read(path)?;

    let parameters = parse_parameters(&bytes)?;

    println!("=== BOUND PARAMETER ITEMS ===");

    for item in &parameters.items {
        println!("ITEM name={:?}", item.name,);
    }

    let item = |name: &str| {
        let mut found = parameters.items.iter().filter(|i| i.name == name);

        let first = found.next().ok_or("missing parameter item")?;

        if found.next().is_some() {
            return Err("duplicate parameter item");
        }

        Ok(first.value.as_slice())
    };

    let codes = Codes::parse(item("codes")?)?;

    let raw = item("request's shape")?;
    let request = BoundRequest::parse(raw)?;

    request.validate_codes(&codes)?;

    if request.to_bytes() != raw {
        return Err("REQ: noncanonical round trip".into());
    }

    println!("REQ_CANONICAL_ROUNDTRIP=PASS");

    println!(
        "REQ_CONFIG code={} mask_code={} answers={} links={} riders={} final_stages={} masks_ride={}",
        request.request.code,
        request.request.mask_code,
        request.request.answers,
        request.request.links.len(),
        request.riders.len(),
        request.last.len(),
        request.masks_ride,
    );

    let main = &codes.base[request.request.code as usize];

    let mask = &codes.mask[request.request.mask_code as usize];

    println!(
        "REQ_BASE_CODE log_n={} ell={} r={}",
        main.log_n, main.ell, main.r
    );

    println!(
        "REQ_MASK_CODE log_n={} ell={} r={}",
        mask.log_n, mask.ell, mask.r
    );

    println!("=== SEGMENT ORACLE MESSAGES ===");

    for (l, link) in request.request.links.iter().enumerate() {
        println!(
            "LINK index={} plain={} messages={}",
            l,
            link.plain,
            link.messages.len(),
        );

        for (i, m) in link.messages.iter().enumerate() {
            println!(
                "MESSAGE link={} index={} moment={} life={} class={} main_rows={} main_deg={} mask_rows={}",
                l,i,m.moment,m.life,m.leaf_class,
                m.shape.main_rows,
                m.shape.main_deg,
                m.shape.mask_rows,
            );
        }
    }

    let groups = request.groups()?;

    println!("=== RECONSTRUCTED REQUEST GROUPS ===");

    for (i, g) in groups.iter().enumerate() {
        println!(
            "REQ_GROUP index={} k={} h={} main_rows_used={} mask_rows_used={} carrying={} kept={}",
            i,
            g.k,
            g.h,
            g.main_rows_used,
            g.mask_rows_used,
            g.carrying.is_some(),
            g.kept.len(),
        );

        for k in &g.kept {
            println!(
                "KEPT group={} born_link={} born_message={} rows={} kept_again={}",
                i, k.origin.link, k.origin.message, k.shape.main_rows, k.kept_again,
            );
        }
    }

    println!("=== INITIAL RIDERS ===");

    for (i, r) in request.riders.iter().enumerate() {
        println!(
            "RIDER index={} class={} mask_rows={} mask_code={:?}",
            i, r.leaf_class, r.shape.mask_rows, r.shape.mask_code,
        );
    }

    println!("=== FINAL PROXIMITY STAGES ===");

    for (i, s) in request.last.iter().enumerate() {
        println!(
            "IOPP_STAGE index={} code={} mask_code={} k={} h={}",
            i, s.code, s.mask_code, s.k, s.h
        );
    }

    if groups.len() != 6 {
        return Err("reference proof: expected six groups".into());
    }

    if request.request.links.len() != 5 {
        return Err("reference proof: expected five links".into());
    }

    println!(
        "REQ_GEOMETRY_OK groups={} links={}",
        groups.len(),
        request.request.links.len(),
    );

    println!("REQ_SCOPE=BOUND_CONFIGURATION_GEOMETRY_NOT_ALGEBRAIC_VERIFICATION");

    Ok(())
}
