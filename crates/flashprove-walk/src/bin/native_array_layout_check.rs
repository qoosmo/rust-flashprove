use flashprove_walk::{
    native_first_metadata::SegmentTopology,
    native_request_packing::{
        LayoutLines,
        pack_messages,
        native_array_inventory,
        pack_arrays,
    },
};

use flashprove_iop::{
    code::Codes,
    req_layout::ReqLayout,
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

    let text=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let topology=SegmentTopology::from_policy(
        &policy
    )?;

    let layout=LayoutLines::parse(&text)?;

    let packed=pack_messages(
        &topology,&layout,0,0,1,
    )?;

    let declarations=native_array_inventory(
        &policy
    )?;

    let mut total=0;

    for (group,moments) in
        declarations.iter().enumerate()
    {
        for (moment,arrays) in
            moments.iter().enumerate()
        {
            for (index,a) in arrays.iter().enumerate() {
                total+=1;

                println!(
                    "NATIVE_ARRAY group={} moment={} index={} name={} rows={} columns={} extension={} life={}",
                    group,moment,index,a.name,
                    a.rows,a.columns,
                    a.over_extension,a.life,
                );
            }
        }
    }

    let native=pack_arrays(
        &packed,&layout,&declarations,
    )?;

    let bytes=native.to_bytes();

    println!("NATIVE_ARRAY_COUNT={total}");
    println!("NATIVE_LAYOUT_BYTES={}",bytes.len());
    println!("NATIVE_LAYOUT_GENERATED_BEFORE_REFERENCE=PASS");

    // Reference code inventory is still required
    // for the physical validation at this stage.
    let raw=fs::read(&args[2])
        .map_err(|e|e.to_string())?;

    let reference=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let item=|name:&str| {
        reference.items.iter()
            .find(|i|i.name==name)
            .ok_or_else(||format!("missing {name}"))
    };

    let codes=Codes::parse(
        &item("codes")?.value
    ).map_err(|e|e.to_string())?;

    native.validate(
        &packed.shape,&codes,
    ).map_err(|e|e.to_string())?;

    println!("NATIVE_LAYOUT_PHYSICAL_VALIDATION=PASS");

    let expected=ReqLayout::parse(
        &item("layout")?.value
    ).map_err(|e|e.to_string())?;

    let mut arrays=0;
    let mut blocks=0;

    for (group,(a,b)) in native.links.iter()
        .zip(&expected.links)
        .enumerate()
    {
        if a.len()!=b.len() {
            return Err(format!(
                "array count mismatch group={group} native={} expected={}",
                a.len(),b.len(),
            ));
        }

        for (x,y) in a.iter().zip(b) {
            if x.name!=y.name
                || x.message!=y.message
                || x.matrix.size_i!=y.matrix.size_i
                || x.matrix.size_c!=y.matrix.size_c
                || x.matrix.blocks!=y.matrix.blocks
            {
                return Err(format!(
                    "array mismatch group={group} native={} ({},{}) reference={} ({},{})",
                    x.name,x.matrix.size_i,x.matrix.size_c,
                    y.name,y.matrix.size_i,y.matrix.size_c,
                ));
            }

            arrays+=1;
            blocks+=x.matrix.blocks.len();
        }
    }

    if bytes!=item("layout")?.value {
        return Err(
            "native layout serialization mismatch".into()
        );
    }

    println!("NATIVE_ARRAY_DIFFERENTIAL={arrays}/{arrays}");
    println!("NATIVE_BLOCK_DIFFERENTIAL={blocks}/{blocks}");
    println!("NATIVE_LAYOUT_BYTE_EQUALITY=PASS");

    // Negative controls use the native geometry.
    let mut missing=layout.clone();

    missing.blocks.pop();

    match pack_arrays(
        &packed,&missing,&declarations,
    ) {
        Err(_)=>{},
        Ok(x)=>{
            if x.validate(&packed.shape,&codes).is_ok() {
                return Err(
                    "incomplete coverage accepted".into()
                );
            }
        }
    }

    let mut duplicate=layout.clone();

    duplicate.blocks.push(
        duplicate.blocks[0].clone()
    );

    let x=pack_arrays(
        &packed,&duplicate,&declarations,
    )?;

    if x.validate(&packed.shape,&codes).is_ok() {
        return Err("duplicate block accepted".into());
    }

    let mut wrong=declarations.clone();

    wrong[0][0][0].columns+=1;

    let x=pack_arrays(
        &packed,&layout,&wrong,
    )?;

    if x.validate(&packed.shape,&codes).is_ok() {
        return Err(
            "incorrect array dimension accepted".into()
        );
    }

    let mut lifetime=declarations.clone();

    lifetime[0][0][0].life=4;

    if pack_arrays(
        &packed,&layout,&lifetime,
    ).is_ok() {
        return Err(
            "insufficient lifetime accepted".into()
        );
    }

    println!("NATIVE_LAYOUT_NEGATIVE_CONTROLS=4/4");

    fs::write(&args[3],bytes)
        .map_err(|e|e.to_string())?;

    println!("REFERENCE_LAYOUT_USED_IN_GENERATION=NO");
    println!("NATIVE_REQUEST_LAYOUT=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("ARRAY_LAYOUT_REJECT: {e}");
        std::process::exit(1);
    }
}
