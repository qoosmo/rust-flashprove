use flashprove_iop::{
    code::Codes,
    shapes::{LinShape,IoppStage},
};

use flashprove_walk::{
    native_wf_model,
    native_model_identity::configuration,
};

use std::{env,fs,path::Path};

fn put(out:&mut Vec<u8>,v:u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn read(path:&Path)->Result<Vec<u8>,String> {
    fs::read(path).map_err(|e|e.to_string())
}

fn write(
    dir:&Path,name:&str,bytes:&[u8]
)->Result<(),String> {
    fs::write(dir.join(name),bytes)
        .map_err(|e|e.to_string())
}

fn word(raw:&[u8],at:usize)->Result<u64,String> {
    let slice=raw.get(at..at+8)
        .ok_or("truncated public word")?;

    Ok(u64::from_le_bytes(
        slice.try_into()
            .map_err(|_|"invalid public word")?
    ))
}

fn stage(raw:&[u8],i:usize)->Result<IoppStage,String> {
    let at=8+32*i;

    let n=|offset|
        ->Result<u32,String>
    {
        u32::try_from(word(raw,at+offset)?)
            .map_err(|_|"stage word overflow".into())
    };

    Ok(IoppStage {
        code:n(0)?,
        mask_code:n(8)?,
        k:n(16)?,
        h:n(24)?,
    })
}

fn oracle(
    out:&mut Vec<u8>,
    code:Option<u32>,
    rows:u64,
    degree:u64,
    mask_rows:u64,
    mask_code:Option<u32>,
    answers:u64,
) {
    const NONE_ID:u64=4294967295;

    put(out,if rows>0 {
        code.map(u64::from).unwrap_or(NONE_ID)
    } else {
        NONE_ID
    });

    put(out,if mask_rows>0 {
        mask_code.map(u64::from).unwrap_or(NONE_ID)
    } else {
        NONE_ID
    });

    put(out,rows);
    put(out,if rows>0 {degree} else {1});
    put(out,mask_rows);
    put(out,answers);
}

fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();

    if args.len()!=6 {
        return Err(
            "usage: POLICY LAYOUT SCALES LIN_DIR WF_DIR OUTPUT"
                .into()
        );
    }

    let policy=read(Path::new(&args[0]))?;
    let layout=read(Path::new(&args[1]))?;
    let scales=read(Path::new(&args[2]))?;

    let lin_dir=Path::new(&args[3]);
    let wf_dir=Path::new(&args[4]);
    let output=Path::new(&args[5]);

    let config=configuration(
        &policy,&layout,&scales
    )?;

    let model=native_wf_model::derive(&policy)?;

    let code_bytes=read(
        &wf_dir.join("key-codes.bin")
    )?;

    let codes=Codes::parse(&code_bytes)
        .map_err(|e|e.to_string())?;

    if codes.to_bytes()!=code_bytes {
        return Err("noncanonical KEY codes".into());
    }

    let lin_bytes=read(
        &lin_dir.join("once-lin-shape.bin")
    )?;

    let lin=LinShape::parse(&lin_bytes)
        .map_err(|e|e.to_string())?;

    if lin.to_bytes()!=lin_bytes {
        return Err("noncanonical ONCE LIN".into());
    }

    if let Some(f)=lin.fault_with(&codes) {
        return Err(format!("KEY LIN fault: {f}"));
    }

    if lin.matrix_rows!=model.rows {
        return Err("KEY matrix geometry mismatch".into());
    }

    let samples=u64::from(lin.fold.index.answers);

    let stages_raw=read(
        &wf_dir.join("wf-stages.bin")
    )?;

    let count=word(&stages_raw,0)?;

    if count!=4 ||stages_raw.len()!=136 {
        return Err("invalid WF stage inventory".into());
    }

    let first=stage(&stages_raw,0)?;

    for i in 0..count as usize {
        let s=stage(&stages_raw,i)?;

        flashprove_walk::native_shape_plan
            ::StageGeometry::from_stage(
                &codes,s
            )?;
    }

    let main=codes.base.get(first.code as usize)
        .ok_or("missing WF main code")?;

    let mask=codes.mask.get(first.mask_code as usize)
        .ok_or("missing WF mask code")?;

    if model.main_rows>1_u64<<first.k
        ||model.own_mask_rows>1_u64<<first.h
    {
        return Err("WF group capacity mismatch".into());
    }

    let capacity=|rows:u64,ell:u64|
        ->Result<u64,String>
    {
        if rows==0 ||ell<samples {
            return Err("invalid mask capacity".into());
        }

        rows.checked_mul(ell-samples)
            .and_then(|x|x.checked_add(rows-1))
            .ok_or("capacity overflow".into())
    };

    let index_code=codes.mask
        .get(lin.own_mask_code as usize)
        .ok_or("missing index-mask code")?;

    if capacity(
        model.index_mask_rows,index_code.ell
    )?<model.index_masks
    {
        return Err("insufficient index-mask space".into());
    }

    if capacity(
        model.own_mask_rows,mask.ell
    )?<model.own_masks
    {
        return Err("insufficient WF mask space".into());
    }

    for b in &model.blocks {
        if b.row>=model.main_rows
            ||b.first_place+(1_u64<<b.bits)>main.ell
        {
            return Err("WF multiplicity block overflow".into());
        }
    }

    // KeyFixed::index_masks (OracleNotice).
    let mut index_masks=Vec::new();

    oracle(
        &mut index_masks,
        None,0,1,
        model.index_mask_rows,
        Some(lin.own_mask_code),
        samples,
    );

    put(&mut index_masks,0);

    // WfPublic::lookups.
    let mut ranges=Vec::new();

    put(&mut ranges,model.lookups.len() as u64);

    for l in &model.lookups {
        put(&mut ranges,u64::from(l.d));
        put(&mut ranges,u64::from(l.planes.mu));
        put(&mut ranges,u64::from(l.planes.live));

        put(&mut ranges,l.weights.len() as u64);

        for &weight in &l.weights {
            put(&mut ranges,weight);
        }

        put(&mut ranges,l.offset);
        put(&mut ranges,0); // padding_key

        put(&mut ranges,l.parts.len() as u64);

        for p in &l.parts {
            put(&mut ranges,u64::from(p.log_places));
            put(&mut ranges,p.runs.len() as u64);

            for r in &p.runs {
                for v in [
                    r.first_place,
                    r.first_row,
                    r.places,
                    r.stride,
                ] {
                    put(&mut ranges,v);
                }
            }
        }

        put(&mut ranges,l.first_bound.len() as u64);

        for &v in &l.first_bound {
            put(&mut ranges,u64::from(v));
        }
    }

    // WfPublic::message.
    oracle(
        &mut ranges,
        Some(first.code),
        model.main_rows,1,
        model.own_mask_rows,
        Some(first.mask_code),
        samples,
    );

    put(&mut ranges,0); // notice leaf class
    put(&mut ranges,1); // message_id

    ranges.extend_from_slice(&stages_raw);

    put(&mut ranges,1); // masks_ride

    // One-leaf LIN binding.
    let mut binding=Vec::new();

    put(&mut binding,0);
    put(&mut binding,lin.fold.index.salt_bytes as u64);

    let mut fixed=Vec::new();

    fixed.extend_from_slice(&config);
    fixed.extend_from_slice(&code_bytes);
    fixed.extend_from_slice(&lin_bytes);
    fixed.extend_from_slice(&index_masks);
    fixed.extend_from_slice(&ranges);
    fixed.extend_from_slice(&binding);

    for (name,bytes) in [
        ("configuration.bin",config.as_slice()),
        ("codes.bin",code_bytes.as_slice()),
        ("lin.bin",lin_bytes.as_slice()),
        ("index-masks.bin",index_masks.as_slice()),
        ("ranges.bin",ranges.as_slice()),
        ("binding.bin",binding.as_slice()),
        ("key-fixed.bin",fixed.as_slice()),
    ] {
        write(output,name,bytes)?;

        println!(
            "KEY_COMPONENT name={name} bytes={}",
            bytes.len()
        );
    }

    println!("KEY_FIXED_BYTES={}",fixed.len());
    println!("KEY_INDEX_MASK_CAPACITY=PASS");
    println!("KEY_WF_MASK_CAPACITY=PASS");
    println!("KEY_WF_MULTIPLICITY_CAPACITY=PASS");
    println!("KEY_LIN_STRUCTURAL_VALIDATION=PASS");
    println!("KEY_NATIVE_FIXED_SERIALIZATION=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("KEY_FIXED_REJECT: {e}");
        std::process::exit(1);
    }
}
