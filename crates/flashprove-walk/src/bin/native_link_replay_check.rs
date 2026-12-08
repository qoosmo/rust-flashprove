use flashprove_walk::{
    native_key_verify::verify_key,
    native_link_public::{
        bind,replay_link,
    },
};

use std::{env,fs,time::Instant};

fn run()->Result<(),String> {

    let a:Vec<_>=env::args().skip(1).collect();

    if a.len()!=6 {
        return Err(
            "usage: KEY LEAF POLICY LAYOUT SCALES OUT".into()
        );
    }

    let read=|i:usize| {
        fs::read(&a[i]).map_err(|e|e.to_string())
    };

    let key=read(0)?;
    let leaf=read(1)?;
    let policy=read(2)?;
    let layout=read(3)?;
    let scales=read(4)?;

    let id_hex=
        "79a5a2bc7a469b40df73dedf40abeb740\
         671e8ae8077738bd3743897aeb22183";

    let mut id=[0_u8;32];

    for j in 0..32 {
        id[j]=u8::from_str_radix(
            &id_hex[2*j..2*j+2],16
        ).map_err(|e|e.to_string())?;
    }

    let anchor=verify_key(
        &key,&policy,&layout,&scales,id
    ).map_err(|e|format!("{e:?}"))?;

    println!("LINK_AUTHENTICATED_ANCHOR=PASS");

    let public=bind(
        &anchor,&leaf,&policy,&layout,&scales
    )?;

    fs::write(
        format!("{}/link.statement",&a[5]),
        public.statement(),
    ).map_err(|e|e.to_string())?;

    println!(
        "LINK_PROOF_OFFSET={}",
        public.proof_offset()
    );

    let t=Instant::now();

    let chain=replay_link(
        &anchor,&leaf,&policy,&layout,&scales
    )?;

    println!(
        "LINK_REPLAY_MS={}",
        t.elapsed().as_millis()
    );

    println!(
        "LINK_EXECUTED_ROUNDS={}",
        chain.rounds.len()
    );

    println!(
        "LINK_RECEIVED_ROOTS={}",
        chain.roots.len()
    );

    println!(
        "LINK_VERIFIED_OPENINGS={}",
        chain.openings.len()
    );

    for (i,o) in chain.openings
        .iter().enumerate()
    {
        println!(
            "LINK_OPENING index={i} round={} tree={} stored={} offset={} bytes={} width={} draws={}",
            o.after_round,
            o.tree,
            o.stored,
            o.offset,
            o.bytes,
            o.width,
            o.draw_list.len(),
        );
    }

    println!(
        "LINK_PROOF_BYTES_CONSUMED={}/{}",
        chain.end,leaf.len()
    );

    println!("LINK_MERKLE_AUTHENTICATION=PASS");
    println!("LINK_TRANSCRIPT_REPLAY=PASS");

    let targets=
        flashprove_walk::native_link_public
            ::foldeq_targets(
                &anchor,&leaf,&policy,&layout,&scales
            )?;

    let bytes:Vec<u8>=targets.iter()
        .flat_map(|x|x.to_le_bytes())
        .collect();

    if bytes.len()!=104*24 {
        return Err(
            "LINK: incorrect target export length".into()
        );
    }

    fs::write(
        format!("{}/foldeq-targets.bin",&a[5]),
        &bytes,
    ).map_err(|e|e.to_string())?;

    println!("LINK_FOLDEQ_TARGET_BYTES={}",bytes.len());

    let live=
        flashprove_walk::native_link_public
            ::admit_joint_bat(
                &anchor,&leaf,&policy,&layout,&scales
            )?;

    fs::write(
        format!("{}/link-bat-target.bin",&a[5]),
        live.row.target.to_le_bytes(),
    ).map_err(|e|e.to_string())?;

    println!("LINK_BAT_TARGET_EXPORTED=PASS");


    drop(live);
    use flashprove_walk::native_link_public::verify_leaf;
    let checked=verify_leaf(&anchor,&leaf,&policy,&layout,&scales)?;
    if checked.anchor_identity()!=anchor.identity() || checked.anchor_root()!=anchor.root() || checked.configuration()!=anchor.configuration() || checked.root().as_slice()!=&leaf[8..40] {
        return Err("LINK: authenticated leaf identity mismatch".into());
    }
    fs::write(format!("{}/authenticated-leaf.item",&a[5]),checked.table_item()).map_err(|e|e.to_string())?;
    println!("LINK_AUTHENTICATED_LEAF_API=PASS");
    let mut negatives=Vec::new();
    for (name,offset) in [("root",8usize),("record",40),("anchor_opening",6304),("leaf_opening",139736),("base_opening",512688)] {
        let mut bad=leaf.clone();bad[offset]^=1;negatives.push((name,bad));
    }
    negatives.push(("truncated",leaf[..leaf.len()-1].to_vec()));
    let mut trailing=leaf.clone();trailing.push(0);negatives.push(("trailing",trailing));
    for (name,bad) in negatives {
        let err=verify_leaf(&anchor,&bad,&policy,&layout,&scales).err().ok_or_else(||format!("LINK: accepted corrupted {name}"))?;
        if err.contains("internal verifier panic"){return Err(format!("LINK: panic on {name}"));}
        println!("LINK_LEAF_NEGATIVE name={name} rejected=PASS");
    }
    let mut wrong=scales.clone();if wrong.is_empty(){return Err("empty scales".into());}wrong[0]^=1;
    let err=verify_leaf(&anchor,&leaf,&policy,&layout,&wrong).err().ok_or("LINK: accepted wrong configuration")?;
    if err.contains("internal verifier panic"){return Err("LINK: panic on wrong configuration".into());}
    println!("LINK_LEAF_NEGATIVE name=configuration rejected=PASS");
    println!("LINK_LEAF_API_NEGATIVES=8/8");


    println!("LINK_JOINT_BAT_EXECUTION=PASS");



    println!(
        "LINK_FIRST_COLUMN_TARGET={:?}",
        targets[2]
    );

    println!(
        "LINK_FURTHER_COLUMN_TARGET={:?}",
        targets[53]
    );



    // Negative controls, without repeating KEY.

    let reject=|name:&str,p:&[u8]| {
        match replay_link(
            &anchor,p,&policy,&layout,&scales
        ) {
            Ok(_)=>Err(format!(
                "LINK: accepted invalid replay {name}"
            )),

            Err(e)=>{
                println!(
                    "LINK_NEGATIVE name={name} error={e}"
                );
                Ok(())
            }
        }
    };

    let mut bad=leaf.clone();

    bad[8]^=1;
    reject("leaf_root",&bad)?;

    bad=leaf.clone();
    bad[chain.openings[0].offset]^=1;
    reject("anchor_opening",&bad)?;

    bad=leaf.clone();
    bad[chain.openings[1].offset]^=1;
    reject("leaf_opening",&bad)?;

    reject(
        "truncated",
        &leaf[..leaf.len()-1]
    )?;

    bad=leaf.clone();
    bad.push(0);
    reject("trailing",&bad)?;

    println!("LINK_REPLAY_NEGATIVES=5/5");

    // No TestedTable or authenticated leaf
    // is constructed by this checkpoint.

    println!("LINK_CRYPTOGRAPHIC_ACCEPTANCE=PENDING");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("LINK_REPLAY_REJECT: {e}");
        std::process::exit(1);
    }
}
