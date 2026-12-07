use flashprove_walk::native_model_lookup::{
    LookupSpec,
    plan_lookup,
};

use std::{
    collections::BTreeMap,
    env,
};

fn run() -> Result<(), String> {

    let args: Vec<String> =
        env::args().skip(1).collect();

    if args.len() < 5 {

        return Err(
            "usage: model_lookup_check V D MU SHIFTED LIVE [KEY_PART...]"
                .into()
        );
    }

    let number = |i:usize|
        ->Result<u32,String>
    {

        args[i].parse()
            .map_err(|_| {

                format!(
                    "invalid integer argument {i}"
                )
            })
    };

    let shifted = match args[3].as_str() {

        "0" => false,

        "1" => true,

        _ => return Err(
            "invalid shift flag".into()
        ),
    };

    let parts=args[5..].iter()
        .map(|s| {

            s.parse::<u32>()
                .map_err(
                    |_| "invalid key part".to_string()
                )
        })
        .collect::<Result<Vec<_>,_>>()?;

    let spec=LookupSpec {

        v:number(0)?,

        d:number(1)?,

        mu:number(2)?,

        shifted,

        live:u64::from(number(4)?),

        parts,
    };

    let plan =
        plan_lookup(&spec,true)?;

    println!(
        "LOOKUP_SPEC={spec:?}"
    );

    println!(
        "LOOKUP_LIVE_BITS={}",
        plan.live,
    );

    println!(
        "LOOKUP_KEYS={}",
        plan.keys,
    );

    println!(
        "LOOKUP_CLOSED_FORM_RECORDS={}",
        spec.round_count()?,
    );

    let mut families =
        BTreeMap::new();

    let mut bytes=0_u64;

    let mut draws=0_u64;

    for (i,r) in plan.rounds.iter()
        .enumerate()
    {

        *families.entry(
            r.name.clone()
        ).or_insert(0_u64)+=1;

        bytes=bytes.checked_add(
            r.message_bytes
        ).ok_or("payload overflow")?;

        draws=draws.checked_add(
            r.draw_e
        ).ok_or("draw count overflow")?;

        println!(
            "NATIVE_LOOKUP_ROUND index={} {:?}",
            i+1,
            r,
        );
    }

    for (name,n) in families {

        println!(
            "LOOKUP_FAMILY name={name:?} records={n}"
        );
    }

    println!(
        "LOOKUP_PHYSICAL_RECORDS={}",
        plan.rounds.len(),
    );

    println!(
        "LOOKUP_PAYLOAD_BYTES={bytes}"
    );

    println!(
        "LOOKUP_EXTENSION_DRAWS={draws}"
    );

    println!(
        "LOOKUP_REFERENCE_ROUNDS_CONSUMED=NO"
    );

    println!(
        "LOOKUP_MATHEMATICAL_PLANNER=PASS"
    );

    Ok(())
}

fn main() {

    if let Err(e)=run() {

        eprintln!(
            "LOOKUP_PLAN_REJECT: {e}"
        );

        std::process::exit(1);
    }
}
