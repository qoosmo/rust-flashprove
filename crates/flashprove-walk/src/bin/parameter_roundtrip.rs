//! Parameter serialization differential driver.
//! Not an independent protocol planner.

use flashprove_transcript::first_query::{
    parse_parameters,
    parameters_digest,
};

use flashprove_walk::native_parameters::{
    encode_parameters,
};

use std::{env, fs};

fn hex(bytes: &[u8]) -> String {

    bytes.iter()
        .map(|x| format!("{x:02x}"))
        .collect()

}

fn run() -> Result<(), String> {

    let args: Vec<String> =
        env::args().skip(1).collect();

    if args.len() != 2 {
        return Err(
            "usage: parameter_roundtrip INPUT OUTPUT".into()
        );
    }

    let raw = fs::read(&args[0])
        .map_err(|e| e.to_string())?;

    let p = parse_parameters(&raw)
        .map_err(|e| e.to_string())?;

    let native = encode_parameters(&p)?;

    if native != raw {

        let first = native.iter()
            .zip(&raw)
            .position(|(a,b)| a != b);

        return Err(format!(
            "parameter serialization mismatch: first={first:?} native={} reference={}",
            native.len(),
            raw.len(),
        ));

    }

    let digest_ref =
        parameters_digest(&raw)
            .map_err(|e| e.to_string())?;

    let digest_native =
        parameters_digest(&native)
            .map_err(|e| e.to_string())?;

    if digest_ref != digest_native {
        return Err(
            "parameter digest mismatch".into()
        );
    }

    fs::write(&args[1], &native)
        .map_err(|e| e.to_string())?;

    println!(
        "PARAMETER_BYTES={}",
        raw.len(),
    );

    println!(
        "PARAMETER_HEADER field={} hash={} salt={} nonce={} position={} samples={} saved={}",
        p.field,
        p.hash,
        p.salt_bytes,
        p.nonce_bytes,
        p.position_bytes,
        p.samples,
        p.saved,
    );

    println!(
        "PARAMETER_ROUND_RECORDS={}",
        p.rounds.len(),
    );

    let mut expanded = 0_u64;

    for (i,r) in p.rounds.iter().enumerate() {

        expanded = expanded
            .checked_add(r.count)
            .ok_or("round count overflow")?;

        println!(
            "PLAN_ROW index={} end={} name={:?} count={} work={} bytes={} roots={} answers={} draw_e={} nonzero={} positions={} log_n={} trits={} rows={}",
            i,
            expanded,
            r.name,
            r.count,
            r.work,
            r.message_bytes,
            r.roots,
            r.answers,
            r.draw_e,
            r.nonzero,
            r.positions,
            r.log_n,
            r.trits,
            r.rows,
        );

    }

    for (i,item) in p.items.iter().enumerate() {

        println!(
            "PLAN_ITEM index={} name={:?} bytes={}",
            i,
            item.name,
            item.value.len(),
        );

    }

    println!(
        "PARAMETER_EXPANDED_ROUNDS={expanded}"
    );

    println!(
        "PARAMETER_DIGEST={}",
        hex(&digest_native),
    );

    println!(
        "NATIVE_PARAMETER_BYTE_EQUALITY=PASS"
    );

    println!(
        "NATIVE_PARAMETER_DIGEST_EQUALITY=PASS"
    );

    Ok(())

}

fn main() {

    if let Err(e) = run() {

        eprintln!(
            "PARAMETER_ROUNDTRIP_REJECT: {e}"
        );

        std::process::exit(1);

    }

}
