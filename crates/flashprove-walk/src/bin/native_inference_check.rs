use flashprove_walk::{
    OpeningSchedule,
    native_key_verify::verify_key,
    native_link_public::verify_leaf,
    native_first_parameters::generate,
    request_audit::{
        NativeFirstAuthenticatedInputs,
        audit_native_first_authenticated,
    },
};

use std::{env, fs};

fn run() -> Result<(), String> {
    let a: Vec<_> = env::args().skip(1).collect();

    if a.len() != 11 {
        return Err(
            "usage: KEY LEAF PROOF REQUEST REPLY \
             POLICY LAYOUT SCALES QUERY_DIR SCHEDULE ID"
                .into()
        );
    }

    let read = |i: usize| {
        fs::read(&a[i]).map_err(|e| e.to_string())
    };

    let key = read(0)?;
    let leaf_proof = read(1)?;
    let proof = read(2)?;
    let request = read(3)?;
    let reply = read(4)?;
    let policy = read(5)?;
    let layout = read(6)?;
    let scales = read(7)?;

    let q = |name: &str| {
        fs::read(format!("{}/{}", a[8], name))
            .map_err(|e| e.to_string())
    };

    let first_reference = q("first-parameters.bin")?;
    let first_statement = q("first-statement.bin")?;
    let shared = q("shared-parameters.bin")?;
    let second = q("second-parameters.bin")?;

    let schedule_text = String::from_utf8(read(9)?)
        .map_err(|e| e.to_string())?;

    let schedule = OpeningSchedule::parse(&schedule_text)
        .map_err(|e| e.to_string())?;

    let id_hex = a[10].as_bytes();

    if id_hex.len() != 64 {
        return Err("invalid model identity length".into());
    }

    let mut identity = [0u8; 32];

    for i in 0..32 {
        let hex = std::str::from_utf8(
            &id_hex[2*i..2*i+2]
        ).map_err(|e| e.to_string())?;

        identity[i] = u8::from_str_radix(hex, 16)
            .map_err(|e| e.to_string())?;
    }

    let anchor = verify_key(
        &key, &policy, &layout, &scales, identity
    ).map_err(|e| format!("{e:?}"))?;

    println!("E2E_KEY=PASS");

    let leaf = verify_leaf(
        &anchor, &leaf_proof,
        &policy, &layout, &scales
    )?;

    println!("E2E_LINK=PASS");

    let token = u32::from_le_bytes(
        reply.as_slice().try_into()
            .map_err(|_| "invalid reply length")?
    );

    println!("E2E_REPLY_TOKEN={token}");

    let native = generate(
        &policy, &layout, &scales, token
    )?;

    println!(
        "E2E_NATIVE_FIRST_BYTES={}",
        native.bytes.len()
    );

    println!(
        "E2E_REFERENCE_FIRST_BYTES={}",
        first_reference.len()
    );

    if native.bytes != first_reference {
        let first = native.bytes.iter()
            .zip(&first_reference)
            .position(|(x,y)| x != y);

        return Err(format!(
            "first parameter mismatch: offset={first:?}, \
             native={}, reference={}",
            native.bytes.len(),
            first_reference.len()
        ));
    }

    println!("E2E_FIRST_PARAMETER_BYTE_EXACT=PASS");

    let completed = audit_native_first_authenticated(
        NativeFirstAuthenticatedInputs {
            leaf: &leaf,
            proof: &proof,
            request: &request,
            reply: &reply,
            policy: &policy,
            layout: &layout,
            scales: &scales,
            first_statement: &first_statement,
            shared_parameters: &shared,
            second_parameters: &second,
            schedule,
        }
    )?;

    println!("E2E_AUDIT_RESULT={completed:?}");
    println!("E2E_AUTHENTICATED_INFERENCE=PASS");

    println!("PRODUCTION_ACCEPTANCE=NOT_ESTABLISHED");

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("E2E_REJECT: {e}");
        std::process::exit(1);
    }
}
