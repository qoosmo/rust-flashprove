use flashprove_walk::{
    OpeningSchedule,
    native_key_verify::verify_key,
    native_link_public::verify_leaf,
    native_first_parameters::generate_all,
    request_audit::{
        NativeStatementAuditInputs,
        audit_native_statement,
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

    // Fixture: authenticated leaf/0.bin.
    // Never derive the authorized copy from the proof alone.
    let native_statement =
        flashprove_walk::native_statement::derive_first(
            &leaf, 0, &proof,
            &policy, &scales, &request
        )?;

    if native_statement != first_statement {
        let native_items =
            flashprove_walk::parse_items(&native_statement)
                .map_err(|e| e.to_string())?;

        let reference_items =
            flashprove_walk::parse_items(&first_statement)
                .map_err(|e| e.to_string())?;

        for (n,r) in native_items.iter()
            .zip(reference_items.iter())
        {
            println!(
                "STATEMENT_ITEM name={} native={} reference={} equal={}",
                n.name, n.value.len(), r.value.len(),
                n.value == r.value
            );

            if n.value != r.value {
                for (i,(x,y)) in n.value.chunks(4)
                    .zip(r.value.chunks(4)).enumerate()
                {
                    if x != y {
                        println!(
                            "STATEMENT_MISMATCH item={} word={} native={:02x?} reference={:02x?}",
                            n.name, i, x, y
                        );
                    }
                }
            }
        }

        return Err("native first statement mismatch".into());
    }

    println!("E2E_FIRST_STATEMENT_BYTE_EXACT=PASS");


    let token = u32::from_le_bytes(
        reply.as_slice().try_into()
            .map_err(|_| "invalid reply length")?
    );

    println!("E2E_REPLY_TOKEN={token}");

    let native = generate_all(
        &policy, &layout, &scales, token
    )?;

    println!(
        "E2E_NATIVE_FIRST_BYTES={}",
        native.first.len()
    );

    println!(
        "E2E_REFERENCE_FIRST_BYTES={}",
        first_reference.len()
    );

    if native.first != first_reference {
        let first = native.first.iter()
            .zip(&first_reference)
            .position(|(x,y)| x != y);

        return Err(format!(
            "first parameter mismatch: offset={first:?}, \
             native={}, reference={}",
            native.first.len(),
            first_reference.len()
        ));
    }

    println!("E2E_FIRST_PARAMETER_BYTE_EXACT=PASS");

    for (name, generated, reference) in [
        ("SHARED", &native.shared, &shared),
        ("SECOND", &native.second, &second),
    ] {
        println!(
            "E2E_{name}_NATIVE_BYTES={}",
            generated.len()
        );

        println!(
            "E2E_{name}_REFERENCE_BYTES={}",
            reference.len()
        );

        if generated != reference {
            let offset = generated.iter()
                .zip(reference.iter())
                .position(|(x,y)| x != y);

            return Err(format!(
                "{name} parameter mismatch: offset={offset:?}, native={}, reference={}",
                generated.len(),
                reference.len()
            ));
        }

        println!(
            "E2E_{name}_PARAMETER_BYTE_EXACT=PASS"
        );
    }

    println!("E2E_ALL_PARAMETERS_BYTE_EXACT=PASS");

    let native_shared_schedule =
        flashprove_walk::native_request_schedule
            ::derive_shared(&native)?;

    let mut reference_shared_schedule =
        OpeningSchedule::default();

    for (&key, entries) in &schedule.by_round {
        if key.0 == 0x46524d03 {
            reference_shared_schedule.by_round
                .insert(key, entries.clone());
        }
    }

    println!(
        "SHARED_SCHEDULE_NATIVE_OPENINGS={}",
        native_shared_schedule.len()
    );

    println!(
        "SHARED_SCHEDULE_REFERENCE_OPENINGS={}",
        reference_shared_schedule.len()
    );

    if native_shared_schedule != reference_shared_schedule {
        for (key, expected) in
            &reference_shared_schedule.by_round
        {
            let actual =
                native_shared_schedule.by_round.get(key);

            if actual != Some(expected) {
                println!(
                    "SHARED_SCHEDULE_MISMATCH key={key:?}"
                );
                println!(
                    "SHARED_SCHEDULE_EXPECTED={expected:?}"
                );
                println!(
                    "SHARED_SCHEDULE_ACTUAL={actual:?}"
                );
            }
        }

        return Err(
            "shared schedule differential mismatch".into()
        );
    }

    println!("E2E_SHARED_SCHEDULE_EXACT=PASS");

    // Use native shared openings in the actual audit.
    let mut schedule = schedule;

    schedule.by_round.retain(
        |&(chain, _), _| chain != 0x46524d03
    );

    schedule.by_round.extend(
        native_shared_schedule.by_round
    );



    let completed = audit_native_statement(
        NativeStatementAuditInputs {
            leaf: &leaf,
            proof: &proof,
            request: &request,
            reply: &reply,
            policy: &policy,
            layout: &layout,
            scales: &scales,
            authorized_copy: 0,
            schedule,
        }
    )?;

    println!("E2E_AUDIT_RESULT={completed:?}");
    println!("E2E_AUTHENTICATED_INFERENCE=PASS");

    println!("E2E_NATIVE_STATEMENT_API=PASS");

    // Parse a fresh schedule for each independent
    // invocation of the complete verifier.
    let run_negative = |
        name: &str,
        copy: u32,
        p: &[u8],
        req: &[u8],
        rep: &[u8],
        sc: &[u8],
    | -> Result<(), String> {

        let schedule =
            OpeningSchedule::parse(&schedule_text)
                .map_err(|e| e.to_string())?;

        let result = std::panic::catch_unwind(
            std::panic::AssertUnwindSafe(|| {
                audit_native_statement(
                    NativeStatementAuditInputs {
                        leaf: &leaf,
                        authorized_copy: copy,
                        proof: p,
                        request: req,
                        reply: rep,
                        policy: &policy,
                        layout: &layout,
                        scales: sc,
                        schedule,
                    }
                )
            })
        );

        match result {
            Ok(Err(e)) => {
                if e.contains("internal verifier panic") {
                    return Err(format!(
                        "negative {name}: internal panic: {e}"
                    ));
                }

                println!(
                    "NATIVE_STATEMENT_NEGATIVE name={name} rejected=PASS reason={e}"
                );

                Ok(())
            }

            Ok(Ok(_)) => Err(format!(
                "negative {name}: invalid input accepted"
            )),

            Err(_) => Err(format!(
                "negative {name}: verifier panicked"
            )),
        }
    };

    run_negative(
        "wrong_copy",
        1, &proof, &request, &reply, &scales
    )?;

    let mut wrong_copy_proof = proof.clone();

    wrong_copy_proof[8..12]
        .copy_from_slice(&1u32.to_le_bytes());

    run_negative(
        "modified_proof_copy",
        0, &wrong_copy_proof,
        &request, &reply, &scales
    )?;

    let mut wrong_request = request.clone();

    if wrong_request.is_empty() {
        return Err("empty reference request".into());
    }

    wrong_request[0] ^= 1;

    run_negative(
        "modified_request",
        0, &proof, &wrong_request,
        &reply, &scales
    )?;

    let mut wrong_reply = reply.clone();
    wrong_reply[0] ^= 1;

    run_negative(
        "modified_reply",
        0, &proof, &request,
        &wrong_reply, &scales
    )?;

    let mut wrong_scales = scales.clone();

    if wrong_scales.is_empty() {
        return Err("empty reference scales".into());
    }

    wrong_scales[0] ^= 1;

    run_negative(
        "modified_configuration",
        0, &proof, &request,
        &reply, &wrong_scales
    )?;

    run_negative(
        "truncated_proof",
        0, &proof[..proof.len()-1],
        &request, &reply, &scales
    )?;

    run_negative(
        "invalid_reply_length",
        0, &proof, &request,
        &reply[..3], &scales
    )?;

    let mut trailing_proof = proof.clone();
    trailing_proof.push(0);

    run_negative(
        "trailing_proof",
        0, &trailing_proof,
        &request, &reply, &scales
    )?;

    println!("NATIVE_STATEMENT_NEGATIVES=8/8");


    println!("PRODUCTION_ACCEPTANCE=NOT_ESTABLISHED");

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("E2E_REJECT: {e}");
        std::process::exit(1);
    }
}
