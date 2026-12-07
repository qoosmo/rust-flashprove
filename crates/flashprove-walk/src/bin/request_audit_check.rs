//! Direct execution of the typed native request audit.

use flashprove_walk::{
    FirstQueryBytes,
    OpeningSchedule,
};

use flashprove_walk::request_audit::{
    audit_request,
    RequestAuditInputs,
    NativeLinkedRequestAuditInputs,
    audit_native_linked_request,
};

use std::{env,fs};

fn run() -> Result<(),String> {

    let args: Vec<String> =
        env::args().skip(1).collect();

    if args.len()!=8 {
        return Err(
            "usage: request_audit_check PROOF REQUEST REPLY POLICY LAYOUT SCALES QUERY_DIR SCHEDULE".into()
        );
    }

    let read = |path: &str, limit: u64|
        -> Result<Vec<u8>,String>
    {
        let m=fs::metadata(path)
            .map_err(|e|e.to_string())?;

        if !m.is_file() || m.len()>limit {
            return Err(
                format!("invalid input file: {path}")
            );
        }

        fs::read(path).map_err(|e|e.to_string())
    };

    let proof=read(&args[0],512<<20)?;
    let request=read(&args[1],16<<20)?;
    let reply=read(&args[2],4)?;
    let policy=read(&args[3],16<<20)?;
    let layout=read(&args[4],16<<20)?;
    let scales=read(&args[5],64<<20)?;

    let q=|name: &str|
        read(
            &format!("{}/{}",args[6],name),
            16<<20,
        );

    let fp=q("first-parameters.bin")?;
    let fs_=q("first-statement.bin")?;
    let sp=q("shared-parameters.bin")?;
    let shared_path = format!(
        "{}/shared-statement.bin",args[6]
    );

    let second_path = format!(
        "{}/second-statement.bin",args[6]
    );

    let shared_exists =
        std::path::Path::new(&shared_path)
            .try_exists()
            .map_err(|e| e.to_string())?;

    let second_exists =
        std::path::Path::new(&second_path)
            .try_exists()
            .map_err(|e| e.to_string())?;

    if shared_exists != second_exists {
        return Err(
            "provide both differential statements or neither".into()
        );
    }

    let ss = if shared_exists {
        q("shared-statement.bin")?
    } else {
        Vec::new()
    };
    let tp=q("second-parameters.bin")?;
    let ts = if second_exists {
        q("second-statement.bin")?
    } else {
        Vec::new()
    };

    if shared_exists && (ss.is_empty() || ts.is_empty()) {
        return Err(
            "empty differential statement".into()
        );
    }

    let schedule_text=String::from_utf8(
        read(&args[7],1<<20)?
    ).map_err(|e|e.to_string())?;

    let schedule=OpeningSchedule::parse(
        &schedule_text
    ).map_err(|e|e.to_string())?;

    let completed = if !shared_exists {

        let result = audit_native_linked_request(
            NativeLinkedRequestAuditInputs {
                proof: &proof,
                request: &request,
                reply: &reply,
                policy: &policy,
                layout: &layout,
                scales: &scales,
                first: FirstQueryBytes {
                    parameters: &fp,
                    statement: &fs_,
                },
                shared_parameters: &sp,
                second_parameters: &tp,
                schedule,
            }
        )?;

        println!(
            "NATIVE_LINKED_API_COMPLETED=PASS"
        );

        result

    } else {

        audit_request(
        RequestAuditInputs {
            proof: &proof,
            request: &request,
            reply: &reply,
            policy: &policy,
            layout: &layout,
            scales: &scales,
            first: FirstQueryBytes {
                parameters: &fp,
                statement: &fs_,
            },
            shared: FirstQueryBytes {
                parameters: &sp,
                statement: &ss,
            },
            second: FirstQueryBytes {
                parameters: &tp,
                statement: &ts,
            },
            schedule,
        }
    )?
    };

    println!(
        "TYPED_REQUEST_AUDIT_RESULT={completed:?}"
    );

    println!(
        "TYPED_REQUEST_AUDIT_COMPLETED=PASS"
    );

    println!(
        "PRODUCTION_ACCEPTANCE=NOT_ESTABLISHED"
    );

    Ok(())
}

fn main() {

    if let Err(e)=run() {

        eprintln!(
            "TYPED_REQUEST_AUDIT_REJECT: {e}"
        );

        std::process::exit(1);
    }
}
