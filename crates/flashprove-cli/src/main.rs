//! Research CLI: inspection and explicitly authorized verification.
use flashprove_format::{check_policy_version, parse_next_token, parse_proof, Request};
use std::{env, fs, path::Path};

const MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
fn load(path: &str) -> Result<Vec<u8>, String> {
    let metadata = fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if !metadata.is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    if metadata.len() > MAX_INPUT_BYTES {
        return Err(format!("{path}: input exceeds 256 MiB limit"));
    }
    fs::read(Path::new(path)).map_err(|e| format!("{path}: {e}"))
}
fn hex_digest(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected 64 hexadecimal digits".into());
    }
    let mut out = [0u8; 32];
    for (i, x) in out.iter_mut().enumerate() {
        *x = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn usage() -> &'static str {
    "Usage:\n  flashprove inspect-proof PROOF_FILE\n  flashprove inspect-request REQUEST_FILE TOKEN_FILE\n  flashprove inspect-bundle POLICY_FILE REQUEST_FILE TOKEN_FILE PROOF_FILE\n  flashprove verify KEY LINK PROOF REQUEST REPLY POLICY LAYOUT SCALES MODEL_ID CONFIG_DIGEST LEAF_ROOT COPY\n  flashprove verify-clipped KEY LINK PROOF REQUEST REPLY POLICY LAYOUT SCALES MODEL_ID CONFIG_DIGEST LEAF_ROOT COPY clipped-gap,C,theta,cap,s,sh\n  flashprove verify REQUEST_FILE TOKEN_FILE PROOF_FILE (legacy: no acceptance)\n\nInspection is NOT cryptographic verification.\n"
}
fn execute(args: &[String]) -> Result<(), String> {
    match args {
        [cmd, proof] if cmd == "inspect-proof" => {
            let proof = load(proof)?;
            let envelope = parse_proof(&proof).map_err(|e| e.to_string())?;
            println!(
                "H821 PROOF HEADER: leaf_index={} opaque_body_bytes={}",
                envelope.header.leaf_index,
                envelope.unverified_body.len()
            );
            println!("NOT VERIFIED: plan-dependent proof body has not been parsed");
            Ok(())
        }
        [cmd, request, token] if cmd == "inspect-request" => print_request(request, token),
        [cmd, policy, request, token, proof] if cmd == "inspect-bundle" => {
            check_policy_version(&load(policy)?).map_err(|e| e.to_string())?;
            let p = load(proof)?;
            let env = parse_proof(&p).map_err(|e| e.to_string())?;
            println!("CONFIG: version H821");
            println!(
                "PROOF: leaf_index={} opaque_body_bytes={}",
                env.header.leaf_index,
                env.unverified_body.len()
            );
            print_request(request, token)?;
            println!("NOT VERIFIED: no transcript, commitment, key, or proof checks performed");
            Ok(())
        }
        [cmd, rest @ ..] if cmd == "verify" && rest.len() == 12 => verify_files(rest, None),
        [cmd, rest @ ..] if cmd == "verify-clipped" && rest.len() == 13 => {
            verify_files(&rest[..12], Some(&rest[12]))
        }
        [cmd, request, token, proof] if cmd == "verify" => {
            let out = flashprove_verifier::verify(&load(proof)?, &load(request)?, &load(token)?);
            Err(format!(
                "NOT CHECKED: {msg}",
                msg = match out {
                    Ok(()) => "unexpected success (bug)".to_string(),
                    Err(err) => err.to_string(),
                }
            ))
        }
        _ => Err(usage().to_string()),
    }
}
fn print_request(request: &str, token: &str) -> Result<(), String> {
    let r = Request::parse(&load(request)?, 1_000_000).map_err(|e| e.to_string())?;
    r.validate_window().map_err(|e| e.to_string())?;
    let y = parse_next_token(&load(token)?).map_err(|e| e.to_string())?;
    r.validate_next_token(y).map_err(|e| e.to_string())?;
    println!(
        "REQUEST: T={} r={} e={} next_token={y}",
        r.tokens.len(),
        r.r,
        r.e
    );
    println!("STRUCTURAL CHECKS ONLY: NOT VERIFIED");
    Ok(())
}
fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Err(e) = execute(&args) {
        if args
            .first()
            .is_some_and(|s| s == "verify" || s == "verify-clipped")
        {
            eprintln!("NOT CHECKED: {e}");
        } else {
            eprintln!("{e}");
        }
        std::process::exit(
            if args
                .first()
                .is_some_and(|s| s == "verify" || s == "verify-clipped")
            {
                5
            } else {
                2
            },
        );
    }
}

fn verify_files(fields: &[String], named: Option<&str>) -> Result<(), String> {
    use flashprove_verifier::{
        verify_authorized, verify_authorized_clipped, ClippedGapPolicy, GlobalInputs,
        TrustedAuthorization,
    };
    let [key, link, proof, request, reply, policy, layout, scales, id, config, root, copy] = fields
    else {
        return Err(usage().into());
    };
    let authorization = TrustedAuthorization {
        model_identity: hex_digest(id)?,
        configuration: hex_digest(config)?,
        leaf_root: hex_digest(root)?,
        copy: copy.parse::<u32>().map_err(|_| "invalid authorized copy")?,
    };
    let (key, link, proof, request, reply, policy, layout, scales) = (
        load(key)?,
        load(link)?,
        load(proof)?,
        load(request)?,
        load(reply)?,
        load(policy)?,
        load(layout)?,
        load(scales)?,
    );
    let input = GlobalInputs {
        authorization: &authorization,
        key: &key,
        link: &link,
        proof: &proof,
        request: &request,
        reply: &reply,
        policy: &policy,
        layout: &layout,
        scales: &scales,
    };
    if let Some(named) = named {
        let p = ClippedGapPolicy::parse(named).map_err(|e| e.to_string())?;
        let r = verify_authorized_clipped(input, p).map_err(|e| e.to_string())?;
        println!(
            "RESEARCH_H821_CLIPPED_ACCEPTANCE tokens={}..{} next_token={:?} above_clip={} copy={}",
            r.first_covered_token(),
            r.last_covered_token(),
            r.next_token(),
            r.above_clip_bound(),
            r.copy()
        );
        println!("WITHIN LIMITS: {}", r.policy());
    } else {
        let r = verify_authorized(input).map_err(|e| e.to_string())?;
        println!(
            "RESEARCH_H821_AUTHORIZED_ACCEPTANCE token={} copy={}",
            r.token(),
            r.copy()
        );
        println!("YES");
    }
    Ok(())
}
