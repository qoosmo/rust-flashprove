//! Research replay only: KEY/LINK are authenticated, inference algebra is NOT discharged here.
use flashprove_transcript::first_query::parse_parameters;
use flashprove_walk::{
    native_first_parameters::generate_all,
    native_key_verify::verify_key,
    native_link_public::verify_leaf,
    native_request_schedule::derive_all,
    native_statement::derive_first,
    request_audit::{
        audit_authenticated_request, AuthenticatedRequestAuditInputs,
        NativeLinkedRequestAuditInputs,
    },
    walk_proof, FirstQueryBytes, ProofInputs,
};
use std::{fs, path::Path};
fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 3 {
        return Err("usage: mig01_inference_replay FIXTURE_DIR parameters|replay|audit".into());
    }
    if !matches!(args[2].as_str(), "parameters" | "replay" | "audit") {
        return Err("invalid mode".into());
    }
    let dir = Path::new(&args[1]);
    let read = |name: &str| fs::read(dir.join(name)).map_err(|e| format!("{name}: {e}"));
    let policy = read("config/policy.txt")?;
    let layout = read("config/layout.txt")?;
    let scales = read("config/KL.bin")?;
    let reply = read("example.y")?;
    let token = u32::from_le_bytes(
        reply
            .as_slice()
            .try_into()
            .map_err(|_| "invalid reply length")?,
    );
    let all = generate_all(&policy, &layout, &scales, token)
        .map_err(|e| format!("native parameters: {e}"))?;
    let plans = [&all.first, &all.shared, &all.second];
    for (name, bytes) in ["FIRST", "SHARED", "SECOND"].into_iter().zip(plans) {
        let p = parse_parameters(bytes).map_err(|e| e.to_string())?;
        let rounds = p.rounds.iter().try_fold(0u64, |n, r| {
            n.checked_add(r.count).ok_or("round count overflow")
        })?;
        println!(
            "INFERENCE_PARAMETERS label={name} bytes={} records={} rounds={rounds}",
            bytes.len(),
            p.rounds.len()
        );
    }
    let schedule = derive_all(&all).map_err(|e| format!("native schedule: {e}"))?;
    println!(
        "INFERENCE_NATIVE_PLAN=PASS openings={} rounds={}",
        schedule.len(),
        schedule.by_round.len()
    );
    if args[2] == "parameters" {
        return Ok(());
    }
    let id_bytes = read("ID.txt")?;
    let id = std::str::from_utf8(&id_bytes)
        .map_err(|e| e.to_string())?
        .trim();
    if id.len() != 64 || !id.bytes().all(|x| x.is_ascii_hexdigit()) {
        return Err("invalid model ID".into());
    }
    let mut identity = [0u8; 32];
    for (i, x) in identity.iter_mut().enumerate() {
        *x = u8::from_str_radix(&id[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    let key = read("ivk/key.bin")?;
    let link = read("ivk/leaf/0.bin")?;
    let anchor =
        verify_key(&key, &policy, &layout, &scales, identity).map_err(|e| format!("KEY: {e:?}"))?;
    let leaf =
        verify_leaf(&anchor, &link, &policy, &layout, &scales).map_err(|e| format!("LINK: {e}"))?;
    println!("INFERENCE_KEY_LINK=PASS");
    let proof = read("example.proof")?;
    let request = read("example.req")?;
    // The pinned corpus uses copy zero; do not infer authorization from the proof.
    let statement = derive_first(&leaf, 0, &proof, &policy, &scales, &request)?;
    if args[2] == "audit" {
        audit_authenticated_request(AuthenticatedRequestAuditInputs {
            leaf: &leaf,
            request: NativeLinkedRequestAuditInputs {
                proof: &proof,
                request: &request,
                reply: &reply,
                policy: &policy,
                layout: &layout,
                scales: &scales,
                first: FirstQueryBytes {
                    parameters: &all.first,
                    statement: &statement,
                },
                shared_parameters: &all.shared,
                second_parameters: &all.second,
                schedule,
            },
        })
        .map_err(|e| format!("inference algebra: {e}"))?;
        println!("INFERENCE_ALGEBRA_AUDIT=PASS");
        return Ok(());
    }
    let input = ProofInputs {
        policy: &policy,
        layout: &layout,
        scales: &scales,
        request: &request,
        first: FirstQueryBytes {
            parameters: &all.first,
            statement: &statement,
        },
        shared: FirstQueryBytes {
            parameters: &all.shared,
            statement: &[],
        },
        second: FirstQueryBytes {
            parameters: &all.second,
            statement: &[],
        },
        schedule: &schedule,
    };
    let walk =
        walk_proof(&proof, &input).map_err(|e| format!("inference transcript/Merkle: {e:?}"))?;
    if walk.copy != 0
        || walk.table_root != leaf.root()
        || walk.configuration != leaf.configuration()
        || walk.chains.len() != 3
        || walk.chains.last().map(|c| c.end) != Some(proof.len())
    {
        return Err("replay authorization or EOF mismatch".into());
    }
    let count = walk.chains.iter().map(|c| c.openings.len()).sum::<usize>();
    if count != schedule.len() {
        return Err("opening inventory not fully consumed".into());
    }
    for c in &walk.chains {
        println!(
            "INFERENCE_REPLAY_CHAIN label={:x} rounds={} roots={} openings={} end={}",
            c.label,
            c.rounds.len(),
            c.roots.len(),
            c.openings.len(),
            c.end
        );
    }
    println!(
        "INFERENCE_TRANSCRIPT_MERKLE=PASS openings={count} bytes={}",
        proof.len()
    );
    // Select an authenticated opening rather than an arbitrary unused byte.
    let last = walk
        .chains
        .iter()
        .rev()
        .find_map(|c| c.openings.last())
        .ok_or("missing opening")?;
    if last.bytes == 0 {
        return Err("empty final opening".into());
    }
    let at = last
        .offset
        .checked_add(last.bytes - 1)
        .ok_or("opening offset overflow")?;
    let mut bad = proof.clone();
    *bad.get_mut(at).ok_or("opening beyond proof")? ^= 1;
    drop(walk);
    match walk_proof(&bad, &input) {
        Ok(_) => return Err("corrupted opening accepted".into()),
        Err(e) => println!("INFERENCE_REPLAY_NEGATIVE=PASS reason={e:?}"),
    };
    println!("INFERENCE_ALGEBRAIC_ACCEPTANCE=OPEN");
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("MIG01_INFERENCE_REPLAY_ERROR: {e}");
        std::process::exit(1);
    }
}
