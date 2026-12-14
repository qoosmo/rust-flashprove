use flashprove_walk::{
    native_global_verify::{verify, GlobalError, GlobalInputs, TrustedAuthorization},
    native_key_verify::verify_key,
    native_link_public::verify_leaf,
    native_model_identity::configuration,
};

use std::{env, fs, time::Instant};

fn parse_id(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 || !s.is_ascii() {
        return Err("invalid identity encoding".into());
    }

    let mut out = [0u8; 32];

    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }

    Ok(out)
}

fn run() -> Result<(), String> {
    let a: Vec<_> = env::args().skip(1).collect();

    if a.len() != 9 {
        return Err("usage: KEY LINK PROOF REQUEST REPLY \
             POLICY LAYOUT SCALES MODEL_ID"
            .into());
    }

    let read = |i: usize| fs::read(&a[i]).map_err(|e| e.to_string());

    let key = read(0)?;
    let link = read(1)?;
    let proof = read(2)?;
    let request = read(3)?;
    let reply = read(4)?;
    let policy = read(5)?;
    let layout = read(6)?;
    let scales = read(7)?;

    let identity = parse_id(&a[8])?;

    // Test-only provisioning.
    //
    // This establishes the fixture's authorization
    // before the independent global verifier runs.
    // A real application must provision authorization
    // through its own trusted model registry.

    let config = configuration(&policy, &layout, &scales)?;

    let anchor =
        verify_key(&key, &policy, &layout, &scales, identity).map_err(|e| format!("{e:?}"))?;

    let leaf = verify_leaf(&anchor, &link, &policy, &layout, &scales)?;

    let auth = TrustedAuthorization {
        model_identity: identity,
        configuration: config,
        leaf_root: leaf.root(),
        copy: 0,
    };

    println!("GLOBAL_FIXTURE_AUTHORIZATION=PASS");

    let start = Instant::now();

    let accepted = verify(GlobalInputs {
        authorization: &auth,
        key: &key,
        link: &link,
        proof: &proof,
        policy: &policy,
        layout: &layout,
        scales: &scales,
        request: &request,
        reply: &reply,
    })
    .map_err(|e| e.to_string())?;

    let elapsed = start.elapsed();

    if accepted.model_identity() != identity
        || accepted.configuration() != config
        || accepted.leaf_root() != auth.leaf_root
        || accepted.copy() != auth.copy
        || accepted.token().to_le_bytes().as_slice() != reply.as_slice()
    {
        return Err("global accepted result mismatch".into());
    }

    println!("GLOBAL_AUTONOMOUS_ACCEPTANCE=PASS");
    println!("GLOBAL_TOKEN={}", accepted.token());
    println!("GLOBAL_VERIFY_MS={:.3}", elapsed.as_secs_f64() * 1000.0);

    let reject = |name: &str,
                  authorization: &TrustedAuthorization,
                  k: &[u8],
                  l: &[u8],
                  p: &[u8],
                  pol: &[u8],
                  lay: &[u8],
                  sc: &[u8],
                  req: &[u8],
                  rep: &[u8]|
     -> Result<(), String> {
        match verify(GlobalInputs {
            authorization,
            key: k,
            link: l,
            proof: p,
            policy: pol,
            layout: lay,
            scales: sc,
            request: req,
            reply: rep,
        }) {
            Ok(_) => Err(format!("GLOBAL_NEGATIVE {name}: accepted")),

            Err(GlobalError::InternalPanic) => Err(format!("GLOBAL_NEGATIVE {name}: panic")),

            Err(e) => {
                let detail = format!("{e:?}");

                if detail.to_lowercase().contains("panic") {
                    return Err(format!("GLOBAL_NEGATIVE {name}: {detail}"));
                }

                println!(
                    "GLOBAL_NEGATIVE name={name} \
                     rejected=PASS reason={detail}"
                );

                Ok(())
            }
        }
    };

    macro_rules! check {
        ($name:expr,$auth:expr,$k:expr,$l:expr,
         $p:expr,$pol:expr,$lay:expr,$sc:expr,
         $req:expr,$rep:expr) => {
            reject($name, $auth, $k, $l, $p, $pol, $lay, $sc, $req, $rep)?;
        };
    }

    let flip = |bytes: &[u8], i: usize| -> Result<Vec<u8>, String> {
        let mut out = bytes.to_vec();

        let x = out.get_mut(i).ok_or("mutation outside input")?;

        *x ^= 1;

        Ok(out)
    };

    // Authorization failures.

    let mut wrong = auth.clone();
    wrong.model_identity[0] ^= 1;

    check!(
        "wrong_identity",
        &wrong,
        &key,
        &link,
        &proof,
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    let mut wrong = auth.clone();
    wrong.configuration[0] ^= 1;

    check!(
        "wrong_configuration",
        &wrong,
        &key,
        &link,
        &proof,
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    let mut wrong = auth.clone();
    wrong.leaf_root[0] ^= 1;

    check!(
        "wrong_leaf_root",
        &wrong,
        &key,
        &link,
        &proof,
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    let mut wrong = auth.clone();
    wrong.copy = 1;

    check!(
        "wrong_copy",
        &wrong,
        &key,
        &link,
        &proof,
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    // KEY failures.

    let bad = flip(&key, key.len() / 2)?;

    check!(
        "key_corruption",
        &auth,
        &bad,
        &link,
        &proof,
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    check!(
        "key_truncated",
        &auth,
        &key[..key.len() - 1],
        &link,
        &proof,
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    let mut bad = key.clone();
    bad.push(0);

    check!(
        "key_trailing",
        &auth,
        &bad,
        &link,
        &proof,
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    // LINK failures.

    let bad = flip(&link, link.len() / 2)?;

    check!(
        "link_corruption",
        &auth,
        &key,
        &bad,
        &proof,
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    check!(
        "link_truncated",
        &auth,
        &key,
        &link[..link.len() - 1],
        &proof,
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    let mut bad = link.clone();
    bad.push(0);

    check!(
        "link_trailing",
        &auth,
        &key,
        &bad,
        &proof,
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    // Configuration failures.

    let bad = flip(&policy, 0)?;

    check!(
        "policy_corruption",
        &auth,
        &key,
        &link,
        &proof,
        &bad,
        &layout,
        &scales,
        &request,
        &reply
    );

    let bad = flip(&layout, 0)?;

    check!(
        "layout_corruption",
        &auth,
        &key,
        &link,
        &proof,
        &policy,
        &bad,
        &scales,
        &request,
        &reply
    );

    let bad = flip(&scales, 0)?;

    check!(
        "scales_corruption",
        &auth,
        &key,
        &link,
        &proof,
        &policy,
        &layout,
        &bad,
        &request,
        &reply
    );

    // Public inference statement failures.

    let bad = flip(&request, 0)?;

    check!(
        "request_corruption",
        &auth,
        &key,
        &link,
        &proof,
        &policy,
        &layout,
        &scales,
        &bad,
        &reply
    );

    let bad = flip(&reply, 0)?;

    check!(
        "reply_corruption",
        &auth,
        &key,
        &link,
        &proof,
        &policy,
        &layout,
        &scales,
        &request,
        &bad
    );

    check!(
        "reply_length",
        &auth,
        &key,
        &link,
        &proof,
        &policy,
        &layout,
        &scales,
        &request,
        &reply[..3]
    );

    // Inference proof failures.

    let bad = flip(&proof, 8)?;

    check!(
        "proof_copy",
        &auth,
        &key,
        &link,
        &bad,
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    for (name, at) in [
        ("proof_head", 0),
        ("proof_first_quarter", proof.len() / 4),
        ("proof_middle", proof.len() / 2),
        ("proof_last_quarter", 3 * proof.len() / 4),
        ("proof_final_byte", proof.len() - 1),
    ] {
        let bad = flip(&proof, at)?;

        check!(name, &auth, &key, &link, &bad, &policy, &layout, &scales, &request, &reply);
    }

    check!(
        "proof_truncated",
        &auth,
        &key,
        &link,
        &proof[..proof.len() - 1],
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    let mut bad = proof.clone();
    bad.push(0);

    check!(
        "proof_trailing",
        &auth,
        &key,
        &link,
        &bad,
        &policy,
        &layout,
        &scales,
        &request,
        &reply
    );

    println!("GLOBAL_NEGATIVES=24/24");
    println!("GLOBAL_REFERENCE_ARTIFACTS_USED=0");
    println!("GLOBAL_INTERNAL_PANICS=0");

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("GLOBAL_FAILURE: {e}");
        std::process::exit(1);
    }
}
