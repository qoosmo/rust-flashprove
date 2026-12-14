//! Test-only utility. Never use these fixture-derived values as production authorization.
use flashprove_verifier::require_exact_h821_profile;
use flashprove_walk::{
    native_model_identity::{configuration, public_shape, read_unproved_table, TableRole},
    native_statement::model_header_for_context,
};
use std::{env, fs, path::Path};
fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
fn run() -> Result<(), String> {
    let a: Vec<_> = env::args().skip(1).collect();
    if a.len() != 2 {
        return Err("usage: mig01_fixture auth|decode|header|profile FIXTURE".into());
    }
    let f = Path::new(&a[1]);
    let read = |p: &str| fs::read(f.join(p)).map_err(|e| e.to_string());
    let pol = read("config/policy.txt")?;
    if a[0] == "profile" {
        match require_exact_h821_profile(&pol) {
            Ok(()) => println!("PROFILE_ADMITTED"),
            Err(e) => println!("PROFILE_NOT_CHECKED: {e}"),
        }
        return Ok(());
    }
    let scales = read("config/KL.bin")?;
    if a[0] == "decode" || a[0] == "header" {
        let req = read("example.req")?;
        let t = req
            .len()
            .checked_div(4)
            .and_then(|n| n.checked_sub(2))
            .ok_or("request length")?;
        if !t.is_power_of_two() {
            return Err("request context".into());
        }
        if a[0] == "decode" {
            let text = std::str::from_utf8(&pol).map_err(|e| e.to_string())?;
            let mut voc = None;
            for line in text.lines() {
                let mut w = line.split('#').next().unwrap_or("").split_whitespace();
                if w.next() == Some("V") {
                    if voc.is_some() {
                        return Err("duplicate V".into());
                    }
                    voc = Some(
                        w.next()
                            .ok_or("missing V")?
                            .parse::<usize>()
                            .map_err(|e| e.to_string())?,
                    );
                    if w.next().is_some() {
                        return Err("invalid V".into());
                    }
                }
            }
            let d = flashprove_walk::model_embedding::RequestTokens::decode_for_context(
                &req,
                voc.ok_or("missing V")?,
                t.trailing_zeros(),
            )?;
            println!(
                "REQUEST_DECODED context={} r={} e={}",
                d.tokens.len(),
                d.start,
                d.end
            );
            return Ok(());
        }
        let h = model_header_for_context(&pol, &scales, &req, t.trailing_zeros())?;
        if h.len() != 708 {
            return Err("header size".into());
        }
        println!("HEADER_CONSTRUCTED bytes={} context={t}", h.len());
        return Ok(());
    }
    if a[0] != "auth" && a[0] != "auth-pinned" {
        return Err("invalid mode".into());
    }
    if a[0] == "auth" {
        require_exact_h821_profile(&pol).map_err(|e| e.to_string())?;
    }
    // Called only after the fixture hashes are checked. We extract expected
    // public values from trusted pinned test data, not an untrusted proof.
    let config = configuration(&pol, &read("config/layout.txt")?, &scales)?;
    let leaf = read_unproved_table(
        &read("ivk/leaf/0.bin")?,
        TableRole::Leaf,
        config,
        public_shape(&pol)?,
    )?;
    println!("{} {}", hex(&config), hex(&leaf.root()));
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("FIXTURE_ERROR: {e}");
        std::process::exit(1)
    }
}
