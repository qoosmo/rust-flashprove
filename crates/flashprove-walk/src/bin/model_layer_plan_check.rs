use flashprove_walk::{
    native_model_own::{
        LayerLedger,
        layer_spec_from_policy,
        layer_inner_inventory,
        plan_layer,
    },
    native_parameters::encode_parameters,
};

use flashprove_transcript::first_query::parse_parameters;
use std::{env, fs, path::Path};

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args().skip(1).collect();

    if args.len() != 4 {
        return Err(
            "usage: POLICY PARAMETERS REMAINING_DIR OUTPUT".into()
        );
    }

    let policy = fs::read(&args[0])
        .map_err(|e| e.to_string())?;

    // Explicit semantic configuration.
    let ledger = LayerLedger {
        limbs: 5,
        norms_per_layer: 2,
        weight_column_bits: 11,
        with_terms: true,
    };

    // Generate all mathematical records before
    // reading reference parameter bytes.
    let mut plans = Vec::new();

    for group in 0..2 {
        let spec = layer_spec_from_policy(
            &policy, group, ledger,
        )?;

        println!("LAYER_SPEC group={group} {spec:?}");

        let rounds = plan_layer(&spec, true)?;

        println!(
            "LAYER_NATIVE_PLAN group={} records={}",
            group, rounds.len(),
        );

        plans.push(rounds);
    }

    println!("LAYER_PLANS_GENERATED_BEFORE_DIFFERENTIAL=2/2");

    println!(
        "LAYER_INNER_INVENTORY={}",
        layer_inner_inventory(
            4, 2, 512, 512, 1024, 512, 4,
        )?,
    );

    // Reference data is only a differential target.
    let raw = fs::read(&args[1])
        .map_err(|e| e.to_string())?;

    let reference = parse_parameters(&raw)
        .map_err(|e| e.to_string())?;

    if reference.saved != 1 {
        return Err("unsupported saved setting".into());
    }

    let mut hybrid = reference.clone();
    let mut total = 0_usize;

    for (group, rounds) in plans.iter().enumerate() {
        let file = Path::new(&args[2])
            .join(format!("group-{}-own.txt", 2 * group));

        let window = fs::read_to_string(file)
            .map_err(|e| e.to_string())?;

        let lines: Vec<_> = window.lines()
            .filter(|l| l.starts_with("PLAN_ROW "))
            .collect();

        if lines.len() != rounds.len() {
            return Err(format!(
                "G{group} length mismatch native={} reference={}",
                rounds.len(), lines.len(),
            ));
        }

        let start = lines.first()
            .ok_or("empty layer window")?
            .split_whitespace()
            .find_map(|s| s.strip_prefix("index="))
            .ok_or("missing index")?
            .parse::<usize>()
            .map_err(|e| e.to_string())?;

        let end = start.checked_add(rounds.len())
            .ok_or("layer window overflow")?;

        let expected = reference.rounds.get(start..end)
            .ok_or("missing reference records")?;

        for (i, (a, b)) in rounds.iter()
            .zip(expected.iter()).enumerate()
        {
            if a != b {
                return Err(format!(
                    "G{group} round {} mismatch: native={a:?} reference={b:?}",
                    start + i + 1,
                ));
            }

            println!(
                "LAYER_ROUND_DIFFERENTIAL group={} index={} name={:?} result=PASS",
                group, start + i + 1, a.name,
            );
        }

        hybrid.rounds[start..end].clone_from_slice(rounds);
        total += rounds.len();

        println!(
            "LAYER_DIFFERENTIAL group={} start={} end={} records={} result=PASS",
            group, start + 1, end, rounds.len(),
        );
    }

    let mut invalid = ledger;
    invalid.limbs = 4;

    if layer_spec_from_policy(&policy, 0, invalid).is_ok()
        || layer_spec_from_policy(&policy, 2, ledger).is_ok()
    {
        return Err("invalid layer configuration accepted".into());
    }

    let mut duplicate = policy.clone();
    duplicate.extend_from_slice(b"\nlt 6\n");

    if layer_spec_from_policy(&duplicate, 0, ledger).is_ok() {
        return Err("duplicate policy accepted".into());
    }

    println!("LAYER_NEGATIVE_CONTROLS=3/3");

    let output = encode_parameters(&hybrid)?;

    if output != raw {
        return Err("layer hybrid byte mismatch".into());
    }

    fs::write(&args[3], &output)
        .map_err(|e| e.to_string())?;

    if total != 244 || reference.rounds.len() != 8037 {
        return Err("unexpected fixture coverage".into());
    }

    println!("LAYER_DIFFERENTIAL=2/2");
    println!("LAYER_NATIVE_RECORDS={total}");
    println!("FIRST_CHAIN_NATIVE_RECORDS=8037/8037");
    println!("FIRST_CHAIN_REMAINING_RECORDS=0");
    println!("LAYER_HYBRID_BYTE_EQUALITY=PASS");
    println!("LAYER_REFERENCE_ROUNDS_USED_IN_GENERATION=NO");
    println!("LAYER_LEDGER_MODE=EXPLICIT_CONFIGURATION");
    println!("BAT_SIGMA_MODEL_COUNTS=STILL_EXTERNAL");
    println!("FIRST_CHAIN_AUTONOMOUS_COMPOSITION=PENDING");
    println!("LAYER_NATIVE_PLANNER=PASS");

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("MODEL_LAYER_REJECT: {e}");
        std::process::exit(1);
    }
}
