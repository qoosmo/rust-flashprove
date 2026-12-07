//! Fixture differential for the structural planner.
//!
//! The driver supplies observed stage budgets.
//! It is not a native security-sizing algorithm.
//! No serialized round records are consumed.

use flashprove_walk::native_iopp_plan::{
    FoldStage,
    BaseStage,
    IoppPlanSpec,
    second_parameter_bytes,
};

use flashprove_transcript::{
    configuration_digest,
    first_query::parameters_digest,
};

use std::{env,fs};

fn run() -> Result<(),String> {

    let args: Vec<String> =
        env::args().skip(1).collect();

    if args.len()!=4 {
        return Err(
            "usage: iopp_plan_check POLICY LAYOUT SCALES OUTPUT".into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let layout=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let scales=fs::read(&args[2])
        .map_err(|e|e.to_string())?;

    let configuration=configuration_digest(
        &[&policy,&layout,&scales]
    ).map_err(|e|e.to_string())?;

    // Explicit differential test specification.
    // Counts and code dimensions are not yet
    // derived by native error accounting.

    let spec=IoppPlanSpec {
        initial_rows:5,
        samples:1,

        folds:vec![

            FoldStage {
                k:3,
                h:0,
                fresh_mask_roots:0,
                next_cube_bits:15,
                switch_roots:1,
                switch_answers:1,
                switched_symbols:3,
                carried_rows:1,
                positions:59,
                log_n:18,
                work:20,
            },

            FoldStage {
                k:4,
                h:3,
                fresh_mask_roots:0,
                next_cube_bits:13,
                switch_roots:1,
                switch_answers:1,
                switched_symbols:3,
                carried_rows:1,
                positions:75,
                log_n:14,
                work:20,
            },

        ],

        base:BaseStage {
            fresh_mask_roots:0,
            main_ell:128,
            mask_ell:4096,
            main_tail:521,
            mask_tail:521,
            positions:73,
            log_n:15,
            work:20,
        },
    };

    let bytes=second_parameter_bytes(
        configuration,
        &spec,
    )?;

    let digest=parameters_digest(&bytes)
        .map_err(|e|e.to_string())?;

    let hex:String=digest.iter()
        .map(|x|format!("{x:02x}"))
        .collect();

    fs::write(&args[3],&bytes)
        .map_err(|e|e.to_string())?;

    println!(
        "STRUCTURAL_PLAN_BYTES={}",
        bytes.len(),
    );

    println!(
        "STRUCTURAL_PLAN_DIGEST={hex}"
    );

    println!(
        "SERIALIZED_REFERENCE_PLAN_CONSUMED=NO"
    );

    println!(
        "SECURITY_BUDGETS=EXPLICIT_TEST_INPUTS"
    );

    println!(
        "STRUCTURAL_SECOND_PLAN_GENERATED=PASS"
    );

    Ok(())
}

fn main() {

    if let Err(e)=run() {

        eprintln!(
            "IOPP_PLAN_REJECT: {e}"
        );

        std::process::exit(1);

    }

}
