//! Command-line wrapper for the native request audit.

fn main() {
    let args: Vec<String> =
        std::env::args().skip(1).collect();

    if let Err(e) =
        flashprove_walk::request_audit::run_diagnostic(&args)
    {
        eprintln!("PROOF_WALK_REJECT: {e}");
        std::process::exit(1);
    }
}
