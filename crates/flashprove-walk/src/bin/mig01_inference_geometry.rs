//! Native inference geometry and callback regression. No proof accepted by this tool.
use flashprove_iop::code::{Code, Codes};
use flashprove_walk::{
    native_first_metadata::SegmentTopology,
    native_first_parameters::generate_all,
    native_model_callbacks::{plan_model_callbacks, CallbackConfiguration},
    native_req_sizing::link_policy,
    native_request_packing::{
        native_array_inventory, native_array_inventory_with_scales, pack_arrays, pack_messages,
        LayoutLines,
    },
};
use std::{fs, path::Path};
fn run() -> Result<(), String> {
    let arg = std::env::args()
        .nth(1)
        .ok_or("usage: mig01_inference_geometry FIXTURE_DIR [parameters]")?;
    let dir = Path::new(&arg);
    let read = |name: &str| fs::read(dir.join(name)).map_err(|e| e.to_string());
    let policy = read("config/policy.txt")?;
    let raw_layout = read("config/layout.txt")?;
    let scales = read("config/KL.bin")?;
    let reply = read("example.y")?;
    let token = u32::from_le_bytes(
        reply
            .as_slice()
            .try_into()
            .map_err(|_| "invalid reply length")?,
    );
    let topo = SegmentTopology::from_policy(&policy)?;
    let n = topo.segments.len();
    let cfg = CallbackConfiguration::from_policy(&policy)?;
    if std::env::args().nth(2).as_deref() == Some("parameters") {
        let all = generate_all(&policy, &raw_layout, &scales, token)?;
        let p = flashprove_transcript::first_query::parse_parameters(&all.first)
            .map_err(|e| e.to_string())?;
        println!(
            "INFERENCE_PARAMETER_CANDIDATE=PASS first={} shared={} second={} records={}",
            all.first.len(),
            all.shared.len(),
            all.second.len(),
            p.rounds.len()
        );
        return Ok(());
    }
    let layout = LayoutLines::parse(&raw_layout)?;
    let packed = pack_messages(&topo, &layout, 0, 0, 1)?;
    let arrays = native_array_inventory_with_scales(&policy, &scales, token)?;
    if n == 5 && arrays != native_array_inventory(&policy)? {
        return Err("small semantic inventory regression".into());
    }
    let count = arrays.iter().flatten().map(|a| a.len()).sum::<usize>();
    let want = match n {
        5 => 44,
        25 => 227,
        _ => return Err("unsupported fixture segment count".into()),
    };
    if count != want {
        return Err(format!("array inventory {count}, expected {want}"));
    }
    let physical = pack_arrays(&packed, &layout, &arrays)?;
    let lp = link_policy(std::str::from_utf8(&policy).map_err(|e| e.to_string())?)?;
    // Validate exact coverage/disjointness and physical bounds using policy-derived message dimensions.
    // The zero-r code inventory here is geometric only, not a numerical security certificate.
    // Existing canonical validator additionally checks SEND pad exclusion.
    let codes = Codes {
        base: vec![Code {
            log_n: lp.main_log_n,
            ell: 1u64 << lp.main_log_ell,
            r: 0,
        }],
        mask: vec![Code {
            log_n: lp.mask_log_n,
            ell: 1u64 << lp.mask_log_ell,
            r: 0,
        }],
    };
    physical
        .validate(&packed.shape, &codes)
        .map_err(|e| e.to_string())?;
    println!(
        "INFERENCE_LAYOUT=PASS segments={} arrays={} bytes={}",
        n,
        count,
        physical.to_bytes().len()
    );
    // Ensure a logical coverage mutation is caught independently of all proof bytes.
    let mut bad = physical.clone();
    bad.links[0][0].matrix.size_c += 1;
    if bad.validate(&packed.shape, &codes).is_ok() {
        return Err("layout negative accepted".into());
    }
    println!("INFERENCE_LAYOUT_NEGATIVE=PASS");
    let plans = plan_model_callbacks(&policy, &scales, &cfg, token)?;
    if plans.len() != n {
        return Err("callback inventory mismatch".into());
    }
    for (i, p) in plans.iter().enumerate() {
        if p.group != i || (0..3).any(|m| p.moment(m).map_or(true, |v| v.is_empty())) {
            return Err("invalid callback plan".into());
        }
        println!(
            "INFERENCE_CALLBACK group={} records={} sigma={} reads={}",
            i,
            p.records(),
            p.inventory.sigma_rows,
            p.sigma.reads
        );
    }
    println!("INFERENCE_CALLBACKS=PASS groups={} moments={}", n, 3 * n);
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("MIG01_INFERENCE_GEOMETRY_ERROR: {e}");
        std::process::exit(1);
    }
}
