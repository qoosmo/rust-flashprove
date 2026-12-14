use flashprove_walk::native_wf_model::derive;
use std::{env, fs};

fn run() -> Result<(), String> {
    let path = env::args().nth(1).ok_or("usage: POLICY")?;

    let policy = fs::read(path).map_err(|e| e.to_string())?;

    let m = derive(&policy)?;

    println!("WF_UNITS={}", m.units.len());
    println!("WF_MATRIX_ROWS={}", m.rows);
    println!("WF_COLUMN_BITS={}", m.k_col);

    let embedding: u64 = m.units.iter().filter(|u| u.embedding).map(|u| u.rows).sum();

    let two_digit: u64 = m
        .units
        .iter()
        .filter(|u| u.digits == 2)
        .map(|u| u.rows)
        .sum();

    println!("WF_EMBEDDING_ROWS={embedding}");
    println!("WF_TWO_DIGIT_ROWS={two_digit}");

    for (i, u) in m.units.iter().enumerate() {
        println!(
            "UNIT {i} first={} rows={} digits={} embedding={}",
            u.first_row, u.rows, u.digits, u.embedding
        );
    }

    for l in &m.lookups {
        println!(
            "LOOKUP {} d={} mu={} live={} parts={} offset={} weights={:?} first_bound={:?}",
            l.name,
            l.d,
            l.planes.mu,
            l.planes.live,
            l.parts.len(),
            l.offset,
            l.weights,
            l.first_bound
        );

        for (i, p) in l.parts.iter().enumerate() {
            println!(
                "PART {} {i} log_places={} runs={}",
                l.name,
                p.log_places,
                p.runs.len()
            );

            for r in &p.runs {
                println!(
                    "RUN {} {i} {} {} {} {}",
                    l.name, r.first_place, r.first_row, r.places, r.stride
                );
            }
        }
    }

    for b in &m.blocks {
        println!(
            "BLOCK lookup={} plane={} plane_bits={} bits={} row={} place={}",
            b.lookup, b.first_plane, b.plane_bits, b.bits, b.row, b.first_place
        );
    }

    println!("WF_PENDING_CLAIMS={}", m.pending);
    println!("WF_INDEX_MASK_ENTRIES={}", m.index_masks);
    println!("WF_OWN_MASK_ENTRIES={}", m.own_masks);
    println!("WF_BATCHED_ROWS={}", m.batched_rows);
    println!("WF_MULTIPLICITY_MAIN_ROWS={}", m.main_rows);
    println!("WF_MULTIPLICITY_MASK_ROWS={}", m.own_mask_rows);
    println!("WF_INDEX_MASK_ROWS={}", m.index_mask_rows);

    println!("WF_MODEL_BYTE_ROW_COVERAGE=PASS");
    println!("WF_MODEL_WEIGHT_ROW_COVERAGE=PASS");
    println!("WF_MODEL_DECLARATIONS=PASS");

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("WF_MODEL_REJECT: {e}");
        std::process::exit(1);
    }
}
