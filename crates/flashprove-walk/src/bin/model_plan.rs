use flashprove_iop::model_plan::ModelPlan;

fn run() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: model_plan policy.txt")?;

    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;

    for group in 0..2 {
        let p = ModelPlan::reference(&bytes, group)?;

        p.validate_coverage()?;

        if group == 0 {
            for (name, t) in &p.tensors {
                println!(
                    "MODEL_TENSOR name={} matrix={} off={} limbs={} count={} width={}",
                    name, t.matrix, t.tensor.off, t.tensor.limbs, t.tensor.count, t.tensor.width,
                );
            }

            for (m, x) in p.matrices.iter().enumerate() {
                println!(
                    "MODEL_MATRIX id={} features={} filled={} parts={} rows={} columns={}",
                    m, x.features, x.filled, x.parts, x.rows, x.columns,
                );
            }

            println!(
                "MODEL_BORDER features={} filled={} rows={} columns={}",
                p.border.features, p.border.filled, p.border.rows, p.border.columns
            );
        }

        for name in &p.order {
            let t = p.table(name)?;

            println!(
                "MODEL_U3_TABLE group={} name={} first={} len={} end={}",
                group,
                name,
                t.first,
                t.len,
                t.first + t.len
            );
        }

        println!(
            "MODEL_U3_TOTAL group={} entries={} tensors={} tables={} s2={}",
            group,
            p.total,
            p.tensors.len(),
            p.tables.len(),
            p.s2
        );

        let expected = if group == 0 { 167328 } else { 166688 };

        if p.total != expected {
            return Err(format!(
                "PLAN: U3 length mismatch group={} actual={} expected={}",
                group, p.total, expected
            ));
        }

        if group == 0 {
            for (name, expected) in [
                ("b-bits-0", 161184),
                ("b-bits-1", 163232),
                ("b-pin", 165280),
            ] {
                let t = p.table(name)?;

                if t.first != expected || t.len != 2048 {
                    return Err(format!("PLAN: multiplicity offset mismatch {name}"));
                }
            }
        }

        println!("MODEL_PLAN_OK group={} entries={}", group, p.total);
    }

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("MODEL_PLAN_REJECT: {e}");
        std::process::exit(1);
    }
}
