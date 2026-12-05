use std::collections::BTreeMap;

use flashprove_iop::weight_layout::{Layout, Shape};

fn run() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .ok_or("Usage: weight_plan policy.txt")?;

    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;

    let mut p = BTreeMap::new();

    let mut table = None;

    for line in text.lines() {
        let w: Vec<_> = line.split_whitespace().collect();

        if w.first() == Some(&"table") {
            if w.len() != 7 || table.is_some() {
                return Err("WEIGHT: table configuration".into());
            }

            table = Some(w[6].parse::<usize>().map_err(|e| e.to_string())?);
        } else if w.len() == 2 {
            if let Ok(v) = w[1].parse::<usize>() {
                if p.insert(w[0], v).is_some() {
                    return Err("WEIGHT: duplicate policy".into());
                }
            }
        }
    }

    let n = |k: &str| {
        p.get(k)
            .copied()
            .ok_or_else(|| format!("WEIGHT: missing {k}"))
    };

    let lk = table.ok_or("WEIGHT: missing table configuration")?;

    let dh = n("dh")?;

    let shape = Shape {
        d_align: n("D")?,
        layers: n("L")?,
        d: n("d")?,
        dh,
        dkv: n("G")?.checked_mul(dh).ok_or("WEIGHT: dkv overflow")?,
        dq: n("H")?.checked_mul(dh).ok_or("WEIGHT: dq overflow")?,
        f: n("f")?,
        fe: n("fe")?,
        ne: n("NE")?,
        vocab: n("V")?,
        embedding: true,
    };

    let lay = Layout::build(&shape, lk)?;

    let mut end = 0;

    for (i, u) in lay.units.iter().enumerate() {
        if u.off != end {
            return Err("WEIGHT: discontinuous units".into());
        }

        end = u.off + u.rows;

        println!(
            "WEIGHT_UNIT ui={} X={} layer={} off={} rows={} digits={} ncb={}",
            i, u.x, u.layer, u.off, u.rows, u.digits, u.ncb
        );

        for g in &u.groups {
            println!(
                "WEIGHT_GROUP ui={} name={} class={:?} R={} odd={} z={} taken={} cb0={} left={} high={}",
                i,g.name,g.class,g.r,g.odd,
                g.z,g.taken,g.cb0,g.left,g.high
            );
        }
    }

    if lk != 11 || lay.units.len() != 66 {
        return Err("WEIGHT: reference geometry mismatch".into());
    }

    println!(
        "WEIGHT_LAYOUT_OK lk={} units={} raw_rows={} padded_rows={} columns={}",
        lay.lk,
        lay.units.len(),
        end,
        lay.rows,
        1_usize << lay.lk
    );

    println!("WEIGHT_LAYOUT_SCOPE=PUBLIC_LAYOUT_RECONSTRUCTED_MODEL_FACTORS_PENDING");

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("WEIGHT_PLAN_REJECT: {e}");
        std::process::exit(1);
    }
}
