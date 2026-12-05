use flashprove_iop::model_access::LayerScales;

fn run() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: model_scales KL.bin")?;

    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;

    let scales = LayerScales::parse_reference(&bytes)?;

    for l in 0..scales.layers() {
        let k = scales.layer(l)?;

        println!(
            "KL_LAYER l={} kq={} kk={} kv={} ko={} kg={} ku={} kd={} m1={} k1={} m2={} k2={} shift={} rope={}",
            l,
            k[0],k[1],k[2],k[3],
            k[4],k[5],k[6],k[7],
            k[8],k[9],k[10],k[11],k[12]
        );

        if l % 2 == 1 {
            println!(
                "KL_MOE l={} kr={} kg_r={} ku_r={}",
                l,
                scales.kl_moe(l, 0)?,
                scales.kl_moe(l, 1)?,
                scales.kl_moe(l, 2)?,
            );
        }
    }

    println!(
        "MODEL_SCALES_OK bytes={} layers={} moe_layers={} words={}",
        bytes.len(),
        scales.layers(),
        scales.moe_layers(),
        bytes.len() / 4
    );

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("MODEL_SCALES_REJECT: {e}");
        std::process::exit(1);
    }
}
