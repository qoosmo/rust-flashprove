//! Weighted public padding and exact logical segment positions.
//! Upstream: place(), joinPart(), forestPaddingLaid().
//!
//! Model LINE expressions remain external.

use flashprove_field::Ext3 as E;
use flashprove_iop::hidden::Affine;
use flashprove_iop::lookup_forest::Forest;
use flashprove_iop::lookup_join::JoinGeometry;

use crate::lookup_public::PlacedCall;

pub struct WeightedSegment {
    pub call: usize,
    pub name: String,
    pub moe: bool,
    pub weights: Vec<E>,
}

pub struct PublicJoin {
    pub constant: E,
    pub start: Affine,
    pub segments: Vec<WeightedSegment>,
}

pub fn run(
    forest: &Forest,
    placed: &[PlacedCall],
    join: &JoinGeometry,
    theta: E,
    alpha: E,
    terminal: &Affine,
    trace_group: Option<&str>,
) -> Result<PublicJoin, String> {
    if placed.len() != join.calls.len() {
        return Err("PAD JOIN: call count".into());
    }

    let emit = |kind: &str, index: usize, value: E| {
        let [a, b, c] = value.0.map(|limb| limb.value());
        if let Some(group) = trace_group {
            println!("{group}_JOIN_RUST {kind} {index} {a} {b} {c}");
        }
    };

    let mut constant = join.public_prefix(theta, alpha, forest.pad_key(0, theta)?);

    let mut laid = vec![0_u64; forest.nt];
    let mut segments = Vec::new();
    let mut positions = 0_usize;

    for (q, c) in placed.iter().enumerate() {
        let local = &join.calls[q];

        if local.call != q {
            return Err("PAD JOIN: call order".into());
        }

        let el = local.layer_weights()?;
        let ej = local.column_weights()?;
        let tokens = 1_u64 << local.tokens.len();

        let width = ej.len();

        if c.used.len() != width {
            return Err("PAD JOIN: column geometry".into());
        }

        let mut marked = vec![false; el.len() * width];
        let mut occupied = vec![false; width];

        for seg in &c.segments {
            let mut weights = Vec::with_capacity(seg.positions.len());

            for &j in &seg.positions {
                if j >= width || occupied[j] {
                    return Err("PAD JOIN: duplicate or invalid column".into());
                }

                occupied[j] = true;
                weights.push(ej[j]);

                for lam in 0..el.len() {
                    if seg.moe && lam % 2 == 0 {
                        continue;
                    }

                    let at = lam * width + j;

                    if marked[at] {
                        return Err("PAD JOIN: duplicate layer placement".into());
                    }

                    marked[at] = true;
                }
            }

            positions += weights.len();

            let sum = weights.iter().copied().fold(E::ZERO, |a, b| a + b);

            println!(
                "LKP_SEGMENT call={} name={} columns={} moe={} weight={:?}",
                q,
                seg.name,
                weights.len(),
                seg.moe,
                sum
            );

            if let Some(group) = trace_group {
                let index = segments.len();
                println!(
                    "{group}_JOIN_RUST_SEG {index} {q} {} {}",
                    seg.name,
                    u8::from(seg.moe)
                );
                for (i, (&column, weight)) in seg.positions.iter().zip(&weights).enumerate() {
                    let [a, b, c] = weight.0.map(|limb| limb.value());
                    println!("{group}_JOIN_RUST_COL {index} {i} {column} {a} {b} {c}");
                }
            }

            segments.push(WeightedSegment {
                call: q,
                name: seg.name.clone(),
                moe: seg.moe,
                weights,
            });
        }

        // Recompute padding from exact segment
        // placements, independently of used[].
        let mut pad = E::ZERO;
        let mut active = E::ZERO;

        for (lam, &wl) in el.iter().enumerate() {
            for (j, &wj) in ej.iter().enumerate() {
                let at = lam * width + j;

                if marked[at] {
                    active += wl * wj;
                } else {
                    pad += wl * wj;

                    let first = (at as u64) * tokens;

                    let y = forest.first[q] + (first >> forest.dt) as usize;

                    let count = laid.get_mut(y).ok_or("PAD JOIN: tree position")?;

                    *count = count
                        .checked_add(tokens)
                        .ok_or("PAD JOIN: count overflow")?;
                }
            }
        }

        if pad + active != E::ONE {
            return Err("PAD JOIN: partition mismatch".into());
        }

        if pad != local.padding_weight(&c.used)? {
            return Err("PAD JOIN: weighted padding mismatch".into());
        }

        // Do not use forest.pad_key(q,theta) here:
        // the shift c*theta is already included
        // in public_prefix().
        let padding_key = E::from_base(c.spec.padding_key);

        constant -= local.factor * padding_key * pad;
        emit("pad", q, pad);

        println!(
            "LKP_JOIN_PADDING call={} weight={:?} active={:?}",
            q, pad, active
        );
    }

    // Equivalent to upstream forestPaddingLaid().
    if laid != forest.public {
        return Err(format!(
            "PAD JOIN: tree padding mismatch: {:?} vs {:?}",
            laid, forest.public
        ));
    }

    for (y, n) in laid.iter().enumerate() {
        println!("LKP_JOIN_PADDING_TREE tree={} count={}", y, n);
    }

    let mut start = Affine::constant(constant);

    start.add_scaled(terminal, E::ZERO - E::ONE);

    if let Some(group) = trace_group {
        emit("constant", 0, constant);
        emit("start", 0, start.constant);
        for (&slot, &coefficient) in &start.slots {
            emit("slot", slot as usize, coefficient);
        }
        for (tree, count) in laid.iter().enumerate() {
            println!("{group}_JOIN_RUST_TREE {tree} {count}");
        }
    }

    println!("LKP_JOIN_PUBLIC_CONSTANT={constant:?}");

    println!(
        "LKP_JOIN_PLACEMENT_OK calls={} segments={} positions={} trees={}",
        placed.len(),
        segments.len(),
        positions,
        laid.len()
    );

    println!("LKP_JOIN_PARTIAL_START={start:?}");

    Ok(PublicJoin {
        constant,
        start,
        segments,
    })
}
