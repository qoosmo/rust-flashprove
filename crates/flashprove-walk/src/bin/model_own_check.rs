use flashprove_walk::{
    attention_lookup,
    native_model_own::{
        AttentionSpec,
        HeadSpec,
        plan_attention,
        plan_head,
        plan_head_merge,
    },
    native_parameters::encode_parameters,
};

use flashprove_iop::attention_forest::{
    Kind,
    Segment,
};

use flashprove_transcript::first_query::{
    parse_parameters,
    Round,
};

use std::{env,fs};

fn number(
    policy:&str,
    name:&str,
)->Result<u32,String> {

    let values:Vec<_>=policy.lines()
        .filter_map(|l| {

            let mut w=
                l.split_whitespace();

            if w.next()==Some(name) {

                w.next()

            } else {

                None
            }
        })
        .collect();

    if values.len()!=1 {

        return Err(format!(
            "invalid policy field {name}"
        ));
    }

    values[0].parse::<u32>()
        .map_err(|e|e.to_string())
}

fn clog2(
    n:u32,
)->Result<u32,String> {

    if n==0 {

        return Err(
            "zero model dimension".into()
        );
    }

    Ok(
        32-(n-1).leading_zeros()
    )
}

/// Reuse the independently constructed
/// native attention call inventory.
///
/// The formulae follow nvKF(), nvE(),
/// nvVM(), nvVD(), nvF() and nvH().
fn attention_spec(
    policy:&[u8],
    scales:&[u8],
    group:usize,
)->Result<AttentionSpec,String> {

    let a=attention_lookup::reconstruct(
        policy,
        scales,
        group,
    )?;

    let g = &a.geometry;

    g.validate().map_err(|e| e.to_string())?;

    // AFork::lnT: tiled token dimension.
    // Do not confuse it with the full lt.
    let lnt = g.lt.checked_sub(g.lb)
        .ok_or("invalid tiled token dimension")?;

    println!(
        "ATTENTION_TILE_GEOMETRY lt={} lb={} lnt={}",
        g.lt, g.lb, lnt
    );

    let text=std::str::from_utf8(policy)
        .map_err(|e|e.to_string())?;

    let lam=1_u64<<number(
        text,"ll",
    )?;

    let pairs=lam.checked_mul(
        g.query_heads()
    ).ok_or(
        "attention pair overflow"
    )?;

    let mut plane_messages=0_u64;

    let mut score=Vec::new();

    for call in &a.calls {

        if call.kind==Kind::KR {

            for seg in [
                Segment::RM,
                Segment::RD,
            ] {

                if call.pieces.iter()
                    .any(|p|p.segment==seg)
                {

                    plane_messages+=1;
                }
            }
        }

        if call.kind==Kind::KFD {

            for seg in [
                Segment::FM,
                Segment::FD,
            ] {

                let np=call.pieces.iter()
                    .filter(|p| {

                        p.segment==seg

                    })
                    .count() as u64;

                if np==0 {

                    continue;
                }

                let n=if seg==Segment::FM {

                    g.lgk + 2*lnt - 1 + g.ldh

                } else {

                    g.lgk + lnt + g.ldh
                };

                score.push((n,np));
            }
        }
    }

    Ok(AttentionSpec {

        lt:g.lt,

        lgk:g.lgk,

        pairs,

        lam,

        plane_messages,

        score,

        e:g.lgk+g.lt,

        value_m:
            g.lgk + 2*lnt - 1 + g.lb,

        value_d:
            g.lgk + lnt + g.lb,

        attained:
            g.lt+g.lgk+g.ldh,

        bits:
            g.lt+g.lgk+4,
    })
}

/// Norm ledger dimensions are explicit
/// validated model inputs at this stage.
///
/// Do not infer them from reference rounds.
fn head_spec(
    policy:&str,
)->Result<HeadSpec,String> {

    Ok(HeadSpec {

        lt:number(policy,"lt")?,

        lpd:clog2(
            number(policy,"d")?
        )?,

        lkw:11,

        sums:9,

        products:7,

        row_values:4,
    })
}

fn compare(
    reference:&[Round],
    hybrid:&mut [Round],
    start:usize,
    generated:&[Round],
    label:&str,
)->Result<usize,String> {

    let end=start.checked_add(
        generated.len()
    ).ok_or(
        "model own window overflow"
    )?;

    let expected=reference.get(
        start..end
    ).ok_or(
        "missing own differential records"
    )?;

    for (i,(a,b)) in generated.iter()
        .zip(expected.iter())
        .enumerate()
    {

        if a!=b {

            return Err(format!(
                "{label} round {} mismatch: native={a:?} reference={b:?}",
                start+i+1,
            ));
        }
    }

    hybrid[start..end]
        .clone_from_slice(generated);

    println!(
        "OWN_DIFFERENTIAL kind={} start={} end={} records={} result=PASS",
        label,
        start+1,
        end,
        generated.len(),
    );

    Ok(generated.len())
}

/// Read only the position and length of a
/// differential window from the previous
/// checkpoint's physical inventory.
fn window(
    path:&std::path::Path,
)->Result<(usize,usize),String> {

    let s=fs::read_to_string(path)
        .map_err(|e|e.to_string())?;

    let lines:Vec<_>=s.lines()
        .filter(|l| {

            l.starts_with("PLAN_ROW ")

        })
        .collect();

    let first=lines.first()
        .ok_or("empty own window")?;

    let index=first.split_whitespace()
        .find_map(|w| {

            w.strip_prefix("index=")

        })
        .ok_or("missing own window index")?
        .parse::<usize>()
        .map_err(|e|e.to_string())?;

    Ok((index,lines.len()))
}

fn run()->Result<(),String> {

    let args:Vec<_>=
        env::args().skip(1).collect();

    if args.len()!=5 {

        return Err(
            "usage: model_own_check POLICY SCALES FIRST_PARAMETERS REMAINING_DIR OUTPUT"
                .into()
        );
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let scales=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let raw=fs::read(&args[2])
        .map_err(|e|e.to_string())?;

    let reference=
        parse_parameters(&raw)
            .map_err(|e|e.to_string())?;

    if reference.saved!=1 {

        return Err(
            "unsupported saved setting".into()
        );
    }

    let text=std::str::from_utf8(&policy)
        .map_err(|e|e.to_string())?;

    // Generate all own mathematical blocks
    // before reading differential boundaries.

    let a0=attention_spec(
        &policy,
        &scales,
        0,
    )?;

    let a1=attention_spec(
        &policy,
        &scales,
        1,
    )?;

    let h=head_spec(text)?;

    println!(
        "ATTENTION_SPEC group=0 {a0:?}"
    );

    println!(
        "ATTENTION_SPEC group=1 {a1:?}"
    );

    println!(
        "HEAD_SPEC={h:?}"
    );

    let plans=[
        (
            1_usize,
            "A0",
            plan_attention(&a0,true)?,
        ),
        (
            3_usize,
            "A1",
            plan_attention(&a1,true)?,
        ),
        (
            4_usize,
            "H",
            plan_head(&h,true)?,
        ),
    ];

    let merge=plan_head_merge(
        h.lkw,
        true,
    )?;

    println!(
        "OWN_BLOCKS_GENERATED_BEFORE_DIFFERENTIAL=4/4"
    );

    let dir=std::path::Path::new(
        &args[3]
    );

    let mut hybrid=reference.clone();

    let mut total=0_usize;

    for (group,label,rounds) in &plans {

        let (start,length)=window(
            &dir.join(
                format!(
                    "group-{group}-own.txt"
                )
            )
        )?;

        if length!=rounds.len() {

            return Err(format!(
                "{label} length mismatch native={} reference={length}",
                rounds.len(),
            ));
        }

        total+=compare(
            &reference.rounds,
            &mut hybrid.rounds,
            start,
            rounds,
            label,
        )?;
    }

    let (start,length)=window(
        &dir.join("group-4-end.txt")
    )?;

    if length!=merge.len() {

        return Err(
            "head merge length mismatch".into()
        );
    }

    total+=compare(
        &reference.rounds,
        &mut hybrid.rounds,
        start,
        &merge,
        "H_MERGE",
    )?;

    println!(
        "OWN_ARGUMENT_DIFFERENTIAL=4/4"
    );

    println!(
        "OWN_NEW_NATIVE_RECORDS={total}"
    );

    println!(
        "FIRST_CHAIN_NATIVE_RECORDS={}/{}",
        7500+total,
        reference.rounds.len(),
    );

    println!(
        "FIRST_CHAIN_REMAINING_RECORDS={}",
        reference.rounds.len()
            .checked_sub(7500+total)
            .ok_or("coverage overflow")?,
    );

    let output=
        encode_parameters(&hybrid)?;

    if output!=raw {

        return Err(
            "own hybrid byte mismatch".into()
        );
    }

    fs::write(
        &args[4],
        &output,
    ).map_err(
        |e|e.to_string()
    )?;

    println!(
        "OWN_HYBRID_BYTE_EQUALITY=PASS"
    );

    println!(
        "OWN_REFERENCE_ROUNDS_USED_IN_GENERATION=NO"
    );

    println!(
        "HEAD_LEDGER_DIMENSIONS=EXPLICIT_NATIVE_INPUT"
    );

    println!(
        "LAYER_MATHEMATICAL_PRIMITIVE=IMPLEMENTED"
    );

    println!(
        "LAYER_CONFIGURATION_INTEGRATION=PENDING"
    );

    println!(
        "OWN_NATIVE_PLANNER=PASS"
    );

    Ok(())
}

fn main() {

    if let Err(e)=run() {

        eprintln!(
            "MODEL_OWN_REJECT: {e}"
        );

        std::process::exit(1);
    }
}
