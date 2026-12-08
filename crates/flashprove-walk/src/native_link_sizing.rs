//! Autonomous LINK sizing.
//!
//! Anchor: later-test agreement bound.
//! Leaf: one-time-test agreement bound.
//! Both use the ONCE query security setting.

use crate::native_recorded_table::{
    TableSecurity,
    derive as derive_table,
    proximity,
};

use crate::native_interval::{
    Interval,
    Decision,
    error_goal,
    query_decision,
};

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct LinkColumns {
    pub first:u64,
    pub further:u64,
    pub batched_rows:u64,
    pub answers:u64,
    pub samples:u64,
}

fn words<'a>(
    text:&'a str,
    prefix:&[&str],
)->Result<Vec<&'a str>,String> {
    let mut result=None;

    for line in text.lines() {
        let w:Vec<_>=line
            .split_whitespace()
            .collect();

        if w.starts_with(prefix) {
            if result.is_some() {
                return Err(format!(
                    "duplicate policy line {prefix:?}"
                ));
            }

            result=Some(
                w[prefix.len()..].to_vec()
            );
        }
    }

    result.ok_or_else(||format!(
        "missing policy line {prefix:?}"
    ))
}

fn scalar(
    text:&str,
    name:&str,
)->Result<u64,String> {
    let w=words(text,&[name])?;

    if w.len()!=1 {
        return Err(format!(
            "invalid scalar policy {name}"
        ));
    }

    w[0].parse::<u64>()
        .map_err(|e|e.to_string())
}

fn minimum_positions(
    agree:Interval,
    target:Interval,
)->Result<u64,String> {
    let zero=Interval::exact(0.0)?;

    for t in 1..=4096_u64 {
        let verdict=query_decision(
            agree,t,zero,target
        )?;

        if verdict==Decision::Proven {
            return Ok(t);
        }

        if verdict!=Decision::Disproven {
            return Err(format!(
                "unresolved LINK query boundary at {t}"
            ));
        }
    }

    Err(
        "LINK query budget exceeds supported limit".into()
    )
}

pub fn batched_rows(
    first:u64,
    further:u64,
    answers:u64,
    samples:u64,
)->Result<u64,String> {
    if first==0
        ||further==0
        ||answers==0
        ||samples==0
    {
        return Err(
            "LINK: empty relation geometry".into()
        );
    }

    answers.checked_mul(2)
        .and_then(|x|x.checked_add(first))
        .and_then(|x|x.checked_add(further))
        .and_then(|x|x.checked_add(1))
        .and_then(|x|
            samples.checked_mul(2)
                .and_then(|y|x.checked_add(y))
        )
        .ok_or_else(||
            "LINK: relation count overflow".into()
        )
}

pub fn derive_columns(
    policy:&[u8],
)->Result<LinkColumns,String> {
    let text=std::str::from_utf8(policy)
        .map_err(|e|e.to_string())?;

    let table=TableSecurity::from_policy(policy)?;

    let recorded=derive_table(policy)?;

    let work=words(
        text,&["work","positions"]
    )?;

    if work.len()!=3 {
        return Err(
            "LINK: invalid query work policy".into()
        );
    }

    let once_work=work[2].parse::<u32>()
        .map_err(|e|e.to_string())?;

    let target=error_goal(
        table.target,
        once_work,
        1,
    )?;

    // Same table code, but distinct certified
    // proximity parameters for the two sides.

    let later=proximity(
        &table,recorded.later.m
    )?;

    let once=proximity(
        &table,recorded.once.m
    )?;

    let first=minimum_positions(
        later.agree,target
    )?;

    let further=minimum_positions(
        once.agree,target
    )?;

    let answers=scalar(text,"answers")?;
    let samples=answers;

    let rows=batched_rows(
        first,further,answers,samples
    )?;

    Ok(LinkColumns {
        first,
        further,
        batched_rows:rows,
        answers,
        samples,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_batched_row_formula() {
        assert_eq!(
            batched_rows(40,51,1,1).unwrap(),
            96
        );

        assert_eq!(
            batched_rows(40,51,2,3).unwrap(),
            102
        );
    }

    #[test]
    fn link_invalid_row_geometry() {
        assert!(
            batched_rows(0,51,1,1).is_err()
        );

        assert!(
            batched_rows(u64::MAX,51,1,1)
                .is_err()
        );
    }
}

use flashprove_iop::{
    code::{Code,Codes},
    shapes::IoppStage,
};

use crate::{
    native_shape_plan::StageGeometry,
    native_security_sizing::{
        Settings,Load,size_group,positions,
    },
    native_stage_sizing::{
        SizedTest,solve_test,
    },
    native_code_inventory::{
        stage_choices,allocate_test,
    },
    native_proximity_certificate::{
        analyse as interval_analyse,
        group_errors,group_decisions,
    },
};

pub struct LinkSized {
    pub columns:LinkColumns,
    pub folded_rows:u64,
    pub cut:u64,
    pub test:SizedTest,
    pub codes:Codes,
    pub stages:Vec<IoppStage>,
}

fn once_work(
    text:&str,
    name:&str,
)->Result<u32,String> {
    let w=words(text,&["work",name])?;

    if w.len()!=3 {
        return Err(
            "LINK: invalid work setting".into()
        );
    }

    w[2].parse::<u32>()
        .map_err(|e|e.to_string())
}

pub fn derive_joint(
    policy:&[u8],
)->Result<LinkSized,String> {

    let text=std::str::from_utf8(policy)
        .map_err(|e|e.to_string())?;

    let columns=derive_columns(policy)?;

    let settings=Settings {
        target:u32::try_from(scalar(text,"sec")?)
            .map_err(|_|"invalid target")?,
        samples:columns.samples,
        instances:1,
        field_work:once_work(text,"field")?,
        sample_work:once_work(text,"sample")?,
        closeness_work:once_work(text,"closeness")?,
        query_work:once_work(text,"positions")?,
    };

    settings.validate()?;

    let w=words(
        text,&["group","once-folded"]
    )?;

    if w.len()!=5 ||w[0]!="1" {
        return Err(
            "LINK: unsupported group policy".into()
        );
    }

    let logs=w[1..].iter()
        .map(|x|x.parse::<u32>()
            .map_err(|e|e.to_string()))
        .collect::<Result<Vec<_>,_>>()?;

    let table=crate::native_model_identity
        ::public_shape(policy)?;

    let pow=|n:u32| {
        1_u64.checked_shl(n)
            .ok_or("LINK: code size overflow".to_string())
    };

    // This checkpoint is restricted to the
    // accepted H821 profile.
    //
    // General profile packing remains a
    // separate obligation.

    if logs!=[17,15,13,6]
        ||table.v!=8
        ||table.code.ell!=524288
        ||columns.samples!=1
        ||columns.answers!=1
    {
        return Err(
            "LINK: unsupported table geometry".into()
        );
    }

    let ell=pow(logs[1])?;
    let ell_zk=pow(logs[3])?;

    // The physical folded-row packing must
    // be checked against the upstream shape.
    // For the supported profile: 16 rows.



// Source: FoldeqShape::tail_first(),
// FoldeqShape::entries(), lin_rows_of().
//
// The equality cut excludes the table pads,
// but the folded oracle carries the complete
// message AND the aligned random tail.

let step=table.code.r.max(1)
    .checked_next_power_of_two()
    .ok_or("LINK: tail alignment overflow")?;

let tail_first=table.code.ell
    .checked_add(step-1)
    .ok_or("LINK: tail offset overflow")?
    /step*step;

let folded_entries=tail_first
    .checked_add(table.code.r)
    .ok_or("LINK: folded entries overflow")?;

let entries=folded_entries
    .checked_add(columns.samples)
    .ok_or("LINK: sample pad overflow")?;

let folded_rows=entries
    .checked_add(ell-1)
    .ok_or("LINK: folded packing overflow")?
    /ell;

println!("LINK_TAIL_ALIGNMENT={step}");
println!("LINK_TAIL_FIRST={tail_first}");
println!("LINK_FOLDED_ENTRIES={folded_entries}");
println!("LINK_ENTRIES_WITH_SAMPLE_PAD={entries}");
println!("LINK_FOLDED_ROWS_DERIVED={folded_rows}");

let k=1+crate::native_wf_geometry
        ::ceil_log2(folded_rows)?;

    let mut geometry=StageGeometry {
        stage:IoppStage {
            code:0,
            mask_code:0,
            k,
            h:0,
        },
        main:Code {
            log_n:logs[0],
            ell,
            r:0,
        },
        mask:Code {
            log_n:logs[2],
            ell:ell_zk,
            r:0,
        },
    };

    let load=Load {
        cube_bits:geometry.cube_bits()?,
        messages:2,
        batched_rows:columns.batched_rows,
    };

    println!(
        "LINK_INITIAL_GEOMETRY={geometry:?}"
    );

    println!("LINK_NUMERICAL_LOAD={load:?}");

    let goal=2_f64.powi(
        settings.query_work as i32
        -settings.target as i32
    );

    let margin=2_f64.powi(
        -(settings.target as i32)-30
    );

    let mut t=0_u64;
    let mut settled=None;

    for turn in 0..32 {

        geometry.main.r=t;
        geometry.mask.r=t;

        if !geometry.main.ok()
            ||!geometry.mask.ok()
        {
            return Err(
                "LINK: random tail exceeds code".into()
            );
        }

        let a=size_group(
            &settings,&geometry,&load
        )?;

        let required=positions(
            a.main.agree,
            goal,
            margin,
        ).ok_or(
            "LINK: query sizing failed"
        )?;

        if required==0 ||required>1_000_000 {
            return Err(
                "LINK: invalid query budget".into()
            );
        }

        let next=t.max(required);

        println!(
            "LINK_ITERATION turn={turn} old={t} required={required} next={next} m={} agree={:.17e}",
            a.m,a.main.agree
        );

        if next==t {
            settled=Some(a.m);
            break;
        }

        t=next;
    }

    let m=settled.ok_or(
        "LINK: fixed point did not settle"
    )?;

    // Independent interval certification of
    // the final group and its query budget.

    let a=interval_analyse(
        &geometry,m
    )?;

    let decisions=group_decisions(
        &settings,
        group_errors(
            &settings,&geometry,&load,&a
        )?,
    )?;

    if decisions.iter().any(
        |x|*x!=Decision::Proven
    ) {
        return Err(format!(
            "LINK: unresolved group bounds {decisions:?}"
        ));
    }

    let next_m=m.checked_add(1)
        .ok_or("LINK: Johnson overflow")?;

    let adjacent=interval_analyse(
        &geometry,next_m
    )?;

    let adjacent_decisions=group_decisions(
        &settings,
        group_errors(
            &settings,&geometry,&load,&adjacent
        )?,
    )?;

    if !adjacent_decisions.contains(
        &Decision::Disproven
    ) {
        return Err(
            "LINK: adjacent Johnson rejection unresolved".into()
        );
    }

    let target=error_goal(
        settings.target,
        settings.query_work,
        1,
    )?;

    let extra=Interval::pow2(
        -(settings.target as i32)-30
    )?;

    if query_decision(
        a.main.agree,t,extra,target
    )?!=Decision::Proven {
        return Err(
            "LINK: query bound not certified".into()
        );
    }

    println!("LINK_INITIAL_POSITIONS={t}");
    println!("LINK_INITIAL_JOHNSON_M={m}");

    println!(
        "LINK_INITIAL_MAIN_TAIL={}",
        geometry.main.r
    );

    println!(
        "LINK_INITIAL_MASK_TAIL={}",
        geometry.mask.r
    );

    println!("LINK_GROUP_BOUND_CERTIFIED=PASS");
    println!("LINK_JOHNSON_BOUNDARY_CERTIFIED=PASS");
    println!("LINK_QUERY_BOUND_CERTIFIED=PASS");
    println!("LINK_NATIVE_FIXED_POINT=PASS");

    let choices=stage_choices(
        text,"once-folded"
    )?;

    let test=solve_test(
        &settings,
        geometry,
        t,m,
        &choices,
    )?;

    if test.stages.len()!=3 {
        return Err(
            "LINK: unexpected stage count".into()
        );
    }

    for (i,stage) in test.stages.iter()
        .enumerate()
    {
        println!(
            "LINK_STAGE index={i} geometry={:?} positions={} m={} r_ood={}",
            stage.geometry,
            stage.positions,
            stage.m,
            stage.r_ood
        );
    }

    println!("LINK_QUERIES={:?}",test.queries);

    // Independent LINK code namespace.
    // No KEY-specific codes are inherited.

    let mut codes=Codes {
        base:Vec::new(),
        mask:Vec::new(),
    };

    let stages=allocate_test(
        &mut codes,&test
    )?;

    for (i,stage) in stages.iter()
        .enumerate()
    {
        let g=StageGeometry::from_stage(
            &codes,*stage
        )?;

        let expected=&test.stages[i].geometry;

        if format!("{:?}",g.main)
            !=format!("{:?}",expected.main)
            ||format!("{:?}",g.mask)
            !=format!("{:?}",expected.mask)
            ||g.stage.k!=expected.stage.k
            ||g.stage.h!=expected.stage.h
        {
            return Err(
                "LINK: allocated stage mismatch".into()
            );
        }

        println!(
            "LINK_ALLOCATED_STAGE index={i} code={} mask_code={} k={} h={}",
            stage.code,
            stage.mask_code,
            stage.k,
            stage.h
        );
    }

    println!(
        "LINK_BASE_CODES={}",codes.base.len()
    );

    println!(
        "LINK_MASK_CODES={}",codes.mask.len()
    );

    println!("LINK_STAGE_ALLOCATION=PASS");

    // The cut is taken from the existing
    // table shape's public message geometry.


let pads=3_u64.checked_mul(columns.answers)
    .ok_or("LINK: pad count overflow")?;

let cut=table.code.ell.checked_sub(pads)
    .ok_or("LINK: invalid table cut")?;

if cut==0 {
    return Err("LINK: empty equality cut".into());
}


    Ok(LinkSized {
        columns,
        folded_rows,
        cut,
        test,
        codes,
        stages,
    })
}

/// Serialize the public LINK shape.
/// Source: blocks/iop/link.h::public_bytes.
pub fn shape_bytes(
    policy:&[u8],
    sized:&LinkSized,
)->Result<Vec<u8>,String> {

    let table=crate::native_model_identity
        ::public_shape(policy)?;

    if sized.stages.len()<2 {
        return Err(
            "LINK: incomplete stage inventory".into()
        );
    }

    fn put(out:&mut Vec<u8>,x:u64) {
        out.extend_from_slice(
            &x.to_le_bytes()
        );
    }

    let mut out=Vec::new();

    // IndexShape public fields.
    // Distances are not serialized.

    for value in [
        u64::from(table.code.log_n),
        table.code.ell,
        table.code.r,
        u64::from(table.v),
        table.answers as u64,
        table.salt_bytes as u64,
    ] {
        put(&mut out,value);
    }

    put(&mut out,sized.columns.first);
    put(&mut out,sized.columns.further);

    let first=&sized.stages[0];

    put(&mut out,first.code as u64);
    put(&mut out,first.mask_code as u64);

    put(&mut out,sized.folded_rows);

    put(&mut out,1); // rows_high
    put(&mut out,0); // leaf_class
    put(&mut out,1); // masks_ahead

    // Subsequent IOPP stages.

    let later=&sized.stages[1..];

    put(&mut out,later.len() as u64);

    for stage in later {
        for value in [
            stage.code as u64,
            stage.mask_code as u64,
            u64::from(stage.k),
            u64::from(stage.h),
        ] {
            put(&mut out,value);
        }
    }

    put(&mut out,1); // masks_ride

    Ok(out)
}

/// Derive the complete LINK parameter object.
/// No proof or reference parameter bytes are inputs.
pub fn derive_parameters(
    policy:&[u8],
    layout:&[u8],
    scales:&[u8],
)->Result<Vec<u8>,String> {

    use flashprove_transcript::first_query::{
        Parameters,Round,Item,
    };

    use crate::{
        native_shared_plan::sized_iopp_rounds,
        native_parameters::encode_parameters,
        native_model_identity::{
            configuration,public_shape,
        },
    };

    let sized=derive_joint(policy)?;

    let text=std::str::from_utf8(policy)
        .map_err(|e|e.to_string())?;

    let table=public_shape(policy)?;

    let settings=Settings {
        target:u32::try_from(scalar(text,"sec")?)
            .map_err(|_|"invalid target")?,
        samples:sized.columns.samples,
        instances:1,
        field_work:once_work(text,"field")?,
        sample_work:once_work(text,"sample")?,
        closeness_work:once_work(text,"closeness")?,
        query_work:once_work(text,"positions")?,
    };

    settings.validate()?;

    fn blank(name:&str)->Round {
        Round {
            name:name.into(),
            count:1,
            work:0,
            message_bytes:0,
            roots:0,
            answers:0,
            draw_e:0,
            nonzero:0,
            positions:0,
            log_n:0,
            trits:0,
            rows:0,
        }
    }

    fn bits(n:u64)->u64 {
        u64::from(
            u64::BITS-n.saturating_sub(1).leading_zeros()
        )
    }

    let mut rounds=Vec::new();

    let entry_bits=bits(table.code.ell);

    // 0. Stored table RECORD.
    let mut r=blank("RECORD");
    r.draw_e=sized.columns.answers*(entry_bits+1);
    r.nonzero=sized.columns.answers;
    rounds.push(r);

    // 1. Common table folding point.
    let mut r=blank("LINK point");
    r.draw_e=u64::from(table.v);
    r.work=u64::from(settings.field_work);
    rounds.push(r);

    // 2. Both folded rows and the first
    // fold mask share one commitment tree.
    let g=&sized.test.stages[0].geometry;

    let main_bits=bits(g.main.ell)
        +bits(sized.folded_rows);

    let mask_bits=bits(g.mask.ell);

    let cube_bits=main_bits.max(mask_bits);

    let mut r=blank("SEND seed");
    r.roots=1;
    r.message_bytes=32;
    r.draw_e=settings.samples*(cube_bits+1);
    r.nonzero=settings.samples;
    r.work=u64::from(settings.sample_work);
    rounds.push(r);

    // 3. One answer for each folded oracle.
    let mut r=blank("SEND answer");
    r.answers=2*settings.samples;
    r.message_bytes=24*r.answers;
    rounds.push(r);

    // 4. One draw, two separate column lists.
    let mut r=blank("LINK");
    r.positions=sized.columns.first
        +sized.columns.further;
    r.log_n=u64::from(table.code.log_n);

    // H821's position-round work is the
    // existing plan's 32-byte nonce work
    // field when positions work is enabled.
    // This is checked by the differential.
    r.work=if settings.query_work==0 {0} else {32};

    rounds.push(r);

    // 5. Equality comparison point.
    let mut r=blank("LINK phi");
    r.draw_e=entry_bits;
    r.work=u64::from(settings.field_work);
    rounds.push(r);

    // 6 onward: BAT, FOLD, CS and BASE.
    // The first mask was already sent.
    rounds.extend(
        sized_iopp_rounds(
            &sized.test,
            &settings,
            sized.columns.batched_rows,
            0,
        )?
    );

    let config=configuration(
        policy,layout,scales
    )?;

    let params=Parameters {
        field:2,
        hash:1,
        salt_bytes:table.salt_bytes as u64,
        nonce_bytes:8,
        position_bytes:0,
        samples:settings.samples,
        saved:sized.columns.answers,
        rounds,
        items:vec![
            Item {
                name:"configuration".into(),
                value:config.to_vec(),
            },
            Item {
                name:"codes".into(),
                value:sized.codes.to_bytes(),
            },
            Item {
                name:"the link".into(),
                value:shape_bytes(policy,&sized)?,
            },
        ],
    };

    encode_parameters(&params)
}
