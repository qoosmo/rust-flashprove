//! Numerical sizing experiment, not a security verdict.

use flashprove_iop::{
    code::Codes,
    shapes::LinShape,
};

use flashprove_transcript::first_query::{
    parse_parameters,
};

use flashprove_walk::{
    native_security_sizing::{
        Settings,
        Load,
        size_group,
        group_holds,
        subsequent_load,
        cs_positions,
        base_positions,
        closeness_error,
    },
    native_shape_plan::StageGeometry,
};

use std::{env,fs};

fn run()->Result<(),String> {

    let args:Vec<String>=
        env::args().skip(1).collect();

    if args.len()!=2 {

        return Err(
            "usage: security_sizing_check POLICY FIRST_PARAMETERS".into()
        );

    }

    let policy=fs::read_to_string(
        &args[0]
    ).map_err(|e|e.to_string())?;

    let lines:Vec<Vec<&str>>=
        policy.lines()
            .map(|l|{
                l.split('#')
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .collect()
            })
            .filter(|l:&Vec<&str>|!l.is_empty())
            .collect();

    let scalar=|name:&str|
        ->Result<u32,String>
    {

        let matches:Vec<_>=lines.iter()
            .filter(|l|l[0]==name)
            .collect();

        if matches.len()!=1
            || matches[0].len()!=2
        {
            return Err(format!(
                "invalid policy item {name}"
            ));
        }

        matches[0][1].parse()
            .map_err(|_|format!(
                "invalid policy integer {name}"
            ))
    };

    let work=|name:&str|
        ->Result<u32,String>
    {

        let matches:Vec<_>=lines.iter()
            .filter(|l| {
                l.len()>=2
                && l[0]=="work"
                && l[1]==name
            })
            .collect();

        if matches.len()!=1
            || matches[0].len()!=5
        {
            return Err(format!(
                "invalid work policy {name}"
            ));
        }

        // REQUEST scope: first column.

        matches[0][2].parse()
            .map_err(|_|format!(
                "invalid work integer {name}"
            ))
    };

    let setting=Settings {
        target:scalar("sec")?,
        samples:u64::from(scalar("answers")?),
        instances:1,
        field_work:work("field")?,
        sample_work:work("sample")?,
        closeness_work:work("closeness")?,
        query_work:work("positions")?,
    };

    setting.validate()?;

    println!("NATIVE_POLICY_SETTINGS={setting:?}");

    let raw=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let first=parse_parameters(&raw)
        .map_err(|e|e.to_string())?;

    let item=|name:&str|
        ->Result<&[u8],String>
    {

        let found:Vec<_>=first.items.iter()
            .filter(|i|i.name==name)
            .collect();

        if found.len()!=1 {
            return Err(format!(
                "invalid parameter item {name}"
            ));
        }

        Ok(&found[0].value)
    };

    let codes=Codes::parse(
        item("codes")?
    ).map_err(|e|format!("{e:?}"))?;

    let shape=LinShape::parse(
        item("the test on the table")?
    ).map_err(|e|format!("{e:?}"))?;

    let stages=shape.test_own.iter()
        .map(|s|StageGeometry::from_stage(
            &codes,*s
        ))
        .collect::<Result<Vec<_>,_>>()?;

    if stages.len()!=3 {
        return Err(
            "fixture requires three stages".into()
        );
    }

    // This is the generic upstream default
    // initial GroupLoad, not yet the exact
    // caller-specific LIN initial load.
    //
    // It is explicitly labelled exploratory.

    let first_load=Load {
        cube_bits:40,
        messages:4,
        batched_rows:1<<20,
    };

    let loads=[
        first_load,
        subsequent_load(
            &stages[0],
            &stages[1],
        )?,
        subsequent_load(
            &stages[1],
            &stages[2],
        )?,
    ];

    let mut analyses=Vec::new();

    for (i,g) in stages.iter().enumerate() {

        let load=&loads[i];

        let a=size_group(
            &setting,g,load,
        )?;

        println!(
            "STAGE_LOAD index={} cube_bits={} messages={} batched_rows={}",
            i,
            load.cube_bits,
            load.messages,
            load.batched_rows,
        );

        println!(
            "STAGE_ANALYSIS index={} m={} agree={:.17e} delta={:.17e} list={:.0} main_count={:.17e} mask_count={:.17e} closeness_bits={:.9}",
            i,
            a.m,
            a.main.agree,
            a.main.delta,
            a.list,
            a.main.count,
            a.mask.count,
            -closeness_error(g,&a).log2(),
        );

        println!(
            "STAGE_M_BOUNDARY index={} current={} next={}",
            i,
            group_holds(
                &setting,g,load,a.m
            ),
            group_holds(
                &setting,g,load,a.m+1
            ),
        );

        analyses.push(a);
    }

    let a=&analyses;

    let t=[
        cs_positions(
            &setting,&a[0],&a[1],1,3
        )?,
        cs_positions(
            &setting,&a[1],&a[2],1,3
        )?,
        base_positions(
            &setting,&a[2]
        )?,
    ];

    let expected=[59_u64,75,73];

    let mut matches=0;

    for i in 0..3 {

        let same=t[i]==expected[i];

        if same {
            matches+=1;
        }

        println!(
            "QUERY_DIFFERENTIAL stage={} native={} reference={} equal={} main_tail={} mask_tail={}",
            i,
            t[i],
            expected[i],
            same,
            stages[i].main.r,
            stages[i].mask.r,
        );

    }

    println!(
        "NUMERICAL_QUERY_COUNTS={},{},{}",
        t[0],t[1],t[2],
    );

    println!(
        "NUMERICAL_QUERY_DIFFERENTIAL={matches}/3"
    );

    println!(
        "INITIAL_LIN_LOAD=GENERIC_EXPLORATORY"
    );

    println!(
        "DIRECTED_ROUNDING=NOT_IMPLEMENTED"
    );

    println!(
        "PRODUCTION_SECURITY_BOUND=NOT_ESTABLISHED"
    );

    Ok(())
}

fn main() {

    if let Err(e)=run() {

        eprintln!(
            "SECURITY_SIZING_REJECT: {e}"
        );

        std::process::exit(1);

    }
}
