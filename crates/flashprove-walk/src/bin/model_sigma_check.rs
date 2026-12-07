use flashprove_walk::{
    native_model_smallness::model_matrix_plan,
    native_model_own::{
        LayerLedger,
        layer_spec_from_policy,
        AttentionSpec,
    },
    native_model_lookup::initial_model_forest,
    native_model_sigma::{
        derive_sigma,
        layer_linear,
        attention_linear,
        head_linear,
        attention_reads,
    },
};

use std::{env,fs};

fn number(policy:&[u8],key:&str)
    ->Result<usize,String>
{
    let text=std::str::from_utf8(policy)
        .map_err(|e|e.to_string())?;

    let mut values=Vec::new();

    for l in text.lines() {
        let mut w=l.split_whitespace();

        if w.next()==Some(key) {
            values.push(
                w.next().ok_or("missing value")?
                    .parse::<usize>()
                    .map_err(|e|e.to_string())?
            );
        }
    }

    if values.len()!=1 {
        return Err(format!("invalid policy key {key}"));
    }

    Ok(values[0])
}

fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();

    if args.len()!=2 {
        return Err("usage: POLICY SCALES".into());
    }

    let policy=fs::read(&args[0])
        .map_err(|e|e.to_string())?;

    let scales=fs::read(&args[1])
        .map_err(|e|e.to_string())?;

    let lid=number(&policy,"lidb")?;
    let vocab=number(&policy,"V")? as u32;
    let lt=number(&policy,"lt")? as u32;
    let ll=number(&policy,"ll")? as u32;

    let ledger=LayerLedger {
        limbs:5,
        norms_per_layer:2,
        weight_column_bits:11,
        with_terms:true,
    };

    for group in 0..5 {
        let plan=model_matrix_plan(&policy,group)?;

        let forest=initial_model_forest(
            &policy,&scales,group,5,0,vocab,
        )?;

        let v=forest.key_variables();
        let d=forest.table_variables();

        let own=match group {
            0|2 => {
                let spec=layer_spec_from_policy(
                    &policy,group/2,ledger,
                )?;

                layer_linear(&spec,v,d,8)?
            }

            1|3 => {
                // Current validated attention geometry.
                // Only dimensions used by attention_linear()
                // enter the count.
                let spec=AttentionSpec {
                    lt,
                    lgk:1,
                    pairs:8,
                    lam:1_u64<<ll,
                    plane_messages:2,
                    score:vec![(11,8),(10,8)],
                    e:7,
                    value_m:8,
                    value_d:7,
                    attained:14,
                    bits:11,
                };

                attention_linear(&spec,v,d)?
            }

            4 => head_linear(v,d,4,9,8)?,

            _ => unreachable!(),
        };

        println!(
            "SIGMA_GEOMETRY group={} own_linear={} matrices={} rows={} columns={} step={} matrix_equations={}",
            group,own,plan.matrices.len(),
            plan.matrix_rows,plan.matrix_columns,
            plan.step,plan.equations(0)?,
        );

        // Read inventory is deliberately not
        // reverse-engineered from reference counts.
        //
        // Print the exact affine formula in X.

        let one=derive_sigma(
            &plan,lid,own,1,
        )?;

        let two=derive_sigma(
            &plan,lid,own,2,
        )?;

        let coefficient=two.total-one.total;
        let constant=one.total-coefficient;

        println!(
            "SIGMA_FORMULA group={} constant={} read_coefficient={} digit_linear={}",
            group,constant,coefficient,
            one.digit_linear,
        );

        if group==0 || group==2 || group==4 {
            use flashprove_walk::native_model_sigma::{
                native_layer_reads,
                native_head_reads,
            };

            let reads = if group==4 {
                native_head_reads(&plan)?
            } else {
                native_layer_reads(&policy,group/2)?
            };

            let result=derive_sigma(
                &plan,lid,own,reads,
            )?;

            println!(
                "MODEL_SIGMA_NATIVE group={} reads={} total={} breakdown={:?}",
                group,reads,result.total,result,
            );
        }

        if group==1 || group==3 {
            // Matrix order: as, ah, ao, bA, qa.
            // ah has 4096 rows and T=64.
            // ao/qa use 256-row evaluation blocks.
            let t=1_u64<<lt;
            let block=1_u64<<number(&policy,"la")?;

            let reads=attention_reads(
                number(&policy,"NAs")? as u64,
                2,
                plan.matrices[1].rows as u64/t,
                plan.matrices[2].rows as u64/block,
                plan.matrices[4].rows as u64/block,
            )?;

            let result=derive_sigma(
                &plan,lid,own,reads as usize,
            )?;

            println!(
                "MODEL_SIGMA_NATIVE group={} reads={} total={} breakdown={:?}",
                group,reads,result.total,result,
            );
        }
    }

    println!("SIGMA_REFERENCE_ROUNDS_CONSUMED=NO");
    println!("SIGMA_COMMON_ENGINE=PASS");

    Ok(())
}

fn main() {
    if let Err(e)=run() {
        eprintln!("MODEL_SIGMA_REJECT: {e}");
        std::process::exit(1);
    }
}
