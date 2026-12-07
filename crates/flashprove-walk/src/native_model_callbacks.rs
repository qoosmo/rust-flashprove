
//! Unified native model callback planning.
//!
//! Configuration adapters reused from validated
//! native mathematical differential drivers.
//! No reference round records are accepted.

use crate::{
    attention_lookup,
    native_model_own::{
        AttentionSpec,
        HeadSpec,
        LayerLedger,
        layer_spec_from_policy,
        plan_layer,
        plan_attention,
        plan_head,
        plan_head_merge,
    },
    native_model_lookup::{
        initial_model_forest,
        plan_forest,
    },
    native_model_smallness::{
        model_matrix_plan,
        plan_smallness,
    },
    native_model_sigma::{
        derive_sigma,
        layer_linear,
        attention_linear,
        attention_reads,
        head_linear,
        native_layer_reads,
        native_head_reads,
        SigmaBreakdown,
    },
    native_req_plan::SubproofInventory,
};

use flashprove_iop::attention_forest::{
    Kind,
    Segment,
};

use flashprove_transcript::first_query::Round;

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

#[derive(Debug, Clone, Copy)]
pub struct CallbackConfiguration {
    pub vocabulary: u32,
    pub lid: usize,
    pub target: u32,
    pub work: u32,
    pub instances: u64,
    pub ledger: LayerLedger,
    pub ledger_lines: u64,
    pub saved: bool,
}

impl CallbackConfiguration {
    /// Current admitted H821 fixture configuration.
    /// Ledger and weight-column dimensions remain
    /// explicit semantic configuration.
    pub fn from_policy(
        policy: &[u8],
    ) -> Result<Self,String> {
        let text=std::str::from_utf8(policy)
            .map_err(|e|e.to_string())?;

        let work:Vec<_>=text.lines()
            .filter_map(|l| {
                let w:Vec<_>=l.split_whitespace().collect();

                if w.len()>=3
                    && w[0]=="work"
                    && w[1]=="smallness"
                {
                    Some(w[2])
                } else {
                    None
                }
            })
            .collect();

        if work.as_slice()!=["0"] {
            return Err(
                "unsupported smallness work configuration".into()
            );
        }

        Ok(Self {
            vocabulary:number(text,"V")?,
            lid:number(text,"lidb")? as usize,
            target:number(text,"sec")?,
            work:0,
            instances:1,
            ledger:LayerLedger {
                limbs:5,
                norms_per_layer:2,
                weight_column_bits:11,
                with_terms:true,
            },
            ledger_lines:8,
            saved:true,
        })
    }
}

pub struct ModelCallbackPlan {
    pub group:usize,
    pub moment0:Vec<Round>,
    pub moment1:Vec<Round>,
    pub moment2:Vec<Round>,
    pub sigma:SigmaBreakdown,
    pub inventory:SubproofInventory,
}

impl ModelCallbackPlan {
    pub fn moment(
        &self,
        index:u32,
    )->Result<&[Round],String> {
        match index {
            0=>Ok(&self.moment0),
            1=>Ok(&self.moment1),
            2=>Ok(&self.moment2),
            _=>Err("invalid model callback moment".into()),
        }
    }

    pub fn records(&self)->usize {
        self.moment0.len()
            +self.moment1.len()
            +self.moment2.len()
    }
}

/// All model round records and relation counts
/// are derived together before frame composition.
pub fn plan_model_callback(
    policy:&[u8],
    scales:&[u8],
    cfg:&CallbackConfiguration,
    group:usize,
    token:u32,
)->Result<ModelCallbackPlan,String> {

    if group>=5 || token>=cfg.vocabulary {
        return Err(
            "invalid callback group or token".into()
        );
    }

    let text=std::str::from_utf8(policy)
        .map_err(|e|e.to_string())?;

    let forest=initial_model_forest(
        policy,
        scales,
        group,
        5,
        token,
        cfg.vocabulary,
    )?;

    let v=forest.key_variables();
    let d=forest.table_variables();

    let mut moment0=plan_forest(
        &forest,cfg.saved,
    )?.rounds;

    let matrices=model_matrix_plan(
        policy,group,
    )?;

    let small=plan_smallness(
        &matrices,
        cfg.lid,
        cfg.target,
        cfg.work,
        cfg.instances,
        cfg.saved,
    )?;

    let moment1=vec![small.rng];

    let mut moment2=small.digits;

    let (own_linear,reads)=match group {
        0|2=>{
            let spec=layer_spec_from_policy(
                policy,group/2,cfg.ledger,
            )?;

            moment0.extend(
                plan_layer(&spec,cfg.saved)?
            );

            (
                layer_linear(
                    &spec,v,d,cfg.ledger_lines,
                )?,
                native_layer_reads(
                    policy,group/2,
                )?,
            )
        }

        1|3=>{
            let spec=attention_spec(
                policy,scales,group/2,
            )?;

            moment0.extend(
                plan_attention(
                    &spec,cfg.saved,
                )?
            );

            if matrices.matrices.len()!=5 {
                return Err(
                    "invalid attention matrix inventory".into()
                );
            }

            let t=1_u64.checked_shl(spec.lt)
                .ok_or("attention token overflow")?;

            let block=1_u64.checked_shl(
                number(text,"la")?
            ).ok_or("attention block overflow")?;

            let ah=matrices.matrices[1].rows as u64;
            let ao=matrices.matrices[2].rows as u64;
            let qa=matrices.matrices[4].rows as u64;

            if ah%t!=0 || ao%block!=0 || qa%block!=0 {
                return Err(
                    "invalid attention functional runs".into()
                );
            }

            let reads=attention_reads(
                u64::from(number(text,"NAs")?),
                spec.score.len() as u64,
                ah/t,
                ao/block,
                qa/block,
            )?;

            (
                attention_linear(&spec,v,d)?,
                usize::try_from(reads)
                    .map_err(
                        |_|"attention read overflow"
                    )?,
            )
        }

        4=>{
            let spec=head_spec(text)?;

            moment0.extend(
                plan_head(&spec,cfg.saved)?
            );

            moment2.extend(
                plan_head_merge(
                    spec.lkw,cfg.saved,
                )?
            );

            (
                head_linear(
                    v,d,
                    spec.row_values,
                    spec.sums,
                    cfg.ledger_lines,
                )?,
                native_head_reads(&matrices)?,
            )
        }

        _=>unreachable!(),
    };

    let sigma=derive_sigma(
        &matrices,
        cfg.lid,
        own_linear,
        reads,
    )?;

    let inventory=sigma.inventory();

    Ok(ModelCallbackPlan {
        group,
        moment0,
        moment1,
        moment2,
        sigma,
        inventory,
    })
}

pub fn plan_model_callbacks(
    policy:&[u8],
    scales:&[u8],
    cfg:&CallbackConfiguration,
    token:u32,
)->Result<Vec<ModelCallbackPlan>,String> {
    (0..5)
        .map(|group| {
            plan_model_callback(
                policy,scales,cfg,group,token,
            )
        })
        .collect()
}
