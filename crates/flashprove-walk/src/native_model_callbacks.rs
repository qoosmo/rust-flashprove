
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
        plan_forest,
    },
    native_model_smallness::{
        model_geometry,
        plan_smallness,
    },
    native_model_sigma::{
        derive_sigma,
        layer_linear,
        attention_linear,
        head_linear,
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
    lkw:u32,
)->Result<HeadSpec,String> {

    Ok(HeadSpec {

        lt:number(policy,"lt")?,

        lpd:clog2(
            number(policy,"d")?
        )?,

        lkw,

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
                weight_column_bits:crate::native_lin_geometry::TableGeometry::from_policy(policy)?.k_col,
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

    let topology=crate::native_first_metadata::SegmentTopology::from_policy(policy)?;
    let desc=topology.segments.get(group).ok_or("invalid callback group")?;
    use crate::native_first_metadata::SegmentKind;
    if token>=cfg.vocabulary {
        return Err(
            "invalid callback group or token".into()
        );
    }

    let text=std::str::from_utf8(policy)
        .map_err(|e|e.to_string())?;

    let geometry=model_geometry(policy,scales,group,token)?;
    let forest=&geometry.forest;
    let v=forest.key_variables();
    let d=forest.table_variables();
    let mut moment0=plan_forest(forest,cfg.saved)?.rounds;
    let matrices=&geometry.plan;

    let small=plan_smallness(
        matrices,
        cfg.lid,
        cfg.target,
        cfg.work,
        cfg.instances,
        cfg.saved,
    )?;

    let moment1=vec![small.rng];

    let mut moment2=small.digits;

    let own_linear=match desc.kind {
        SegmentKind::Layer=>{
            let spec=layer_spec_from_policy(
                policy,desc.group,cfg.ledger,
            )?;

            moment0.extend(
                plan_layer(&spec,cfg.saved)?
            );

            layer_linear(&spec,v,d,cfg.ledger_lines)?
        }

        SegmentKind::Attention=>{
            let spec=attention_spec(
                policy,scales,desc.group,
            )?;

            moment0.extend(
                plan_attention(
                    &spec,cfg.saved,
                )?
            );

            attention_linear(&spec,v,d)?
        }
        SegmentKind::Head=>{
            let spec=head_spec(text,cfg.ledger.weight_column_bits)?;

            moment0.extend(
                plan_head(&spec,cfg.saved)?
            );

            moment2.extend(
                plan_head_merge(
                    spec.lkw,cfg.saved,
                )?
            );

            head_linear(v,d,spec.row_values,spec.sums,cfg.ledger_lines)?
        }
    };

    let sigma=derive_sigma(
        matrices,
        cfg.lid,
        own_linear,
        geometry.reads,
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
    let topology=crate::native_first_metadata::SegmentTopology::from_policy(policy)?;
    (0..topology.segments.len())
        .map(|group| {
            plan_model_callback(
                policy,scales,cfg,group,token,
            )
        })
        .collect()
}
