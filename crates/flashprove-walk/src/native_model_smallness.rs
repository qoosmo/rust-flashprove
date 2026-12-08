//! Native smallness transcript geometry.
//!
//! Reuses the existing matrix Plan and
//! the mathematical lookup planner.
//!
//! Does not consume reference round records.
//!
//! Head matrix dimensions are still explicit
//! fixture inputs at this checkpoint.

use flashprove_iop::{
    model_plan::ModelPlan,
    smallness::{Matrix, Plan},
};

use flashprove_transcript::first_query::Round;

use crate::native_model_lookup::{
    LookupSpec,
    plan_lookup,
};

use crate::model_smallness_forest::Geometry;

#[derive(Debug, Clone)]
pub struct SmallnessRoundPlan {

    pub columns: usize,

    pub rows: usize,

    pub tau: usize,

    pub digit_v: usize,

    pub digit_d: usize,

    pub rng: Round,

    pub digits: Vec<Round>,
}

pub(crate) fn policy_number(
    policy: &[u8],
    key: &str,
) -> Result<usize,String> {

    let text = std::str::from_utf8(policy)
        .map_err(|e| e.to_string())?;

    let mut values = Vec::new();

    for line in text.lines() {

        let words: Vec<_> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();

        if words.first() == Some(&key) {

            if words.len() != 2 {

                return Err(format!(
                    "invalid policy field {key}"
                ));
            }

            values.push(
                words[1].parse::<usize>()
                    .map_err(|e| e.to_string())?
            );
        }
    }

    if values.len() != 1 {

        return Err(format!(
            "missing or duplicate policy field {key}"
        ));
    }

    Ok(values[0])
}

/// Current model's RNG geometry.
///
/// The request scope's instance count is
/// supplied explicitly. Work is the smallness
/// proof-of-work setting, not query work.
pub fn combinations(
    target: u32,
    work: u32,
    instances: u64,
) -> Result<usize,String> {

    if target == 0
        || instances == 0
    {
        return Err(
            "invalid RNG security setting".into()
        );
    }

    let extra = if instances <= 1 {

        0

    } else {

        64 - (instances-1).leading_zeros()

    };

    let n = target
        .saturating_sub(work)
        .checked_add(extra)
        .ok_or("RNG combination overflow")?;

    if n == 0 {

        return Err(
            "zero RNG combinations".into()
        );
    }

    Ok(n as usize)
}

/// Construct a physical RNG record.
pub fn plan_rng(
    columns: usize,
    tau: usize,
    work: u32,
) -> Result<Round,String> {

    if columns == 0 || tau == 0 {

        return Err(
            "empty RNG geometry".into()
        );
    }

    let trits = u64::try_from(columns)
        .map_err(|_| "RNG column overflow")?
        .checked_mul(
            u64::try_from(tau)
                .map_err(|_| "RNG tau overflow")?
        )
        .ok_or("RNG trit overflow")?;

    if trits > u64::MAX-31 {

        return Err(
            "RNG packing overflow".into()
        );
    }

    Ok(Round {

        name: "RNG".into(),

        count: 1,

        work: u64::from(work),

        message_bytes: 0,

        roots: 0,

        answers: 0,

        draw_e: 0,

        nonzero: 0,

        positions: 0,

        log_n: 0,

        trits,

        rows: 0,
    })
}

/// Generate both smallness transcript parts.
///
/// The mathematical matrix inventory is the
/// input; reference RNG records and lookup
/// dimensions are not accepted.
pub fn plan_smallness(
    matrices: &Plan,
    lid: usize,
    target: u32,
    work: u32,
    instances: u64,
    saved: bool,
) -> Result<SmallnessRoundPlan,String> {

    let tau = combinations(
        target,
        work,
        instances,
    )?;

    if tau != matrices.tau {

        return Err(
            "RNG policy/matrix tau mismatch".into()
        );
    }

    let rng = plan_rng(
        matrices.matrix_columns,
        tau,
        work,
    )?;

    if rng.trits !=
        matrices.trit_count()? as u64
    {

        return Err(
            "RNG matrix trit mismatch".into()
        );
    }

    let g = Geometry::from_shape(
        matrices.matrix_rows,
        tau,
        lid,
    )?;

    let v = u32::try_from(g.v)
        .map_err(|_| "digit key dimension overflow")?;

    let d = u32::try_from(g.d)
        .map_err(|_| "digit table dimension overflow")?;

    // Two digit calls: low and high.
    // Consequently the shifted union is used.

    let spec = LookupSpec::forest(
        v,
        d,
        true,
    );

    let digits = plan_lookup(
        &spec,
        saved,
    )?.rounds;

    Ok(SmallnessRoundPlan {

        columns: matrices.matrix_columns,

        rows: matrices.matrix_rows,

        tau,

        digit_v: g.v,

        digit_d: g.d,

        rng,

        digits,
    })
}

/// Construct the matrix inventory through
/// existing native geometry implementations.
///
/// Current scope: the H821 five-segment model.
///
/// Head matrix dimensions and the b-family
/// column counts are explicit fixture inputs.
/// They are not inferred from reference
/// transcript round records.
pub fn model_matrix_plan(
    policy: &[u8],
    group: usize,
) -> Result<Plan,String> {

    let tau = policy_number(
        policy,
        "tau",
    )?;

    if tau != 128 {

        return Err(
            "unsupported model tau".into()
        );
    }

    match group {

        0 | 2 => {

            let model = ModelPlan::reference(
                policy,
                group/2,
            )?;

            model.validate_coverage()?;

            let (plan, _) =
                crate::model_smallness::geometry(
                    &model,
                    policy,
                    2048,
                )?;

            Ok(plan)
        }

        1 | 3 => {

            let model = ModelPlan::reference(
                policy,
                group/2,
            )?;

            model.validate_coverage()?;

            let qa = &model.matrices[3];

            let (plan, _) =
                crate::attention_smallness::geometry(
                    policy,
                    qa.rows as usize,
                    qa.columns as usize,
                    1024,
                )?;

            Ok(plan)
        }

        4 => {

            // Existing head geometry fixture:
            //
            // head_lookup.rs:
            // head_u3_allocation_exact().
            //
            // This is an explicit matrix
            // inventory, not reference round
            // reconstruction.

            let dimensions = [

                (16384,20),

                (4096,16),

                (4096,2),

                (8192,1536),

                (8192,20),
            ];

            Plan::new(
                dimensions.into_iter()
                    .map(|(rows,columns)| {

                        Matrix {
                            rows,
                            columns,
                        }

                    })
                    .collect(),
                tau,
            )
        }

        _ => Err(
            "unsupported model group".into()
        ),
    }
}

/// Policy-derived model geometry shared by physical packing and callback construction.
/// The public layout is NOT an input. Existing mathematical forest/matrix constructors
/// are reused; only the previously fixture-specific dimensions are generalized.
pub struct ModelGeometry {
    pub plan: Plan,
    pub forest: flashprove_iop::lookup_forest::Forest,
    pub u3: usize,
    pub reads: usize,
}

pub fn model_geometry(policy:&[u8], scales:&[u8], group:usize, token:u32)
    ->Result<ModelGeometry,String> {
    let topology=crate::native_first_metadata::SegmentTopology::from_policy(policy)?;
    let desc=topology.segments.get(group).ok_or("model geometry group")?;
    let n=|key|policy_number(policy,key);
    let t=1_usize.checked_shl(n("lt")? as u32).ok_or("model tokens")?;
    let block=1_usize.checked_shl(n("la")? as u32).ok_or("model block")?;
    if block<t || block%t!=0 || n("tau")?!=128 {return Err("unsupported model geometry".into());}
    let s2=block/t;
    use crate::native_first_metadata::SegmentKind;
    match desc.kind {
        SegmentKind::Layer=>{
            let model=ModelPlan::reference(policy,desc.group)?;
            model.validate_coverage()?;
            let forest=crate::lookup_public::reconstruct(policy)?;
            let b=forest.plane_columns(n("lmb")? as u32)? as usize;
            let (plan,_)=crate::model_smallness::geometry(&model,policy,b)?;
            let u3=usize::try_from(model.total).map_err(|_|"layer U3 overflow")?;
            let reads=crate::model_smallness_claims::functional_read_count(&model)?;
            Ok(ModelGeometry{plan,forest,u3,reads})
        },
        SegmentKind::Attention=>{
            let model=ModelPlan::reference(policy,desc.group)?;
            let qa=model.matrices[3];
            let a=crate::attention_lookup::reconstruct(policy,scales,desc.group)?;
            let b=a.forest.plane_columns(n("lmbA")? as u32)? as usize;
            let (plan,_)=crate::attention_smallness::geometry(policy,qa.rows as usize,qa.columns as usize,b)?;
            let nas=n("NAs")?;
            if nas!=1 || plan.matrices.len()!=nas+4 {return Err("unsupported attention parts".into());}
            use flashprove_iop::attention_forest::{Kind,Segment};
            let nkf=a.calls.iter().filter(|c|c.kind==Kind::KFD).map(|c| {
                [Segment::FM,Segment::FD].iter().filter(|&&s| c.pieces.iter().any(|p|p.segment==s)).count()
            }).sum::<usize>();
            let m=&plan.matrices;
            // AFork::tableWords() / WPE; every feature vector lives in E.
            if m[nas].rows%t!=0 || m[nas+1].rows%block!=0 || m[nas+3].rows%block!=0 {
                return Err("attention functional run geometry".into());
            }
            let u3=3*m[0].columns*nas+(nkf+6)*m[nas].columns*(m[nas].rows/t)
                +m[nas+1].columns*(m[nas+1].rows/block)
                +(2*nkf+5)*m[nas+3].columns*(m[nas+3].rows/block)+3*b;
            let reads=usize::try_from(crate::native_model_sigma::attention_reads(nas as u64,nkf as u64,
                (m[nas].rows/t) as u64,(m[nas+1].rows/block) as u64,(m[nas+3].rows/block) as u64)?)
                .map_err(|_|"attention read overflow")?;
            Ok(ModelGeometry{plan,forest:a.forest,u3,reads})
        },
        SegmentKind::Head=>{
            let model=ModelPlan::reference(policy,topology.layer_groups-1)?;
            let h=crate::head_lookup::reconstruct(policy,token,n("V")? as u32)?;
            let g=&h.geometry;
            let parts=n("NHf")?;
            let mat=|rows:u64,columns:u64|Matrix{rows:rows as usize,columns:columns as usize};
            let mut matrices=vec![mat(g.m,g.k);parts];
            matrices.extend([mat(g.md,g.kd),mat(g.mr,g.kr),mat(1_u64<<n("lmbH")?,g.kb),mat(model.border.rows,model.border.columns)]);
            let plan=Plan::new(matrices,n("tau")?)?;
            if g.m as usize%block!=0 || model.border.rows as usize%block!=0 || g.md as usize%t!=0 || g.mr as usize%t!=0 {
                return Err("head functional run geometry".into());
            }
            // vf_output_head_plan.inc: nU[2] and readsH.
            let u3=2*(g.filled as usize/s2)+2*(model.border.filled as usize/s2)
                +2*g.fill_d as usize+6*g.fill_r as usize+3*g.kb as usize;
            let reads=2*parts*(g.m as usize/block)+2*(g.md as usize/t)+6*(g.mr as usize/t)+3+2*(model.border.rows as usize/block);
            Ok(ModelGeometry{plan,forest:h.forest,u3,reads})
        },
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn rng_security_combinations() {

        assert_eq!(
            combinations(128,0,1).unwrap(),
            128,
        );

        assert_eq!(
            combinations(128,20,1).unwrap(),
            108,
        );

        assert_eq!(
            combinations(128,20,3).unwrap(),
            110,
        );
    }

    #[test]
    fn zero_instances_rejected() {

        assert!(
            combinations(128,0,0).is_err()
        );
    }

    #[test]
    fn zero_combinations_rejected() {

        assert!(
            combinations(128,128,1).is_err()
        );
    }

    #[test]
    fn rng_record_geometry() {

        let r = plan_rng(
            3099,
            128,
            0,
        ).unwrap();

        assert_eq!(r.name,"RNG");
        assert_eq!(r.trits,396672);
        assert_eq!(r.count,1);
        assert_eq!(r.draw_e,0);
        assert_eq!(r.message_bytes,0);
        assert_eq!(r.work,0);
    }

    #[test]
    fn empty_rng_geometry_rejected() {

        assert!(
            plan_rng(0,128,0).is_err()
        );

        assert!(
            plan_rng(1,0,0).is_err()
        );
    }

    #[test]
    fn ordinary_digit_forest_count() {

        let p = plan_lookup(
            &LookupSpec::forest(
                24,11,true,
            ),
            true,
        ).unwrap();

        assert_eq!(p.rounds.len(),659);
    }

    #[test]
    fn attention_digit_forest_count() {

        let p = plan_lookup(
            &LookupSpec::forest(
                23,11,true,
            ),
            true,
        ).unwrap();

        assert_eq!(p.rounds.len(),632);
    }

    #[test]
    fn wrong_tau_rejected() {

        let p = Plan::new(
            vec![Matrix {
                rows:65536,
                columns:1,
            }],
            128,
        ).unwrap();

        assert!(
            plan_smallness(
                &p,
                24,
                127,
                0,
                1,
                true,
            ).is_err()
        );
    }
}
