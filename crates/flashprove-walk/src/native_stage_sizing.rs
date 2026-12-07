//! Native subsequent-stage IOPP sizing.
//!
//! Scope:
//! Goldilocks, single-slot masked IOPP.
//!
//! The next-stage code lengths and folding
//! dimensions are structural inputs.
//! Message dimensions and randomness tails
//! are reconstructed independently.
//!
//! Intermediate iterations use numerical
//! candidates; final bounds are interval
//! certified. No production authorization.

use flashprove_iop::{
    code::Code,
    shapes::IoppStage,
};

use crate::native_shape_plan::StageGeometry;

use crate::native_security_sizing::{
    Settings,
    Load,
    Word,
    largest_m,
    johnson,
    size_group,
    positions,
    sample_error,
    powers_error,
    field_error,
    subsequent_load,
    Analysis,
    cs_positions,
    base_positions,
};

use crate::native_interval::{
    Interval,
    Decision,
    error_goal,
    query_decision,
};

use crate::native_proximity_certificate::{
    analyse as interval_analyse,
    group_errors,
    group_decisions,
    cs_extra,
};

#[derive(Debug, Clone, Copy)]
pub struct StageChoice {
    pub stage: IoppStage,
    pub main_log_n: u32,
    pub mask_log_n: u32,
}

impl StageChoice {

    pub fn from_geometry(
        g: &StageGeometry,
    ) -> Self {

        Self {
            stage: g.stage,
            main_log_n: g.main.log_n,
            mask_log_n: g.mask.log_n,
        }

    }
}

#[derive(Debug, Clone, Copy)]
pub struct StageIteration {

    pub turn: usize,

    pub old_tail: u64,

    pub next_tail: u64,

    pub fallback: bool,

}

#[derive(Debug, Clone)]
pub struct SizedStage {

    pub geometry: StageGeometry,

    pub positions: u64,

    pub r_ood: u64,

    pub m: u64,

    pub iterations: Vec<StageIteration>,

}

#[derive(Debug, Clone)]
pub struct SizedTest {

    pub stages: Vec<SizedStage>,

    // Actual planned query counts.
    // These need not equal the reserved
    // randomness capacities in general.

    pub queries: Vec<u64>,

}

fn add(a:u64,b:u64)->Result<u64,String> {

    a.checked_add(b)
        .ok_or_else(
            ||"stage addition overflow".into()
        )

}

fn mul(a:u64,b:u64)->Result<u64,String> {

    a.checked_mul(b)
        .ok_or_else(
            ||"stage multiplication overflow".into()
        )

}

fn pow2(k:u32)->Result<u64,String> {

    1_u64.checked_shl(k)
        .ok_or_else(
            ||"stage shift overflow".into()
        )

}

pub fn derive_geometry(
    previous:&StageGeometry,
    choice:StageChoice,
    samples:u64,
)->Result<(StageGeometry,u64),String> {

    let k=choice.stage.k;
    let h=choice.stage.h;

    if previous.stage.k==0
        ||samples==0
        ||h>k
        ||k>32
        ||choice.main_log_n>32
        ||choice.mask_log_n>choice.main_log_n
    {

        return Err(
            "invalid subsequent stage choice".into()
        );

    }

    let split=pow2(k)?;

    if previous.main.ell%split!=0 {

        return Err(
            "folded main row cannot be split exactly".into()
        );

    }

    let main_ell=previous.main.ell/split;

    let carried=add(
        add(
            mul(2,previous.mask.ell)?,
            previous.main.r,
        )?,
        mul(2,previous.mask.r)?,
    )?;

    let mask_rows=pow2(h)?;

    let required=add(carried,samples)?;

    let ceil_div=add(
        required,
        mask_rows-1,
    )?/mask_rows;

    let own_fold=if k==0 {
        1
    } else {
        2*u64::from(k)+1-u64::from(h)
    };

    let mask_ell=ceil_div.max(own_fold)
        .checked_next_power_of_two()
        .ok_or("mask message dimension overflow")?;

    let r_ood=mul(mask_rows,mask_ell)?
        .checked_sub(carried)
        .ok_or("insufficient mask coordinates")?;

    if r_ood<samples {

        return Err(
            "insufficient sample pads".into()
        );

    }

    let g=StageGeometry {

        stage:choice.stage,

        main:Code {
            log_n:choice.main_log_n,
            ell:main_ell,
            r:0,
        },

        mask:Code {
            log_n:choice.mask_log_n,
            ell:mask_ell,
            r:0,
        },

    };

    if !g.main.ok()
        ||!g.mask.ok()
    {

        return Err(
            "derived message exceeds code domain".into()
        );

    }

    Ok((g,r_ood))

}

fn goal(
    s:&Settings,
    work:u32,
)->f64 {

    2_f64.powi(
        work as i32-s.target as i32
    )/s.instances as f64

}

fn margin(
    s:&Settings,
)->f64 {

    2_f64.powi(
        -(s.target as i32)-30
    )

}

fn shape_fault(
    g:&StageGeometry,
)->Result<bool,String> {

    let a=Word::from_code(&g.main)?;
    let z=Word::from_code(&g.mask)?;

    Ok(
        g.stage.k>0
        &&g.stage.h==0
        &&u128::from(z.k)*u128::from(a.n)
            >
          u128::from(a.k)*u128::from(z.n)
    )

}

fn main_only_positions(
    s:&Settings,
    g:&StageGeometry,
    load:&Load,
)->Result<u64,String> {

    let word=Word::from_code(&g.main)?;

    let good=|m:u64| {

        let Some(a)=johnson(word,m) else {
            return false;
        };

        let q=
            (18446744069414584321_u64 as f64)
                .powi(3);

        let degree=if g.stage.k==0 {
            1.0
        } else {
            2.0
        };

        let close=
            (a.count+degree*a.list)/q;

        let sample=
            load.messages as f64
            *sample_error(
                a.list,
                load.cube_bits,
                s.samples,
            );

        let field=a.list*(
            powers_error(load.batched_rows)
            +field_error(1)
        );

        close<=goal(s,s.closeness_work)
            &&sample<=goal(s,s.sample_work)
            &&field<=goal(s,s.field_work)

    };

    let m=largest_m(good)
        .ok_or("main-only stage sizing failed")?;

    let a=johnson(word,m)
        .ok_or("invalid main-only proximity")?;

    positions(
        a.agree,
        goal(s,s.query_work),
        margin(s),
    ).ok_or_else(
        ||"main-only positions failed".into()
    )

}

fn certify_group(
    s:&Settings,
    g:&StageGeometry,
    load:&Load,
    numerical:&Analysis,
)->Result<(),String> {

    let a=interval_analyse(
        g,numerical.m,
    )?;

    let e=group_errors(
        s,g,load,&a,
    )?;

    let d=group_decisions(s,e)?;

    if d.iter()
        .any(|x|*x!=Decision::Proven)
    {

        return Err(format!(
            "stage group bounds unresolved: {d:?}"
        ));

    }

    let next_m=numerical.m
        .checked_add(1)
        .ok_or("Johnson parameter overflow")?;

    let b=interval_analyse(
        g,next_m,
    )?;

    let next=group_decisions(
        s,
        group_errors(
            s,g,load,&b,
        )?,
    )?;

    if !next.contains(
        &Decision::Disproven
    ) {

        return Err(
            "adjacent Johnson rejection unresolved".into()
        );

    }

    Ok(())

}

fn certify_reserved_positions(
    s:&Settings,
    g:&StageGeometry,
    load:&Load,
    numerical:&Analysis,
    t:u64,
)->Result<(),String> {

    certify_group(
        s,g,load,numerical,
    )?;

    let a=interval_analyse(
        g,numerical.m,
    )?;

    let extra=Interval::pow2(
        -(s.target as i32)-30
    )?;

    let target=error_goal(
        s.target,
        s.query_work,
        s.instances,
    )?;

    if t==0 || t>1_000_000 {

        return Err(
            "invalid reserved position count".into()
        );

    }

    if query_decision(
        a.main.agree,
        t,
        extra,
        target,
    )?!=Decision::Proven {

        return Err(
            "reserved position bound unresolved".into()
        );

    }

    // The reference keeps the maximum
    // encountered during iteration.
    // We require admissibility, not that
    // a reserved tail must always be minimal.

    Ok(())

}

pub fn solve_stage(
    s:&Settings,
    previous:&StageGeometry,
    choice:StageChoice,
)->Result<SizedStage,String> {

    s.validate()?;

    let (mut g,r_ood)=derive_geometry(
        previous,
        choice,
        s.samples,
    )?;

    let mut t=0_u64;

    let mut iterations=Vec::new();

    for turn in 0..32 {

        g.main.r=t;
        g.mask.r=t;

        if !g.main.ok()
            ||!g.mask.ok()
        {

            return Err(
                "stage randomness exceeds domain".into()
            );

        }

        let load=subsequent_load(
            previous,&g,
        )?;

        let candidate=size_group(
            s,&g,&load,
        );

        let (t2,fallback)=match &candidate {

            Ok(a)=>{

                let t2=positions(
                    a.main.agree,
                    goal(s,s.query_work),
                    margin(s),
                ).ok_or(
                    "subsequent position sizing failed"
                )?;

                (t2,false)

            }

            Err(e)=>{

                if !shape_fault(&g)? {

                    return Err(format!(
                        "stage sizing failed: {e}"
                    ));

                }

                (
                    main_only_positions(
                        s,&g,&load,
                    )?,
                    true,
                )

            }

        };

        let next=t.max(t2);

        iterations.push(StageIteration {

            turn,
            old_tail:t,
            next_tail:next,
            fallback,

        });

        if next==t {

            if fallback {

                return Err(
                    "fixed point still requires fallback".into()
                );

            }

            let a=candidate?;

            certify_reserved_positions(
                s,&g,&load,&a,t,
            )?;

            return Ok(SizedStage {

                geometry:g,
                positions:t,
                r_ood,
                m:a.m,
                iterations,

            });

        }

        t=next;

    }

    Err(
        "subsequent stage did not settle".into()
    )

}

/// Construct all subsequent stage geometries
/// using only the initial solved geometry
/// and the later structural choices.
pub fn solve_test(
    s:&Settings,
    initial:StageGeometry,
    initial_positions:u64,
    initial_m:u64,
    choices:&[StageChoice],
)->Result<SizedTest,String> {

    if choices.is_empty()
        ||initial.stage.k==0
        ||initial_positions==0
    {

        return Err(
            "invalid initial IOPP stage".into()
        );

    }

    let mut stages=vec![
        SizedStage {

            geometry:initial,

            positions:initial_positions,

            r_ood:0,

            m:initial_m,

            iterations:Vec::new(),

        }
    ];

    for (i,choice) in choices.iter()
        .enumerate()
    {

        let final_stage=i+1==choices.len();

        if final_stage!=(choice.stage.k==0) {

            return Err(
                "invalid terminal stage placement".into()
            );

        }

        let previous=&stages.last()
            .ok_or("missing previous stage")?
            .geometry;

        let next=solve_stage(
            s,previous,*choice,
        )?;

        stages.push(next);

    }

    // Derive actual CS and BASE query counts
    // again from their full round errors.

    let analyses=stages.iter()
        .map(|stage| {

            crate::native_security_sizing::analyse(
                &stage.geometry,
                stage.m,
            ).ok_or(
                "invalid solved analysis"
            )

        })
        .collect::<Result<Vec<_>,_>>()?;

    let intervals=stages.iter()
        .map(|stage| {

            interval_analyse(
                &stage.geometry,
                stage.m,
            )

        })
        .collect::<Result<Vec<_>,_>>()?;

    let target=error_goal(
        s.target,
        s.query_work,
        s.instances,
    )?;

    let mut queries=Vec::new();

    for i in 0..stages.len() {

        let last=i+1==stages.len();

        let t=if last {

            base_positions(
                s,&analyses[i],
            )?

        } else {

            cs_positions(
                s,
                &analyses[i],
                &analyses[i+1],
                1,
                3,
            )?

        };

        if t==0
            ||t>1_000_000
            ||t>stages[i].positions
            ||t>stages[i].geometry.main.r
            ||t>stages[i].geometry.mask.r
        {

            return Err(format!(
                "stage {i}: query count exceeds reserved randomness"
            ));

        }

        let extra=|j:u64|
            ->Result<Interval,String>
        {

            if last {

                Interval::exact(0.0)

            } else {

                cs_extra(
                    s,
                    intervals[i+1].list,
                    j,1,3,
                )

            }

        };

        if query_decision(
            intervals[i].main.agree,
            t,
            extra(t)?,
            target,
        )?!=Decision::Proven {

            return Err(format!(
                "stage {i}: actual query bound unresolved"
            ));

        }

        for j in 1..t {

            if query_decision(
                intervals[i].main.agree,
                j,
                extra(j)?,
                target,
            )?!=Decision::Disproven {

                return Err(format!(
                    "stage {i}: smaller query {j} not excluded"
                ));

            }

        }

        queries.push(t);

    }

    Ok(SizedTest {
        stages,
        queries,
    })

}

pub fn compare_test(
    derived:&SizedTest,
    reference:&[StageGeometry],
)->Result<(),String> {

    if derived.stages.len()
        !=reference.len()
    {

        return Err(
            "stage inventory mismatch".into()
        );

    }

    for (i,(a,b)) in derived.stages.iter()
        .zip(reference)
        .enumerate()
    {

        if a.geometry.main!=b.main
            ||a.geometry.mask!=b.mask
            ||a.geometry.stage.k!=b.stage.k
            ||a.geometry.stage.h!=b.stage.h
        {

            return Err(format!(
                "stage {i} mismatch: derived={:?} reference={b:?}",
                a.geometry
            ));

        }

    }

    Ok(())

}

#[cfg(test)]
mod tests {

    use super::*;

    fn previous()->StageGeometry {

        StageGeometry {

            stage:IoppStage {
                code:7,
                mask_code:10,
                k:3,
                h:0,
            },

            main:Code {
                log_n:18,
                ell:16384,
                r:3831,
            },

            mask:Code {
                log_n:13,
                ell:256,
                r:59,
            },

        }

    }

    fn next_choice()->StageChoice {

        StageChoice {

            stage:IoppStage {
                code:10,
                mask_code:11,
                k:4,
                h:3,
            },

            main_log_n:14,
            mask_log_n:13,

        }

    }

    #[test]
    fn main_dimension_derived() {

        let (g,_)=derive_geometry(
            &previous(),
            next_choice(),
            1,
        ).unwrap();

        assert_eq!(g.main.ell,1024);

    }

    #[test]
    fn mask_dimension_derived() {

        let (g,_)=derive_geometry(
            &previous(),
            next_choice(),
            1,
        ).unwrap();

        assert_eq!(g.mask.ell,1024);

    }

    #[test]
    fn sample_pad_capacity_derived() {

        let (_,pad)=derive_geometry(
            &previous(),
            next_choice(),
            1,
        ).unwrap();

        assert_eq!(
            pad,
            8192-512-3831-118,
        );

    }

    #[test]
    fn reference_tails_not_consumed() {

        let (g,_)=derive_geometry(
            &previous(),
            next_choice(),
            1,
        ).unwrap();

        assert_eq!(g.main.r,0);

        assert_eq!(g.mask.r,0);

    }

    #[test]
    fn excessive_mask_rows_rejected() {

        let mut c=next_choice();

        c.stage.h=5;

        assert!(
            derive_geometry(
                &previous(),c,1,
            ).is_err()
        );

    }

    #[test]
    fn invalid_code_length_rejected() {

        let mut c=next_choice();

        c.main_log_n=10;

        c.mask_log_n=13;

        assert!(
            derive_geometry(
                &previous(),c,1,
            ).is_err()
        );

    }

    #[test]
    fn missing_samples_rejected() {

        assert!(
            derive_geometry(
                &previous(),
                next_choice(),
                0,
            ).is_err()
        );

    }

    #[test]
    fn inexact_main_split_rejected() {

        let mut p=previous();

        p.main.ell=16383;

        assert!(
            derive_geometry(
                &p,
                next_choice(),
                1,
            ).is_err()
        );

    }

}

/// Construct an IOPP structural plan directly
/// from the output of the native sizing engine.
///
/// Scope: single-slot, masked, masks-ride,
/// initial fresh masks already committed.
///
/// This mapping does not independently
/// authorize the supplied structural choices.
/// Its caller must use the certified solver
/// and perform configuration binding.
pub fn spec_from_sized_test(
    sized: &SizedTest,
    settings: &Settings,
    initial_rows: u64,
) -> Result<
    crate::native_iopp_plan::IoppPlanSpec,
    String,
> {

    use crate::native_iopp_plan::{
        BaseStage,
        FoldStage,
        IoppPlanSpec,
    };

    use crate::native_shape_plan::{
        QueryBudget,
        check_transition,
    };

    settings.validate()?;

    let n = sized.stages.len();

    if n < 2
        || sized.queries.len() != n
        || initial_rows == 0
    {

        return Err(
            "invalid sized-test inventory".into()
        );

    }

    for (i,stage) in
        sized.stages.iter().enumerate()
    {

        let g = &stage.geometry;

        let t = sized.queries[i];

        if t == 0
            || t > stage.positions
        {

            return Err(format!(
                "stage {i}: invalid query reservation"
            ));

        }

        if !g.main.ok()
            || !g.mask.ok()
            || g.stage.h > g.stage.k
        {

            return Err(format!(
                "stage {i}: invalid code geometry"
            ));

        }

        let terminal = i+1 == n;

        if terminal != (g.stage.k == 0) {

            return Err(
                "invalid terminal stage placement".into()
            );

        }

        g.check_budget(
            QueryBudget {
                positions: t,
                work: u64::from(
                    settings.query_work
                ),
            }
        )?;

        if i > 0 {

            if g.main.r != stage.positions
                || g.mask.r != stage.positions
                || stage.r_ood < settings.samples
            {

                return Err(format!(
                    "stage {i}: invalid sized randomness"
                ));

            }

            check_transition(
                &sized.stages[i-1].geometry,
                g,
                settings.samples,
            )?;

        }

    }

    let mut folds = Vec::new();

    for i in 0..n-1 {

        let from =
            &sized.stages[i].geometry;

        let next =
            &sized.stages[i+1].geometry;

        folds.push(
            FoldStage {

                k: from.stage.k,
                h: from.stage.h,

                fresh_mask_roots: 0,

                next_cube_bits:
                    next.cube_bits()?,

                switch_roots: 1,

                switch_answers:
                    settings.samples,

                switched_symbols: 3,

                carried_rows: 1,

                positions:
                    sized.queries[i],

                log_n:
                    from.main.log_n,

                work: u64::from(
                    settings.query_work
                ),

            }
        );

    }

    let last =
        &sized.stages[n-1].geometry;

    last.base_elements()?;

    Ok(IoppPlanSpec {

        initial_rows,

        samples:
            settings.samples,

        folds,

        base: BaseStage {

            fresh_mask_roots: 0,

            main_ell:
                last.main.ell,

            mask_ell:
                last.mask.ell,

            main_tail:
                last.main.r,

            mask_tail:
                last.mask.r,

            positions:
                sized.queries[n-1],

            log_n:
                last.main.log_n,

            work: u64::from(
                settings.query_work
            ),

        },

    })

}

/// Serialize second-chain parameters using the
/// independently sized own-request IOPP test.
pub fn second_bytes_from_sized_test(
    configuration: [u8;32],
    settings: &Settings,
    sized: &SizedTest,
) -> Result<Vec<u8>,String> {

    let rows =
        crate::native_security_sizing
            ::own_lin_batched_rows(
                settings.samples
            )?;

    let spec =
        spec_from_sized_test(
            sized,
            settings,
            rows,
        )?;

    crate::native_iopp_plan
        ::second_parameter_bytes(
            configuration,
            &spec,
        )

}

#[cfg(test)]
mod sized_plan_tests {

    use super::*;

    fn settings()->Settings {

        Settings {
            target:128,
            samples:1,
            instances:1,
            field_work:0,
            sample_work:0,
            closeness_work:0,
            query_work:20,
        }

    }

    #[test]
    fn empty_sized_test_rejected() {

        let test=SizedTest {
            stages:Vec::new(),
            queries:Vec::new(),
        };

        assert!(
            second_bytes_from_sized_test(
                [0;32],
                &settings(),
                &test,
            ).is_err()
        );

    }

    #[test]
    fn missing_initial_rows_rejected() {

        let test=SizedTest {
            stages:Vec::new(),
            queries:vec![1,1],
        };

        assert!(
            spec_from_sized_test(
                &test,
                &settings(),
                0,
            ).is_err()
        );

    }

    #[test]
    fn invalid_security_setting_rejected() {

        let mut s=settings();

        s.samples=0;

        let test=SizedTest {
            stages:Vec::new(),
            queries:Vec::new(),
        };

        assert!(
            second_bytes_from_sized_test(
                [0;32],
                &s,
                &test,
            ).is_err()
        );

    }

}
