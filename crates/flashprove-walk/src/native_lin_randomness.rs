//! Initial LIN randomness sizing from zero.
//!
//! Supports the shared split and no-split geometries.
//! Own-request split is not supported.
//!
//! Intermediate sizing uses numerical candidates.
//! Final masked groups require interval certification.
//! This is not a production authorization boundary.

use crate::native_interval::{
    Interval, Decision, error_goal, query_decision,
};

use crate::native_security_sizing::{
    Settings, Load, Word,
    largest_m, johnson,
    size_group, positions,
    sample_error, powers_error, field_error,
    own_lin_batched_rows,
};

use crate::native_proximity_certificate::{
    analyse as interval_analyse,
    group_errors,
    group_decisions,
};

use crate::native_shape_plan::StageGeometry;

#[derive(Debug, Clone, Copy)]
pub struct JointSettings {
    pub shared: Settings,
    pub own: Settings,
    pub requests: u64,
    pub table_answers: u64,
    pub table_columns: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Templates {
    pub folded: StageGeometry,
    pub omega: Option<StageGeometry>,
    pub own: StageGeometry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub a: u64,
    pub b: u64,
    pub c: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Tails {
    pub folded_main: u64,
    pub shared_mask: u64,
    pub omega_main: u64,
    pub own_mask: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Iteration {
    pub turn: usize,
    pub old: Counts,
    pub next: Counts,
    pub tails: Tails,
    pub fallback: [bool;3],
}

#[derive(Debug, Clone)]
pub struct JointResult {
    pub counts: Counts,
    pub tails: Tails,
    pub folded: StageGeometry,
    pub omega: Option<StageGeometry>,
    pub own: StageGeometry,
    pub m: [u64;3],
    pub iterations: Vec<Iteration>,
}

fn add(a:u64,b:u64)->Result<u64,String> {
    a.checked_add(b)
        .ok_or_else(||"LIN sizing addition overflow".into())
}

fn mul(a:u64,b:u64)->Result<u64,String> {
    a.checked_mul(b)
        .ok_or_else(||"LIN sizing multiplication overflow".into())
}

pub fn tails(
    counts:Counts,
    requests:u64,
    split:bool,
)->Result<Tails,String> {

    if requests==0 {
        return Err("missing request slots".into());
    }

    if !split && counts.b!=0 {
        return Err("unexpected Omega split count".into());
    }

    let shared_omega =
        if split {counts.b} else {counts.a};

    let omega_main =
        add(shared_omega,mul(requests,counts.c)?)?;

    Ok(Tails {
        folded_main:
            if split {counts.a} else {omega_main},

        shared_mask:
            if split {
                add(counts.a,counts.b)?
            } else {
                counts.a
            },

        omega_main,
        own_mask:counts.c,
    })
}

fn with_tails(
    template:&StageGeometry,
    main:u64,
    mask:u64,
)->Result<StageGeometry,String> {

    let mut g=*template;

    g.main.r=main;
    g.mask.r=mask;

    if !g.main.ok() || !g.mask.ok() {
        return Err("randomness exceeds code capacity".into());
    }

    Ok(g)
}

fn goal(s:&Settings,work:u32)->f64 {
    2_f64.powi(
        work as i32-s.target as i32
    )/s.instances as f64
}

fn margin(s:&Settings)->f64 {
    2_f64.powi(-(s.target as i32)-30)
}

fn load(
    g:&StageGeometry,
    rows:u64,
)->Result<Load,String> {

    Ok(Load {
        cube_bits:g.cube_bits()?,
        messages:2,
        batched_rows:rows,
    })
}

fn main_only(
    s:&Settings,
    g:&StageGeometry,
    l:&Load,
)->Result<u64,String> {

    let w=Word::from_code(&g.main)?;

    let good=|m:u64| {

        let Some(a)=johnson(w,m) else {
            return false;
        };

        let q=(18446744069414584321_u64 as f64)
            .powi(3);

        let close=(a.count+2.0*a.list)/q;

        let sample=l.messages as f64
            *sample_error(
                a.list,
                l.cube_bits,
                s.samples,
            );

        let field=a.list*(
            powers_error(l.batched_rows)
            +field_error(1)
        );

        close<=goal(s,s.closeness_work)
            && sample<=goal(s,s.sample_work)
            && field<=goal(s,s.field_work)
    };

    let m=largest_m(good)
        .ok_or("main-only sizing failed")?;

    let a=johnson(w,m)
        .ok_or("invalid main-only proximity")?;

    positions(
        a.agree,
        goal(s,s.query_work),
        margin(s),
    ).ok_or_else(
        ||"main-only query sizing failed".into()
    )
}

fn size_initial(
    s:&Settings,
    g:&StageGeometry,
    rows:u64,
)->Result<(u64,bool),String> {

    let l=load(g,rows)?;

    match size_group(s,g,&l) {
        Ok(a)=>{
            let t=positions(
                a.main.agree,
                goal(s,s.query_work),
                margin(s),
            ).ok_or("initial sizing failed")?;

            Ok((t,false))
        }

        Err(_)=>{
            Ok((main_only(s,g,&l)?,true))
        }
    }
}

pub fn folded_rows(s:&JointSettings)
    ->Result<u64,String>
{
    add(
        add(s.table_answers,s.table_columns)?,
        add(1,mul(2,s.shared.samples)?)?,
    )
}

pub fn omega_rows(s:&JointSettings)
    ->Result<u64,String>
{
    add(1,mul(2,s.shared.samples)?)
}

fn certify_final(
    s:&Settings,
    g:&StageGeometry,
    rows:u64,
    t:u64,
)->Result<u64,String> {

    let l=load(g,rows)?;

    let numerical=size_group(s,g,&l)?;

    let a=interval_analyse(g,numerical.m)?;

    let e=group_errors(s,g,&l,&a)?;

    let decisions=group_decisions(s,e)?;

    if decisions.iter()
        .any(|d|*d!=Decision::Proven)
    {
        return Err(format!(
            "final group unresolved: {decisions:?}"
        ));
    }

    let next_m=numerical.m
        .checked_add(1)
        .ok_or("m overflow")?;

    let b=interval_analyse(g,next_m)?;

    let next=group_decisions(
        s,
        group_errors(s,g,&l,&b)?,
    )?;

    if !next.contains(&Decision::Disproven) {
        return Err("adjacent m rejection unresolved".into());
    }

    let target=error_goal(
        s.target,s.query_work,s.instances,
    )?;

    let extra=Interval::pow2(
        -(s.target as i32)-30
    )?;

    if t==0 || t>1_000_000 {
        return Err("invalid certified query count".into());
    }

    if query_decision(
        a.main.agree,t,extra,target,
    )?!=Decision::Proven
    {
        return Err("final query bound unresolved".into());
    }

    for j in 1..t {
        if query_decision(
            a.main.agree,j,extra,target,
        )?!=Decision::Disproven
        {
            return Err(format!(
                "smaller query count {j} not excluded"
            ));
        }
    }

    Ok(numerical.m)
}

pub fn solve(
    s:&JointSettings,
    templates:&Templates,
)->Result<JointResult,String> {

    s.shared.validate()?;
    s.own.validate()?;

    if s.requests==0
        ||s.table_answers==0
        ||s.table_columns==0
        ||s.shared.samples!=s.own.samples
        ||s.shared.target!=s.own.target
    {
        return Err("invalid joint settings".into());
    }

    let split=templates.omega.is_some();

    let common=templates.omega
        .as_ref()
        .unwrap_or(&templates.folded);

    if common.main.log_n!=templates.own.main.log_n
        ||common.main.ell!=templates.own.main.ell
    {
        return Err("Omega and own main codes differ".into());
    }

    if split && (
        templates.folded.mask.log_n!=common.mask.log_n
        ||templates.folded.mask.ell!=common.mask.ell
    ) {
        return Err("shared split mask codes differ".into());
    }

    let row_a=folded_rows(s)?;
    let row_b=omega_rows(s)?;

    let row_c=own_lin_batched_rows(
        s.own.samples
    )?;

    let mut counts=Counts {a:0,b:0,c:0};

    let mut iterations=Vec::new();

    for turn in 0..=32 {

        let r=tails(counts,s.requests,split)?;

        let folded=with_tails(
            &templates.folded,
            r.folded_main,
            r.shared_mask,
        )?;

        let omega=templates.omega
            .as_ref()
            .map(|g|with_tails(
                g,r.omega_main,r.shared_mask,
            ))
            .transpose()?;

        let own=with_tails(
            &templates.own,
            r.omega_main,
            r.own_mask,
        )?;

        let (a,fa)=size_initial(
            &s.shared,&folded,row_a,
        )?;

        let (b,fb)=if let Some(g)=&omega {
            size_initial(&s.shared,g,row_b)?
        } else {
            (0,false)
        };

        let (c,fc)=size_initial(
            &s.own,&own,row_c,
        )?;

        let next=Counts {
            a:counts.a.max(a),
            b:counts.b.max(b),
            c:counts.c.max(c),
        };

        iterations.push(Iteration {
            turn,
            old:counts,
            next,
            tails:r,
            fallback:[fa,fb,fc],
        });

        if next==counts {

            if fa||fb||fc {
                return Err(
                    "final fixed point uses fallback".into()
                );
            }

            let ma=certify_final(
                &s.shared,&folded,row_a,counts.a,
            )?;

            let mb=if let Some(g)=&omega {
                certify_final(
                    &s.shared,g,row_b,counts.b,
                )?
            } else {
                0
            };

            let mc=certify_final(
                &s.own,&own,row_c,counts.c,
            )?;

            return Ok(JointResult {
                counts,
                tails:r,
                folded,
                omega,
                own,
                m:[ma,mb,mc],
                iterations,
            });
        }

        counts=next;
    }

    Err("joint randomness did not settle".into())
}

fn compare_code(
    a:&StageGeometry,
    b:&StageGeometry,
)->bool {
    a.main==b.main && a.mask==b.mask
}

pub fn compare(
    result:&JointResult,
    reference:&Templates,
)->Result<(),String> {

    if !compare_code(&result.folded,&reference.folded)
        ||!compare_code(&result.own,&reference.own)
    {
        return Err("folded/own code mismatch".into());
    }

    match (&result.omega,&reference.omega) {
        (Some(a),Some(b)) if compare_code(a,b)=>{},
        (None,None)=>{},
        _=>return Err("Omega code mismatch".into()),
    }

    Ok(())
}

pub fn erase_tails(mut x:Templates)->Templates {

    x.folded.main.r=0;
    x.folded.mask.r=0;

    x.own.main.r=0;
    x.own.mask.r=0;

    if let Some(g)=&mut x.omega {
        g.main.r=0;
        g.mask.r=0;
    }

    x
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn split_tail_formula() {
        let r=tails(
            Counts {a:40,b:55,c:59},
            64,true,
        ).unwrap();

        assert_eq!(r.folded_main,40);
        assert_eq!(r.shared_mask,95);
        assert_eq!(r.omega_main,3831);
        assert_eq!(r.own_mask,59);
    }

    #[test]
    fn no_split_tail_formula() {
        let r=tails(
            Counts {a:55,b:0,c:59},
            64,false,
        ).unwrap();

        assert_eq!(r.folded_main,3831);
        assert_eq!(r.shared_mask,55);
        assert_eq!(r.omega_main,3831);
    }

    #[test]
    fn overflow_rejected() {
        assert!(tails(
            Counts {a:1,b:1,c:u64::MAX},
            64,true,
        ).is_err());
    }

    #[test]
    fn no_split_rejects_omega_count() {
        assert!(tails(
            Counts {a:1,b:1,c:1},
            64,false,
        ).is_err());
    }

    #[test]
    fn zero_initialization() {
        let r=tails(
            Counts {a:0,b:0,c:0},
            64,true,
        ).unwrap();

        assert_eq!(r.folded_main,0);
        assert_eq!(r.shared_mask,0);
        assert_eq!(r.omega_main,0);
        assert_eq!(r.own_mask,0);
    }

    #[test]
    fn missing_slots_rejected() {
        assert!(tails(
            Counts {a:1,b:1,c:1},
            0,true,
        ).is_err());
    }
}
