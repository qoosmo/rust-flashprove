//! Conservative numerical certificates for IOPP sizing.
//!
//! Conditional on the reference MCA and list-size
//! bounds, and on native_interval's IEEE-754 assumptions.
//!
//! This module does not authorize externally supplied
//! code geometry or establish whole-protocol soundness.

use crate::native_interval::{
    Interval as I,
    Decision,
    challenge_cardinality,
    error_goal,
    query_decision,
};

use crate::native_security_sizing::{
    Settings,
    Load,
    Word,
    Analysis,
    lin_initial_load,
    subsequent_load,
};

use crate::native_shape_plan::{
    StageGeometry,
    QueryBudget,
};

fn u(x: u64) -> Result<I,String> {
    I::integer(x)
}

fn one() -> Result<I,String> {
    u(1)
}

fn zero() -> Result<I,String> {
    u(0)
}

fn require_true(
    result: Decision,
    what: &str,
) -> Result<(),String> {

    if result != Decision::Proven {

        return Err(format!(
            "{what}: expected Proven, got {result:?}"
        ));

    }

    Ok(())
}

fn require_false(
    result: Decision,
    what: &str,
) -> Result<(),String> {

    if result != Decision::Disproven {

        return Err(format!(
            "{what}: expected Disproven, got {result:?}"
        ));

    }

    Ok(())
}

fn floor_exact(
    x: I,
    what: &str,
) -> Result<u64,String> {

    let (lo,hi) = x.floor_bounds()?;

    if lo != hi {

        return Err(format!(
            "{what}: ambiguous floor [{lo},{hi}]"
        ));

    }

    Ok(lo)
}

#[cfg(test)]
fn ceil_exact(
    x: I,
    what: &str,
) -> Result<u64,String> {

    let (lo,hi) = x.ceil_bounds()?;

    if lo != hi {

        return Err(format!(
            "{what}: ambiguous ceil [{lo},{hi}]"
        ));

    }

    Ok(lo)
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Source {
    Third,
    Johnson,
}

#[derive(Debug,Clone,Copy)]
pub struct ProximityBounds {

    pub agree: I,
    pub delta: I,
    pub count: I,
    pub list: u64,
    pub source: Source,

}

#[derive(Debug,Clone,Copy)]
pub struct GroupBounds {

    pub main: ProximityBounds,
    pub mask: ProximityBounds,
    pub list: u64,
    pub m: u64,

}

fn rho(
    word: Word,
) -> Result<I,String> {

    if word.n == 0
        || word.k == 0
        || word.k >= word.n
    {
        return Err(
            "invalid proximity word".into()
        );
    }

    u(word.k)?.div(u(word.n)?)
}

fn johnson_list(
    agree: I,
    rate: I,
) -> Result<u64,String> {

    let numerator =
        agree.sub(rate)?;

    let denominator =
        agree.mul(agree)?.sub(rate)?;

    let bound =
        numerator.div(denominator)?;

    let list = floor_exact(
        bound,
        "Johnson list",
    )?;

    if list == 0 {

        return Err(
            "empty Johnson list bound".into()
        );

    }

    Ok(list)
}

fn johnson_count(
    word: Word,
    delta: I,
    m: u64,
) -> Result<I,String> {

    if m < 3 {

        return Err(
            "Johnson m below 3".into()
        );

    }

    let rate = rho(word)?;

    let root = rate.sqrt()?;

    let big_m =
        u(m)?.add(I::exact(0.5)?)?;

    let numerator =
        u(2)?.mul(big_m.pow(5)?)?
            .add(
                u(3)?
                    .mul(big_m)?
                    .mul(delta)?
                    .mul(rate)?
            )?;

    let denominator =
        u(3)?
            .mul(rate)?
            .mul(root)?;

    numerator
        .div(denominator)?
        .mul(u(word.n)?)?
        .add(big_m.div(root)?)
}

// For fixed nonnegative delta and rate, the count is increasing in m:
// each term of the numerator and the final M/sqrt(rate) is increasing.
// The hull is valid for every integer m between these endpoints.
fn johnson_count_enclosure(
    word: Word, delta: I, m_lo: u64, m_hi: u64,
) -> Result<I, String> {
    if m_lo > m_hi || m_lo < 3 {
        return Err("invalid Johnson slack enclosure".into());
    }
    let lo = johnson_count(word, delta, m_lo)?;
    if m_lo == m_hi { return Ok(lo); }
    let hi = johnson_count(word, delta, m_hi)?;
    I::new(lo.lower(), hi.upper())
}

pub fn johnson(
    word: Word,
    m: u64,
) -> Result<ProximityBounds,String> {

    if m < 3 {

        return Err(
            "invalid Johnson parameter".into()
        );

    }

    let rate = rho(word)?;

    let root = rate.sqrt()?;

    let agree =
        root.add(root.div(u(m)?)?)?;

    let delta =
        one()?.sub(agree)?;

    Ok(ProximityBounds {

        agree,
        delta,

        count: johnson_count(
            word,delta,m,
        )?,

        list: johnson_list(
            agree,rate,
        )?,

        source: Source::Johnson,

    })
}

pub fn at_distance(word: Word, agree: I) -> Result<ProximityBounds,String> {
    at_distance_from(word, agree, None)
}

fn at_distance_from(
    word: Word,
    agree: I,
    driver: Option<(Word, u64)>,
) -> Result<ProximityBounds,String> {

    let rate = rho(word)?;

    let delta =
        one()?.sub(agree)?;

    let errors =
        delta.mul(u(word.n)?)?;

    let (errors_lo,errors_hi) =
        errors.floor_bounds()?;

    let distance =
        word.n.checked_sub(word.k)
            .ok_or("invalid code distance")?;

    // The THIRD predicate is an exact
    // integer comparison once floor(delta*n)
    // has been enclosed.

    let third_lo =
        3_u128 * u128::from(errors_lo);

    let third_hi =
        3_u128 * u128::from(errors_hi);

    let d = u128::from(distance);

    if third_hi < d {

        let lo=errors_lo
            .checked_add(1)
            .ok_or("THIRD count overflow")?;

        let hi=errors_hi
            .checked_add(1)
            .ok_or("THIRD count overflow")?;

        let count=I::new(
            u(lo)?.lower(),
            u(hi)?.upper(),
        )?;

        return Ok(ProximityBounds {

            agree,
            delta,
            count,
            list: 1,
            source: Source::Third,

        });

    }

    if third_lo < d {

        return Err(
            "ambiguous THIRD radius decision".into()
        );

    }

    let root =
        rate.sqrt()?;

    let eta =
        agree.sub(root)?;

    // Upstream codes.h::at_distance uses q.hi.ceil(). A binary64
    // interval can straddle an integer even when the true quotient is
    // exactly integral. Do not select the lower m or discard the upper
    // error bound. Enclose both counts instead; downstream decisions
    // still use the safe end of the resulting interval.
    let q = root.div(eta)?;
    let (m_lo, m_hi) = q.ceil_bounds()?;
    let m_lo = m_lo.max(3);
    let m_hi = m_hi.max(3);
    if m_hi - m_lo > 1 {
        return Err(format!("Johnson slack: unresolved ceil [{m_lo},{m_hi}]"));
    }
    if m_lo != m_hi {
        println!("JOHNSON_SLACK_ENCLOSED n={} k={} m_lo={} m_hi={}",
            word.n, word.k, m_lo, m_hi);
        if let Some((source, parameter)) = driver {
            println!("JOHNSON_SLACK_DRIVER n={} k={} m={parameter}",source.n,source.k);
        }
    }
    let count = if let Some(reference_m) = driver.and_then(|(source, parameter)|
        crate::native_security_sizing::equal_rate_reference_slack(word, source, parameter)
    ) {
        // The provenance of agree is essential: an arbitrary interval
        // alone does not justify resolving this integer boundary.
        if !(m_lo..=m_hi).contains(&reference_m) {
            return Err(format!("reference slack {reference_m} outside [{m_lo},{m_hi}]"));
        }
        if m_lo != m_hi {
            println!("JOHNSON_REFERENCE_SLACK_RESOLVED n={} k={} m={reference_m}",word.n,word.k);
        }
        johnson_count(word, delta, reference_m)?
    } else {
        johnson_count_enclosure(word, delta, m_lo, m_hi)?
    };

    let twice_errors =
        u(2)?.mul(errors)?;

    let distance_i =
        u(distance)?;

    let list =
        if twice_errors.upper()
            < distance_i.lower()
        {

            1

        } else if twice_errors.lower()
            >= distance_i.upper()
        {

            johnson_list(
                agree,rate,
            )?

        } else {

            return Err(
                "ambiguous unique-decoding boundary".into()
            );

        };

    Ok(ProximityBounds {

        agree,
        delta,

        count,

        list,

        source: Source::Johnson,

    })
}

pub fn analyse(
    geometry: &StageGeometry,
    m: u64,
) -> Result<GroupBounds,String> {

    let main =
        Word::from_code(
            &geometry.main,
        )?;

    let mask =
        Word::from_code(
            &geometry.mask,
        )?.repeated(main.n)?;

    let mask_rules =
        u128::from(mask.k)
            * u128::from(main.n)
        >
        u128::from(main.k)
            * u128::from(mask.n);

    if geometry.stage.k > 0
        && geometry.stage.h == 0
        && mask_rules
    {

        return Err(
            "invalid single-mask geometry".into()
        );

    }

    let (a,mut z) =
        if mask_rules {

            let z =
                johnson(mask,m)?;

            let a =
                at_distance_from(
                    main,
                    z.agree,
                    Some((mask,m)),
                )?;

            (a,z)

        } else {

            let a =
                johnson(main,m)?;

            let z =
                at_distance_from(
                    mask,
                    a.agree,
                    Some((main,m)),
                )?;

            (a,z)

        };

    if z.source == Source::Johnson {

        z.count =
            z.count.add(u(z.list)?)?;

    }

    Ok(GroupBounds {

        main: a,
        mask: z,

        list: a.list.max(z.list),

        m,

    })
}

#[derive(Debug,Clone,Copy)]
pub struct GroupErrors {

    pub closeness: I,
    pub sample: I,
    pub field: I,

}

pub fn group_errors(
    setting: &Settings,
    geometry: &StageGeometry,
    load: &Load,
    a: &GroupBounds,
) -> Result<GroupErrors,String> {

    let q =
        challenge_cardinality()?;

    let list =
        u(a.list)?;

    let closeness =
        if geometry.stage.k == 0 {

            a.main.count
                .add(list)?
                .add(a.mask.count)?
                .div(q)?

        } else {

            let mut numerator =
                a.main.count
                    .add(
                        u(2)?.mul(list)?
                    )?;

            if geometry.stage.h > 0 {

                numerator =
                    numerator.add(
                        u(2)?
                            .mul(a.mask.count)?
                    )?;

            }

            numerator.div(q)?

        };

    let pair =
        if load.cube_bits >= 2 {

            u(u64::from(load.cube_bits))?
                .div(q)?

        } else {

            one()?
                .div(q.sub(one()?)?)?

        };

    let sample =
        u(load.messages)?
            .mul(list.pow(2)?)?
            .div(u(2)?)?
            .mul(
                pair.pow(setting.samples)?
            )?;

    let degree =
        load.batched_rows
            .saturating_sub(1)
            .checked_add(1)
            .ok_or("field degree overflow")?;

    let field =
        list.mul(u(degree)?)?.div(q)?;

    Ok(GroupErrors {

        closeness,
        sample,
        field,

    })
}

pub fn group_decisions(
    setting: &Settings,
    errors: GroupErrors,
) -> Result<[Decision;3],String> {

    let close_goal =
        error_goal(
            setting.target,
            setting.closeness_work,
            setting.instances,
        )?;

    let sample_goal =
        error_goal(
            setting.target,
            setting.sample_work,
            setting.instances,
        )?;

    let field_goal =
        error_goal(
            setting.target,
            setting.field_work,
            setting.instances,
        )?;

    Ok([

        errors.closeness.le(close_goal),

        errors.sample.le(sample_goal),

        errors.field.le(field_goal),

    ])
}

pub fn cs_extra(
    setting: &Settings,
    next_list: u64,
    t: u64,
    old_rows: u64,
    symbols: u64,
) -> Result<I,String> {

    let rows =
        symbols.checked_mul(t)
            .and_then(
                |v|v.checked_add(old_rows)
            )
            .and_then(
                |v|v.checked_add(setting.samples)
            )
            .ok_or("CS row count overflow")?;

    u(next_list)?
        .mul(
            u(rows.saturating_sub(1))?
        )?
        .div(challenge_cardinality()?)
}

#[derive(Debug,Clone,Copy)]
pub struct StageCertificate {

    pub m: u64,

    pub positions: u64,

    pub agree: I,

    pub list: u64,

    pub closeness: I,

    pub sample: I,

    pub field: I,

}

/// Independently certify numerical candidates.
///
/// This checks the adjacent m boundary, not a
/// global maximality theorem for arbitrary shapes.
///
/// Query minimality is established by excluding
/// every smaller positive query count.
pub fn certify(
    setting: &Settings,
    stages: &[StageGeometry],
    initial_rows: u64,
    candidates: &[Analysis],
    budgets: &[QueryBudget],
) -> Result<Vec<StageCertificate>,String> {

    setting.validate()?;

    let n=stages.len();

    if n<2
        || n!=candidates.len()
        || n!=budgets.len()
    {

        return Err(
            "certificate inventory mismatch".into()
        );

    }

    if stages[n-1].stage.k != 0
        || stages[n-1].stage.h != 0
    {

        return Err(
            "invalid terminal stage".into()
        );

    }

    let mut certified=Vec::new();

    let mut groups=Vec::new();

    for i in 0..n {

        let g=&stages[i];

        let load =
            if i==0 {

                lin_initial_load(
                    g,initial_rows,
                )?

            } else {

                subsequent_load(
                    &stages[i-1],
                    g,
                )?

            };

        let m =
            candidates[i].m;

        let a =
            analyse(g,m)?;

        if a.list as f64
            != candidates[i].list
        {

            return Err(format!(
                "stage {i}: list mismatch"
            ));

        }

        let errors =
            group_errors(
                setting,g,&load,&a,
            )?;

        for (j,d) in
            group_decisions(
                setting,errors,
            )?.into_iter().enumerate()
        {

            require_true(
                d,
                &format!(
                    "stage {i} group error {j}"
                ),
            )?;

        }

        let next_m =
            m.checked_add(1)
                .ok_or("m overflow")?;

        let next =
            analyse(g,next_m)?;

        let next_errors =
            group_errors(
                setting,g,&load,&next,
            )?;

        let next_decisions =
            group_decisions(
                setting,next_errors,
            )?;

        if !next_decisions.contains(
            &Decision::Disproven
        )
        {

            return Err(format!(
                "stage {i}: m+1 failure not certified"
            ));

        }

        certified.push(
            StageCertificate {

                m,

                positions:budgets[i].positions,

                agree:a.main.agree,

                list:a.list,

                closeness:errors.closeness,

                sample:errors.sample,

                field:errors.field,

            }
        );

        groups.push(a);

    }

    let goal =
        error_goal(
            setting.target,
            setting.query_work,
            setting.instances,
        )?;

    for i in 0..n {

        let budget=budgets[i];

        if budget.work
            != u64::from(setting.query_work)
        {

            return Err(format!(
                "stage {i}: work mismatch"
            ));

        }

        stages[i].check_budget(budget)?;

        let t=budget.positions;

        // Bound the audit's exhaustive minimality
        // check to prevent unbounded execution.

        if t==0 || t>1_000_000 {

            return Err(
                "unsupported query certificate size".into()
            );

        }

        let extra=|draws:u64|
            ->Result<I,String>
        {

            if i+1==n {

                zero()

            } else {

                cs_extra(
                    setting,
                    groups[i+1].list,
                    draws,
                    1,
                    3,
                )

            }

        };

        require_true(
            query_decision(
                groups[i].main.agree,
                t,
                extra(t)?,
                goal,
            )?,
            &format!(
                "stage {i} selected query count"
            ),
        )?;

        // CS's batching error increases with t,
        // so checking every smaller integer is
        // stronger than testing t-1 alone.

        for smaller in 1..t {

            require_false(
                query_decision(
                    groups[i].main.agree,
                    smaller,
                    extra(smaller)?,
                    goal,
                )?,
                &format!(
                    "stage {i} smaller query count {smaller}"
                ),
            )?;

        }

    }

    Ok(certified)
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn johnson_list_enclosed() {

        let a=johnson(
            Word {
                n:262144,
                k:20214,
            },
            295,
        ).unwrap();

        assert_eq!(a.list,384);

        assert!(
            a.agree.contains(
                (20214.0_f64/262144.0)
                    .sqrt()
                    *(1.0+1.0/295.0)
            )
        );

    }

    #[test]
    fn johnson_invalid_m() {

        assert!(
            johnson(
                Word {
                    n:1024,
                    k:32,
                },
                2,
            ).is_err()
        );

    }

    #[test]
    fn johnson_rate_rejected() {

        assert!(
            johnson(
                Word {
                    n:1024,
                    k:1024,
                },
                100,
            ).is_err()
        );

    }

    #[test]
    fn third_radius_count() {

        let a=at_distance(
            Word {
                n:100,
                k:20,
            },
            I::exact(0.875).unwrap(),
        ).unwrap();

        assert_eq!(a.source,Source::Third);

        assert!(a.count.contains(13.0));

        assert_eq!(a.list,1);

    }

    #[test]
    fn ambiguous_floor_rejected() {

        let a=I::new(
            3.99,4.01,
        ).unwrap();

        assert!(
            floor_exact(a,"test").is_err()
        );

    }

    #[test]
    fn ambiguous_ceil_rejected() {

        let a=I::new(
            3.99,4.01,
        ).unwrap();

        assert!(
            ceil_exact(a,"test").is_err()
        );

    }

    #[test]
    fn johnson_slack_boundary_count_encloses_both_candidates() {
        let w = Word { n: 4096, k: 1024 };
        let a = johnson(w, 348).unwrap();
        let root = rho(w).unwrap().sqrt().unwrap();
        let q = root.div(a.agree.sub(root).unwrap()).unwrap();
        assert_eq!(q.ceil_bounds().unwrap(), (348, 349));
        let result = at_distance(w, a.agree).unwrap();
        assert_eq!(result.source, Source::Johnson);
        let lower = johnson_count(w, result.delta, 348).unwrap();
        let upper = johnson_count(w, result.delta, 349).unwrap();
        assert!(result.count.lower() <= lower.lower());
        assert!(result.count.upper() >= upper.upper());
        // A target between the two counts cannot become a proved bound.
        let target = I::exact((lower.upper() + upper.lower()) / 2.0).unwrap();
        assert_eq!(result.count.le(target), Decision::Undetermined);
    }

    #[test]
    fn shared_rate_boundary_uses_proven_reference_rounding() {
        let w=Word {n:32768,k:284};
        let a=johnson(w,202).unwrap();
        let result=at_distance_from(w,a.agree,Some((w,202))).unwrap();
        let expected=johnson_count(w,result.delta,203).unwrap();
        assert_eq!(result.count,expected);
        let smaller=johnson_count(w,result.delta,202).unwrap();
        let threshold=I::exact((smaller.upper()+expected.lower())/2.0).unwrap();
        assert_eq!(result.count.le(threshold),Decision::Disproven);
        // Without provenance the same interval must stay unresolved.
        assert_eq!(at_distance(w,a.agree).unwrap().count.le(threshold),Decision::Undetermined);
        let w=Word {n:4096,k:1024};
        let a=johnson(w,256).unwrap();
        let result=at_distance_from(w,a.agree,Some((w,256))).unwrap();
        assert_eq!(result.count,johnson_count(w,result.delta,256).unwrap());
    }

    #[test]
    fn johnson_count_enclosure_preserves_unambiguous_case() {
        let w = Word { n: 4096, k: 1024 };
        let d = I::exact(0.4).unwrap();
        let a = johnson_count(w, d, 348).unwrap();
        assert_eq!(johnson_count_enclosure(w, d, 348, 348).unwrap(), a);
        assert!(johnson_count_enclosure(w, d, 349, 348).is_err());
        assert!(johnson_count_enclosure(w, d, 2, 3).is_err());
    }

    #[test]
    fn cs_batching_error_increases() {

        let s=Settings {
            target:128,
            samples:1,
            instances:1,
            field_work:0,
            sample_work:0,
            closeness_work:0,
            query_work:20,
        };

        let a=cs_extra(
            &s,458,59,1,3,
        ).unwrap();

        let b=cs_extra(
            &s,458,60,1,3,
        ).unwrap();

        assert_eq!(
            a.le(b),
            Decision::Proven,
        );

    }

    #[test]
    fn overlapping_bound_not_accepted() {

        assert!(
            require_true(
                Decision::Undetermined,
                "test",
            ).is_err()
        );

    }

    #[test]
    fn unresolved_failure_not_accepted() {

        assert!(
            require_false(
                Decision::Undetermined,
                "test",
            ).is_err()
        );

    }

    #[test]
    fn exact_fixture_group_boundary() {

        let w=Word {
            n:262144,
            k:20214,
        };

        let a=johnson(w,295).unwrap();

        let b=johnson(w,296).unwrap();

        assert_eq!(
            a.count.le(b.count),
            Decision::Proven,
        );

    }

}
