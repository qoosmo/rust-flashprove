//! Certified sizing of a recorded Reed-Solomon table.
//!
//! Upstream:
//! blocks/numbers/codes.h
//! blocks/numbers/blocks.h::size_recorded_table
//! blocks/numbers/blocks.h::scope_positions
//!
//! Uses outward-rounded binary64 intervals.
//! Unresolved comparisons fail closed.
//! Not a general port of upstream 192-bit Real.

use crate::{
    native_interval::{
        Interval,
        Decision,
        challenge_cardinality,
        error_goal,
    },
    native_lin_geometry::TableGeometry,
};

fn integer(x:u64)->Result<Interval,String> {
    Interval::integer(x)
}

fn compare(
    x:Interval,
    y:Interval,
)->Decision {
    if x.upper()<=y.lower() {
        Decision::Proven
    } else if x.lower()>y.upper() {
        Decision::Disproven
    } else {
        Decision::Undetermined
    }
}

fn decided(
    x:Interval,
    y:Interval,
)->Result<bool,String> {
    match compare(x,y) {
        Decision::Proven=>Ok(true),
        Decision::Disproven=>Ok(false),
        Decision::Undetermined=>Err(
            format!(
                "unresolved table comparison: {x:?} <= {y:?}"
            )
        ),
    }
}

fn fields(
    policy:&str,
    prefix:&[&str],
    count:usize,
)->Result<Vec<u64>,String> {
    let mut result=None;

    for line in policy.lines() {
        let w:Vec<_>=line
            .split('#')
            .next().unwrap_or("")
            .split_whitespace()
            .collect();

        if w.starts_with(prefix) {
            if result.is_some() {
                return Err(format!(
                    "duplicate table policy {prefix:?}"
                ));
            }

            let values=w[prefix.len()..]
                .iter()
                .map(|x|x.parse::<u64>()
                    .map_err(|e|e.to_string()))
                .collect::<Result<Vec<_>,_>>()?;

            if values.len()!=count {
                return Err(format!(
                    "invalid table policy {prefix:?}"
                ));
            }

            result=Some(values);
        }
    }

    result.ok_or_else(||format!(
        "missing table policy {prefix:?}"
    ))
}

fn word(x:u64)->Result<u32,String> {
    u32::try_from(x)
        .map_err(|_|"table policy overflow".into())
}

#[derive(Debug,Clone,Copy)]
pub struct TableSecurity {
    pub table:TableGeometry,
    pub target:u32,
    pub closeness_once:u32,
    pub closeness_shared:u32,
    pub query_shared:u32,
}

impl TableSecurity {
    pub fn from_policy(
        policy:&[u8],
    )->Result<Self,String> {
        let text=std::str::from_utf8(policy)
            .map_err(|e|e.to_string())?;

        let table=TableGeometry::from_policy(
            policy
        )?;

        // Supported recorded-table profile:
        // Goldilocks RS and one record answer.
        if table.samples!=1 {
            return Err(
                "unsupported record answer count".into()
            );
        }

        let target=word(
            fields(text,&["sec"],1)?[0]
        )?;

        let closeness=fields(
            text,&["work","closeness"],3
        )?;

        let query=fields(
            text,&["work","positions"],3
        )?;

        let out=Self {
            table,
            target,
            closeness_once:word(closeness[2])?,
            closeness_shared:word(closeness[1])?,
            query_shared:word(query[1])?,
        };

        if target==0
            || target>256
            ||out.closeness_once>target
            ||out.closeness_shared>target
            ||out.query_shared>target
        {
            return Err(
                "invalid recorded-table security".into()
            );
        }

        Ok(out)
    }

    pub fn rate_numerator(
        &self,
    )->Result<u64,String> {
        self.table.code.ell
            .checked_add(self.table.code.r)
            .and_then(|x|x.checked_sub(1))
            .ok_or_else(||"RS degree overflow".into())
    }
}

#[derive(Debug,Clone,Copy)]
pub struct TableProximity {
    pub m:u64,
    pub agree:Interval,
    pub count:Interval,
    pub list:u64,
    pub fold_error:Interval,
    pub record_error:Interval,
}

pub fn proximity(
    s:&TableSecurity,
    m:u64,
)->Result<TableProximity,String> {
    if m<3 || m>(1_u64<<40) {
        return Err(
            "invalid recorded-table Johnson m".into()
        );
    }

    let one=integer(1)?;
    let two=integer(2)?;
    let three=integer(3)?;

    let n=s.table.code.n();
    let k=s.rate_numerator()?;

    if k==0 ||k>=n {
        return Err(
            "invalid recorded-table rate".into()
        );
    }

    // CodeSize::k for ordinary Reed-Solomon:
    // degree = ell + r - 1.
    let rho=integer(k)?.div(integer(n)?)?;
    let root=rho.sqrt()?;

    let agree=root.add(
        root.div(integer(m)?)?
    )?;

    if agree.upper()>=1.0 {
        return Err(
            "invalid Johnson agreement".into()
        );
    }

    let delta=one.sub(agree)?;

    let denominator=agree.mul(agree)?
        .sub(rho)?;

    let list_interval=agree.sub(rho)?
        .div(denominator)?;

    let (list_lo,list_hi)=
        list_interval.floor_bounds()?;

    // Require the upstream integer list bound
    // to be unambiguous under our intervals.
    if list_lo!=list_hi || list_lo==0 {
        return Err(
            "Johnson list floor unresolved".into()
        );
    }

    let list=list_hi;

    let big_m=integer(m)?
        .add(Interval::exact(0.5)?)?;

    let first=two.mul(big_m.pow(5)?)?;

    let second=three
        .mul(big_m)?
        .mul(delta)?
        .mul(rho)?;

    let count=first.add(second)?
        .div(
            three.mul(rho)?.mul(root)?
        )?
        .mul(integer(n)?)?
        .add(big_m.div(root)?)?;

    let q=challenge_cardinality()?;

    let fold_error=integer(
        u64::from(s.table.v)
    )?
        .mul(count.add(integer(list)?)?)?
        .div(q)?;

    let cube=u64::from(
        s.table.code.log_ell()
    );

    let record_error=integer(list)?
        .pow(2)?
        .div(two)?
        .mul(
            integer(cube)?.div(q)?
                .pow(u64::from(s.table.samples))?
        )?;

    Ok(TableProximity {
        m,
        agree,
        count,
        list,
        fold_error,
        record_error,
    })
}

pub fn point_error(
    s:&TableSecurity,
    p:&TableProximity,
    sharing:u64,
)->Result<Interval,String> {
    let degree=sharing
        .checked_mul(u64::from(s.table.k_col))
        .ok_or("table point degree overflow")?;

    let field=integer(degree)?
        .div(challenge_cardinality()?)?;

    field.add(
        integer(2)?.mul(p.fold_error)?
    )
}

fn admissible(
    s:&TableSecurity,
    m:u64,
    once:bool,
)->Result<bool,String> {
    let p=proximity(s,m)?;

    let sharing=if once {
        1
    } else {
        s.table.slots
    };

    let work=if once {
        s.closeness_once
    } else {
        s.closeness_shared
    };

    let point_goal=error_goal(
        s.target,work,1
    )?;

    if !decided(
        point_error(s,&p,sharing)?,
        point_goal,
    )? {
        return Ok(false);
    }

    if once && !decided(
        p.record_error,
        error_goal(s.target,0,1)?,
    )? {
        return Ok(false);
    }

    Ok(true)
}

/// Supported low-rate profile.
///
/// On this profile m=3 has valid agreement.
/// For increasing m, delta and M increase,
/// so the Johnson count increases.
/// The Johnson list bound is nondecreasing.
///
/// Search uses certified decisions only.
fn largest_m(
    s:&TableSecurity,
    once:bool,
)->Result<u64,String> {
    if !admissible(s,3,once)? {
        return Err(
            "unsupported table sizing interval".into()
        );
    }

    let limit=1_u64<<40;

    let mut lo=3;
    let mut hi=4;

    while admissible(s,hi,once)? {
        lo=hi;

        if hi==limit {
            return Err(
                "table Johnson search limit reached".into()
            );
        }

        hi=hi.checked_mul(2)
            .ok_or("table search overflow")?
            .min(limit);
    }

    while hi-lo>1 {
        let mid=lo+(hi-lo)/2;

        if admissible(s,mid,once)? {
            lo=mid;
        } else {
            hi=mid;
        }
    }

    if !admissible(s,lo,once)?
        ||admissible(s,lo+1,once)?
    {
        return Err(
            "table Johnson boundary unresolved".into()
        );
    }

    Ok(lo)
}

fn columns(
    agree:Interval,
    goal:Interval,
)->Result<u64,String> {
    if agree.lower()<=0.0
        ||agree.upper()>=1.0
    {
        return Err(
            "invalid table column agreement".into()
        );
    }

    let good=|t:u64|
        ->Result<bool,String>
    {
        decided(agree.pow(t)?,goal)
    };

    let mut lo=0;
    let mut hi=1;

    while !good(hi)? {
        lo=hi;

        hi=hi.checked_mul(2)
            .ok_or("column search overflow")?;

        if hi>(1_u64<<32) {
            return Err(
                "column search limit reached".into()
            );
        }
    }

    while hi-lo>1 {
        let mid=lo+(hi-lo)/2;

        if good(mid)? {
            hi=mid;
        } else {
            lo=mid;
        }
    }

    if !good(hi)?
        ||(hi>1 && good(hi-1)?)
    {
        return Err(
            "column minimality unresolved".into()
        );
    }

    Ok(hi)
}

#[derive(Debug,Clone)]
pub struct RecordedTableSizing {
    pub security:TableSecurity,
    pub once:TableProximity,
    pub later:TableProximity,
    pub later_uncapped:u64,
    pub columns:u64,
    pub once_point_ratio:Interval,
    pub once_next_ratio:Interval,
    pub record_ratio:Interval,
    pub query_ratio:Interval,
    pub previous_query_ratio:Interval,
}

pub fn derive(
    policy:&[u8],
)->Result<RecordedTableSizing,String> {
    let security=TableSecurity::from_policy(
        policy
    )?;

    let m_once=largest_m(
        &security,true
    )?;

    let m_later_uncapped=largest_m(
        &security,false
    )?;

    let m_later=m_once.min(
        m_later_uncapped
    );

    let once=proximity(
        &security,m_once
    )?;

    let later=proximity(
        &security,m_later
    )?;

    if !admissible(
        &security,m_later,false
    )? {
        return Err(
            "capped later distance inadmissible".into()
        );
    }

    let goal=error_goal(
        security.target,
        security.query_shared,
        1,
    )?;

    let nu=columns(later.agree,goal)?;

    let point_goal=error_goal(
        security.target,
        security.closeness_once,
        1,
    )?;

    let next=proximity(
        &security,m_once+1
    )?;

    Ok(RecordedTableSizing {
        security,
        once,
        later,
        later_uncapped:m_later_uncapped,
        columns:nu,

        once_point_ratio:
            point_error(&security,&once,1)?
                .div(point_goal)?,

        once_next_ratio:
            point_error(&security,&next,1)?
                .div(point_goal)?,

        record_ratio:
            once.record_error.div(
                error_goal(security.target,0,1)?
            )?,

        query_ratio:
            later.agree.pow(nu)?.div(goal)?,

        previous_query_ratio:
            later.agree.pow(nu-1)?.div(goal)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_is_conservative() {
        assert_eq!(
            compare(
                Interval::new(0.5,0.75).unwrap(),
                Interval::exact(1.0).unwrap(),
            ),
            Decision::Proven,
        );

        assert_eq!(
            compare(
                Interval::new(0.9,1.1).unwrap(),
                Interval::exact(1.0).unwrap(),
            ),
            Decision::Undetermined,
        );
    }

    #[test]
    fn exact_column_boundary() {
        let agree=Interval::exact(0.5).unwrap();

        let goal=Interval::exact(0.07).unwrap();

        assert_eq!(
            columns(agree,goal).unwrap(),
            4,
        );
    }

    #[test]
    fn invalid_agreement_rejected() {
        assert!(
            columns(
                Interval::exact(1.0).unwrap(),
                Interval::exact(0.01).unwrap(),
            ).is_err()
        );
    }

    #[test]
    fn ambiguous_comparison_rejected() {
        assert!(
            decided(
                Interval::new(0.9,1.1).unwrap(),
                Interval::exact(1.0).unwrap(),
            ).is_err()
        );
    }
}
