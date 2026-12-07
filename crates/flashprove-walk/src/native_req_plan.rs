//! Native REQ commitment planning.
//!
//! Uses the existing BoundRequest, group geometry,
//! TreeBook and SEND sampling implementation.
//!
//! The request shape remains externally supplied.
//! This is structural planning, not authorization
//! of the request shape or its security bounds.

use flashprove_iop::{
    book::{OracleNotice, TreeBook},
    code::Codes,
    relation::Statement,
    req_bound::BoundRequest,
    send,
    shapes::OracleShape,
};

use flashprove_transcript::first_query::Round;

use crate::native_iopp_plan::Planner;

#[derive(Debug, Clone)]
pub struct SendPlan {

    pub notices: Vec<OracleNotice>,

    pub roots: u64,

    pub answers: u64,

    pub cube_bits: u32,

    pub samples: u32,

    pub trees: Vec<PlannedTree>,

    pub rounds: Vec<Round>,

}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedTree {

    pub log_n: u32,

    pub log_n_zk: u32,

    pub main_width: u64,

    pub mask_width: u64,

}

fn add(a:u64,b:u64)->Result<u64,String> {

    a.checked_add(b)
        .ok_or_else(
            ||"REQ planner addition overflow".into()
        )

}

fn mul(a:u64,b:u64)->Result<u64,String> {

    a.checked_mul(b)
        .ok_or_else(
            ||"REQ planner multiplication overflow".into()
        )

}

/// Plan SEND for a set of simultaneous oracle
/// notices. Root counts come from TreeBook,
/// and challenge geometry from send::seed_shape.
///
/// Scope: SEND with its own answer round.
pub fn plan_send(
    codes:&Codes,
    notices:&[OracleNotice],
)->Result<SendPlan,String> {

    if notices.is_empty() {

        return Err(
            "REQ planner: empty SEND".into()
        );

    }

    let mut statement=
        Statement::new(codes.clone());

    let mut book=TreeBook::new(0);

    // Validate and lay out all notices before
    // computing their sample-cube dimensions.

    book.enter(
        &mut statement,
        notices,
    ).map_err(|e|format!("{e:?}"))?;

    let shapes:Vec<_>=notices.iter()
        .map(|n|n.shape)
        .collect();

    let (cube_bits,samples)=
        send::seed_shape(
            codes,&shapes,
        );

    let mut answers=0_u64;

    for shape in &shapes {

        answers=add(
            answers,
            u64::from(shape.answers),
        )?;

    }

    if answers==0 || samples==0 {

        return Err(
            "REQ planner: SEND has no samples".into()
        );

    }

    let roots=u64::try_from(book.trees())
        .map_err(
            |_|"REQ planner: tree count overflow"
        )?;

    if roots==0 {

        return Err(
            "REQ planner: SEND has no roots".into()
        );

    }

    let mut planner=Planner::new();

    planner.send_seed(
        roots,
        cube_bits,
        u64::from(samples),
    )?;

    planner.send_answer(answers)?;

    let rounds=planner.into_rounds();

    if rounds.len()!=2
        ||rounds[0].message_bytes!=mul(roots,32)?
        ||rounds[1].message_bytes!=mul(answers,24)?
    {

        return Err(
            "REQ planner: inconsistent SEND geometry".into()
        );

    }

    let mut trees=Vec::new();

    for i in 0..book.trees() {

        let index=u32::try_from(i)
            .map_err(
                |_|"REQ planner: tree index overflow"
            )?;

        let tree=book.tree(index);

        trees.push(PlannedTree {

            log_n:tree.log_n,

            log_n_zk:tree.log_n_zk,

            main_width:tree.main_width(),

            mask_width:tree.mask_width(),

        });

    }

    Ok(SendPlan {

        notices:notices.to_vec(),

        roots,

        answers,

        cube_bits,

        samples,

        trees,

        rounds,

    })

}

/// Construct the first segment's initial
/// SEND from its moment-zero oracle notices,
/// closing FOLD mask, and at-start riders.
///
/// Mirrors ReqVerifier::first().
pub fn initial_notices(
    codes:&Codes,
    request:&BoundRequest,
)->Result<Vec<OracleNotice>,String> {

    request.validate_codes(codes)
        .map_err(|e|e.to_string())?;

    let groups=request.groups()
        .map_err(|e|e.to_string())?;

    let group=groups.first()
        .ok_or("REQ planner: missing first group")?;

    let link=request.request.links.first()
        .ok_or("REQ planner: missing first segment")?;

    if link.plain!=0 {

        return Err(
            "REQ planner: initial plain scalars unsupported"
                .into()
        );

    }

    let mut notices:Vec<_>=link.messages.iter()
        .filter(|m|m.moment==0)
        .map(|m|OracleNotice {

            shape:m.shape,

            leaf_class:m.leaf_class,

        })
        .collect();

    if notices.is_empty() {

        return Err(
            "REQ planner: missing moment-zero message"
                .into()
        );

    }

    let mask_rows=1_u64.checked_shl(group.h)
        .ok_or(
            "REQ planner: closing mask row overflow"
        )?;

    notices.push(OracleNotice {

        shape:OracleShape {

            code:None,

            main_rows:0,

            main_deg:1,

            mask_rows,

            mask_code:Some(
                request.request.mask_code
            ),

            answers:0,

        },

        leaf_class:0,

    });

    for rider in &request.riders {

        notices.push(OracleNotice {

            shape:rider.shape,

            leaf_class:rider.leaf_class,

        });

    }

    Ok(notices)

}

pub fn initial_send(
    codes:&Codes,
    request:&BoundRequest,
)->Result<SendPlan,String> {

    let notices=initial_notices(
        codes,request,
    )?;

    plan_send(codes,&notices)

}

/// Later commitment points within a segment.
///
/// No carrying oracle or new closing FOLD mask
/// is inserted at these moments.
pub fn later_send(
    codes:&Codes,
    request:&BoundRequest,
    link:usize,
    moment:u32,
)->Result<SendPlan,String> {

    if moment==0 {

        return Err(
            "REQ planner: moment zero uses segment start"
                .into()
        );

    }

    request.validate_codes(codes)
        .map_err(|e|e.to_string())?;

    let link=request.request.links.get(link)
        .ok_or("REQ planner: unknown segment")?;

    let notices:Vec<_>=link.messages.iter()
        .filter(|m|m.moment==moment)
        .map(|m|OracleNotice {

            shape:m.shape,

            leaf_class:m.leaf_class,

        })
        .collect();

    plan_send(
        codes,&notices,
    )

}

/// REQ transition carried relations:
///
/// 1 + old_samples + positions*(3+kept_rows).
pub fn carried_rows(
    positions:u64,
    kept_rows:u64,
    old_samples:u64,
)->Result<u64,String> {

    add(
        add(1,old_samples)?,
        mul(
            positions,
            add(3,kept_rows)?,
        )?,
    )

}

/// BAT inventory at a segment's closing.
pub fn closing_rows(
    subproof_rows:u64,
    carried:u64,
    sample_rows:u64,
)->Result<u64,String> {

    add(
        add(subproof_rows,carried)?,
        sample_rows,
    )

}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn carried_rows_without_kept() {

        assert_eq!(
            carried_rows(59,0,0).unwrap(),
            178,
        );

    }

    #[test]
    fn carried_rows_with_kept() {

        assert_eq!(
            carried_rows(59,2,1).unwrap(),
            297,
        );

    }

    #[test]
    fn carried_overflow_rejected() {

        assert!(
            carried_rows(
                u64::MAX,1,0,
            ).is_err()
        );

    }

    #[test]
    fn closing_rows_formula() {

        assert_eq!(
            closing_rows(12,178,4)
                .unwrap(),
            194,
        );

    }

    #[test]
    fn closing_rows_overflow_rejected() {

        assert!(
            closing_rows(
                u64::MAX,1,0,
            ).is_err()
        );

    }

}
