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

/// Explicit LOC sizing input.
///
/// The query budget is not independently
/// authorized by this structural planner.
#[derive(Debug, Clone, Copy)]
pub struct LocBudget {
    pub positions: u64,
    pub work: u64,
}

#[derive(Debug, Clone)]
pub struct TransitionPlan {

    pub group: usize,

    pub commitment: SendPlan,

    pub rounds: Vec<Round>,

    pub kept_rows: u64,

    pub old_samples: u64,

    pub carried: u64,

    pub current_samples: u64,

}

/// Construct the notices for a group's first
/// commitment, including the terminal group.
///
/// Ordering follows req_plan() and the native
/// request_start transition verifier.
pub fn transition_notices(
    codes: &Codes,
    request: &BoundRequest,
    index: usize,
) -> Result<Vec<OracleNotice>, String> {

    request.validate_codes(codes)
        .map_err(|e| e.to_string())?;

    let groups = request.groups()
        .map_err(|e| e.to_string())?;

    if index == 0 {

        return Err(
            "REQ transition requires a preceding group".into()
        );

    }

    let group = groups.get(index)
        .ok_or("REQ transition group out of range")?;

    let carrying = group.carrying
        .ok_or("REQ transition missing carrying message")?;

    let mut notices = vec![
        OracleNotice {
            shape: carrying,
            leaf_class: 0,
        }
    ];

    for kept in &group.kept {

        notices.push(OracleNotice {
            shape: kept.shape,
            leaf_class: kept.leaf_class,
        });

    }

    if let Some(link) =
        request.request.links.get(index)
    {

        for m in link.messages.iter()
            .filter(|m| m.moment == 0)
        {

            notices.push(OracleNotice {
                shape: m.shape,
                leaf_class: m.leaf_class,
            });

        }

    }

    let mask_rows =
        1_u64.checked_shl(group.h)
            .ok_or("REQ transition mask overflow")?;

    notices.push(OracleNotice {

        shape: OracleShape {

            code: None,

            main_rows: 0,

            main_deg: 1,

            mask_rows,

            mask_code: Some(
                request.request.mask_code
            ),

            answers: 0,

        },

        leaf_class: 0,

    });

    Ok(notices)

}

/// Build an empty algebraic round record.
fn transition_round(name: &str) -> Round {

    Round {

        name: name.into(),

        count: 1,

        work: 0,

        message_bytes: 0,

        roots: 0,

        answers: 0,

        draw_e: 0,

        nonzero: 0,

        positions: 0,

        log_n: 0,

        trits: 0,

        rows: 0,

    }

}

/// Construct the LOC round that carries the
/// answers to a transition SEND.
///
/// The answers use the current group's seed;
/// the sampled positions authenticate the
/// previous group's commitments.
pub fn transition_loc(
    answers: u64,
    log_n: u32,
    budget: LocBudget,
) -> Result<Round, String> {

    if answers == 0
        || log_n == 0
        || log_n > 32
        || budget.positions == 0
        || budget.work > 64
    {

        return Err(
            "invalid REQ transition LOC geometry".into()
        );

    }

    let domain = 1_u64
        .checked_shl(log_n)
        .ok_or("REQ LOC domain overflow")?;

    if budget.positions > domain {

        return Err(
            "REQ LOC query count exceeds domain".into()
        );

    }

    let mut round =
        transition_round("LOC");

    round.message_bytes =
        mul(answers, 24)?;

    round.answers = answers;

    round.positions =
        budget.positions;

    round.log_n =
        u64::from(log_n);

    round.work = budget.work;

    Ok(round)

}

/// Construct one transition from the bound
/// request shape and an explicit LOC budget.
///
/// This does not consume reference SEND or
/// LOC message geometry.
pub fn plan_transition(
    codes: &Codes,
    request: &BoundRequest,
    index: usize,
    budget: LocBudget,
) -> Result<TransitionPlan, String> {

    let notices = transition_notices(
        codes,
        request,
        index,
    )?;

    let commitment =
        plan_send(codes, &notices)?;

    let groups = request.groups()
        .map_err(|e| e.to_string())?;

    let group = groups.get(index)
        .ok_or("missing transition group")?;

    let previous_code = codes.base
        .get(request.request.code as usize)
        .ok_or("missing preceding group code")?;

    let mut kept_rows = 0_u64;

    let mut old_samples = 0_u64;

    for kept in &group.kept {

        kept_rows = add(
            kept_rows,
            kept.shape.main_rows,
        )?;

        old_samples = add(
            old_samples,
            u64::from(kept.shape.answers),
        )?;

    }

    let carried = carried_rows(
        budget.positions,
        kept_rows,
        old_samples,
    )?;

    let mut rounds = Vec::new();

    // A segment's newly public scalars
    // precede its first oracle commitment.

    if let Some(link) =
        request.request.links.get(index)
    {

        if link.plain > 0 {

            let mut reply =
                transition_round("REPLY");

            reply.message_bytes =
                mul(u64::from(link.plain),24)?;

            rounds.push(reply);

        }

    }

    rounds.push(
        commitment.rounds[0].clone()
    );

    // Do not emit commitment.rounds[1]:
    // the answers are carried in LOC.

    rounds.push(
        transition_loc(
            commitment.answers,
            previous_code.log_n,
            budget,
        )?
    );

    Ok(TransitionPlan {

        group: index,

        current_samples:
            commitment.answers,

        commitment,

        rounds,

        kept_rows,

        old_samples,

        carried,

    })

}

#[cfg(test)]
mod transition_tests {

    use super::*;

    #[test]
    fn loc_carries_current_answers() {

        let r = transition_loc(
            4,
            18,
            LocBudget {
                positions: 218,
                work: 20,
            },
        ).unwrap();

        assert_eq!(r.name, "LOC");

        assert_eq!(r.message_bytes, 96);

        assert_eq!(r.answers, 4);

        assert_eq!(r.positions, 218);

        assert_eq!(r.log_n, 18);

        assert_eq!(r.work, 20);

    }

    #[test]
    fn loc_rejects_zero_positions() {

        assert!(
            transition_loc(
                1,
                18,
                LocBudget {
                    positions: 0,
                    work: 20,
                },
            ).is_err()
        );

    }

    #[test]
    fn loc_rejects_domain_overflow() {

        assert!(
            transition_loc(
                1,
                8,
                LocBudget {
                    positions: 257,
                    work: 20,
                },
            ).is_err()
        );

    }

    #[test]
    fn loc_rejects_answer_overflow() {

        assert!(
            transition_loc(
                u64::MAX,
                18,
                LocBudget {
                    positions: 1,
                    work: 20,
                },
            ).is_err()
        );

    }

    #[test]
    fn first_carried_inventory() {

        assert_eq!(
            carried_rows(218, 4, 2)
                .unwrap(),
            1529,
        );

    }

}

#[cfg(test)]
mod reply_round_tests {

    use super::*;

    #[test]
    fn reply_is_single_payload_round() {

        let mut r=transition_round("REPLY");

        r.message_bytes=mul(1,24).unwrap();

        assert_eq!(r.name,"REPLY");
        assert_eq!(r.count,1);
        assert_eq!(r.message_bytes,24);
        assert_eq!(r.draw_e,0);
        assert_eq!(r.answers,0);
        assert_eq!(r.roots,0);
        assert_eq!(r.positions,0);

    }

}
