//! Native initial REQ security sizing.
//!
//! The structural load follows req_load() and
//! frame_shape_of() in the H821 reference.
//!
//! The numerical fixed point reuses the native
//! Johnson sizing and interval certificate.
//!
//! Scope: ordinary Reed-Solomon tails,
//! initial h=0, main-dominant rate geometry.
//!
//! This module deliberately rejects unsupported
//! temporary main-only fallback cases.

use flashprove_iop::{
    code::Code,
    req_bound::BoundRequest,
    shapes::IoppStage,
};

use crate::native_shape_plan::StageGeometry;

use crate::native_req_load::{
    ReqLoad,
    derive_req_load,
};

use crate::native_security_sizing::{
    Settings,
    Load,
    size_group,
    positions,
    request_settings_from_policy,
};

use crate::native_proximity_certificate::{
    analyse as interval_analyse,
    group_errors,
    group_decisions,
};

use crate::native_interval::{
    Interval,
    Decision,
    error_goal,
    query_decision,
};

pub const POSITION_LOAD_BOUND: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkPolicy {

    pub main_log_n: u32,

    pub main_log_ell: u32,

    pub mask_log_n: u32,

    pub mask_log_ell: u32,
}

#[derive(Debug, Clone)]
pub struct ReqSizingInput {

    pub settings: Settings,

    pub policy: LinkPolicy,

    pub structural: ReqLoad,

    pub geometry: StageGeometry,

    pub load: Load,
}

#[derive(Debug, Clone)]
pub struct ReqIteration {

    pub turn: usize,

    pub previous: u64,

    pub required: u64,

    pub next: u64,

    pub m: u64,

    pub agree: f64,
}

#[derive(Debug, Clone)]
pub struct ReqSizingResult {

    pub geometry: StageGeometry,

    pub positions: u64,

    pub m: u64,

    pub iterations: Vec<ReqIteration>,
}

fn pow2(k: u32) -> Result<u64, String> {

    1_u64.checked_shl(k)
        .ok_or_else(
            || "REQ sizing power overflow".into()
        )
}

/// Parse only the link geometry from policy.
///
/// The bound code's message lengths and random
/// tails are not used as solver inputs.
pub fn link_policy(
    policy: &str,
) -> Result<LinkPolicy, String> {

    let rows: Vec<Vec<&str>> =
        policy.lines()
            .map(|l| {

                l.split('#')
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .collect()

            })
            .filter(|l: &Vec<&str>| {

                l.len() >= 2
                    && l[0] == "group"
                    && l[1] == "link"

            })
            .collect();

    if rows.len() != 1
        || rows[0].len() != 7
    {

        return Err(
            "invalid link group policy".into()
        );
    }

    let row = &rows[0];

    let integer = |i: usize|
        -> Result<u32, String>
    {

        row[i].parse()
            .map_err(|_| {

                format!(
                    "invalid link policy field {i}"
                )

            })
    };

    // Current implementation: ordinary
    // Reed-Solomon group rule.

    if integer(2)? != 1 {

        return Err(
            "unsupported link group policy mode"
                .into()
        );
    }

    let p = LinkPolicy {

        main_log_n: integer(3)?,

        main_log_ell: integer(4)?,

        mask_log_n: integer(5)?,

        mask_log_ell: integer(6)?,
    };

    if p.main_log_n > 32
        || p.mask_log_n > p.main_log_n
        || p.main_log_ell >= p.main_log_n
        || p.mask_log_ell >= p.mask_log_n
    {

        return Err(
            "invalid link policy dimensions".into()
        );
    }

    Ok(p)
}

/// Upstream frame_shape_of():
///
/// starts with the default eight-message bound,
/// then maximizes 2*link.messages.size()+2.
pub fn message_bound(
    request: &BoundRequest,
) -> Result<u64, String> {

    let mut out = 8_u64;

    for link in &request.request.links {

        let n = u64::try_from(
            link.messages.len()
        ).map_err(
            |_| "REQ message count overflow"
        )?;

        let bound = n.checked_mul(2)
            .and_then(|v| v.checked_add(2))
            .ok_or("REQ message bound overflow")?;

        out = out.max(bound);
    }

    Ok(out)
}

/// Construct the numerical load from policy
/// and the already validated structural load.
pub fn prepare(
    policy: &str,
    request: &BoundRequest,
    open_rows: &[u64],
) -> Result<ReqSizingInput, String> {

    let settings =
        request_settings_from_policy(policy)?;

    settings.validate()?;

    request.validate()
        .map_err(|e| e.to_string())?;

    if settings.samples
        != u64::from(request.request.answers)
    {

        return Err(
            "policy/request sample mismatch".into()
        );
    }

    let p = link_policy(policy)?;

    let (structural, _) =
        derive_req_load(
            request,
            p.main_log_ell,
            p.mask_log_ell,
            open_rows,
        )?;

    let geometry = StageGeometry {

        stage: IoppStage {

            code: request.request.code,

            mask_code:
                request.request.mask_code,

            k: structural.k,

            h: 0,
        },

        main: Code {

            log_n: p.main_log_n,

            ell: pow2(p.main_log_ell)?,

            r: 0,
        },

        mask: Code {

            log_n: p.mask_log_n,

            ell: pow2(p.mask_log_ell)?,

            r: 0,
        },
    };

    let load = Load {

        cube_bits: geometry.cube_bits()?
            .max(structural.cube_bits),

        messages:
            message_bound(request)?,

        batched_rows:
            structural.batched_rows(
                POSITION_LOAD_BOUND
            )?,
    };

    Ok(ReqSizingInput {

        settings,

        policy: p,

        structural,

        geometry,

        load,
    })
}

/// The current initial group has h=0 and a
/// main code whose rate dominates the mask.
///
/// Reject configurations requiring the upstream
/// temporary main-only fallback rather than
/// silently weakening their security analysis.
fn candidate_geometry(
    template: &StageGeometry,
    t: u64,
) -> Result<StageGeometry, String> {

    let mut g = *template;

    g.main.r = t;

    g.mask.r = t;

    if !g.main.ok()
        || !g.mask.ok()
    {

        return Err(
            "REQ randomness exceeds code capacity"
                .into()
        );
    }

    let main_dim = g.main.ell
        .checked_add(g.main.r)
        .and_then(|v| v.checked_sub(1))
        .ok_or("invalid main dimension")?;

    let mask_dim = g.mask.ell
        .checked_add(g.mask.r)
        .and_then(|v| v.checked_sub(1))
        .ok_or("invalid mask dimension")?;

    let main_n = pow2(g.main.log_n)?;

    let mask_n = pow2(g.mask.log_n)?;

    if g.stage.h != 0
        || g.stage.k == 0
        || u128::from(mask_dim)
            * u128::from(main_n)
            > u128::from(main_dim)
                * u128::from(mask_n)
    {

        return Err(
            "unsupported initial REQ rate geometry"
                .into()
        );
    }

    Ok(g)
}

/// Independent fixed point from zero.
///
/// The 4096 upper limit is an explicit check
/// of the upstream load-bound assumption.
pub fn solve(
    input: &ReqSizingInput,
) -> Result<ReqSizingResult, String> {

    let s = &input.settings;

    s.validate()?;

    let goal = 2_f64.powi(
        s.query_work as i32
            - s.target as i32
    ) / s.instances as f64;

    let margin = 2_f64.powi(
        -(s.target as i32) - 30
    );

    let mut t = 0_u64;

    let mut iterations = Vec::new();

    for turn in 0..32 {

        let g = candidate_geometry(
            &input.geometry,
            t,
        )?;

        let a = size_group(
            s,
            &g,
            &input.load,
        )?;

        let required = positions(
            a.main.agree,
            goal,
            margin,
        ).ok_or(
            "REQ position sizing failed"
        )?;

        if required == 0
            || required > POSITION_LOAD_BOUND
        {

            return Err(
                "REQ position load assumption exceeded"
                    .into()
            );
        }

        let next = t.max(required);

        iterations.push(ReqIteration {

            turn,

            previous: t,

            required,

            next,

            m: a.m,

            agree: a.main.agree,
        });

        if next == t {

            certify(
                input,
                &g,
                t,
                a.m,
            )?;

            return Ok(ReqSizingResult {

                geometry: g,

                positions: t,

                m: a.m,

                iterations,
            });
        }

        t = next;
    }

    Err(
        "REQ randomness fixed point did not settle"
            .into()
    )
}

/// Certify final geometry using the existing
/// outward-rounded interval arithmetic.
///
/// Adjacent Johnson boundary certification
/// is not a global maximality proof.
///
/// Query minimality is certified for this
/// final geometry and selected Johnson m.
pub fn certify(
    input: &ReqSizingInput,
    geometry: &StageGeometry,
    t: u64,
    m: u64,
) -> Result<(), String> {

    let s = &input.settings;

    if t == 0
        || t > POSITION_LOAD_BOUND
        || geometry.main.r != t
        || geometry.mask.r != t
    {

        return Err(
            "invalid certified REQ randomness"
                .into()
        );
    }

    let a = interval_analyse(
        geometry,
        m,
    )?;

    let errors = group_errors(
        s,
        geometry,
        &input.load,
        &a,
    )?;

    let decisions = group_decisions(
        s,
        errors,
    )?;

    if decisions.iter()
        .any(|d| *d != Decision::Proven)
    {

        return Err(format!(
            "REQ group interval unresolved: {decisions:?}"
        ));
    }

    let next_m = m.checked_add(1)
        .ok_or("REQ Johnson m overflow")?;

    let next = interval_analyse(
        geometry,
        next_m,
    )?;

    let adjacent = group_decisions(
        s,
        group_errors(
            s,
            geometry,
            &input.load,
            &next,
        )?,
    )?;

    if !adjacent.contains(
        &Decision::Disproven
    ) {

        return Err(
            "REQ adjacent m boundary unresolved"
                .into()
        );
    }

    let target = error_goal(
        s.target,
        s.query_work,
        s.instances,
    )?;

    let extra = Interval::pow2(
        -(s.target as i32) - 30
    )?;

    if query_decision(
        a.main.agree,
        t,
        extra,
        target,
    )? != Decision::Proven
    {

        return Err(
            "REQ final query bound unresolved"
                .into()
        );
    }

    for q in 1..t {

        if query_decision(
            a.main.agree,
            q,
            extra,
            target,
        )? != Decision::Disproven
        {

            return Err(format!(
                "REQ smaller query count {q} not excluded"
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn parse_link_policy() {

        let p = link_policy(
            "group link 1 18 17 17 13"
        ).unwrap();

        assert_eq!(
            p.main_log_n, 18
        );

        assert_eq!(
            p.main_log_ell, 17
        );

        assert_eq!(
            p.mask_log_n, 17
        );

        assert_eq!(
            p.mask_log_ell, 13
        );
    }

    #[test]
    fn duplicate_policy_rejected() {

        assert!(
            link_policy(
                "group link 1 18 17 17 13\n\
                 group link 1 18 17 17 13"
            ).is_err()
        );
    }

    #[test]
    fn missing_policy_rejected() {

        assert!(
            link_policy("")
                .is_err()
        );
    }

    #[test]
    fn invalid_message_dimension_rejected() {

        assert!(
            link_policy(
                "group link 1 18 19 17 13"
            ).is_err()
        );
    }

    #[test]
    fn invalid_mask_length_rejected() {

        assert!(
            link_policy(
                "group link 1 18 17 19 13"
            ).is_err()
        );
    }

    #[test]
    fn unsupported_mode_rejected() {

        assert!(
            link_policy(
                "group link 0 18 17 17 13"
            ).is_err()
        );
    }
}

/// Parse the structural choices of the
/// terminal REQ stages from policy.
///
/// The bound request supplies code identifiers.
/// All folding dimensions and code lengths
/// originate from policy, not reference codes.
///
/// Message lengths and random tails are
/// derived later by the numerical solver.
pub fn subsequent_choices(
    policy: &str,
    request: &BoundRequest,
) -> Result<
    Vec<crate::native_stage_sizing::StageChoice>,
    String
> {

    use crate::native_stage_sizing::StageChoice;

    let rows: Vec<Vec<&str>> =
        policy.lines()
            .map(|l| {
                l.split('#')
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .collect()
            })
            .filter(|l: &Vec<&str>| {
                l.len() >= 2
                    && l[0] == "stages"
                    && l[1] == "link"
            })
            .collect();

    if rows.len() != 1 {
        return Err(
            "missing or duplicate link stages policy"
                .into()
        );
    }

    let fields = &rows[0][2..];

    if fields.is_empty()
        || fields.len() % 4 != 0
        || fields.len() > 256
    {
        return Err(
            "invalid link stages policy length"
                .into()
        );
    }

    let n = fields.len() / 4;

    if request.last.len() != n + 1 {
        return Err(
            "policy/bound stage inventory mismatch"
                .into()
        );
    }

    let mut choices = Vec::new();

    for (i, part) in fields.chunks_exact(4)
        .enumerate()
    {
        let number = |j: usize|
            -> Result<u32, String>
        {
            part[j].parse()
                .map_err(|_| {
                    format!(
                        "invalid link stage {i} field {j}"
                    )
                })
        };

        let k = number(0)?;
        let h = number(1)?;

        let main_log_n = number(2)?;
        let mask_log_n = number(3)?;

        let last = i + 1 == n;

        if k > 32
            || h > k
            || main_log_n > 32
            || mask_log_n > main_log_n
            || last != (k == 0)
        {
            return Err(format!(
                "invalid link stage geometry {i}"
            ));
        }

        let bound = request.last[i + 1];

        if k != bound.k || h != bound.h {
            return Err(format!(
                "policy/bound folding mismatch at stage {}",
                i + 1
            ));
        }

        choices.push(StageChoice {
            stage: IoppStage {
                code: bound.code,
                mask_code: bound.mask_code,
                k,
                h,
            },
            main_log_n,
            mask_log_n,
        });
    }

    Ok(choices)
}

/// Solve the complete terminal REQ test.
///
/// Initial codes and Johnson m are inherited
/// from the independently solved multislot
/// request group, as in upstream derive().
///
/// Subsequent stages use single-slot geometry.
pub fn solve_terminal_test(
    policy: &str,
    request: &BoundRequest,
    input: &ReqSizingInput,
    solved: &ReqSizingResult,
) -> Result<
    crate::native_stage_sizing::SizedTest,
    String
> {

    use crate::native_stage_sizing::solve_test;

    request.validate()
        .map_err(|e| e.to_string())?;

    if !request.masks_ride {
        return Err(
            "unsupported terminal REQ mask topology"
                .into()
        );
    }

    certify(
        input,
        &solved.geometry,
        solved.positions,
        solved.m,
    )?;

    let groups = request.groups()
        .map_err(|e| e.to_string())?;

    let last_group = groups.last()
        .ok_or("missing terminal REQ group")?;

    if last_group.k == 0
        || last_group.h != 0
    {
        return Err(
            "unsupported terminal initial fold geometry"
                .into()
        );
    }

    let mut initial = solved.geometry;

    // d.last = d.link;
    // d.last.group.k = f.last_rows_log;
    // d.last.group.slots = 1;
    // d.last.group.main.over_E = true;

    initial.stage.k = last_group.k;
    initial.stage.h = last_group.h;

    let choices =
        subsequent_choices(policy, request)?;

    solve_test(
        &input.settings,
        initial,
        solved.positions,
        solved.m,
        &choices,
    )
}
