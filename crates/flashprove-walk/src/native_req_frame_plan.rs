//! Consolidated native REQ frame planner.
//!
//! No reference round records enter this module.
//! Numerical code dimensions and query budgets
//! are derived from the policy and bound topology.
//!
//! Model callbacks remain explicit holes.
//! Their scalar relation counts remain inputs.
//!
//! Not a production authorization interface.

use flashprove_iop::{
    code::{Code, Codes},
    req_bound::BoundRequest,
};

use flashprove_transcript::first_query::Round;

use crate::native_req_sizing::{
    prepare,
    solve,
    solve_terminal_test,
};

use crate::native_req_plan::{
    initial_send,
    later_send,
    plan_transition,
    plan_closing,
    plan_terminal_req,
    LocBudget,
    SubproofInventory,
};

use crate::native_stage_sizing::SizedTest;

use std::collections::BTreeMap;

/// Ordered native frame components.
///
/// Callback entries do not contain reference
/// or generated subproof round records.
#[derive(Debug, Clone)]
pub enum FrameBlock {

    Initial {
        rounds: Vec<Round>,
    },

    Transition {
        group: usize,
        rounds: Vec<Round>,
    },

    Later {
        group: usize,
        moment: u32,
        rounds: Vec<Round>,
    },

    Callback {
        group: usize,
        moment: u32,
    },

    Closing {
        group: usize,
        rounds: Vec<Round>,
    },

    Terminal {
        rounds: Vec<Round>,
    },
}

impl FrameBlock {

    pub fn records(&self) -> &[Round] {

        match self {

            Self::Initial { rounds }
            | Self::Transition { rounds, .. }
            | Self::Later { rounds, .. }
            | Self::Closing { rounds, .. }
            | Self::Terminal { rounds } => rounds,

            Self::Callback { .. } => &[],
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReqFramePlan {

    pub codes: Codes,

    pub terminal: SizedTest,

    pub loc: LocBudget,

    pub blocks: Vec<FrameBlock>,
}

impl ReqFramePlan {

    pub fn native_records(&self) -> usize {

        self.blocks.iter()
            .map(|b| b.records().len())
            .sum()
    }

    pub fn callback_count(&self) -> usize {

        self.blocks.iter()
            .filter(|b| {

                matches!(
                    b,
                    FrameBlock::Callback { .. }
                )

            })
            .count()
    }
}

fn same_code(a: &Code, b: &Code) -> bool {

    a.log_n == b.log_n
        && a.ell == b.ell
        && a.r == b.r
}

fn register(
    map: &mut BTreeMap<u32, Code>,
    id: u32,
    code: Code,
) -> Result<(), String> {

    if let Some(old) = map.get(&id) {

        if !same_code(old, &code) {

            return Err(format!(
                "inconsistent generated code id {id}"
            ));
        }

    } else {

        map.insert(id, code);
    }

    Ok(())
}

/// Replace every REQ code with native sizing.
///
/// The inventory's unrelated code entries
/// and numeric identifiers remain supplied.
fn install_req_codes(
    inventory: &Codes,
    test: &SizedTest,
) -> Result<Codes, String> {

    let mut base = BTreeMap::new();
    let mut mask = BTreeMap::new();

    for s in &test.stages {

        let g = &s.geometry;

        register(
            &mut base,
            g.stage.code,
            g.main,
        )?;

        register(
            &mut mask,
            g.stage.mask_code,
            g.mask,
        )?;
    }

    let mut codes = inventory.clone();

    for (id, code) in base {

        let slot = codes.base
            .get_mut(id as usize)
            .ok_or("missing REQ base code slot")?;

        *slot = code;
    }

    for (id, code) in mask {

        let slot = codes.mask
            .get_mut(id as usize)
            .ok_or("missing REQ mask code slot")?;

        *slot = code;
    }

    Ok(codes)
}

/// Generate the generic request frame.
///
/// The only model-specific numeric inputs are
/// the subproof scalar/open relation counts.
///
/// Neither query budgets nor reference round
/// records are accepted as arguments.
pub fn plan_frame(
    policy: &str,
    request: &BoundRequest,
    inventory: &Codes,
    subproofs: &[SubproofInventory],
) -> Result<ReqFramePlan, String> {

    request.validate()
        .map_err(|e| e.to_string())?;

    let n = request.request.links.len();

    if n == 0 || subproofs.len() != n {

        return Err(
            "invalid model callback inventory".into()
        );
    }

    let opened: Vec<_> = subproofs.iter()
        .map(|s| s.open_rows)
        .collect();

    let input = prepare(
        policy,
        request,
        &opened,
    )?;

    let initial = solve(&input)?;

    let terminal = solve_terminal_test(
        policy,
        request,
        &input,
        &initial,
    )?;

    let codes = install_req_codes(
        inventory,
        &terminal,
    )?;

    request.validate_codes(&codes)
        .map_err(|e| e.to_string())?;

    let loc = LocBudget {

        positions: initial.positions,

        work: u64::from(
            input.settings.query_work
        ),
    };

    let terminal_budgets: Vec<_> =
        terminal.queries.iter()
            .map(|&positions| {

                LocBudget {

                    positions,

                    work: loc.work,
                }

            })
            .collect();

    let mut blocks = Vec::new();

    blocks.push(
        FrameBlock::Initial {

            rounds: initial_send(
                &codes,
                request,
            )?.rounds,
        }
    );

    for (group, link) in
        request.request.links.iter()
            .enumerate()
    {

        if group > 0 {

            let transition = plan_transition(
                &codes,
                request,
                group,
                loc,
            )?;

            blocks.push(
                FrameBlock::Transition {

                    group,

                    rounds: transition.rounds,
                }
            );
        }

        blocks.push(
            FrameBlock::Callback {

                group,

                moment: 0,
            }
        );

        let last = link.messages.iter()
            .map(|m| m.moment)
            .max()
            .ok_or("empty request link")?;

        for moment in 1..=last {

            let send = later_send(
                &codes,
                request,
                group,
                moment,
            )?;

            blocks.push(
                FrameBlock::Later {

                    group,

                    moment,

                    rounds: send.rounds,
                }
            );

            blocks.push(
                FrameBlock::Callback {

                    group,

                    moment,
                }
            );
        }

        let previous_loc =
            (group > 0).then_some(loc);

        let closing = plan_closing(
            &codes,
            request,
            group,
            previous_loc,
            subproofs[group],
            true,
        )?;

        blocks.push(
            FrameBlock::Closing {

                group,

                rounds: closing.rounds,
            }
        );
    }

    let transition = plan_transition(
        &codes,
        request,
        n,
        loc,
    )?;

    blocks.push(
        FrameBlock::Transition {

            group: n,

            rounds: transition.rounds,
        }
    );

    let final_plan = plan_terminal_req(
        &codes,
        request,
        loc,
        &terminal_budgets,
    )?;

    blocks.push(
        FrameBlock::Terminal {

            rounds: final_plan.rounds,
        }
    );

    Ok(ReqFramePlan {

        codes,

        terminal,

        loc,

        blocks,
    })
}
