//! Autonomous physical first-chain round composition.
//!
//! No reference round records or callback boundaries
//! are accepted as generation inputs.
//!
//! Bound request, code inventory and LIN shape remain
//! explicit structural configuration inputs.

use flashprove_iop::{
    code::Codes,
    req_bound::BoundRequest,
    shapes::LinShape,
};

use flashprove_transcript::first_query::Round;

use crate::{
    native_first_plan::terminal_rounds,
    native_model_callbacks::{
        CallbackConfiguration,
        plan_model_callbacks,
    },
    native_req_frame_plan::{
        FrameBlock,
        plan_frame,
    },
};

pub struct FirstComposition {
    pub codes: Codes,
    pub rounds: Vec<Round>,
    pub model_records: usize,
    pub frame_records: usize,
    pub suffix_records: usize,
    pub callbacks: usize,
    pub sigma_rows: u64,
}

pub fn compose_first_chain(
    policy: &[u8],
    scales: &[u8],
    request: &BoundRequest,
    inventory: &Codes,
    lin: &LinShape,
    token: u32,
    samples: u64,
    pending_rows: u64,
) -> Result<FirstComposition, String> {

    let topology=crate::native_first_metadata::SegmentTopology::from_policy(policy)?;
    if request.request.links.len() != topology.segments.len() {
        return Err(
            "unsupported model link topology".into()
        );
    }

    if samples != 1 || pending_rows != topology.pending_rows {
        return Err(
            "unsupported terminal configuration".into()
        );
    }

    let cfg =
        CallbackConfiguration::from_policy(policy)?;

    let model = plan_model_callbacks(
        policy,
        scales,
        &cfg,
        token,
    )?;

    let subproofs: Vec<_> = model.iter()
        .map(|m| m.inventory)
        .collect();

    let text = std::str::from_utf8(policy)
        .map_err(|e| e.to_string())?;

    let frame = plan_frame(
        text,
        request,
        inventory,
        &subproofs,
    )?;

    let mut rounds = Vec::new();

    let mut visited = vec![[false;3];model.len()];

    let mut model_records = 0_usize;
    let mut frame_records = 0_usize;
    let mut callbacks = 0_usize;

    for block in &frame.blocks {
        match block {
            FrameBlock::Callback {
                group,
                moment,
            } => {
                let g = *group;
                let m = *moment as usize;

                if g >= model.len()
                    || m >= 3
                    || visited[g][m]
                {
                    return Err(
                        "invalid callback composition".into()
                    );
                }

                if (0..m).any(|i| !visited[g][i]) {
                    return Err(
                        "callback moment ordering".into()
                    );
                }

                let native = model[g].moment(*moment)?;

                if native.is_empty() {
                    return Err(
                        "empty model callback".into()
                    );
                }

                rounds.extend_from_slice(native);

                model_records += native.len();

                visited[g][m] = true;
                callbacks += 1;
            }

            _ => {
                let native = block.records();

                rounds.extend_from_slice(native);

                frame_records += native.len();
            }
        }
    }

    if visited.iter().flatten().any(|&v| !v) {
        return Err(
            "incomplete model callbacks".into()
        );
    }

    if callbacks != frame.callback_count()
        || frame_records != frame.native_records()
    {
        return Err(
            "inconsistent frame accounting".into()
        );
    }

    let suffix = terminal_rounds(
        &frame.codes,
        lin,
        samples,
        cfg.saved,
        pending_rows,
    )?;

    let suffix_records = suffix.len();

    rounds.extend(suffix);

    if rounds.len()
        != model_records + frame_records + suffix_records
    {
        return Err(
            "inconsistent first-chain accounting".into()
        );
    }

    let sigma_rows = subproofs.iter()
        .try_fold(0_u64, |a, b| {
            a.checked_add(b.sigma_rows)
                .ok_or("sigma inventory overflow")
        })?;

    Ok(FirstComposition {
        codes: frame.codes,
        rounds,
        model_records,
        frame_records,
        suffix_records,
        callbacks,
        sigma_rows,
    })
}
