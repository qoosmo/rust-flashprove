use flashprove_iop::{
    code::Codes,
    req_bound::BoundRequest,
};

use flashprove_transcript::first_query::{
    parse_parameters,
    Round,
};

use flashprove_walk::{
    native_req_frame_plan::{
        FrameBlock,
        plan_frame,
    },
    native_req_plan::SubproofInventory,
    native_parameters::encode_parameters,
    native_first_plan::terminal_rounds,
};

use flashprove_iop::shapes::LinShape;

use std::{env, fs};

#[derive(Debug)]
struct Window {

    start: usize,

    end: usize,
}

/// Reference-only differential boundaries.
///
/// This function is deliberately outside
/// the reusable native frame planner.
fn locate_windows(
    rounds: &[Round],
    request: &BoundRequest,
) -> Result<
    (
        Vec<Window>,
        Vec<Window>,
        Vec<Vec<Window>>,
    ),
    String
> {

    let groups = request.groups()
        .map_err(|e| e.to_string())?;

    let n = request.request.links.len();

    let locs: Vec<_> = rounds.iter()
        .enumerate()
        .filter_map(|(i,r)| {

            (r.name == "LOC").then_some(i)

        })
        .collect();

    if locs.len() != n {

        return Err(
            "invalid differential LOC inventory".into()
        );
    }

    let mut transitions = Vec::new();
    let mut closings = Vec::new();
    let mut later = Vec::new();

    for i in 0..n {

        let loc = locs[i];

        let reply = request.request.links
            .get(i+1)
            .map(|l| l.plain > 0)
            .unwrap_or(false);

        let width = if reply { 3 } else { 2 };

        let end = loc + 1;

        let start = end.checked_sub(width)
            .ok_or("invalid transition window")?;

        if rounds[loc-1].name != "SEND seed" {

            return Err(
                "invalid transition SEND boundary".into()
            );
        }

        if reply && rounds[start].name != "REPLY" {

            return Err(
                "invalid transition REPLY boundary".into()
            );
        }

        transitions.push(Window {

            start,

            end,
        });

        let closing_width =
            3 + groups[i].k as usize;

        let closing_start =
            start.checked_sub(closing_width)
                .ok_or("invalid closing window")?;

        if rounds[closing_start].name != "BAT-sigma"
            || rounds[closing_start+1].name != "BAT"
        {

            return Err(
                "invalid BAT closing boundary".into()
            );
        }

        closings.push(Window {

            start: closing_start,

            end: start,
        });
    }

    for i in 0..n {

        let start = if i == 0 {

            2

        } else {

            transitions[i-1].end

        };

        let end = closings[i].start;

        let windows: Vec<_> = (start..end)
            .filter(|&j| {

                rounds[j].name == "SEND seed"

            })
            .map(|j| Window {

                start: j,

                end: j+2,
            })
            .collect();

        let moments = request.request.links[i]
            .messages.iter()
            .map(|m| m.moment)
            .max()
            .ok_or("empty link")?;

        if windows.len() != moments as usize {

            return Err(
                "later SEND differential mismatch".into()
            );
        }

        for w in &windows {

            if w.end > end
                || rounds[w.start+1].name != "SEND answer"
            {

                return Err(
                    "invalid later SEND answer boundary".into()
                );
            }
        }

        later.push(windows);
    }

    Ok((transitions, closings, later))
}

fn run() -> Result<(), String> {

    let args: Vec<String> =
        env::args().skip(1).collect();

    if args.len() != 3 {

        return Err(
            "usage: req_frame_plan_check POLICY FIRST_PARAMETERS OUTPUT"
                .into()
        );
    }

    let policy = fs::read_to_string(&args[0])
        .map_err(|e| e.to_string())?;

    let raw = fs::read(&args[1])
        .map_err(|e| e.to_string())?;

    let reference = parse_parameters(&raw)
        .map_err(|e| e.to_string())?;

    let item = |name: &str|
        -> Result<&[u8], String>
    {

        let found: Vec<_> =
            reference.items.iter()
                .filter(|i| i.name == name)
                .collect();

        if found.len() != 1 {

            return Err(format!(
                "invalid item {name}"
            ));
        }

        Ok(&found[0].value)
    };

    let request = BoundRequest::parse(
        item("request's shape")?
    ).map_err(|e| e.to_string())?;

    let codes = Codes::parse(
        item("codes")?
    ).map_err(|e| e.to_string())?;

    if reference.saved != 1 {

        return Err(
            "unsupported saved setting".into()
        );
    }

    let (
        transitions,
        closings,
        later,
    ) = locate_windows(
        &reference.rounds,
        &request,
    )?;

    // Only the model scalar-relation counts
    // remain reference inputs.
    //
    // Open rows originate from the upstream
    // model contract, not BAT residuals.

    let inventories: Vec<_> = closings.iter()
        .map(|w| {

            SubproofInventory {

                sigma_rows:
                    reference.rounds[w.start].rows,

                open_rows: 1,
            }

        })
        .collect();

    // No reference round records or query
    // budgets are passed into plan_frame().

    let native = plan_frame(
        &policy,
        &request,
        &codes,
        &inventories,
    )?;

    if native.codes.to_bytes()
        != codes.to_bytes()
    {

        return Err(
            "native code differential mismatch".into()
        );
    }

    println!(
        "FRAME_NATIVE_CODE_SERIALIZATION=PASS"
    );

    println!(
        "FRAME_NATIVE_LOC positions={} work={}",
        native.loc.positions,
        native.loc.work,
    );

    println!(
        "FRAME_NATIVE_QUERIES={:?}",
        native.terminal.queries,
    );

    let mut hybrid = reference.clone();

    let mut cursor = 0_usize;

    let mut native_count = 0_usize;

    let mut callback_count = 0_usize;

    let mut callback_records = 0_usize;

    for block in &native.blocks {

        if let FrameBlock::Callback {
            group,
            moment,
        } = block
        {

            let next = later[*group]
                .get(*moment as usize)
                .map(|w| w.start)
                .unwrap_or(
                    closings[*group].start
                );

            if next < cursor {

                return Err(
                    "invalid callback window".into()
                );
            }

            let length = next - cursor;

            println!(
                "MODEL_CALLBACK group={} moment={} start={} end={} records={}",
                group,
                moment,
                cursor+1,
                next,
                length,
            );

            // Reference callback records
            // remain in the differential hybrid.
            //
            // They are not part of the native
            // generic frame planner.

            callback_count += 1;

            callback_records += length;

            cursor = next;

            continue;
        }

        let actual = block.records();

        let (start,end,label) = match block {

            FrameBlock::Initial { .. } => {

                (0,2,"INITIAL")
            }

            FrameBlock::Transition {
                group, ..
            } => {

                let w =
                    &transitions[*group-1];

                (w.start,w.end,"TRANSITION")
            }

            FrameBlock::Later {
                group,
                moment, ..
            } => {

                let w = &later[*group][
                    *moment as usize-1
                ];

                (w.start,w.end,"LATER")
            }

            FrameBlock::Closing {
                group, ..
            } => {

                let w = &closings[*group];

                (w.start,w.end,"CLOSING")
            }

            FrameBlock::Terminal { .. } => {

                let start = transitions.last()
                    .ok_or("missing final transition")?
                    .end;

                (
                    start,
                    start+actual.len(),
                    "TERMINAL",
                )
            }

            FrameBlock::Callback { .. } => {

                unreachable!()
            }
        };

        if cursor != start
            || actual.len() != end-start
        {

            return Err(format!(
                "frame placement mismatch: {label} cursor={cursor} expected={start}..{end}"
            ));
        }

        let expected = reference.rounds
            .get(start..end)
            .ok_or("invalid differential window")?;

        for (i,(a,b)) in actual.iter()
            .zip(expected.iter())
            .enumerate()
        {

            if a != b {

                return Err(format!(
                    "{label} round {} mismatch: native={a:?} reference={b:?}",
                    start+i+1
                ));
            }
        }

        hybrid.rounds[start..end]
            .clone_from_slice(actual);

        native_count += actual.len();

        println!(
            "NATIVE_FRAME_BLOCK kind={} start={} end={} records={} result=PASS",
            label,
            start+1,
            end,
            actual.len(),
        );

        cursor = end;
    }

    if native_count != native.native_records()
        || callback_count != native.callback_count()
        || native_count+callback_records != cursor
    {

        return Err(
            "inconsistent frame accounting".into()
        );
    }

    println!(
        "FRAME_GENERIC_NATIVE_RECORDS={native_count}"
    );

    println!(
        "FRAME_MODEL_CALLBACKS={callback_count}"
    );

    println!(
        "FRAME_MODEL_CALLBACK_RECORDS={callback_records}"
    );

    println!(
        "FRAME_REQ_END={cursor}"
    );

    // Source-confirmed pending claim rule:
    // one claim per ordinary layer and one
    // for the head, NGr+1.
    //
    // Under the tested alternating topology,
    // this is the number of non-attention
    // segments. Validate that topology here.

    let groups = request.request.links.len();

    if groups < 3 || groups % 2 == 0 {

        return Err(
            "unsupported model segment topology".into()
        );
    }

    let pending = u64::try_from(
        (groups+1)/2
    ).map_err(
        |_|"pending count overflow"
    )?;

    // This derives only the count under the
    // current model topology contract.

    let shape = LinShape::parse(
        item("the test on the table")?
    ).map_err(
        |e|format!("{e:?}")
    )?;

    let suffix = terminal_rounds(
        &native.codes,
        &shape,
        reference.samples,
        reference.saved == 1,
        pending,
    )?;

    let end = cursor
        .checked_add(suffix.len())
        .ok_or("first chain length overflow")?;

    if end != reference.rounds.len() {

        return Err(
            "first-chain suffix length mismatch".into()
        );
    }

    if suffix.as_slice()
        != &reference.rounds[cursor..end]
    {

        return Err(
            "native first-chain suffix mismatch".into()
        );
    }

    hybrid.rounds[cursor..end]
        .clone_from_slice(&suffix);

    println!(
        "FRAME_NATIVE_SUFFIX_RECORDS={}",
        suffix.len(),
    );

    println!(
        "FRAME_PENDING_TABLE_ROWS={pending}"
    );

    let total_native =
        native_count+suffix.len();

    if total_native+callback_records != end {

        return Err(
            "incomplete first-chain accounting".into()
        );
    }

    // Install the native REQ code entries.

    let code_item = hybrid.items.iter_mut()
        .find(|i| i.name == "codes")
        .ok_or("missing code item")?;

    code_item.value =
        native.codes.to_bytes();

    let output =
        encode_parameters(&hybrid)?;

    if output != raw {

        return Err(
            "consolidated hybrid byte mismatch".into()
        );
    }

    // Negative control:
    // incomplete callback inventory.

    if plan_frame(
        &policy,
        &request,
        &codes,
        &inventories[..inventories.len()-1],
    ).is_ok() {

        return Err(
            "incomplete model inventory accepted".into()
        );
    }

    // Stronger tail independence control:
    // erase all supplied REQ randomness tails
    // and then generate the complete skeleton.

    let mut erased = codes.clone();

    for s in &native.terminal.stages {

        erased.base[
            s.geometry.stage.code as usize
        ].r = 0;

        erased.mask[
            s.geometry.stage.mask_code as usize
        ].r = 0;
    }

    let replay = plan_frame(
        &policy,
        &request,
        &erased,
        &inventories,
    )?;

    if replay.codes.to_bytes()
        != native.codes.to_bytes()
        || replay.terminal.queries
            != native.terminal.queries
        || replay.blocks.len()
            != native.blocks.len()
    {

        return Err(
            "REQ external tail dependence detected".into()
        );
    }

    for (a,b) in replay.blocks.iter()
        .zip(native.blocks.iter())
    {

        if a.records() != b.records() {

            return Err(
                "native frame changed after tail erasure"
                    .into()
            );
        }
    }

    println!(
        "FRAME_ERASED_TAIL_RECONSTRUCTION=PASS"
    );

    println!(
        "FRAME_NEGATIVE_CONTROLS=PASS"
    );

    fs::write(&args[2],&output)
        .map_err(|e| e.to_string())?;

    println!(
        "FIRST_CHAIN_NATIVE_RECORDS={total_native}/{end}"
    );

    println!(
        "FIRST_CHAIN_MODEL_CALLBACK_RECORDS={callback_records}"
    );

    println!(
        "FIRST_CHAIN_ACCOUNTED_RECORDS={end}/{end}"
    );

    println!(
        "FRAME_REFERENCE_QUERY_BUDGETS_CONSUMED=NO"
    );

    println!(
        "FRAME_REFERENCE_ROUNDS_CONSUMED_BY_PLANNER=NO"
    );

    println!(
        "MODEL_SIGMA_COUNTS=EXPLICIT_REFERENCE_INPUT"
    );

    println!(
        "MODEL_CALLBACKS=REFERENCE_DIFFERENTIAL_WINDOWS"
    );

    println!(
        "FRAME_HYBRID_BYTE_EQUALITY=PASS"
    );

    println!(
        "REQ_FRAME_CONSOLIDATION=PASS"
    );

    println!(
        "PRODUCTION_SECURITY_AUTHORIZATION=NOT_ESTABLISHED"
    );

    Ok(())
}

fn main() {

    if let Err(e) = run() {

        eprintln!(
            "REQ_FRAME_REJECT: {e}"
        );

        std::process::exit(1);
    }
}
