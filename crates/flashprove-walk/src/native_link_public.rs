//! Canonical LINK statement.
//! Parsing a leaf does not authenticate it.

use crate::native_key_verify::TestedTable;

use crate::native_model_identity::{
    configuration, public_shape, read_unproved_table, TableRole, UnprovedTable,
};

pub const LINK_LABEL: u64 = 0x4c4e4b01;

pub struct LinkPublic {
    pub(crate) leaf: UnprovedTable,
    pub(crate) statement: Vec<u8>,
}

impl LinkPublic {
    pub fn leaf_root(&self) -> [u8; 32] {
        self.leaf.root()
    }

    pub fn proof_offset(&self) -> usize {
        self.leaf.proof_offset()
    }

    pub fn statement(&self) -> &[u8] {
        &self.statement
    }
}

fn word(out: &mut Vec<u8>, x: u64) {
    out.extend_from_slice(&x.to_le_bytes());
}

fn item(out: &mut Vec<u8>, name: &str, data: &[u8]) {
    word(out, name.len() as u64);
    out.extend_from_slice(name.as_bytes());

    word(out, data.len() as u64);
    out.extend_from_slice(data);
}

pub fn encode_link_statement(first: &[u8], further: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();

    item(&mut out, "the first table", first);

    item(&mut out, "the further table", further);

    out
}

/// Bind a candidate leaf to a previously
/// authenticated anchor under one configuration.
///
/// The returned value is NOT an authenticated leaf.
pub fn bind(
    anchor: &TestedTable,
    leaf_bytes: &[u8],
    policy: &[u8],
    layout: &[u8],
    scales: &[u8],
) -> Result<LinkPublic, String> {
    let config = configuration(policy, layout, scales)?;

    if anchor.configuration() != config {
        return Err("LINK: anchor configuration mismatch".into());
    }

    let shape = public_shape(policy)?;

    let leaf = read_unproved_table(leaf_bytes, TableRole::Leaf, config, shape)?;

    let statement = encode_link_statement(&anchor.table_item(), &leaf.table_item());

    Ok(LinkPublic { leaf, statement })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_order_and_encoding() {
        let a = [11_u8, 12];
        let b = [21_u8, 22, 23];

        let actual = encode_link_statement(&a, &b);

        let mut expected = Vec::new();

        expected.extend_from_slice(&15_u64.to_le_bytes());

        expected.extend_from_slice(b"the first table");

        expected.extend_from_slice(&2_u64.to_le_bytes());

        expected.extend_from_slice(&a);

        expected.extend_from_slice(&17_u64.to_le_bytes());

        expected.extend_from_slice(b"the further table");

        expected.extend_from_slice(&3_u64.to_le_bytes());

        expected.extend_from_slice(&b);

        assert_eq!(actual, expected);

        assert_ne!(actual, encode_link_statement(&b, &a));
    }
}

/// Transcript and Merkle verification only.
///
/// This function returns no authenticated leaf.
/// FOLDEQ, BAT and IOPP obligations remain.

pub fn replay_link(
    anchor: &TestedTable,
    proof: &[u8],
    policy: &[u8],
    layout: &[u8],
    scales: &[u8],
) -> Result<crate::ChainWalk, String> {
    use crate::{walk_chain, ChainInputs, OpeningSchedule, RootSource, ScheduledOpening, Session};

    use crate::native_link_sizing::{derive_joint, derive_parameters};

    use flashprove_transcript::first_query::{parameters_digest, parse_parameters};

    let public = bind(anchor, proof, policy, layout, scales)?;

    let config = anchor.configuration();

    let sized = derive_joint(policy)?;

    let parameter_bytes = derive_parameters(policy, layout, scales)?;

    let pd = parameters_digest(&parameter_bytes).map_err(|e| e.to_string())?;

    let mut plan = parse_parameters(&parameter_bytes).map_err(|e| e.to_string())?;

    if plan.rounds.first().map(|r| r.name.as_str()) != Some("RECORD") {
        return Err("LINK: missing RECORD".into());
    }

    // RECORD belongs to the parameter digest,
    // but is not an executed chain round.
    plan.rounds.remove(0);

    let expanded = crate::expand(&plan.rounds).map_err(|e| format!("{e:?}"))?;
    let round_count = expanded.len();
    let positions: Vec<u64> = expanded
        .iter()
        .enumerate()
        .filter(|(_, r)| r.positions > 0)
        .map(|(i, _)| i as u64 + 1)
        .collect();
    let stages = sized.stages.len();
    if stages < 2
        || positions.len() != stages + 1
        || positions[0] != 4
        || sized.test.queries.len() != stages
        || positions[1..]
            .iter()
            .zip(&sized.test.queries)
            .any(|(&r, &q)| expanded[(r - 1) as usize].positions != q)
    {
        return Err("LINK: round geometry does not match sized test".into());
    }

    let mut schedule = OpeningSchedule::default();

    let table = public_shape(policy)?;

    let width = 1_usize
        .checked_shl(table.v)
        .ok_or("LINK: table row overflow")?;

    let first = usize::try_from(sized.columns.first).map_err(|_| "LINK: first list overflow")?;

    let further =
        usize::try_from(sized.columns.further).map_err(|_| "LINK: further list overflow")?;

    if first.checked_add(further) != Some(expanded[3].positions as usize) {
        return Err("LINK: table list count mismatch".into());
    }

    let stored = |root, first, count| ScheduledOpening {
        chain: LINK_LABEL,
        after_round: positions[0],
        tree: 0,
        root: RootSource::TableSlice { root, first, count },
        log_n: table.code.log_n,
        log_n_zk: 0,
        main_symbols: vec![width],
        mask_symbols: vec![0],
        salt: Some(table.salt_bytes as usize),
    };

    schedule.by_round.insert(
        (LINK_LABEL, positions[0]),
        vec![
            stored(anchor.root(), 0, first),
            stored(public.leaf_root(), first, further),
        ],
    );

    // Fresh oracle trees: two folded rows plus the initial mask;
    // each subsequent code switch carries one row plus the next mask.
    // The last stage carries two BASE oracle messages.
    for (i, stage) in sized.stages.iter().enumerate() {
        let rows = |k: u32| -> Result<usize, String> {
            1_usize.checked_shl(k).ok_or("LINK: row overflow".into())
        };

        let (main, mask) = if i == 0 {
            let n = usize::try_from(sized.folded_rows).map_err(|_| "LINK: packing overflow")?;
            let width = 3usize.checked_mul(n).ok_or("LINK: packing overflow")?;
            (vec![width, width, 0], vec![0, 0, 3 * rows(stage.h)?])
        } else if i + 1 == stages {
            if stage.k != 0 || stage.h != 0 {
                return Err("LINK: invalid terminal stage".into());
            }
            (vec![3, 3], vec![3, 3])
        } else {
            (
                vec![3 * rows(stage.k)?, 0],
                vec![3 * rows(stage.h)?, 3 * rows(stage.h)?],
            )
        };

        let g = &sized.test.stages[i].geometry;

        let opening = ScheduledOpening {
            chain: LINK_LABEL,
            after_round: positions[i + 1],
            tree: i as u32,
            root: RootSource::Received {
                chain: LINK_LABEL,
                index: i,
            },
            log_n: g.main.log_n,
            log_n_zk: g.mask.log_n,
            main_symbols: main,
            mask_symbols: mask,
            salt: None,
        };

        println!(
            "LINK_SCHEDULE round={} tree={} main={:?} mask={:?}",
            opening.after_round, opening.tree, opening.main_symbols, opening.mask_symbols
        );

        schedule
            .by_round
            .insert((LINK_LABEL, positions[i + 1]), vec![opening]);
    }

    if schedule.len() != stages + 2 {
        return Err("LINK: incomplete opening schedule".into());
    }

    let mut session = Session::default();

    let chain = walk_chain(
        proof,
        public.proof_offset(),
        &ChainInputs {
            label: LINK_LABEL,
            plan: &plan,
            parameters_digest: pd,
            statement: public.statement(),
            configuration: config,
            schedule: &schedule,
            given_salt: None,
            table_root: None,
            follows: &[],
        },
        &mut session,
    )
    .map_err(|e| format!("{e:?}"))?;

    if chain.end != proof.len() {
        return Err(format!(
            "LINK: leftover bytes: consumed={} total={}",
            chain.end,
            proof.len()
        ));
    }

    if chain.rounds.len() != round_count
        || chain.roots.len() != stages
        || chain.openings.len() != stages + 2
    {
        return Err("LINK: incomplete transcript inventory".into());
    }

    let a = &chain.openings[0];
    let b = &chain.openings[1];

    if !a.stored
        || !b.stored
        || a.root != anchor.root()
        || b.root != public.leaf_root()
        || a.draw_list.len() != first
        || b.draw_list.len() != further
    {
        return Err("LINK: stored opening provenance mismatch".into());
    }

    println!("LINK_TABLE_OPENING_PROVENANCE=PASS");

    Ok(chain)
}

/// Reconstruct LINK's 104 FOLDEQ targets.
///
/// Called only with the output of successful
/// transcript and Merkle replay.
/// Does not discharge these relations.

pub fn foldeq_targets(
    anchor: &TestedTable,
    leaf_bytes: &[u8],
    policy: &[u8],
    layout: &[u8],
    scales: &[u8],
) -> Result<Vec<flashprove_field::Ext3>, String> {
    use flashprove_field::Ext3 as E;

    let public = bind(anchor, leaf_bytes, policy, layout, scales)?;

    let chain = replay_link(anchor, leaf_bytes, policy, layout, scales)?;

    let table = public_shape(policy)?;

    if table.v > 16 || table.answers != 1 {
        return Err("LINK: unsupported FOLDEQ profile".into());
    }

    // The LINK folding point.
    let mut draw = chain.draw(1).ok_or("LINK: missing gamma draw")?;

    let gamma = (0..table.v)
        .map(|_| draw.extension().map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;

    // High-first multilinear coordinates,
    // matching the upstream eq_index order.

    let sized = crate::native_link_sizing::derive_joint(policy)?;

    let fold = flashprove_iop::shapes::FoldeqShape {
        index: table.clone(),
        u: flashprove_iop::shapes::OracleShape {
            code: Some(sized.stages[0].code),
            main_rows: sized.folded_rows,
            main_deg: 3,
            mask_rows: 0,
            mask_code: None,
            answers: u32::try_from(sized.columns.samples).map_err(|_| "LINK: sample overflow")?,
        },
        rows_high: true,
        leaf_class: 0,
        columns: sized.columns.first,
    };

    let weights = flashprove_iop::foldeq::weights(&fold, &gamma);

    if weights.len()
        != 1usize
            .checked_shl(table.v)
            .ok_or("LINK: weight dimension overflow")?
    {
        return Err("LINK: incorrect weight geometry".into());
    }

    let sum = weights.iter().copied().fold(E::ZERO, |a, b| a + b);

    if sum != E::ONE {
        return Err("LINK: invalid folding weights".into());
    }

    let (first_root, first_record) =
        flashprove_iop::foldeq::parse_table_item(&anchor.table_item(), &fold.index)
            .map_err(|e| e.to_string())?;

    let (further_root, further_record) =
        flashprove_iop::foldeq::parse_table_item(&public.leaf.table_item(), &fold.index)
            .map_err(|e| e.to_string())?;

    if first_root != anchor.root() || further_root != public.leaf_root() {
        return Err("LINK: record root provenance mismatch".into());
    }

    let expected = usize::try_from(sized.columns.first + sized.columns.further + 2)
        .map_err(|_| "LINK: target count overflow")?;
    let mut targets = Vec::with_capacity(expected);

    for rec in [&first_record, &further_record] {
        targets.push(flashprove_iop::foldeq::record_target(
            &fold.index,
            rec,
            0,
            &weights,
        ));
    }

    println!("LINK_RECORD_TARGETS={:?}", &targets[..2]);

    for (side, opening) in chain.openings[..2].iter().enumerate() {
        if !opening.stored
            || opening.width != weights.len()
            || opening.draw_list.len()
                != if side == 0 {
                    sized.columns.first as usize
                } else {
                    sized.columns.further as usize
                }
        {
            return Err("LINK: invalid stored column geometry".into());
        }

        for &position in &opening.draw_list {
            let index = opening
                .list
                .binary_search(&position)
                .map_err(|_| "LINK: draw absent from opening")?;

            let start = index
                .checked_mul(opening.width)
                .ok_or("LINK: column offset overflow")?;

            let end = start
                .checked_add(opening.width)
                .ok_or("LINK: column end overflow")?;

            let column = opening
                .columns
                .get(start..end)
                .ok_or("LINK: missing authenticated column")?;

            if column.len() != weights.len() {
                return Err("LINK: column width mismatch".into());
            }

            let target = flashprove_iop::foldeq::column_symbol(&weights, column);

            targets.push(target);
        }

        println!(
            "LINK_FOLDEQ_SIDE={} columns={}",
            side,
            opening.draw_list.len()
        );
    }

    if targets.len() != expected {
        return Err("LINK: incomplete FOLDEQ target inventory".into());
    }

    println!("LINK_FOLD_WEIGHTS={}", weights.len());
    println!("LINK_FOLD_WEIGHT_SUM=PASS");
    println!("LINK_RECORD_TARGETS_DERIVED=2/2");
    println!("LINK_COLUMN_TARGETS_DERIVED={0}/{0}", expected - 2);
    println!("LINK_FOLDEQ_TARGETS_DERIVED={0}/{0}", expected);

    Ok(targets)
}

pub fn joint_relations(
    anchor: &TestedTable,
    leaf_bytes: &[u8],
    policy: &[u8],
    layout: &[u8],
    scales: &[u8],
) -> Result<Vec<flashprove_iop::relation::Row>, String> {
    let chain = replay_link(anchor, leaf_bytes, policy, layout, scales)?;
    let sized = crate::native_link_sizing::derive_joint(policy)?;
    joint_relations_from_chain(anchor, leaf_bytes, policy, layout, scales, &chain, &sized)
}

fn joint_relations_from_chain(
    anchor: &TestedTable,
    leaf_bytes: &[u8],
    policy: &[u8],
    layout: &[u8],
    scales: &[u8],
    chain: &crate::ChainWalk,
    sized: &crate::native_link_sizing::LinkSized,
) -> Result<Vec<flashprove_iop::relation::Row>, String> {
    use flashprove_field::Ext3 as E;
    use flashprove_iop::{
        foldeq,
        relation::{Part, Row, RowKind, VectorLay},
        send::SampleSeed,
        shapes::{FoldeqShape, OracleShape},
        tensor::{tensor_below, Tensor},
    };
    let public = bind(anchor, leaf_bytes, policy, layout, scales)?;

    let table = public_shape(policy)?;

    let shape = FoldeqShape {
        index: table.clone(),
        u: OracleShape {
            code: Some(sized.stages[0].code),
            main_rows: sized.folded_rows,
            main_deg: 3,
            mask_rows: 0,
            mask_code: None,
            answers: sized.columns.samples as u32,
        },
        rows_high: true,
        leaf_class: 0,
        columns: sized.columns.first,
    };

    let code = &sized.codes.base[sized.stages[0].code as usize];

    let mut gamma_draw = chain.draw(1).ok_or("LINK: missing gamma")?;

    let gamma = (0..table.v)
        .map(|_| gamma_draw.extension().map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;

    let weights = foldeq::weights(&shape, &gamma);

    let mut rows = Vec::new();

    // Both records use their own independently
    // derived RECORD seed.

    let configuration = anchor.configuration();

    let records = [anchor.table_item(), public.leaf.table_item()];

    let mut decoded = Vec::new();

    for raw in &records {
        decoded.push(foldeq::parse_table_item(raw, &table).map_err(|e| e.to_string())?);
    }

    // The local adapter below is connected to
    // the existing RECORD seed implementation
    // by the source-derived build step.

    let lays = [
        VectorLay::of(&sized.codes, &shape.u, true),
        VectorLay::of(&sized.codes, &shape.u, true),
    ];

    let record_seed = |root: [u8; 32]| -> Result<SampleSeed, String> {
        use flashprove_transcript::{first_value, Chain, RoundKind};

        let mut name = root.to_vec();

        name.extend_from_slice(&configuration);

        for v in [
            table.code.log_n as u64,
            table.code.ell,
            table.code.r,
            table.v as u64,
            table.answers as u64,
            table.salt_bytes,
        ] {
            name.extend_from_slice(&v.to_le_bytes());
        }

        const RECORD: u64 = 1 << 32;

        let rho0 = first_value(RECORD, &[0; 32], &name, None).map_err(|e| e.to_string())?;

        let mut chain = Chain::new(RECORD, rho0).map_err(|e| e.to_string())?;

        let mut dr = chain
            .close_round(&[], RoundKind::Seed, 0, 0)
            .map_err(|e| e.to_string())?;

        let z = (0..table.code.log_ell())
            .map(|_| dr.extension().map_err(|e| e.to_string()))
            .collect::<Result<Vec<E>, String>>()?;

        let beta = dr.extension_nonzero().map_err(|e| e.to_string())?;

        Ok(SampleSeed { z, beta })
    };

    let seeds = [record_seed(decoded[0].0)?, record_seed(decoded[1].0)?];

    for side in 0..2 {
        rows.push(foldeq::record_row(
            &shape,
            &seeds[side],
            &decoded[side].1,
            0,
            &weights,
            side as u32,
            &lays[side],
        ));
    }

    // Column rows: raw draw order is preserved,
    // including repeated positions.

    for side in 0..2 {
        let opening = &chain.openings[side];

        for &x in &opening.draw_list {
            let i = opening
                .list
                .binary_search(&x)
                .map_err(|_| "LINK: missing column")?;

            let a = i
                .checked_mul(opening.width)
                .ok_or("LINK: column offset overflow")?;

            let b = a
                .checked_add(opening.width)
                .ok_or("LINK: column end overflow")?;

            let column = opening.columns.get(a..b).ok_or("LINK: incomplete column")?;

            let target = foldeq::column_symbol(&weights, column);

            rows.push(foldeq::column_row(
                &shape,
                x,
                target,
                side as u32,
                &lays[side],
            ));
        }
    }

    let expected = usize::try_from(sized.columns.first + sized.columns.further + 2)
        .map_err(|_| "LINK: relation count overflow")?;
    if rows.len() != expected {
        return Err("LINK: incomplete FOLDEQ relations".into());
    }

    // Equality on the complete plain prefix.

    let bits = table.code.log_ell();

    let mut phi_draw = chain.draw(5).ok_or("LINK: missing phi")?;

    let phi = (0..bits)
        .map(|_| phi_draw.extension().map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;

    let mut equality = Row::new("LINK equality", RowKind::Plain);

    for side in 0..2 {
        let sign = if side == 0 { E::ONE } else { E::ZERO - E::ONE };

        let tensor = Tensor::eq(&phi, sign);

        let mut pieces = Vec::new();

        tensor_below(&tensor, 0, bits, sized.cut, &mut pieces);

        for t in pieces {
            equality.add(side as u32, Part::Main, lays[side].on_table(t));
        }
    }

    equality.target = E::ZERO;

    rows.push(equality);

    if rows.len() != expected + 1 {
        return Err("LINK: incorrect relation count".into());
    }

    println!("LINK_RECORD_ROWS=2");
    println!("LINK_GENERATOR_ROWS={}", expected - 2);
    println!("LINK_EQUALITY_ROWS=1");
    println!("LINK_EXPLICIT_ROWS={}", expected + 1);

    // SEND rows are admitted separately through
    // PscSession, in begin_run() order.

    Ok(rows)
}

/// Pending LINK group, after initial BAT.
///
/// This object is not an authenticated leaf.

pub struct LinkBatLive {
    pub session: flashprove_iop::relation::Statement,
    pub book: flashprove_iop::book::TreeBook,
    pub chain: crate::ChainWalk,
    pub stages: Vec<flashprove_iop::shapes::IoppStage>,
    queries: Vec<u64>,
    samples: u64,
    pub group: u32,
    pub fresh: u32,
    pub row: flashprove_iop::relation::GroupRow,
    pub layout: flashprove_iop::relation::GroupLayout,
}

pub fn admit_joint_bat(
    anchor: &TestedTable,
    proof: &[u8],
    policy: &[u8],
    layout: &[u8],
    scales: &[u8],
) -> Result<LinkBatLive, String> {
    use flashprove_field::Ext3 as E;

    use flashprove_iop::{
        bat,
        book::{OracleNotice, TreeBook},
        psc_session::PscSession,
        relation::{RowKind, Statement},
        send,
        shapes::OracleShape,
    };

    let chain = replay_link(anchor, proof, policy, layout, scales)?;

    let sized = crate::native_link_sizing::derive_joint(policy)?;
    let explicit =
        joint_relations_from_chain(anchor, proof, policy, layout, scales, &chain, &sized)?;

    let initial = sized.stages[0];

    let folded = OracleShape {
        code: Some(initial.code),
        main_rows: sized.folded_rows,
        main_deg: 3,
        mask_rows: 0,
        mask_code: None,
        answers: sized.columns.samples as u32,
    };

    let mask = OracleShape {
        code: None,
        main_rows: 0,
        main_deg: 1,
        mask_rows: 1_u64 << initial.h,
        mask_code: Some(initial.mask_code),
        answers: 0,
    };

    let shapes = [folded, folded, mask];

    let mut st = Statement::new(sized.codes.clone());

    let group = st.new_group("LINK: the two folded rows", initial.code, initial.mask_code)?;

    let mut book = TreeBook::new(0);

    let notices: Vec<_> = shapes
        .iter()
        .map(|&shape| OracleNotice {
            shape,
            leaf_class: 0,
        })
        .collect();

    let ids = book.enter(&mut st, &notices)?;

    if ids != [0, 1, 2] {
        return Err("LINK: unexpected oracle allocation".into());
    }

    let (bits, count) = send::seed_shape(&sized.codes, &shapes);

    let expected_bits = sized.codes.base[initial.code as usize].log_ell()
        + crate::native_wf_geometry::ceil_log2(sized.folded_rows)?;
    if bits != expected_bits || u64::from(count) != sized.columns.samples {
        return Err("LINK: unexpected SEND geometry".into());
    }

    let mut seed_draw = chain.draw(2).ok_or("LINK: missing SEND seed")?;

    let mut seeds = Vec::new();

    for _ in 0..count {
        let z = (0..bits)
            .map(|_| seed_draw.extension().map_err(|e| e.to_string()))
            .collect::<Result<Vec<E>, String>>()?;

        let beta = seed_draw.extension_nonzero().map_err(|e| e.to_string())?;

        seeds.push(send::SampleSeed { z, beta });
    }

    let answer_round = &chain.rounds[2];

    if answer_round.name != "SEND answer" || answer_round.message_bytes != 48 {
        return Err("LINK: invalid SEND answer round".into());
    }

    let start = answer_round.message_offset;

    let end = start
        .checked_add(answer_round.message_bytes)
        .ok_or("LINK: SEND overflow")?;

    let raw = proof.get(start..end).ok_or("LINK: truncated SEND answer")?;

    let answers = raw
        .chunks_exact(24)
        .map(|c| E::from_le_bytes(c).map_err(|e| e.to_string()))
        .collect::<Result<Vec<E>, String>>()?;

    send::admit_all(&mut st, &ids, &seeds, &answers)?;

    st.join(group, ids[0], false)?;
    st.join(group, ids[1], false)?;

    let expected_rows =
        usize::try_from(sized.columns.batched_rows).map_err(|_| "LINK: row count overflow")?;
    if explicit.len() + 2 * count as usize != expected_rows {
        return Err("LINK: incomplete explicit rows".into());
    }

    for row in explicit {
        st.add_row(group, row)?;
    }

    if st.require_all_tested().is_ok() {
        return Err("LINK: unstarted group accepted".into());
    }

    println!("LINK_UNSTARTED_GROUP_REJECTED=PASS");

    let input = st.begin_run(group)?;

    if input.layout.k != initial.k
        || input.layout.h != initial.h
        || input.layout.members != [0, 1]
        || input.layout.kept.iter().any(|&v| v)
    {
        return Err("LINK: group layout mismatch".into());
    }

    // Statement::begin_run canonical order:
    // PLAIN, SAMPLE, GENERATOR.

    println!("LINK_ACTUAL_ROW_COUNT={}", input.rows.len());

    for (i, r) in input.rows.iter().enumerate() {
        println!("LINK_ROW index={} kind={:?} name={}", i, r.kind, r.name);
    }

    if input.rows.len() != expected_rows {
        return Err(format!(
            "LINK: expected {expected_rows} rows, received {}",
            input.rows.len()
        ));
    }

    if input.rows[..3].iter().any(|r| r.kind != RowKind::Plain)
        || input.rows[3..5].iter().any(|r| r.kind != RowKind::Sample)
        || input.rows[5..].iter().any(|r| r.kind != RowKind::Generator)
    {
        return Err("LINK: canonical BAT order mismatch".into());
    }

    if input.rows[2].target != E::ZERO {
        return Err("LINK: nonzero equality target".into());
    }

    if input.rows[3].target != answers[0] || input.rows[4].target != answers[1] {
        return Err("LINK: SEND target order mismatch".into());
    }

    println!("LINK_BAT_PLAIN_ROWS=3");
    println!("LINK_BAT_SAMPLE_ROWS=2");
    println!("LINK_BAT_GENERATOR_ROWS={}", expected_rows - 5);

    let group_layout = input.layout.clone();

    let theta = chain
        .draw(6)
        .ok_or("LINK: missing BAT draw")?
        .extension()
        .map_err(|e| e.to_string())?;

    let mut expected = E::ZERO;
    let mut power = E::ONE;

    for r in &input.rows {
        expected += power * r.target;
        power *= theta;
    }

    let row = bat::combine(&st, group, input, theta);

    if row.target != expected {
        return Err("LINK: BAT target recurrence mismatch".into());
    }

    println!("LINK_ORACLE_IDS={ids:?}");
    println!("LINK_SEND_SEED_BITS={bits}");
    println!("LINK_SEND_SAMPLES=2/2");
    println!("LINK_JOINT_MEMBERS=2");
    println!("LINK_JOINT_K={}", group_layout.k);
    println!("LINK_JOINT_H={}", group_layout.h);
    println!("LINK_JOINT_RELATIONS={0}/{0}", expected_rows);
    println!("LINK_JOINT_RELATION_ORDER=PASS");

    println!("LINK_BAT_TARGET={:?}", row.target);

    println!("LINK_BAT_TARGET_RECURRENCE=PASS");

    let session = st;

    println!("LINK_BAT_LIFECYCLE=STARTED");
    println!("LINK_ALGEBRAIC_DISCHARGE=PENDING");

    Ok(LinkBatLive {
        session,
        book,
        chain,
        stages: sized.stages,
        queries: sized.test.queries,
        samples: sized.columns.samples,
        group,
        fresh: ids[2],
        row,
        layout: group_layout,
    })
}

/// Consume the pending BAT state; success requires both BASE checks.
pub fn finish_link_iopp(live: LinkBatLive, proof: &[u8]) -> Result<(), String> {
    use flashprove_field::Ext3 as E;
    use flashprove_iop::book::{OracleNotice, TreeBook};
    use flashprove_iop::relation::Statement;
    use flashprove_iop::shapes::OracleShape;
    use flashprove_iop::{bat, claims, cs, fold, foldeq, send};
    let LinkBatLive {
        session: mut st,
        mut book,
        chain,
        stages,
        queries,
        samples,
        group: _,
        mut fresh,
        mut row,
        mut layout,
    } = live;
    let codes = st.codes().clone();
    if stages.len() < 2 || stages.len() != queries.len() || samples != 1 || chain.end != proof.len()
    {
        return Err("LINK IOPP: boundary".into());
    }
    let msg = |r: u64, name: &str| -> Result<&[u8], String> {
        let m = chain.rounds.get((r - 1) as usize).ok_or("missing round")?;
        if m.name != name {
            return Err(format!("round {r}: expected {name}, got {}", m.name));
        }
        let end = m
            .message_offset
            .checked_add(m.message_bytes)
            .ok_or("message overflow")?;
        proof
            .get(m.message_offset..end)
            .ok_or("missing message".into())
    };
    let draw = |r: u64| -> Result<E, String> {
        chain
            .draw(r)
            .ok_or("missing draw")?
            .extension()
            .map_err(|e| e.to_string())
    };
    let opened = |r: u64, t: u32| -> Result<&crate::OpeningRecord, String> {
        let mut it = chain
            .openings
            .iter()
            .filter(|o| !o.stored && o.after_round == r && o.tree == t);
        let o = it.next().ok_or("missing oracle opening")?;
        if it.next().is_some() || chain.roots.get(t as usize) != Some(&o.root) {
            return Err("opening provenance".into());
        }
        Ok(o)
    };
    let rows_at = |st: &Statement,
                   book: &TreeBook,
                   r: u64,
                   k: usize,
                   o: u32|
     -> Result<(Vec<E>, Vec<E>), String> {
        let p = book.place(o).ok_or("missing placement")?;
        let rec = opened(r, p.tree)?;
        let x = *rec.draw_list.get(k).ok_or("missing draw position")?;
        let at = rec
            .list
            .binary_search(&x)
            .map_err(|_| "missing authenticated position")?;
        let col = rec
            .columns
            .get(at * rec.width..(at + 1) * rec.width)
            .ok_or("missing column")?;
        let sh = st.oracle(o).shape;
        let read = |from: usize, n: u64, deg: u64| -> Result<Vec<E>, String> {
            if n == 0 {
                return Ok(Vec::new());
            }
            let data = col
                .get(from..from + n as usize * deg as usize)
                .ok_or("column too narrow")?;
            match deg {
                3 => Ok(data
                    .chunks_exact(3)
                    .map(|c| E([c[0], c[1], c[2]]))
                    .collect()),
                1 => Ok(data.iter().copied().map(E::from_base).collect()),
                _ => Err("invalid degree".into()),
            }
        };
        Ok((
            read(p.main_at as usize, sh.main_rows, sh.main_deg)?,
            read(p.mask_at as usize, sh.mask_rows, 3)?,
        ))
    };
    let mut eps_round = 7_u64;
    let mut consumed = Vec::new();
    for i in 0..stages.len() - 1 {
        let si = stages[i];
        let next = stages[i + 1];
        if layout.k != si.k || layout.h != si.h || layout.kept.iter().any(|&v| v) {
            return Err("FOLD geometry".into());
        }
        let fs = fold::FoldShape {
            code: si.code,
            mask_code: si.mask_code,
            layout: layout.clone(),
        };
        fold::fold_shape_check(&st, &fs)?;
        fold::fold_row_check(&st, &fs, &row)?;
        let sigma = claims::elements(msg(eps_round, "FOLD epsilon")?)?;
        if sigma.len() != 1 {
            return Err("FOLD epsilon payload".into());
        }
        let eps = draw(eps_round)?;
        let mut running = fold::FoldVerifierRounds::new(sigma[0], eps, row.target);
        let mut gamma = Vec::new();
        for j in 0..si.k as u64 {
            let r = eps_round + 1 + j;
            let v = claims::elements(msg(r, "FOLD round")?)?;
            if v.len() != 2 {
                return Err("FOLD polynomial payload".into());
            }
            let g = draw(r)?;
            running.round(v[0], v[1], g);
            gamma.push(g);
        }
        st.spend_as_mask(fresh)?;
        consumed.push(fresh);
        let single = fold::fold_output(&st, &fs, row, fresh, eps, &gamma, running.claim());
        println!("LINK_FOLD stage={i} rounds={} status=PASS", si.k);
        let seed = eps_round + si.k as u64 + 1;
        let cr = seed + 1;
        let to = st.new_group("LINK switch", next.code, next.mask_code)?;
        let target = cs::switch_target_stage(next.code, next.mask_code, next.k, next.h, 1);
        let rider = if i + 2 == stages.len() {
            OracleShape {
                code: Some(next.code),
                main_rows: 1,
                main_deg: 3,
                mask_rows: 1,
                mask_code: Some(next.mask_code),
                answers: 0,
            }
        } else {
            OracleShape {
                code: None,
                main_rows: 0,
                main_deg: 1,
                mask_rows: 1_u64 << next.h,
                mask_code: Some(next.mask_code),
                answers: 0,
            }
        };
        let shapes = [target.shape, rider];
        let notices: Vec<_> = shapes
            .iter()
            .map(|&shape| OracleNotice {
                shape,
                leaf_class: 0,
            })
            .collect();
        let ids = book.enter(&mut st, &notices)?;
        let (bits, count) = send::seed_shape(&codes, &shapes);
        let mut d = chain.draw(seed).ok_or("missing CS seed")?;
        let mut seeds = Vec::new();
        for _ in 0..count {
            let z = (0..bits)
                .map(|_| d.extension().map_err(|e| e.to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            let beta = d.extension_nonzero().map_err(|e| e.to_string())?;
            seeds.push(send::SampleSeed { z, beta });
        }
        let answers = claims::elements(msg(cr, "CS")?)?;
        send::admit_all(&mut st, &ids, &seeds, &answers)?;
        st.join(to, ids[0], false)?;
        let l = &single.layout;
        let tree = book.place(l.members[0]).ok_or("missing old tree")?.tree;
        let draws = opened(cr, tree)?.draw_list.clone();
        if draws.len() as u64 != queries[i] {
            return Err("CS query inventory".into());
        }
        let mut ys = Vec::new();
        for k in 0..draws.len() {
            let mut main = vec![E::ZERO; 1 << l.k];
            let mut mask = vec![E::ZERO; 1 << l.h];
            for (j, &o) in l.members.iter().enumerate() {
                let (m, z) = rows_at(&st, &book, cr, k, o)?;
                for (b, v) in m.into_iter().enumerate() {
                    main[l.main_first[j] as usize + b] = v;
                }
                for (b, v) in z.into_iter().enumerate() {
                    mask[l.mask_first[j] as usize + b] = v;
                }
            }
            let mut y = vec![fold::fold_low(main, &gamma, l.k)[0]];
            if single.masks >= 1 {
                y.push(fold::fold_low(mask, &gamma, l.h)[0]);
            }
            if single.masks == 2 {
                let (_, f) = rows_at(&st, &book, cr, k, fresh)?;
                y.push(fold::fold_low(f, &gamma, l.h)[0]);
            }
            ys.push(y);
        }
        for r in cs::switch_rows(&st, &single, &target, ids[0], &draws, &ys)? {
            st.add_row(to, r)?;
        }
        let input = st.begin_run(to)?;
        let expected = 1 + samples as usize + draws.len() * (1 + single.masks as usize);
        if input.rows.len() != expected {
            return Err(format!(
                "CS row count {} expected {expected}",
                input.rows.len()
            ));
        }
        layout = input.layout.clone();
        row = bat::combine(&st, to, input, draw(cr)?);
        fresh = ids[1];
        eps_round = cr + 1;
        println!("LINK_CS stage={i} queries={} status=PASS", draws.len());
    }
    if eps_round + 1 != chain.rounds.len() as u64
        || layout.k != 1
        || layout.h != 0
        || layout.members.len() != 1
        || !row.kept.is_empty()
    {
        return Err("BASE geometry".into());
    }
    let sl = *stages.last().ok_or("missing BASE stage")?;
    let code = codes.base[sl.code as usize];
    let zk = codes.mask[sl.mask_code as usize];
    st.spend_as_mask(fresh)?;
    consumed.push(fresh);
    let ts = claims::elements(msg(eps_round, "BASE lambda")?)?;
    if ts.len() != 1 {
        return Err("BASE target payload".into());
    }
    let lambda = draw(eps_round)?;
    let base_round = eps_round + 1;
    let words = claims::elements(msg(base_round, "BASE")?)?;
    let le = code.ell as usize;
    let lz = zk.ell as usize;
    let re = code.r as usize;
    if words.len() != le + lz + re + zk.r as usize || row.d.len() != lz {
        return Err("BASE lengths".into());
    }
    let m0 = &words[..le];
    let m1 = &words[le..le + lz];
    let r0 = &words[le + lz..le + lz + re];
    let r1 = &words[le + lz + re..];
    let mut c = row.c.clone();
    c.fix_low(&[E::ZERO], 1, E::ONE);
    let mut cw = vec![E::ZERO; 1 << code.log_ell()];
    c.add_to(&mut cw, code.log_ell());
    let left = flashprove_iop::ext::inner(&cw[..le], m0) + flashprove_iop::ext::inner(&row.d, m1);
    let right = ts[0] + lambda * row.target;
    if left != right {
        return Err(format!(
            "BASE linear mismatch left={left:?} right={right:?}"
        ));
    }
    println!("LINK_BASE_LINEAR_AUTHENTICATION=PASS");
    let encode = |c: &flashprove_iop::code::Code, x: u64, m: &[E], r: &[E]| -> E {
        let g = foldeq::GeneratorRow::at(c, x);
        let mut s = E::ZERO;
        for (j, &v) in m.iter().enumerate() {
            s += v.scale(g.message(j as u64));
        }
        for (j, &v) in r.iter().enumerate() {
            s += v.scale(g.tail(j as u64));
        }
        s
    };
    let gid = layout.members[0];
    let tree = book.place(gid).ok_or("BASE missing placement")?.tree;
    if book.place(fresh).map(|p| p.tree) != Some(tree) {
        return Err("BASE rider provenance".into());
    }
    let rec = opened(base_round, tree)?;
    if rec.draw_list.len() as u64 != *queries.last().ok_or("missing BASE query budget")? {
        return Err("BASE query count".into());
    }
    for (k, &x) in rec.draw_list.iter().enumerate() {
        let (gm, gz) = rows_at(&st, &book, base_round, k, gid)?;
        let (sm, sz) = rows_at(&st, &book, base_round, k, fresh)?;
        if [gm.len(), gz.len(), sm.len(), sz.len()] != [1, 1, 1, 1] {
            return Err("BASE symbol geometry".into());
        }
        if encode(&code, x, m0, r0) != sm[0] + lambda * gm[0]
            || encode(&zk, x & ((1_u64 << zk.log_n) - 1), m1, r1) != sz[0] + lambda * gz[0]
        {
            return Err(format!("BASE encoding mismatch at {k}"));
        }
    }
    if consumed.len() != stages.len()
        || consumed
            .iter()
            .copied()
            .ne((0..stages.len()).map(|i| 2 + 2 * i as u32))
    {
        return Err("mask inventory".into());
    }
    st.require_all_tested()?;
    println!("LINK_BASE_ENCODINGS={0}/{0}", 2 * rec.draw_list.len());
    println!("LINK_MASKS_SPENT={0}/{0}", consumed.len());
    println!("LINK_ALGEBRAIC_DISCHARGE=PASS");
    Ok(())
}

/// A leaf whose complete LINK proof has been checked against a native
/// KEY-authenticated anchor. No public constructor or mutable access.
#[derive(Debug)]
pub struct AuthenticatedLeaf {
    anchor_identity: [u8; 32],
    anchor_root: [u8; 32],
    configuration: [u8; 32],
    root: [u8; 32],
    table_item: Vec<u8>,
}
impl AuthenticatedLeaf {
    pub fn anchor_identity(&self) -> [u8; 32] {
        self.anchor_identity
    }
    pub fn anchor_root(&self) -> [u8; 32] {
        self.anchor_root
    }
    pub fn configuration(&self) -> [u8; 32] {
        self.configuration
    }
    pub fn root(&self) -> [u8; 32] {
        self.root
    }
    pub fn table_item(&self) -> &[u8] {
        &self.table_item
    }
}

/// The only leaf acceptance boundary. Never accepts an externally supplied
/// transcript, opening schedule, relation group, or pending BAT state.
pub fn verify_leaf(
    anchor: &TestedTable,
    proof: &[u8],
    policy: &[u8],
    layout: &[u8],
    scales: &[u8],
) -> Result<AuthenticatedLeaf, String> {
    if proof.is_empty()
        || proof.len() > 64 * 1024 * 1024
        || policy.len() > 1024 * 1024
        || layout.len() > 16 * 1024 * 1024
        || scales.len() > 1024 * 1024
    {
        return Err("LINK: input limit".into());
    }
    std::panic::catch_unwind(|| -> Result<AuthenticatedLeaf, String> {
        let public = bind(anchor, proof, policy, layout, scales)?;
        let live = admit_joint_bat(anchor, proof, policy, layout, scales)?;
        finish_link_iopp(live, proof)?;
        Ok(AuthenticatedLeaf {
            anchor_identity: anchor.identity(),
            anchor_root: anchor.root(),
            configuration: anchor.configuration(),
            root: public.leaf_root(),
            table_item: public.leaf.table_item(),
        })
    })
    .map_err(|_| "LINK: internal verifier panic".to_string())?
}
