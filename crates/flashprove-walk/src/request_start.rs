//! Native reconstruction of the first request SEND.
//! Upstream: ReqVerifier::first(), blocks/iop/req.h.
//! Diagnostic only: sample equations are not yet
//! discharged by the first-chain proximity argument.

use flashprove_field::{Ext3 as E, Fp};
use flashprove_iop::book::{OracleNotice, TreeBook};
use flashprove_iop::code::Codes;
use flashprove_iop::psc_session::PscSession;
use flashprove_iop::relation::{GroupId, Statement};
use flashprove_iop::req_bound::BoundRequest;
use flashprove_iop::req_equation::{OracleBindings, ReqEquation};
use flashprove_iop::req_layout::ReqLayout;
use flashprove_iop::send::{self, SampleSeed};
use flashprove_iop::shapes::OracleShape;
use flashprove_transcript::first_query::parse_parameters;
use flashprove_transcript::RoundKind;

use crate::ChainWalk;

fn message<'a>(
    proof: &'a [u8],
    chain: &ChainWalk,
    round: usize,
    name: &str,
    kind: RoundKind,
) -> Result<&'a [u8], String> {
    let r = chain
        .rounds
        .get(round - 1)
        .ok_or("REQ START: missing round")?;

    if r.round != round as u64 || r.name != name || r.kind != kind {
        return Err(format!("REQ START: unexpected round {round}"));
    }

    let end = r
        .message_offset
        .checked_add(r.message_bytes)
        .ok_or("REQ START: message overflow")?;

    proof
        .get(r.message_offset..end)
        .ok_or_else(|| "REQ START: truncated message".into())
}

fn extension(bytes: &[u8]) -> Result<E, String> {
    if bytes.len() != 24 {
        return Err("REQ START: extension length".into());
    }

    let mut out = [Fp::ZERO; 3];

    for (i, dst) in out.iter_mut().enumerate() {
        let v = u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap());

        *dst = Fp::from_canonical(v).map_err(|_| "REQ START: noncanonical field element")?;
    }

    Ok(E(out))
}

pub struct RequestState {
    statement: Statement,
    request: BoundRequest,
    layout: ReqLayout,
    book: TreeBook,
    bindings: OracleBindings,
    group: GroupId,
}

pub fn inspect(proof: &[u8], chain: &ChainWalk, parameters: &[u8]) -> Result<RequestState, String> {
    if chain.label != 0x46524d01 {
        return Err("REQ START: wrong chain".into());
    }

    let p = parse_parameters(parameters).map_err(|e| e.to_string())?;

    let item = |name: &str| {
        let mut found = p.items.iter().filter(|i| i.name == name);

        let first = found.next().ok_or("REQ START: missing parameter")?;

        if found.next().is_some() {
            return Err("REQ START: duplicate parameter");
        }

        Ok(first.value.as_slice())
    };

    let codes = Codes::parse(item("codes")?).map_err(|e| e.to_string())?;

    let req = BoundRequest::parse(item("request's shape")?).map_err(|e| e.to_string())?;

    req.validate_codes(&codes).map_err(|e| e.to_string())?;

    let layout = ReqLayout::parse(item("layout")?)?;
    layout.validate(&req.request, &codes)?;

    let groups = req.groups().map_err(|e| e.to_string())?;

    println!("REQ_LAYOUT_VALIDATED links={}", layout.links.len());

    let link = req.request.links.first().ok_or("REQ START: missing link")?;

    if link.plain != 0 {
        return Err("REQ START: plain prefix not supported".into());
    }

    let own: Vec<_> = link.messages.iter().filter(|m| m.moment == 0).collect();

    let mut notices: Vec<_> = own
        .iter()
        .map(|m| OracleNotice {
            shape: m.shape,
            leaf_class: m.leaf_class,
        })
        .collect();

    // ReqVerifier::first appends the closing FOLD
    // mask before the initial riding oracles.
    let fold_shape = OracleShape {
        code: None,
        main_rows: 0,
        main_deg: 1,
        mask_rows: 1_u64 << groups[0].h,
        mask_code: Some(req.request.mask_code),
        answers: 0,
    };

    notices.push(OracleNotice {
        shape: fold_shape,
        leaf_class: 0,
    });

    for rider in &req.riders {
        notices.push(OracleNotice {
            shape: rider.shape,
            leaf_class: rider.leaf_class,
        });
    }

    let shapes: Vec<_> = notices.iter().map(|n| n.shape).collect();

    let mut st = Statement::new(codes.clone());

    let group = st.new_group("request link 0", req.request.code, req.request.mask_code)?;

    let mut book = TreeBook::new(0);

    let ids = book.enter(&mut st, &notices)?;

    let roots = message(proof, chain, 1, "SEND seed", RoundKind::Seed)?;

    if roots.len() != 32 * book.trees() {
        return Err("REQ START: commitment count mismatch".into());
    }

    for (i, root) in roots.chunks_exact(32).enumerate() {
        let recorded = chain.roots.get(i).ok_or("REQ START: missing commitment")?;

        if root != recorded.as_slice() {
            return Err("REQ START: root mismatch".into());
        }
    }

    let raw = message(proof, chain, 2, "SEND answer", RoundKind::Empty)?;

    let count: usize = shapes.iter().map(|s| s.answers as usize).sum();

    if raw.len() != 24 * count {
        return Err("REQ START: answer count mismatch".into());
    }

    let answers = raw
        .chunks_exact(24)
        .map(extension)
        .collect::<Result<Vec<_>, _>>()?;

    let (bits, samples) = send::seed_shape(&codes, &shapes);

    let mut draw = chain.draw(1).ok_or("REQ START: missing seed draw")?;

    let mut seeds = Vec::new();

    for _ in 0..samples {
        let z = (0..bits)
            .map(|_| draw.extension().map_err(|e| e.to_string()))
            .collect::<Result<Vec<E>, String>>()?;

        let beta = draw.extension_nonzero().map_err(|e| e.to_string())?;

        seeds.push(SampleSeed { z, beta });
    }

    send::admit_all(&mut st, &ids, &seeds, &answers)?;

    for (&id, m) in ids.iter().zip(&own) {
        st.join(group, id, m.life > 0)?;
    }

    println!(
        "REQ_START_SHAPE oracles={} trees={} answers={} seed_bits={} seeds={}",
        ids.len(),
        book.trees(),
        answers.len(),
        bits,
        seeds.len(),
    );

    for (i, &id) in ids.iter().enumerate() {
        let o = st.checked_oracle(id)?;

        let place = book.place(id).ok_or("REQ START: missing tree placement")?;

        println!(
            "REQ_START_ORACLE id={} tree={} part={} main_rows={} mask_rows={} sampled={} rows={}",
            id,
            place.tree,
            place.part,
            o.shape.main_rows,
            o.shape.mask_rows,
            o.sampled,
            o.sample_rows.len(),
        );

        if i < own.len() {
            let g = st.checked_group(group)?;

            if !g.members.contains(&id) {
                return Err("REQ START: missing group member".into());
            }
        }

        if o.sample_rows.len() != o.shape.answers as usize {
            return Err("REQ START: incorrect sample rows".into());
        }

        for (j, row) in o.sample_rows.iter().enumerate() {
            println!(
                "REQ_START_SAMPLE oracle={} answer={} target={:?}",
                id, j, row.target
            );
        }

        for &(part, index) in &o.pad {
            println!(
                "REQ_START_PAD oracle={} part={:?} index={}",
                id, part, index
            );
        }
    }

    for i in 0..book.trees() {
        let t = book.tree(i as u32);

        println!(
            "REQ_START_TREE id={} log_n={} log_n_zk={} main_width={} mask_width={}",
            i,
            t.log_n,
            t.log_n_zk,
            t.main_width(),
            t.mask_width(),
        );
    }

    if ids.len() != 5 || book.trees() != 2 || answers.len() != 4 {
        return Err("REQ START: unexpected reference geometry".into());
    }

    println!("REQ_START_SEND_OK oracles=5 trees=2 sample_rows=4");

    println!("REQ_START_SCOPE=NATIVE_SAMPLE_EQUATION_RECONSTRUCTION_NOT_A_VERDICT");

    let mut bindings = OracleBindings::default();

    for ((m, _), &id) in link
        .messages
        .iter()
        .enumerate()
        .filter(|(_, m)| m.moment == 0)
        .zip(&ids)
    {
        bindings.bind(0, m, id)?;
    }

    Ok(RequestState {
        statement: st,
        request: req,
        layout,
        book,
        bindings,
        group,
    })
}

/// Native G0 BAT result.
/// This is an outstanding proximity relation,
/// not a discharged proof statement.
pub struct G0Bat {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub group: GroupId,
    pub fold_shape: flashprove_iop::fold::FoldShape,
    pub row: flashprove_iop::relation::GroupRow,
    pub fresh_mask: flashprove_iop::relation::OracleId,
    pub next_round: usize,
}

/// Freeze the admitted group and reconstruct BAT
/// from the actual Fiat-Shamir draw.
fn batch_g0(
    session: &mut PscSession,
    request: &BoundRequest,
    group: GroupId,
    proof: &[u8],
    chain: &ChainWalk,
    fresh_mask: flashprove_iop::relation::OracleId,
) -> Result<
    (
        flashprove_iop::fold::FoldShape,
        flashprove_iop::relation::GroupRow,
    ),
    String,
> {
    use flashprove_iop::relation::RowKind;
    use flashprove_iop::{bat, fold};

    let bat_round = 1654_usize;

    let raw = message(proof, chain, bat_round, "BAT", RoundKind::Algebraic)?;

    if !raw.is_empty() {
        return Err("G0 BAT: unexpected prover message".into());
    }

    let expected = request.groups().map_err(|e| e.to_string())?;

    let input = session.begin_run(group)?;

    if input.layout.k != expected[0].k || input.layout.h != expected[0].h {
        return Err("G0 BAT: group geometry mismatch".into());
    }

    let members = &input.layout.members;

    if members.len() != request.request.links[0].messages.len() {
        return Err("G0 BAT: group member inventory".into());
    }

    let sample_count: usize = members
        .iter()
        .map(|&id| session.statement().oracle(id).shape.answers as usize)
        .sum();

    if input.rows.len() != sample_count + 1
        || input.rows[0].kind != RowKind::Plain
        || input.rows[1..].iter().any(|r| r.kind != RowKind::Sample)
    {
        return Err("G0 BAT: claim order or inventory".into());
    }

    println!(
        "G0_GROUP_LAYOUT k={} h={} main_bits={} mask_bits={} members={}",
        input.layout.k,
        input.layout.h,
        input.layout.log_ell,
        input.layout.log_ell_zk,
        members.len(),
    );

    for (i, &id) in members.iter().enumerate() {
        println!(
            "G0_GROUP_MEMBER oracle={} kept={} main_first={} mask_first={}",
            id, input.layout.kept[i], input.layout.main_first[i], input.layout.mask_first[i],
        );
    }

    let theta = chain
        .draw(bat_round as u64)
        .ok_or("G0 BAT: missing challenge")?
        .extension()
        .map_err(|e| e.to_string())?;

    println!("G0_BAT_CHALLENGE={theta:?}");

    println!(
        "G0_BAT_INVENTORY plain=1 samples={} total={}",
        sample_count,
        input.rows.len(),
    );

    // Independent scalar recurrence, without
    // using the BAT coefficient aggregation.
    let mut target = E::ZERO;
    let mut power = E::ONE;

    for (i, r) in input.rows.iter().enumerate() {
        println!(
            "G0_BAT_INPUT index={} kind={:?} target={:?}",
            i, r.kind, r.target
        );

        target += power * r.target;
        power *= theta;
    }

    let fold_shape = fold::FoldShape {
        code: request.request.code,
        mask_code: request.request.mask_code,
        layout: input.layout.clone(),
    };

    let row = bat::combine(session.statement(), group, input, theta);

    if row.target != target {
        return Err("G0 BAT: scalar recurrence mismatch".into());
    }

    fold::fold_shape_check(session.statement(), &fold_shape)?;

    fold::fold_row_check(session.statement(), &fold_shape, &row)?;

    let fresh = session.statement().checked_oracle(fresh_mask)?;

    if fresh.shape.main_rows != 0
        || fresh.shape.mask_rows != (1_u64 << fold_shape.layout.h)
        || fresh.shape.mask_code != Some(fold_shape.mask_code)
        || fresh.shape.answers != 0
        || fold_shape.layout.members.contains(&fresh_mask)
    {
        return Err("G0 BAT: invalid fresh FOLD mask".into());
    }

    // Negative lifecycle test: no second BAT.
    if session.begin_run(group).is_ok() {
        return Err("G0 BAT: group reopened".into());
    }

    use flashprove_iop::relation::Row;

    let extra = Row::new("late equation", RowKind::Plain);

    if session.add_row(group, extra).is_ok() {
        return Err("G0 BAT: late equation accepted".into());
    }

    println!("G0_BAT_REOPEN_REJECTED=PASS");
    println!("G0_BAT_LATE_ROW_REJECTED=PASS");

    println!(
        "G0_BAT_OUTPUT tensors={} entries={} frozen={} kept={} masks={}",
        row.c.tensors.len(),
        row.c.entries.len(),
        row.c.frozen.len(),
        row.kept.len(),
        row.d.len(),
    );

    println!(
        "G0_BAT_TARGET={},{},{}",
        row.target.0[0].value(),
        row.target.0[1].value(),
        row.target.0[2].value(),
    );

    println!("G0_BAT_SCALAR_RECURRENCE=PASS");
    println!("G0_FOLD_INPUT_VALIDATED=PASS");
    println!("G0_BAT_NATIVE=PASS");

    Ok((fold_shape, row))
}

impl RequestState {
    /// Replay one later SEND from the walked transcript.
    /// No externally assigned oracle IDs are accepted.
    fn later(
        &mut self,
        proof: &[u8],
        chain: &ChainWalk,
        moment: u32,
        seed_round: usize,
    ) -> Result<(), String> {
        let own: Vec<_> = self.request.request.links[0]
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.moment == moment)
            .map(|(i, m)| (i, *m))
            .collect();

        if own.is_empty() {
            return Err("REQ LATER: empty moment".into());
        }

        let notices: Vec<_> = own
            .iter()
            .map(|(_, m)| OracleNotice {
                shape: m.shape,
                leaf_class: m.leaf_class,
            })
            .collect();

        let shapes: Vec<_> = notices.iter().map(|n| n.shape).collect();

        let first_tree = self.book.trees();

        let ids = self.book.enter(&mut self.statement, &notices)?;

        let tree_count = self.book.trees() - first_tree;

        let roots = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        if roots.len() != 32 * tree_count {
            return Err("REQ LATER: root count".into());
        }

        for (i, root) in roots.chunks_exact(32).enumerate() {
            let recorded = chain
                .roots
                .get(first_tree + i)
                .ok_or("REQ LATER: missing root")?;

            if root != recorded.as_slice() {
                return Err("REQ LATER: wrong root identity".into());
            }
        }

        let raw = message(
            proof,
            chain,
            seed_round + 1,
            "SEND answer",
            RoundKind::Empty,
        )?;

        let count: usize = shapes.iter().map(|s| s.answers as usize).sum();

        if raw.len() != 24 * count {
            return Err("REQ LATER: answer count".into());
        }

        let answers = raw
            .chunks_exact(24)
            .map(extension)
            .collect::<Result<Vec<_>, _>>()?;

        let (bits, samples) = send::seed_shape(self.statement.codes(), &shapes);

        let mut draw = chain
            .draw(seed_round as u64)
            .ok_or("REQ LATER: missing draw")?;

        let mut seeds = Vec::new();

        for _ in 0..samples {
            let z = (0..bits)
                .map(|_| draw.extension().map_err(|e| e.to_string()))
                .collect::<Result<Vec<E>, String>>()?;

            let beta = draw.extension_nonzero().map_err(|e| e.to_string())?;

            seeds.push(SampleSeed { z, beta });
        }

        send::admit_all(&mut self.statement, &ids, &seeds, &answers)?;

        for ((m, shape), id) in own.into_iter().zip(ids) {
            self.statement.join(self.group, id, shape.life > 0)?;

            self.bindings.bind(0, m, id)?;

            let place = self.book.place(id).ok_or("REQ LATER: missing placement")?;

            println!(
                "G0_SEND_BINDING moment={} message={} oracle={} tree={} part={}",
                moment, m, id, place.tree, place.part
            );
        }

        println!(
            "G0_SEND_MOMENT_OK moment={} seed_round={} trees={} answers={}",
            moment,
            seed_round,
            tree_count,
            answers.len()
        );

        Ok(())
    }

    /// Diagnostic G0 admission on the actual walked proof.
    /// Layout provenance and proximity discharge remain pending.
    pub fn admit_g0(
        mut self,
        proof: &[u8],
        chain: &ChainWalk,
        equation: &ReqEquation,
    ) -> Result<G0Bat, String> {
        crate::model_physical_req::validate_g0_handoff(equation)?;

        let send_rounds: Vec<_> = chain
            .rounds
            .iter()
            .take(1653)
            .filter(|r| r.name == "SEND seed")
            .map(|r| r.round)
            .collect();

        if send_rounds != [1, 989, 992] {
            return Err(format!(
                "G0 ADMISSION: unexpected SEND sequence {send_rounds:?}"
            ));
        }

        let last_moment = self.request.request.links[0]
            .messages
            .last()
            .ok_or("G0 ADMISSION: missing messages")?
            .moment;

        if last_moment != 2 {
            return Err("G0 ADMISSION: wrong moment count".into());
        }

        self.later(proof, chain, 1, 989)?;
        self.later(proof, chain, 2, 992)?;

        self.layout
            .validate(&self.request.request, self.statement.codes())?;

        // Reference-scope geometry check:
        // actual array sizes are obtained from ReqLayout.
        let expected = [
            ("U3", 1, 167328, 1),
            ("ZZ", 128, 131072, 2),
            ("BZ", 32, 2048, 2),
            ("M0", 2731, 247, 0),
            ("M1", 2731, 247, 0),
            ("M2", 2731, 247, 0),
            ("M3", 1366, 160, 0),
            ("M4", 1366, 14, 0),
            ("M5", 2731, 2048, 0),
            ("M6", 2731, 96, 0),
            ("M7", 2731, 20, 0),
            ("M8", 2731, 20, 0),
        ];

        if self.layout.links[0].len() != expected.len() {
            return Err("G0 ADMISSION: layout inventory".into());
        }

        for (name, nr, nc, moment) in expected {
            let a = self
                .layout
                .find(0, name)
                .ok_or("G0 ADMISSION: missing layout array")?;

            if a.matrix.size_i != nr || a.matrix.size_c != nc {
                return Err(format!("G0 ADMISSION: layout geometry {name}"));
            }

            let m = &self.request.request.links[0].messages[a.message];

            if m.moment != moment {
                return Err("G0 ADMISSION: array moment mismatch".into());
            }

            let oracle = self
                .bindings
                .resolve(&self.request.request, 0, 0, a.message)?;

            let place = self
                .book
                .place(oracle)
                .ok_or("G0 ADMISSION: missing array placement")?;

            println!(
                "G0_ARRAY_BOUND name={} rows={} cols={} message={} oracle={} tree={} part={}",
                name, nr, nc, a.message, oracle, place.tree, place.part
            );
        }

        let masks: Vec<_> = self.request.request.links[0]
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.shape.mask_rows > 0)
            .collect();

        if masks.len() != 1 || masks[0].1.shape.mask_rows != 1 {
            return Err("G0 ADMISSION: mask message inventory".into());
        }

        let mask_oracle = self
            .bindings
            .resolve(&self.request.request, 0, 0, masks[0].0)?;

        let mut session = PscSession::new(self.statement);

        let free = session.admit_send_masks(mask_oracle)?;

        let before = session.left(mask_oracle)?;

        if free != before || (free as usize) < equation.on_masks.len() {
            return Err("G0 ADMISSION: insufficient free masks".into());
        }

        let rows_before = session.statement().checked_group(self.group)?.rows.len();

        // Negative test: an unknown logical array must
        // reject without consuming masks or adding rows.
        let mut bad = equation.clone();
        bad.terms[0].array = "__unknown_array__".into();

        if session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                0,
                self.group,
                &bad,
            )
            .is_ok()
        {
            return Err("G0 ADMISSION: invalid array accepted".into());
        }

        if session.left(mask_oracle)? != before
            || session.statement().checked_group(self.group)?.rows.len() != rows_before
        {
            return Err("G0 ADMISSION: failed admission mutated state".into());
        }

        println!("G0_ADMISSION_BAD_ARRAY_REJECTED=PASS");

        // Positive admission using only native SEND identities.
        session.admit_equation(
            &self.request.request,
            &self.layout,
            &self.bindings,
            0,
            self.group,
            equation,
        )?;

        let after = session.left(mask_oracle)?;

        if before - after != equation.on_masks.len() as u32 {
            return Err("G0 ADMISSION: mask accounting".into());
        }

        let group = session.statement().checked_group(self.group)?;

        if group.rows.len() != rows_before + 1 {
            return Err("G0 ADMISSION: row count".into());
        }

        let row = group
            .rows
            .last()
            .ok_or("G0 ADMISSION: missing admitted row")?;

        if row.target != equation.target || row.forms.len() != equation.terms.len() {
            return Err("G0 ADMISSION: admitted row mismatch".into());
        }

        println!(
            "G0_REQ_ADMITTED forms={} target={:?}",
            row.forms.len(),
            row.target
        );

        println!(
            "G0_MASK_ACCOUNTING oracle={} before={} used={} after={}",
            mask_oracle,
            before,
            equation.on_masks.len(),
            after
        );

        // Negative test: repeated admission must reject.
        if session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                0,
                self.group,
                equation,
            )
            .is_ok()
        {
            return Err("G0 ADMISSION: duplicate admission accepted".into());
        }

        if session.left(mask_oracle)? != after
            || session.statement().checked_group(self.group)?.rows.len() != rows_before + 1
        {
            return Err("G0 ADMISSION: duplicate mutated state".into());
        }

        println!("G0_ADMISSION_DUPLICATE_REJECTED=PASS");

        if session.require_all_tested().is_ok() {
            return Err("G0 ADMISSION: untested group accepted".into());
        }

        println!("G0_UNTESTED_SESSION_REJECTED=PASS");
        println!("G0_REQ_ADMISSION=PASS");

        // Initial SEND order:
        // own messages, fresh FOLD mask, riders.
        // Derive its identity from the actual
        // initial request message count.
        let initial_count = self.request.request.links[0]
            .messages
            .iter()
            .filter(|m| m.moment == 0)
            .count();

        let fresh_mask = flashprove_iop::relation::OracleId::try_from(initial_count)
            .map_err(|_| "G0 BAT: fresh oracle ID overflow")?;

        let (fold_shape, row) = batch_g0(
            &mut session,
            &self.request,
            self.group,
            proof,
            chain,
            fresh_mask,
        )?;

        println!("G0_REQ_DISCHARGE=PENDING");

        Ok(G0Bat {
            session,
            book: self.book,
            request: self.request,
            layout: self.layout,
            bindings: self.bindings,
            group: self.group,
            fold_shape,
            row,
            fresh_mask,
            next_round: 1655,
        })
    }
}
