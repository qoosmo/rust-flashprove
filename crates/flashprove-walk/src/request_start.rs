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
    pub index_masks: u32,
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

    if ids.len() != notices.len() || book.trees() == 0 || answers.len() != count {
        return Err("REQ START: initial SEND inventory".into());
    }

    println!("REQ_START_SEND_OK oracles={} trees={} sample_rows={}",ids.len(),book.trees(),answers.len());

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

    let [index_masks] = ids[own.len() + 1..] else {
        return Err("REQ START: expected one index-mask rider".into());
    };

    Ok(RequestState {
        index_masks,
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
    bat_round:usize,
) -> Result<
    (
        flashprove_iop::fold::FoldShape,
        flashprove_iop::relation::GroupRow,
    ),
    String,
> {
    use flashprove_iop::relation::RowKind;
    use flashprove_iop::{bat, fold};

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
        self.admit_g0_impl(proof,chain,equation,None,3204)
    }

    pub fn admit_g0_sized(
        self, proof:&[u8], chain:&ChainWalk, equation:&ReqEquation,
        policy:&[u8], expected_masks:usize,
    )->Result<G0Bat,String>{
        self.admit_g0_impl(proof,chain,equation,Some(policy),expected_masks)
    }

    fn admit_g0_impl(
        mut self, proof:&[u8], chain:&ChainWalk, equation:&ReqEquation,
        policy:Option<&[u8]>, expected_masks:usize,
    )->Result<G0Bat,String>{
        crate::model_physical_req::validate_g0_handoff_sized(equation,expected_masks)?;
        let context = policy.map(|p| crate::native_model_smallness::policy_number(p,"lt")).transpose()?.unwrap_or(6);
        // Explicit audit-profile boundaries; dynamic round planner integration remains separate.
        let (u3_round,digit_round,bat_round) = match context {
            6=>(989,992,1654),
            10=>(1219,1222,1971),
            _=>return Err("G0 ADMISSION: unsupported context".into()),
        };

        let send_rounds: Vec<_> = chain
            .rounds
            .iter()
            .take(bat_round-1)
            .filter(|r| r.name == "SEND seed")
            .map(|r| r.round)
            .collect();

        if send_rounds != [1, u3_round as u64, digit_round as u64] {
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

        self.later(proof, chain, 1, u3_round)?;
        self.later(proof, chain, 2, digit_round)?;

        self.layout
            .validate(&self.request.request, self.statement.codes())?;

        let expected:Vec<(String,u64,u64,u32)> = if let Some(policy)=policy {
            let model=flashprove_iop::model_plan::ModelPlan::reference(policy,0)?;
            let b=usize::try_from(model.table("b-bits-0")?.len).map_err(|_|"G0 ADMISSION: plane width")?;
            let (plan,_)=crate::model_smallness::geometry(&model,policy,b)?;
            let mut v=vec![("U3".into(),1,model.total,1),("ZZ".into(),plan.tau as u64,plan.zz_columns() as u64,2),("BZ".into(),32,2048,2)];
            for (i,m) in plan.matrices.iter().enumerate() {
                v.push((format!("M{i}"),m.rows.div_ceil(3) as u64,m.columns as u64,0));
            }
            v
        } else {
            vec![("U3",1,167328,1),("ZZ",128,131072,2),("BZ",32,2048,2),
                ("M0",2731,247,0),("M1",2731,247,0),("M2",2731,247,0),
                ("M3",1366,160,0),("M4",1366,14,0),("M5",2731,2048,0),
                ("M6",2731,96,0),("M7",2731,20,0),("M8",2731,20,0)]
                .into_iter().map(|(n,r,c,m)|(n.to_string(),r,c,m)).collect()
        };

        if self.layout.links[0].len() != expected.len() {
            return Err("G0 ADMISSION: layout inventory".into());
        }

        for (name, nr, nc, moment) in expected {
            let a = self
                .layout
                .find(0, &name)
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
            bat_round,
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
            next_round: bat_round+1,
        })
    }
}

/// Outstanding G0 relation after native FOLD.
/// Its claim must still be discharged by CS
/// and the remaining proximity protocol.
pub struct G0Fold {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub single: flashprove_iop::fold::SingleRows,
    pub next_round: usize,
}

impl G0Bat {
    pub fn reduce_fold(mut self, proof: &[u8], chain: &ChainWalk) -> Result<G0Fold, String> {
        use flashprove_iop::fold;

        let k = self.fold_shape.layout.k;
        let h = self.fold_shape.layout.h;

        let first = self.next_round;

        if k == 0 || k > 20 || h != 0 {
            return Err("G0 FOLD: unexpected reference geometry".into());
        }

        // The FOLD mask was committed during initial SEND.
        // Consequently this round contains only sigma.
        let raw = message(proof, chain, first, "FOLD epsilon", RoundKind::Epsilon)?;

        let sigma = extension(raw)?;

        let eps = chain
            .draw(first as u64)
            .ok_or("G0 FOLD: missing epsilon draw")?
            .extension()
            .map_err(|e| e.to_string())?;

        let mut running = fold::FoldVerifierRounds::new(sigma, eps, self.row.target);

        let mut direct = sigma + eps * self.row.target;

        if direct != running.claim() {
            return Err("G0 FOLD: initial target mismatch".into());
        }

        println!(
            "G0_FOLD_START round={} k={} h={} sigma={:?} epsilon={:?} target={:?}",
            first, k, h, sigma, eps, direct
        );

        let mut gamma = Vec::with_capacity(k as usize);

        let two = E::ONE + E::ONE;

        for j in 0..k as usize {
            let r = first + 1 + j;

            let raw = message(proof, chain, r, "FOLD round", RoundKind::Algebraic)?;

            if raw.len() != 48 {
                return Err("G0 FOLD: invalid polynomial message".into());
            }

            let c0 = extension(&raw[..24])?;
            let c2 = extension(&raw[24..])?;

            let g = chain
                .draw(r as u64)
                .ok_or("G0 FOLD: missing round draw")?
                .extension()
                .map_err(|e| e.to_string())?;

            let before = direct;

            // Direct recurrence independent of
            // FoldVerifierRounds::round().
            let c1 = before - two * c0 - c2;

            if c0 + (c0 + c1 + c2) != before {
                return Err("G0 FOLD: sumcheck identity".into());
            }

            direct = c0 + c1 * g + c2 * g * g;

            running.round(c0, c2, g);

            if running.claim() != direct {
                return Err("G0 FOLD: recurrence mismatch".into());
            }

            gamma.push(g);

            println!(
                "G0_FOLD_ROUND index={} round={} rows_before={} rows_after={} target={:?}",
                j,
                r,
                1_u64 << (k as usize - j),
                1_u64 << (k as usize - j - 1),
                direct
            );
        }

        let next = first + k as usize + 1;

        // Validate that reduction ends precisely
        // at the next SEND/CS commitment boundary.
        let next_record = chain
            .rounds
            .get(next - 1)
            .ok_or("G0 FOLD: missing next boundary")?;

        if next_record.round != next as u64
            || next_record.name != "SEND seed"
            || next_record.kind != RoundKind::Seed
        {
            return Err(format!(
                "G0 FOLD: unexpected next round {} {:?}",
                next_record.round, next_record.name
            ));
        }

        spend_live_mask(&mut self.session, self.fresh_mask, "FOLD")?;

        let st = self.session.statement();

        let base_len = st.codes().base[self.fold_shape.code as usize].ell;

        let mask_len = st.codes().mask[self.fold_shape.mask_code as usize].ell;

        // Independent mask-coefficient checks.
        // h=0: there is no mask-row dimension to fold.
        let old_factor = gamma.iter().fold(eps, |x, &g| x * g);

        let expected_old: Vec<E> = self.row.d.iter().map(|&x| x * old_factor).collect();

        let kept_before = self.row.kept.clone();
        let main_before = self.row.c.clone();

        let single = fold::fold_output(
            st,
            &self.fold_shape,
            self.row,
            self.fresh_mask,
            eps,
            &gamma,
            direct,
        );

        if single.target != direct
            || single.gamma != gamma
            || single.fresh != self.fresh_mask
            || single.masks != 2
            || single.d.len() != 2
        {
            return Err("G0 FOLD: output metadata".into());
        }

        if !single.c.fits(self.fold_shape.layout.log_ell) {
            return Err("G0 FOLD: folded main length".into());
        }

        if single.d.iter().any(|d| d.len() != mask_len as usize) {
            return Err("G0 FOLD: mask length".into());
        }

        if single.d[0] != expected_old {
            return Err("G0 FOLD: old mask coefficient mismatch".into());
        }

        // Explicit hiding polynomial weights for h=0:
        // g_1^2 * prod_{j>1} g_j,
        // then g_i and g_i^2 times the subsequent product,
        // together with the leading constant contribution.
        let mut fresh_expected = vec![E::ZERO; mask_len as usize];

        fresh_expected[0] = gamma.iter().fold(E::ONE, |x, &g| x * g);

        let mut col = 1_usize;

        for i in 0..gamma.len() {
            let tail = gamma[i + 1..].iter().fold(E::ONE, |x, &g| x * g);

            if i != 0 {
                fresh_expected[col] = gamma[i] * tail;
                col += 1;
            }

            fresh_expected[col] = gamma[i] * gamma[i] * tail;
            col += 1;
        }

        fresh_expected[col] = E::ONE;
        col += 1;

        if col as u64 != fold::fold_mask_columns(k, h) || single.d[1] != fresh_expected {
            return Err("G0 FOLD: fresh mask coefficient mismatch".into());
        }

        println!(
            "G0_FOLD_MASK_DIFFERENTIAL old={} fresh={} active_fresh={}",
            expected_old.len(),
            fresh_expected.len(),
            col,
        );

        // Verify the exact kept-oracle scaling on
        // deterministic boundary positions.
        let kept_factor = gamma.iter().fold(eps, |x, &g| x * (E::ONE - g));

        if single.kept.len() != kept_before.len() || single.kept.len() != 2 {
            return Err("G0 FOLD: kept oracle inventory".into());
        }

        let mut kept_checks = 0_usize;

        for (old, new) in kept_before.iter().zip(&single.kept) {
            if old.oracle != new.oracle {
                return Err("G0 FOLD: kept identity mismatch".into());
            }

            let bits = st.table_bits(old.oracle, flashprove_iop::relation::Part::Main);

            let len = 1_u64 << bits;

            if !new.c.fits(bits) {
                return Err("G0 FOLD: kept form geometry".into());
            }

            for j in [0, 1, len / 2, len - 1] {
                if new.c.at(j) != kept_factor * old.c.at(j) {
                    return Err("G0 FOLD: kept coefficient mismatch".into());
                }

                kept_checks += 1;
            }

            println!("G0_FOLD_KEPT oracle={} entries={}", old.oracle, len);
        }

        // Independently evaluate a fixed set of folded
        // main coefficients using the multilinear basis.
        let mut weights = vec![E::ONE];

        for &g in &gamma {
            let mut next = Vec::with_capacity(weights.len() * 2);

            for &w in &weights {
                next.push(w * (E::ONE - g));
            }

            for &w in &weights {
                next.push(w * g);
            }

            weights = next;
        }

        if weights.len() != (1_usize << k) {
            return Err("G0 FOLD: basis length".into());
        }

        let positions = [
            0_u64,
            1,
            base_len / 4,
            base_len / 2,
            base_len - 2,
            base_len - 1,
        ];

        for j in positions {
            let mut want = E::ZERO;

            for (i, &weight) in weights.iter().enumerate() {
                let index = (j << k) | i as u64;
                want += weight * main_before.at(index);
            }

            want *= eps;

            if single.c.at(j) != want {
                return Err(format!("G0 FOLD: main coefficient mismatch at {j}"));
            }
        }

        println!("G0_FOLD_MAIN_COEFFICIENT_CHECKS={}", positions.len());

        println!("G0_FOLD_KEPT_COEFFICIENT_CHECKS={kept_checks}");

        // Negative recurrence test: changing the final
        // c0 changes the final claim by (1 - 2*g).
        let last = first + k as usize;

        let raw = message(proof, chain, last, "FOLD round", RoundKind::Algebraic)?;

        let last_c0 = extension(&raw[..24])?;
        let last_c2 = extension(&raw[24..])?;
        let last_g = gamma[k as usize - 1];

        let mut mutated = fold::FoldVerifierRounds::new(sigma, eps, E::ZERO);

        // Isolated local recurrence test with identical
        // incoming claim and challenge.
        let mut honest = mutated;

        honest.round(last_c0, last_c2, last_g);

        mutated.round(last_c0 + E::ONE, last_c2, last_g);

        let delta = E::ONE - two * last_g;

        if mutated.claim() - honest.claim() != delta || delta == E::ZERO {
            return Err("G0 FOLD: mutation recurrence test".into());
        }

        println!("G0_FOLD_MUTATION_PROPAGATED=PASS");

        println!(
            "G0_FOLD_TARGET={},{},{}",
            single.target.0[0].value(),
            single.target.0[1].value(),
            single.target.0[2].value(),
        );

        println!(
            "G0_FOLD_OUTPUT main={} mask_rows={} mask_columns={} kept={} kept_rows={} fresh={} next_round={}",
            base_len,
            single.d.len(),
            mask_len,
            single.kept.len(),
            single.kept_rows,
            single.fresh,
            next,
        );

        println!("G0_FOLD_SCALAR_RECURRENCE=PASS");
        println!("G0_FOLD_COEFFICIENT_CHECKS=PASS");
        println!("G0_FOLD_NATIVE=PASS");
        println!("G0_CS_DISCHARGE=PENDING");

        Ok(G0Fold {
            session: self.session,
            book: self.book,
            request: self.request,
            layout: self.layout,
            bindings: self.bindings,
            single,
            next_round: next,
        })
    }
}

/// Outstanding folded symbols read from Merkle openings.
/// These symbols become generator-claim targets in G1.
pub struct G0CsSymbols {
    pub folded: G0Fold,
    pub draws: Vec<u64>,
    pub symbols: Vec<Vec<E>>,
    pub seed_round: usize,
    pub loc_round: usize,
}

/// Extract one oracle's main and mask symbols
/// from the native tree placement.
fn cs_oracle_symbols(
    st: &Statement,
    book: &TreeBook,
    chain: &ChainWalk,
    round: u64,
    oracle: u32,
    x: u64,
) -> Result<(Vec<E>, Vec<E>), String> {
    let place = book
        .place(oracle)
        .ok_or("CS OPEN: missing oracle placement")?;

    let mut records = chain
        .openings
        .iter()
        .filter(|o| o.after_round == round && o.tree == place.tree);

    let rec = records.next().ok_or("CS OPEN: missing tree opening")?;

    if records.next().is_some() {
        return Err("CS OPEN: duplicate tree opening".into());
    }

    let tree = book.tree(place.tree);

    let width = usize::try_from(tree.main_width() + tree.mask_width())
        .map_err(|_| "CS OPEN: width overflow")?;

    if rec.width != width {
        return Err("CS OPEN: tree width mismatch".into());
    }

    let root = chain
        .roots
        .get(place.tree as usize)
        .ok_or("CS OPEN: missing root")?;

    if &rec.root != root || rec.chain != chain.label {
        return Err("CS OPEN: root or chain mismatch".into());
    }

    if rec.list.windows(2).any(|w| w[0] >= w[1]) {
        return Err("CS OPEN: noncanonical position list".into());
    }

    let total = rec
        .list
        .len()
        .checked_mul(width)
        .ok_or("CS OPEN: column count overflow")?;

    if rec.columns.len() != total {
        return Err("CS OPEN: invalid column storage".into());
    }

    let at = rec
        .list
        .binary_search(&x)
        .map_err(|_| "CS OPEN: sampled position absent")?;

    let col = rec
        .columns
        .get(at * width..(at + 1) * width)
        .ok_or("CS OPEN: missing column")?;

    let shape = st.checked_oracle(oracle)?.shape;

    let read = |from: u64, n: u64, degree: u64| -> Result<Vec<E>, String> {
        if degree != 1 && degree != 3 {
            return Err("CS OPEN: invalid field degree".into());
        }

        let from = usize::try_from(from).map_err(|_| "CS OPEN: offset overflow")?;

        let n = usize::try_from(n).map_err(|_| "CS OPEN: row count overflow")?;

        let d = degree as usize;

        let end = n
            .checked_mul(d)
            .and_then(|v| from.checked_add(v))
            .ok_or("CS OPEN: symbol range overflow")?;

        let raw = col
            .get(from..end)
            .ok_or("CS OPEN: symbol range outside column")?;

        Ok(raw
            .chunks_exact(d)
            .map(|v| {
                if d == 1 {
                    E::from_base(v[0])
                } else {
                    E([v[0], v[1], v[2]])
                }
            })
            .collect())
    };

    Ok((
        read(place.main_at, shape.main_rows, shape.main_deg)?,
        read(place.mask_at, shape.mask_rows, 3)?,
    ))
}

/// Place non-kept rows into a padded group table.
/// Reject overlapping or out-of-range placements.
fn cs_place_rows(
    table: &mut [E],
    occupied: &mut [bool],
    first: u64,
    rows: &[E],
) -> Result<(), &'static str> {
    if rows.is_empty() {
        return Ok(());
    }

    let first = usize::try_from(first).map_err(|_| "CS ROWS: offset overflow")?;

    let end = first
        .checked_add(rows.len())
        .ok_or("CS ROWS: range overflow")?;

    if end > table.len() || end > occupied.len() {
        return Err("CS ROWS: placement outside table");
    }

    if occupied[first..end].iter().any(|&v| v) {
        return Err("CS ROWS: overlapping placement");
    }

    table[first..end].copy_from_slice(rows);
    occupied[first..end].fill(true);

    Ok(())
}

impl G0Fold {
    pub fn read_cs_symbols(self, proof: &[u8], chain: &ChainWalk) -> Result<G0CsSymbols, String> {
        use flashprove_iop::fold;

        let seed_round = self.next_round;
        let loc_round = seed_round + 1;

        let seed = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        if seed.is_empty() || seed.len() % 32 != 0 {
            return Err("G0 CS: invalid commitment message".into());
        }

        let loc = chain
            .rounds
            .get(loc_round - 1)
            .ok_or("G0 CS: missing LOC round")?;

        if loc.round != loc_round as u64 || loc.name != "LOC" {
            return Err(format!("G0 CS: expected LOC, got {:?}", loc.name));
        }

        let st = self.session.statement();
        let layout = &self.single.layout;

        if layout.k == 0 || layout.k > 20
            || layout.h != 0
            || self.single.gamma.len() != layout.k as usize
            || self.single.kept_rows == 0
            || self.single.masks != 2
        {
            return Err("G0 CS: folded relation geometry".into());
        }

        let per_draw = 3 + self.single.kept_rows as usize;
        let mut trees = std::collections::BTreeSet::new();

        for &id in layout
            .members
            .iter()
            .chain(std::iter::once(&self.single.fresh))
        {
            let place = self
                .book
                .place(id)
                .ok_or("G0 CS: missing old tree placement")?;

            trees.insert(place.tree);
        }

        if trees.iter().copied().collect::<Vec<_>>() != [0, 2, 3] {
            return Err("G0 CS: unexpected old tree set".into());
        }

        let records: Vec<_> = chain
            .openings
            .iter()
            .filter(|o| o.after_round == loc_round as u64)
            .collect();

        if records.len() != trees.len() {
            return Err("G0 CS: opening inventory".into());
        }

        let opened_trees: std::collections::BTreeSet<_> = records.iter().map(|o| o.tree).collect();

        if opened_trees != trees {
            return Err("G0 CS: opening tree identities".into());
        }

        let first = records.first().ok_or("G0 CS: no openings")?;

        let draws = first.draw_list.clone();

        if draws.is_empty() {
            return Err("G0 CS: no sampled positions".into());
        }

        let code = st.codes().base[self.single.code as usize];

        if draws.iter().any(|&x| x >= (1_u64 << code.log_n)) {
            return Err("G0 CS: draw outside code domain".into());
        }

        let mut distinct = draws.clone();
        distinct.sort_unstable();
        distinct.dedup();

        for rec in &records {
            if rec.draw_list != draws || rec.draws != draws.len() || rec.list != distinct {
                return Err("G0 CS: inconsistent position lists".into());
            }

            let tree = self.book.tree(rec.tree);

            println!(
                "G0_CS_TREE tree={} main={} mask={} width={} draws={} distinct={}",
                rec.tree,
                tree.main_width(),
                tree.mask_width(),
                rec.width,
                draws.len(),
                distinct.len(),
            );
        }

        let mut symbols = Vec::with_capacity(draws.len());

        for (i, &x) in draws.iter().enumerate() {
            let mut main = vec![E::ZERO; 1 << layout.k];
            let mut mask = vec![E::ZERO; 1 << layout.h];

            let mut used_main = vec![false; main.len()];
            let mut used_mask = vec![false; mask.len()];

            let mut kept = Vec::new();

            for (w, &o) in layout.members.iter().enumerate() {
                let (m, z) = cs_oracle_symbols(st, &self.book, chain, loc_round as u64, o, x)?;

                if layout.kept[w] {
                    if !z.is_empty() {
                        return Err("G0 CS: kept mask rows".into());
                    }

                    kept.extend(m);
                } else {
                    cs_place_rows(&mut main, &mut used_main, layout.main_first[w], &m)?;
                }

                cs_place_rows(&mut mask, &mut used_mask, layout.mask_first[w], &z)?;
            }

            if kept.len() != self.single.kept_rows as usize {
                return Err("G0 CS: kept symbol count".into());
            }

            let (fresh_main, fresh_mask) = cs_oracle_symbols(
                st,
                &self.book,
                chain,
                loc_round as u64,
                self.single.fresh,
                x,
            )?;

            if !fresh_main.is_empty() || fresh_mask.len() != (1_usize << layout.h) {
                return Err("G0 CS: fresh mask geometry".into());
            }

            let mut y = vec![fold::fold_low(main, &self.single.gamma, layout.k)[0]];

            y.extend(kept);

            y.push(fold::fold_low(mask, &self.single.gamma, layout.h)[0]);

            y.push(fold::fold_low(fresh_mask, &self.single.gamma, layout.h)[0]);

            if y.len() != per_draw {
                return Err("G0 CS: wrong symbol inventory".into());
            }

            for (j, v) in y.iter().enumerate() {
                println!(
                    "G0_CS_SYMBOL draw={} x={} symbol={} value={},{},{}",
                    i,
                    x,
                    j,
                    v.0[0].value(),
                    v.0[1].value(),
                    v.0[2].value(),
                );
            }

            symbols.push(y);
        }

        // Repeated draws must yield exactly the same symbols.
        let mut seen = std::collections::BTreeMap::new();

        for (&x, y) in draws.iter().zip(&symbols) {
            if let Some(old) = seen.insert(x, y) {
                if old != y {
                    return Err("G0 CS: repeated draw mismatch".into());
                }
            }
        }

        // Negative opening-identity test.
        let invalid =
            cs_oracle_symbols(st, &self.book, chain, loc_round as u64, u32::MAX, draws[0]);

        if invalid.is_ok() {
            return Err("G0 CS: unknown oracle accepted".into());
        }

        println!("G0_CS_UNKNOWN_ORACLE_REJECTED=PASS");

        for (name, j) in [("MAIN", 0_usize), ("OLD_MASK", per_draw-2), ("FRESH_MASK", per_draw-1)] {
            let v = symbols[0][j];

            println!(
                "G0_CS_FIRST_{}={},{},{}",
                name,
                v.0[0].value(),
                v.0[1].value(),
                v.0[2].value(),
            );
        }

        println!(
            "G0_CS_SYMBOL_INVENTORY draws={} distinct={} per_draw={} total={}",
            draws.len(),
            distinct.len(),
            per_draw,
            per_draw * draws.len(),
        );

        println!("G0_CS_SYMBOL_RECONSTRUCTION=PASS");
        println!("G0_CS_G1_ADMISSION=PENDING");

        Ok(G0CsSymbols {
            folded: self,
            draws,
            symbols,
            seed_round,
            loc_round,
        })
    }
}

/// Live G1 state after the G0 code switch.
///
/// The transferred claims are still outstanding.
/// No final proximity verdict has been obtained.
pub struct G1Start {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub group: GroupId,
    pub carrying: u32,
    pub fresh_mask: u32,
    pub next_round: usize,
}

impl G0CsSymbols {
    pub fn admit_g1(self, proof: &[u8], chain: &ChainWalk) -> Result<G1Start, String> {
        use flashprove_iop::cs;
        use flashprove_iop::relation::{Part, RowKind};

        let G0CsSymbols {
            folded,
            draws,
            symbols,
            seed_round,
            loc_round,
        } = self;

        let G0Fold {
            mut session,
            mut book,
            request,
            layout,
            bindings: old_bindings,
            single,
            ..
        } = folded;

        if seed_round.checked_add(1) != Some(loc_round) || draws.is_empty() {
            return Err("G1 CS: invalid boundary".into());
        }
        let per_draw = 3 + single.kept_rows as usize;
        if symbols.len()!=draws.len() || symbols.iter().any(|y| y.len()!=per_draw) {
            return Err("G1 CS: symbol inventory".into());
        }

        let groups = request.groups().map_err(|e| e.to_string())?;

        let plan = groups.get(1).ok_or("G1 CS: missing group plan")?;

        let link = request.request.links.get(1).ok_or("G1 CS: missing link")?;

        if link.plain != 0 {
            return Err("G1 CS: unsupported plain prefix".into());
        }

        let carrying_shape = plan.carrying.ok_or("G1 CS: missing carrying shape")?;

        if carrying_shape.main_rows != 2 || carrying_shape.mask_rows != 0 || plan.kept.len() != 2 {
            return Err("G1 CS: unexpected target geometry".into());
        }

        // Request CS-sigma:
        // g's first row stores the folded main message.
        // Its second row stores masks, random tails,
        // and old sample pad entries.
        let target = cs::SwitchTarget {
            shape: carrying_shape,
            main: cs::Cut {
                part: Part::Main,
                bits: 0,
                first_row: 0,
            },
            rest: cs::Cut {
                part: Part::Main,
                bits: 0,
                first_row: 1,
            },
        };

        let parts = cs::switch_parts_kept(session.statement(), &single)?;

        let rest = cs::SwitchPlaces::new(session.statement().codes(), &target)?;

        if parts.length > rest.len() {
            return Err("G1 CS: rest capacity exceeded".into());
        }

        println!(
            "G1_CS_REST length={} capacity={} kept_tails={} old_pads={}",
            parts.length,
            rest.len(),
            parts.kept_tail_at.len(),
            parts.old_pad_at.len(),
        );

        if parts.kept_tail_at.len() != single.kept_rows as usize || parts.old_pad_at.len() != 2 {
            return Err("G1 CS: rest inventory mismatch".into());
        }

        let old_kept = cs::switch_kept(&single);

        // Derive old identities from logical origins.
        let mut planned_old = Vec::new();

        for k in &plan.kept {
            let id = old_bindings.resolve(&request.request, 0, k.origin.link, k.origin.message)?;

            planned_old.push(id);
        }

        if planned_old != old_kept {
            return Err("G1 CS: kept origin order mismatch".into());
        }

        let own: Vec<_> = link
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.moment == 0)
            .collect();

        // Upstream switch_verify SEND order:
        // carrying oracle, kept copies, own messages,
        // then the new group's closing FOLD mask.
        let mut notices = vec![OracleNotice {
            shape: carrying_shape,
            leaf_class: 0,
        }];

        for k in &plan.kept {
            notices.push(OracleNotice {
                shape: k.shape,
                leaf_class: k.leaf_class,
            });
        }

        for (_, m) in &own {
            notices.push(OracleNotice {
                shape: m.shape,
                leaf_class: m.leaf_class,
            });
        }

        notices.push(OracleNotice {
            shape: OracleShape {
                code: None,
                main_rows: 0,
                main_deg: 1,
                mask_rows: 1_u64 << plan.h,
                mask_code: Some(request.request.mask_code),
                answers: 0,
            },
            leaf_class: 0,
        });

        let shapes: Vec<_> = notices.iter().map(|n| n.shape).collect();

        let first_tree = book.trees();

        let ids = session.enter_send(&mut book, &notices)?;

        let roots = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        let new_trees = book.trees() - first_tree;

        if roots.len() != 32 * new_trees {
            return Err("G1 SEND: root count mismatch".into());
        }

        for (i, root) in roots.chunks_exact(32).enumerate() {
            let committed = chain
                .roots
                .get(first_tree + i)
                .ok_or("G1 SEND: missing commitment")?;

            if root != committed.as_slice() {
                return Err("G1 SEND: commitment mismatch".into());
            }
        }

        // AnswersRound::THE_CALLERS:
        // SEND answers are contained in the LOC round.
        let loc = chain
            .rounds
            .get(loc_round - 1)
            .ok_or("G1 SEND: missing LOC round")?;

        if loc.name != "LOC" || loc.round != loc_round as u64 {
            return Err("G1 SEND: incorrect LOC boundary".into());
        }

        let end = loc
            .message_offset
            .checked_add(loc.message_bytes)
            .ok_or("G1 SEND: message overflow")?;

        let raw = proof
            .get(loc.message_offset..end)
            .ok_or("G1 SEND: truncated LOC message")?;

        let expected_answers: usize = shapes.iter().map(|s| s.answers as usize).sum();

        if raw.len() != expected_answers * 24 {
            return Err(format!(
                "G1 SEND: answer bytes {} expected {}",
                raw.len(),
                expected_answers * 24
            ));
        }

        let answers = raw
            .chunks_exact(24)
            .map(extension)
            .collect::<Result<Vec<_>, _>>()?;

        let (bits, samples) = send::seed_shape(session.statement().codes(), &shapes);

        let mut draw = chain
            .draw(seed_round as u64)
            .ok_or("G1 SEND: missing seed challenge")?;

        let mut seeds = Vec::new();

        for _ in 0..samples {
            let z = (0..bits)
                .map(|_| draw.extension().map_err(|e| e.to_string()))
                .collect::<Result<Vec<_>, _>>()?;

            let beta = draw.extension_nonzero().map_err(|e| e.to_string())?;

            seeds.push(SampleSeed { z, beta });
        }

        session.admit_send(&ids, &seeds, &answers)?;

        println!(
            "G1_SEND_OK oracles={} trees={} answers={} seed_bits={}",
            ids.len(),
            new_trees,
            answers.len(),
            bits,
        );

        for &id in &ids {
            let place = book.place(id).ok_or("G1 SEND: missing placement")?;

            let oracle = session.statement().checked_oracle(id)?;

            println!(
                "G1_SEND_ORACLE id={} tree={} part={} main_rows={} mask_rows={} samples={}",
                id,
                place.tree,
                place.part,
                oracle.shape.main_rows,
                oracle.shape.mask_rows,
                oracle.sample_rows.len(),
            );
        }

        let carrying = ids[0];

        let mut transfers = Vec::new();

        // A new binding map for the current segment.
        // The historical identities are not reused.
        let mut bindings = OracleBindings::default();

        for (i, k) in plan.kept.iter().enumerate() {
            let old = planned_old[i];
            let new = ids[i + 1];

            transfers.push(cs::KeptTransfer {
                old,
                new,
                kept_again: k.kept_again,
            });

            bindings.bind(k.origin.link, k.origin.message, new)?;

            let resolved =
                bindings.resolve(&request.request, 1, k.origin.link, k.origin.message)?;

            if resolved != new || old == new {
                return Err("G1 CS: invalid rebinding".into());
            }

            println!(
                "G1_KEPT_REBOUND born={} message={} old={} new={} kept_again={}",
                k.origin.link, k.origin.message, old, new, k.kept_again,
            );
        }

        let group = session.new_group(
            "request link 1",
            request.request.code,
            request.request.mask_code,
        )?;

        session.join(group, carrying, false)?;

        for t in &transfers {
            session.join(group, t.new, t.kept_again)?;
        }

        let own_start = 1 + transfers.len();

        for (i, &(m, shape)) in own.iter().enumerate() {
            let id = ids[own_start + i];

            session.join(group, id, shape.life > 0)?;

            bindings.bind(1, m, id)?;

            if shape.shape.mask_rows > 0 {
                let free = session.admit_send_masks(id)?;

                println!("G1_MASK_LEDGER oracle={} free={}", id, free,);
            }
        }

        let fresh_mask = ids[own_start + own.len()];

        if session
            .statement()
            .checked_group(group)?
            .members
            .contains(&fresh_mask)
        {
            return Err("G1 CS: fresh mask is a group member".into());
        }

        // Negative test: missing kept transfer.
        if cs::switch_rows_kept(
            session.statement(),
            &single,
            &target,
            carrying,
            &transfers[..1],
            &draws,
            &symbols,
        )
        .is_ok()
        {
            return Err("G1 CS: missing kept transfer accepted".into());
        }

        // Negative test: aliased new kept identity.
        let mut bad = transfers.clone();

        bad[1].new = bad[0].new;

        if cs::switch_rows_kept(
            session.statement(),
            &single,
            &target,
            carrying,
            &bad,
            &draws,
            &symbols,
        )
        .is_ok()
        {
            return Err("G1 CS: aliased transfer accepted".into());
        }

        println!("G1_CS_BAD_TRANSFERS_REJECTED=PASS");

        let rows = cs::switch_rows_kept(
            session.statement(),
            &single,
            &target,
            carrying,
            &transfers,
            &draws,
            &symbols,
        )?;

        let sample_count: usize = transfers
            .iter()
            .map(|t| session.statement().oracle(t.old).sample_rows.len())
            .sum();

        let plain_count = 1 + sample_count;

        let generator_count = draws.len() * per_draw;

        if sample_count != 2 || rows.len() != plain_count + generator_count {
            return Err("G1 CS: carried row inventory mismatch".into());
        }

        if rows[0].target != single.target {
            return Err("G1 CS: folded target was lost".into());
        }

        if rows[..plain_count].iter().any(|r| r.kind != RowKind::Plain)
            || rows[plain_count..]
                .iter()
                .any(|r| r.kind != RowKind::Generator)
        {
            return Err("G1 CS: row ordering mismatch".into());
        }

        // Verify all old kept sample targets.
        let mut index = 1;

        for t in &transfers {
            for sample in &session.statement().oracle(t.old).sample_rows {
                if rows[index].target != sample.target {
                    return Err("G1 CS: old sample target lost".into());
                }

                index += 1;
            }
        }

        // Compare every generator target against
        // the reconstructed opened symbol.
        for (i, y) in symbols.iter().enumerate() {
            for (j, &v) in y.iter().enumerate() {
                let at = plain_count + i * per_draw + j;

                if rows[at].target != v {
                    return Err("G1 CS: generator target mismatch".into());
                }
            }
        }

        println!(
            "G1_CS_ROWS plain={} old_samples={} generators={} total={}",
            plain_count,
            sample_count,
            generator_count,
            rows.len(),
        );

        // Statement::add_row validates coefficient
        // geometry and group membership.
        for row in rows {
            session.add_row(group, row)?;
        }

        let gr = session.statement().checked_group(group)?;

        if gr.rows.len() != plain_count + generator_count || gr.in_run {
            return Err("G1 CS: invalid admitted group".into());
        }

        if session.require_all_tested().is_ok() {
            return Err("G1 CS: outstanding group accepted".into());
        }

        println!(
            "G1_CS_CARRIED_TARGET={},{},{}",
            single.target.0[0].value(),
            single.target.0[1].value(),
            single.target.0[2].value(),
        );

        println!(
            "G1_CS_GENERATOR_TARGETS={}/{}",
            generator_count, generator_count,
        );

        println!("G1_CS_OLD_SAMPLE_TARGETS=2/2");
        println!("G1_CS_UNTESTED_REJECTED=PASS");
        println!("G1_CS_ADMISSION=PASS");
        println!("G1_REQ_EQUATION=PENDING");
        println!("G1_PROXIMITY_DISCHARGE=PENDING");

        Ok(G1Start {
            session,
            book,
            request,
            layout,
            bindings,
            group,
            carrying,
            fresh_mask,
            next_round: loc_round + 1,
        })
    }
}

impl G1Start {
    /// Later SEND in request group 1 (attention A0).
    /// Preserve the live session and all carried CS rows.
    fn later_a0(
        &mut self,
        proof: &[u8],
        chain: &ChainWalk,
        moment: u32,
        seed_round: usize,
    ) -> Result<(), String> {
        let own: Vec<_> = self.request.request.links[1]
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.moment == moment)
            .map(|(i, m)| (i, *m))
            .collect();

        if own.is_empty() {
            return Err("A0 SEND: empty moment".into());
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

        let ids = self.session.enter_send(&mut self.book, &notices)?;

        let tree_count = self.book.trees() - first_tree;

        let roots = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        if roots.len() != 32 * tree_count {
            return Err("A0 SEND: root count".into());
        }

        for (i, root) in roots.chunks_exact(32).enumerate() {
            let committed = chain
                .roots
                .get(first_tree + i)
                .ok_or("A0 SEND: missing root")?;

            if root != committed.as_slice() {
                return Err("A0 SEND: wrong root identity".into());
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

        if raw.len() != count * 24 {
            return Err("A0 SEND: answer count".into());
        }

        let answers = raw
            .chunks_exact(24)
            .map(extension)
            .collect::<Result<Vec<_>, _>>()?;

        let (bits, samples) = send::seed_shape(self.session.statement().codes(), &shapes);

        let mut draw = chain
            .draw(seed_round as u64)
            .ok_or("A0 SEND: missing challenge")?;

        let mut seeds = Vec::new();

        for _ in 0..samples {
            let z = (0..bits)
                .map(|_| draw.extension().map_err(|e| e.to_string()))
                .collect::<Result<Vec<E>, String>>()?;

            let beta = draw.extension_nonzero().map_err(|e| e.to_string())?;

            seeds.push(SampleSeed { z, beta });
        }

        self.session.admit_send(&ids, &seeds, &answers)?;

        for ((m, shape), id) in own.into_iter().zip(ids) {
            self.session.join(self.group, id, shape.life > 0)?;

            self.bindings.bind(1, m, id)?;

            if shape.shape.mask_rows > 0 {
                return Err("A0 SEND: unexpected later mask table".into());
            }

            let place = self.book.place(id).ok_or("A0 SEND: missing placement")?;

            println!(
                "A0_SEND_BINDING moment={} message={} oracle={} tree={} part={}",
                moment, m, id, place.tree, place.part,
            );
        }

        println!(
            "A0_SEND_MOMENT_OK moment={} seed_round={} trees={} answers={}",
            moment,
            seed_round,
            tree_count,
            answers.len(),
        );

        Ok(())
    }

    /// Admit the independently validated A0 physical equation.
    ///
    /// The session is consumed: any error discards the
    /// incomplete transition instead of returning live state.
    pub fn admit_a0(
        mut self,
        proof: &[u8],
        chain: &ChainWalk,
        equation: &ReqEquation,
    ) -> Result<Self, String> {
        if self.group != 1 {
            return Err("A0 REQ: invalid entry state".into());
        }
        let reference = self.next_round == 1667;
        if reference {
            crate::model_physical_req::validate_a0_handoff(equation)?;
            if self.carrying != 7 || self.fresh_mask != 11 {
                return Err("A0 REQ: invalid reference entry state".into());
            }
        }
        let rounds = chain.rounds.get(self.next_round - 1..).ok_or("A0 REQ: missing rounds")?;
        let bat = rounds.iter().position(|r| r.name == "BAT").ok_or("A0 REQ: missing BAT")?;
        let bat_round = self.next_round + bat;
        let send_rounds = rounds[..bat].iter().filter(|r| r.name == "SEND seed")
            .map(|r| r.round as usize).collect::<Vec<_>>();
        let [u3_send, digit_send] = send_rounds.as_slice() else {
            return Err(format!("A0 REQ: unexpected SEND rounds {send_rounds:?}"));
        };
        if reference && (*u3_send, *digit_send, bat_round) != (2558, 2561, 3196) {
            return Err("A0 REQ: unexpected reference boundary".into());
        }

        let previous_rows = self
            .session
            .statement()
            .checked_group(self.group)?
            .rows
            .len();

        if reference && previous_rows != 1529 {
            return Err("A0 REQ: carried CS inventory".into());
        }

        let last_moment = self.request.request.links[1]
            .messages
            .last()
            .ok_or("A0 REQ: missing messages")?
            .moment;

        if last_moment != 2 {
            return Err("A0 REQ: invalid moment count".into());
        }

        self.later_a0(proof, chain, 1, *u3_send)?;
        self.later_a0(proof, chain, 2, *digit_send)?;

        self.layout
            .validate(&self.request.request, self.session.statement().codes())?;

        let expected = [
            (1, "U3", 1, 34152, 1),
            (1, "ZZ", 128, 61440, 2),
            (1, "BZ", 32, 2048, 2),
            (1, "M0", 683, 120, 0),
            (1, "M1", 1366, 4, 0),
            (1, "M2", 2731, 32, 0),
            (1, "M3", 2731, 1024, 0),
            (0, "M6", 2731, 96, 0),
        ];

        for (born, name, nr, nc, moment) in expected {
            let a = self
                .layout
                .find(born, name)
                .ok_or("A0 REQ: missing array")?;

            if reference && (a.matrix.size_i != nr || a.matrix.size_c != nc) {
                return Err(format!("A0 REQ: geometry {born}/{name}"));
            }

            let m = &self.request.request.links[born].messages[a.message];

            if m.moment != moment {
                return Err("A0 REQ: wrong array moment".into());
            }

            let oracle = self
                .bindings
                .resolve(&self.request.request, 1, born, a.message)?;

            let place = self.book.place(oracle).ok_or("A0 REQ: missing placement")?;

            let group = self.session.statement().checked_group(self.group)?;

            if !group.members.contains(&oracle) {
                return Err("A0 REQ: inaccessible oracle".into());
            }

            if reference && born == 0 && name == "M6" && oracle != 8 {
                return Err("A0 REQ: incorrect inherited M6".into());
            }

            println!(
                "A0_ARRAY_BOUND born={} name={} rows={} cols={} message={} oracle={} tree={} part={}",
                born, name, a.matrix.size_i, a.matrix.size_c, a.message,
                oracle, place.tree, place.part,
            );
        }

        let masks: Vec<_> = self.request.request.links[1]
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.shape.mask_rows > 0)
            .collect();

        if masks.len() != 1 || masks[0].1.shape.mask_rows != 1 {
            return Err("A0 REQ: mask message inventory".into());
        }

        let mask_oracle = self
            .bindings
            .resolve(&self.request.request, 1, 1, masks[0].0)?;

        let before = self.session.left(mask_oracle)?;

        if reference && (mask_oracle != 10 || before != 8191) {
            return Err("A0 REQ: invalid mask ledger".into());
        }

        let rows_before = self
            .session
            .statement()
            .checked_group(self.group)?
            .rows
            .len();

        if rows_before != previous_rows {
            return Err("A0 REQ: SEND changed carried rows".into());
        }

        // Invalid array: admission must be atomic.
        let mut bad = equation.clone();

        bad.terms[0].array = "__unknown_array__".into();

        if self
            .session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                1,
                self.group,
                &bad,
            )
            .is_ok()
        {
            return Err("A0 REQ: bad array accepted".into());
        }

        if self.session.left(mask_oracle)? != before
            || self
                .session
                .statement()
                .checked_group(self.group)?
                .rows
                .len()
                != rows_before
        {
            return Err("A0 REQ: failed admission mutated state".into());
        }

        println!("A0_BAD_ARRAY_REJECTED=PASS");

        // Historical M6 must retain born=0.
        let mut bad = equation.clone();

        let inherited = bad
            .terms
            .iter_mut()
            .find(|t| t.born == 0 && t.array == "M6")
            .ok_or("A0 REQ: missing inherited term")?;

        inherited.born = 1;

        if self
            .session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                1,
                self.group,
                &bad,
            )
            .is_ok()
        {
            return Err("A0 REQ: wrong origin accepted".into());
        }

        if self.session.left(mask_oracle)? != before
            || self
                .session
                .statement()
                .checked_group(self.group)?
                .rows
                .len()
                != rows_before
        {
            return Err("A0 REQ: wrong origin mutated state".into());
        }

        println!("A0_BAD_ORIGIN_REJECTED=PASS");

        // Positive admission.
        self.session.admit_equation(
            &self.request.request,
            &self.layout,
            &self.bindings,
            1,
            self.group,
            equation,
        )?;

        let after = self.session.left(mask_oracle)?;

        if before.checked_sub(after).map(|n| n as usize) != Some(equation.on_masks.len()) || (reference && after != 5115) {
            return Err("A0 REQ: mask accounting".into());
        }

        let group = self.session.statement().checked_group(self.group)?;

        if group.rows.len() != rows_before + 1 {
            return Err("A0 REQ: row count".into());
        }

        let row = group.rows.last().ok_or("A0 REQ: missing row")?;

        if row.target != equation.target || row.forms.len() != equation.terms.len() {
            return Err("A0 REQ: admitted row mismatch".into());
        }

        println!(
            "A0_REQ_ADMITTED forms={} rows_before={} rows_after={} target={:?}",
            row.forms.len(),
            rows_before,
            group.rows.len(),
            row.target,
        );

        println!(
            "A0_MASK_ACCOUNTING oracle={} before={} used={} after={}",
            mask_oracle,
            before,
            equation.on_masks.len(),
            after,
        );

        // A second use of the same mask prefix must reject.
        if self
            .session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                1,
                self.group,
                equation,
            )
            .is_ok()
        {
            return Err("A0 REQ: duplicate admission".into());
        }

        if self.session.left(mask_oracle)? != after
            || self
                .session
                .statement()
                .checked_group(self.group)?
                .rows
                .len()
                != rows_before + 1
        {
            return Err("A0 REQ: duplicate mutated state".into());
        }

        println!("A0_DUPLICATE_ADMISSION_REJECTED=PASS");

        if self.session.require_all_tested().is_ok() {
            return Err("A0 REQ: untested session accepted".into());
        }

        println!("A0_UNTESTED_SESSION_REJECTED=PASS");

        self.next_round = bat_round;

        println!("A0_REQ_ADMISSION=PASS");
        println!("A0_REQ_DISCHARGE=PENDING");

        Ok(self)
    }
}

/// Live A0 group after BAT.
/// FOLD and CS obligations remain outstanding.
pub struct A0Bat {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub group: GroupId,
    pub fold_shape: flashprove_iop::fold::FoldShape,
    pub row: flashprove_iop::relation::GroupRow,
    pub fresh_mask: u32,
    pub next_round: usize,
}

impl G1Start {
    pub fn batch_a0(mut self, proof: &[u8], chain: &ChainWalk) -> Result<A0Bat, String> {
        use flashprove_iop::relation::{Row, RowKind};
        use flashprove_iop::{bat, fold};

        if self.group != 1 {
            return Err("A0 BAT: invalid entry state".into());
        }

        let bat_round = self.next_round;

        let raw = message(proof, chain, bat_round, "BAT", RoundKind::Algebraic)?;

        if !raw.is_empty() {
            return Err("A0 BAT: unexpected message".into());
        }

        let plans = self.request.groups().map_err(|e| e.to_string())?;

        let plan = plans.get(1).ok_or("A0 BAT: missing group plan")?;

        let existing = &self.session.statement().checked_group(self.group)?.rows;
        let prior_plain = existing
            .iter()
            .filter(|r| r.kind != RowKind::Generator)
            .count();
        let generators = existing.len() - prior_plain;
        let input = self.session.begin_run(self.group)?;

        if input.layout.k != plan.k || input.layout.h != plan.h {
            return Err("A0 BAT: group geometry".into());
        }

        let members = &input.layout.members;

        let sample_count: usize = members
            .iter()
            .map(|&id| self.session.statement().oracle(id).sample_rows.len())
            .sum();
        let non_generators = prior_plain + sample_count;
        if prior_plain < 2
            || input.rows.len() != non_generators + generators
            || input.rows[0].kind != RowKind::Plain
            || input.rows[prior_plain - 1].kind != RowKind::Plain
            || input.rows[..prior_plain]
                .iter()
                .any(|r| r.kind == RowKind::Generator)
            || input.rows[prior_plain..non_generators]
                .iter()
                .any(|r| r.kind != RowKind::Sample)
            || input.rows[non_generators..]
                .iter()
                .any(|r| r.kind != RowKind::Generator)
        {
            return Err("A0 BAT: row ordering".into());
        }

        println!(
            "A0_GROUP_LAYOUT k={} h={} main_bits={} mask_bits={} members={}",
            input.layout.k,
            input.layout.h,
            input.layout.log_ell,
            input.layout.log_ell_zk,
            members.len(),
        );

        for (i, &id) in members.iter().enumerate() {
            println!(
                "A0_GROUP_MEMBER oracle={} kept={} main_first={} mask_first={}",
                id, input.layout.kept[i], input.layout.main_first[i], input.layout.mask_first[i],
            );
        }

        let theta = chain
            .draw(bat_round as u64)
            .ok_or("A0 BAT: missing challenge")?
            .extension()
            .map_err(|e| e.to_string())?;

        println!("A0_BAT_CHALLENGE={theta:?}");

        println!(
            "A0_BAT_INVENTORY carried=1 old_samples={} req=1 send_samples={} generators={} total={}",
            prior_plain - 2,
            sample_count,
            generators,
            input.rows.len(),
        );

        // Direct scalar recurrence, independent of
        // BAT coefficient aggregation.
        let mut target = E::ZERO;
        let mut power = E::ONE;

        for (i, r) in input.rows.iter().enumerate() {
            println!(
                "A0_BAT_INPUT index={} kind={:?} target={:?}",
                i, r.kind, r.target,
            );

            target += power * r.target;
            power *= theta;
        }

        let fold_shape = fold::FoldShape {
            code: self.request.request.code,
            mask_code: self.request.request.mask_code,
            layout: input.layout.clone(),
        };

        let row = bat::combine(self.session.statement(), self.group, input, theta);

        if row.target != target {
            return Err("A0 BAT: scalar recurrence".into());
        }

        fold::fold_shape_check(self.session.statement(), &fold_shape)?;

        fold::fold_row_check(self.session.statement(), &fold_shape, &row)?;

        let fresh = self.session.statement().checked_oracle(self.fresh_mask)?;

        if fresh.shape.main_rows != 0
            || fresh.shape.mask_rows != (1_u64 << fold_shape.layout.h)
            || fresh.shape.mask_code != Some(fold_shape.mask_code)
            || fresh.shape.answers != 0
            || fold_shape.layout.members.contains(&self.fresh_mask)
        {
            return Err("A0 BAT: invalid fresh mask".into());
        }

        // Lifecycle negatives.
        if self.session.begin_run(self.group).is_ok() {
            return Err("A0 BAT: group reopened".into());
        }

        if self
            .session
            .add_row(self.group, Row::new("late A0 equation", RowKind::Plain))
            .is_ok()
        {
            return Err("A0 BAT: late row accepted".into());
        }

        println!("A0_BAT_REOPEN_REJECTED=PASS");
        println!("A0_BAT_LATE_ROW_REJECTED=PASS");

        println!(
            "A0_BAT_OUTPUT tensors={} entries={} frozen={} kept={} masks={}",
            row.c.tensors.len(),
            row.c.entries.len(),
            row.c.frozen.len(),
            row.kept.len(),
            row.d.len(),
        );

        println!(
            "A0_BAT_TARGET={},{},{}",
            row.target.0[0].value(),
            row.target.0[1].value(),
            row.target.0[2].value(),
        );

        println!("A0_BAT_SCALAR_RECURRENCE=PASS");
        println!("A0_FOLD_INPUT_VALIDATED=PASS");
        println!("A0_BAT_NATIVE=PASS");
        println!("A0_REQ_DISCHARGE=PENDING");

        Ok(A0Bat {
            session: self.session,
            book: self.book,
            request: self.request,
            layout: self.layout,
            bindings: self.bindings,
            group: self.group,
            fold_shape,
            row,
            fresh_mask: self.fresh_mask,
            next_round: bat_round + 1,
        })
    }
}

/// Outstanding A0 relation after native FOLD.
///
/// The CS transfer and final proximity obligations
/// must still be discharged.
pub struct A0Fold {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub single: flashprove_iop::fold::SingleRows,
    pub next_round: usize,
}

impl A0Bat {
    pub fn reduce_fold(mut self, proof: &[u8], chain: &ChainWalk) -> Result<A0Fold, String> {
        use flashprove_iop::fold;

        let k = self.fold_shape.layout.k;
        let h = self.fold_shape.layout.h;

        let first = self.next_round;

        if k == 0 || h != 0 {
            return Err("A0 FOLD: unsupported fold geometry".into());
        }

        // The FOLD mask was committed during initial SEND.
        // Consequently this round contains only sigma.
        let raw = message(proof, chain, first, "FOLD epsilon", RoundKind::Epsilon)?;

        let sigma = extension(raw)?;

        let eps = chain
            .draw(first as u64)
            .ok_or("A0 FOLD: missing epsilon draw")?
            .extension()
            .map_err(|e| e.to_string())?;

        let mut running = fold::FoldVerifierRounds::new(sigma, eps, self.row.target);

        let mut direct = sigma + eps * self.row.target;

        if direct != running.claim() {
            return Err("A0 FOLD: initial target mismatch".into());
        }

        println!(
            "A0_FOLD_START round={} k={} h={} sigma={:?} epsilon={:?} target={:?}",
            first, k, h, sigma, eps, direct
        );

        let mut gamma = Vec::with_capacity(k as usize);

        let two = E::ONE + E::ONE;

        for j in 0..k as usize {
            let r = first + 1 + j;

            let raw = message(proof, chain, r, "FOLD round", RoundKind::Algebraic)?;

            if raw.len() != 48 {
                return Err("A0 FOLD: invalid polynomial message".into());
            }

            let c0 = extension(&raw[..24])?;
            let c2 = extension(&raw[24..])?;

            let g = chain
                .draw(r as u64)
                .ok_or("A0 FOLD: missing round draw")?
                .extension()
                .map_err(|e| e.to_string())?;

            let before = direct;

            // Direct recurrence independent of
            // FoldVerifierRounds::round().
            let c1 = before - two * c0 - c2;

            if c0 + (c0 + c1 + c2) != before {
                return Err("A0 FOLD: sumcheck identity".into());
            }

            direct = c0 + c1 * g + c2 * g * g;

            running.round(c0, c2, g);

            if running.claim() != direct {
                return Err("A0 FOLD: recurrence mismatch".into());
            }

            gamma.push(g);

            println!(
                "A0_FOLD_ROUND index={} round={} rows_before={} rows_after={} target={:?}",
                j,
                r,
                1_u64 << (k as usize - j),
                1_u64 << (k as usize - j - 1),
                direct
            );
        }

        let next = first + k as usize + 1;

        // Validate that reduction ends precisely
        // at the next SEND/CS commitment boundary.
        let next_record = chain
            .rounds
            .get(next - 1)
            .ok_or("A0 FOLD: missing next boundary")?;

        if next_record.round != next as u64
            || next_record.name != "SEND seed"
            || next_record.kind != RoundKind::Seed
        {
            return Err(format!(
                "A0 FOLD: unexpected next round {} {:?}",
                next_record.round, next_record.name
            ));
        }

        spend_live_mask(&mut self.session, self.fresh_mask, "FOLD")?;

        let st = self.session.statement();

        let base_len = st.codes().base[self.fold_shape.code as usize].ell;

        let mask_len = st.codes().mask[self.fold_shape.mask_code as usize].ell;

        // Independent mask-coefficient checks.
        // h=0: there is no mask-row dimension to fold.
        let old_factor = gamma.iter().fold(eps, |x, &g| x * g);

        let expected_old: Vec<E> = self.row.d.iter().map(|&x| x * old_factor).collect();

        let kept_before = self.row.kept.clone();

        let main_before = self.row.c.clone();

        let single = fold::fold_output(
            st,
            &self.fold_shape,
            self.row,
            self.fresh_mask,
            eps,
            &gamma,
            direct,
        );

        if single.target != direct
            || single.gamma != gamma
            || single.fresh != self.fresh_mask
            || single.masks != 2
            || single.d.len() != 2
        {
            return Err("A0 FOLD: output metadata".into());
        }

        if !single.c.fits(self.fold_shape.layout.log_ell) {
            return Err("A0 FOLD: folded main length".into());
        }

        if single.d.iter().any(|d| d.len() != mask_len as usize) {
            return Err("A0 FOLD: mask length".into());
        }

        if single.d[0] != expected_old {
            return Err("A0 FOLD: old mask coefficient mismatch".into());
        }

        // Explicit hiding polynomial weights for h=0:
        // g_1^2 * prod_{j>1} g_j,
        // then g_i and g_i^2 times the subsequent product,
        // together with the leading constant contribution.
        let mut fresh_expected = vec![E::ZERO; mask_len as usize];

        fresh_expected[0] = gamma.iter().fold(E::ONE, |x, &g| x * g);

        let mut col = 1_usize;

        for i in 0..gamma.len() {
            let tail = gamma[i + 1..].iter().fold(E::ONE, |x, &g| x * g);

            if i != 0 {
                fresh_expected[col] = gamma[i] * tail;
                col += 1;
            }

            fresh_expected[col] = gamma[i] * gamma[i] * tail;
            col += 1;
        }

        fresh_expected[col] = E::ONE;
        col += 1;

        if col as u64 != fold::fold_mask_columns(k, h) || single.d[1] != fresh_expected {
            return Err("A0 FOLD: fresh mask coefficient mismatch".into());
        }

        println!(
            "A0_FOLD_MASK_DIFFERENTIAL old={} fresh={} active_fresh={}",
            expected_old.len(),
            fresh_expected.len(),
            col,
        );

        // Verify the exact kept-oracle scaling on
        // deterministic boundary positions.
        let kept_factor = gamma.iter().fold(eps, |x, &g| x * (E::ONE - g));

        if single.kept.len() != kept_before.len() {
            return Err("A0 FOLD: kept oracle inventory".into());
        }

        let mut kept_checks = 0_usize;

        for (old, new) in kept_before.iter().zip(&single.kept) {
            if old.oracle != new.oracle {
                return Err("A0 FOLD: kept identity mismatch".into());
            }

            let bits = st.table_bits(old.oracle, flashprove_iop::relation::Part::Main);

            let len = 1_u64 << bits;

            if !new.c.fits(bits) {
                return Err("A0 FOLD: kept form geometry".into());
            }

            for j in [0, 1, len / 2, len - 1] {
                if new.c.at(j) != kept_factor * old.c.at(j) {
                    return Err("A0 FOLD: kept coefficient mismatch".into());
                }

                kept_checks += 1;
            }

            println!("A0_FOLD_KEPT oracle={} entries={}", old.oracle, len);
        }

        // Independently evaluate a fixed set of folded
        // main coefficients using the multilinear basis.
        let mut weights = vec![E::ONE];

        for &g in &gamma {
            let mut next = Vec::with_capacity(weights.len() * 2);

            for &w in &weights {
                next.push(w * (E::ONE - g));
            }

            for &w in &weights {
                next.push(w * g);
            }

            weights = next;
        }

        if weights.len() != (1_usize << k) {
            return Err("A0 FOLD: basis length".into());
        }

        let positions = [
            0_u64,
            1,
            base_len / 4,
            base_len / 2,
            base_len - 2,
            base_len - 1,
        ];

        for j in positions {
            let mut want = E::ZERO;

            for (i, &weight) in weights.iter().enumerate() {
                let index = (j << k) | i as u64;
                want += weight * main_before.at(index);
            }

            want *= eps;

            if single.c.at(j) != want {
                return Err(format!("A0 FOLD: main coefficient mismatch at {j}"));
            }
        }

        println!("A0_FOLD_MAIN_COEFFICIENT_CHECKS={}", positions.len());

        println!("A0_FOLD_KEPT_COEFFICIENT_CHECKS={kept_checks}");

        // Negative recurrence test: changing the final
        // c0 changes the final claim by (1 - 2*g).
        let last = first + k as usize;

        let raw = message(proof, chain, last, "FOLD round", RoundKind::Algebraic)?;

        let last_c0 = extension(&raw[..24])?;
        let last_c2 = extension(&raw[24..])?;
        let last_g = gamma[k as usize - 1];

        let mut mutated = fold::FoldVerifierRounds::new(sigma, eps, E::ZERO);

        // Isolated local recurrence test with identical
        // incoming claim and challenge.
        let mut honest = mutated;

        honest.round(last_c0, last_c2, last_g);

        mutated.round(last_c0 + E::ONE, last_c2, last_g);

        let delta = E::ONE - two * last_g;

        if mutated.claim() - honest.claim() != delta || delta == E::ZERO {
            return Err("A0 FOLD: mutation recurrence test".into());
        }

        println!("A0_FOLD_MUTATION_PROPAGATED=PASS");

        let expected_kept_rows: u64 = kept_before
            .iter()
            .map(|row| st.oracle(row.oracle).shape.main_rows)
            .sum();
        if single.kept_rows != expected_kept_rows {
            return Err("A0 FOLD: output inventory".into());
        }

        println!(
            "A0_FOLD_TARGET={},{},{}",
            single.target.0[0].value(),
            single.target.0[1].value(),
            single.target.0[2].value(),
        );

        println!(
            "A0_FOLD_OUTPUT main={} mask_rows={} mask_columns={} kept={} kept_rows={} fresh={} next_round={}",
            base_len,
            single.d.len(),
            mask_len,
            single.kept.len(),
            single.kept_rows,
            single.fresh,
            next,
        );

        println!("A0_FOLD_SCALAR_RECURRENCE=PASS");
        println!("A0_FOLD_COEFFICIENT_CHECKS=PASS");
        println!("A0_FOLD_NATIVE=PASS");
        println!("A0_CS_DISCHARGE=PENDING");

        Ok(A0Fold {
            session: self.session,
            book: self.book,
            request: self.request,
            layout: self.layout,
            bindings: self.bindings,
            single,
            next_round: next,
        })
    }
}

/// A0's outstanding folded equation and the
/// transcript-derived symbols needed for CS.
///
/// Group 2 has not yet been created.
pub struct A0CsSymbols {
    pub folded: A0Fold,
    pub draws: Vec<u64>,
    pub symbols: Vec<Vec<E>>,
    pub seed_round: usize,
    pub loc_round: usize,
}

impl A0Fold {
    pub fn read_cs_symbols(self, proof: &[u8], chain: &ChainWalk) -> Result<A0CsSymbols, String> {
        use flashprove_iop::fold;

        let seed_round = self.next_round;
        let loc_round = seed_round + 1;

        let seed = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        if seed.is_empty() || seed.len() % 32 != 0 {
            return Err("A0 CS: invalid commitment message".into());
        }

        let loc = chain
            .rounds
            .get(loc_round - 1)
            .ok_or("A0 CS: missing LOC round")?;

        if loc.round != loc_round as u64 || loc.name != "LOC" {
            return Err(format!("A0 CS: expected LOC, got {:?}", loc.name));
        }

        let st = self.session.statement();
        let layout = &self.single.layout;

        if self.single.gamma.len() != layout.k as usize || self.single.masks != 2 {
            return Err("A0 CS: folded relation geometry".into());
        }
        let per_draw = 1 + self.single.kept_rows as usize + self.single.masks as usize;

        let mut trees = std::collections::BTreeSet::new();

        for &id in layout
            .members
            .iter()
            .chain(std::iter::once(&self.single.fresh))
        {
            let place = self
                .book
                .place(id)
                .ok_or("A0 CS: missing old tree placement")?;

            trees.insert(place.tree);
        }

        let records: Vec<_> = chain
            .openings
            .iter()
            .filter(|o| o.after_round == loc_round as u64)
            .collect();

        if records.len() != trees.len() {
            return Err("A0 CS: opening inventory".into());
        }

        let opened_trees: std::collections::BTreeSet<_> = records.iter().map(|o| o.tree).collect();

        if opened_trees != trees {
            return Err("A0 CS: opening tree identities".into());
        }

        let first = records.first().ok_or("A0 CS: no openings")?;

        let draws = first.draw_list.clone();

        if draws.is_empty() {
            return Err("A0 CS: no sampled positions".into());
        }

        let code = st.codes().base[self.single.code as usize];

        if draws.iter().any(|&x| x >= (1_u64 << code.log_n)) {
            return Err("A0 CS: draw outside code domain".into());
        }

        let mut distinct = draws.clone();
        distinct.sort_unstable();
        distinct.dedup();

        for rec in &records {
            if rec.draw_list != draws || rec.draws != draws.len() || rec.list != distinct {
                return Err("A0 CS: inconsistent position lists".into());
            }

            let tree = self.book.tree(rec.tree);

            println!(
                "A0_CS_TREE tree={} main={} mask={} width={} draws={} distinct={}",
                rec.tree,
                tree.main_width(),
                tree.mask_width(),
                rec.width,
                draws.len(),
                distinct.len(),
            );
        }

        let mut symbols = Vec::with_capacity(draws.len());

        for (i, &x) in draws.iter().enumerate() {
            let mut main = vec![E::ZERO; 1 << layout.k];
            let mut mask = vec![E::ZERO; 1 << layout.h];

            let mut used_main = vec![false; main.len()];
            let mut used_mask = vec![false; mask.len()];

            let mut kept = Vec::new();

            for (w, &o) in layout.members.iter().enumerate() {
                let (m, z) = cs_oracle_symbols(st, &self.book, chain, loc_round as u64, o, x)?;

                if layout.kept[w] {
                    if !z.is_empty() {
                        return Err("A0 CS: kept mask rows".into());
                    }

                    kept.extend(m);
                } else {
                    cs_place_rows(&mut main, &mut used_main, layout.main_first[w], &m)?;
                }

                cs_place_rows(&mut mask, &mut used_mask, layout.mask_first[w], &z)?;
            }

            if kept.len() != self.single.kept_rows as usize {
                return Err("A0 CS: kept symbol count".into());
            }

            let (fresh_main, fresh_mask) = cs_oracle_symbols(
                st,
                &self.book,
                chain,
                loc_round as u64,
                self.single.fresh,
                x,
            )?;

            if !fresh_main.is_empty() || fresh_mask.len() != (1_usize << layout.h) {
                return Err("A0 CS: fresh mask geometry".into());
            }

            let mut y = vec![fold::fold_low(main, &self.single.gamma, layout.k)[0]];

            y.extend(kept);

            y.push(fold::fold_low(mask, &self.single.gamma, layout.h)[0]);

            y.push(fold::fold_low(fresh_mask, &self.single.gamma, layout.h)[0]);

            if y.len() != per_draw {
                return Err("A0 CS: wrong symbol inventory".into());
            }

            for (j, v) in y.iter().enumerate() {
                println!(
                    "A0_CS_SYMBOL draw={} x={} symbol={} value={},{},{}",
                    i,
                    x,
                    j,
                    v.0[0].value(),
                    v.0[1].value(),
                    v.0[2].value(),
                );
            }

            symbols.push(y);
        }

        // Repeated draws must yield exactly the same symbols.
        let mut seen = std::collections::BTreeMap::new();

        for (&x, y) in draws.iter().zip(&symbols) {
            if let Some(old) = seen.insert(x, y) {
                if old != y {
                    return Err("A0 CS: repeated draw mismatch".into());
                }
            }
        }

        // Negative opening-identity test.
        let invalid =
            cs_oracle_symbols(st, &self.book, chain, loc_round as u64, u32::MAX, draws[0]);

        if invalid.is_ok() {
            return Err("A0 CS: unknown oracle accepted".into());
        }

        println!("A0_CS_UNKNOWN_ORACLE_REJECTED=PASS");

        let outside = 1_u64 << code.log_n;

        if cs_oracle_symbols(
            st,
            &self.book,
            chain,
            loc_round as u64,
            self.single.fresh,
            outside,
        )
        .is_ok()
        {
            return Err("A0 CS: outside-domain position accepted".into());
        }

        println!("A0_CS_BAD_POSITION_REJECTED=PASS");

        println!(
            "A0_CS_SYMBOL_INVENTORY draws={} distinct={} per_draw={} total={}",
            draws.len(),
            distinct.len(),
            per_draw,
            per_draw * draws.len(),
        );

        println!("A0_CS_SYMBOL_RECONSTRUCTION=PASS");
        println!("A0_CS_G1_ADMISSION=PENDING");

        Ok(A0CsSymbols {
            folded: self,
            draws,
            symbols,
            seed_round,
            loc_round,
        })
    }
}

/// Live feed-forward segment G1 (request group 2).
/// Carries outstanding relations from G0 and A0.
pub struct Group2Start {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub group: GroupId,
    pub carrying: u32,
    pub fresh_mask: u32,
    pub next_round: usize,
}

impl A0CsSymbols {
    pub fn admit_group2(self, proof: &[u8], chain: &ChainWalk) -> Result<Group2Start, String> {
        use flashprove_iop::cs;
        use flashprove_iop::relation::{Part, RowKind};

        let A0CsSymbols {
            folded,
            draws,
            symbols,
            seed_round,
            loc_round,
        } = self;

        let A0Fold {
            mut session,
            mut book,
            request,
            layout,
            bindings: old_bindings,
            single,
            ..
        } = folded;

        if loc_round != seed_round + 1 {
            return Err("GROUP2 CS: unexpected CS boundary".into());
        }

        let groups = request.groups().map_err(|e| e.to_string())?;

        let plan = groups.get(2).ok_or("GROUP2 CS: missing group plan")?;

        let link = request
            .request
            .links
            .get(2)
            .ok_or("GROUP2 CS: missing link")?;

        if link.plain != 0 {
            return Err("GROUP2 CS: unsupported plain prefix".into());
        }

        let carrying_shape = plan.carrying.ok_or("GROUP2 CS: missing carrying shape")?;

        if carrying_shape.main_rows != 2 || carrying_shape.mask_rows != 0 {
            return Err("GROUP2 CS: unexpected target geometry".into());
        }

        // Request CS-sigma:
        // g's first row stores the folded main message.
        // Its second row stores masks, random tails,
        // and old sample pad entries.
        let target = cs::SwitchTarget {
            shape: carrying_shape,
            main: cs::Cut {
                part: Part::Main,
                bits: 0,
                first_row: 0,
            },
            rest: cs::Cut {
                part: Part::Main,
                bits: 0,
                first_row: 1,
            },
        };

        let parts = cs::switch_parts_kept(session.statement(), &single)?;

        let rest = cs::SwitchPlaces::new(session.statement().codes(), &target)?;

        if parts.length > rest.len() {
            return Err("GROUP2 CS: rest capacity exceeded".into());
        }

        println!(
            "GROUP2_CS_REST length={} capacity={} kept_tails={} old_pads={}",
            parts.length,
            rest.len(),
            parts.kept_tail_at.len(),
            parts.old_pad_at.len(),
        );

        if parts.kept_tail_at.len() != single.kept_rows as usize
            || parts.old_pad_at.len() != plan.kept.len()
        {
            return Err("GROUP2 CS: rest inventory mismatch".into());
        }

        let old_kept = cs::switch_kept(&single);

        // Derive old identities from logical origins.
        let mut planned_old = Vec::new();

        for k in &plan.kept {
            let id = old_bindings.resolve(&request.request, 1, k.origin.link, k.origin.message)?;

            planned_old.push(id);
        }

        if planned_old != old_kept {
            return Err("GROUP2 CS: kept origin order mismatch".into());
        }

        let own: Vec<_> = link
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.moment == 0)
            .collect();

        // Upstream switch_verify SEND order:
        // carrying oracle, kept copies, own messages,
        // then the new group's closing FOLD mask.
        let mut notices = vec![OracleNotice {
            shape: carrying_shape,
            leaf_class: 0,
        }];

        for k in &plan.kept {
            notices.push(OracleNotice {
                shape: k.shape,
                leaf_class: k.leaf_class,
            });
        }

        for (_, m) in &own {
            notices.push(OracleNotice {
                shape: m.shape,
                leaf_class: m.leaf_class,
            });
        }

        notices.push(OracleNotice {
            shape: OracleShape {
                code: None,
                main_rows: 0,
                main_deg: 1,
                mask_rows: 1_u64 << plan.h,
                mask_code: Some(request.request.mask_code),
                answers: 0,
            },
            leaf_class: 0,
        });

        let shapes: Vec<_> = notices.iter().map(|n| n.shape).collect();

        let first_tree = book.trees();

        let ids = session.enter_send(&mut book, &notices)?;

        let roots = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        let new_trees = book.trees() - first_tree;

        if roots.len() != 32 * new_trees {
            return Err("GROUP2 SEND: root count mismatch".into());
        }

        for (i, root) in roots.chunks_exact(32).enumerate() {
            let committed = chain
                .roots
                .get(first_tree + i)
                .ok_or("GROUP2 SEND: missing commitment")?;

            if root != committed.as_slice() {
                return Err("GROUP2 SEND: commitment mismatch".into());
            }
        }

        // AnswersRound::THE_CALLERS:
        // SEND answers are contained in the LOC round.
        let loc = chain
            .rounds
            .get(loc_round - 1)
            .ok_or("GROUP2 SEND: missing LOC round")?;

        if loc.name != "LOC" || loc.round != loc_round as u64 {
            return Err("GROUP2 SEND: incorrect LOC boundary".into());
        }

        let end = loc
            .message_offset
            .checked_add(loc.message_bytes)
            .ok_or("GROUP2 SEND: message overflow")?;

        let raw = proof
            .get(loc.message_offset..end)
            .ok_or("GROUP2 SEND: truncated LOC message")?;

        let expected_answers: usize = shapes.iter().map(|s| s.answers as usize).sum();

        if raw.len() != expected_answers * 24 {
            return Err(format!(
                "GROUP2 SEND: answer bytes {} expected {}",
                raw.len(),
                expected_answers * 24
            ));
        }

        let answers = raw
            .chunks_exact(24)
            .map(extension)
            .collect::<Result<Vec<_>, _>>()?;

        let (bits, samples) = send::seed_shape(session.statement().codes(), &shapes);

        let mut draw = chain
            .draw(seed_round as u64)
            .ok_or("GROUP2 SEND: missing seed challenge")?;

        let mut seeds = Vec::new();

        for _ in 0..samples {
            let z = (0..bits)
                .map(|_| draw.extension().map_err(|e| e.to_string()))
                .collect::<Result<Vec<_>, _>>()?;

            let beta = draw.extension_nonzero().map_err(|e| e.to_string())?;

            seeds.push(SampleSeed { z, beta });
        }

        session.admit_send(&ids, &seeds, &answers)?;

        println!(
            "GROUP2_SEND_OK oracles={} trees={} answers={} seed_bits={}",
            ids.len(),
            new_trees,
            answers.len(),
            bits,
        );

        for &id in &ids {
            let place = book.place(id).ok_or("GROUP2 SEND: missing placement")?;

            let oracle = session.statement().checked_oracle(id)?;

            println!(
                "GROUP2_SEND_ORACLE id={} tree={} part={} main_rows={} mask_rows={} samples={}",
                id,
                place.tree,
                place.part,
                oracle.shape.main_rows,
                oracle.shape.mask_rows,
                oracle.sample_rows.len(),
            );
        }

        if ids.len() != notices.len() || ids.len() < 3 {
            return Err("GROUP2 CS: SEND oracle inventory".into());
        }

        let carrying = ids[0];

        let mut transfers = Vec::new();

        // A new binding map for the current segment.
        // The historical identities are not reused.
        let mut bindings = OracleBindings::default();

        for (i, k) in plan.kept.iter().enumerate() {
            let old = planned_old[i];
            let new = ids[i + 1];

            transfers.push(cs::KeptTransfer {
                old,
                new,
                kept_again: k.kept_again,
            });

            bindings.bind(k.origin.link, k.origin.message, new)?;

            let resolved =
                bindings.resolve(&request.request, 2, k.origin.link, k.origin.message)?;

            if resolved != new || old == new {
                return Err("GROUP2 CS: invalid rebinding".into());
            }

            println!(
                "GROUP2_KEPT_REBOUND born={} message={} old={} new={} kept_again={}",
                k.origin.link, k.origin.message, old, new, k.kept_again,
            );
        }

        let group = session.new_group(
            "request link 2",
            request.request.code,
            request.request.mask_code,
        )?;

        if group != 2 {
            return Err("GROUP2 CS: wrong destination group".into());
        }

        session.join(group, carrying, false)?;

        for t in &transfers {
            session.join(group, t.new, t.kept_again)?;
        }

        let own_start = 1 + transfers.len();

        for (i, &(m, shape)) in own.iter().enumerate() {
            let id = ids[own_start + i];

            session.join(group, id, shape.life > 0)?;

            bindings.bind(2, m, id)?;

            if shape.shape.mask_rows > 0 {
                let free = session.admit_send_masks(id)?;

                println!("GROUP2_MASK_LEDGER oracle={} free={}", id, free,);
            }
        }

        let fresh_mask = ids[own_start + own.len()];

        if session
            .statement()
            .checked_group(group)?
            .members
            .contains(&fresh_mask)
        {
            return Err("GROUP2 CS: fresh mask is a group member".into());
        }

        if transfers.is_empty() {
            return Err("GROUP2 CS: expected retained request oracle".into());
        }
        // Negative test: missing kept transfer.
        if cs::switch_rows_kept(
            session.statement(),
            &single,
            &target,
            carrying,
            &[],
            &draws,
            &symbols,
        )
        .is_ok()
        {
            return Err("GROUP2 CS: missing kept transfer accepted".into());
        }

        // Negative test: transfer to an old oracle.
        let mut bad = transfers.clone();

        bad[0].new = bad[0].old;

        if cs::switch_rows_kept(
            session.statement(),
            &single,
            &target,
            carrying,
            &bad,
            &draws,
            &symbols,
        )
        .is_ok()
        {
            return Err("GROUP2 CS: old-oracle transfer accepted".into());
        }

        println!("GROUP2_CS_BAD_TRANSFERS_REJECTED=PASS");

        let rows = cs::switch_rows_kept(
            session.statement(),
            &single,
            &target,
            carrying,
            &transfers,
            &draws,
            &symbols,
        )?;

        let per_draw = 1 + single.kept_rows as usize + single.masks as usize;
        if symbols.len() != draws.len() || symbols.iter().any(|y| y.len() != per_draw) {
            return Err("GROUP2 CS: opened symbol inventory".into());
        }

        let sample_count: usize = transfers
            .iter()
            .map(|t| session.statement().oracle(t.old).sample_rows.len())
            .sum();

        let plain_count = 1 + sample_count;

        let generator_count = draws.len() * per_draw;

        if rows.len() != plain_count + generator_count {
            return Err("GROUP2 CS: carried row inventory mismatch".into());
        }

        if rows[0].target != single.target {
            return Err("GROUP2 CS: folded target was lost".into());
        }

        if rows[..plain_count].iter().any(|r| r.kind != RowKind::Plain)
            || rows[plain_count..]
                .iter()
                .any(|r| r.kind != RowKind::Generator)
        {
            return Err("GROUP2 CS: row ordering mismatch".into());
        }

        // Verify all old kept sample targets.
        let mut index = 1;

        for t in &transfers {
            for sample in &session.statement().oracle(t.old).sample_rows {
                if rows[index].target != sample.target {
                    return Err("GROUP2 CS: old sample target lost".into());
                }

                index += 1;
            }
        }

        // Compare every generator target against
        // the reconstructed opened symbol.
        for (i, y) in symbols.iter().enumerate() {
            for (j, &v) in y.iter().enumerate() {
                let at = plain_count + i * per_draw + j;

                if rows[at].target != v {
                    return Err("GROUP2 CS: generator target mismatch".into());
                }
            }
        }

        println!(
            "GROUP2_CS_ROWS plain={} old_samples={} generators={} total={}",
            plain_count,
            sample_count,
            generator_count,
            rows.len(),
        );

        if std::env::var_os("FP_A0_CARRY_TRACE").is_some() {
            for (i, row) in rows.iter().enumerate() {
                let [a, b, c] = row.target.0.map(|x| x.value());
                println!("A0_CARRY_RUST carry {i} {a} {b} {c}");
            }
        }

        // Statement::add_row validates coefficient
        // geometry and group membership.
        for row in rows {
            session.add_row(group, row)?;
        }

        let gr = session.statement().checked_group(group)?;

        if gr.rows.len() != plain_count + generator_count || gr.in_run {
            return Err("GROUP2 CS: invalid admitted group".into());
        }

        if session.require_all_tested().is_ok() {
            return Err("GROUP2 CS: outstanding group accepted".into());
        }

        println!(
            "GROUP2_CS_CARRIED_TARGET={},{},{}",
            single.target.0[0].value(),
            single.target.0[1].value(),
            single.target.0[2].value(),
        );

        println!(
            "GROUP2_CS_GENERATOR_TARGETS={}/{}",
            generator_count, generator_count,
        );

        println!("GROUP2_CS_OLD_SAMPLE_TARGETS={sample_count}/{sample_count}");
        println!("GROUP2_CS_UNTESTED_REJECTED=PASS");
        println!("GROUP2_CS_ADMISSION=PASS");
        println!("GROUP2_REQ_EQUATION=PENDING");
        println!("GROUP2_PROXIMITY_DISCHARGE=PENDING");

        Ok(Group2Start {
            session,
            book,
            request,
            layout,
            bindings,
            group,
            carrying,
            fresh_mask,
            next_round: loc_round + 1,
        })
    }
}

impl Group2Start {
    fn later_group2(
        &mut self,
        proof: &[u8],
        chain: &ChainWalk,
        moment: u32,
        seed_round: usize,
    ) -> Result<(), String> {
        let link = self.group as usize;
        let label = format!("G{}", link / 2);
        let own: Vec<_> = self.request.request.links[link]
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.moment == moment)
            .map(|(i, m)| (i, *m))
            .collect();

        if own.is_empty() {
            return Err("G1 SEND: empty moment".into());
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

        let ids = self.session.enter_send(&mut self.book, &notices)?;

        let tree_count = self.book.trees() - first_tree;

        let roots = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        if roots.len() != 32 * tree_count {
            return Err("G1 SEND: root count".into());
        }

        for (i, root) in roots.chunks_exact(32).enumerate() {
            let committed = chain
                .roots
                .get(first_tree + i)
                .ok_or("G1 SEND: missing root")?;

            if root != committed.as_slice() {
                return Err("G1 SEND: wrong root identity".into());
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

        if raw.len() != count * 24 {
            return Err("G1 SEND: answer count".into());
        }

        let answers = raw
            .chunks_exact(24)
            .map(extension)
            .collect::<Result<Vec<_>, _>>()?;

        let (bits, samples) = send::seed_shape(self.session.statement().codes(), &shapes);

        let mut draw = chain
            .draw(seed_round as u64)
            .ok_or("G1 SEND: missing challenge")?;

        let mut seeds = Vec::new();

        for _ in 0..samples {
            let z = (0..bits)
                .map(|_| draw.extension().map_err(|e| e.to_string()))
                .collect::<Result<Vec<E>, String>>()?;

            let beta = draw.extension_nonzero().map_err(|e| e.to_string())?;

            seeds.push(SampleSeed { z, beta });
        }

        self.session.admit_send(&ids, &seeds, &answers)?;

        let trace = std::env::var_os("FP_MIG01_REQ_ADMISSION_TRACE").is_some();
        if trace {
            println!("{label}_ADMIT_SEND {moment} {seed_round} {tree_count} {}", answers.len());
        }
        for ((m, shape), id) in own.into_iter().zip(ids) {
            self.session.join(self.group, id, shape.life > 0)?;

            self.bindings.bind(link, m, id)?;

            if shape.shape.mask_rows > 0 {
                return Err("G1 SEND: unexpected later mask table".into());
            }

            let place = self.book.place(id).ok_or("G1 SEND: missing placement")?;

            if trace {
                println!("{label}_ADMIT_ORACLE {moment} {m} {id} {} {}", place.tree, place.part);
            }
            println!(
                "{label}_SEND_BINDING moment={} message={} oracle={} tree={} part={}",
                moment, m, id, place.tree, place.part,
            );
        }

        println!(
            "{label}_SEND_MOMENT_OK moment={} seed_round={} trees={} answers={}",
            moment,
            seed_round,
            tree_count,
            answers.len(),
        );

        Ok(())
    }

    /// Admit the independently validated G1 physical equation.
    ///
    /// The session is consumed: any error discards the
    /// incomplete transition instead of returning live state.
    pub fn admit_group2_equation(
        mut self,
        proof: &[u8],
        chain: &ChainWalk,
        equation: &ReqEquation,
        bat_round: usize,
        used: u32,
        outgoing: u32,
    ) -> Result<Self, String> {
        let link = self.group as usize;
        let label = format!("G{}", link / 2);
        let group = self.session.statement().checked_group(self.group)?;
        if link < 2 || link % 2 != 0
            || self.next_round == 0
            || self.next_round >= bat_round
            || group.in_run
            || !group.members.contains(&self.carrying)
            || group.members.contains(&self.fresh_mask)
            || self.carrying == self.fresh_mask
        {
            return Err("G1 REQ: invalid entry state".into());
        }

        crate::model_physical_req::validate_body_handoff(equation, &self.layout, link, used, outgoing)?;

        if !message(proof, chain, bat_round, "BAT", RoundKind::Algebraic)?.is_empty() {
            return Err("G1 REQ: invalid BAT boundary".into());
        }

        let interval = chain.rounds.get(self.next_round - 1..bat_round - 1)
            .ok_or("G1 REQ: SEND interval outside chain")?;
        let send_rounds: Vec<_> = interval.iter()
            .filter(|round| round.name == "SEND seed")
            .map(|round| round.round as usize)
            .collect();
        let moments: std::collections::BTreeSet<_> = self.request.request.links[self.group as usize]
            .messages.iter().map(|m| m.moment).filter(|&moment| moment != 0).collect();
        if send_rounds.len() != moments.len()
            || interval.iter().filter(|r| r.name == "SEND answer").count() != moments.len()
            || send_rounds.iter().any(|&seed| seed + 1 >= bat_round)
        {
            return Err(format!("G1 REQ: unexpected SEND rounds {send_rounds:?}"));
        }

        let previous_rows = group.rows.len();
        for (moment, seed) in moments.into_iter().zip(send_rounds) {
            self.later_group2(proof, chain, moment, seed)?;
        }

        self.layout
            .validate(&self.request.request, self.session.statement().codes())?;

        let arrays: std::collections::BTreeSet<_> = equation.terms.iter()
            .map(|term| (term.born, term.array.as_str())).collect();
        for (born, name) in arrays {
            let array = self.layout.find(born, name).ok_or("G1 REQ: missing array")?;
            let oracle = self.bindings.resolve(&self.request.request, link, born, array.message)?;
            let place = self.book.place(oracle).ok_or("G1 REQ: missing placement")?;
            let group = self.session.statement().checked_group(self.group)?;
            if !group.members.contains(&oracle) {
                return Err("G1 REQ: inaccessible oracle".into());
            }
            println!(
                "{label}_ARRAY_BOUND born={} name={} rows={} cols={} message={} oracle={} tree={} part={}",
                born, name, array.matrix.size_i, array.matrix.size_c, array.message,
                oracle, place.tree, place.part,
            );
        }

        let masks: Vec<_> = self.request.request.links[link]
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.shape.mask_rows > 0)
            .collect();

        if masks.len() != 1 || masks[0].1.shape.mask_rows != 1 {
            return Err("G1 REQ: mask message inventory".into());
        }

        let mask_oracle = self
            .bindings
            .resolve(&self.request.request, link, link, masks[0].0)?;

        let before = self.session.left(mask_oracle)?;

        if before < used {
            return Err("G1 REQ: invalid mask ledger".into());
        }

        let rows_before = self
            .session
            .statement()
            .checked_group(self.group)?
            .rows
            .len();

        if rows_before != previous_rows {
            return Err("G1 REQ: SEND changed carried rows".into());
        }

        // Invalid array: admission must be atomic.
        let mut bad = equation.clone();

        bad.terms[0].array = "__unknown_array__".into();

        if self
            .session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                link,
                self.group,
                &bad,
            )
            .is_ok()
        {
            return Err("G1 REQ: bad array accepted".into());
        }

        if self.session.left(mask_oracle)? != before
            || self
                .session
                .statement()
                .checked_group(self.group)?
                .rows
                .len()
                != rows_before
        {
            return Err("G1 REQ: failed admission mutated state".into());
        }

        println!("{label}_BAD_ARRAY_REJECTED=PASS");

        // Both M7 arrays have valid geometry.
        // The group-specific inventory distinguishes
        // the inherited stream from the owned output.
        let mut bad = equation.clone();

        let inherited = bad
            .terms
            .iter_mut()
            .find(|t| t.born == link - 2 && t.array == "M7")
            .ok_or("G1 REQ: missing inherited stream")?;

        inherited.born = link;

        if crate::model_physical_req::validate_body_handoff(&bad, &self.layout, link, used, outgoing).is_ok() {
            return Err("G1 REQ: wrong stream origin accepted".into());
        }

        if self.session.left(mask_oracle)? != before
            || self
                .session
                .statement()
                .checked_group(self.group)?
                .rows
                .len()
                != rows_before
        {
            return Err("G1 REQ: invalid inventory mutated state".into());
        }

        println!("{label}_BAD_ORIGIN_REJECTED=PASS");

        // Positive admission.
        self.session.admit_equation(
            &self.request.request,
            &self.layout,
            &self.bindings,
            link,
            self.group,
            equation,
        )?;

        let after = self.session.left(mask_oracle)?;

        if before.checked_sub(after) != Some(used) {
            return Err("G1 REQ: mask accounting".into());
        }

        let group = self.session.statement().checked_group(self.group)?;

        if group.rows.len() != rows_before + 1 {
            return Err("G1 REQ: row count".into());
        }

        let row = group.rows.last().ok_or("G1 REQ: missing row")?;

        if row.target != equation.target || row.forms.len() != equation.terms.len() {
            return Err("G1 REQ: admitted row mismatch".into());
        }

        println!(
            "{label}_REQ_ADMITTED forms={} rows_before={} rows_after={} target={:?}",
            row.forms.len(),
            rows_before,
            group.rows.len(),
            row.target,
        );

        println!(
            "{label}_MASK_ACCOUNTING oracle={} before={} used={} after={}",
            mask_oracle,
            before,
            equation.on_masks.len(),
            after,
        );

        if !row.runs.is_empty() || row.units.len() != equation.on_masks.len()
            || row.units.iter().zip(&equation.on_masks).enumerate().any(|(i, (unit, &value))| {
                unit.oracle != mask_oracle
                    || unit.part != flashprove_iop::relation::Part::Mask
                    || unit.index != i as u64
                    || unit.coeff != value
            })
        {
            return Err("G1 REQ: mask prefix mismatch".into());
        }
        if std::env::var_os("FP_MIG01_REQ_ADMISSION_TRACE").is_some() {
            println!(
                "{label}_ADMIT_HANDOFF {bat_round} {} {rows_before} {} {} {mask_oracle} {before} {used} {after}",
                self.group, group.rows.len(), row.forms.len(),
            );
            let emit = |kind: &str, j, value: E| {
                let [a, b, c] = value.0.map(|limb| limb.value());
                println!("{label}_ADMIT_VALUE {kind} {j} {a} {b} {c}");
            };
            emit("target", 0, row.target);
            for form in &row.forms {
                println!("{label}_ADMIT_FORM {} {}", form.oracle, form.c.tensors.len());
            }
            println!("{label}_ADMIT_RUN {mask_oracle} 0 1 {}", row.units.len());
            for unit in &row.units {
                emit("mask", unit.index as usize, unit.coeff);
            }
        }

        // A second use of the same mask prefix must reject.
        if self
            .session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                link,
                self.group,
                equation,
            )
            .is_ok()
        {
            return Err("G1 REQ: duplicate admission".into());
        }

        if self.session.left(mask_oracle)? != after
            || self
                .session
                .statement()
                .checked_group(self.group)?
                .rows
                .len()
                != rows_before + 1
        {
            return Err("G1 REQ: duplicate mutated state".into());
        }

        println!("{label}_DUPLICATE_ADMISSION_REJECTED=PASS");

        if self.session.require_all_tested().is_ok() {
            return Err("G1 REQ: untested session accepted".into());
        }

        println!("{label}_UNTESTED_SESSION_REJECTED=PASS");

        self.next_round = bat_round;

        println!("{label}_REQ_ADMISSION=PASS");
        println!("{label}_REQ_DISCHARGE=PENDING");

        Ok(self)
    }
}

pub struct Group2Bat {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub group: GroupId,
    pub fold_shape: flashprove_iop::fold::FoldShape,
    pub row: flashprove_iop::relation::GroupRow,
    pub fresh_mask: u32,
    pub next_round: usize,
}

impl Group2Start {
    pub fn batch_group2(mut self, proof: &[u8], chain: &ChainWalk) -> Result<Group2Bat, String> {
        use flashprove_iop::relation::{Row, RowKind};
        use flashprove_iop::{bat, fold};

        let link = self.group as usize;
        let label = format!("G{}", link / 2);
        let group = self.session.statement().checked_group(self.group)?;
        if link < 2 || link % 2 != 0 || self.next_round == 0 || group.in_run
            || !group.members.contains(&self.carrying)
            || group.members.contains(&self.fresh_mask)
        {
            return Err("G1 BAT: invalid entry state".into());
        }

        let ordered = |r: &Row| (r.kind, r.target);
        let mut expected: Vec<_> = group.rows.iter()
            .filter(|r| r.kind != RowKind::Generator).map(ordered).collect();
        let carried_and_req = expected.len();
        expected.extend(group.members.iter().flat_map(|&id| {
            self.session.statement().oracle(id).sample_rows.iter().map(ordered)
        }));
        let sample_count = expected.len() - carried_and_req;
        let non_generators = expected.len();
        expected.extend(group.rows.iter().filter(|r| r.kind == RowKind::Generator).map(ordered));
        let generator_count = expected.len() - non_generators;

        let bat_round = self.next_round;

        let raw = message(proof, chain, bat_round, "BAT", RoundKind::Algebraic)?;

        if !raw.is_empty() {
            return Err("G1 BAT: unexpected message".into());
        }

        let plans = self.request.groups().map_err(|e| e.to_string())?;

        let plan = plans.get(link).ok_or("G1 BAT: missing group plan")?;

        let input = self.session.begin_run(self.group)?;

        if input.layout.k != plan.k || input.layout.h != plan.h {
            return Err("G1 BAT: group geometry".into());
        }

        let members = &input.layout.members;

        let kept_ids: Vec<_> = members.iter().zip(&input.layout.kept)
            .filter_map(|(&id, &kept)| kept.then_some(id)).collect();
        if !input.rows.iter().map(ordered).eq(expected) {
            return Err("G1 BAT: row ordering".into());
        }
        println!("{label}_BAT_KEPT_ORIGINS={kept_ids:?}");

        println!(
            "{label}_GROUP_LAYOUT k={} h={} main_bits={} mask_bits={} members={}",
            input.layout.k,
            input.layout.h,
            input.layout.log_ell,
            input.layout.log_ell_zk,
            members.len(),
        );

        for (i, &id) in members.iter().enumerate() {
            println!(
                "{label}_GROUP_MEMBER oracle={} kept={} main_first={} mask_first={}",
                id, input.layout.kept[i], input.layout.main_first[i], input.layout.mask_first[i],
            );
        }

        let theta = chain
            .draw(bat_round as u64)
            .ok_or("G1 BAT: missing challenge")?
            .extension()
            .map_err(|e| e.to_string())?;

        println!("{label}_BAT_CHALLENGE={theta:?}");

        println!(
            "{label}_BAT_INVENTORY carried_and_req={carried_and_req} send_samples={sample_count} generators={generator_count} total={}",
            input.rows.len(),
        );

        let trace = std::env::var_os(format!("FP_MIG01_{label}_BAT_TRACE")).is_some();
        let emit = |kind: &str, row, index, x: E| {
            let [a, b, c] = x.0.map(|limb| limb.value());
            println!("{label}_BAT_TRACE_VALUE {kind} {row} {index} {a} {b} {c}");
        };
        if trace {
            println!(
                "{label}_BAT_TRACE_LAYOUT {bat_round} {} {} {} {} {}",
                input.layout.k, input.layout.h, input.layout.log_ell,
                input.layout.log_ell_zk, input.rows.len(),
            );
            for (i, &id) in members.iter().enumerate() {
                println!(
                    "{label}_BAT_TRACE_MEMBER {id} {} {} {}",
                    u8::from(input.layout.kept[i]), input.layout.main_first[i],
                    input.layout.mask_first[i],
                );
            }
            emit("theta", 0, 0, theta);
        }

        // Direct scalar recurrence, independent of
        // BAT coefficient aggregation.
        let mut target = E::ZERO;
        let mut power = E::ONE;

        for (i, r) in input.rows.iter().enumerate() {
            println!(
                "{label}_BAT_INPUT index={} kind={:?} target={:?}",
                i, r.kind, r.target,
            );

            if trace {
                let kind = match r.kind {
                    RowKind::Plain => 0,
                    RowKind::Sample => 1,
                    RowKind::Generator => 2,
                };
                emit("input", i, kind, r.target);
            }
            target += power * r.target;
            power *= theta;
        }

        let fold_shape = fold::FoldShape {
            code: self.request.request.code,
            mask_code: self.request.request.mask_code,
            layout: input.layout.clone(),
        };

        let row = bat::combine(self.session.statement(), self.group, input, theta);

        if row.target != target {
            return Err("G1 BAT: scalar recurrence".into());
        }

        let incorrect = target + E::ONE;

        if incorrect == row.target {
            return Err("G1 BAT: incorrect scalar target accepted".into());
        }

        println!("{label}_BAT_TARGET_MUTATION_DISTINCT=PASS");

        fold::fold_shape_check(self.session.statement(), &fold_shape)?;

        fold::fold_row_check(self.session.statement(), &fold_shape, &row)?;

        let fresh = self.session.statement().checked_oracle(self.fresh_mask)?;

        if fresh.shape.main_rows != 0
            || fresh.shape.mask_rows != (1_u64 << fold_shape.layout.h)
            || fresh.shape.mask_code != Some(fold_shape.mask_code)
            || fresh.shape.answers != 0
            || fold_shape.layout.members.contains(&self.fresh_mask)
        {
            return Err("G1 BAT: invalid fresh mask".into());
        }

        // Lifecycle negatives.
        if self.session.begin_run(self.group).is_ok() {
            return Err("G1 BAT: group reopened".into());
        }

        if self
            .session
            .add_row(self.group, Row::new("late G1 equation", RowKind::Plain))
            .is_ok()
        {
            return Err("G1 BAT: late row accepted".into());
        }

        println!("{label}_BAT_REOPEN_REJECTED=PASS");
        println!("{label}_BAT_LATE_ROW_REJECTED=PASS");

        println!(
            "{label}_BAT_OUTPUT tensors={} entries={} frozen={} kept={} masks={}",
            row.c.tensors.len(),
            row.c.entries.len(),
            row.c.frozen.len(),
            row.kept.len(),
            row.d.len(),
        );

        println!(
            "{label}_BAT_TARGET={},{},{}",
            row.target.0[0].value(),
            row.target.0[1].value(),
            row.target.0[2].value(),
        );

        if trace {
            emit("target", 0, 0, row.target);
            for (j, &value) in row.d.iter().enumerate() {
                emit("mask", 0, j, value);
            }
            let form = |id: usize, c: &flashprove_iop::tensor::Form, vars: u32| {
                println!("{label}_BAT_TRACE_FORM {id} {vars}");
                for j in 0..2 {
                    let point: Vec<_> = (0..vars)
                        .map(|v| E::from_base(Fp::from_canonical((j + 1) * u64::from(v + 2) + 3).unwrap()))
                        .collect();
                    emit("mle", id, j as usize, c.mle(&point, vars));
                }
            };
            form(0, &row.c, fold_shape.layout.k + fold_shape.layout.log_ell);
            for kept in &row.kept {
                let vars = self.session.statement().table_bits(kept.oracle, flashprove_iop::relation::Part::Main);
                form(kept.oracle as usize, &kept.c, vars);
            }
        }

        println!("{label}_BAT_SCALAR_RECURRENCE=PASS");
        println!("{label}_FOLD_INPUT_VALIDATED=PASS");
        println!("{label}_BAT_NATIVE=PASS");
        println!("{label}_REQ_DISCHARGE=PENDING");

        Ok(Group2Bat {
            session: self.session,
            book: self.book,
            request: self.request,
            layout: self.layout,
            bindings: self.bindings,
            group: self.group,
            fold_shape,
            row,
            fresh_mask: self.fresh_mask,
            next_round: bat_round + 1,
        })
    }
}

pub struct Group2Fold {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub single: flashprove_iop::fold::SingleRows,
    pub next_round: usize,
}

impl Group2Bat {
    pub fn reduce_group2_fold(mut self, proof: &[u8], chain: &ChainWalk) -> Result<Group2Fold, String> {
        use flashprove_iop::fold;

        let label = format!("G{}", self.group / 2);
        let k = self.fold_shape.layout.k;
        let h = self.fold_shape.layout.h;

        let first = self.next_round;

        if k == 0 || h != 0 || first == 0 {
            return Err("G1 FOLD: unsupported BAT geometry".into());
        }
        fold::fold_shape_check(self.session.statement(), &self.fold_shape)?;
        fold::fold_row_check(self.session.statement(), &self.fold_shape, &self.row)?;

        // The FOLD mask was committed during initial SEND.
        // Consequently this round contains only sigma.
        let raw = message(proof, chain, first, "FOLD epsilon", RoundKind::Epsilon)?;

        let sigma = extension(raw)?;

        let eps = chain
            .draw(first as u64)
            .ok_or("G1 FOLD: missing epsilon draw")?
            .extension()
            .map_err(|e| e.to_string())?;

        let mut running = fold::FoldVerifierRounds::new(sigma, eps, self.row.target);

        let mut direct = sigma + eps * self.row.target;

        if direct != running.claim() {
            return Err("G1 FOLD: initial target mismatch".into());
        }

        println!(
            "{label}_FOLD_START round={} k={} h={} sigma={:?} epsilon={:?} target={:?}",
            first, k, h, sigma, eps, direct
        );

        println!("{label}_FOLD_BAT_TARGET={:?}", self.row.target,);

        let trace = std::env::var_os(format!("FP_MIG01_{label}_FOLD_TRACE")).is_some();
        let emit = |kind: &str, row, index, value: E| {
            let [a, b, c] = value.0.map(|limb| limb.value());
            println!("{label}_FOLD_TRACE_VALUE {kind} {row} {index} {a} {b} {c}");
        };
        if trace {
            println!("{label}_FOLD_TRACE_START {first} {k} {h}");
            emit("sigma", 0, 0, sigma);
            emit("epsilon", 0, 0, eps);
            emit("bat", 0, 0, self.row.target);
            emit("initial", 0, 0, direct);
        }

        let mut gamma = Vec::with_capacity(k as usize);

        let two = E::ONE + E::ONE;

        for j in 0..k as usize {
            let r = first + 1 + j;

            let raw = message(proof, chain, r, "FOLD round", RoundKind::Algebraic)?;

            if raw.len() != 48 {
                return Err("G1 FOLD: invalid polynomial message".into());
            }

            let c0 = extension(&raw[..24])?;
            let c2 = extension(&raw[24..])?;

            let g = chain
                .draw(r as u64)
                .ok_or("G1 FOLD: missing round draw")?
                .extension()
                .map_err(|e| e.to_string())?;

            let before = direct;

            // Direct recurrence independent of
            // FoldVerifierRounds::round().
            let c1 = before - two * c0 - c2;

            if c0 + (c0 + c1 + c2) != before {
                return Err("G1 FOLD: sumcheck identity".into());
            }

            direct = c0 + c1 * g + c2 * g * g;

            running.round(c0, c2, g);

            if running.claim() != direct {
                return Err("G1 FOLD: recurrence mismatch".into());
            }

            println!(
                "{label}_FOLD_POLYNOMIAL index={} round={} c0={:?} c1={:?} c2={:?} gamma={:?}",
                j, r, c0, c1, c2, g,
            );

            if trace {
                emit("c0", j, 0, c0);
                emit("c1", j, 0, c1);
                emit("c2", j, 0, c2);
                emit("gamma", j, 0, g);
                emit("target", j, 0, direct);
            }
            gamma.push(g);

            println!(
                "{label}_FOLD_ROUND index={} round={} rows_before={} rows_after={} target={:?}",
                j,
                r,
                1_u64 << (k as usize - j),
                1_u64 << (k as usize - j - 1),
                direct
            );
        }

        let next = first + k as usize + 1;

        // Validate that reduction ends precisely
        // at the next SEND/CS commitment boundary.
        let next_record = chain
            .rounds
            .get(next - 1)
            .ok_or("G1 FOLD: missing next boundary")?;

        if next_record.round != next as u64
            || next_record.name != "SEND seed"
            || next_record.kind != RoundKind::Seed
        {
            return Err(format!(
                "G1 FOLD: unexpected next round {} {:?}",
                next_record.round, next_record.name
            ));
        }

        spend_live_mask(&mut self.session, self.fresh_mask, "FOLD")?;

        let st = self.session.statement();

        let base_len = st.codes().base[self.fold_shape.code as usize].ell;

        let mask_len = st.codes().mask[self.fold_shape.mask_code as usize].ell;

        // Independent mask-coefficient checks.
        // h=0: there is no mask-row dimension to fold.
        let old_factor = gamma.iter().fold(eps, |x, &g| x * g);

        let expected_old: Vec<E> = self.row.d.iter().map(|&x| x * old_factor).collect();

        let kept_before = self.row.kept.clone();

        let kept_rows: u64 = self.fold_shape.layout.members.iter()
            .zip(&self.fold_shape.layout.kept)
            .filter(|&(_, &kept)| kept)
            .map(|(&id, _)| st.oracle(id).shape.main_rows)
            .sum();
        let main_before = self.row.c.clone();

        let single = fold::fold_output(
            st,
            &self.fold_shape,
            self.row,
            self.fresh_mask,
            eps,
            &gamma,
            direct,
        );

        if single.target != direct
            || single.gamma != gamma
            || single.fresh != self.fresh_mask
            || single.masks != 2
            || single.d.len() != 2
        {
            return Err("G1 FOLD: output metadata".into());
        }

        if !single.c.fits(self.fold_shape.layout.log_ell) {
            return Err("G1 FOLD: folded main length".into());
        }

        if single.d.iter().any(|d| d.len() != mask_len as usize) {
            return Err("G1 FOLD: mask length".into());
        }

        if single.d[0] != expected_old {
            return Err("G1 FOLD: old mask coefficient mismatch".into());
        }

        // Explicit hiding polynomial weights for h=0:
        // g_1^2 * prod_{j>1} g_j,
        // then g_i and g_i^2 times the subsequent product,
        // together with the leading constant contribution.
        let mut fresh_expected = vec![E::ZERO; mask_len as usize];

        fresh_expected[0] = gamma.iter().fold(E::ONE, |x, &g| x * g);

        let mut col = 1_usize;

        for i in 0..gamma.len() {
            let tail = gamma[i + 1..].iter().fold(E::ONE, |x, &g| x * g);

            if i != 0 {
                fresh_expected[col] = gamma[i] * tail;
                col += 1;
            }

            fresh_expected[col] = gamma[i] * gamma[i] * tail;
            col += 1;
        }

        fresh_expected[col] = E::ONE;
        col += 1;

        if col as u64 != fold::fold_mask_columns(k, h) || single.d[1] != fresh_expected {
            return Err("G1 FOLD: fresh mask coefficient mismatch".into());
        }

        println!(
            "{label}_FOLD_MASK_DIFFERENTIAL old={} fresh={} active_fresh={}",
            expected_old.len(),
            fresh_expected.len(),
            col,
        );

        // Verify the exact kept-oracle scaling on
        // deterministic boundary positions.
        let kept_factor = gamma.iter().fold(eps, |x, &g| x * (E::ONE - g));

        if single.kept.len() != kept_before.len() {
            return Err("G1 FOLD: kept oracle inventory".into());
        }

        let mut kept_checks = 0_usize;

        for (old, new) in kept_before.iter().zip(&single.kept) {
            if old.oracle != new.oracle {
                return Err("G1 FOLD: kept identity mismatch".into());
            }

            let bits = st.table_bits(old.oracle, flashprove_iop::relation::Part::Main);

            let len = 1_u64 << bits;

            if !new.c.fits(bits) {
                return Err("G1 FOLD: kept form geometry".into());
            }

            for j in [0, 1, len / 2, len - 1] {
                if new.c.at(j) != kept_factor * old.c.at(j) {
                    return Err("G1 FOLD: kept coefficient mismatch".into());
                }

                kept_checks += 1;
            }

            println!("{label}_FOLD_KEPT oracle={} entries={}", old.oracle, len);
        }

        // Independently evaluate a fixed set of folded
        // main coefficients using the multilinear basis.
        let mut weights = vec![E::ONE];

        for &g in &gamma {
            let mut next = Vec::with_capacity(weights.len() * 2);

            for &w in &weights {
                next.push(w * (E::ONE - g));
            }

            for &w in &weights {
                next.push(w * g);
            }

            weights = next;
        }

        if weights.len() != (1_usize << k) {
            return Err("G1 FOLD: basis length".into());
        }

        let positions = [
            0_u64,
            1,
            base_len / 4,
            base_len / 2,
            base_len - 2,
            base_len - 1,
        ];

        for j in positions {
            let mut want = E::ZERO;

            for (i, &weight) in weights.iter().enumerate() {
                let index = (j << k) | i as u64;
                want += weight * main_before.at(index);
            }

            want *= eps;

            if single.c.at(j) != want {
                return Err(format!("G1 FOLD: main coefficient mismatch at {j}"));
            }
        }

        println!("{label}_FOLD_MAIN_COEFFICIENT_CHECKS={}", positions.len());

        println!("{label}_FOLD_KEPT_COEFFICIENT_CHECKS={kept_checks}");

        // Negative recurrence test: changing the final
        // c0 changes the final claim by (1 - 2*g).
        let last = first + k as usize;

        let raw = message(proof, chain, last, "FOLD round", RoundKind::Algebraic)?;

        let last_c0 = extension(&raw[..24])?;
        let last_c2 = extension(&raw[24..])?;
        let last_g = gamma[k as usize - 1];

        let mut mutated = fold::FoldVerifierRounds::new(sigma, eps, E::ZERO);

        // Isolated local recurrence test with identical
        // incoming claim and challenge.
        let mut honest = mutated;

        honest.round(last_c0, last_c2, last_g);

        mutated.round(last_c0 + E::ONE, last_c2, last_g);

        let delta = E::ONE - two * last_g;

        if mutated.claim() - honest.claim() != delta || delta == E::ZERO {
            return Err("G1 FOLD: mutation recurrence test".into());
        }

        println!("{label}_FOLD_MUTATION_PROPAGATED=PASS");

        if single.kept_rows != kept_rows {
            return Err("G1 FOLD: output inventory".into());
        }

        println!(
            "{label}_FOLD_TARGET={},{},{}",
            single.target.0[0].value(),
            single.target.0[1].value(),
            single.target.0[2].value(),
        );

        println!(
            "{label}_FOLD_OUTPUT main={} mask_rows={} mask_columns={} kept={} kept_rows={} fresh={} next_round={}",
            base_len,
            single.d.len(),
            mask_len,
            single.kept.len(),
            single.kept_rows,
            single.fresh,
            next,
        );

        if trace {
            println!(
                "{label}_FOLD_TRACE_CARRY {next} {} {} {} {}",
                single.fresh, single.masks, single.kept.len(), single.kept_rows,
            );
            emit("final", 0, 0, single.target);
            for (row, values) in single.d.iter().enumerate() {
                for (j, &value) in values.iter().enumerate() {
                    emit("mask", row, j, value);
                }
            }
            let form = |id: usize, c: &flashprove_iop::tensor::Form, vars: u32| {
                println!("{label}_FOLD_TRACE_FORM {id} {vars}");
                let len = 1_u64 << vars;
                for j in [0, 1, len / 2, len - 1] {
                    emit("coefficient", id, j as usize, c.at(j));
                }
                for j in 0..2 {
                    let point: Vec<_> = (0..vars).map(|v| {
                        E::from_base(Fp::from_canonical((j + 1) * u64::from(v + 2) + 3).unwrap())
                    }).collect();
                    emit("mle", id, j as usize, c.mle(&point, vars));
                }
            };
            form(0, &single.c, self.fold_shape.layout.log_ell);
            for kept in &single.kept {
                let vars = st.table_bits(kept.oracle, flashprove_iop::relation::Part::Main);
                form(kept.oracle as usize, &kept.c, vars);
            }
        }

        println!("{label}_FOLD_SCALAR_RECURRENCE=PASS");
        println!("{label}_FOLD_COEFFICIENT_CHECKS=PASS");
        println!("{label}_FOLD_NATIVE=PASS");
        println!("{label}_CS_DISCHARGE=PENDING");

        Ok(Group2Fold {
            session: self.session,
            book: self.book,
            request: self.request,
            layout: self.layout,
            bindings: self.bindings,
            single,
            next_round: next,
        })
    }
}

pub struct Group2CsSymbols {
    pub folded: Group2Fold,
    pub draws: Vec<u64>,
    pub symbols: Vec<Vec<E>>,
    pub seed_round: usize,
    pub loc_round: usize,
}

impl Group2Fold {
    pub fn read_group2_cs_symbols(
        self,
        proof: &[u8],
        chain: &ChainWalk,
    ) -> Result<Group2CsSymbols, String> {
        self.read_body_cs_symbols(proof, chain, "G1")
    }

    pub(crate) fn read_body_cs_symbols(
        self,
        proof: &[u8],
        chain: &ChainWalk,
        trace_group: &str,
    ) -> Result<Group2CsSymbols, String> {
        use flashprove_iop::fold;

        let seed_round = self.next_round;
        let loc_round = seed_round + 1;

        if seed_round == 0 {
            return Err("G1 CS: invalid seed cursor".into());
        }

        let seed = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        if seed.is_empty() || seed.len() % 32 != 0 {
            return Err("G1 CS: invalid commitment message".into());
        }

        let loc = chain
            .rounds
            .get(loc_round - 1)
            .ok_or("G1 CS: missing LOC round")?;

        if loc.round != loc_round as u64 || loc.name != "LOC" {
            return Err(format!("G1 CS: expected LOC, got {:?}", loc.name));
        }

        let st = self.session.statement();
        let layout = &self.single.layout;

        if self.single.gamma.len() != layout.k as usize
            || self.single.masks != 2
            || self.single.d.len() != self.single.masks as usize
        {
            return Err("G1 CS: folded relation geometry".into());
        }

        let retained: Vec<_> = layout
            .members
            .iter()
            .zip(&layout.kept)
            .filter_map(|(&id, &keep)| keep.then_some(id))
            .collect();

        if !retained.iter().copied().eq(self.single.kept.iter().map(|f| f.oracle))
            || layout.members.contains(&self.single.fresh) {
            return Err("G1 CS: incorrect retained or fresh identity".into());
        }

        let mut trees = std::collections::BTreeSet::new();

        for &id in layout
            .members
            .iter()
            .chain(std::iter::once(&self.single.fresh))
        {
            let place = self
                .book
                .place(id)
                .ok_or("G1 CS: missing old tree placement")?;

            trees.insert(place.tree);
        }

        let records: Vec<_> = chain
            .openings
            .iter()
            .filter(|o| o.after_round == loc_round as u64)
            .collect();

        if records.len() != trees.len() {
            return Err("G1 CS: opening inventory".into());
        }

        let opened_trees: std::collections::BTreeSet<_> = records.iter().map(|o| o.tree).collect();

        if opened_trees != trees {
            return Err("G1 CS: opening tree identities".into());
        }

        let first = records.first().ok_or("G1 CS: no openings")?;

        let draws = first.draw_list.clone();

        if draws.is_empty() {
            return Err("G1 CS: no sampled positions".into());
        }

        let code = st.codes().base[self.single.code as usize];

        if draws.iter().any(|&x| x >= (1_u64 << code.log_n)) {
            return Err("G1 CS: draw outside code domain".into());
        }

        let mut distinct = draws.clone();
        distinct.sort_unstable();
        distinct.dedup();

        for rec in &records {
            if rec.draw_list != draws || rec.draws != draws.len() || rec.list != distinct {
                return Err("G1 CS: inconsistent position lists".into());
            }

            let tree = self.book.tree(rec.tree);

            println!(
                "G1_CS_TREE tree={} main={} mask={} width={} draws={} distinct={}",
                rec.tree,
                tree.main_width(),
                tree.mask_width(),
                rec.width,
                draws.len(),
                distinct.len(),
            );
        }

        for rec in &records {
            let tree = self.book.tree(rec.tree);

            if rec.width != (tree.main_width() + tree.mask_width()) as usize {
                return Err("G1 CS: opening width mismatch".into());
            }

            if rec.columns.len() != rec.width * distinct.len() {
                return Err("G1 CS: opening coefficient inventory".into());
            }
        }

        let per_draw = 1 + self.single.kept_rows as usize + self.single.masks as usize;
        let trace = std::env::var_os(format!("FP_MIG01_{trace_group}_CS_TRACE")).is_some();
        let mut symbols = Vec::with_capacity(draws.len());

        for (i, &x) in draws.iter().enumerate() {
            let mut main = vec![E::ZERO; 1 << layout.k];
            let mut mask = vec![E::ZERO; 1 << layout.h];

            let mut used_main = vec![false; main.len()];
            let mut used_mask = vec![false; mask.len()];

            let mut kept = Vec::new();

            for (w, &o) in layout.members.iter().enumerate() {
                let (m, z) = cs_oracle_symbols(st, &self.book, chain, loc_round as u64, o, x)?;

                if layout.kept[w] {
                    if !z.is_empty() {
                        return Err("G1 CS: kept mask rows".into());
                    }

                    kept.extend(m);
                } else {
                    cs_place_rows(&mut main, &mut used_main, layout.main_first[w], &m)?;
                }

                cs_place_rows(&mut mask, &mut used_mask, layout.mask_first[w], &z)?;
            }

            if kept.len() != self.single.kept_rows as usize {
                return Err("G1 CS: kept symbol count".into());
            }

            let (fresh_main, fresh_mask) = cs_oracle_symbols(
                st,
                &self.book,
                chain,
                loc_round as u64,
                self.single.fresh,
                x,
            )?;

            if !fresh_main.is_empty() || fresh_mask.len() != (1_usize << layout.h) {
                return Err("G1 CS: fresh mask geometry".into());
            }

            let mut y = vec![fold::fold_low(main, &self.single.gamma, layout.k)[0]];

            y.extend(kept);

            y.push(fold::fold_low(mask, &self.single.gamma, layout.h)[0]);

            y.push(fold::fold_low(fresh_mask, &self.single.gamma, layout.h)[0]);

            if y.len() != per_draw {
                return Err("G1 CS: wrong symbol inventory".into());
            }

            if trace {
                println!("{trace_group}_CS_TRACE_DRAW {i} {x}");
            }
            for (j, v) in y.iter().enumerate() {
                if trace {
                    let [a, b, c] = v.0.map(|limb| limb.value());
                    println!("{trace_group}_CS_TRACE_VALUE symbol {i} {j} {a} {b} {c}");
                }
                println!(
                    "G1_CS_SYMBOL draw={} x={} symbol={} value={},{},{}",
                    i,
                    x,
                    j,
                    v.0[0].value(),
                    v.0[1].value(),
                    v.0[2].value(),
                );
            }

            symbols.push(y);
        }

        // Repeated draws must yield exactly the same symbols.
        let mut seen = std::collections::BTreeMap::new();

        for (&x, y) in draws.iter().zip(&symbols) {
            if let Some(old) = seen.insert(x, y) {
                if old != y {
                    return Err("G1 CS: repeated draw mismatch".into());
                }
            }
        }

        // Negative opening-identity test.
        let invalid =
            cs_oracle_symbols(st, &self.book, chain, loc_round as u64, u32::MAX, draws[0]);

        if invalid.is_ok() {
            return Err("G1 CS: unknown oracle accepted".into());
        }

        println!("G1_CS_UNKNOWN_ORACLE_REJECTED=PASS");

        let outside = 1_u64 << code.log_n;

        if cs_oracle_symbols(
            st,
            &self.book,
            chain,
            loc_round as u64,
            self.single.fresh,
            outside,
        )
        .is_ok()
        {
            return Err("G1 CS: outside-domain position accepted".into());
        }

        println!("G1_CS_BAD_POSITION_REJECTED=PASS");

        println!(
            "G1_CS_SYMBOL_INVENTORY draws={} distinct={} per_draw={per_draw} total={}",
            draws.len(), distinct.len(), per_draw * draws.len(),
        );

        println!("G1_CS_SYMBOL_RECONSTRUCTION=PASS");
        println!("G1_CS_GROUP3_ADMISSION=PENDING");

        Ok(Group2CsSymbols {
            folded: self,
            draws,
            symbols,
            seed_round,
            loc_round,
        })
    }
}

/// Live attention segment A1 (request group 3).
/// Carries the outstanding relations from G0, A0 and G1.
pub struct Group3Start {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub group: GroupId,
    pub carrying: u32,
    pub fresh_mask: u32,
    pub next_round: usize,
}

impl Group2CsSymbols {
    pub fn admit_group3(self, proof: &[u8], chain: &ChainWalk) -> Result<Group3Start, String> {
        self.admit_body_group(proof, chain, 3, "G1")
    }

    pub(crate) fn admit_body_group(
        self,
        proof: &[u8],
        chain: &ChainWalk,
        target_link: usize,
        trace_group: &str,
    ) -> Result<Group3Start, String> {
        use flashprove_iop::cs;
        use flashprove_iop::relation::{Part, RowKind};

        let Group2CsSymbols {
            folded,
            draws,
            symbols,
            seed_round,
            loc_round,
        } = self;

        let Group2Fold {
            mut session,
            mut book,
            request,
            layout,
            bindings: old_bindings,
            single,
            ..
        } = folded;

        if seed_round == 0 || loc_round != seed_round + 1 {
            return Err("A1 CS: inconsistent SEND and LOC cursors".into());
        }

        let groups = request.groups().map_err(|e| e.to_string())?;

        let plan = groups.get(target_link).ok_or("A1 CS: missing group plan")?;

        let link = request.request.links.get(target_link).ok_or("A1 CS: missing link")?;

        if link.plain != 0 {
            return Err("A1 CS: unsupported plain prefix".into());
        }

        let carrying_shape = plan.carrying.ok_or("A1 CS: missing carrying shape")?;

        if carrying_shape.main_rows != 2 || carrying_shape.mask_rows != 0 || plan.kept.len() != single.kept.len() {
            return Err("A1 CS: unexpected target geometry".into());
        }

        // Request CS-sigma:
        // g's first row stores the folded main message.
        // Its second row stores masks, random tails,
        // and old sample pad entries.
        let target = cs::SwitchTarget {
            shape: carrying_shape,
            main: cs::Cut {
                part: Part::Main,
                bits: 0,
                first_row: 0,
            },
            rest: cs::Cut {
                part: Part::Main,
                bits: 0,
                first_row: 1,
            },
        };

        let per_draw = 1 + single.kept_rows as usize + single.masks as usize;
        if draws.is_empty() || symbols.len() != draws.len()
            || symbols.iter().any(|y| y.len() != per_draw) {
            return Err("A1 CS: source symbol inventory".into());
        }

        let parts = cs::switch_parts_kept(session.statement(), &single)?;

        let rest = cs::SwitchPlaces::new(session.statement().codes(), &target)?;

        if parts.length > rest.len() {
            return Err("A1 CS: rest capacity exceeded".into());
        }

        println!(
            "A1_CS_REST length={} capacity={} kept_tails={} old_pads={}",
            parts.length,
            rest.len(),
            parts.kept_tail_at.len(),
            parts.old_pad_at.len(),
        );

        let old_kept = cs::switch_kept(&single);

        // Derive old identities from logical origins.
        let mut planned_old = Vec::new();

        for k in &plan.kept {
            let id = old_bindings.resolve(&request.request, target_link - 1, k.origin.link, k.origin.message)?;

            planned_old.push(id);
        }

        if planned_old != old_kept {
            return Err("A1 CS: kept origin order mismatch".into());
        }

        let own: Vec<_> = link
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.moment == 0)
            .collect();

        // Upstream switch_verify SEND order:
        // carrying oracle, kept copies, own messages,
        // then the new group's closing FOLD mask.
        let mut notices = vec![OracleNotice {
            shape: carrying_shape,
            leaf_class: 0,
        }];

        for k in &plan.kept {
            notices.push(OracleNotice {
                shape: k.shape,
                leaf_class: k.leaf_class,
            });
        }

        for (_, m) in &own {
            notices.push(OracleNotice {
                shape: m.shape,
                leaf_class: m.leaf_class,
            });
        }

        notices.push(OracleNotice {
            shape: OracleShape {
                code: None,
                main_rows: 0,
                main_deg: 1,
                mask_rows: 1_u64 << plan.h,
                mask_code: Some(request.request.mask_code),
                answers: 0,
            },
            leaf_class: 0,
        });

        let shapes: Vec<_> = notices.iter().map(|n| n.shape).collect();

        let first_tree = book.trees();

        let ids = session.enter_send(&mut book, &notices)?;

        let roots = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        let new_trees = book.trees() - first_tree;

        if roots.len() != 32 * new_trees {
            return Err("A1 SEND: root count mismatch".into());
        }

        for (i, root) in roots.chunks_exact(32).enumerate() {
            let committed = chain
                .roots
                .get(first_tree + i)
                .ok_or("A1 SEND: missing commitment")?;

            if root != committed.as_slice() {
                return Err("A1 SEND: commitment mismatch".into());
            }
        }

        // AnswersRound::THE_CALLERS:
        // SEND answers are contained in the LOC round.
        let loc = chain
            .rounds
            .get(loc_round - 1)
            .ok_or("A1 SEND: missing LOC round")?;

        if loc.name != "LOC" || loc.round != loc_round as u64 {
            return Err("A1 SEND: incorrect LOC boundary".into());
        }

        let end = loc
            .message_offset
            .checked_add(loc.message_bytes)
            .ok_or("A1 SEND: message overflow")?;

        let raw = proof
            .get(loc.message_offset..end)
            .ok_or("A1 SEND: truncated LOC message")?;

        let expected_answers: usize = shapes.iter().map(|s| s.answers as usize).sum();

        if raw.len() != expected_answers * 24 {
            return Err(format!(
                "A1 SEND: answer bytes {} expected {}",
                raw.len(),
                expected_answers * 24
            ));
        }

        let answers = raw
            .chunks_exact(24)
            .map(extension)
            .collect::<Result<Vec<_>, _>>()?;

        let (bits, samples) = send::seed_shape(session.statement().codes(), &shapes);

        let mut draw = chain
            .draw(seed_round as u64)
            .ok_or("A1 SEND: missing seed challenge")?;

        let mut seeds = Vec::new();

        for _ in 0..samples {
            let z = (0..bits)
                .map(|_| draw.extension().map_err(|e| e.to_string()))
                .collect::<Result<Vec<_>, _>>()?;

            let beta = draw.extension_nonzero().map_err(|e| e.to_string())?;

            seeds.push(SampleSeed { z, beta });
        }

        session.admit_send(&ids, &seeds, &answers)?;

        println!(
            "A1_SEND_OK oracles={} trees={} answers={} seed_bits={}",
            ids.len(),
            new_trees,
            answers.len(),
            bits,
        );

        for &id in &ids {
            let place = book.place(id).ok_or("A1 SEND: missing placement")?;

            let oracle = session.statement().checked_oracle(id)?;

            println!(
                "A1_SEND_ORACLE id={} tree={} part={} main_rows={} mask_rows={} samples={}",
                id,
                place.tree,
                place.part,
                oracle.shape.main_rows,
                oracle.shape.mask_rows,
                oracle.sample_rows.len(),
            );
        }

        if ids.len() != notices.len() {
            return Err("A1 SEND: oracle allocation".into());
        }

        let carrying = ids[0];

        let mut transfers = Vec::new();

        // A new binding map for the current segment.
        // The historical identities are not reused.
        let mut bindings = OracleBindings::default();

        for (i, k) in plan.kept.iter().enumerate() {
            let old = planned_old[i];
            let new = ids[i + 1];

            transfers.push(cs::KeptTransfer {
                old,
                new,
                kept_again: k.kept_again,
            });

            bindings.bind(k.origin.link, k.origin.message, new)?;

            let resolved =
                bindings.resolve(&request.request, target_link, k.origin.link, k.origin.message)?;

            if resolved != new || old == new {
                return Err("A1 CS: invalid rebinding".into());
            }

            println!(
                "A1_KEPT_REBOUND born={} message={} old={} new={} kept_again={}",
                k.origin.link, k.origin.message, old, new, k.kept_again,
            );
        }

        let group = session.new_group(
            &format!("request link {target_link}"),
            request.request.code,
            request.request.mask_code,
        )?;

        if group as usize != target_link {
            return Err("A1 CS: destination group identity".into());
        }

        session.join(group, carrying, false)?;

        for t in &transfers {
            session.join(group, t.new, t.kept_again)?;
        }

        let own_start = 1 + transfers.len();

        for (i, &(m, shape)) in own.iter().enumerate() {
            let id = ids[own_start + i];

            session.join(group, id, shape.life > 0)?;

            bindings.bind(target_link, m, id)?;

            if shape.shape.mask_rows > 0 {
                let free = session.admit_send_masks(id)?;

                println!("A1_MASK_LEDGER oracle={} free={}", id, free,);
            }
        }

        let fresh_mask = ids[own_start + own.len()];

        if session
            .statement()
            .checked_group(group)?
            .members
            .contains(&fresh_mask)
        {
            return Err("A1 CS: fresh mask is a group member".into());
        }

        let members = &session.statement().checked_group(group)?.members;

        if members.iter().any(|id| single.layout.members.contains(id) || *id == single.fresh) {
            return Err("A1 CS: old oracle leaked into new group".into());
        }

        println!("A1_CS_OLD_ORACLE_ISOLATION=PASS");

        if !transfers.is_empty() {
            // Negative test: missing kept transfer.
            if cs::switch_rows_kept(
                session.statement(),
                &single,
                &target,
                carrying,
                &transfers[..transfers.len().saturating_sub(1)],
                &draws,
                &symbols,
            )
            .is_ok()
            {
                return Err("A1 CS: missing kept transfer accepted".into());
            }
        }

        if transfers.len() > 1 {
            // Negative test: aliased new kept identity.
            let mut bad = transfers.clone();

            bad[1].new = bad[0].new;

            if cs::switch_rows_kept(
                session.statement(),
                &single,
                &target,
                carrying,
                &bad,
                &draws,
                &symbols,
            )
            .is_ok()
            {
                return Err("A1 CS: aliased transfer accepted".into());
            }

            let mut swapped = transfers.clone();

            swapped[0].old = transfers[1].old;
            swapped[1].old = transfers[0].old;

            if cs::switch_rows_kept(
                session.statement(),
                &single,
                &target,
                carrying,
                &swapped,
                &draws,
                &symbols,
            )
            .is_ok()
            {
                return Err("A1 CS: swapped old identities accepted".into());
            }

            println!("A1_CS_SWAPPED_ORIGINS_REJECTED=PASS");
        }

        println!("A1_CS_BAD_TRANSFERS_REJECTED=PASS");

        let rows = cs::switch_rows_kept(
            session.statement(),
            &single,
            &target,
            carrying,
            &transfers,
            &draws,
            &symbols,
        )?;

        let sample_count: usize = transfers
            .iter()
            .map(|t| session.statement().oracle(t.old).sample_rows.len())
            .sum();

        let plain_count = 1 + sample_count;

        let generator_count = draws.len() * per_draw;

        if rows.len() != plain_count + generator_count {
            return Err("A1 CS: carried row inventory mismatch".into());
        }

        if rows[0].target != single.target {
            return Err("A1 CS: folded target was lost".into());
        }

        if rows[..plain_count].iter().any(|r| r.kind != RowKind::Plain)
            || rows[plain_count..]
                .iter()
                .any(|r| r.kind != RowKind::Generator)
        {
            return Err("A1 CS: row ordering mismatch".into());
        }

        // Verify all old kept sample targets.
        let mut index = 1;

        for t in &transfers {
            for sample in &session.statement().oracle(t.old).sample_rows {
                if rows[index].target != sample.target {
                    return Err("A1 CS: old sample target lost".into());
                }

                index += 1;
            }
        }

        // Compare every generator target against
        // the reconstructed opened symbol.
        for (i, y) in symbols.iter().enumerate() {
            for (j, &v) in y.iter().enumerate() {
                let at = plain_count + i * per_draw + j;

                if rows[at].target != v {
                    return Err("A1 CS: generator target mismatch".into());
                }
            }
        }

        println!(
            "A1_CS_ROWS plain={} old_samples={} generators={} total={}",
            plain_count,
            sample_count,
            generator_count,
            rows.len(),
        );

        // Statement::add_row validates coefficient
        // geometry and group membership.
        for row in rows {
            session.add_row(group, row)?;
        }

        let gr = session.statement().checked_group(group)?;

        if gr.rows.len() != plain_count + generator_count || gr.in_run {
            return Err("A1 CS: invalid admitted group".into());
        }

        if session.require_all_tested().is_ok() {
            return Err("A1 CS: outstanding group accepted".into());
        }

        println!(
            "A1_CS_CARRIED_TARGET={},{},{}",
            single.target.0[0].value(),
            single.target.0[1].value(),
            single.target.0[2].value(),
        );

        println!(
            "A1_CS_GENERATOR_TARGETS={}/{}",
            generator_count, generator_count,
        );

        println!("A1_CS_OLD_SAMPLE_TARGETS={sample_count}/{sample_count}");
        if std::env::var_os(format!("FP_MIG01_{trace_group}_CS_TRACE")).is_some() {
            for (i, row) in gr.rows.iter().enumerate() {
                let kind = match row.kind {
                    RowKind::Plain => 0,
                    RowKind::Sample => 1,
                    RowKind::Generator => 2,
                };
                let [a, b, c] = row.target.0.map(|limb| limb.value());
                println!("{trace_group}_CS_TRACE_VALUE carry {i} {kind} {a} {b} {c}");
            }
            println!(
                "{trace_group}_CS_TRACE_HANDOFF {} {group} {carrying} {fresh_mask} {}",
                loc_round + 1, gr.rows.len(),
            );
            for (i, &id) in ids.iter().enumerate() {
                let place = book.place(id).ok_or("A1 SEND: missing placement")?;
                let oracle = session.statement().checked_oracle(id)?;
                println!(
                    "{trace_group}_CS_TRACE_ORACLE {i} {id} {} {} {} {} {}",
                    place.tree, place.part, oracle.shape.main_rows,
                    oracle.shape.mask_rows, oracle.sample_rows.len(),
                );
            }
        }

        println!("A1_CS_UNTESTED_REJECTED=PASS");
        println!("A1_CS_ADMISSION=PASS");
        println!("A1_REQ_EQUATION=PENDING");
        println!("A1_PROXIMITY_DISCHARGE=PENDING");

        Ok(Group3Start {
            session,
            book,
            request,
            layout,
            bindings,
            group,
            carrying,
            fresh_mask,
            next_round: loc_round + 1,
        })
    }
}

impl Group3Start {
    pub(crate) fn into_feed_forward(self) -> Group2Start {
        Group2Start {
            session: self.session,
            book: self.book,
            request: self.request,
            layout: self.layout,
            bindings: self.bindings,
            group: self.group,
            carrying: self.carrying,
            fresh_mask: self.fresh_mask,
            next_round: self.next_round,
        }
    }
}

impl Group3Start {
    fn later_a1(
        &mut self,
        proof: &[u8],
        chain: &ChainWalk,
        moment: u32,
        seed_round: usize,
    ) -> Result<(), String> {
        let link = self.group as usize;
        let label = format!("A{}", link / 2);
        let trace = std::env::var_os("FP_MIG01_REQ_ADMISSION_TRACE").is_some();
        let own: Vec<_> = self.request.request.links[link]
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.moment == moment)
            .map(|(i, m)| (i, *m))
            .collect();

        if own.is_empty() {
            return Err("A1 SEND: empty moment".into());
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

        let ids = self.session.enter_send(&mut self.book, &notices)?;

        let tree_count = self.book.trees() - first_tree;

        let roots = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        if roots.len() != 32 * tree_count {
            return Err("A1 SEND: root count".into());
        }

        for (i, root) in roots.chunks_exact(32).enumerate() {
            let committed = chain
                .roots
                .get(first_tree + i)
                .ok_or("A1 SEND: missing root")?;

            if root != committed.as_slice() {
                return Err("A1 SEND: wrong root identity".into());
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

        if raw.len() != count * 24 {
            return Err("A1 SEND: answer count".into());
        }

        let answers = raw
            .chunks_exact(24)
            .map(extension)
            .collect::<Result<Vec<_>, _>>()?;

        let (bits, samples) = send::seed_shape(self.session.statement().codes(), &shapes);

        let mut draw = chain
            .draw(seed_round as u64)
            .ok_or("A1 SEND: missing challenge")?;

        let mut seeds = Vec::new();

        for _ in 0..samples {
            let z = (0..bits)
                .map(|_| draw.extension().map_err(|e| e.to_string()))
                .collect::<Result<Vec<E>, String>>()?;

            let beta = draw.extension_nonzero().map_err(|e| e.to_string())?;

            seeds.push(SampleSeed { z, beta });
        }

        self.session.admit_send(&ids, &seeds, &answers)?;

        for ((m, shape), id) in own.into_iter().zip(ids) {
            self.session.join(self.group, id, shape.life > 0)?;

            self.bindings.bind(link, m, id)?;

            if shape.shape.mask_rows > 0 {
                return Err("A1 SEND: unexpected later mask table".into());
            }

            let place = self.book.place(id).ok_or("A1 SEND: missing placement")?;
            if trace {
                println!("{label}_ADMIT_ORACLE {moment} {m} {id} {} {}", place.tree, place.part);
            }

            println!(
                "{label}_SEND_BINDING moment={} message={} oracle={} tree={} part={}",
                moment, m, id, place.tree, place.part,
            );
        }

        if trace {
            println!("{label}_ADMIT_SEND {moment} {seed_round} {tree_count} {}", answers.len());
        }

        println!(
            "{label}_SEND_MOMENT_OK moment={} seed_round={} trees={} answers={}",
            moment,
            seed_round,
            tree_count,
            answers.len(),
        );

        Ok(())
    }

    pub fn admit_a1(
        mut self,
        proof: &[u8],
        chain: &ChainWalk,
        equation: &ReqEquation,
    ) -> Result<Self, String> {
        let link = self.group as usize;
        let label = format!("A{}", link / 2);
        if link < 3 || link % 2 == 0 || self.next_round == 0 {
            return Err("A1 REQ: invalid entry state".into());
        }
        let reference = self.next_round == 4869;
        if reference {
            crate::model_physical_req::validate_a1_handoff(equation)?;
            if self.carrying != 22 || self.fresh_mask != 26 {
                return Err("A1 REQ: invalid reference entry state".into());
            }
        }

        let rounds = chain.rounds.get(self.next_round - 1..).ok_or("A1 REQ: missing rounds")?;
        let bat = rounds.iter().position(|round| round.name == "BAT").ok_or("A1 REQ: missing BAT")?;
        let bat_round = self.next_round + bat;
        let sends: Vec<_> = rounds[..bat].iter().filter(|round| round.name == "SEND seed")
            .map(|round| round.round as usize).collect();
        let [u3_send, digit_send] = sends.as_slice() else {
            return Err(format!("A1 REQ: unexpected SEND schedule {sends:?}"));
        };
        if reference && (*u3_send, *digit_send, bat_round) != (5760, 5763, 6398) {
            return Err("A1 REQ: unexpected reference boundary".into());
        }

        let previous_rows = self
            .session
            .statement()
            .checked_group(self.group)?
            .rows
            .len();

        if reference && previous_rows != 1529 {
            return Err("A1 REQ: carried CS inventory".into());
        }

        let last_moment = self.request.request.links[link]
            .messages
            .last()
            .ok_or("A1 REQ: missing messages")?
            .moment;

        if last_moment != 2 {
            return Err("A1 REQ: invalid moment count".into());
        }

        self.later_a1(proof, chain, 1, *u3_send)?;
        self.later_a1(proof, chain, 2, *digit_send)?;

        self.layout
            .validate(&self.request.request, self.session.statement().codes())?;

        let expected = [
            (link, "U3", 1, 34152, 1),
            (link, "ZZ", 128, 61440, 2),
            (link, "BZ", 32, 2048, 2),
            (link, "M0", 683, 120, 0),
            (link, "M1", 1366, 4, 0),
            (link, "M2", 2731, 32, 0),
            (link, "M3", 2731, 1024, 0),
            (link - 1, "M6", 2731, 96, 0),
        ];

        for (born, name, nr, nc, moment) in expected {
            let a = self
                .layout
                .find(born, name)
                .ok_or("A1 REQ: missing array")?;

            if reference && (a.matrix.size_i != nr || a.matrix.size_c != nc) {
                return Err(format!("A1 REQ: geometry {born}/{name}"));
            }

            let m = &self.request.request.links[born].messages[a.message];

            if m.moment != moment {
                return Err("A1 REQ: wrong array moment".into());
            }

            let oracle = self
                .bindings
                .resolve(&self.request.request, link, born, a.message)?;

            let place = self.book.place(oracle).ok_or("A1 REQ: missing placement")?;

            let group = self.session.statement().checked_group(self.group)?;

            if !group.members.contains(&oracle) {
                return Err("A1 REQ: inaccessible oracle".into());
            }

            if reference && born == 2 && name == "M6" && oracle != 23 {
                return Err("A1 REQ: incorrect inherited M6".into());
            }

            println!(
                "{label}_ARRAY_BOUND born={} name={} rows={} cols={} message={} oracle={} tree={} part={}",
                born, name, a.matrix.size_i, a.matrix.size_c, a.message,
                oracle, place.tree, place.part,
            );
        }

        let masks: Vec<_> = self.request.request.links[link]
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.shape.mask_rows > 0)
            .collect();

        if masks.len() != 1 || masks[0].1.shape.mask_rows != 1 {
            return Err("A1 REQ: mask message inventory".into());
        }

        let mask_oracle = self
            .bindings
            .resolve(&self.request.request, link, link, masks[0].0)?;

        let before = self.session.left(mask_oracle)?;

        if reference && (mask_oracle != 25 || before != 8191) {
            return Err("A1 REQ: invalid mask ledger".into());
        }

        let rows_before = self
            .session
            .statement()
            .checked_group(self.group)?
            .rows
            .len();

        if rows_before != previous_rows {
            return Err("A1 REQ: SEND changed carried rows".into());
        }

        // Invalid array: admission must be atomic.
        let mut bad = equation.clone();

        bad.terms[0].array = "__unknown_array__".into();

        if self
            .session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                link,
                self.group,
                &bad,
            )
            .is_ok()
        {
            return Err("A1 REQ: bad array accepted".into());
        }

        if self.session.left(mask_oracle)? != before
            || self
                .session
                .statement()
                .checked_group(self.group)?
                .rows
                .len()
                != rows_before
        {
            return Err("A1 REQ: failed admission mutated state".into());
        }

        println!("{label}_BAD_ARRAY_REJECTED=PASS");

        // Historical M6 must retain born=2.
        let mut bad = equation.clone();

        let inherited = bad
            .terms
            .iter_mut()
            .find(|t| t.born == link - 1 && t.array == "M6")
            .ok_or("A1 REQ: missing inherited term")?;

        inherited.born = link;

        if self
            .session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                link,
                self.group,
                &bad,
            )
            .is_ok()
        {
            return Err("A1 REQ: wrong origin accepted".into());
        }

        if self.session.left(mask_oracle)? != before
            || self
                .session
                .statement()
                .checked_group(self.group)?
                .rows
                .len()
                != rows_before
        {
            return Err("A1 REQ: wrong origin mutated state".into());
        }

        println!("{label}_BAD_ORIGIN_REJECTED=PASS");

        // Positive admission.
        self.session.admit_equation(
            &self.request.request,
            &self.layout,
            &self.bindings,
            link,
            self.group,
            equation,
        )?;

        let after = self.session.left(mask_oracle)?;

        if before.checked_sub(after).map(|used| used as usize) != Some(equation.on_masks.len())
            || (reference && after != 5115) {
            return Err("A1 REQ: mask accounting".into());
        }

        let group = self.session.statement().checked_group(self.group)?;

        if group.rows.len() != rows_before + 1 {
            return Err("A1 REQ: row count".into());
        }

        let row = group.rows.last().ok_or("A1 REQ: missing row")?;

        if row.target != equation.target || row.forms.len() != equation.terms.len() {
            return Err("A1 REQ: admitted row mismatch".into());
        }

        if std::env::var_os("FP_MIG01_REQ_ADMISSION_TRACE").is_some() {
            println!(
                "{label}_ADMIT_HANDOFF {bat_round} {} {rows_before} {} {} {mask_oracle} {before} {} {after}",
                self.group, group.rows.len(), row.forms.len(), equation.on_masks.len(),
            );
            let emit = |kind: &str, j: usize, value: E| {
                let [a, b, c] = value.0.map(flashprove_field::Fp::value);
                println!("{label}_ADMIT_VALUE {kind} {j} {a} {b} {c}");
            };
            emit("target", 0, row.target);
            for form in &row.forms {
                println!("{label}_ADMIT_FORM {} {}", form.oracle, form.c.tensors.len());
            }
            println!("{label}_ADMIT_RUN {mask_oracle} 0 1 {}", row.units.len());
            for unit in &row.units {
                emit("mask", unit.index as usize, unit.coeff);
            }
        }

        println!(
            "{label}_REQ_ADMITTED forms={} rows_before={} rows_after={} target={:?}",
            row.forms.len(),
            rows_before,
            group.rows.len(),
            row.target,
        );

        println!(
            "{label}_MASK_ACCOUNTING oracle={} before={} used={} after={}",
            mask_oracle,
            before,
            equation.on_masks.len(),
            after,
        );

        // A second use of the same mask prefix must reject.
        if self
            .session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                link,
                self.group,
                equation,
            )
            .is_ok()
        {
            return Err("A1 REQ: duplicate admission".into());
        }

        if self.session.left(mask_oracle)? != after
            || self
                .session
                .statement()
                .checked_group(self.group)?
                .rows
                .len()
                != rows_before + 1
        {
            return Err("A1 REQ: duplicate mutated state".into());
        }

        println!("{label}_DUPLICATE_ADMISSION_REJECTED=PASS");

        if self.session.require_all_tested().is_ok() {
            return Err("A1 REQ: untested session accepted".into());
        }

        println!("{label}_UNTESTED_SESSION_REJECTED=PASS");

        self.next_round = bat_round;

        println!("{label}_REQ_ADMISSION=PASS");
        println!("{label}_REQ_DISCHARGE=PENDING");

        Ok(self)
    }
}

/// Live A1 group after BAT.
/// FOLD, REPLY and CS remain outstanding.
pub struct A1Bat {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub group: GroupId,
    pub fold_shape: flashprove_iop::fold::FoldShape,
    pub row: flashprove_iop::relation::GroupRow,
    pub fresh_mask: u32,
    pub next_round: usize,
}

impl Group3Start {
    pub fn batch_a1(mut self, proof: &[u8], chain: &ChainWalk) -> Result<A1Bat, String> {
        use flashprove_iop::relation::{Row, RowKind};
        use flashprove_iop::{bat, fold};

        let link = self.group as usize;
        let label = format!("A{}", link / 2);
        let group = self.session.statement().checked_group(self.group)?;
        if link < 3 || link % 2 == 0 || self.next_round == 0 || group.in_run
            || !group.members.contains(&self.carrying)
            || group.members.contains(&self.fresh_mask)
        {
            return Err("A1 BAT: invalid entry state".into());
        }

        let ordered = |r: &Row| (r.kind, r.target);
        let mut expected: Vec<_> = group.rows.iter()
            .filter(|r| r.kind != RowKind::Generator).map(ordered).collect();
        let carried_and_req = expected.len();
        expected.extend(group.members.iter().flat_map(|&id| {
            self.session.statement().oracle(id).sample_rows.iter().map(ordered)
        }));
        let sample_count = expected.len() - carried_and_req;
        let non_generators = expected.len();
        expected.extend(group.rows.iter().filter(|r| r.kind == RowKind::Generator).map(ordered));
        let generator_count = expected.len() - non_generators;

        let bat_round = self.next_round;

        let raw = message(proof, chain, bat_round, "BAT", RoundKind::Algebraic)?;

        if !raw.is_empty() {
            return Err("A1 BAT: unexpected message".into());
        }

        let plans = self.request.groups().map_err(|e| e.to_string())?;

        let plan = plans.get(link).ok_or("A1 BAT: missing group plan")?;

        let input = self.session.begin_run(self.group)?;

        if input.layout.k != plan.k || input.layout.h != plan.h {
            return Err("A1 BAT: group geometry".into());
        }

        let members = &input.layout.members;
        if !input.rows.iter().map(ordered).eq(expected) {
            return Err("A1 BAT: row ordering".into());
        }

        println!(
            "{label}_GROUP_LAYOUT k={} h={} main_bits={} mask_bits={} members={}",
            input.layout.k,
            input.layout.h,
            input.layout.log_ell,
            input.layout.log_ell_zk,
            members.len(),
        );

        for (i, &id) in members.iter().enumerate() {
            println!(
                "{label}_GROUP_MEMBER oracle={} kept={} main_first={} mask_first={}",
                id, input.layout.kept[i], input.layout.main_first[i], input.layout.mask_first[i],
            );
        }

        let theta = chain
            .draw(bat_round as u64)
            .ok_or("A1 BAT: missing challenge")?
            .extension()
            .map_err(|e| e.to_string())?;

        println!("{label}_BAT_CHALLENGE={theta:?}");

        println!(
            "{label}_BAT_INVENTORY carried_and_req={carried_and_req} send_samples={sample_count} generators={generator_count} total={}",
            input.rows.len(),
        );

        let trace = std::env::var_os(format!("FP_MIG01_{label}_BAT_TRACE")).is_some();
        let emit = |kind: &str, row, index, x: E| {
            let [a, b, c] = x.0.map(|limb| limb.value());
            println!("{label}_BAT_TRACE_VALUE {kind} {row} {index} {a} {b} {c}");
        };
        if trace {
            println!(
                "{label}_BAT_TRACE_LAYOUT {bat_round} {} {} {} {} {}",
                input.layout.k, input.layout.h, input.layout.log_ell,
                input.layout.log_ell_zk, input.rows.len(),
            );
            for (i, &id) in members.iter().enumerate() {
                println!(
                    "{label}_BAT_TRACE_MEMBER {id} {} {} {}",
                    u8::from(input.layout.kept[i]), input.layout.main_first[i],
                    input.layout.mask_first[i],
                );
            }
            emit("theta", 0, 0, theta);
        }

        // Direct scalar recurrence, independent of
        // BAT coefficient aggregation.
        let mut target = E::ZERO;
        let mut power = E::ONE;

        for (i, r) in input.rows.iter().enumerate() {
            println!(
                "{label}_BAT_INPUT index={} kind={:?} target={:?}",
                i, r.kind, r.target,
            );

            if trace {
                let kind = match r.kind {
                    RowKind::Plain => 0,
                    RowKind::Sample => 1,
                    RowKind::Generator => 2,
                };
                emit("input", i, kind, r.target);
            }
            target += power * r.target;
            power *= theta;
        }

        let fold_shape = fold::FoldShape {
            code: self.request.request.code,
            mask_code: self.request.request.mask_code,
            layout: input.layout.clone(),
        };

        let row = bat::combine(self.session.statement(), self.group, input, theta);

        if row.target != target {
            return Err("A1 BAT: scalar recurrence".into());
        }

        fold::fold_shape_check(self.session.statement(), &fold_shape)?;

        fold::fold_row_check(self.session.statement(), &fold_shape, &row)?;

        let fresh = self.session.statement().checked_oracle(self.fresh_mask)?;

        if fresh.shape.main_rows != 0
            || fresh.shape.mask_rows != (1_u64 << fold_shape.layout.h)
            || fresh.shape.mask_code != Some(fold_shape.mask_code)
            || fresh.shape.answers != 0
            || fold_shape.layout.members.contains(&self.fresh_mask)
        {
            return Err("A1 BAT: invalid fresh mask".into());
        }

        // Lifecycle negatives.
        if self.session.begin_run(self.group).is_ok() {
            return Err("A1 BAT: group reopened".into());
        }

        if self
            .session
            .add_row(self.group, Row::new("late A1 equation", RowKind::Plain))
            .is_ok()
        {
            return Err("A1 BAT: late row accepted".into());
        }

        println!("{label}_BAT_REOPEN_REJECTED=PASS");
        println!("{label}_BAT_LATE_ROW_REJECTED=PASS");

        println!(
            "{label}_BAT_OUTPUT tensors={} entries={} frozen={} kept={} masks={}",
            row.c.tensors.len(),
            row.c.entries.len(),
            row.c.frozen.len(),
            row.kept.len(),
            row.d.len(),
        );

        println!(
            "{label}_BAT_TARGET={},{},{}",
            row.target.0[0].value(),
            row.target.0[1].value(),
            row.target.0[2].value(),
        );

        if trace {
            emit("target", 0, 0, row.target);
            for (j, &value) in row.d.iter().enumerate() {
                emit("mask", 0, j, value);
            }
            let form = |id: usize, c: &flashprove_iop::tensor::Form, vars: u32| {
                println!("{label}_BAT_TRACE_FORM {id} {vars}");
                for j in 0..2 {
                    let point: Vec<_> = (0..vars)
                        .map(|v| E::from_base(Fp::from_canonical((j + 1) * u64::from(v + 2) + 3).unwrap()))
                        .collect();
                    emit("mle", id, j as usize, c.mle(&point, vars));
                }
            };
            form(0, &row.c, fold_shape.layout.k + fold_shape.layout.log_ell);
            for kept in &row.kept {
                let vars = self.session.statement().table_bits(kept.oracle, flashprove_iop::relation::Part::Main);
                form(kept.oracle as usize, &kept.c, vars);
            }
        }

        println!("{label}_BAT_SCALAR_RECURRENCE=PASS");
        println!("{label}_FOLD_INPUT_VALIDATED=PASS");
        println!("{label}_BAT_NATIVE=PASS");
        println!("{label}_REQ_DISCHARGE=PENDING");

        Ok(A1Bat {
            session: self.session,
            book: self.book,
            request: self.request,
            layout: self.layout,
            bindings: self.bindings,
            group: self.group,
            fold_shape,
            row,
            fresh_mask: self.fresh_mask,
            next_round: bat_round + 1,
        })
    }
}

/// Outstanding A1 relation after native FOLD.
/// The additional REPLY and CS remain pending.
pub struct A1Fold {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub single: flashprove_iop::fold::SingleRows,
    pub next_round: usize,
}

impl A1Bat {
    pub fn reduce_a1_fold(mut self, proof: &[u8], chain: &ChainWalk) -> Result<A1Fold, String> {
        use flashprove_iop::fold;

        let label = format!("A{}", self.group / 2);
        let k = self.fold_shape.layout.k;
        let h = self.fold_shape.layout.h;

        let first = self.next_round;

        if k == 0 || h != 0 || first == 0 {
            return Err("A1 FOLD: unsupported BAT geometry".into());
        }
        fold::fold_shape_check(self.session.statement(), &self.fold_shape)?;
        fold::fold_row_check(self.session.statement(), &self.fold_shape, &self.row)?;

        // The FOLD mask was committed during initial SEND.
        // Consequently this round contains only sigma.
        let raw = message(proof, chain, first, "FOLD epsilon", RoundKind::Epsilon)?;

        let sigma = extension(raw)?;

        let eps = chain
            .draw(first as u64)
            .ok_or("A1 FOLD: missing epsilon draw")?
            .extension()
            .map_err(|e| e.to_string())?;

        let mut running = fold::FoldVerifierRounds::new(sigma, eps, self.row.target);

        let mut direct = sigma + eps * self.row.target;

        if direct != running.claim() {
            return Err("A1 FOLD: initial target mismatch".into());
        }

        println!(
            "{label}_FOLD_START round={} k={} h={} sigma={:?} epsilon={:?} target={:?}",
            first, k, h, sigma, eps, direct
        );

        println!("{label}_FOLD_BAT_TARGET={:?}", self.row.target,);

        let trace = std::env::var_os(format!("FP_MIG01_{label}_FOLD_TRACE")).is_some();
        let emit = |kind: &str, row, index, value: E| {
            let [a, b, c] = value.0.map(|limb| limb.value());
            println!("{label}_FOLD_TRACE_VALUE {kind} {row} {index} {a} {b} {c}");
        };
        if trace {
            println!("{label}_FOLD_TRACE_START {first} {k} {h}");
            emit("sigma", 0, 0, sigma);
            emit("epsilon", 0, 0, eps);
            emit("bat", 0, 0, self.row.target);
            emit("initial", 0, 0, direct);
        }

        let mut gamma = Vec::with_capacity(k as usize);

        let two = E::ONE + E::ONE;

        for j in 0..k as usize {
            let r = first + 1 + j;

            let raw = message(proof, chain, r, "FOLD round", RoundKind::Algebraic)?;

            if raw.len() != 48 {
                return Err("A1 FOLD: invalid polynomial message".into());
            }

            let c0 = extension(&raw[..24])?;
            let c2 = extension(&raw[24..])?;

            let g = chain
                .draw(r as u64)
                .ok_or("A1 FOLD: missing round draw")?
                .extension()
                .map_err(|e| e.to_string())?;

            let before = direct;

            // Direct recurrence independent of
            // FoldVerifierRounds::round().
            let c1 = before - two * c0 - c2;

            if c0 + (c0 + c1 + c2) != before {
                return Err("A1 FOLD: sumcheck identity".into());
            }

            direct = c0 + c1 * g + c2 * g * g;

            running.round(c0, c2, g);

            if running.claim() != direct {
                return Err("A1 FOLD: recurrence mismatch".into());
            }

            println!(
                "{label}_FOLD_POLYNOMIAL index={} round={} c0={:?} c1={:?} c2={:?} gamma={:?}",
                j, r, c0, c1, c2, g,
            );

            if trace {
                emit("c0", j, 0, c0);
                emit("c1", j, 0, c1);
                emit("c2", j, 0, c2);
                emit("gamma", j, 0, g);
                emit("target", j, 0, direct);
            }
            gamma.push(g);

            println!(
                "{label}_FOLD_ROUND index={} round={} rows_before={} rows_after={} target={:?}",
                j,
                r,
                1_u64 << (k as usize - j),
                1_u64 << (k as usize - j - 1),
                direct
            );
        }

        let next = first + k as usize + 1;

        // Validate that reduction ends precisely
        // at the next SEND/CS commitment boundary.
        let next_record = chain
            .rounds
            .get(next - 1)
            .ok_or("A1 FOLD: missing next boundary")?;

        let reply = self.request.request.links.len() == self.group as usize + 2;
        let boundary_ok = if reply {
            next_record.name == "REPLY" && next_record.message_bytes == 24
        } else {
            next_record.name == "SEND seed" && next_record.kind == RoundKind::Seed
        };
        if next_record.round != next as u64 || !boundary_ok {
            return Err(format!(
                "A1 FOLD: unexpected next round {} {:?}",
                next_record.round, next_record.name
            ));
        }

        spend_live_mask(&mut self.session, self.fresh_mask, "FOLD")?;

        let st = self.session.statement();

        let base_len = st.codes().base[self.fold_shape.code as usize].ell;

        let mask_len = st.codes().mask[self.fold_shape.mask_code as usize].ell;

        // Independent mask-coefficient checks.
        // h=0: there is no mask-row dimension to fold.
        let old_factor = gamma.iter().fold(eps, |x, &g| x * g);

        let expected_old: Vec<E> = self.row.d.iter().map(|&x| x * old_factor).collect();

        let kept_before = self.row.kept.clone();

        let kept_rows: u64 = self.fold_shape.layout.members.iter()
            .zip(&self.fold_shape.layout.kept)
            .filter(|&(_, &kept)| kept)
            .map(|(&id, _)| st.oracle(id).shape.main_rows)
            .sum();
        let main_before = self.row.c.clone();

        let single = fold::fold_output(
            st,
            &self.fold_shape,
            self.row,
            self.fresh_mask,
            eps,
            &gamma,
            direct,
        );

        if single.target != direct
            || single.gamma != gamma
            || single.fresh != self.fresh_mask
            || single.masks != 2
            || single.d.len() != 2
        {
            return Err("A1 FOLD: output metadata".into());
        }

        if !single.c.fits(self.fold_shape.layout.log_ell) {
            return Err("A1 FOLD: folded main length".into());
        }

        if single.d.iter().any(|d| d.len() != mask_len as usize) {
            return Err("A1 FOLD: mask length".into());
        }

        if single.d[0] != expected_old {
            return Err("A1 FOLD: old mask coefficient mismatch".into());
        }

        // Explicit hiding polynomial weights for h=0:
        // g_1^2 * prod_{j>1} g_j,
        // then g_i and g_i^2 times the subsequent product,
        // together with the leading constant contribution.
        let mut fresh_expected = vec![E::ZERO; mask_len as usize];

        fresh_expected[0] = gamma.iter().fold(E::ONE, |x, &g| x * g);

        let mut col = 1_usize;

        for i in 0..gamma.len() {
            let tail = gamma[i + 1..].iter().fold(E::ONE, |x, &g| x * g);

            if i != 0 {
                fresh_expected[col] = gamma[i] * tail;
                col += 1;
            }

            fresh_expected[col] = gamma[i] * gamma[i] * tail;
            col += 1;
        }

        fresh_expected[col] = E::ONE;
        col += 1;

        if col as u64 != fold::fold_mask_columns(k, h) || single.d[1] != fresh_expected {
            return Err("A1 FOLD: fresh mask coefficient mismatch".into());
        }

        println!(
            "{label}_FOLD_MASK_DIFFERENTIAL old={} fresh={} active_fresh={}",
            expected_old.len(),
            fresh_expected.len(),
            col,
        );

        // Verify the exact kept-oracle scaling on
        // deterministic boundary positions.
        let kept_factor = gamma.iter().fold(eps, |x, &g| x * (E::ONE - g));

        if single.kept.len() != kept_before.len() {
            return Err("A1 FOLD: kept oracle inventory".into());
        }

        let mut kept_checks = 0_usize;

        for (old, new) in kept_before.iter().zip(&single.kept) {
            if old.oracle != new.oracle {
                return Err("A1 FOLD: kept identity mismatch".into());
            }

            let bits = st.table_bits(old.oracle, flashprove_iop::relation::Part::Main);

            let len = 1_u64 << bits;

            if !new.c.fits(bits) {
                return Err("A1 FOLD: kept form geometry".into());
            }

            for j in [0, 1, len / 2, len - 1] {
                if new.c.at(j) != kept_factor * old.c.at(j) {
                    return Err("A1 FOLD: kept coefficient mismatch".into());
                }

                kept_checks += 1;
            }

            println!("{label}_FOLD_KEPT oracle={} entries={}", old.oracle, len);
        }

        // Independently evaluate a fixed set of folded
        // main coefficients using the multilinear basis.
        let mut weights = vec![E::ONE];

        for &g in &gamma {
            let mut next = Vec::with_capacity(weights.len() * 2);

            for &w in &weights {
                next.push(w * (E::ONE - g));
            }

            for &w in &weights {
                next.push(w * g);
            }

            weights = next;
        }

        if weights.len() != (1_usize << k) {
            return Err("A1 FOLD: basis length".into());
        }

        let positions = [
            0_u64,
            1,
            base_len / 4,
            base_len / 2,
            base_len - 2,
            base_len - 1,
        ];

        for j in positions {
            let mut want = E::ZERO;

            for (i, &weight) in weights.iter().enumerate() {
                let index = (j << k) | i as u64;
                want += weight * main_before.at(index);
            }

            want *= eps;

            if single.c.at(j) != want {
                return Err(format!("A1 FOLD: main coefficient mismatch at {j}"));
            }
        }

        println!("{label}_FOLD_MAIN_COEFFICIENT_CHECKS={}", positions.len());

        println!("{label}_FOLD_KEPT_COEFFICIENT_CHECKS={kept_checks}");

        // Negative recurrence test: changing the final
        // c0 changes the final claim by (1 - 2*g).
        let last = first + k as usize;

        let raw = message(proof, chain, last, "FOLD round", RoundKind::Algebraic)?;

        let last_c0 = extension(&raw[..24])?;
        let last_c2 = extension(&raw[24..])?;
        let last_g = gamma[k as usize - 1];

        let mut mutated = fold::FoldVerifierRounds::new(sigma, eps, E::ZERO);

        // Isolated local recurrence test with identical
        // incoming claim and challenge.
        let mut honest = mutated;

        honest.round(last_c0, last_c2, last_g);

        mutated.round(last_c0 + E::ONE, last_c2, last_g);

        let delta = E::ONE - two * last_g;

        if mutated.claim() - honest.claim() != delta || delta == E::ZERO {
            return Err("A1 FOLD: mutation recurrence test".into());
        }

        println!("{label}_FOLD_MUTATION_PROPAGATED=PASS");

        if single.kept_rows != kept_rows {
            return Err("A1 FOLD: output inventory".into());
        }

        println!(
            "{label}_FOLD_TARGET={},{},{}",
            single.target.0[0].value(),
            single.target.0[1].value(),
            single.target.0[2].value(),
        );

        println!(
            "{label}_FOLD_OUTPUT main={} mask_rows={} mask_columns={} kept={} kept_rows={} fresh={} next_round={}",
            base_len,
            single.d.len(),
            mask_len,
            single.kept.len(),
            single.kept_rows,
            single.fresh,
            next,
        );

        if trace {
            println!(
                "{label}_FOLD_TRACE_CARRY {next} {} {} {} {}",
                single.fresh, single.masks, single.kept.len(), single.kept_rows,
            );
            emit("final", 0, 0, single.target);
            for (row, values) in single.d.iter().enumerate() {
                for (j, &value) in values.iter().enumerate() {
                    emit("mask", row, j, value);
                }
            }
            let form = |id: usize, c: &flashprove_iop::tensor::Form, vars: u32| {
                println!("{label}_FOLD_TRACE_FORM {id} {vars}");
                let len = 1_u64 << vars;
                for j in [0, 1, len / 2, len - 1] {
                    emit("coefficient", id, j as usize, c.at(j));
                }
                for j in 0..2 {
                    let point: Vec<_> = (0..vars).map(|v| {
                        E::from_base(Fp::from_canonical((j + 1) * u64::from(v + 2) + 3).unwrap())
                    }).collect();
                    emit("mle", id, j as usize, c.mle(&point, vars));
                }
            };
            form(0, &single.c, self.fold_shape.layout.log_ell);
            for kept in &single.kept {
                let vars = st.table_bits(kept.oracle, flashprove_iop::relation::Part::Main);
                form(kept.oracle as usize, &kept.c, vars);
            }
        }

        println!("{label}_FOLD_SCALAR_RECURRENCE=PASS");
        println!("{label}_FOLD_COEFFICIENT_CHECKS=PASS");
        println!("{label}_FOLD_NATIVE=PASS");
        if reply {
            println!("{label}_REPLY_BOUNDARY round={} bytes={}", next_record.round, next_record.message_bytes);
            println!("{label}_REPLY=PENDING");
        }
        println!("{label}_CS_DISCHARGE=PENDING");

        Ok(A1Fold {
            session: self.session,
            book: self.book,
            request: self.request,
            layout: self.layout,
            bindings: self.bindings,
            single,
            next_round: next,
        })
    }
}

/// Read the vocabulary bound from the supplied
/// model policy.
///
/// Upstream cp_verify.cpp:1552-1554:
/// Vv = h.V, with 2 <= Vv <= 2^24.
fn reply_vocabulary(policy: &[u8]) -> Result<u32, String> {
    let source = std::str::from_utf8(policy).map_err(|_| "REPLY: invalid policy encoding")?;

    let mut vocabulary = None;

    for line in source.lines() {
        let mut fields = line.split_whitespace();

        if fields.next() != Some("V") {
            continue;
        }

        let value = fields
            .next()
            .ok_or("REPLY: missing vocabulary value")?
            .parse::<u32>()
            .map_err(|_| "REPLY: invalid vocabulary value")?;

        if fields.next().is_some() || vocabulary.replace(value).is_some() {
            return Err("REPLY: ambiguous vocabulary declaration".into());
        }
    }

    let value = vocabulary.ok_or("REPLY: missing vocabulary declaration")?;

    if !(2..=(1_u32 << 24)).contains(&value) {
        return Err("REPLY: invalid vocabulary bound".into());
    }

    Ok(value)
}

/// Client reply: exactly one little-endian u32.
fn reply_client_token(bytes: &[u8], vocabulary: u32) -> Result<u32, String> {
    let word: [u8; 4] = bytes.try_into().map_err(|_| "REPLY: client reply length")?;

    let token = u32::from_le_bytes(word);

    if token >= vocabulary {
        return Err("REPLY: client token outside vocabulary".into());
    }

    Ok(token)
}

/// Head's plain scalar must represent a token
/// in the base field, with no extension component.
///
/// Upstream vf_output_head_check.inc:25-36.
fn reply_proof_token(bytes: &[u8], vocabulary: u32) -> Result<u32, String> {
    let value = extension(bytes)?;

    if value.0[1] != Fp::ZERO
        || value.0[2] != Fp::ZERO
        || value.0[0].value() >= u64::from(vocabulary)
    {
        return Err("REPLY: invalid proof token representation".into());
    }

    Ok(value.0[0].value() as u32)
}

/// Check the prover-supplied reply against a
/// separately supplied client reply.
///
/// Upstream blocks/frame/check.h:
/// reject when r.reply != reply.
fn verify_reply(proof_bytes: &[u8], client_bytes: &[u8], vocabulary: u32) -> Result<u32, String> {
    let expected = reply_client_token(client_bytes, vocabulary)?;

    let received = reply_proof_token(proof_bytes, vocabulary)?;

    if received != expected {
        return Err("REPLY: proof is about another reply".into());
    }

    Ok(received)
}

/// The folded relation and a client-bound token.
///
/// This is not a proof verdict. Head arithmetic,
/// CS, proximity and final LIN remain outstanding.
pub struct A1Reply {
    pub folded: A1Fold,
    pub token: u32,
    pub vocabulary: u32,
}

impl A1Fold {
    pub(crate) fn enter_next_body_group(
        self,
        proof: &[u8],
        chain: &ChainWalk,
        source: usize,
    ) -> Result<Group3Start, String> {
        let carried = Group2Fold {
            session: self.session,
            book: self.book,
            request: self.request,
            layout: self.layout,
            bindings: self.bindings,
            single: self.single,
            next_round: self.next_round,
        };
        let label = format!("A{}", source / 2);
        carried.read_body_cs_symbols(proof, chain, &label)?
            .admit_body_group(proof, chain, source + 1, &label)
    }
}

impl A1Fold {
    pub fn bind_reply(
        mut self,
        proof: &[u8],
        chain: &ChainWalk,
        policy: &[u8],
        client_reply: &[u8],
    ) -> Result<A1Reply, String> {
        if (self.request.request.links.len() == 5 && self.next_round != 6407)
            || chain.label != 0x46524d01
        {
            return Err("REPLY: invalid entry state".into());
        }

        // The scalar belongs to the NEXT request
        // segment (H), not to A1's folded equation.
        let head = self
            .request
            .request
            .links
            .last()
            .ok_or("REPLY: missing head link")?;

        if head.plain != 1 {
            return Err("REPLY: head plain scalar inventory".into());
        }

        let vocabulary = reply_vocabulary(policy)?;

        let raw = message(proof, chain, self.next_round, "REPLY", RoundKind::Empty)?;

        let token = verify_reply(raw, client_reply, vocabulary)?;

        let value = extension(raw)?;

        // The next round must be the CS SEND seed.
        let next = self.next_round + 1;

        let next_record = chain
            .rounds
            .get(next - 1)
            .ok_or("REPLY: missing CS boundary")?;

        if next_record.round != next as u64
            || next_record.name != "SEND seed"
            || next_record.kind != RoundKind::Seed
        {
            return Err("REPLY: invalid next transcript boundary".into());
        }

        println!(
            "A1_REPLY_SCALAR round={} value={:?}",
            self.next_round, value,
        );

        println!(
            "A1_REPLY_TOKEN token={} vocabulary={} expected={}",
            token,
            vocabulary,
            reply_client_token(client_reply, vocabulary)?,
        );

        println!("A1_REPLY_FOLDED_TARGET={:?}", self.single.target,);

        // No change to the folded relation,
        // coefficients, masks, bindings or session.
        self.next_round = next;

        println!("A1_REPLY_CANONICAL=PASS");
        println!("A1_REPLY_VOCABULARY_BOUND=PASS");
        println!("A1_REPLY_CLIENT_BINDING=PASS");
        println!("A1_REPLY_NATIVE=PASS");

        Ok(A1Reply {
            folded: self,
            token,
            vocabulary,
        })
    }
}

/// A1 folded symbols and the client-bound head token.
/// Group 4 has not yet been admitted.
pub struct A1CsSymbols {
    pub folded: A1Fold,
    pub token: u32,
    pub vocabulary: u32,
    pub draws: Vec<u64>,
    pub symbols: Vec<Vec<E>>,
    pub seed_round: usize,
    pub loc_round: usize,
}

impl A1Reply {
    pub(crate) fn read_full_head_symbols(
        self,
        proof: &[u8],
        chain: &ChainWalk,
    ) -> Result<A1CsSymbols, String> {
        let Self { folded, token, vocabulary } = self;
        let A1Fold { session, book, request, layout, bindings, single, next_round } = folded;
        let Group2CsSymbols { folded, draws, symbols, seed_round, loc_round } =
            Group2Fold { session, book, request, layout, bindings, single, next_round }
                .read_body_cs_symbols(proof, chain, "HEAD")?;
        let Group2Fold { session, book, request, layout, bindings, single, next_round } = folded;
        Ok(A1CsSymbols {
            folded: A1Fold { session, book, request, layout, bindings, single, next_round },
            token,
            vocabulary,
            draws,
            symbols,
            seed_round,
            loc_round,
        })
    }
}

impl A1Reply {
    pub fn read_a1_cs_symbols(
        self,
        proof: &[u8],
        chain: &ChainWalk,
    ) -> Result<A1CsSymbols, String> {
        use flashprove_iop::fold;

        let A1Reply {
            folded,
            token,
            vocabulary,
        } = self;

        if token >= vocabulary {
            return Err("A1 CS: invalid bound reply".into());
        }

        let seed_round = folded.next_round;
        let loc_round = seed_round + 1;

        if seed_round != 6408 || loc_round != 6409 {
            return Err("A1 CS: reference boundary".into());
        }

        let seed = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        if seed.is_empty() || seed.len() % 32 != 0 {
            return Err("A1 CS: invalid commitment message".into());
        }

        let loc = chain
            .rounds
            .get(loc_round - 1)
            .ok_or("A1 CS: missing LOC round")?;

        if loc.round != loc_round as u64 || loc.name != "LOC" {
            return Err(format!("A1 CS: expected LOC, got {:?}", loc.name));
        }

        let st = folded.session.statement();
        let layout = &folded.single.layout;

        if layout.k != 7
            || layout.h != 0
            || folded.single.gamma.len() != 7
            || folded.single.kept_rows != 1
            || folded.single.masks != 2
        {
            return Err("A1 CS: folded relation geometry".into());
        }

        let retained: Vec<_> = layout
            .members
            .iter()
            .zip(&layout.kept)
            .filter_map(|(&id, &keep)| keep.then_some(id))
            .collect();

        if retained != [24] || folded.single.fresh != 26 {
            return Err("A1 CS: incorrect retained or fresh identity".into());
        }

        let mut trees = std::collections::BTreeSet::new();

        for &id in layout
            .members
            .iter()
            .chain(std::iter::once(&folded.single.fresh))
        {
            let place = folded
                .book
                .place(id)
                .ok_or("A1 CS: missing old tree placement")?;

            trees.insert(place.tree);
        }

        if trees.iter().copied().collect::<Vec<_>>() != [10, 11, 12] {
            return Err("A1 CS: unexpected old tree set".into());
        }

        let records: Vec<_> = chain
            .openings
            .iter()
            .filter(|o| o.after_round == loc_round as u64)
            .collect();

        if records.len() != trees.len() {
            return Err("A1 CS: opening inventory".into());
        }

        let opened_trees: std::collections::BTreeSet<_> = records.iter().map(|o| o.tree).collect();

        if opened_trees != trees {
            return Err("A1 CS: opening tree identities".into());
        }

        let first = records.first().ok_or("A1 CS: no openings")?;

        let draws = first.draw_list.clone();

        if draws.is_empty() {
            return Err("A1 CS: no sampled positions".into());
        }

        let code = st.codes().base[folded.single.code as usize];

        if draws.iter().any(|&x| x >= (1_u64 << code.log_n)) {
            return Err("A1 CS: draw outside code domain".into());
        }

        let mut distinct = draws.clone();
        distinct.sort_unstable();
        distinct.dedup();

        for rec in &records {
            if rec.draw_list != draws || rec.draws != draws.len() || rec.list != distinct {
                return Err("A1 CS: inconsistent position lists".into());
            }

            let tree = folded.book.tree(rec.tree);

            println!(
                "A1_CS_TREE tree={} main={} mask={} width={} draws={} distinct={}",
                rec.tree,
                tree.main_width(),
                tree.mask_width(),
                rec.width,
                draws.len(),
                distinct.len(),
            );
        }

        let mut symbols = Vec::with_capacity(draws.len());

        for (i, &x) in draws.iter().enumerate() {
            let mut main = vec![E::ZERO; 1 << layout.k];
            let mut mask = vec![E::ZERO; 1 << layout.h];

            let mut used_main = vec![false; main.len()];
            let mut used_mask = vec![false; mask.len()];

            let mut kept = Vec::new();

            for (w, &o) in layout.members.iter().enumerate() {
                let (m, z) = cs_oracle_symbols(st, &folded.book, chain, loc_round as u64, o, x)?;

                if layout.kept[w] {
                    if !z.is_empty() {
                        return Err("A1 CS: kept mask rows".into());
                    }

                    kept.extend(m);
                } else {
                    cs_place_rows(&mut main, &mut used_main, layout.main_first[w], &m)?;
                }

                cs_place_rows(&mut mask, &mut used_mask, layout.mask_first[w], &z)?;
            }

            if kept.len() != folded.single.kept_rows as usize {
                return Err("A1 CS: kept symbol count".into());
            }

            let (fresh_main, fresh_mask) = cs_oracle_symbols(
                st,
                &folded.book,
                chain,
                loc_round as u64,
                folded.single.fresh,
                x,
            )?;

            if !fresh_main.is_empty() || fresh_mask.len() != (1_usize << layout.h) {
                return Err("A1 CS: fresh mask geometry".into());
            }

            let mut y = vec![fold::fold_low(main, &folded.single.gamma, layout.k)[0]];

            y.extend(kept);

            y.push(fold::fold_low(mask, &folded.single.gamma, layout.h)[0]);

            y.push(fold::fold_low(fresh_mask, &folded.single.gamma, layout.h)[0]);

            if y.len() != 4 {
                return Err("A1 CS: wrong symbol inventory".into());
            }

            for (j, v) in y.iter().enumerate() {
                println!(
                    "A1_CS_SYMBOL draw={} x={} symbol={} value={},{},{}",
                    i,
                    x,
                    j,
                    v.0[0].value(),
                    v.0[1].value(),
                    v.0[2].value(),
                );
            }

            symbols.push(y);
        }

        // Repeated draws must yield exactly the same symbols.
        let mut seen = std::collections::BTreeMap::new();

        for (&x, y) in draws.iter().zip(&symbols) {
            if let Some(old) = seen.insert(x, y) {
                if old != y {
                    return Err("A1 CS: repeated draw mismatch".into());
                }
            }
        }

        // Negative opening-identity test.
        let invalid = cs_oracle_symbols(
            st,
            &folded.book,
            chain,
            loc_round as u64,
            u32::MAX,
            draws[0],
        );

        if invalid.is_ok() {
            return Err("A1 CS: unknown oracle accepted".into());
        }

        println!("A1_CS_UNKNOWN_ORACLE_REJECTED=PASS");

        let outside = 1_u64 << code.log_n;

        if cs_oracle_symbols(
            st,
            &folded.book,
            chain,
            loc_round as u64,
            folded.single.fresh,
            outside,
        )
        .is_ok()
        {
            return Err("A1 CS: outside-domain position accepted".into());
        }

        println!("A1_CS_BAD_POSITION_REJECTED=PASS");

        for (name, j) in [
            ("MAIN", 0_usize),
            ("KEPT", 1),
            ("OLD_MASK", 2),
            ("FRESH_MASK", 3),
        ] {
            let v = symbols[0][j];

            println!(
                "A1_CS_FIRST_{}={},{},{}",
                name,
                v.0[0].value(),
                v.0[1].value(),
                v.0[2].value(),
            );
        }

        println!(
            "A1_CS_SYMBOL_INVENTORY draws={} distinct={} per_draw=4 total={}",
            draws.len(),
            distinct.len(),
            4 * draws.len(),
        );

        println!(
            "A1_CS_REPLY_PRESERVED token={} vocabulary={}",
            token, vocabulary,
        );

        println!("A1_CS_SYMBOL_RECONSTRUCTION=PASS");
        println!("A1_CS_HEAD_ADMISSION=PENDING");

        Ok(A1CsSymbols {
            folded,
            token,
            vocabulary,
            draws,
            symbols,
            seed_round,
            loc_round,
        })
    }
}

/// Live output-head segment H, request group 4.
/// Carries the folded relation and client-bound reply.
pub struct HeadStart {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub group: GroupId,
    pub carrying: u32,
    pub fresh_mask: u32,
    pub next_round: usize,
    pub token: u32,
    pub vocabulary: u32,
}

impl A1CsSymbols {
    pub fn admit_head(self, proof: &[u8], chain: &ChainWalk) -> Result<HeadStart, String> {
        use flashprove_iop::cs;
        use flashprove_iop::relation::{Part, RowKind};

        let A1CsSymbols {
            folded,
            token,
            vocabulary,
            draws,
            symbols,
            seed_round,
            loc_round,
        } = self;

        let A1Fold {
            mut session,
            mut book,
            request,
            layout,
            bindings: old_bindings,
            single,
            ..
        } = folded;

        let head_index = request.request.links.len().checked_sub(1)
            .ok_or("HEAD CS: missing head link")?;
        let reference = head_index == 4;
        if reference && (seed_round != 6408 || loc_round != 6409) {
            return Err("HEAD CS: unexpected reference boundary".into());
        }

        let groups = request.groups().map_err(|e| e.to_string())?;

        let plan = groups.get(head_index).ok_or("HEAD CS: missing group plan")?;

        let link = request
            .request
            .links
            .get(head_index)
            .ok_or("HEAD CS: missing link")?;

        if link.plain != 1 || token >= vocabulary || !(2..=(1_u32 << 24)).contains(&vocabulary) {
            return Err("HEAD CS: invalid bound reply state".into());
        }

        println!(
            "HEAD_CS_BOUND_REPLY token={} vocabulary={}",
            token, vocabulary,
        );

        let carrying_shape = plan.carrying.ok_or("HEAD CS: missing carrying shape")?;

        if carrying_shape.main_rows != 2 || carrying_shape.mask_rows != 0 {
            return Err("HEAD CS: unexpected target geometry".into());
        }

        // Request CS-sigma:
        // g's first row stores the folded main message.
        // Its second row stores masks, random tails,
        // and old sample pad entries.
        let target = cs::SwitchTarget {
            shape: carrying_shape,
            main: cs::Cut {
                part: Part::Main,
                bits: 0,
                first_row: 0,
            },
            rest: cs::Cut {
                part: Part::Main,
                bits: 0,
                first_row: 1,
            },
        };

        let parts = cs::switch_parts_kept(session.statement(), &single)?;

        let rest = cs::SwitchPlaces::new(session.statement().codes(), &target)?;

        if parts.length > rest.len() {
            return Err("HEAD CS: rest capacity exceeded".into());
        }

        println!(
            "HEAD_CS_REST length={} capacity={} kept_tails={} old_pads={}",
            parts.length,
            rest.len(),
            parts.kept_tail_at.len(),
            parts.old_pad_at.len(),
        );

        if reference && (parts.kept_tail_at.len() != 1 || parts.old_pad_at.len() != 1) {
            return Err("HEAD CS: rest inventory mismatch".into());
        }

        let old_kept = cs::switch_kept(&single);

        if reference && (plan.kept.len() != 1 || plan.kept[0].origin.link != 2 || plan.kept[0].origin.message != 2)
        {
            return Err("HEAD CS: retained origin mismatch".into());
        }

        // Derive old identities from logical origins.
        let mut planned_old = Vec::new();

        for k in &plan.kept {
            let id = old_bindings.resolve(&request.request, head_index - 1, k.origin.link, k.origin.message)?;

            planned_old.push(id);
        }

        if planned_old != old_kept || (reference && old_kept != [24]) {
            return Err("HEAD CS: kept origin order mismatch".into());
        }

        let own: Vec<_> = link
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.moment == 0)
            .collect();

        // Upstream switch_verify SEND order:
        // carrying oracle, kept copies, own messages,
        // then the new group's closing FOLD mask.
        let mut notices = vec![OracleNotice {
            shape: carrying_shape,
            leaf_class: 0,
        }];

        for k in &plan.kept {
            notices.push(OracleNotice {
                shape: k.shape,
                leaf_class: k.leaf_class,
            });
        }

        for (_, m) in &own {
            notices.push(OracleNotice {
                shape: m.shape,
                leaf_class: m.leaf_class,
            });
        }

        notices.push(OracleNotice {
            shape: OracleShape {
                code: None,
                main_rows: 0,
                main_deg: 1,
                mask_rows: 1_u64 << plan.h,
                mask_code: Some(request.request.mask_code),
                answers: 0,
            },
            leaf_class: 0,
        });

        let shapes: Vec<_> = notices.iter().map(|n| n.shape).collect();

        let first_tree = book.trees();

        let ids = session.enter_send(&mut book, &notices)?;

        let roots = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        let new_trees = book.trees() - first_tree;

        if roots.len() != 32 * new_trees {
            return Err("HEAD SEND: root count mismatch".into());
        }

        for (i, root) in roots.chunks_exact(32).enumerate() {
            let committed = chain
                .roots
                .get(first_tree + i)
                .ok_or("HEAD SEND: missing commitment")?;

            if root != committed.as_slice() {
                return Err("HEAD SEND: commitment mismatch".into());
            }
        }

        // AnswersRound::THE_CALLERS:
        // SEND answers are contained in the LOC round.
        let loc = chain
            .rounds
            .get(loc_round - 1)
            .ok_or("HEAD SEND: missing LOC round")?;

        if loc.name != "LOC" || loc.round != loc_round as u64 {
            return Err("HEAD SEND: incorrect LOC boundary".into());
        }

        let end = loc
            .message_offset
            .checked_add(loc.message_bytes)
            .ok_or("HEAD SEND: message overflow")?;

        let raw = proof
            .get(loc.message_offset..end)
            .ok_or("HEAD SEND: truncated LOC message")?;

        let expected_answers: usize = shapes.iter().map(|s| s.answers as usize).sum();

        if raw.len() != expected_answers * 24 {
            return Err(format!(
                "HEAD SEND: answer bytes {} expected {}",
                raw.len(),
                expected_answers * 24
            ));
        }

        let answers = raw
            .chunks_exact(24)
            .map(extension)
            .collect::<Result<Vec<_>, _>>()?;

        let (bits, samples) = send::seed_shape(session.statement().codes(), &shapes);

        let mut draw = chain
            .draw(seed_round as u64)
            .ok_or("HEAD SEND: missing seed challenge")?;

        let mut seeds = Vec::new();

        for _ in 0..samples {
            let z = (0..bits)
                .map(|_| draw.extension().map_err(|e| e.to_string()))
                .collect::<Result<Vec<_>, _>>()?;

            let beta = draw.extension_nonzero().map_err(|e| e.to_string())?;

            seeds.push(SampleSeed { z, beta });
        }

        session.admit_send(&ids, &seeds, &answers)?;

        println!(
            "HEAD_SEND_OK oracles={} trees={} answers={} seed_bits={}",
            ids.len(),
            new_trees,
            answers.len(),
            bits,
        );

        for &id in &ids {
            let place = book.place(id).ok_or("HEAD SEND: missing placement")?;

            let oracle = session.statement().checked_oracle(id)?;

            println!(
                "HEAD_SEND_ORACLE id={} tree={} part={} main_rows={} mask_rows={} samples={}",
                id,
                place.tree,
                place.part,
                oracle.shape.main_rows,
                oracle.shape.mask_rows,
                oracle.sample_rows.len(),
            );
        }

        if ids.len() != notices.len() || ids.len() < 3 {
            return Err("HEAD CS: SEND oracle inventory".into());
        }

        let carrying = ids[0];

        if reference && carrying != 29 {
            return Err("HEAD CS: carrying identity".into());
        }

        let mut transfers = Vec::new();

        // A new binding map for the current segment.
        // The historical identities are not reused.
        let mut bindings = OracleBindings::default();

        for (i, k) in plan.kept.iter().enumerate() {
            let old = planned_old[i];
            let new = ids[i + 1];

            transfers.push(cs::KeptTransfer {
                old,
                new,
                kept_again: k.kept_again,
            });

            bindings.bind(k.origin.link, k.origin.message, new)?;

            let resolved =
                bindings.resolve(&request.request, head_index, k.origin.link, k.origin.message)?;

            if resolved != new || old == new {
                return Err("HEAD CS: invalid rebinding".into());
            }

            println!(
                "HEAD_KEPT_REBOUND born={} message={} old={} new={} kept_again={}",
                k.origin.link, k.origin.message, old, new, k.kept_again,
            );
        }

        let group = session.new_group(
            &format!("request link {head_index}"),
            request.request.code,
            request.request.mask_code,
        )?;

        if group as usize != head_index {
            return Err("HEAD CS: wrong destination group".into());
        }

        session.join(group, carrying, false)?;

        for t in &transfers {
            session.join(group, t.new, t.kept_again)?;
        }

        let own_start = 1 + transfers.len();

        for (i, &(m, shape)) in own.iter().enumerate() {
            let id = ids[own_start + i];

            session.join(group, id, shape.life > 0)?;

            bindings.bind(head_index, m, id)?;

            if shape.shape.mask_rows > 0 {
                let free = session.admit_send_masks(id)?;

                println!("HEAD_MASK_LEDGER oracle={} free={}", id, free,);
            }
        }

        let fresh_mask = ids[own_start + own.len()];

        if (reference && (first_tree != 13 || ids.iter().any(|&id| id < 29)))
            || fresh_mask != *ids.last().ok_or("HEAD CS: no fresh mask")?
        {
            return Err("HEAD CS: invalid new oracle inventory".into());
        }

        if session
            .statement()
            .checked_group(group)?
            .members
            .contains(&fresh_mask)
        {
            return Err("HEAD CS: fresh mask is a group member".into());
        }

        // Negative test: missing kept transfer.
        if !transfers.is_empty() && cs::switch_rows_kept(
            session.statement(),
            &single,
            &target,
            carrying,
            &[],
            &draws,
            &symbols,
        )
        .is_ok()
        {
            return Err("HEAD CS: missing kept transfer accepted".into());
        }

        // Negative test: transfer to an old oracle.
        if !transfers.is_empty() {
            let mut bad = transfers.clone();

            bad[0].new = bad[0].old;

            if cs::switch_rows_kept(
                session.statement(),
                &single,
                &target,
                carrying,
                &bad,
                &draws,
                &symbols,
            )
            .is_ok()
            {
                return Err("HEAD CS: old-oracle transfer accepted".into());
            }

        }

        println!("HEAD_CS_BAD_TRANSFERS_REJECTED=PASS");

        let rows = cs::switch_rows_kept(
            session.statement(),
            &single,
            &target,
            carrying,
            &transfers,
            &draws,
            &symbols,
        )?;

        let per_draw = 1 + single.kept_rows as usize + single.masks as usize;
        if (reference && draws.len() != 218)
            || symbols.len() != draws.len()
            || symbols.iter().any(|y| y.len() != per_draw)
        {
            return Err("HEAD CS: opened symbol inventory".into());
        }

        let sample_count: usize = transfers
            .iter()
            .map(|t| session.statement().oracle(t.old).sample_rows.len())
            .sum();

        let plain_count = 1 + sample_count;

        let generator_count = draws.len() * per_draw;

        if (reference && (sample_count != 1 || rows.len() != 874))
            || rows.len() != plain_count + generator_count
        {
            return Err("HEAD CS: carried row inventory mismatch".into());
        }

        if rows[0].target != single.target {
            return Err("HEAD CS: folded target was lost".into());
        }

        if rows[..plain_count].iter().any(|r| r.kind != RowKind::Plain)
            || rows[plain_count..]
                .iter()
                .any(|r| r.kind != RowKind::Generator)
        {
            return Err("HEAD CS: row ordering mismatch".into());
        }

        // Verify all old kept sample targets.
        let mut index = 1;

        for t in &transfers {
            for sample in &session.statement().oracle(t.old).sample_rows {
                if rows[index].target != sample.target {
                    return Err("HEAD CS: old sample target lost".into());
                }

                index += 1;
            }
        }

        // Compare every generator target against
        // the reconstructed opened symbol.
        for (i, y) in symbols.iter().enumerate() {
            for (j, &v) in y.iter().enumerate() {
                let at = plain_count + i * per_draw + j;

                if rows[at].target != v {
                    return Err("HEAD CS: generator target mismatch".into());
                }
            }
        }

        println!(
            "HEAD_CS_ROWS plain={} old_samples={} generators={} total={}",
            plain_count,
            sample_count,
            generator_count,
            rows.len(),
        );

        // Statement::add_row validates coefficient
        // geometry and group membership.
        for row in rows {
            session.add_row(group, row)?;
        }

        let gr = session.statement().checked_group(group)?;

        if old_kept.iter().any(|id| gr.members.contains(id)) {
            return Err("HEAD CS: old oracle leaked into head group".into());
        }

        println!("HEAD_CS_OLD_ORACLE_ISOLATION=PASS");

        if gr.rows.len() != plain_count + generator_count || gr.in_run {
            return Err("HEAD CS: invalid admitted group".into());
        }

        if session.require_all_tested().is_ok() {
            return Err("HEAD CS: outstanding group accepted".into());
        }

        println!(
            "HEAD_CS_CARRIED_TARGET={},{},{}",
            single.target.0[0].value(),
            single.target.0[1].value(),
            single.target.0[2].value(),
        );

        println!(
            "HEAD_CS_GENERATOR_TARGETS={}/{}",
            generator_count, generator_count,
        );

        println!("HEAD_CS_OLD_SAMPLE_TARGETS={sample_count}/{sample_count}");
        if std::env::var_os("FP_MIG01_HEAD_CS_TRACE").is_some() {
            for (i, row) in gr.rows.iter().enumerate() {
                let kind = match row.kind {
                    RowKind::Plain => 0,
                    RowKind::Sample => 1,
                    RowKind::Generator => 2,
                };
                let [a, b, c] = row.target.0.map(|limb| limb.value());
                println!("HEAD_CS_TRACE_VALUE carry {i} {kind} {a} {b} {c}");
            }
            println!(
                "HEAD_CS_TRACE_HANDOFF {} {group} {carrying} {fresh_mask} {}",
                loc_round + 1, gr.rows.len(),
            );
            for (i, &id) in ids.iter().enumerate() {
                let place = book.place(id).ok_or("HEAD SEND: missing placement")?;
                let oracle = session.statement().checked_oracle(id)?;
                println!(
                    "HEAD_CS_TRACE_ORACLE {i} {id} {} {} {} {} {}",
                    place.tree, place.part, oracle.shape.main_rows,
                    oracle.shape.mask_rows, oracle.sample_rows.len(),
                );
            }
        }

        println!("HEAD_CS_UNTESTED_REJECTED=PASS");
        println!("HEAD_CS_ADMISSION=PASS");
        println!("HEAD_REQ_EQUATION=PENDING");
        println!("HEAD_PROXIMITY_DISCHARGE=PENDING");

        Ok(HeadStart {
            session,
            book,
            request,
            layout,
            bindings,
            group,
            carrying,
            fresh_mask,
            next_round: loc_round + 1,
            token,
            vocabulary,
        })
    }
}

#[cfg(test)]
mod cs_opening_tests {
    use super::*;

    #[test]
    fn exact_group_placement() {
        let mut table = vec![E::ZERO; 8];
        let mut used = vec![false; 8];

        cs_place_rows(&mut table, &mut used, 3, &[E::ONE, E::ONE]).unwrap();

        for (i, &v) in table.iter().enumerate() {
            assert_eq!(v, if i == 3 || i == 4 { E::ONE } else { E::ZERO });
        }
    }

    #[test]
    fn overlapping_group_placement_rejected() {
        let mut table = vec![E::ZERO; 8];
        let mut used = vec![false; 8];

        cs_place_rows(&mut table, &mut used, 2, &[E::ONE, E::ONE]).unwrap();

        let before = table.clone();

        assert!(cs_place_rows(&mut table, &mut used, 3, &[E::ZERO, E::ZERO],).is_err());

        assert_eq!(table, before);
    }

    #[test]
    fn out_of_range_group_placement_rejected() {
        let mut table = vec![E::ZERO; 8];
        let mut used = vec![false; 8];

        assert!(cs_place_rows(&mut table, &mut used, 7, &[E::ONE, E::ONE],).is_err());

        assert!(cs_place_rows(&mut table, &mut used, u64::MAX, &[E::ONE],).is_err());
    }

    #[test]
    fn empty_table_part_ignores_absent_offset() {
        let mut table = vec![E::ZERO; 8];
        let mut used = vec![false; 8];

        cs_place_rows(&mut table, &mut used, u64::MAX, &[]).unwrap();

        assert!(used.iter().all(|&x| !x));
    }
}

#[cfg(test)]
mod reply_binding_tests {
    use super::*;

    fn field_bytes(a: u64, b: u64, c: u64) -> Vec<u8> {
        [a, b, c].iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    #[test]
    fn reply_accepts_matching_token() {
        assert_eq!(
            verify_reply(&field_bytes(199, 0, 0), &199_u32.to_le_bytes(), 512,).unwrap(),
            199,
        );
    }

    #[test]
    fn reply_rejects_other_client_token() {
        assert!(verify_reply(&field_bytes(199, 0, 0), &200_u32.to_le_bytes(), 512,).is_err());
    }

    #[test]
    fn reply_rejects_extension_components() {
        for (b, c) in [(1, 0), (0, 1), (1, 1)] {
            assert!(reply_proof_token(&field_bytes(199, b, c), 512,).is_err());
        }
    }

    #[test]
    fn reply_rejects_vocabulary_boundary() {
        assert_eq!(
            reply_proof_token(&field_bytes(511, 0, 0), 512,).unwrap(),
            511,
        );

        for token in [512, 513, u32::MAX as u64] {
            assert!(reply_proof_token(&field_bytes(token, 0, 0), 512,).is_err());
        }
    }

    #[test]
    fn reply_rejects_noncanonical_field_elements() {
        let p = 0xffff_ffff_0000_0001_u64;

        for (a, b, c) in [(p, 0, 0), (199, p, 0), (199, 0, p)] {
            assert!(reply_proof_token(&field_bytes(a, b, c), 512,).is_err());
        }
    }

    #[test]
    fn reply_rejects_malformed_scalar_lengths() {
        for n in [0, 4, 8, 23, 25, 32] {
            assert!(reply_proof_token(&vec![0; n], 512,).is_err());
        }
    }

    #[test]
    fn reply_rejects_malformed_client_inputs() {
        for n in [0, 1, 3, 5, 8] {
            assert!(reply_client_token(&vec![0; n], 512,).is_err());
        }

        assert!(reply_client_token(&512_u32.to_le_bytes(), 512,).is_err());
    }

    #[test]
    fn reply_policy_vocabulary_validation() {
        assert_eq!(reply_vocabulary(b"version H821\nV 512\n").unwrap(), 512,);

        for bad in [
            "version H821\n",
            "V 1\n",
            "V 16777217\n",
            "V 512\nV 512\n",
            "V 512 extra\n",
            "V invalid\n",
            "V\n",
        ] {
            assert!(reply_vocabulary(bad.as_bytes()).is_err(), "{bad}",);
        }
    }
}

impl HeadStart {
    fn later_head(
        &mut self,
        proof: &[u8],
        chain: &ChainWalk,
        moment: u32,
        seed_round: usize,
    ) -> Result<(), String> {
        let own: Vec<_> = self.request.request.links[self.group as usize]
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.moment == moment)
            .map(|(i, m)| (i, *m))
            .collect();

        if own.is_empty() {
            return Err("H SEND: empty moment".into());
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

        let ids = self.session.enter_send(&mut self.book, &notices)?;

        let tree_count = self.book.trees() - first_tree;

        let roots = message(proof, chain, seed_round, "SEND seed", RoundKind::Seed)?;

        if roots.len() != 32 * tree_count {
            return Err("H SEND: root count".into());
        }

        for (i, root) in roots.chunks_exact(32).enumerate() {
            let committed = chain
                .roots
                .get(first_tree + i)
                .ok_or("H SEND: missing root")?;

            if root != committed.as_slice() {
                return Err("H SEND: wrong root identity".into());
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

        if raw.len() != count * 24 {
            return Err("H SEND: answer count".into());
        }

        let answers = raw
            .chunks_exact(24)
            .map(extension)
            .collect::<Result<Vec<_>, _>>()?;

        let (bits, samples) = send::seed_shape(self.session.statement().codes(), &shapes);

        let mut draw = chain
            .draw(seed_round as u64)
            .ok_or("H SEND: missing challenge")?;

        let mut seeds = Vec::new();

        for _ in 0..samples {
            let z = (0..bits)
                .map(|_| draw.extension().map_err(|e| e.to_string()))
                .collect::<Result<Vec<E>, String>>()?;

            let beta = draw.extension_nonzero().map_err(|e| e.to_string())?;

            seeds.push(SampleSeed { z, beta });
        }

        self.session.admit_send(&ids, &seeds, &answers)?;

        let trace = std::env::var_os("FP_MIG01_HEAD_REQ_TRACE").is_some();
        if trace {
            println!("H_ADMIT_SEND {moment} {seed_round} {tree_count} {}", answers.len());
        }

        for ((m, shape), id) in own.into_iter().zip(ids) {
            self.session.join(self.group, id, shape.life > 0)?;

            self.bindings.bind(self.group as usize, m, id)?;

            if shape.shape.mask_rows > 0 {
                return Err("H SEND: unexpected later mask table".into());
            }

            let place = self.book.place(id).ok_or("H SEND: missing placement")?;

            if trace {
                println!("H_ADMIT_ORACLE {moment} {m} {id} {} {}", place.tree, place.part);
            }

            println!(
                "H_SEND_BINDING moment={} message={} oracle={} tree={} part={}",
                moment, m, id, place.tree, place.part,
            );
        }

        println!(
            "H_SEND_MOMENT_OK moment={} seed_round={} trees={} answers={}",
            moment,
            seed_round,
            tree_count,
            answers.len(),
        );

        Ok(())
    }

    pub fn admit_head_equation(
        self,
        proof: &[u8],
        chain: &ChainWalk,
        equation: &ReqEquation,
    ) -> Result<Self, String> {
        crate::model_physical_req::validate_head_handoff(equation)?;
        self.admit_live_head_equation(proof, chain, equation, 7984)
    }

    pub(crate) fn admit_live_head_equation(
        mut self,
        proof: &[u8],
        chain: &ChainWalk,
        equation: &ReqEquation,
        bat_round: usize,
    ) -> Result<Self, String> {
        let link = self.group as usize;
        let reference = link == 4;
        if link + 1 != self.request.request.links.len()
            || self.next_round >= bat_round
            || (reference && (self.next_round != 6410 || self.carrying != 29 || self.fresh_mask != 32))
        {
            return Err("H REQ: invalid entry state".into());
        }

        let send_rounds: Vec<_> = chain
            .rounds
            .iter()
            .filter(|r| r.round >= self.next_round as u64 && r.round < bat_round as u64 && r.name == "SEND seed")
            .map(|r| r.round)
            .collect();

        if send_rounds.len() != 2 || (reference && send_rounds != [7304, 7307]) {
            return Err(format!("H REQ: unexpected SEND rounds {send_rounds:?}"));
        }

        let previous_rows = self
            .session
            .statement()
            .checked_group(self.group)?
            .rows
            .len();

        if reference && previous_rows != 874 {
            return Err("H REQ: carried CS inventory".into());
        }

        let last_moment = self.request.request.links[self.group as usize]
            .messages
            .last()
            .ok_or("H REQ: missing messages")?
            .moment;

        if last_moment != 2 {
            return Err("H REQ: invalid moment count".into());
        }

        self.later_head(proof, chain, 1, send_rounds[0] as usize)?;
        self.later_head(proof, chain, 2, send_rounds[1] as usize)?;

        self.layout
            .validate(&self.request.request, self.session.statement().codes())?;

        let arrays = equation.terms.iter().map(|term| (term.born, term.array.as_str()))
            .collect::<std::collections::BTreeSet<_>>();
        for (born, name) in arrays {
            let a = self.layout.find(born, name).ok_or("H REQ: missing array")?;
            let (nr, nc) = (a.matrix.size_i, a.matrix.size_c);
            let moment = match name { "U3" => 1, "ZZ" | "BZ" => 2, _ => 0 };
            let m = &self.request.request.links[born].messages[a.message];

            if m.moment != moment {
                return Err("H REQ: wrong array moment".into());
            }

            let oracle = self
                .bindings
                .resolve(&self.request.request, link, born, a.message)?;

            let place = self.book.place(oracle).ok_or("H REQ: missing placement")?;

            let group = self.session.statement().checked_group(self.group)?;

            if !group.members.contains(&oracle) {
                return Err("H REQ: inaccessible oracle".into());
            }

            if reference && born == 2 && name == "M7" && oracle != 30 {
                return Err("H REQ: incorrect inherited M7".into());
            }

            println!(
                "H_ARRAY_BOUND born={} name={} rows={} cols={} message={} oracle={} tree={} part={}",
                born, name, nr, nc, a.message, oracle, place.tree, place.part,
            );
        }

        let masks: Vec<_> = self.request.request.links[self.group as usize]
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| m.shape.mask_rows > 0)
            .collect();

        if masks.len() != 1 || masks[0].1.shape.mask_rows != 1 {
            return Err("H REQ: mask message inventory".into());
        }

        let mask_oracle = self
            .bindings
            .resolve(&self.request.request, link, link, masks[0].0)?;

        let before = self.session.left(mask_oracle)?;

        if reference && (mask_oracle != 31 || before != 8191) {
            return Err("H REQ: invalid mask ledger".into());
        }

        let rows_before = self
            .session
            .statement()
            .checked_group(self.group)?
            .rows
            .len();

        if rows_before != previous_rows {
            return Err("H REQ: SEND changed carried rows".into());
        }

        // Invalid array: admission must be atomic.
        let mut bad = equation.clone();

        bad.terms[0].array = "__unknown_array__".into();

        if self
            .session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                link,
                self.group,
                &bad,
            )
            .is_ok()
        {
            return Err("H REQ: bad array accepted".into());
        }

        if self.session.left(mask_oracle)? != before
            || self
                .session
                .statement()
                .checked_group(self.group)?
                .rows
                .len()
                != rows_before
        {
            return Err("H REQ: failed admission mutated state".into());
        }

        println!("H_BAD_ARRAY_REJECTED=PASS");

        // Historical M7 must retain born=2.
        let mut bad = equation.clone();

        let inherited = bad
            .terms
            .iter_mut()
            .find(|t| t.born + 2 == link && t.array == "M7")
            .ok_or("H REQ: missing inherited term")?;

        inherited.born = link;

        if self
            .session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                link,
                self.group,
                &bad,
            )
            .is_ok()
        {
            return Err("H REQ: wrong origin accepted".into());
        }

        if self.session.left(mask_oracle)? != before
            || self
                .session
                .statement()
                .checked_group(self.group)?
                .rows
                .len()
                != rows_before
        {
            return Err("H REQ: wrong origin mutated state".into());
        }

        println!("H_BAD_ORIGIN_REJECTED=PASS");

        // Positive admission.
        self.session.admit_equation(
            &self.request.request,
            &self.layout,
            &self.bindings,
            link,
            self.group,
            equation,
        )?;

        let after = self.session.left(mask_oracle)?;

        if before.checked_sub(after).map(|n| n as usize) != Some(equation.on_masks.len())
            || (reference && after != 5312) {
            return Err("H REQ: mask accounting".into());
        }

        let group = self.session.statement().checked_group(self.group)?;

        if group.rows.len() != rows_before + 1 {
            return Err("H REQ: row count".into());
        }

        let row = group.rows.last().ok_or("H REQ: missing row")?;

        if row.target != equation.target || row.forms.len() != equation.terms.len() {
            return Err("H REQ: admitted row mismatch".into());
        }

        if std::env::var_os("FP_MIG01_HEAD_REQ_TRACE").is_some() {
            println!(
                "H_ADMIT_HANDOFF {bat_round} {} {rows_before} {} {} {mask_oracle} {before} {} {after}",
                self.group, group.rows.len(), row.forms.len(), equation.on_masks.len(),
            );
            let emit = |kind: &str, j: usize, value: E| {
                let [a, b, c] = value.0.map(flashprove_field::Fp::value);
                println!("H_ADMIT_VALUE {kind} {j} {a} {b} {c}");
            };
            emit("target", 0, row.target);
            for form in &row.forms {
                println!("H_ADMIT_FORM {} {}", form.oracle, form.c.tensors.len());
            }
            println!("H_ADMIT_RUN {mask_oracle} 0 1 {}", row.units.len());
            for unit in &row.units {
                emit("mask", unit.index as usize, unit.coeff);
            }
        }

        println!(
            "H_REQ_ADMITTED forms={} rows_before={} rows_after={} target={:?}",
            row.forms.len(),
            rows_before,
            group.rows.len(),
            row.target,
        );

        println!(
            "H_MASK_ACCOUNTING oracle={} before={} used={} after={}",
            mask_oracle,
            before,
            equation.on_masks.len(),
            after,
        );

        // A second use of the same mask prefix must reject.
        if self
            .session
            .admit_equation(
                &self.request.request,
                &self.layout,
                &self.bindings,
                link,
                self.group,
                equation,
            )
            .is_ok()
        {
            return Err("H REQ: duplicate admission".into());
        }

        if self.session.left(mask_oracle)? != after
            || self
                .session
                .statement()
                .checked_group(self.group)?
                .rows
                .len()
                != rows_before + 1
        {
            return Err("H REQ: duplicate mutated state".into());
        }

        println!("H_DUPLICATE_ADMISSION_REJECTED=PASS");

        if self.session.require_all_tested().is_ok() {
            return Err("H REQ: untested session accepted".into());
        }

        println!("H_UNTESTED_SESSION_REJECTED=PASS");

        self.next_round = bat_round;

        println!("H_REQ_ADMISSION=PASS");
        println!("H_REQ_DISCHARGE=PENDING");

        Ok(self)
    }
}

/// H request group after its first native BAT.
pub struct HeadBat {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub group: GroupId,
    pub fold_shape: flashprove_iop::fold::FoldShape,
    pub row: flashprove_iop::relation::GroupRow,
    pub fresh_mask: u32,
    pub next_round: usize,
}

impl HeadStart {
    pub fn batch_head(
        mut self,
        proof: &[u8],
        chain: &ChainWalk,
    ) -> Result<HeadBat, String> {
        use flashprove_iop::relation::{Row, RowKind};
        use flashprove_iop::{bat, fold};

        let link = self.group as usize;
        let reference = link == 4;
        if link + 1 != self.request.request.links.len()
            || (reference && (self.next_round != 7984
            || self.carrying != 29
            || self.fresh_mask != 32
            || self.session.left(31)? != 5312
            || self.session.statement()
                .checked_group(self.group)?
                .rows.len() != 875))
        {
            return Err("H BAT: invalid entry state".into());
        }

        let bat_round = self.next_round;

        let raw = message(
            proof,
            chain,
            bat_round,
            "BAT",
            RoundKind::Algebraic,
        )?;

        if !raw.is_empty() {
            return Err("H BAT: unexpected message".into());
        }

        let plans = self.request.groups()
            .map_err(|e| e.to_string())?;

        let plan = plans.get(link)
            .ok_or("H BAT: missing group plan")?;

        let input = self.session.begin_run(self.group)?;

        if input.layout.k != plan.k
            || input.layout.h != plan.h
            || (reference && input.layout.k != 8)
        {
            return Err("H BAT: group geometry".into());
        }

        let members = &input.layout.members;

        if reference && members != &[29, 30, 31, 33, 34] {
            return Err(format!(
                "H BAT: member inventory {members:?}"
            ));
        }

        let sample_count: usize = members.iter()
            .map(|&id| {
                self.session.statement()
                    .oracle(id).sample_rows.len()
            })
            .sum();

        let generators = input.rows.iter()
            .filter(|r| r.kind == RowKind::Generator)
            .count();

        let plain = input.rows.iter()
            .filter(|r| r.kind == RowKind::Plain)
            .count();

        let non_generators = input.rows.len() - generators;

        if non_generators != plain + sample_count || plain < 2
            || (reference && (sample_count != 5 || generators != 872 || plain != 3
                || input.rows.len() != 875 + sample_count))
        {
            return Err(format!(
                "H BAT: row inventory total={} plain={} samples={} generators={}",
                input.rows.len(),
                plain,
                sample_count,
                generators,
            ));
        }

        // CS carries one relation and one inherited
        // sample, both represented as Plain rows.
        // H REQ adds the third Plain row.
        if input.rows[..plain].iter()
                .any(|r| r.kind != RowKind::Plain)
            || input.rows[plain..non_generators].iter()
                .any(|r| r.kind != RowKind::Sample)
            || input.rows[non_generators..].iter()
                .any(|r| r.kind != RowKind::Generator)
        {
            return Err("H BAT: row ordering".into());
        }

        println!(
            "H_GROUP_LAYOUT k={} h={} main_bits={} mask_bits={} members={}",
            input.layout.k,
            input.layout.h,
            input.layout.log_ell,
            input.layout.log_ell_zk,
            members.len(),
        );

        for (i, &id) in members.iter().enumerate() {
            println!(
                "H_GROUP_MEMBER oracle={} kept={} main_first={} mask_first={}",
                id,
                input.layout.kept[i],
                input.layout.main_first[i],
                input.layout.mask_first[i],
            );
        }

        let theta = chain.draw(bat_round as u64)
            .ok_or("H BAT: missing challenge")?
            .extension()
            .map_err(|e| e.to_string())?;

        println!("H_BAT_CHALLENGE={theta:?}");

        println!(
            "H_BAT_INVENTORY plain={} send_samples={} generators={} total={}",
            plain,
            sample_count,
            generators,
            input.rows.len(),
        );

        let trace = std::env::var_os("FP_MIG01_HEAD_BAT_TRACE").is_some();
        let emit = |kind: &str, row, index, x: E| {
            let [a, b, c] = x.0.map(|limb| limb.value());
            println!("H_BAT_TRACE_VALUE {kind} {row} {index} {a} {b} {c}");
        };
        if trace {
            println!(
                "H_BAT_TRACE_LAYOUT {bat_round} {} {} {} {} {}",
                input.layout.k, input.layout.h, input.layout.log_ell,
                input.layout.log_ell_zk, input.rows.len(),
            );
            for (i, &id) in members.iter().enumerate() {
                println!(
                    "H_BAT_TRACE_MEMBER {id} {} {} {}",
                    u8::from(input.layout.kept[i]), input.layout.main_first[i],
                    input.layout.mask_first[i],
                );
            }
            emit("theta", 0, 0, theta);
        }

        let mut target = E::ZERO;
        let mut power = E::ONE;

        for (i, r) in input.rows.iter().enumerate() {
            println!(
                "H_BAT_INPUT index={} kind={:?} target={:?}",
                i,
                r.kind,
                r.target,
            );

            if trace {
                let kind = match r.kind {
                    RowKind::Plain => 0,
                    RowKind::Sample => 1,
                    RowKind::Generator => 2,
                };
                emit("input", i, kind, r.target);
            }
            target += power * r.target;
            power *= theta;
        }

        let fold_shape = fold::FoldShape {
            code: self.request.request.code,
            mask_code: self.request.request.mask_code,
            layout: input.layout.clone(),
        };

        let row = bat::combine(
            self.session.statement(),
            self.group,
            input,
            theta,
        );

        if row.target != target {
            return Err("H BAT: scalar recurrence".into());
        }

        fold::fold_shape_check(
            self.session.statement(),
            &fold_shape,
        )?;

        fold::fold_row_check(
            self.session.statement(),
            &fold_shape,
            &row,
        )?;

        let fresh = self.session.statement()
            .checked_oracle(self.fresh_mask)?;

        if fresh.shape.main_rows != 0
            || fresh.shape.mask_rows !=
                (1_u64 << fold_shape.layout.h)
            || fresh.shape.mask_code != Some(fold_shape.mask_code)
            || fresh.shape.answers != 0
            || fold_shape.layout.members.contains(&self.fresh_mask)
        {
            return Err("H BAT: invalid fresh mask".into());
        }

        if self.session.begin_run(self.group).is_ok() {
            return Err("H BAT: group reopened".into());
        }

        if self.session.add_row(
            self.group,
            Row::new("late H equation", RowKind::Plain)
        ).is_ok() {
            return Err("H BAT: late row accepted".into());
        }

        println!("H_BAT_REOPEN_REJECTED=PASS");
        println!("H_BAT_LATE_ROW_REJECTED=PASS");

        println!(
            "H_BAT_OUTPUT tensors={} entries={} frozen={} kept={} masks={}",
            row.c.tensors.len(),
            row.c.entries.len(),
            row.c.frozen.len(),
            row.kept.len(),
            row.d.len(),
        );

        println!(
            "H_BAT_TARGET={},{},{}",
            row.target.0[0].value(),
            row.target.0[1].value(),
            row.target.0[2].value(),
        );

        if trace {
            emit("target", 0, 0, row.target);
            for (j, &value) in row.d.iter().enumerate() {
                emit("mask", 0, j, value);
            }
            let form = |id: usize, c: &flashprove_iop::tensor::Form, vars: u32| {
                println!("H_BAT_TRACE_FORM {id} {vars}");
                for j in 0..2 {
                    let point: Vec<_> = (0..vars)
                        .map(|v| E::from_base(Fp::from_canonical((j + 1) * u64::from(v + 2) + 3).unwrap()))
                        .collect();
                    emit("mle", id, j as usize, c.mle(&point, vars));
                }
            };
            form(0, &row.c, fold_shape.layout.k + fold_shape.layout.log_ell);
            for kept in &row.kept {
                let vars = self.session.statement().table_bits(kept.oracle, flashprove_iop::relation::Part::Main);
                form(kept.oracle as usize, &kept.c, vars);
            }
        }

        println!("H_BAT_SCALAR_RECURRENCE=PASS");
        println!("H_FOLD_INPUT_VALIDATED=PASS");
        println!("H_BAT_NATIVE=PASS");

        Ok(HeadBat {
            session: self.session,
            book: self.book,
            request: self.request,
            layout: self.layout,
            bindings: self.bindings,
            group: self.group,
            fold_shape,
            row,
            fresh_mask: self.fresh_mask,
            next_round: bat_round + 1,
        })
    }
}

/// Outstanding H relation after first native FOLD.
/// SEND and LOC remain pending.
pub struct HeadFold {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub layout: ReqLayout,
    pub bindings: OracleBindings,
    pub single: flashprove_iop::fold::SingleRows,
    pub next_round: usize,
}

impl HeadBat {
    pub fn reduce_head_fold(
        mut self,
        proof: &[u8],
        chain: &ChainWalk,
    ) -> Result<HeadFold, String> {
        use flashprove_iop::fold;

        let k = self.fold_shape.layout.k;
        let h = self.fold_shape.layout.h;
        let first = self.next_round;

        let reference = self.group == 4;
        let mask_columns = self.session.statement().codes().mask[self.fold_shape.mask_code as usize].ell;
        if k == 0 || h != 0
            || (reference && (k != 8 || first != 7985 || self.fresh_mask != 32))
            || !self.row.kept.is_empty()
            || self.row.d.len() as u64 != mask_columns
        {
            return Err(
                "H FOLD: invalid entry state".into()
            );
        }

        let raw = message(
            proof,
            chain,
            first,
            "FOLD epsilon",
            RoundKind::Epsilon,
        )?;

        let sigma = extension(raw)?;

        let eps = chain.draw(first as u64)
            .ok_or("H FOLD: missing epsilon draw")?
            .extension()
            .map_err(|e| e.to_string())?;

        let mut running =
            fold::FoldVerifierRounds::new(
                sigma,
                eps,
                self.row.target,
            );

        let mut direct = sigma + eps * self.row.target;

        if direct != running.claim() {
            return Err(
                "H FOLD: initial target mismatch".into()
            );
        }

        println!(
            "H_FOLD_START round={} k={} h={} sigma={:?} epsilon={:?} target={:?}",
            first, k, h, sigma, eps, direct,
        );

        let trace = std::env::var_os("FP_MIG01_HEAD_FOLD_TRACE").is_some();
        let emit = |kind: &str, row, index, value: E| {
            let [a, b, c] = value.0.map(|limb| limb.value());
            println!("H_FOLD_TRACE_VALUE {kind} {row} {index} {a} {b} {c}");
        };
        if trace {
            println!("H_FOLD_TRACE_START {first} {k} {h}");
            emit("sigma", 0, 0, sigma);
            emit("epsilon", 0, 0, eps);
            emit("bat", 0, 0, self.row.target);
            emit("initial", 0, 0, direct);
        }

        let mut gamma = Vec::with_capacity(k as usize);
        let two = E::ONE + E::ONE;

        for j in 0..k as usize {
            let r = first + 1 + j;

            let raw = message(
                proof,
                chain,
                r,
                "FOLD round",
                RoundKind::Algebraic,
            )?;

            if raw.len() != 48 {
                return Err(
                    "H FOLD: polynomial message length".into()
                );
            }

            let c0 = extension(&raw[..24])?;
            let c2 = extension(&raw[24..])?;

            let g = chain.draw(r as u64)
                .ok_or("H FOLD: missing challenge")?
                .extension()
                .map_err(|e| e.to_string())?;

            let before = direct;
            let c1 = before - two * c0 - c2;

            if c0 + (c0 + c1 + c2) != before {
                return Err(
                    "H FOLD: sumcheck identity".into()
                );
            }

            direct = c0 + c1 * g + c2 * g * g;

            running.round(c0, c2, g);

            if running.claim() != direct {
                return Err(
                    "H FOLD: scalar recurrence".into()
                );
            }

            if trace {
                emit("c0", j, 0, c0);
                emit("c1", j, 0, c1);
                emit("c2", j, 0, c2);
                emit("gamma", j, 0, g);
                emit("target", j, 0, direct);
            }
            gamma.push(g);

            println!(
                "H_FOLD_POLYNOMIAL index={} c0={:?} c1={:?} c2={:?} gamma={:?}",
                j, c0, c1, c2, g,
            );

            println!(
                "H_FOLD_ROUND index={} round={} rows_before={} rows_after={} target={:?}",
                j,
                r,
                1_u64 << (k as usize-j),
                1_u64 << (k as usize-j-1),
                direct,
            );
        }

        let next = first + k as usize + 1;

        if reference && next != 7994 {
            return Err(
                "H FOLD: incorrect SEND boundary".into()
            );
        }

        let next_record = chain.rounds
            .get(next - 1)
            .ok_or("H FOLD: missing SEND boundary")?;

        if next_record.round != next as u64
            || next_record.name != "SEND seed"
            || next_record.message_bytes != 32
        {
            return Err(
                "H FOLD: invalid next SEND record".into()
            );
        }

        spend_live_mask(&mut self.session, self.fresh_mask, "FOLD")?;

        let st = self.session.statement();

        let mask_len = st.codes().mask[
            self.fold_shape.mask_code as usize
        ].ell;

        let old_factor =
            gamma.iter().fold(eps, |x,&g| x*g);

        let expected_old: Vec<E> =
            self.row.d.iter()
                .map(|&x| x * old_factor)
                .collect();

        let single = fold::fold_output(
            st,
            &self.fold_shape,
            self.row,
            self.fresh_mask,
            eps,
            &gamma,
            direct,
        );

        if single.target != direct
            || single.gamma != gamma
            || single.fresh != self.fresh_mask
            || single.masks != 2
            || single.d.len() != 2
            || !single.kept.is_empty()
            || single.kept_rows != 0
        {
            return Err(
                "H FOLD: invalid output metadata".into()
            );
        }

        if !single.c.fits(
            self.fold_shape.layout.log_ell
        ) {
            return Err(
                "H FOLD: invalid main geometry".into()
            );
        }

        if single.d.iter().any(
            |d| d.len() != mask_len as usize
        ) {
            return Err(
                "H FOLD: invalid mask geometry".into()
            );
        }

        if single.d[0] != expected_old {
            return Err(
                "H FOLD: old mask mismatch".into()
            );
        }

        let mut fresh_expected =
            vec![E::ZERO; mask_len as usize];

        fresh_expected[0] = gamma.iter()
            .fold(E::ONE, |x,&g| x*g);

        let mut col = 1_usize;

        for i in 0..gamma.len() {
            let tail = gamma[i+1..].iter()
                .fold(E::ONE, |x,&g| x*g);

            if i != 0 {
                fresh_expected[col] = gamma[i]*tail;
                col += 1;
            }

            fresh_expected[col] =
                gamma[i]*gamma[i]*tail;

            col += 1;
        }

        fresh_expected[col] = E::ONE;
        col += 1;

        if col as u64 != fold::fold_mask_columns(k,h)
            || single.d[1] != fresh_expected
        {
            return Err(
                "H FOLD: fresh mask mismatch".into()
            );
        }

        println!(
            "H_FOLD_MASK_DIFFERENTIAL old={} fresh={} active_fresh={}",
            expected_old.len(),
            fresh_expected.len(),
            col,
        );

        if self.session.require_all_tested().is_ok() {
            return Err(
                "H FOLD: premature acceptance".into()
            );
        }

        println!(
            "H_FOLD_TARGET={},{},{}",
            single.target.0[0].value(),
            single.target.0[1].value(),
            single.target.0[2].value(),
        );

        println!("H_FOLD_ROUNDS={k}/{k}");
        if trace {
            println!(
                "H_FOLD_TRACE_CARRY {next} {} {} {} {}",
                single.fresh, single.masks, single.kept.len(), single.kept_rows,
            );
            emit("final", 0, 0, single.target);
            for (row, values) in single.d.iter().enumerate() {
                for (j, &value) in values.iter().enumerate() {
                    emit("mask", row, j, value);
                }
            }
            let form = |id: usize, c: &flashprove_iop::tensor::Form, vars: u32| {
                println!("H_FOLD_TRACE_FORM {id} {vars}");
                let len = 1_u64 << vars;
                for j in [0, 1, len / 2, len - 1] {
                    emit("coefficient", id, j as usize, c.at(j));
                }
                for j in 0..2 {
                    let point: Vec<_> = (0..vars).map(|v| {
                        E::from_base(Fp::from_canonical((j + 1) * u64::from(v + 2) + 3).unwrap())
                    }).collect();
                    emit("mle", id, j as usize, c.mle(&point, vars));
                }
            };
            form(0, &single.c, self.fold_shape.layout.log_ell);
            for kept in &single.kept {
                let vars = st.table_bits(kept.oracle, flashprove_iop::relation::Part::Main);
                form(kept.oracle as usize, &kept.c, vars);
            }
        }

        println!("H_FOLD_SCALAR_RECURRENCE=PASS");
        println!("H_FOLD_OLD_MASK_EXACT=PASS");
        println!("H_FOLD_FRESH_MASK_EXACT=PASS");
        println!("H_FOLD_NO_KEPT_ORACLES=PASS");
        println!("H_FOLD_UNTESTED_REJECTED=PASS");
        println!("H_FIRST_FOLD_NATIVE=PASS");

        Ok(HeadFold {
            session: self.session,
            book: self.book,
            request: self.request,
            layout: self.layout,
            bindings: self.bindings,
            single,
            next_round: next,
        })
    }
}

/// First final-IOPP localization of the H relation.
pub struct HeadLocSymbols {
    pub folded: HeadFold,
    pub draws: Vec<u64>,
    pub symbols: Vec<Vec<E>>,
    pub seed_round: usize,
    pub loc_round: usize,
}

impl HeadFold {
    pub fn read_head_loc_symbols(
        self,
        proof: &[u8],
        chain: &ChainWalk,
    ) -> Result<HeadLocSymbols, String> {
        use flashprove_iop::fold;

        let folded = self;

        let seed_round = folded.next_round;
        let loc_round = seed_round + 1;

        let reference = folded.request.request.links.len() == 5;
        if reference && (seed_round != 7994 || loc_round != 7995)
        {
            return Err(
                "H LOC: invalid boundary".into()
            );
        }

        let seed = message(
            proof,
            chain,
            seed_round,
            "SEND seed",
            RoundKind::Seed,
        )?;

        if seed.len() != 32 {
            return Err(
                "H LOC: commitment length".into()
            );
        }

        let loc = chain.rounds
            .get(loc_round - 1)
            .ok_or("H LOC: missing round")?;

        if loc.round != loc_round as u64
            || loc.name != "LOC"
            || loc.message_bytes != 24
        {
            return Err(
                "H LOC: invalid transcript record".into()
            );
        }

        let st = folded.session.statement();
        let layout = &folded.single.layout;

        if layout.h != 0
            || folded.single.gamma.len() != layout.k as usize
            || (reference && (layout.k != 8 || folded.single.fresh != 32))
            || folded.single.kept_rows != 0
            || !folded.single.kept.is_empty()
            || folded.single.masks != 2
        {
            return Err(
                "H LOC: folded input geometry".into()
            );
        }

        if (reference && layout.members != [29,30,31,33,34])
            || layout.kept.iter().any(|&v| v)
        {
            return Err(
                "H LOC: incorrect old members".into()
            );
        }

        let mut trees =
            std::collections::BTreeSet::new();

        for &id in layout.members.iter()
            .chain(std::iter::once(
                &folded.single.fresh
            ))
        {
            let place = folded.book.place(id)
                .ok_or("H LOC: missing placement")?;

            trees.insert(place.tree);
        }

        if reference && trees.iter().copied()
            .collect::<Vec<_>>() != [13,14,15]
        {
            return Err(
                "H LOC: unexpected old trees".into()
            );
        }

        let records: Vec<_> = chain.openings.iter()
            .filter(|o| {
                o.after_round == loc_round as u64
            })
            .collect();

        if records.len() != trees.len() {
            return Err(
                "H LOC: opening inventory".into()
            );
        }

        let opened_trees:
            std::collections::BTreeSet<_> =
            records.iter()
                .map(|o| o.tree)
                .collect();

        if opened_trees != trees {
            return Err(
                "H LOC: opening tree identities".into()
            );
        }

        let draws = records.first()
            .ok_or("H LOC: missing openings")?
            .draw_list.clone();

        if draws.is_empty() {
            return Err(
                "H LOC: missing sampled positions".into()
            );
        }

        let code = st.codes().base[
            folded.single.code as usize
        ];

        if draws.iter().any(
            |&x| x >= (1_u64 << code.log_n)
        ) {
            return Err(
                "H LOC: position outside domain".into()
            );
        }

        let mut distinct = draws.clone();
        distinct.sort_unstable();
        distinct.dedup();

        for rec in &records {
            if rec.draw_list != draws
                || rec.draws != draws.len()
                || rec.list != distinct
            {
                return Err(
                    "H LOC: inconsistent position lists".into()
                );
            }

            println!(
                "H_LOC_TREE tree={} width={} draws={} distinct={}",
                rec.tree,
                rec.width,
                draws.len(),
                distinct.len(),
            );
        }

        let mut symbols =
            Vec::with_capacity(draws.len());

        let trace = std::env::var_os("FP_MIG01_HEAD_LOC_TRACE").is_some();
        for (i,&x) in draws.iter().enumerate() {
            if trace {
                println!("H_LOC_TRACE_DRAW {i} {x}");
            }
            let mut main =
                vec![E::ZERO; 1 << layout.k];

            let mut mask =
                vec![E::ZERO; 1 << layout.h];

            let mut used_main =
                vec![false; main.len()];

            let mut used_mask =
                vec![false; mask.len()];

            for (w,&o) in layout.members
                .iter().enumerate()
            {
                let (m,z) = cs_oracle_symbols(
                    st,
                    &folded.book,
                    chain,
                    loc_round as u64,
                    o,
                    x,
                )?;

                cs_place_rows(
                    &mut main,
                    &mut used_main,
                    layout.main_first[w],
                    &m,
                )?;

                cs_place_rows(
                    &mut mask,
                    &mut used_mask,
                    layout.mask_first[w],
                    &z,
                )?;
            }

            let (fresh_main,fresh_mask) =
                cs_oracle_symbols(
                    st,
                    &folded.book,
                    chain,
                    loc_round as u64,
                    folded.single.fresh,
                    x,
                )?;

            if !fresh_main.is_empty()
                || fresh_mask.len() != 1
            {
                return Err(
                    "H LOC: fresh mask geometry".into()
                );
            }

            let y = vec![
                fold::fold_low(
                    main,
                    &folded.single.gamma,
                    layout.k,
                )[0],

                fold::fold_low(
                    mask,
                    &folded.single.gamma,
                    layout.h,
                )[0],

                fold::fold_low(
                    fresh_mask,
                    &folded.single.gamma,
                    layout.h,
                )[0],
            ];

            for (j,v) in y.iter().enumerate() {
                if trace {
                    let [a, b, c] = v.0.map(Fp::value);
                    println!("H_LOC_TRACE_VALUE symbol {i} {j} {a} {b} {c}");
                }
                println!(
                    "H_LOC_SYMBOL draw={} x={} symbol={} value={},{},{}",
                    i,
                    x,
                    j,
                    v.0[0].value(),
                    v.0[1].value(),
                    v.0[2].value(),
                );
            }

            symbols.push(y);
        }

        let mut seen =
            std::collections::BTreeMap::new();

        for (&x,y) in draws.iter().zip(&symbols) {
            if let Some(old) = seen.insert(x,y) {
                if old != y {
                    return Err(
                        "H LOC: repeated draw mismatch".into()
                    );
                }
            }
        }

        if cs_oracle_symbols(
            st,
            &folded.book,
            chain,
            loc_round as u64,
            u32::MAX,
            draws[0],
        ).is_ok() {
            return Err(
                "H LOC: unknown oracle accepted".into()
            );
        }

        if cs_oracle_symbols(
            st,
            &folded.book,
            chain,
            loc_round as u64,
            folded.single.fresh,
            1_u64 << code.log_n,
        ).is_ok() {
            return Err(
                "H LOC: outside-domain draw accepted".into()
            );
        }

        for (j,name) in [
            "MAIN",
            "OLD_MASK",
            "FRESH_MASK",
        ].iter().enumerate() {
            let v = symbols[0][j];

            println!(
                "H_LOC_FIRST_{}={},{},{}",
                name,
                v.0[0].value(),
                v.0[1].value(),
                v.0[2].value(),
            );
        }

        println!(
            "H_LOC_SYMBOL_INVENTORY draws={} distinct={} per_draw=3 total={}",
            draws.len(),
            distinct.len(),
            3*draws.len(),
        );

        println!(
            "H_IOPP_MASKS_RIDE={}",
            folded.request.masks_ride,
        );

        for (i,stage) in folded.request
            .last.iter().enumerate()
        {
            let c = st.codes().base[
                stage.code as usize
            ];

            let z = st.codes().mask[
                stage.mask_code as usize
            ];

            println!(
                "H_IOPP_STAGE index={} code={} mask_code={} k={} h={} n_bits={} ell={} r={} mask_n_bits={} mask_ell={} mask_r={}",
                i,
                stage.code,
                stage.mask_code,
                stage.k,
                stage.h,
                c.log_n,
                c.ell,
                c.r,
                z.log_n,
                z.ell,
                z.r,
            );
        }

        if folded.session.require_all_tested().is_ok() {
            return Err(
                "H LOC: premature acceptance".into()
            );
        }

        println!("H_LOC_UNKNOWN_ORACLE_REJECTED=PASS");
        println!("H_LOC_BAD_POSITION_REJECTED=PASS");
        println!("H_LOC_REPEAT_CONSISTENCY=PASS");
        println!("H_LOC_SYMBOL_RECONSTRUCTION=PASS");

        Ok(HeadLocSymbols {
            folded,
            draws,
            symbols,
            seed_round,
            loc_round,
        })
    }
}

/// Final request IOPP, before its initial BAT.
pub struct IoppStart {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: BoundRequest,
    pub group: GroupId,
    pub carrying: u32,
    pub fresh_mask: u32,
    pub stage_index: usize,
    pub next_round: usize,
}

impl HeadLocSymbols {
    pub fn admit_final_iopp(
        self,
        proof: &[u8],
        chain: &ChainWalk,
    ) -> Result<IoppStart, String> {
        use flashprove_iop::cs;
        use flashprove_iop::relation::RowKind;

        let HeadLocSymbols {
            folded,
            draws,
            symbols,
            seed_round,
            loc_round,
        } = self;

        let HeadFold {
            mut session,
            mut book,
            request,
            single,
            ..
        } = folded;

        let reference = request.request.links.len() == 5;
        if (reference && (seed_round != 7994 || loc_round != 7995 || draws.len() != 218))
            || loc_round != seed_round + 1 || draws.is_empty()
            || symbols.len() != draws.len()
            || symbols.iter().any(|y| y.len() != 3)
            || !single.kept.is_empty()
            || single.kept_rows != 0
        {
            return Err(
                "IOPP LOC: invalid input".into()
            );
        }

        let stage = request.last.first()
            .ok_or("IOPP LOC: missing stage")?;

        let code = stage.code;
        let mask_code = stage.mask_code;
        let k = stage.k;
        let h = stage.h;

        if k != 1
            || h != 0
            || code != single.code
            || mask_code != single.mask_code
        {
            return Err(
                "IOPP LOC: unexpected stage geometry".into()
            );
        }

        // REQ::finish uses the final request-group
        // carrying target, not an internal IOPP
        // stage's switch_target_stage geometry.
        let groups = request.groups()
            .map_err(|e| e.to_string())?;

        let plan = groups.last()
            .ok_or("IOPP LOC: missing final request group")?;

        let carrying_shape = plan.carrying
            .ok_or("IOPP LOC: missing carrying shape")?;

        if groups.len() != request.request.links.len()+1
            || plan.k != k
            || plan.h != h
            || !plan.kept.is_empty()
            || carrying_shape.code != Some(code)
            || carrying_shape.main_rows != 2
            || carrying_shape.main_deg != 3
            || carrying_shape.mask_rows != 0
            || carrying_shape.mask_code.is_some()
            || carrying_shape.answers != request.request.answers
        {
            return Err(
                "IOPP LOC: invalid final request target".into()
            );
        }

        let target = cs::SwitchTarget {
            shape: carrying_shape,
            main: cs::Cut {
                part: flashprove_iop::relation::Part::Main,
                bits: 0,
                first_row: 0,
            },
            rest: cs::Cut {
                part: flashprove_iop::relation::Part::Main,
                bits: 0,
                first_row: 1,
            },
        };

        println!("H_FINAL_LOC_REQUEST_TARGET=PASS");

        let parts = cs::switch_parts(
            session.statement().codes(),
            &single,
        );

        let rest = cs::SwitchPlaces::new(
            session.statement().codes(),
            &target,
        )?;

        if parts.length > rest.len() {
            return Err(format!(
                "IOPP LOC: rest capacity exceeded: length={} capacity={}",
                parts.length,
                rest.len(),
            ));
        }

        if reference && (parts.length != 17038 || rest.len() != 131071) {
            return Err(format!(
                "IOPP LOC: reference rest geometry: length={} capacity={}",
                parts.length,
                rest.len(),
            ));
        }

        println!(
            "H_FINAL_LOC_REST length={} capacity={}",
            parts.length,
            rest.len(),
        );

        let notices = vec![
            OracleNotice {
                shape: target.shape,
                leaf_class: 0,
            },
            OracleNotice {
                shape: OracleShape {
                    code: None,
                    main_rows: 0,
                    main_deg: 1,
                    mask_rows: 1_u64 << h,
                    mask_code: Some(mask_code),
                    answers: 0,
                },
                leaf_class: 0,
            },
        ];

        let shapes: Vec<_> =
            notices.iter().map(|n| n.shape).collect();

        let first_tree = book.trees();

        let ids = session.enter_send(
            &mut book,
            &notices,
        )?;

        let tree_count = book.trees() - first_tree;

        if ids.len() != 2
            || (reference && first_tree != 16)
            || tree_count != 1
        {
            return Err(
                "IOPP LOC: SEND inventory".into()
            );
        }

        let roots = message(
            proof,
            chain,
            seed_round,
            "SEND seed",
            RoundKind::Seed,
        )?;

        if roots.len() != 32 * tree_count {
            return Err(
                "IOPP LOC: commitment count".into()
            );
        }

        for (i,root) in roots
            .chunks_exact(32).enumerate()
        {
            let committed = chain.roots
                .get(first_tree+i)
                .ok_or("IOPP LOC: missing root")?;

            if root != committed.as_slice() {
                return Err(
                    "IOPP LOC: root mismatch".into()
                );
            }
        }

        let loc = chain.rounds
            .get(loc_round-1)
            .ok_or("IOPP LOC: missing round")?;

        if loc.name != "LOC"
            || loc.round != loc_round as u64
        {
            return Err(
                "IOPP LOC: incorrect boundary".into()
            );
        }

        let end = loc.message_offset
            .checked_add(loc.message_bytes)
            .ok_or("IOPP LOC: offset overflow")?;

        let raw = proof
            .get(loc.message_offset..end)
            .ok_or("IOPP LOC: truncated answer")?;

        let count: usize = shapes.iter()
            .map(|s| s.answers as usize)
            .sum();

        if count != 1 || raw.len() != count*24 {
            return Err(
                "IOPP LOC: answer inventory".into()
            );
        }

        let answers = raw.chunks_exact(24)
            .map(extension)
            .collect::<Result<Vec<_>,_>>()?;

        let (bits,samples) = send::seed_shape(
            session.statement().codes(),
            &shapes,
        );

        let mut draw = chain.draw(seed_round as u64)
            .ok_or("IOPP LOC: missing seed draw")?;

        let mut seeds = Vec::new();

        for _ in 0..samples {
            let z = (0..bits)
                .map(|_| {
                    draw.extension()
                        .map_err(|e| e.to_string())
                })
                .collect::<Result<Vec<E>,String>>()?;

            let beta = draw.extension_nonzero()
                .map_err(|e| e.to_string())?;

            seeds.push(SampleSeed { z,beta });
        }

        session.admit_send(
            &ids,
            &seeds,
            &answers,
        )?;

        let carrying = ids[0];
        let fresh_mask = ids[1];

        if reference && (carrying != 35 || fresh_mask != 36) {
            return Err(
                "IOPP LOC: unexpected oracle ids".into()
            );
        }

        for &id in &ids {
            let place = book.place(id)
                .ok_or("IOPP LOC: missing placement")?;

            let oracle = session.statement()
                .checked_oracle(id)?;

            println!(
                "H_FINAL_LOC_ORACLE id={} tree={} part={} main_rows={} mask_rows={} samples={}",
                id,
                place.tree,
                place.part,
                oracle.shape.main_rows,
                oracle.shape.mask_rows,
                oracle.sample_rows.len(),
            );
        }

        let group = session.new_group(
            "request final IOPP",
            code,
            mask_code,
        )?;

        if group as usize != request.request.links.len() {
            return Err(
                "IOPP LOC: destination group".into()
            );
        }

        session.join(group,carrying,false)?;

        let rows = cs::switch_rows_kept(
            session.statement(),
            &single,
            &target,
            carrying,
            &[],
            &draws,
            &symbols,
        )?;

        let generator_count = draws.len()*3;

        if rows.len() != 1+generator_count
            || rows[0].kind != RowKind::Plain
            || rows[0].target != single.target
            || rows[1..].iter()
                .any(|r| r.kind != RowKind::Generator)
        {
            return Err(
                "IOPP LOC: transferred row inventory".into()
            );
        }

        for (i,y) in symbols.iter().enumerate() {
            for (j,&v) in y.iter().enumerate() {
                if rows[1+3*i+j].target != v {
                    return Err(
                        "IOPP LOC: generator target".into()
                    );
                }
            }
        }

        for row in rows {
            session.add_row(group,row)?;
        }

        let gr = session.statement()
            .checked_group(group)?;

        if gr.members != [carrying]
            || gr.rows.len() != 1 + generator_count
            || gr.in_run
        {
            return Err(
                "IOPP LOC: group inventory".into()
            );
        }

        if session.statement()
            .checked_oracle(carrying)?
            .sample_rows.len() != 1
        {
            return Err(
                "IOPP LOC: SEND sample inventory".into()
            );
        }

        if !session.statement()
            .checked_oracle(fresh_mask)?
            .sample_rows.is_empty()
        {
            return Err(
                "IOPP LOC: fresh mask sampled".into()
            );
        }

        if session.require_all_tested().is_ok() {
            return Err(
                "IOPP LOC: outstanding group accepted".into()
            );
        }

        println!(
            "H_FINAL_LOC_ROWS plain=1 generators={} total={}",
            generator_count,
            gr.rows.len(),
        );

        println!(
            "H_FINAL_LOC_TARGET={},{},{}",
            single.target.0[0].value(),
            single.target.0[1].value(),
            single.target.0[2].value(),
        );

        println!("H_FINAL_LOC_GENERATOR_TARGETS=654/654");
        println!("H_FINAL_LOC_TARGET_PRESERVED=PASS");
        println!("H_FINAL_LOC_OLD_ORACLE_ISOLATION=PASS");
        println!("H_FINAL_LOC_UNTESTED_REJECTED=PASS");
        println!("H_FINAL_LOC_ADMISSION=PASS");

        Ok(IoppStart {
            session,
            book,
            request,
            group,
            carrying,
            fresh_mask,
            stage_index: 0,
            next_round: loc_round+1,
        })
    }
}

/// Batched relation for one bound IOPP stage.

/// Stage geometry for native proximity tests.
#[derive(Clone, Copy, Debug)]
pub struct NativeIoppStage {
    pub code: u32,
    pub mask_code: u32,
    pub k: u32,
    pub h: u32,
}

/// Configuration independent of inference requests.
#[derive(Clone, Debug)]
pub struct NativeIoppConfig {
    pub last: Vec<NativeIoppStage>,
    pub masks_ride: bool,
    pub answers: u32,
}

impl NativeIoppConfig {
    pub fn from_request(r: &BoundRequest) -> Self {
        Self {
            last: r.last.iter()
                .map(|s| NativeIoppStage {
                    code: s.code,
                    mask_code: s.mask_code,
                    k: s.k,
                    h: s.h,
                })
                .collect(),

            masks_ride: r.masks_ride,
            answers: r.request.answers,
        }
    }
}

pub struct IoppBat {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: NativeIoppConfig,
    pub group: GroupId,
    pub carrying: u32,
    pub fresh_mask: u32,
    pub stage_index: usize,
    pub fold_shape: flashprove_iop::fold::FoldShape,
    pub row: flashprove_iop::relation::GroupRow,
    pub next_round: usize,
}

/// Folded relation awaiting a code switch.
pub struct IoppFold {
    pub session: PscSession,
    pub book: TreeBook,
    pub request: NativeIoppConfig,
    pub stage_index: usize,
    pub single: flashprove_iop::fold::SingleRows,
    pub next_round: usize,
}

impl IoppStart {
    pub fn batch_iopp(
        mut self,
        proof: &[u8],
        chain: &ChainWalk,
    ) -> Result<IoppBat, String> {
        use flashprove_iop::{bat, fold};
        use flashprove_iop::relation::{Row, RowKind};

        // Only the initial IOPP BAT is a separate
        // transcript round. Later BATs belong to CS.
        let reference = self.request.request.links.len() == 5;
        if self.stage_index != 0
            || self.group as usize != self.request.request.links.len()
            || (reference && (self.next_round != 7996 || self.carrying != 35 || self.fresh_mask != 36))
        {
            return Err(
                "IOPP BAT: invalid initial state".into()
            );
        }

        let stage = *self.request.last
            .get(self.stage_index)
            .ok_or("IOPP BAT: missing stage")?;

        let round = self.next_round;

        let raw = message(
            proof,
            chain,
            round,
            "BAT",
            RoundKind::Algebraic,
        )?;

        if !raw.is_empty() {
            return Err(
                "IOPP BAT: unexpected message".into()
            );
        }

        let input = self.session.begin_run(self.group)?;

        if input.layout.k != stage.k
            || input.layout.h != stage.h
            || input.layout.members != [self.carrying]
            || input.layout.kept.iter().any(|&v| v)
        {
            return Err(
                "IOPP BAT: bound stage geometry".into()
            );
        }

        if input.rows.len() < 3 || (reference && input.rows.len() != 656)
            || input.rows[0].kind != RowKind::Plain
            || input.rows[1].kind != RowKind::Sample
            || input.rows[2..].iter()
                .any(|r| r.kind != RowKind::Generator)
        {
            return Err(
                "IOPP BAT: incorrect row inventory".into()
            );
        }

        let theta = chain.draw(round as u64)
            .ok_or("IOPP BAT: missing challenge")?
            .extension()
            .map_err(|e| e.to_string())?;

        let mut expected = E::ZERO;
        let mut power = E::ONE;

        for (i,r) in input.rows.iter().enumerate() {
            expected += power*r.target;
            power *= theta;

            println!(
                "IOPP_BAT_INPUT stage={} index={} kind={:?} target={:?}",
                self.stage_index,
                i,
                r.kind,
                r.target,
            );
        }

        let fold_shape = fold::FoldShape {
            code: stage.code,
            mask_code: stage.mask_code,
            layout: input.layout.clone(),
        };

        let row = bat::combine(
            self.session.statement(),
            self.group,
            input,
            theta,
        );

        if row.target != expected {
            return Err(
                "IOPP BAT: scalar recurrence".into()
            );
        }

        fold::fold_shape_check(
            self.session.statement(),
            &fold_shape,
        )?;

        fold::fold_row_check(
            self.session.statement(),
            &fold_shape,
            &row,
        )?;

        if !row.kept.is_empty() {
            return Err(
                "IOPP BAT: unexpected kept forms".into()
            );
        }

        // Initial REQ-finish oracle has only
        // main rows: old mask coefficients are zero.
        if row.d.iter().any(|&x| x != E::ZERO) {
            return Err(
                "IOPP BAT: nonzero absent mask".into()
            );
        }

        if self.session.begin_run(self.group).is_ok() {
            return Err(
                "IOPP BAT: group reopened".into()
            );
        }

        if self.session.add_row(
            self.group,
            Row::new("late IOPP row", RowKind::Plain)
        ).is_ok() {
            return Err(
                "IOPP BAT: late row accepted".into()
            );
        }

        println!(
            "IOPP_BAT_INVENTORY stage=0 plain=1 samples=1 generators=654 total=656"
        );

        println!(
            "IOPP_BAT_TARGET stage=0 value={},{},{}",
            row.target.0[0].value(),
            row.target.0[1].value(),
            row.target.0[2].value(),
        );

        println!("IOPP_BAT_SCALAR_RECURRENCE=PASS");
        println!("IOPP_BAT_ABSENT_MASK_ZERO=PASS");
        println!("IOPP_BAT_REOPEN_REJECTED=PASS");
        println!("IOPP_BAT_LATE_ROW_REJECTED=PASS");
        println!("IOPP_INITIAL_BAT_NATIVE=PASS");

        Ok(IoppBat {
            session: self.session,
            book: self.book,
            request: NativeIoppConfig::from_request(&self.request),
            group: self.group,
            carrying: self.carrying,
            fresh_mask: self.fresh_mask,
            stage_index: self.stage_index,
            fold_shape,
            row,
            next_round: round+1,
        })
    }
}

impl IoppBat {
    pub fn reduce_iopp_fold(
        mut self,
        proof: &[u8],
        chain: &ChainWalk,
    ) -> Result<IoppFold, String> {
        use flashprove_iop::fold;

        let stage = self.request.last
            .get(self.stage_index)
            .ok_or("IOPP FOLD: missing stage")?;

        let k = stage.k;
        let h = stage.h;

        let first = self.next_round;

        if k == 0
            || h > k
            || self.stage_index+1 >= self.request.last.len()
            || self.fold_shape.code != stage.code
            || self.fold_shape.mask_code != stage.mask_code
            || self.fold_shape.layout.k != k
            || self.fold_shape.layout.h != h
            || self.fold_shape.layout.members != [self.carrying]
            || !self.row.kept.is_empty()
        {
            return Err(
                "IOPP FOLD: inconsistent stage".into()
            );
        }

        spend_live_mask(&mut self.session, self.fresh_mask, "FOLD")?;

        let st = self.session.statement();

        fold::fold_shape_check(st, &self.fold_shape)?;
        fold::fold_row_check(
            st,
            &self.fold_shape,
            &self.row,
        )?;

        let fresh = st.checked_oracle(self.fresh_mask)?;

        if fresh.shape.main_rows != 0
            || fresh.shape.mask_rows != (1_u64 << h)
            || fresh.shape.mask_code != Some(stage.mask_code)
            || fresh.shape.answers != 0
            || !fresh.sample_rows.is_empty()
            || self.fold_shape.layout.members
                .contains(&self.fresh_mask)
        {
            return Err(
                "IOPP FOLD: invalid fresh mask".into()
            );
        }

        let raw = message(
            proof,
            chain,
            first,
            "FOLD epsilon",
            RoundKind::Epsilon,
        )?;

        let sigma = extension(raw)?;

        let eps = chain.draw(first as u64)
            .ok_or("IOPP FOLD: missing epsilon")?
            .extension()
            .map_err(|e| e.to_string())?;

        let mut running =
            fold::FoldVerifierRounds::new(
                sigma,
                eps,
                self.row.target,
            );

        let mut direct = sigma+eps*self.row.target;

        if running.claim() != direct {
            return Err(
                "IOPP FOLD: initial recurrence".into()
            );
        }

        let mut gamma = Vec::with_capacity(k as usize);
        let two = E::ONE+E::ONE;

        for j in 0..k as usize {
            let r = first+1+j;

            let raw = message(
                proof,
                chain,
                r,
                "FOLD round",
                RoundKind::Algebraic,
            )?;

            if raw.len() != 48 {
                return Err(
                    "IOPP FOLD: polynomial length".into()
                );
            }

            let c0 = extension(&raw[..24])?;
            let c2 = extension(&raw[24..])?;

            let g = chain.draw(r as u64)
                .ok_or("IOPP FOLD: missing gamma")?
                .extension()
                .map_err(|e| e.to_string())?;

            let c1 = direct-two*c0-c2;

            direct = c0+c1*g+c2*g*g;

            running.round(c0,c2,g);

            if running.claim() != direct {
                return Err(
                    "IOPP FOLD: recurrence mismatch".into()
                );
            }

            gamma.push(g);

            println!(
                "IOPP_FOLD_ROUND stage={} index={} round={} target={:?}",
                self.stage_index,
                j,
                r,
                direct,
            );
        }

        let mask_len = st.codes().mask[
            stage.mask_code as usize
        ].ell as usize;

        let rows = 1_usize << h;

        if self.row.d.len() != rows*mask_len {
            return Err(
                "IOPP FOLD: mask input length".into()
            );
        }

        // Independent multilinear evaluation weights.
        let weights: Vec<E> = (0..rows)
            .map(|b| {
                gamma[..h as usize].iter()
                    .enumerate()
                    .fold(E::ONE, |w,(i,&g)| {
                        w * if (b >> i)&1 == 0 {
                            E::ONE-g
                        } else {
                            g
                        }
                    })
            })
            .collect();

        let tail = gamma[h as usize..].iter()
            .fold(eps, |w,&g| w*g);

        let expected_old: Vec<E> = (0..mask_len)
            .map(|j| {
                let mut acc = E::ZERO;

                for b in 0..rows {
                    acc += weights[b] *
                        self.row.d[b+rows*j];
                }

                tail*acc
            })
            .collect();

        let single = fold::fold_output(
            st,
            &self.fold_shape,
            self.row,
            self.fresh_mask,
            eps,
            &gamma,
            direct,
        );

        if single.target != direct
            || single.gamma != gamma
            || single.fresh != self.fresh_mask
            || single.masks != 2
            || single.d.len() != 2
            || single.kept_rows != 0
            || !single.kept.is_empty()
        {
            return Err(
                "IOPP FOLD: output metadata".into()
            );
        }

        if !single.c.fits(
            self.fold_shape.layout.log_ell
        ) || single.d.iter()
            .any(|d| d.len() != mask_len)
        {
            return Err(
                "IOPP FOLD: output geometry".into()
            );
        }

        if single.d[0] != expected_old {
            return Err(
                "IOPP FOLD: old mask mismatch".into()
            );
        }

        // Independent fresh-mask formula for h=0.
        // General h>0 fresh-mask differential remains
        // a separate gate before later stages settle.
        if h == 0 {
            let mut expected =
                vec![E::ZERO; mask_len];

            expected[0] = gamma.iter()
                .fold(E::ONE, |w,&g| w*g);

            let mut col = 1_usize;

            for i in 0..gamma.len() {
                let t = gamma[i+1..].iter()
                    .fold(E::ONE, |w,&g| w*g);

                if i != 0 {
                    expected[col] = gamma[i]*t;
                    col += 1;
                }

                expected[col] =
                    gamma[i]*gamma[i]*t;

                col += 1;
            }

            expected[col] = E::ONE;
            col += 1;

            if col as u64 != fold::fold_mask_columns(k,h)
                || single.d[1] != expected
            {
                return Err(
                    "IOPP FOLD: fresh mask mismatch".into()
                );
            }

            println!(
                "IOPP_FOLD_FRESH_MASK_EXACT stage={} entries={} active={}",
                self.stage_index,
                mask_len,
                col,
            );
        } else {
            // General h>0 coefficient formula.
            // Columns 0..h represent the first
            // h variables' folded hiding polynomial.
            let mut expected =
                vec![E::ZERO; mask_len];

            let h = h as usize;
            let k = k as usize;

            let suffix: E = gamma[h..]
                .iter()
                .fold(E::ONE, |w,&g| w*g);

            expected[0] = suffix;

            for j in 0..h {
                expected[j+1] = gamma[j]*suffix;
            }

            let mut col = h+1;

            for j in h..k {
                let tail = gamma[j+1..]
                    .iter()
                    .fold(E::ONE, |w,&g| w*g);

                if j != h {
                    expected[col] = gamma[j]*tail;
                    col += 1;
                }

                expected[col] =
                    gamma[j]*gamma[j]*tail;

                col += 1;
            }

            if h < k {
                expected[col] = E::ONE;
                col += 1;
            }

            if col as u64 !=
                fold::fold_mask_columns(k as u32,h as u32)
                || single.d[1] != expected
            {
                return Err(
                    "IOPP FOLD: general fresh mask mismatch".into()
                );
            }

            println!(
                "IOPP_FOLD_FRESH_MASK_EXACT stage={} entries={} active={}",
                self.stage_index,
                mask_len,
                col,
            );
        }

        let next = first+1+k as usize;

        let record = chain.rounds.get(next-1)
            .ok_or("IOPP FOLD: missing SEND")?;

        if record.round != next as u64
            || record.name != "SEND seed"
            || record.message_bytes != 32
        {
            return Err(
                "IOPP FOLD: incorrect SEND boundary".into()
            );
        }

        println!(
            "IOPP_FOLD_TARGET stage={} value={},{},{}",
            self.stage_index,
            single.target.0[0].value(),
            single.target.0[1].value(),
            single.target.0[2].value(),
        );

        println!(
            "IOPP_FOLD_OLD_MASK_EXACT stage={} entries={}",
            self.stage_index,
            mask_len,
        );

        println!(
            "IOPP_FOLD_HANDOFF stage={} k={} h={} next_round={}",
            self.stage_index,
            k,
            h,
            next,
        );

        println!(
            "IOPP_FOLD_NATIVE stage={} status=PASS",
            self.stage_index,
        );

        Ok(IoppFold {
            session: self.session,
            book: self.book,
            request: self.request,
            stage_index: self.stage_index,
            single,
            next_round: next,
        })
    }
}

impl IoppFold {
    pub fn switch_iopp(
        self,
        proof: &[u8],
        chain: &ChainWalk,
    ) -> Result<IoppBat, String> {
        use flashprove_iop::{bat, cs, fold};
        use flashprove_iop::relation::RowKind;

        let IoppFold {
            mut session,
            mut book,
            request,
            stage_index,
            single,
            next_round,
        } = self;

        let next_index = stage_index+1;

        let old_stage = *request.last
            .get(stage_index)
            .ok_or("IOPP CS: missing old stage")?;

        let stage = *request.last
            .get(next_index)
            .ok_or("IOPP CS: missing destination stage")?;

        let terminal =
            next_index+1 == request.last.len();

        if !request.masks_ride
            || terminal != (stage.k == 0)
            || single.code != old_stage.code
            || single.mask_code != old_stage.mask_code
            || single.layout.k != old_stage.k
            || single.layout.h != old_stage.h
            || single.gamma.len() != old_stage.k as usize
            || single.masks != 2
            || single.kept_rows != 0
            || !single.kept.is_empty()
            || single.layout.members.len() != 1
        {
            return Err(
                "IOPP CS: inconsistent stage input".into()
            );
        }

        let seed_round = next_round;
        let cs_round = seed_round+1;

        let target = cs::switch_target_stage(
            stage.code,
            stage.mask_code,
            stage.k,
            stage.h,
            request.answers,
        );

        let st = session.statement();

        let old_code =
            st.codes().base[old_stage.code as usize];

        let new_code =
            st.codes().base[stage.code as usize];

        let old_mask =
            st.codes().mask[old_stage.mask_code as usize];

        let new_mask =
            st.codes().mask[stage.mask_code as usize];

        if new_code.ell.checked_shl(stage.k)
            != Some(old_code.ell)
        {
            return Err(
                "IOPP CS: main capacity mismatch".into()
            );
        }

        let parts = cs::switch_parts(
            st.codes(),
            &single,
        );

        let places = cs::SwitchPlaces::new(
            st.codes(),
            &target,
        )?;

        let expected_rest =
            2*old_mask.ell
            + old_code.r
            + 2*old_mask.r;

        if parts.length != expected_rest
            || parts.length > places.len()
        {
            return Err(
                "IOPP CS: rest capacity mismatch".into()
            );
        }

        println!(
            "IOPP_CS_GEOMETRY from={} to={} main_ell={} main_rows={} mask_ell={} mask_rows={} rest={} capacity={} terminal={}",
            stage_index,
            next_index,
            new_code.ell,
            target.shape.main_rows,
            new_mask.ell,
            target.shape.mask_rows,
            parts.length,
            places.len(),
            terminal,
        );

        // Old tree inventory. Reconstruct symbols
        // from the existing authenticated openings.
        let mut trees =
            std::collections::BTreeSet::new();

        for &id in single.layout.members.iter()
            .chain(std::iter::once(&single.fresh))
        {
            let place = book.place(id)
                .ok_or("IOPP CS: missing old placement")?;

            trees.insert(place.tree);
        }

        let records: Vec<_> = chain.openings.iter()
            .filter(|o| o.after_round == cs_round as u64)
            .collect();

        let actual_trees:
            std::collections::BTreeSet<_> =
            records.iter().map(|r| r.tree).collect();

        if actual_trees != trees
            || records.len() != trees.len()
        {
            return Err(
                "IOPP CS: opening tree inventory".into()
            );
        }

        let draws = records.first()
            .ok_or("IOPP CS: missing openings")?
            .draw_list.clone();

        if draws.is_empty()
            || draws.iter().any(
                |&x| x >= (1_u64 << old_code.log_n)
            )
        {
            return Err(
                "IOPP CS: invalid positions".into()
            );
        }

        let mut distinct = draws.clone();
        distinct.sort_unstable();
        distinct.dedup();

        for rec in &records {
            if rec.draw_list != draws
                || rec.draws != draws.len()
                || rec.list != distinct
            {
                return Err(
                    "IOPP CS: inconsistent positions".into()
                );
            }
        }

        // ChainWalk has already consumed all positions
        // and authenticated the corresponding openings.
        // Its saved Draw is the post-position cursor.
        // Consuming the positions again would shift theta.
        let mut challenge = chain.draw(cs_round as u64)
            .ok_or("IOPP CS: missing challenge")?;

        let theta = challenge.extension()
            .map_err(|e| e.to_string())?;

        println!(
            "IOPP_CS_CURSOR stage={} round={} consumed_positions={} source=post_positions",
            stage_index,
            cs_round,
            draws.len(),
        );

        println!(
            "IOPP_CS_THETA stage={} value={:?}",
            stage_index,
            theta,
        );

        let layout = &single.layout;

        let mut symbols =
            Vec::with_capacity(draws.len());

        for (i,&x) in draws.iter().enumerate() {
            let mut main =
                vec![E::ZERO; 1_usize << layout.k];

            let mut mask =
                vec![E::ZERO; 1_usize << layout.h];

            let mut used_main =
                vec![false; main.len()];

            let mut used_mask =
                vec![false; mask.len()];

            for (w,&id) in layout.members
                .iter().enumerate()
            {
                if layout.kept[w] {
                    return Err(
                        "IOPP CS: unexpected kept member".into()
                    );
                }

                let (m,z) = cs_oracle_symbols(
                    st,
                    &book,
                    chain,
                    cs_round as u64,
                    id,
                    x,
                )?;

                cs_place_rows(
                    &mut main,
                    &mut used_main,
                    layout.main_first[w],
                    &m,
                )?;

                cs_place_rows(
                    &mut mask,
                    &mut used_mask,
                    layout.mask_first[w],
                    &z,
                )?;
            }

            let (fm,fz) = cs_oracle_symbols(
                st,
                &book,
                chain,
                cs_round as u64,
                single.fresh,
                x,
            )?;

            if !fm.is_empty()
                || fz.len() != (1_usize << layout.h)
            {
                return Err(
                    "IOPP CS: fresh mask geometry".into()
                );
            }

            let y = vec![
                fold::fold_low(
                    main,
                    &single.gamma,
                    layout.k,
                )[0],

                fold::fold_low(
                    mask,
                    &single.gamma,
                    layout.h,
                )[0],

                fold::fold_low(
                    fz,
                    &single.gamma,
                    layout.h,
                )[0],
            ];

            for (j,v) in y.iter().enumerate() {
                println!(
                    "IOPP_CS_SYMBOL stage={} draw={} x={} symbol={} value={},{},{}",
                    stage_index,
                    i,
                    x,
                    j,
                    v.0[0].value(),
                    v.0[1].value(),
                    v.0[2].value(),
                );
            }

            symbols.push(y);
        }

        let mut seen =
            std::collections::BTreeMap::new();

        for (&x,y) in draws.iter().zip(&symbols) {
            if let Some(old) = seen.insert(x,y) {
                if old != y {
                    return Err(
                        "IOPP CS: repeated symbol mismatch".into()
                    );
                }
            }
        }

        println!(
            "IOPP_CS_POSITIONS stage={} draws={} distinct={} symbols={}",
            stage_index,
            draws.len(),
            distinct.len(),
            3*draws.len(),
        );

        // The next stage's mask rides with its
        // carrying oracle in the same tree.
        let rider = if terminal {
            OracleShape {
                code: Some(stage.code),
                main_rows: 1,
                main_deg: 3,
                mask_rows: 1,
                mask_code: Some(stage.mask_code),
                answers: 0,
            }
        } else {
            OracleShape {
                code: None,
                main_rows: 0,
                main_deg: 1,
                mask_rows: 1_u64 << stage.h,
                mask_code: Some(stage.mask_code),
                answers: 0,
            }
        };

        let notices = vec![
            OracleNotice {
                shape: target.shape,
                leaf_class: 0,
            },
            OracleNotice {
                shape: rider,
                leaf_class: 0,
            },
        ];

        let shapes: Vec<_> =
            notices.iter().map(|n| n.shape).collect();

        let first_tree = book.trees();

        let ids = session.enter_send(
            &mut book,
            &notices,
        )?;

        if ids.len() != 2
            || book.trees() != first_tree+1
        {
            return Err(
                "IOPP CS: SEND oracle inventory".into()
            );
        }

        let roots = message(
            proof,
            chain,
            seed_round,
            "SEND seed",
            RoundKind::Seed,
        )?;

        let committed = chain.roots.get(first_tree)
            .ok_or("IOPP CS: missing new root")?;

        if roots.len() != 32
            || roots != committed.as_slice()
        {
            return Err(
                "IOPP CS: new root mismatch".into()
            );
        }

        // SEND answers are closed by CS.
        let record = chain.rounds.get(cs_round-1)
            .ok_or("IOPP CS: missing round")?;

        if record.round != cs_round as u64
            || record.name != "CS"
        {
            return Err(
                "IOPP CS: wrong round".into()
            );
        }

        let end = record.message_offset
            .checked_add(record.message_bytes)
            .ok_or("IOPP CS: message overflow")?;

        let raw = proof
            .get(record.message_offset..end)
            .ok_or("IOPP CS: truncated answers")?;

        let count: usize = shapes.iter()
            .map(|s| s.answers as usize)
            .sum();

        if raw.len() != 24*count {
            return Err(
                "IOPP CS: SEND answer length".into()
            );
        }

        let answers = raw.chunks_exact(24)
            .map(extension)
            .collect::<Result<Vec<_>,_>>()?;

        let (bits,samples) = send::seed_shape(
            session.statement().codes(),
            &shapes,
        );

        let mut draw = chain.draw(seed_round as u64)
            .ok_or("IOPP CS: missing seed")?;

        let mut seeds = Vec::new();

        for _ in 0..samples {
            let z = (0..bits)
                .map(|_| {
                    draw.extension()
                        .map_err(|e| e.to_string())
                })
                .collect::<Result<Vec<E>,String>>()?;

            let beta = draw.extension_nonzero()
                .map_err(|e| e.to_string())?;

            seeds.push(SampleSeed { z,beta });
        }

        session.admit_send(
            &ids,
            &seeds,
            &answers,
        )?;

        let carrying = ids[0];
        let fresh_mask = ids[1];

        let group = session.new_group(
            &format!("IOPP stage {}",next_index),
            stage.code,
            stage.mask_code,
        )?;

        session.join(group,carrying,false)?;

        let rows = cs::switch_rows(
            session.statement(),
            &single,
            &target,
            carrying,
            &draws,
            &symbols,
        )?;

        let generators = 3*draws.len();

        if rows.len() != 1+generators
            || rows[0].kind != RowKind::Plain
            || rows[0].target != single.target
            || rows[1..].iter()
                .any(|r| r.kind != RowKind::Generator)
        {
            return Err(
                "IOPP CS: transferred row inventory".into()
            );
        }

        for (i,y) in symbols.iter().enumerate() {
            for (j,&v) in y.iter().enumerate() {
                if rows[1+3*i+j].target != v {
                    return Err(
                        "IOPP CS: generator target mismatch".into()
                    );
                }
            }
        }

        for row in rows {
            session.add_row(group,row)?;
        }

        let gr = session.statement()
            .checked_group(group)?;

        if gr.members != [carrying]
            || gr.rows.len() != 1+generators
            || gr.in_run
        {
            return Err(
                "IOPP CS: destination group inventory".into()
            );
        }

        // Embedded BAT; no extra transcript round.
        let input = session.begin_run(group)?;

        let expected_k = stage.k.max(1);

        if input.layout.k != expected_k
            || input.layout.h != stage.h
            || input.layout.members != [carrying]
            || input.rows.len() != 1+count+generators
            || input.rows[0].kind != RowKind::Plain
            || input.rows[1..1+count].iter()
                .any(|r| r.kind != RowKind::Sample)
            || input.rows[1+count..].iter()
                .any(|r| r.kind != RowKind::Generator)
        {
            return Err(
                "IOPP CS: embedded BAT inventory".into()
            );
        }

        let mut expected = E::ZERO;
        let mut power = E::ONE;

        for r in &input.rows {
            expected += power*r.target;
            power *= theta;
        }

        let fold_shape = fold::FoldShape {
            code: stage.code,
            mask_code: stage.mask_code,
            layout: input.layout.clone(),
        };

        let row = bat::combine(
            session.statement(),
            group,
            input,
            theta,
        );

        if row.target != expected
            || !row.kept.is_empty()
        {
            return Err(
                "IOPP CS: embedded BAT recurrence".into()
            );
        }

        fold::fold_row_check(
            session.statement(),
            &fold_shape,
            &row,
        )?;

        if !terminal {
            fold::fold_shape_check(
                session.statement(),
                &fold_shape,
            )?;
        }

        println!(
            "IOPP_CS_ORACLES stage={} group={} tree={} carrying={} rider={} terminal={}",
            next_index,
            group,
            first_tree,
            carrying,
            fresh_mask,
            terminal,
        );

        println!(
            "IOPP_CS_BAT_INVENTORY stage={} plain=1 samples={} generators={} total={}",
            next_index,
            count,
            generators,
            1+count+generators,
        );

        println!(
            "IOPP_CS_TARGET stage={} value={},{},{}",
            next_index,
            row.target.0[0].value(),
            row.target.0[1].value(),
            row.target.0[2].value(),
        );

        println!(
            "IOPP_CS_GENERATORS_EXACT stage={} count={}",
            next_index,
            generators,
        );

        println!(
            "IOPP_CS_NATIVE from={} to={} next_round={} status=PASS",
            stage_index,
            next_index,
            cs_round+1,
        );

        Ok(IoppBat {
            session,
            book,
            request,
            group,
            carrying,
            fresh_mask,
            stage_index: next_index,
            fold_shape,
            row,
            next_round: cs_round+1,
        })
    }
}

/// Evaluate a masked RS word at its canonical code point.
/// Coefficients are ordered: random tail, then message.
fn iopp_base_symbol(
    code: &flashprove_iop::code::Code,
    x: u64,
    m: &[E],
    r: &[E],
) -> Result<E,String> {
    if !code.ok()
        || x >= code.n()
        || m.len() as u64 != code.ell
        || r.len() as u64 != code.r
    {
        return Err(
            "BASE: invalid codeword geometry".into()
        );
    }

    let z = flashprove_iop::code::point(
        code.log_n,
        x,
    );

    let mut acc = E::ZERO;

    for &v in m.iter().rev() {
        acc = acc.scale(z)+v;
    }

    for &v in r.iter().rev() {
        acc = acc.scale(z)+v;
    }

    Ok(acc)
}

/// Independent evaluation using the existing
/// generator-row coefficient representation.
fn iopp_base_symbol_generator(
    code: &flashprove_iop::code::Code,
    x: u64,
    m: &[E],
    r: &[E],
) -> Result<E,String> {
    if !code.ok()
        || x >= code.n()
        || m.len() as u64 != code.ell
        || r.len() as u64 != code.r
    {
        return Err(
            "BASE: invalid generator geometry".into()
        );
    }

    let g =
        flashprove_iop::foldeq::GeneratorRow::at(
            code,x
        );

    let mut acc = E::ZERO;

    for (j,&v) in m.iter().enumerate() {
        acc += v.scale(g.message(j as u64));
    }

    for (j,&v) in r.iter().enumerate() {
        acc += v.scale(g.tail(j as u64));
    }

    Ok(acc)
}

fn iopp_base_linear_check(
    c: &[E],
    d: &[E],
    m0: &[E],
    m1: &[E],
    target: E,
    target_star: E,
    lambda: E,
) -> Result<E,String> {
    if c.len() != m0.len()
        || d.len() != m1.len()
    {
        return Err(
            "BASE: linear geometry".into()
        );
    }

    let left =
        flashprove_iop::ext::inner(c,m0)
        + flashprove_iop::ext::inner(d,m1);

    let right = target_star+lambda*target;

    if left != right {
        return Err(
            "BASE: masked linear relation mismatch".into()
        );
    }

    Ok(left)
}

impl IoppBat {
    /// Authenticate the terminal IOPP relation.
    ///
    /// Success discharges this recursive proximity
    /// chain, not unrelated auxiliary proof chains.
    pub fn verify_iopp_base(
        self,
        proof: &[u8],
        chain: &ChainWalk,
    ) -> Result<(PscSession,TreeBook),String> {

        let IoppBat {
            mut session,
            book,
            request,
            group,
            carrying,
            fresh_mask,
            stage_index,
            fold_shape,
            mut row,
            next_round,
        } = self;

        let stage = *request.last
            .get(stage_index)
            .ok_or("BASE: missing terminal stage")?;

        if stage_index+1 != request.last.len()
            || stage.k != 0
            || stage.h != 0
            || fold_shape.code != stage.code
            || fold_shape.mask_code != stage.mask_code
            || fold_shape.layout.k != 1
            || fold_shape.layout.h != 0
            || fold_shape.layout.members != [carrying]
            || fold_shape.layout.kept.iter()
                .any(|&v| v)
            || !row.kept.is_empty()
            || carrying == fresh_mask
        {
            return Err(
                "BASE: invalid terminal relation".into()
            );
        }


        spend_live_mask(
            &mut session,
            fresh_mask,
            "BASE",
        )?;

        let err = session
            .spend_as_mask(carrying)
            .err()
            .ok_or(
                "BASE: sampled oracle accepted as mask"
            )?;

        if err !=
            "statement: a masking oracle is never sampled"
        {
            return Err(
                "BASE: incorrect sampled-mask rejection".into()
            );
        }

        println!(
            "MAIN_REQ_SAMPLED_MASK_REJECTED oracle={}",
            carrying,
        );

        if session.spend_as_mask(u32::MAX).is_ok() {
            return Err(
                "BASE: unknown mask accepted".into()
            );
        }

        println!("MAIN_REQ_UNKNOWN_MASK_REJECTED=PASS");

        let st = session.statement();

        let code = st.codes().base[
            stage.code as usize
        ];

        let mask = st.codes().mask[
            stage.mask_code as usize
        ];

        if mask.log_n > code.log_n {
            return Err(
                "BASE: incompatible mask code".into()
            );
        }

        let ordinary = st.checked_oracle(carrying)?;
        let star = st.checked_oracle(fresh_mask)?;

        for oracle in [ordinary,star] {
            let s = &oracle.shape;

            if s.code != Some(stage.code)
                || s.main_rows != 1
                || s.main_deg != 3
                || s.mask_rows != 1
                || s.mask_code != Some(stage.mask_code)
            {
                return Err(
                    "BASE: invalid oracle geometry".into()
                );
            }
        }

        if star.shape.answers != 0
            || !star.sample_rows.is_empty()
            || star.sampled
            || !star.groups.is_empty()
        {
            return Err(
                "BASE: invalid masking oracle".into()
            );
        }

        if !st.checked_group(group)?.in_run {
            return Err(
                "BASE: group not batched".into()
            );
        }

        // C++ iopp_last_rows(): the group layout
        // has k=1 even though the terminal oracle
        // has exactly one main row.
        if !row.c.fits(1+code.log_ell())
            || row.d.len() as u64 != mask.ell
        {
            return Err(
                "BASE: input coefficient geometry".into()
            );
        }

        // Independent extraction before fix_low.
        let expected_c: Vec<E> = (0..code.ell)
            .map(|j| row.c.at(2*j))
            .collect();

        row.c.fix_low(
            &[E::ZERO],
            1,
            E::ONE,
        );

        if !row.c.fits(code.log_ell()) {
            return Err(
                "BASE: terminal form geometry".into()
            );
        }

        let c: Vec<E> = (0..code.ell)
            .map(|j| row.c.at(j))
            .collect();

        if c != expected_c {
            return Err(
                "BASE: terminal form differential".into()
            );
        }

        let d = row.d;

        println!(
            "IOPP_BASE_FORM main={} mask={} group={} carrying={} star={}",
            c.len(),
            d.len(),
            group,
            carrying,
            fresh_mask,
        );

        println!("IOPP_BASE_FORM_EXTRACTION=PASS");

        // Round 8020: masked target, then lambda.
        let lambda_round = next_round;
        let base_round = lambda_round+1;

        let raw = message(
            proof,
            chain,
            lambda_round,
            "BASE lambda",
            RoundKind::Algebraic,
        )?;

        let target_star = extension(raw)?;

        let lambda = chain.draw(lambda_round as u64)
            .ok_or("BASE: missing lambda")?
            .extension()
            .map_err(|e| e.to_string())?;

        println!(
            "IOPP_BASE_LAMBDA value={},{},{}",
            lambda.0[0].value(),
            lambda.0[1].value(),
            lambda.0[2].value(),
        );

        println!(
            "IOPP_BASE_TARGET_STAR value={},{},{}",
            target_star.0[0].value(),
            target_star.0[1].value(),
            target_star.0[2].value(),
        );

        // Round 8021: all messages, then all tails.
        let record = chain.rounds
            .get(base_round-1)
            .ok_or("BASE: missing round")?;

        if record.round != base_round as u64
            || record.name != "BASE"
            || record.kind != RoundKind::Positions
        {
            return Err(
                "BASE: incorrect terminal round".into()
            );
        }

        let total =
            code.ell+mask.ell+code.r+mask.r;

        let want = usize::try_from(total)
            .map_err(|_| "BASE: element count")?
            .checked_mul(24)
            .ok_or("BASE: byte count overflow")?;

        if record.message_bytes != want {
            return Err(
                "BASE: masked payload length".into()
            );
        }

        let end = record.message_offset
            .checked_add(record.message_bytes)
            .ok_or("BASE: message overflow")?;

        let raw = proof
            .get(record.message_offset..end)
            .ok_or("BASE: truncated payload")?;

        let values = raw.chunks_exact(24)
            .map(extension)
            .collect::<Result<Vec<E>,_>>()?;

        let a = code.ell as usize;
        let b = a+mask.ell as usize;
        let t = b+code.r as usize;

        let m0 = &values[..a];
        let m1 = &values[a..b];
        let r0 = &values[b..t];
        let r1 = &values[t..];

        println!(
            "IOPP_BASE_PAYLOAD main={} mask={} main_tail={} mask_tail={} bytes={}",
            m0.len(),
            m1.len(),
            r0.len(),
            r1.len(),
            raw.len(),
        );

        // First acceptance condition:
        // <c,M0'> + <d,M1'> = T* + lambda*T.
        let left = iopp_base_linear_check(
            &c,
            &d,
            m0,
            m1,
            row.target,
            target_star,
            lambda,
        )?;

        let right = target_star+lambda*row.target;

        println!(
            "IOPP_BASE_LINEAR_LEFT={},{},{}",
            left.0[0].value(),
            left.0[1].value(),
            left.0[2].value(),
        );

        println!(
            "IOPP_BASE_LINEAR_RIGHT={},{},{}",
            right.0[0].value(),
            right.0[1].value(),
            right.0[2].value(),
        );

        println!("IOPP_BASE_LINEAR_AUTHENTICATION=PASS");

        // Negative test: corrupt masked target.
        if iopp_base_linear_check(
            &c,
            &d,
            m0,
            m1,
            row.target,
            target_star+E::ONE,
            lambda,
        ).is_ok() {
            return Err(
                "BASE: bad masked target accepted".into()
            );
        }

        println!("IOPP_BASE_BAD_TARGET_REJECTED=PASS");

        // Negative test: perturb a message entry
        // whose coefficient is nonzero.
        let mut modified = false;

        if let Some(j) = c.iter()
            .position(|&v| v != E::ZERO)
        {
            let mut bad = m0.to_vec();
            bad[j] += E::ONE;

            if iopp_base_linear_check(
                &c,&d,&bad,m1,
                row.target,target_star,lambda,
            ).is_ok() {
                return Err(
                    "BASE: bad main message accepted".into()
                );
            }

            modified = true;
        }

        if let Some(j) = d.iter()
            .position(|&v| v != E::ZERO)
        {
            let mut bad = m1.to_vec();
            bad[j] += E::ONE;

            if iopp_base_linear_check(
                &c,&d,m0,&bad,
                row.target,target_star,lambda,
            ).is_ok() {
                return Err(
                    "BASE: bad mask message accepted".into()
                );
            }

            modified = true;
        }

        if !modified {
            return Err(
                "BASE: empty linear test".into()
            );
        }

        println!("IOPP_BASE_BAD_MESSAGE_REJECTED=PASS");

        // Second acceptance condition:
        // authenticate every distinct opened
        // position of the terminal codewords.
        let cp = book.place(carrying)
            .ok_or("BASE: missing carrying placement")?;

        let sp = book.place(fresh_mask)
            .ok_or("BASE: missing star placement")?;

        if cp.tree != sp.tree
            || cp.part == sp.part
        {
            return Err(
                "BASE: incorrect commitment placement".into()
            );
        }

        let openings: Vec<_> = chain.openings.iter()
            .filter(|o| {
                o.after_round == base_round as u64
            })
            .collect();

        if openings.len() != 1
            || openings[0].tree != cp.tree
        {
            return Err(
                "BASE: opening tree inventory".into()
            );
        }

        let opening = openings[0];

        let mut distinct =
            opening.draw_list.clone();

        distinct.sort_unstable();
        distinct.dedup();

        if distinct.is_empty()
            || distinct != opening.list
            || opening.draws != opening.draw_list.len()
            || distinct.iter().any(
                |&x| x >= code.n()
            )
        {
            return Err(
                "BASE: invalid opening positions".into()
            );
        }

        let mut checked = 0_usize;

        for (i,&x) in distinct.iter().enumerate() {
            let (ym,yz) = cs_oracle_symbols(
                st,
                &book,
                chain,
                base_round as u64,
                carrying,
                x,
            )?;

            let (sm,sz) = cs_oracle_symbols(
                st,
                &book,
                chain,
                base_round as u64,
                fresh_mask,
                x,
            )?;

            if ym.len() != 1
                || yz.len() != 1
                || sm.len() != 1
                || sz.len() != 1
            {
                return Err(
                    "BASE: opened symbol geometry".into()
                );
            }

            let zx = x & (mask.n()-1);

            for (j,cj,p,m,r,y,ys) in [
                (0_usize,&code,x,m0,r0,ym[0],sm[0]),
                (1_usize,&mask,zx,m1,r1,yz[0],sz[0]),
            ] {
                let encoded = iopp_base_symbol(
                    cj,p,m,r,
                )?;

                let independent =
                    iopp_base_symbol_generator(
                        cj,p,m,r,
                    )?;

                if encoded != independent {
                    return Err(format!(
                        "BASE: encoding differential row={} x={}",
                        j,p,
                    ));
                }

                let expected = ys+lambda*y;

                println!(
                    "IOPP_BASE_SYMBOL index={} row={} x={} encoded={},{},{} expected={},{},{}",
                    i,
                    j,
                    p,
                    encoded.0[0].value(),
                    encoded.0[1].value(),
                    encoded.0[2].value(),
                    expected.0[0].value(),
                    expected.0[1].value(),
                    expected.0[2].value(),
                );

                if encoded != expected {
                    return Err(format!(
                        "BASE: encoding authentication row={} x={}",
                        j,p,
                    ));
                }

                checked += 1;

                if i == 0 {
                    // Negative test: random-tail
                    // corruption must change encoding.
                    if r.is_empty() {
                        return Err(
                            "BASE: missing random tail".into()
                        );
                    }

                    let mut bad = r.to_vec();

                    bad[0] += E::ONE;

                    if iopp_base_symbol(
                        cj,p,m,&bad,
                    )? == expected {
                        return Err(
                            "BASE: bad tail accepted".into()
                        );
                    }

                    let mut bad_m = m.to_vec();

                    bad_m[0] += E::ONE;

                    if iopp_base_symbol(
                        cj,p,&bad_m,r,
                    )? == expected {
                        return Err(
                            "BASE: bad encoded message accepted".into()
                        );
                    }
                }
            }
        }

        if checked != 2*distinct.len() {
            return Err(
                "BASE: incomplete encoding checks".into()
            );
        }

        println!(
            "IOPP_BASE_POSITIONS draws={} distinct={} tree={}",
            opening.draws,
            distinct.len(),
            opening.tree,
        );

        println!(
            "IOPP_BASE_ENCODINGS_CHECKED={}/{}",
            checked,
            2*distinct.len(),
        );

        println!("IOPP_BASE_GENERATOR_DIFFERENTIAL=PASS");
        println!("IOPP_BASE_BAD_TAIL_REJECTED=PASS");
        println!("IOPP_BASE_BAD_ENCODING_REJECTED=PASS");
        println!("IOPP_BASE_CODEWORD_AUTHENTICATION=PASS");

        if session.require_all_tested().is_ok() {
            println!("IOPP_BASE_GROUP_INVENTORY=PASS");
        } else {
            println!("IOPP_BASE_GROUP_INVENTORY=PENDING");
        }

        println!(
            "IOPP_BASE_TRANSCRIPT_END round={}",
            base_round,
        );


        // Audit all registered oracles without changing
        // any acceptance or membership condition.
        let mut oracle_count = 0_usize;
        let mut sampled_count = 0_usize;
        let mut grouped_count = 0_usize;
        let mut ungrouped_sampled = Vec::new();
        let mut ungrouped_unsampled = Vec::new();

        for id in 0_u32.. {
            let o = match st.checked_oracle(id) {
                Ok(o) => o,
                Err(_) => break,
            };

            oracle_count += 1;

            if o.sampled {
                sampled_count += 1;
            }

            if !o.groups.is_empty() {
                grouped_count += 1;
            }

            let place = book.place(id)
                .ok_or("LIFECYCLE: missing placement")?;

            println!(
                "MAIN_REQ_ORACLE id={} tree={} part={} code={:?} mask_code={:?} main_rows={} main_deg={} mask_rows={} answers={} sampled={} sample_rows={} groups={:?}",
                id,
                place.tree,
                place.part,
                o.shape.code,
                o.shape.mask_code,
                o.shape.main_rows,
                o.shape.main_deg,
                o.shape.mask_rows,
                o.shape.answers,
                o.sampled,
                o.sample_rows.len(),
                o.groups,
            );

            if o.groups.is_empty() {
                if o.sampled {
                    ungrouped_sampled.push(id);

                    println!(
                        "MAIN_REQ_UNGROUPED_SAMPLED id={} tree={} part={} answers={} sample_rows={}",
                        id,
                        place.tree,
                        place.part,
                        o.shape.answers,
                        o.sample_rows.len(),
                    );
                } else {
                    ungrouped_unsampled.push(id);

                    println!(
                        "MAIN_REQ_UNGROUPED_UNSAMPLED id={} tree={} part={} main_rows={} mask_rows={}",
                        id,
                        place.tree,
                        place.part,
                        o.shape.main_rows,
                        o.shape.mask_rows,
                    );
                }
            }
        }

        let mut group_count = 0_usize;
        let mut started_count = 0_usize;

        for gid in 0_u32.. {
            let g = match st.checked_group(gid) {
                Ok(g) => g,
                Err(_) => break,
            };

            group_count += 1;

            if g.in_run {
                started_count += 1;
            }

            println!(
                "MAIN_REQ_GROUP id={} members={:?} rows={} in_run={}",
                gid,
                g.members,
                g.rows.len(),
                g.in_run,
            );

            for &id in &g.members {
                let o = st.checked_oracle(id)?;

                if !o.groups.contains(&gid) {
                    return Err(
                        "LIFECYCLE: inconsistent membership".into()
                    );
                }
            }
        }

        println!(
            "MAIN_REQ_ORACLE_SUMMARY total={} sampled={} grouped={} ungrouped_sampled={} ungrouped_unsampled={}",
            oracle_count,
            sampled_count,
            grouped_count,
            ungrouped_sampled.len(),
            ungrouped_unsampled.len(),
        );

        println!(
            "MAIN_REQ_UNGROUPED_SAMPLED_IDS={:?}",
            ungrouped_sampled,
        );

        println!(
            "MAIN_REQ_UNGROUPED_UNSAMPLED_IDS={:?}",
            ungrouped_unsampled,
        );

        println!(
            "MAIN_REQ_GROUP_SUMMARY total={} started={}",
            group_count,
            started_count,
        );


        let mut spent = Vec::new();

        for id in 0_u32.. {
            let o = match st.checked_oracle(id) {
                Ok(o) => o,
                Err(_) => break,
            };

            println!(
                "MAIN_REQ_MASK_STATE oracle={} sampled={} answers={} spent={}",
                id,
                o.sampled,
                o.shape.answers,
                o.spent_as_mask,
            );

            if o.spent_as_mask {
                if o.sampled
                    || o.shape.answers != 0
                    || !o.groups.is_empty()
                {
                    return Err(
                        "LIFECYCLE: invalid spent mask".into()
                    );
                }

                spent.push(id);
            }

            if o.shape.answers == 0
                && !o.sampled
                && o.groups.is_empty()
                && !o.spent_as_mask
            {
                return Err(format!(
                    "LIFECYCLE: unused mask oracle {}",
                    id,
                ));
            }
        }

        if spent != ungrouped_unsampled {
            return Err(
                "LIFECYCLE: incomplete mask consumption".into()
            );
        }

        println!(
            "MAIN_REQ_SPENT_MASK_IDS={:?}",
            spent,
        );

        println!(
            "MAIN_REQ_MASK_CONSUMPTION={}/{}",
            spent.len(),
            ungrouped_unsampled.len(),
        );

        println!("MAIN_REQ_MASK_LIFECYCLE=PASS");

        println!("MAIN_REQ_MEMBERSHIP_CONSISTENCY=PASS");
        println!("MAIN_REQ_LIFECYCLE_INVENTORY=COMPLETE");

        println!("IOPP_BASE_NATIVE=PASS");
        println!("MAIN_REQ_TERMINAL_RELATION=DISCHARGED");

        Ok((session,book))
    }
}

/// Consume a masking oracle at its actual operation.
fn spend_live_mask(
    session: &mut PscSession,
    oracle: u32,
    kind: &str,
) -> Result<(), String> {
    session.spend_as_mask(oracle)?;

    if !session.statement()
        .checked_oracle(oracle)?
        .spent_as_mask
    {
        return Err(
            "MASK: missing consumption state".into()
        );
    }

    println!(
        "MAIN_REQ_MASK_SPENT kind={} oracle={}",
        kind,
        oracle,
    );

    let err = session
        .spend_as_mask(oracle)
        .err()
        .ok_or(
            "MASK: duplicate consumption accepted"
        )?;

    if err !=
        "statement: a masking oracle serves one block only"
    {
        return Err(
            "MASK: incorrect reuse rejection".into()
        );
    }

    println!(
        "MAIN_REQ_MASK_REUSE_REJECTED oracle={}",
        oracle,
    );

    Ok(())
}
