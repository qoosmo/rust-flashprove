//! Native reconstruction of the first request SEND.
//! Upstream: ReqVerifier::first(), blocks/iop/req.h.
//! Diagnostic only: sample equations are not yet
//! discharged by the first-chain proximity argument.

use flashprove_field::{Ext3 as E, Fp};
use flashprove_iop::book::{OracleNotice, TreeBook};
use flashprove_iop::code::Codes;
use flashprove_iop::relation::Statement;
use flashprove_iop::req_bound::BoundRequest;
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

pub fn inspect(proof: &[u8], chain: &ChainWalk, parameters: &[u8]) -> Result<(), String> {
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

    let groups = req.groups().map_err(|e| e.to_string())?;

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

    Ok(())
}
