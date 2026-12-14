use crate::{
    native_key_inputs::NativeKeyParameters, OpeningSchedule, RootSource, ScheduledOpening,
};

use flashprove_iop::{code::Codes, shapes::LinShape};

use flashprove_transcript::first_query::{parse_parameters, Parameters};

const ONCE: u64 = 0x46524d02;
const SHARED: u64 = 0x4c494e01;
const SECOND: u64 = 0x4c494e02;

#[derive(Clone)]
struct Tree {
    chain: u64,
    root: usize,
    number: u32,
    n: u32,
    nz: u32,
    main: Vec<usize>,
    mask: Vec<usize>,
}

impl Tree {
    fn opening(&self, chain: u64, round: u64) -> ScheduledOpening {
        ScheduledOpening {
            chain,
            after_round: round,
            tree: self.number,
            root: RootSource::Received {
                chain: self.chain,
                index: self.root,
            },
            log_n: self.n,
            log_n_zk: self.nz,
            main_symbols: self.main.clone(),
            mask_symbols: self.mask.clone(),
            salt: None,
        }
    }
}

fn item<'a>(p: &'a Parameters, name: &str) -> Result<&'a [u8], String> {
    let mut found = p.items.iter().filter(|x| x.name == name);

    let x = found.next().ok_or_else(|| format!("missing {name}"))?;

    if found.next().is_some() {
        return Err(format!("duplicate {name}"));
    }

    Ok(&x.value)
}

fn position_rounds(p: &Parameters, skip: usize) -> Vec<u64> {
    let mut at = 0_u64;
    let mut out = Vec::new();
    for r in p.rounds.iter().skip(skip) {
        for _ in 0..r.count {
            at += 1;
            if r.positions != 0 {
                out.push(at);
            }
        }
    }
    out
}

fn tree(
    chain: u64,
    root: usize,
    number: u32,
    n: u32,
    nz: u32,
    main: Vec<usize>,
    mask: Vec<usize>,
) -> Tree {
    Tree {
        chain,
        root,
        number,
        n,
        nz,
        main,
        mask,
    }
}

fn add(
    schedule: &mut OpeningSchedule,
    chain: u64,
    round: u64,
    trees: &[&Tree],
) -> Result<(), String> {
    let mut openings = Vec::new();

    for t in trees {
        openings.push(t.opening(chain, round));
    }

    if schedule.by_round.insert((chain, round), openings).is_some() {
        return Err("duplicate schedule round".into());
    }

    Ok(())
}

/// Canonical stage records at the tail of the native ranges item.
/// Both KEY schedule construction and algebraic WF verification use this parser.
pub(crate) fn wf_stages(
    policy: &[u8],
    p: &Parameters,
) -> Result<Vec<crate::request_start::NativeIoppStage>, String> {
    let nf = crate::native_code_inventory::stage_choices(
        std::str::from_utf8(policy).map_err(|e| e.to_string())?,
        "once-ranges",
    )?
    .len()
        + 1;
    if !(2..=9).contains(&nf) {
        return Err("unsupported WF stage count".into());
    }
    // Extract WF stage geometry from canonical
    // ranges metadata. Its tail contains:
    // stage count, policy-derived stage records, masks_ride.

    let ranges = item(p, "ranges")?;

    let tail = ranges
        .get(
            ranges
                .len()
                .checked_sub(16 + 32 * nf)
                .ok_or("truncated WF ranges")?..,
        )
        .ok_or("missing WF stage tail")?;

    let word = |i: usize| -> Result<u64, String> {
        Ok(u64::from_le_bytes(
            tail.get(i * 8..i * 8 + 8)
                .ok_or("truncated stage word")?
                .try_into()
                .map_err(|_| "invalid stage word")?,
        ))
    };

    if word(0)? != nf as u64 || word(1 + 4 * nf)? != 1 {
        return Err("unsupported WF stage tail".into());
    }

    let stage = |i: usize| {
        Ok::<_, String>((
            u32::try_from(word(1 + 4 * i)?).map_err(|_| "code overflow")?,
            u32::try_from(word(2 + 4 * i)?).map_err(|_| "mask code overflow")?,
            u32::try_from(word(3 + 4 * i)?).map_err(|_| "k overflow")?,
            u32::try_from(word(4 + 4 * i)?).map_err(|_| "h overflow")?,
        ))
    };

    (0..nf)
        .map(|i| {
            let (code, mask_code, k, h) = stage(i)?;
            if h > k || (k == 0) != (i + 1 == nf) {
                return Err("invalid WF stage topology".into());
            }
            Ok(crate::request_start::NativeIoppStage {
                code,
                mask_code,
                k,
                h,
            })
        })
        .collect()
}

pub fn derive(policy: &[u8], native: &NativeKeyParameters) -> Result<OpeningSchedule, String> {
    let p1 = parse_parameters(&native.once).map_err(|e| e.to_string())?;

    let p2 = parse_parameters(&native.shared).map_err(|e| e.to_string())?;

    let p3 = parse_parameters(&native.second).map_err(|e| e.to_string())?;

    let codes = Codes::parse(item(&p1, "codes")?).map_err(|e| e.to_string())?;

    let lin = LinShape::parse(item(&p1, "the test on the table")?).map_err(|e| e.to_string())?;

    if let Some(f) = lin.fault_with(&codes) {
        return Err(format!("KEY LIN shape: {f}"));
    }

    let model = crate::native_wf_model::derive(policy)?;

    if lin.matrix_rows != model.rows
        || !lin.masks_ride
        || lin.own_split_needed()
        || !lin.shared_split_needed()
        || !lin.masks_ahead
        || !(2..=9).contains(&lin.test_u.len())
        || !(2..=9).contains(&lin.test_omega.len())
        || !(2..=9).contains(&lin.test_own.len())
    {
        return Err("unsupported KEY schedule topology".into());
    }

    if item(&p1, "codes")? != item(&p2, "codes")?
        || item(&p1, "the test on the table")? != item(&p2, "the test on the table")?
    {
        return Err("inconsistent shared shape".into());
    }

    let a = position_rounds(&p1, 1);
    let b = position_rounds(&p2, 0);
    let c = position_rounds(&p3, 0);

    let (nu, no, nw) = (lin.test_u.len(), lin.test_omega.len(), lin.test_own.len());
    let nf = crate::native_code_inventory::stage_choices(
        std::str::from_utf8(policy).map_err(|e| e.to_string())?,
        "once-ranges",
    )?
    .len()
        + 1;
    if !(2..=9).contains(&nf) || a.len() != nf || b.len() != 1 + nu + no || c.len() != nw {
        return Err(format!(
            "unsupported opening-round inventory: {a:?} {b:?} {c:?}"
        ));
    }

    let stages = wf_stages(policy, &p1)?;
    let stage = |i: usize| -> Result<(u32, u32, u32, u32), String> {
        let s = stages.get(i).ok_or("missing WF stage")?;
        Ok((s.code, s.mask_code, s.k, s.h))
    };

    let main_n = |id: u32| {
        codes
            .base
            .get(id as usize)
            .map(|x| x.log_n)
            .ok_or("missing main code".to_string())
    };

    let mask_n = |id: u32| {
        codes
            .mask
            .get(id as usize)
            .map(|x| x.log_n)
            .ok_or("missing mask code".to_string())
    };

    let rows = |k: u32| -> Result<usize, String> {
        1_usize
            .checked_shl(k)
            .ok_or("row dimension overflow".into())
    };

    let mut schedule = OpeningSchedule::default();

    // ONCE WF proximity openings.

    let (m, z, _, h) = stage(0)?;

    let wf = tree(
        ONCE,
        1,
        1,
        main_n(m)?,
        mask_n(z)?,
        vec![model.main_rows as usize, 0],
        vec![3 * model.own_mask_rows as usize, 3 * rows(h)?],
    );

    add(&mut schedule, ONCE, a[0], &[&wf])?;

    for (i, &round) in a.iter().enumerate().skip(1).take(nf - 1) {
        let (m, z, k, h) = stage(i)?;

        let (main, mask) = if i + 1 == nf {
            (vec![3, 3], vec![3, 3])
        } else {
            (vec![3 * rows(k)?, 0], vec![3 * rows(h)?, 3 * rows(h)?])
        };

        let t = tree(
            ONCE,
            i + 1,
            (i + 1) as u32,
            main_n(m)?,
            mask_n(z)?,
            main,
            mask,
        );

        add(&mut schedule, ONCE, round, &[&t])?;
    }

    // SHARED stored table opening.

    let table = ScheduledOpening {
        chain: SHARED,
        after_round: b[0],
        tree: 0,
        root: RootSource::Table,
        log_n: lin.fold.index.code.log_n,
        log_n_zk: 0,
        main_symbols: vec![1_usize
            .checked_shl(lin.fold.index.v)
            .ok_or("stored table row overflow")?],
        mask_symbols: vec![0],
        salt: Some(lin.fold.index.salt_bytes as usize),
    };

    schedule.by_round.insert((SHARED, b[0]), vec![table]);

    let u0 = lin.test_u[0];

    let u = tree(
        SHARED,
        0,
        0,
        main_n(u0.code)?,
        mask_n(u0.mask_code)?,
        vec![3 * lin.fold.u.main_rows as usize, 0],
        vec![0, 3 * rows(u0.h)?],
    );

    let o0 = lin.test_omega[0];

    let omega = tree(
        SHARED,
        1,
        1,
        main_n(o0.code)?,
        0,
        vec![3 * lin.omega.main_rows as usize],
        vec![0],
    );

    let split_n = mask_n(lin.shared_mask_code)?;

    let split = tree(
        SHARED,
        2,
        2,
        split_n,
        split_n,
        vec![0],
        vec![3 * lin.shared_split.mask_rows as usize],
    );

    add(&mut schedule, SHARED, b[1], &[&u, &split])?;

    let fresh = |chain: u64,
                 root: usize,
                 number: u32,
                 stage: flashprove_iop::shapes::IoppStage,
                 terminal: bool|
     -> Result<Tree, String> {
        let (main, mask) = if terminal {
            if stage.k != 0 || stage.h != 0 {
                return Err("invalid terminal tree".into());
            }
            (vec![3, 3], vec![3, 3])
        } else {
            (
                vec![3 * rows(stage.k)?, 0],
                vec![3 * rows(stage.h)?, 3 * rows(stage.h)?],
            )
        };
        Ok(tree(
            chain,
            root,
            number,
            main_n(stage.code)?,
            mask_n(stage.mask_code)?,
            main,
            mask,
        ))
    };

    for i in 1..nu {
        let number = i + 2;
        let t = fresh(SHARED, number, number as u32, lin.test_u[i], i + 1 == nu)?;
        add(&mut schedule, SHARED, b[1 + i], &[&t])?;
    }

    let rider_n = mask_n(o0.mask_code)?;
    let rider_number = nu + 2;
    let omega_rider = tree(
        SHARED,
        rider_number,
        rider_number as u32,
        rider_n,
        rider_n,
        vec![0],
        vec![3 * rows(o0.h)?],
    );
    add(
        &mut schedule,
        SHARED,
        b[1 + nu],
        &[&omega, &split, &omega_rider],
    )?;

    for i in 1..no {
        let number = rider_number + i;
        let t = fresh(
            SHARED,
            number,
            number as u32,
            lin.test_omega[i],
            i + 1 == no,
        )?;
        add(&mut schedule, SHARED, b[1 + nu + i], &[&t])?;
    }

    // SECOND: inherited index masks, W and Omega.

    let index_n = mask_n(lin.own_mask_code)?;

    let index = tree(
        ONCE,
        0,
        0,
        index_n,
        index_n,
        vec![0],
        vec![3 * model.index_mask_rows as usize],
    );

    let w0 = lin.test_own[0];

    let w = tree(
        ONCE,
        nf + 1,
        (nf + 1) as u32,
        main_n(w0.code)?,
        mask_n(w0.mask_code)?,
        vec![3 * lin.w.main_rows as usize, 0],
        vec![3 * lin.w.mask_rows as usize, 3 * rows(w0.h)?],
    );

    add(&mut schedule, SECOND, c[0], &[&index, &w, &omega])?;

    // The SECOND book retains ONCE's trees and adopts Omega in one slot.
    // Fresh SECOND roots have local root indices starting at zero, but their
    // hashed tree numbers follow the inherited and adopted slots.
    for (i, &round) in c.iter().enumerate().skip(1).take(nw - 1) {
        let number = nf + 2 + i;
        let t = fresh(SECOND, i - 1, number as u32, lin.test_own[i], i + 1 == nw)?;
        add(&mut schedule, SECOND, round, &[&t])?;
    }

    let rounds = nf + 1 + nu + no + nw;
    // The two shared tests and the second test contain respectively one,
    // two, and two extra openings relative to one opening per draw round.
    if schedule.len() != rounds + 5 || schedule.by_round.len() != rounds {
        return Err("incorrect derived opening inventory".into());
    }

    Ok(schedule)
}

#[cfg(test)]
mod mig01_key_corpus {
    use super::*;
    use crate::native_model_identity::{
        configuration, identify_anchor, public_shape, read_unproved_table, TableRole,
    };
    use crate::native_statement::{derive_second, derive_shared, encode_items};
    use crate::{binding_root, walk_chain, BindingShape, ChainInputs, Session};
    use flashprove_transcript::first_query::parameters_digest;

    fn replay(
        proof: &[u8],
        offset: usize,
        config: [u8; 32],
        root: [u8; 32],
        table: &[u8],
        native: &NativeKeyParameters,
        schedule: &OpeningSchedule,
    ) -> Result<(), String> {
        let mut p1 = parse_parameters(&native.once).map_err(|e| e.to_string())?;
        let p2 = parse_parameters(&native.shared).map_err(|e| e.to_string())?;
        let p3 = parse_parameters(&native.second).map_err(|e| e.to_string())?;
        let pd1 = parameters_digest(&native.once).map_err(|e| e.to_string())?;
        let pd2 = parameters_digest(&native.shared).map_err(|e| e.to_string())?;
        let pd3 = parameters_digest(&native.second).map_err(|e| e.to_string())?;
        if p1.rounds.first().map(|r| r.name.as_str()) != Some("RECORD") {
            return Err("missing RECORD".into());
        }
        p1.rounds.remove(0);
        let binding =
            BindingShape::from_item(item(&p1, "binding tree")?).map_err(|e| e.to_string())?;
        let mut session = Session::default();
        let statement = encode_items(&[("table", table)])?;
        let c1 = walk_chain(
            proof,
            offset,
            &ChainInputs {
                label: ONCE,
                plan: &p1,
                parameters_digest: pd1,
                statement: &statement,
                configuration: config,
                schedule,
                given_salt: None,
                table_root: Some(root),
                follows: &[],
            },
            &mut session,
        )
        .map_err(|e| format!("ONCE: {e:?}"))?;
        println!(
            "KEY_REPLAY_CHAIN label=ONCE rounds={} roots={} openings={} end={}",
            c1.rounds.len(),
            c1.roots.len(),
            c1.openings.len(),
            c1.end
        );
        let seal1 = c1.seal.ok_or("missing ONCE seal")?;
        let (broot, place, used) = binding_root(
            proof.get(c1.end..).ok_or("binding offset")?,
            binding,
            &config,
            &seal1,
        )
        .map_err(|e| e.to_string())?;
        if place != 0 {
            return Err("invalid KEY binding place".into());
        }
        let statement = derive_shared(table, &broot)?;
        let c2 = walk_chain(
            proof,
            c1.end.checked_add(used).ok_or("binding overflow")?,
            &ChainInputs {
                label: SHARED,
                plan: &p2,
                parameters_digest: pd2,
                statement: &statement,
                configuration: config,
                schedule,
                given_salt: Some(broot),
                table_root: Some(root),
                follows: &[],
            },
            &mut session,
        )
        .map_err(|e| format!("SHARED: {e:?}"))?;
        println!(
            "KEY_REPLAY_CHAIN label=SHARED rounds={} roots={} openings={} end={}",
            c2.rounds.len(),
            c2.roots.len(),
            c2.openings.len(),
            c2.end
        );
        let seal2 = c2.seal.ok_or("missing SHARED seal")?;
        let statement = derive_second(&seal1, &seal2)?;
        let c3 = walk_chain(
            proof,
            c2.end,
            &ChainInputs {
                label: SECOND,
                plan: &p3,
                parameters_digest: pd3,
                statement: &statement,
                configuration: config,
                schedule,
                given_salt: None,
                table_root: Some(root),
                follows: &[&c1, &c2],
            },
            &mut session,
        )
        .map_err(|e| format!("SECOND: {e:?}"))?;
        println!(
            "KEY_REPLAY_CHAIN label=SECOND rounds={} roots={} openings={} end={}",
            c3.rounds.len(),
            c3.roots.len(),
            c3.openings.len(),
            c3.end
        );
        if c3.end != proof.len()
            || c1.openings.len() + c2.openings.len() + c3.openings.len() != schedule.len()
        {
            return Err("incomplete KEY replay".into());
        }
        Ok(())
    }
    #[test]
    #[ignore = "requires pinned upstream proof corpus"]
    fn key_replay_all_profiles() {
        let base = std::path::PathBuf::from(
            std::env::var_os("FP_KEY_FIXTURES").expect("fixture directory"),
        );
        for name in [
            "full-size",
            "full-size-clipped-gap",
            "accepted-proof",
            "accepted-proof-clipped-gap",
        ] {
            println!("MIG01_KEY_START={name}");
            let f = base.join(name);
            let read =
                |p: &str| std::fs::read(f.join(p)).unwrap_or_else(|e| panic!("{name}: {p}: {e}"));
            let (policy, layout, scales, key) = (
                read("config/policy.txt"),
                read("config/layout.txt"),
                read("config/KL.bin"),
                read("ivk/key.bin"),
            );
            let id = read("ID.txt");
            let id = std::str::from_utf8(&id).unwrap().trim();
            assert_eq!(id.len(), 64);
            let mut expected = [0u8; 32];
            for (i, x) in expected.iter_mut().enumerate() {
                *x = u8::from_str_radix(&id[2 * i..2 * i + 2], 16).unwrap();
            }
            let config = configuration(&policy, &layout, &scales).unwrap();
            let table = read_unproved_table(
                &key,
                TableRole::Anchor,
                config,
                public_shape(&policy).unwrap(),
            )
            .unwrap();
            let identified = identify_anchor(table, &expected).unwrap();
            let table = identified.table();
            let model = crate::native_wf_model::derive(&policy)
                .unwrap_or_else(|e| panic!("{name}: WF geometry: {e}"));
            println!("KEY_WF_GEOMETRY rows={} column_bits={} pending={} masks={} main_rows={} own_mask_rows={} index_mask_rows={}",model.rows,model.k_col,model.pending,model.index_masks,model.main_rows,model.own_mask_rows,model.index_mask_rows);
            let native = crate::native_key_inputs::derive(&policy, &layout, &scales)
                .unwrap_or_else(|e| panic!("{name}: KEY parameters: {e}"));
            let schedule =
                derive(&policy, &native).unwrap_or_else(|e| panic!("{name}: KEY schedule: {e}"));
            println!(
                "KEY_NATIVE_PLAN_BYTES once={} shared={} second={} openings={} rounds={}",
                native.once.len(),
                native.shared.len(),
                native.second.len(),
                schedule.len(),
                schedule.by_round.len()
            );
            let item = table.table_item();
            let run = |proof: &[u8]| {
                replay(
                    proof,
                    table.proof_offset(),
                    config,
                    table.root(),
                    &item,
                    &native,
                    &schedule,
                )
            };
            run(&key).unwrap_or_else(|e| panic!("{name}: KEY replay: {e}"));
            println!("MIG01_KEY_TRANSCRIPT_MERKLE_PASS={name}");
            let mut bad = key.clone();
            *bad.last_mut().unwrap() ^= 1;
            let e = run(&bad).expect_err("corrupted KEY replay accepted");
            println!("MIG01_KEY_REPLAY_NEGATIVE_PASS={name} reason={e}");
        }
    }
}
