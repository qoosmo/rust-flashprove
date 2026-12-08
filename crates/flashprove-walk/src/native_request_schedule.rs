use crate::{
    OpeningSchedule,
    ScheduledOpening,
    RootSource,
    native_first_parameters::NativeInferenceParameters,
};

use flashprove_iop::{
    code::Codes,
    shapes::LinShape,
};

use flashprove_transcript::first_query::{
    parse_parameters,
    Parameters,
};

const FIRST:u64=0x46524d01;
const SHARED:u64=0x46524d03;
const SECOND:u64=0x46524d04;

#[derive(Clone)]
struct Tree {
    chain:u64,
    root:usize,
    number:u32,
    n:u32,
    nz:u32,
    main:Vec<usize>,
    mask:Vec<usize>,
}

impl Tree {
    fn opening(
        &self,
        chain:u64,
        round:u64,
    )->ScheduledOpening {
        ScheduledOpening {
            chain,
            after_round:round,
            tree:self.number,
            root:RootSource::Received {
                chain:self.chain,
                index:self.root,
            },
            log_n:self.n,
            log_n_zk:self.nz,
            main_symbols:self.main.clone(),
            mask_symbols:self.mask.clone(),
            salt:None,
        }
    }
}

fn item<'a>(
    p:&'a Parameters,
    name:&str,
)->Result<&'a [u8],String> {
    let mut found=p.items.iter()
        .filter(|x|x.name==name);

    let x=found.next()
        .ok_or_else(||format!("missing {name}"))?;

    if found.next().is_some() {
        return Err(format!("duplicate {name}"));
    }

    Ok(&x.value)
}

fn position_rounds(
    p:&Parameters,
    skip:usize,
)->Vec<u64> {
    p.rounds.iter()
        .skip(skip)
        .enumerate()
        .filter(|(_,r)|r.positions!=0)
        .map(|(i,_)|i as u64+1)
        .collect()
}

fn tree(
    chain:u64,
    root:usize,
    number:u32,
    n:u32,
    nz:u32,
    main:Vec<usize>,
    mask:Vec<usize>,
)->Tree {
    Tree {
        chain,root,number,n,nz,main,mask
    }
}

fn add(
    schedule:&mut OpeningSchedule,
    chain:u64,
    round:u64,
    trees:&[&Tree],
)->Result<(),String> {
    let mut openings=Vec::new();

    for t in trees {
        openings.push(t.opening(chain,round));
    }

    if schedule.by_round.insert(
        (chain,round),openings
    ).is_some() {
        return Err("duplicate schedule round".into());
    }

    Ok(())
}


/// Construct all shared-chain openings from the
/// native inference parameter inventory.
pub fn derive_shared(
    native: &NativeInferenceParameters,
) -> Result<OpeningSchedule, String> {

    let p1 = parse_parameters(&native.first)
        .map_err(|e| e.to_string())?;

    let p2 = parse_parameters(&native.shared)
        .map_err(|e| e.to_string())?;

    let codes = Codes::parse(item(&p1, "codes")?)
        .map_err(|e| e.to_string())?;

    let lin = LinShape::parse(
        item(&p1, "the test on the table")?
    ).map_err(|e| e.to_string())?;

    if let Some(f) = lin.fault_with(&codes) {
        return Err(format!("REQ LIN shape: {f}"));
    }

    if !lin.masks_ride
        || lin.own_split_needed()
        || !lin.shared_split_needed()
        || !lin.masks_ahead
        || !(2..=9).contains(&lin.test_u.len())
        || !(2..=9).contains(&lin.test_omega.len())
        || !(2..=9).contains(&lin.test_own.len())
        || p1.samples != 1
    {
        return Err(
            "unsupported inference LIN topology".into()
        );
    }

    if item(&p1, "codes")? != item(&p2, "codes")?
        || item(&p1, "the test on the table")?
            != item(&p2, "the test on the table")?
    {
        return Err(
            "inconsistent inference shared shape".into()
        );
    }

    let b = expanded_position_rounds(&p2)?;

    let (nu,no)=(lin.test_u.len(),lin.test_omega.len());
    if b.len() != 1+nu+no {
        return Err(format!(
            "shared position-round inventory: {b:?}"
        ));
    }

    let main_n = |id: u32| {
        codes.base.get(id as usize)
            .map(|x| x.log_n)
            .ok_or("missing main code".to_string())
    };

    let mask_n = |id: u32| {
        codes.mask.get(id as usize)
            .map(|x| x.log_n)
            .ok_or("missing mask code".to_string())
    };

    let rows = |k: u32| -> Result<usize, String> {
        1_usize.checked_shl(k)
            .ok_or("row dimension overflow".into())
    };

    let mut schedule = OpeningSchedule::default();
    // SHARED stored table opening.

    let table=ScheduledOpening {
        chain:SHARED,
        after_round:b[0],
        tree:0,
        root:RootSource::Table,
        log_n:lin.fold.index.code.log_n,
        log_n_zk:0,
        main_symbols:vec![
            1_usize.checked_shl(lin.fold.index.v)
                .ok_or("stored table row overflow")?
        ],
        mask_symbols:vec![0],
        salt:Some(
            lin.fold.index.salt_bytes as usize
        ),
    };

    schedule.by_round.insert(
        (SHARED,b[0]),vec![table]
    );

    let u0=lin.test_u[0];

    let u=tree(
        SHARED,0,0,
        main_n(u0.code)?,
        mask_n(u0.mask_code)?,
        vec![3*lin.fold.u.main_rows as usize,0],
        vec![0,3*rows(u0.h)?],
    );

    let o0=lin.test_omega[0];

    let omega=tree(
        SHARED,1,1,
        main_n(o0.code)?,0,
        vec![3*lin.omega.main_rows as usize],
        vec![0],
    );

    let split_n=mask_n(lin.shared_mask_code)?;

    let split=tree(
        SHARED,2,2,
        split_n,split_n,
        vec![0],
        vec![3*lin.shared_split.mask_rows as usize],
    );

    add(&mut schedule,SHARED,b[1],&[&u,&split])?;

    let fresh=|chain:u64,root:usize,number:u32,stage:flashprove_iop::shapes::IoppStage,terminal:bool| -> Result<Tree,String> {
        let (main,mask)=if terminal {
            if stage.k!=0 || stage.h!=0 { return Err("invalid terminal tree".into()); }
            (vec![3,3],vec![3,3])
        } else {
            (vec![3*rows(stage.k)?,0],vec![3*rows(stage.h)?,3*rows(stage.h)?])
        };
        Ok(tree(chain,root,number,main_n(stage.code)?,mask_n(stage.mask_code)?,main,mask))
    };

    for i in 1..nu {
        let number=i+2;
        let t=fresh(SHARED,number,number as u32,lin.test_u[i],i+1==nu)?;
        add(&mut schedule,SHARED,b[1+i],&[&t])?;
    }

    let rider_n=mask_n(o0.mask_code)?;
    let rider_number=nu+2;
    let omega_rider=tree(
        SHARED,rider_number,rider_number as u32,
        rider_n,rider_n,vec![0],vec![3*rows(o0.h)?],
    );
    add(&mut schedule,SHARED,b[1+nu],&[&omega,&split,&omega_rider])?;

    for i in 1..no {
        let number=rider_number+i;
        let t=fresh(SHARED,number,number as u32,lin.test_omega[i],i+1==no)?;
        add(&mut schedule,SHARED,b[1+nu+i],&[&t])?;
    }

    if schedule.len() != 1+nu+no+3
        || schedule.by_round.len() != 1+nu+no
    {
        return Err(
            "incorrect shared opening inventory".into()
        );
    }

    Ok(schedule)
}

/// Physical rounds are expanded before numbering.
/// Repeated serialized records must not shift
/// the resulting opening-round indices.
fn expanded_position_rounds(
    p: &Parameters,
) -> Result<Vec<u64>, String> {

    let mut result = Vec::new();
    let mut index = 0u64;

    for r in &p.rounds {
        if r.count == 0 {
            return Err("zero round repetitions".into());
        }

        if r.positions != 0 {
            for j in 1..=r.count {
                result.push(
                    index.checked_add(j)
                        .ok_or("round overflow")?
                );
            }
        }

        index = index.checked_add(r.count)
            .ok_or("round overflow")?;

        if index > 200_000 {
            return Err("round limit exceeded".into());
        }
    }

    Ok(result)
}

/// Construct the complete inference opening schedule.
///
/// All round indices are obtained from independently
/// generated transcript parameters. Tree dimensions
/// and leaf parts come from canonical oracle shapes.
pub fn derive_all(
    native: &NativeInferenceParameters,
) -> Result<OpeningSchedule, String> {

    use flashprove_iop::{
        book::{TreeBook, OracleNotice},
        relation::Statement,
        req_bound::BoundRequest,
        shapes::OracleShape,
    };

    use crate::native_req_plan::{
        initial_notices,
        transition_notices,
    };

    let p1 = parse_parameters(&native.first)
        .map_err(|e| e.to_string())?;

    let p3 = parse_parameters(&native.second)
        .map_err(|e| e.to_string())?;

    let codes = Codes::parse(item(&p1, "codes")?)
        .map_err(|e| e.to_string())?;

    let lin = LinShape::parse(
        item(&p1, "the test on the table")?
    ).map_err(|e| e.to_string())?;

    let request = BoundRequest::parse(
        item(&p1, "request's shape")?
    ).map_err(|e| e.to_string())?;

    request.validate_codes(&codes)
        .map_err(|e| e.to_string())?;

    let a = expanded_position_rounds(&p1)?;
    let c = expanded_position_rounds(&p3)?;

    let groups=request.request.links.len();
    let stages=request.last.len();
    let own=lin.test_own.len();
    if !(1..=64).contains(&groups)
        || !(2..=9).contains(&stages)
        || !(2..=9).contains(&own)
        || a.len() != groups+stages
        || c.len() != own
        || p1.samples != 1
        || !request.masks_ride
    {
        return Err(format!(
            "unsupported REQ opening topology: \
             first={a:?} second={c:?}"
        ));
    }

    let main_n = |id: u32| {
        codes.base.get(id as usize)
            .map(|x| x.log_n)
            .ok_or("missing main code".to_string())
    };

    let mask_n = |id: u32| {
        codes.mask.get(id as usize)
            .map(|x| x.log_n)
            .ok_or("missing mask code".to_string())
    };

    let rows = |k: u32| -> Result<usize, String> {
        1usize.checked_shl(k)
            .ok_or("row dimension overflow".into())
    };

    let mut schedule = derive_shared(native)?;

    let mut statement = Statement::new(codes.clone());
    let mut book = TreeBook::new(0);

    // Allocate REQ trees in their original SEND order.
    // A rider may be committed here but opened only
    // later in the second LIN chain.

    let initial = initial_notices(
        &codes, &request
    )?;

    let ids = book.enter(
        &mut statement, &initial
    ).map_err(|e| format!("{e:?}"))?;

    let rider = *ids.last()
        .ok_or("missing index rider")?;

    let rider_tree = book.place(rider)
        .ok_or("missing rider placement")?
        .tree;

    let from_book = |book: &TreeBook, number: u32|
        -> Result<Tree, String>
    {
        let t = book.tree(number);

        let convert = |v: &[u64]|
            -> Result<Vec<usize>, String>
        {
            v.iter()
                .map(|&x| {
                    usize::try_from(x)
                        .map_err(|_| "symbol count overflow".into())
                })
                .collect()
        };

        Ok(tree(
            FIRST,
            number as usize,
            number,
            t.log_n,
            t.log_n_zk,
            convert(&t.main_symbols)?,
            convert(&t.mask_symbols)?,
        ))
    };

    let mut first_tree = 0usize;

    for group in 0..request.request.links.len() {

        if group != 0 {
            let notices = transition_notices(
                &codes, &request, group
            )?;

            book.enter(
                &mut statement, &notices
            ).map_err(|e| format!("{e:?}"))?;
        }

        let link = &request.request.links[group];

        let last_moment = link.messages.iter()
            .map(|m| m.moment)
            .max()
            .ok_or("empty REQ link")?;

        for moment in 1..=last_moment {

            let notices: Vec<_> = link.messages.iter()
                .filter(|m| m.moment == moment)
                .map(|m| OracleNotice {
                    shape: m.shape,
                    leaf_class: m.leaf_class,
                })
                .collect();

            book.enter(
                &mut statement, &notices
            ).map_err(|e| format!("{e:?}"))?;
        }

        let mut trees = Vec::new();

        for number in first_tree..book.trees() {
            if number as u32 != rider_tree {
                trees.push(
                    from_book(&book, number as u32)?
                );
            }
        }

        let refs: Vec<_> = trees.iter().collect();

        add(
            &mut schedule,
            FIRST,
            a[group],
            &refs,
        )?;

        first_tree = book.trees();
    }

    // Terminal REQ IOPP initial commitment.

    let notices = transition_notices(
        &codes,
        &request,
        request.request.links.len(),
    )?;

    book.enter(
        &mut statement, &notices
    ).map_err(|e| format!("{e:?}"))?;

    if book.trees() != first_tree + 1 {
        return Err(
            "terminal REQ initial tree count".into()
        );
    }

    let initial_terminal =
        from_book(&book, first_tree as u32)?;

    add(
        &mut schedule,
        FIRST,
        a[groups],
        &[&initial_terminal],
    )?;

    // Subsequent terminal IOPP stages.
    let mut number = book.trees() as u32;

    for (i, stage) in request.last.iter()
        .enumerate().skip(1)
    {
        let base = i + 1 == request.last.len();

        let (main, mask) = if base {
            (vec![3,3], vec![3,3])
        } else {
            (
                vec![3 * rows(stage.k)?, 0],
                vec![
                    3 * rows(stage.h)?,
                    3 * rows(stage.h)?,
                ],
            )
        };

        let t = tree(
            FIRST,
            number as usize,
            number,
            main_n(stage.code)?,
            mask_n(stage.mask_code)?,
            main,
            mask,
        );

        add(
            &mut schedule,
            FIRST,
            a[groups+i],
            &[&t],
        )?;

        number += 1;
    }

    // Second LIN chain opens the inherited
    // index rider, W commitment and shared Omega.
    let index = from_book(&book, rider_tree)?;

    let w0 = lin.test_own[0];

    let w = tree(
        FIRST,
        number as usize,
        number,
        main_n(w0.code)?,
        mask_n(w0.mask_code)?,
        vec![3 * lin.w.main_rows as usize, 0],
        vec![
            3 * lin.w.mask_rows as usize,
            3 * rows(w0.h)?,
        ],
    );

    let o0 = lin.test_omega[0];

    let omega = tree(
        SHARED, 1, 1,
        main_n(o0.code)?,
        0,
        vec![3 * lin.omega.main_rows as usize],
        vec![0],
    );

    add(
        &mut schedule,
        SECOND,
        c[0],
        &[&index, &w, &omega],
    )?;

    // One intermediate mask-only tree is allocated
    // by the first-chain LIN suffix.
    number += 2;

    for (i, stage) in lin.test_own.iter()
        .enumerate().skip(1)
    {
        let base = i + 1 == lin.test_own.len();

        let (main, mask) = if base {
            (vec![3,3], vec![3,3])
        } else {
            (
                vec![3 * rows(stage.k)?, 0],
                vec![
                    3 * rows(stage.h)?,
                    3 * rows(stage.h)?,
                ],
            )
        };

        let t = tree(
            SECOND,
            i-1,
            number,
            main_n(stage.code)?,
            mask_n(stage.mask_code)?,
            main,
            mask,
        );

        add(
            &mut schedule,
            SECOND,
            c[i],
            &[&t],
        )?;

        number += 1;
    }

    // The first-chain group trees exclude the index rider, which is opened
    // only on SECOND. Terminal REQ contributes one opening per stage.
    // SHARED contributes three additional openings and SECOND two.
    let expected_rounds=groups+stages+1+lin.test_u.len()+lin.test_omega.len()+own;
    let expected_openings=first_tree.checked_sub(1).ok_or("missing index rider tree")?
        +stages+1+lin.test_u.len()+lin.test_omega.len()+3+own+2;
    if schedule.len() != expected_openings
        || schedule.by_round.len() != expected_rounds
    {
        return Err(format!(
            "complete opening inventory: \
             openings={} rounds={}",
            schedule.len(),
            schedule.by_round.len()
        ));
    }

    Ok(schedule)
}
