use crate::{
    OpeningSchedule,
    ScheduledOpening,
    RootSource,
    native_key_inputs::NativeKeyParameters,
};

use flashprove_iop::{
    code::Codes,
    shapes::LinShape,
};

use flashprove_transcript::first_query::{
    parse_parameters,
    Parameters,
};

const ONCE:u64=0x46524d02;
const SHARED:u64=0x4c494e01;
const SECOND:u64=0x4c494e02;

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

pub fn derive(
    policy:&[u8],
    native:&NativeKeyParameters,
)->Result<OpeningSchedule,String> {
    let p1=parse_parameters(&native.once)
        .map_err(|e|e.to_string())?;

    let p2=parse_parameters(&native.shared)
        .map_err(|e|e.to_string())?;

    let p3=parse_parameters(&native.second)
        .map_err(|e|e.to_string())?;

    let codes=Codes::parse(item(&p1,"codes")?)
        .map_err(|e|e.to_string())?;

    let lin=LinShape::parse(
        item(&p1,"the test on the table")?
    ).map_err(|e|e.to_string())?;

    if let Some(f)=lin.fault_with(&codes) {
        return Err(format!("KEY LIN shape: {f}"));
    }

    let model=crate::native_wf_model::derive(policy)?;

    if lin.matrix_rows!=model.rows
        || !lin.masks_ride
        || lin.own_split_needed()
        || lin.test_u.len()!=3
        || lin.test_omega.len()!=3
        || lin.test_own.len()!=3
    {
        return Err(
            "unsupported KEY schedule topology".into()
        );
    }

    if item(&p1,"codes")?!=item(&p2,"codes")?
        || item(&p1,"the test on the table")?
            !=item(&p2,"the test on the table")?
    {
        return Err("inconsistent shared shape".into());
    }

    let a=position_rounds(&p1,1);
    let b=position_rounds(&p2,0);
    let c=position_rounds(&p3,0);

    if a.len()!=4 ||b.len()!=7 ||c.len()!=3 {
        return Err(format!(
            "unsupported opening-round inventory: {a:?} {b:?} {c:?}"
        ));
    }

    // Extract WF stage geometry from canonical
    // ranges metadata. Its tail contains:
    // stage count, four stage records, masks_ride.

    let ranges=item(&p1,"ranges")?;

    let tail=ranges.get(
        ranges.len().checked_sub(144)
            .ok_or("truncated WF ranges")?..
    ).ok_or("missing WF stage tail")?;

    let word=|i:usize|->Result<u64,String> {
        Ok(u64::from_le_bytes(
            tail.get(i*8..i*8+8)
                .ok_or("truncated stage word")?
                .try_into()
                .map_err(|_|"invalid stage word")?
        ))
    };

    if word(0)?!=4 ||word(17)?!=1 {
        return Err("unsupported WF stage tail".into());
    }

    let stage=|i:usize| {
        Ok::<_,String>((
            u32::try_from(word(1+4*i)?)
                .map_err(|_|"code overflow")?,
            u32::try_from(word(2+4*i)?)
                .map_err(|_|"mask code overflow")?,
            u32::try_from(word(3+4*i)?)
                .map_err(|_|"k overflow")?,
            u32::try_from(word(4+4*i)?)
                .map_err(|_|"h overflow")?,
        ))
    };

    let main_n=|id:u32| {
        codes.base.get(id as usize)
            .map(|x|x.log_n)
            .ok_or("missing main code".to_string())
    };

    let mask_n=|id:u32| {
        codes.mask.get(id as usize)
            .map(|x|x.log_n)
            .ok_or("missing mask code".to_string())
    };

    let rows=|k:u32|->Result<usize,String> {
        1_usize.checked_shl(k)
            .ok_or("row dimension overflow".into())
    };

    let mut schedule=OpeningSchedule::default();

    // ONCE WF proximity openings.

    let (m,z,_,h)=stage(0)?;

    let wf=tree(
        ONCE,1,1,
        main_n(m)?,mask_n(z)?,
        vec![model.main_rows as usize,0],
        vec![
            3*model.own_mask_rows as usize,
            3*rows(h)?,
        ],
    );

    add(&mut schedule,ONCE,a[0],&[&wf])?;

    for i in 1..4 {
        let (m,z,k,h)=stage(i)?;

        let (main,mask)=if i==3 {
            (vec![3,3],vec![3,3])
        } else {
            (
                vec![3*rows(k)?,0],
                vec![3*rows(h)?,3*rows(h)?],
            )
        };

        let t=tree(
            ONCE,i+1,(i+1) as u32,
            main_n(m)?,mask_n(z)?,
            main,mask,
        );

        add(&mut schedule,ONCE,a[i],&[&t])?;
    }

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

    let u1=lin.test_u[1];

    let ut=tree(
        SHARED,3,3,
        main_n(u1.code)?,
        mask_n(u1.mask_code)?,
        vec![3*rows(u1.k)?,0],
        vec![3*rows(u1.h)?,3*rows(u1.h)?],
    );

    add(&mut schedule,SHARED,b[2],&[&ut])?;

    let u2=lin.test_u[2];

    let ub=tree(
        SHARED,4,4,
        main_n(u2.code)?,
        mask_n(u2.mask_code)?,
        vec![3,3],vec![3,3],
    );

    add(&mut schedule,SHARED,b[3],&[&ub])?;

    let rider_n=mask_n(o0.mask_code)?;

    let omega_rider=tree(
        SHARED,5,5,
        rider_n,rider_n,
        vec![0],
        vec![3*rows(o0.h)?],
    );

    add(
        &mut schedule,SHARED,b[4],
        &[&omega,&split,&omega_rider],
    )?;

    let o1=lin.test_omega[1];

    let ot=tree(
        SHARED,6,6,
        main_n(o1.code)?,
        mask_n(o1.mask_code)?,
        vec![3*rows(o1.k)?,0],
        vec![3*rows(o1.h)?,3*rows(o1.h)?],
    );

    add(&mut schedule,SHARED,b[5],&[&ot])?;

    let o2=lin.test_omega[2];

    let ob=tree(
        SHARED,7,7,
        main_n(o2.code)?,
        mask_n(o2.mask_code)?,
        vec![3,3],vec![3,3],
    );

    add(&mut schedule,SHARED,b[6],&[&ob])?;

    // SECOND: inherited index masks, W and Omega.

    let index_n=mask_n(lin.own_mask_code)?;

    let index=tree(
        ONCE,0,0,
        index_n,index_n,
        vec![0],
        vec![3*model.index_mask_rows as usize],
    );

    let w0=lin.test_own[0];

    let w=tree(
        ONCE,5,5,
        main_n(w0.code)?,
        mask_n(w0.mask_code)?,
        vec![3*lin.w.main_rows as usize,0],
        vec![
            3*lin.w.mask_rows as usize,
            3*rows(w0.h)?,
        ],
    );

    add(
        &mut schedule,SECOND,c[0],
        &[&index,&w,&omega],
    )?;

    let w1=lin.test_own[1];

    let wt=tree(
        SECOND,0,7,
        main_n(w1.code)?,
        mask_n(w1.mask_code)?,
        vec![3*rows(w1.k)?,0],
        vec![3*rows(w1.h)?,3*rows(w1.h)?],
    );

    add(&mut schedule,SECOND,c[1],&[&wt])?;

    let w2=lin.test_own[2];

    let wb=tree(
        SECOND,1,8,
        main_n(w2.code)?,
        mask_n(w2.mask_code)?,
        vec![3,3],vec![3,3],
    );

    add(&mut schedule,SECOND,c[2],&[&wb])?;

    if schedule.len()!=19
        ||schedule.by_round.len()!=14
    {
        return Err(
            "incorrect derived opening inventory".into()
        );
    }

    Ok(schedule)
}
