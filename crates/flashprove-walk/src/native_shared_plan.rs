//! Native construction of shared-chain LIN parameters.
//!
//! Supports the tested split, masks-ahead,
//! masks-ride configuration.
//!
//! IOPP round geometry comes from independently
//! sized tests. Table-column count and the initial
//! LIN shape remain externally supplied.
//!
//! This module is not a production authorization
//! boundary.

use flashprove_transcript::first_query::{
    Item,
    Parameters,
    Round,
};

use flashprove_iop::{
    code::{ceil_log2,Codes},
    shapes::{LinShape,OracleShape},
};

use crate::native_iopp_plan::Planner;

use crate::native_stage_sizing::{
    SizedTest,
    spec_from_sized_test,
};

use crate::native_security_sizing::Settings;

use crate::native_parameters::encode_parameters;

fn add(a:u64,b:u64)->Result<u64,String> {

    a.checked_add(b)
        .ok_or_else(
            ||"shared plan addition overflow".into()
        )

}

fn mul(a:u64,b:u64)->Result<u64,String> {

    a.checked_mul(b)
        .ok_or_else(
            ||"shared plan multiplication overflow".into()
        )

}

fn blank(name:&str)->Round {

    Round {
        name:name.into(),
        count:1,
        work:0,
        message_bytes:0,
        roots:0,
        answers:0,
        draw_e:0,
        nonzero:0,
        positions:0,
        log_n:0,
        trits:0,
        rows:0,
    }

}

/// SEND sample cube, following upstream blocks/iop/send.h::Send::cube.
/// Each present part is padded independently; a mixed message adds
/// one part-selection variable. An ahead fold mask with answers=0 is
/// not sampled by SEND and is not included in this cube.
pub fn oracle_cube_bits(
    codes:&Codes,
    shape:&OracleShape,
)->Result<u32,String> {
    let main=if shape.main_rows>0 {
        let id=shape.code.ok_or("missing main code")?;
        let c=codes.base.get(id as usize).ok_or("unknown main code")?;
        if !c.ok() { return Err("invalid main code".into()); }
        Some(ceil_log2(shape.main_rows).checked_add(c.log_ell())
            .ok_or("main cube overflow")?)
    } else { None };
    let mask=if shape.mask_rows>0 {
        let id=shape.mask_code.ok_or("missing mask code")?;
        let c=codes.mask.get(id as usize).ok_or("unknown mask code")?;
        if !c.ok() { return Err("invalid mask code".into()); }
        Some(ceil_log2(shape.mask_rows).checked_add(c.log_ell())
            .ok_or("mask cube overflow")?)
    } else { None };
    match (main,mask) {
        (Some(a),Some(b))=>a.max(b).checked_add(1)
            .ok_or_else(||"mixed SEND cube overflow".into()),
        (Some(a),None)|(None,Some(a))=>Ok(a),
        (None,None)=>Err("empty SEND message".into()),
    }
}

pub fn folded_bat_rows(
    table_answers:u64,
    columns:u64,
    samples:u64,
)->Result<u64,String> {

    add(
        add(table_answers,columns)?,
        add(1,mul(2,samples)?)?,
    )

}

pub fn omega_bat_rows(
    samples:u64,
)->Result<u64,String> {

    add(1,mul(2,samples)?)

}

fn challenge_round(
    name:&str,
    draws:u64,
)->Round {

    let mut r=blank(name);

    r.draw_e=draws;

    r

}

fn location_round(
    columns:u64,
    log_n:u32,
    work:u32,
)->Result<Round,String> {

    if columns==0
        ||log_n==0
        ||log_n>32
        ||work>64
    {

        return Err(
            "invalid table LOC geometry".into()
        );

    }

    let mut r=blank("LOC");

    r.positions=columns;
    r.log_n=u64::from(log_n);
    r.work=u64::from(work);

    Ok(r)

}

fn split_round()->Round {

    let mut r=blank("SPLIT");

    r.message_bytes=24;

    r

}

fn send(
    rounds:&mut Vec<Round>,
    roots:u64,
    cube_bits:u32,
    messages:u64,
    samples:u64,
)->Result<(),String> {

    let mut p=Planner::new();

    p.send_seed(
        roots,
        cube_bits,
        samples,
    )?;

    p.send_answer(
        mul(messages,samples)?
    )?;

    rounds.extend(
        p.into_rounds()
    );

    Ok(())

}

/// Shared LIN prefix, before the two IOPP tests.
pub fn prefix(
    codes:&Codes,
    shape:&LinShape,
    s:&Settings,
)->Result<Vec<Round>,String> {

    s.validate()?;

    if !shape.shared_split_needed()
        ||shape.own_split_needed()
        ||!shape.masks_ahead
        ||!shape.masks_ride
    {

        return Err(
            "unsupported shared LIN topology".into()
        );

    }

    if u64::from(shape.fold.index.answers)
        !=s.samples
        ||u64::from(shape.fold.u.answers)
            !=s.samples
        ||u64::from(shape.omega.answers)
            !=s.samples
        ||u64::from(shape.shared_split.answers)
            !=s.samples
    {

        return Err(
            "shared sample inventory mismatch".into()
        );

    }

    let mut rounds=Vec::new();

    let point=add(
        u64::from(shape.fold.index.v),
        u64::from(shape.k_lo),
    )?;

    rounds.push(
        challenge_round("LIN point",point)
    );

    let u_bits=oracle_cube_bits(
        codes,
        &shape.fold.u,
    )?;

    // In the supported topology the folded
    // message and its ahead mask share one tree.

    send(
        &mut rounds,
        1,
        u_bits,
        1,
        s.samples,
    )?;

    rounds.push(
        location_round(
            shape.fold.columns,
            shape.fold.index.code.log_n,
            s.query_work,
        )?
    );

    let omega_bits=oracle_cube_bits(
        codes,
        &shape.omega,
    )?;

    let split_bits=oracle_cube_bits(
        codes,
        &shape.shared_split,
    )?;

    if shape.omega_leaf_class
        ==shape.shared_split_leaf_class
    {

        return Err(
            "Omega and split mask share a leaf class".into()
        );

    }

    // Omega and its split-mask message share
    // a seed, but occupy different trees.

    send(
        &mut rounds,
        2,
        omega_bits.max(split_bits),
        2,
        s.samples,
    )?;

    rounds.push(
        challenge_round(
            "LIN zeta",
            u64::from(shape.k_row()),
        )
    );

    rounds.push(split_round());

    Ok(rounds)

}

/// Construct one IOPP test from native sizing.
///
/// first_mask_roots:
///   folded = 0 (already committed)
///   omega  = 1 (fresh separate commitment)
pub fn sized_iopp_rounds(
    sized:&SizedTest,
    settings:&Settings,
    rows:u64,
    first_mask_roots:u64,
)->Result<Vec<Round>,String> {

    if first_mask_roots>1 {

        return Err(
            "invalid initial mask root count".into()
        );

    }

    let mut spec=spec_from_sized_test(
        sized,
        settings,
        rows,
    )?;

    let first=spec.folds.first_mut()
        .ok_or("missing first FOLD")?;

    first.fresh_mask_roots=first_mask_roots;

    let mut p=Planner::new();

    p.iopp(&spec)?;

    Ok(p.into_rounds())

}

/// Generate canonical shared-chain parameters.
///
/// `codes_item` and `shape_item` are inherited
/// from the bound first-chain parameter items.
/// They are not independently authorized here.
///
/// The shared round records are generated,
/// never parsed from shared reference parameters.
pub fn shared_parameters(
    configuration:[u8;32],
    codes:&Codes,
    shape:&LinShape,
    settings:&Settings,
    folded:&SizedTest,
    omega:&SizedTest,
    codes_item:&[u8],
    shape_item:&[u8],
)->Result<Parameters,String> {

    if folded.stages.len()!=shape.test_u.len()
        ||omega.stages.len()!=shape.test_omega.len()
    {

        return Err(
            "shared sized-test inventory mismatch".into()
        );

    }

    let mut rounds=prefix(
        codes,shape,settings,
    )?;

    let rows_u=folded_bat_rows(
        u64::from(shape.fold.index.answers),
        shape.fold.columns,
        settings.samples,
    )?;

    rounds.extend(
        sized_iopp_rounds(
            folded,
            settings,
            rows_u,
            0,
        )?
    );

    rounds.extend(
        sized_iopp_rounds(
            omega,
            settings,
            omega_bat_rows(settings.samples)?,
            1,
        )?
    );

    rounds.push(blank("SEAL"));

    Ok(Parameters {

        field:2,
        hash:1,
        salt_bytes:40,
        nonce_bytes:8,
        position_bytes:0,
        samples:settings.samples,
        saved:1,

        rounds,

        items:vec![
            Item {
                name:"configuration".into(),
                value:configuration.to_vec(),
            },
            Item {
                name:"codes".into(),
                value:codes_item.to_vec(),
            },
            Item {
                name:"the test on the table".into(),
                value:shape_item.to_vec(),
            },
        ],

    })

}

pub fn shared_parameter_bytes(
    configuration:[u8;32],
    codes:&Codes,
    shape:&LinShape,
    settings:&Settings,
    folded:&SizedTest,
    omega:&SizedTest,
    codes_item:&[u8],
    shape_item:&[u8],
)->Result<Vec<u8>,String> {

    encode_parameters(
        &shared_parameters(
            configuration,
            codes,
            shape,
            settings,
            folded,
            omega,
            codes_item,
            shape_item,
        )?
    )

}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn mixed_send_cube_full_size_and_mask_dominant() {
        use flashprove_iop::code::Code;
        let codes=Codes {
            base:vec![Code {log_n:22,ell:1<<18,r:98}],
            mask:vec![Code {log_n:13,ell:256,r:49}],
        };
        let mut shape=OracleShape {
            code:Some(0),main_rows:1,main_deg:3,
            mask_rows:1,mask_code:Some(0),answers:1,
        };
        assert_eq!(oracle_cube_bits(&codes,&shape).unwrap(),19);
        shape.mask_rows=1<<12;
        assert_eq!(oracle_cube_bits(&codes,&shape).unwrap(),21);
        shape.mask_rows=0;
        assert_eq!(oracle_cube_bits(&codes,&shape).unwrap(),18);
        shape.main_rows=0;
        shape.mask_rows=1;
        assert_eq!(oracle_cube_bits(&codes,&shape).unwrap(),8);
        shape.mask_code=None;
        assert!(oracle_cube_bits(&codes,&shape).is_err());
        shape.mask_rows=0;
        assert!(oracle_cube_bits(&codes,&shape).is_err());
    }

    #[test]
    fn folded_bat_formula() {

        assert_eq!(
            folded_bat_rows(1,53,1).unwrap(),
            57,
        );

    }

    #[test]
    fn omega_bat_formula() {

        assert_eq!(
            omega_bat_rows(1).unwrap(),
            3,
        );

    }

    #[test]
    fn bat_row_overflow_rejected() {

        assert!(
            folded_bat_rows(
                u64::MAX,53,1,
            ).is_err()
        );

    }

    #[test]
    fn split_payload_exact() {

        let r=split_round();

        assert_eq!(r.name,"SPLIT");
        assert_eq!(r.message_bytes,24);
        assert_eq!(r.draw_e,0);

    }

    #[test]
    fn seal_payload_empty() {

        let r=blank("SEAL");

        assert_eq!(r.message_bytes,0);
        assert_eq!(r.roots,0);
        assert_eq!(r.draw_e,0);

    }

    #[test]
    fn location_geometry() {

        let r=location_round(
            53,23,28,
        ).unwrap();

        assert_eq!(r.positions,53);
        assert_eq!(r.log_n,23);
        assert_eq!(r.work,28);

    }

    #[test]
    fn invalid_location_rejected() {

        assert!(
            location_round(0,23,28)
                .is_err()
        );

    }

    #[test]
    fn shared_send_seed_and_answer() {

        let mut rounds=Vec::new();

        send(
            &mut rounds,
            2,16,2,1,
        ).unwrap();

        assert_eq!(rounds.len(),2);
        assert_eq!(rounds[0].roots,2);
        assert_eq!(rounds[0].message_bytes,64);
        assert_eq!(rounds[0].draw_e,17);
        assert_eq!(rounds[1].answers,2);
        assert_eq!(rounds[1].message_bytes,48);

    }

}
