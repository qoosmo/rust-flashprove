//! Complete native REQ and LIN code allocation.
//!
//! Source contracts:
//! blocks/frame/lin_frame.h
//! blocks/frame/files.h
//! blocks/iop/iopp.h
//!
//! Table sample-column count remains an explicit
//! input pending native recorded-table sizing.

use flashprove_iop::{
    code::{Code,Codes},
    shapes::IoppStage,
};

use crate::{
    native_first_metadata::SegmentTopology,
    native_lin_geometry::{
        LinGeometry,
        derive_lin_geometry,
    },
    native_lin_randomness::{
        JointSettings,
        JointResult,
        solve as solve_joint,
    },
    native_request_packing::{
        LayoutLines,
        RequestCodeAllocation,
        native_bound_request,
    },
    native_security_sizing::{
        Settings,
        request_settings_from_policy,
    },
    native_stage_sizing::{
        StageChoice,
        SizedTest,
        solve_test,
    },
    native_req_sizing::{
        prepare,
        solve,
        solve_terminal_test,
    },
};

/// Equality of complete code descriptors.
/// Code identifiers are not part of the descriptor.
fn same(a:&Code,b:&Code)->bool {
    a.log_n==b.log_n
        && a.ell==b.ell
        && a.r==b.r
}

/// Upstream iopp_stages::place().
pub fn allocate_code(
    list:&mut Vec<Code>,
    code:Code,
)->Result<u32,String> {
    if !code.ok() {
        return Err(
            "invalid code allocation".into()
        );
    }

    if let Some(i)=list.iter()
        .position(|c|same(c,&code))
    {
        return u32::try_from(i)
            .map_err(|_|"code ID overflow".into());
    }

    let id=u32::try_from(list.len())
        .map_err(|_|"code ID overflow")?;

    list.push(code);

    Ok(id)
}

/// Allocate main and mask descriptors in their
/// independent canonical namespaces.
pub fn allocate_test(
    codes:&mut Codes,
    test:&SizedTest,
)->Result<Vec<IoppStage>,String> {
    let mut result=Vec::new();

    for s in &test.stages {
        let g=&s.geometry;

        result.push(IoppStage {
            code:allocate_code(
                &mut codes.base,g.main
            )?,
            mask_code:allocate_code(
                &mut codes.mask,g.mask
            )?,
            k:g.stage.k,
            h:g.stage.h,
        });
    }

    Ok(result)
}

fn fields<'a>(
    policy:&'a str,
    prefix:&[&str],
)->Result<Vec<&'a str>,String> {
    let mut result=None;

    for line in policy.lines() {
        let w:Vec<_>=line.split('#')
            .next().unwrap_or("")
            .split_whitespace().collect();

        if w.starts_with(prefix) {
            if result.is_some() {
                return Err(format!(
                    "duplicate policy line {prefix:?}"
                ));
            }

            result=Some(
                w[prefix.len()..].to_vec()
            );
        }
    }

    result.ok_or_else(||format!(
        "missing policy line {prefix:?}"
    ))
}

/// Shared scope takes the second work value.
/// Request scope uses the existing policy parser.
fn shared_work(
    policy:&str,
    name:&str,
)->Result<u32,String> {
    let w=fields(
        policy,&["work",name]
    )?;

    if w.len()!=3 {
        return Err(
            "invalid work policy".into()
        );
    }

    w[1].parse::<u32>()
        .map_err(|e|e.to_string())
}

pub fn joint_settings(
    policy:&str,
    geometry:&LinGeometry,
    table_columns:u64,
)->Result<JointSettings,String> {
    if table_columns==0 {
        return Err(
            "empty table sampling allocation".into()
        );
    }

    let own=request_settings_from_policy(
        policy
    )?;

    let shared=Settings {
        target:own.target,
        samples:own.samples,
        instances:1,
        field_work:shared_work(
            policy,"field"
        )?,
        sample_work:shared_work(
            policy,"sample"
        )?,
        closeness_work:shared_work(
            policy,"closeness"
        )?,
        query_work:shared_work(
            policy,"positions"
        )?,
    };

    shared.validate()?;
    own.validate()?;

    Ok(JointSettings {
        shared,
        own,
        requests:geometry.table.slots,
        table_answers:u64::from(
            geometry.table.samples
        ),
        table_columns,
    })
}

/// Upstream parameters.h::read_group().
///
/// stages NAME (k h main_log_n mask_log_n)+
///
/// There is no count prefix. Every subsequent
/// stage is represented by exactly four words.
/// Stage identifiers are allocated after sizing.
pub fn stage_choices(
    policy:&str,
    name:&str,
)->Result<Vec<StageChoice>,String> {
    let w=fields(
        policy,&["stages",name]
    )?;

    if w.is_empty()
        || w.len()%4!=0
        || w.len()>32
    {
        return Err(format!(
            "invalid stages line {name}: {w:?}"
        ));
    }

    let n=w.len()/4;

    let number=|i:usize|
        ->Result<u32,String>
    {
        w[i].parse::<u32>()
            .map_err(|e|e.to_string())
    };

    let mut choices=Vec::with_capacity(n);

    for i in 0..n {
        let at=4*i;

        let k=number(at)?;
        let h=number(at+1)?;
        let main_log_n=number(at+2)?;
        let mask_log_n=number(at+3)?;

        let last=i+1==n;

        if k>8
            ||h>k
            ||main_log_n==0
            ||main_log_n>32
            ||mask_log_n==0
            ||mask_log_n>main_log_n
            ||(k==0)!=last
        {
            return Err(format!(
                "invalid stage choice {name}:{i}"
            ));
        }

        choices.push(StageChoice {
            stage:IoppStage {
                code:0,
                mask_code:0,
                k,
                h,
            },
            main_log_n,
            mask_log_n,
        });
    }

    Ok(choices)
}

#[cfg(test)]
mod stage_policy_tests {
    use super::*;

    #[test]
    fn four_words_per_stage() {
        let stages=stage_choices(
            "stages folded 4 2 14 12 0 0 14 14",
            "folded",
        ).unwrap();

        assert_eq!(stages.len(),2);

        assert_eq!(stages[0].stage.k,4);
        assert_eq!(stages[0].stage.h,2);
        assert_eq!(stages[0].main_log_n,14);
        assert_eq!(stages[0].mask_log_n,12);

        assert_eq!(stages[1].stage.k,0);
        assert_eq!(stages[1].stage.h,0);
    }

    #[test]
    fn count_prefix_rejected() {
        assert!(stage_choices(
            "stages folded 2 4 2 14 12 0 0 14 14",
            "folded",
        ).is_err());
    }

    #[test]
    fn invalid_terminal_stage_rejected() {
        assert!(stage_choices(
            "stages own 4 3 14 13 1 0 15 15",
            "own",
        ).is_err());
    }
}

#[derive(Debug)]
pub struct NativeCodeInventory {
    pub codes:Codes,
    pub geometry:LinGeometry,
    pub joint:JointResult,
    pub req:SizedTest,
    pub folded:SizedTest,
    pub omega:SizedTest,
    pub own:SizedTest,
    pub req_ids:Vec<IoppStage>,
    pub folded_ids:Vec<IoppStage>,
    pub omega_ids:Vec<IoppStage>,
    pub own_ids:Vec<IoppStage>,
    pub table_columns:u64,
}

pub fn construct(
    policy:&[u8],
    layout:&[u8],
    table_columns:u64,
)->Result<NativeCodeInventory,String> {
    let text=std::str::from_utf8(policy)
        .map_err(|e|e.to_string())?;

    // Independently constructed weight layout.
    let weights=
        crate::model_weight_factors
            ::reference_layout(policy)?;

    let geometry=derive_lin_geometry(
        policy,weights.rows as u64
    )?;

    if !geometry.split {
        return Err(
            "unsupported unsplit LIN profile".into()
        );
    }

    let settings=joint_settings(
        text,&geometry,table_columns
    )?;

    let joint=solve_joint(
        &settings,&geometry.templates
    )?;

    let folded=solve_test(
        &settings.shared,
        joint.folded,
        joint.counts.a,
        joint.m[0],
        &stage_choices(text,"folded")?,
    )?;

    let omega=solve_test(
        &settings.shared,
        joint.omega.ok_or(
            "missing joint Omega geometry"
        )?,
        joint.counts.b,
        joint.m[1],
        &stage_choices(text,"omega")?,
    )?;

    let own=solve_test(
        &settings.own,
        joint.own,
        joint.counts.c,
        joint.m[2],
        &stage_choices(text,"own")?,
    )?;

    let topology=
        SegmentTopology::from_policy(policy)?;

    let layout=LayoutLines::parse(layout)?;

    // Temporary rider code ID: the REQ sizing
    // engine does not use its numerical code
    // descriptor. Final ID comes from own_ids.
    let request=native_bound_request(
        policy,
        &layout,
        RequestCodeAllocation {
            first_main:0,
            first_mask:0,
            rider_mask:10,
            rider_rows:geometry.rider_rows,
            rider_class:1,
        },
        geometry.table.samples,
    )?;

    let input=prepare(
        text,
        &request,
        &topology.open_rows(),
    )?;

    let initial=solve(&input)?;

    let req=solve_terminal_test(
        text,
        &request,
        &input,
        &initial,
    )?;

    // Match upstream allocation order exactly:
    // REQ -> folded -> Omega -> own.
    let mut codes=Codes {
        base:Vec::new(),
        mask:Vec::new(),
    };

    let req_ids=allocate_test(
        &mut codes,&req
    )?;

    let folded_ids=allocate_test(
        &mut codes,&folded
    )?;

    let omega_ids=allocate_test(
        &mut codes,&omega
    )?;

    let own_ids=allocate_test(
        &mut codes,&own
    )?;

    if omega_ids[0].code!=own_ids[0].code
        ||folded_ids[0].mask_code
            !=omega_ids[0].mask_code
    {
        return Err(
            "LIN shared code allocation mismatch".into()
        );
    }

    // Validate canonical serialization.
    let bytes=codes.to_bytes();

    let parsed=Codes::parse(&bytes)
        .map_err(|e|e.to_string())?;

    if parsed.to_bytes()!=bytes {
        return Err(
            "code serialization roundtrip mismatch".into()
        );
    }

    Ok(NativeCodeInventory {
        codes,
        geometry,
        joint,
        req,
        folded,
        omega,
        own,
        req_ids,
        folded_ids,
        omega_ids,
        own_ids,
        table_columns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(r:u64)->Code {
        Code {
            log_n:17,
            ell:8192,
            r,
        }
    }

    #[test]
    fn identical_codes_reuse_id() {
        let mut v=Vec::new();

        assert_eq!(
            allocate_code(&mut v,code(101))
                .unwrap(),0
        );

        assert_eq!(
            allocate_code(&mut v,code(101))
                .unwrap(),0
        );

        assert_eq!(v.len(),1);
    }

    #[test]
    fn distinct_tails_get_distinct_ids() {
        let mut v=Vec::new();

        assert_eq!(
            allocate_code(&mut v,code(101))
                .unwrap(),0
        );

        assert_eq!(
            allocate_code(&mut v,code(102))
                .unwrap(),1
        );
    }

    #[test]
    fn invalid_code_is_not_allocated() {
        let mut v=Vec::new();

        let mut c=code(101);
        c.ell=0;

        assert!(
            allocate_code(&mut v,c).is_err()
        );

        assert!(v.is_empty());
    }
}
