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

/// Construct LIN's canonical structural metadata
/// from the native numerical sizing result.
///
/// Source: blocks/frame/lin_frame.h::lin_sized.
/// Table sampling columns remain an explicit
/// input to NativeCodeInventory::construct().
pub fn native_lin_shape(
    native:&NativeCodeInventory,
)->Result<
    flashprove_iop::shapes::LinShape,
    String
> {
    use flashprove_iop::shapes::{
        IndexShape,
        FoldeqShape,
        OracleShape,
        LinShape,
    };

    let g=&native.geometry;

    let folded=*native.folded_ids.first()
        .ok_or("missing folded stage")?;

    let omega=*native.omega_ids.first()
        .ok_or("missing Omega stage")?;

    let own=*native.own_ids.first()
        .ok_or("missing own stage")?;

    if !g.split
        ||folded.code==omega.code
        ||omega.code!=own.code
        ||folded.mask_code!=omega.mask_code
    {
        return Err(
            "unsupported LIN split geometry".into()
        );
    }

    let samples=g.table.samples;

    let oracle=|
        code:u32,
        rows:u64,
        mask_code:u32,
        mask_rows:u64,
    | OracleShape {
        code:(rows>0).then_some(code),
        main_rows:rows,
        main_deg:if rows>0 {3} else {1},
        mask_rows,
        mask_code:(mask_rows>0)
            .then_some(mask_code),
        answers:samples,
    };

    // The unused split retains the configured
    // sample-answer count in public_bytes().
    let empty=OracleShape {
        code:None,
        main_rows:0,
        main_deg:1,
        mask_rows:0,
        mask_code:None,
        answers:samples,
    };

    let index=IndexShape {
        code:g.table.code,
        v:g.table.v,
        answers:samples,
        salt_bytes:g.table.salt_bytes,
    };

    let fold=FoldeqShape {
        index,
        u:oracle(
            folded.code,
            g.folded_rows,
            folded.mask_code,
            0,
        ),
        rows_high:true,
        leaf_class:0,
        columns:native.table_columns,
    };

    let shape=LinShape {
        fold,
        k_lo:g.table.k_lo,
        matrix_rows:g.matrix_rows,

        omega:oracle(
            omega.code,
            g.omega_rows,
            omega.mask_code,
            0,
        ),

        w:oracle(
            own.code,
            g.w_rows,
            own.mask_code,
            g.w_mask_rows,
        ),

        omega_rows_high:true,
        w_rows_high:true,

        shared_split:oracle(
            folded.code,
            0,
            folded.mask_code,
            1,
        ),

        own_split:empty,

        // Upstream LinShape defaults.
        omega_leaf_class:1,
        shared_split_leaf_class:2,
        w_leaf_class:0,
        own_split_leaf_class:3,

        shared_mask_code:folded.mask_code,
        own_mask_code:own.mask_code,

        masks_ahead:true,

        test_u:native.folded_ids.clone(),
        test_omega:native.omega_ids.clone(),
        test_own:native.own_ids.clone(),
        test_own_omega:Vec::new(),

        masks_ride:true,
    };

    if let Some(f)=shape.fault_with(
        &native.codes
    ) {
        return Err(format!(
            "native LIN structural fault: {f}"
        ));
    }

    // Validate all stages against the numerical
    // geometries from which they were allocated.
    for (stages,test) in [
        (&shape.test_u,&native.folded),
        (&shape.test_omega,&native.omega),
        (&shape.test_own,&native.own),
    ] {
        if stages.len()!=test.stages.len() {
            return Err(
                "LIN stage inventory mismatch".into()
            );
        }

        for (s,t) in stages.iter()
            .zip(&test.stages)
        {
            let actual=
                crate::native_shape_plan
                    ::StageGeometry::from_stage(
                        &native.codes,*s
                    )?;

            let expected=&t.geometry;

            if actual.stage.k!=expected.stage.k
                ||actual.stage.h!=expected.stage.h
                ||!same(
                    &actual.main,&expected.main
                )
                ||!same(
                    &actual.mask,&expected.mask
                )
            {
                return Err(
                    "LIN sized-stage mismatch".into()
                );
            }
        }
    }

    let bytes=shape.to_bytes();

    let decoded=LinShape::parse(&bytes)
        .map_err(|e|e.to_string())?;

    if decoded!=shape {
        return Err(
            "LIN serialization roundtrip mismatch".into()
        );
    }

    Ok(shape)
}

/// Policy-derived code inventory.
///
/// The recorded-table column count is computed
/// internally, never supplied by the caller.
pub fn construct_from_policy(
    policy:&[u8],
    layout:&[u8],
)->Result<NativeCodeInventory,String> {
    let table=
        crate::native_recorded_table::derive(
            policy
        )?;

    construct(policy,layout,table.columns)
}
