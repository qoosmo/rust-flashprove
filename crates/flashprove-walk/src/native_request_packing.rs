//! Native request packing from the public layout.
//!
//! Source: blocks/frame/req_frame.h.
//!
//! This layer constructs oracle messages and parses
//! physical block coordinates. Independent array
//! declarations and full coverage validation follow.
//!
//! This is not a configuration admission interface.

use std::collections::BTreeMap;

use flashprove_iop::{
    req::{ReqShape, ReqLink, ReqMessage},
    shapes::OracleShape,
};

use crate::native_first_metadata::{
    SegmentTopology,
    SegmentKind,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldClass {
    Local,
    Border,
    Extension,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutGroup {
    pub link:usize,
    pub moment:usize,
    pub group:usize,
    pub class:FieldClass,
    pub rows:u64,
    pub life:usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutBlock {
    pub link:usize,
    pub moment:usize,
    pub group:usize,
    pub array:usize,
    pub first_i:u64,
    pub bits_i:u32,
    pub first_c:u64,
    pub bits_c:u32,
    pub i_is_low:bool,
    pub first_row:u64,
    pub first_place:u64,
    pub row_bits:u32,
    pub place_bits:u32,
}

#[derive(Debug, Clone)]
pub struct LayoutLines {
    pub groups:Vec<LayoutGroup>,
    pub blocks:Vec<LayoutBlock>,
}

fn num(s:&str)->Result<u64,String> {
    s.parse::<u64>()
        .map_err(|_|format!("invalid layout number {s}"))
}

fn index(
    s:&str,
    one_based:bool,
)->Result<usize,String> {
    let n=num(s)?;

    if n >= (1_u64<<20)
        || (one_based && n==0)
    {
        return Err(
            "layout index out of range".into()
        );
    }

    Ok(n as usize-usize::from(one_based))
}

fn bits(s:&str)->Result<u32,String> {
    let n=num(s)?;

    if n>=48 {
        return Err(
            "layout logarithm out of range".into()
        );
    }

    Ok(n as u32)
}

impl LayoutLines {
    pub fn parse(raw:&[u8])->Result<Self,String> {
        let text=std::str::from_utf8(raw)
            .map_err(|e|e.to_string())?;

        let mut groups=Vec::new();
        let mut blocks=Vec::new();

        for (line_no,line) in text.lines()
            .enumerate()
        {
            let line=line.trim();

            if line.is_empty()
                || line.starts_with('#')
            {
                continue;
            }

            let w:Vec<_>=line
                .split_whitespace()
                .collect();

            match w.len() {
                6=>{
                    let class=match w[3] {
                        "N"=>FieldClass::Local,
                        "B"=>FieldClass::Border,
                        "W"=>FieldClass::Extension,
                        _=>return Err(
                            "invalid layout field class".into()
                        ),
                    };

                    let rows=num(w[4])?;
                    let life=index(w[5],false)?;

                    if rows==0 || rows >= (1_u64<<32) {
                        return Err(
                            "invalid group row count".into()
                        );
                    }

                    if (life!=0)
                        !=(class==FieldClass::Border)
                    {
                        return Err(
                            "invalid group lifetime".into()
                        );
                    }

                    groups.push(LayoutGroup {
                        link:index(w[0],true)?,
                        moment:index(w[1],true)?,
                        group:index(w[2],true)?,
                        class,
                        rows,
                        life,
                    });
                }

                14=>{
                    let i_is_low=match w[8] {
                        "r"=>true,
                        "c"=>false,
                        _=>return Err(
                            "invalid block orientation".into()
                        ),
                    };

                    if num(w[13])?!=0 {
                        return Err(
                            "invalid block reserved word".into()
                        );
                    }

                    let b=LayoutBlock {
                        link:index(w[0],true)?,
                        moment:index(w[1],true)?,
                        group:index(w[2],true)?,
                        array:index(w[3],false)?,
                        first_i:num(w[4])?,
                        bits_i:bits(w[5])?,
                        first_c:num(w[6])?,
                        bits_c:bits(w[7])?,
                        i_is_low,
                        first_row:num(w[9])?,
                        first_place:num(w[10])?,
                        row_bits:bits(w[11])?,
                        place_bits:bits(w[12])?,
                    };

                    if b.bits_i+b.bits_c
                        !=b.row_bits+b.place_bits
                    {
                        return Err(
                            "block element count mismatch".into()
                        );
                    }

                    blocks.push(b);
                }

                _=>return Err(format!(
                    "invalid layout line {}",
                    line_no+1
                )),
            }
        }

        if groups.is_empty() || blocks.is_empty() {
            return Err("empty layout inventory".into());
        }

        Ok(Self {groups,blocks})
    }
}

#[derive(Debug, Clone)]
pub struct PackedRequest {
    pub shape:ReqShape,

    // Maps layout group coordinates to the
    // oracle message's index in its segment.
    pub message_of:BTreeMap<
        (usize,usize,usize),usize
    >,
}

/// Construct oracle-message topology.
///
/// Code IDs remain explicit structural inputs.
/// Row counts and lifetimes come from the public
/// layout, not reference request parameters.
pub fn pack_messages(
    topology:&SegmentTopology,
    layout:&LayoutLines,
    code:u32,
    mask_code:u32,
    answers:u32,
)->Result<PackedRequest,String> {
    topology.validate()?;

    if answers==0 {
        return Err("zero sample answers".into());
    }

    let n=topology.segments.len();

    let mut links=Vec::with_capacity(n);

    for s in &topology.segments {
        let name=match s.kind {
            SegmentKind::Layer=>{
                format!("G{}",s.group)
            }
            SegmentKind::Attention=>{
                format!("A{}",s.group)
            }
            SegmentKind::Head=>"H".into(),
        };

        links.push(ReqLink {
            name,
            plain:s.plain,
            messages:Vec::new(),
        });
    }

    let mut message_of=BTreeMap::new();

    let mut next_group=BTreeMap::new();

    let mut previous=None;

    for g in &layout.groups {
        if g.link>=n || g.moment>=3 {
            return Err(
                "invalid group coordinates".into()
            );
        }

        let order=(g.link,g.moment,g.group);

        if previous.is_some_and(|p|p>=order) {
            return Err(
                "noncanonical group ordering".into()
            );
        }

        previous=Some(order);

        let next=next_group.entry(
            (g.link,g.moment)
        ).or_insert(0_usize);

        if *next!=g.group {
            return Err(
                "nonconsecutive group indices".into()
            );
        }

        *next+=1;

        if g.link.checked_add(g.life)
            .ok_or("lifetime overflow")? >= n
        {
            return Err(
                "group lifetime exceeds topology".into()
            );
        }

        let sent=&mut links[g.link].messages;

        let first=sent.is_empty();

        if first && (g.moment!=0 || g.life!=0) {
            return Err(
                "invalid first commitment".into()
            );
        }

        let idx=sent.len();

        let message=ReqMessage {
            shape:OracleShape {
                code:Some(code),
                main_rows:g.rows,
                main_deg:if g.class
                    ==FieldClass::Extension
                {
                    3
                } else {
                    1
                },
                mask_rows:u64::from(first),
                mask_code:first.then_some(mask_code),
                answers,
            },
            leaf_class:0,
            moment:g.moment as u32,
            life:g.life,
        };

        sent.push(message);

        if message_of.insert(order,idx)
            .is_some()
        {
            return Err(
                "duplicate layout group".into()
            );
        }
    }

    for link in &links {
        for moment in 0..3 {
            if !link.messages.iter()
                .any(|m|m.moment==moment)
            {
                return Err(
                    "missing commitment moment".into()
                );
            }
        }
    }

    // Each array must belong to exactly one group.
    let mut array_group=BTreeMap::new();

    let mut used_groups=BTreeMap::new();

    for b in &layout.blocks {
        let group=(b.link,b.moment,b.group);

        if !message_of.contains_key(&group) {
            return Err(
                "block references missing group".into()
            );
        }

        let array=(b.link,b.moment,b.array);

        if let Some(old)=array_group.insert(
            array,b.group
        ) {
            if old!=b.group {
                return Err(
                    "array assigned to multiple groups".into()
                );
            }
        }

        *used_groups.entry(group)
            .or_insert(0_usize)+=1;
    }

    if message_of.keys().any(
        |g|!used_groups.contains_key(g)
    ) {
        return Err(
            "group without physical blocks".into()
        );
    }

    let shape=ReqShape {
        code,
        mask_code,
        answers,
        links,
    };

    flashprove_iop::req::groups(&shape)
        .map_err(|e|e.to_string())?;

    Ok(PackedRequest {
        shape,
        message_of,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID:&[u8]=b"
1 1 1 N 1 0
1 1 1 0 0 2 0 2 r 0 0 0 4 0
";

    #[test]
    fn parse_minimal_layout() {
        let p=LayoutLines::parse(VALID).unwrap();

        assert_eq!(p.groups.len(),1);
        assert_eq!(p.blocks.len(),1);
        assert_eq!(p.blocks[0].bits_i,2);
    }

    #[test]
    fn invalid_lifetime_rejected() {
        assert!(LayoutLines::parse(
            b"1 1 1 N 1 2\n"
        ).is_err());
    }

    #[test]
    fn invalid_class_rejected() {
        assert!(LayoutLines::parse(
            b"1 1 1 X 1 0\n"
        ).is_err());
    }

    #[test]
    fn invalid_zero_index_rejected() {
        assert!(LayoutLines::parse(
            b"0 1 1 N 1 0\n"
        ).is_err());
    }

    #[test]
    fn invalid_orientation_rejected() {
        assert!(LayoutLines::parse(
            b"1 1 1 N 1 0\n1 1 1 0 0 2 0 2 x 0 0 0 4 0\n"
        ).is_err());
    }

    #[test]
    fn invalid_reserved_word_rejected() {
        assert!(LayoutLines::parse(
            b"1 1 1 N 1 0\n1 1 1 0 0 2 0 2 r 0 0 0 4 1\n"
        ).is_err());
    }

    #[test]
    fn inconsistent_block_size_rejected() {
        assert!(LayoutLines::parse(
            b"1 1 1 N 1 0\n1 1 1 0 0 2 0 2 r 0 0 0 3 0\n"
        ).is_err());
    }

    #[test]
    fn invalid_block_log_rejected() {
        assert!(LayoutLines::parse(
            b"1 1 1 N 1 0\n1 1 1 0 0 48 0 2 r 0 0 0 4 0\n"
        ).is_err());
    }
}

/// Independent semantic array declaration.
/// Dimensions are not recovered from layout blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArrayDeclaration {
    pub name:String,
    pub rows:u64,
    pub columns:u64,
    pub over_extension:bool,
    pub life:usize,
}

pub type ArrayInventory=Vec<Vec<Vec<ArrayDeclaration>>>;

fn declaration(
    name:&str,
    rows:usize,
    columns:usize,
    extension:bool,
    life:usize,
)->ArrayDeclaration {
    ArrayDeclaration {
        name:name.into(),
        rows:rows as u64,
        columns:columns as u64,
        over_extension:extension,
        life,
    }
}

/// Current supported H821 semantic inventory.
///
/// Reuses the algebraic verifier's physical symbol
/// identities and independently validated dimensions.
///
/// The functional-table and range-check constants
/// are still restricted to the admitted fixture.
pub fn native_array_inventory(
    policy:&[u8],
)->Result<ArrayInventory,String> {
    use crate::model_physical_req::{
        G0_SYMBOLS,
        G1_SYMBOL_IDENTITIES,
        A0_SYMBOLS,
        H_SYMBOLS,
    };

    use crate::native_model_smallness::model_matrix_plan;

    let topology=SegmentTopology::from_policy(policy)?;

    if topology.layer_groups!=2 {
        return Err(
            "unsupported array inventory topology".into()
        );
    }

    let mut inventory=Vec::new();

    for group in 0..5 {
        let plan=model_matrix_plan(policy,group)?;

        let mut own=Vec::new();

        match group {
            0=>{
                for &(name,rows,columns) in &G0_SYMBOLS {
                    let life=match name {
                        "M6"=>1,
                        "M7"=>2,
                        _=>0,
                    };

                    own.push(declaration(
                        name,
                        rows.div_ceil(3),
                        columns,
                        false,
                        life,
                    ));
                }
            }

            2=>{
                for (mu,&(born,name)) in
                    G1_SYMBOL_IDENTITIES.iter().enumerate()
                {
                    if born!=group {
                        continue;
                    }

                    let (_,rows,columns)=G0_SYMBOLS[mu];

                    let life=match name {
                        "M6"=>1,
                        "M7"=>2,
                        _=>0,
                    };

                    own.push(declaration(
                        name,
                        rows.div_ceil(3),
                        columns,
                        false,
                        life,
                    ));
                }
            }

            1|3=>{
                for &(name,born,rows,columns) in &A0_SYMBOLS {
                    if born!=1 {
                        continue;
                    }

                    own.push(declaration(
                        name,
                        rows.div_ceil(3),
                        columns,
                        false,
                        0,
                    ));
                }
            }

            4=>{
                for &(name,born,rows,columns) in &H_SYMBOLS {
                    if born!=4 {
                        continue;
                    }

                    own.push(declaration(
                        name,
                        rows.div_ceil(3),
                        columns,
                        false,
                        0,
                    ));
                }
            }

            _=>unreachable!(),
        }

        // Upstream vf_segments.inc:
        // declare PK matrices first, then PX.
        // Retained matrices are PX.
        own.sort_by_key(|a| {
            (
                a.life!=0,
                a.name.trim_start_matches('M')
                    .parse::<usize>()
                    .unwrap_or(usize::MAX),
            )
        });

        // Every smallness matrix is either owned
        // locally or inherited from an earlier link.
        let inherited=match group {
            0=>0,
            2=>G1_SYMBOL_IDENTITIES.iter()
                .filter(|&&(born,_)|born!=group)
                .count(),
            1|3=>A0_SYMBOLS.iter()
                .filter(|&&(_,born,_,_)|born!=1)
                .count(),
            4=>H_SYMBOLS.iter()
                .filter(|&&(_,born,_,_)|born!=4)
                .count(),
            _=>unreachable!(),
        };

        let expected_owned=plan.matrices.len()
            .checked_sub(inherited)
            .ok_or("invalid inherited matrix inventory")?;

        println!(
            "ARRAY_OWNERSHIP group={} matrices={} inherited={} owned={}",
            group,
            plan.matrices.len(),
            inherited,
            own.len(),
        );

        if own.len()!=expected_owned {
            return Err(format!(
                "owned array inventory group={group}: {}",
                own.len(),
            ));
        }

        let u3=match group {
            0|2=>{
                use flashprove_iop::model_plan::ModelPlan;

                let model=ModelPlan::reference(
                    policy,group/2,
                )?;

                model.validate_coverage()?;

                model.order.iter().try_fold(
                    0_usize,
                    |total,name| {
                        let table=model.table(name)?;

                        total.checked_add(
                            table.len as usize
                        ).ok_or_else(
                            ||String::from("U3 inventory overflow")
                        )
                    },
                )?
            }

            1|3=>34152,
            4=>11264,

            _=>unreachable!(),
        };

        let functional=vec![
            declaration("U3",1,u3,true,0),
        ];

        let digit_cols=plan.matrix_rows
            .checked_mul(2)
            .ok_or("digit columns overflow")?;

        let digits=vec![
            declaration(
                "ZZ",
                plan.tau,
                digit_cols,
                false,
                0,
            ),
            declaration(
                "BZ",
                32,
                2048,
                false,
                0,
            ),
        ];

        inventory.push(vec![
            own,
            functional,
            digits,
        ]);
    }

    Ok(inventory)
}

pub fn native_array_inventory_with_scales(policy:&[u8],scales:&[u8],token:u32)->Result<ArrayInventory,String> {
    let topology=SegmentTopology::from_policy(policy)?;
    declare_inventory(&topology,|group| {
        let g=crate::native_model_smallness::model_geometry(policy,scales,group,token)?;
        Ok((g.plan,g.u3))
    })
}

/// vf_segments.inc: local matrices (PK), then retained matrices (PX), U3, ZZ and BZ.
/// The inherited matrices remain in the smallness plan but are not committed twice.
fn declare_inventory(
    topology:&SegmentTopology,
    mut geometry:impl FnMut(usize)->Result<(flashprove_iop::smallness::Plan,usize),String>,
)->Result<ArrayInventory,String> {
    let mut inventory=Vec::new();
    for desc in &topology.segments {
        let (plan,u3)=geometry(desc.index)?;
        let nm=plan.matrices.len();
        if nm<3 || u3==0 {return Err("invalid semantic matrix inventory".into());}
        let mut local=Vec::new();
        let mut retained=Vec::new();
        for (mu,m) in plan.matrices.iter().enumerate() {
            let (inherited,life)=match desc.kind {
                SegmentKind::Layer=>(mu+1==nm && desc.group!=0,
                    if mu+3==nm {1} else if mu+2==nm {2} else {0}),
                SegmentKind::Attention|SegmentKind::Head=>(mu+1==nm,0),
            };
            if inherited {continue;}
            let a=declaration(&format!("M{mu}"),m.rows.div_ceil(3),m.columns,false,life);
            if life==0 {local.push(a);} else {retained.push(a);}
        }
        local.extend(retained);
        inventory.push(vec![local,vec![declaration("U3",1,u3,true,0)],vec![
            declaration("ZZ",plan.tau,plan.zz_columns(),false,0),
            declaration("BZ",32,2048,false,0),
        ]]);
    }
    Ok(inventory)
}

/// Join independently declared arrays with their
/// public physical blocks.
///
/// Preserve upstream first-appearance ordering.
pub fn pack_arrays(
    packed:&PackedRequest,
    layout:&LayoutLines,
    declarations:&ArrayInventory,
)->Result<flashprove_iop::req_layout::ReqLayout,String> {
    use flashprove_iop::{
        laid::{LaidBlock,LaidMatrix},
        req_layout::{ReqArray,ReqLayout},
    };

    let n=packed.shape.links.len();

    if declarations.len()!=n {
        return Err(
            "invalid declaration link count".into()
        );
    }

    let mut result=ReqLayout {
        links:vec![Vec::new();n],
    };

    let mut assigned=BTreeMap::new();

    let mut expected=0_usize;

    for moments in declarations {
        if moments.len()!=3 {
            return Err(
                "invalid declaration moments".into()
            );
        }

        for arrays in moments {
            expected=expected.checked_add(arrays.len())
                .ok_or("array count overflow")?;
        }
    }

    for b in &layout.blocks {
        let declared=declarations.get(b.link)
            .and_then(|m|m.get(b.moment))
            .and_then(|a|a.get(b.array))
            .ok_or("block has no semantic array")?;

        let key=(b.link,b.moment,b.array);

        let message=*packed.message_of.get(
            &(b.link,b.moment,b.group)
        ).ok_or("block has no oracle message")?;

        let m=&packed.shape.links[b.link]
            .messages[message];

        if declared.over_extension
            !=(m.shape.main_deg==3)
        {
            return Err(
                "array field class mismatch".into()
            );
        }

        if m.life<declared.life {
            return Err(
                "insufficient array lifetime".into()
            );
        }

        let index=if let Some(&i)=assigned.get(&key) {
            i
        } else {
            let i=result.links[b.link].len();

            result.links[b.link].push(ReqArray {
                name:declared.name.clone(),
                message,
                matrix:LaidMatrix {
                    size_i:declared.rows,
                    size_c:declared.columns,
                    blocks:Vec::new(),
                },
            });

            assigned.insert(key,i);

            i
        };

        let a=&mut result.links[b.link][index];

        if a.message!=message {
            return Err(
                "array spans multiple messages".into()
            );
        }

        let block=LaidBlock {
            first_i:b.first_i,
            first_c:b.first_c,
            first_row:b.first_row,
            first_place:b.first_place,
            bits_i:b.bits_i,
            bits_c:b.bits_c,
            row_bits:b.row_bits,
            place_bits:b.place_bits,
            i_is_low:b.i_is_low,
        };

        block.validate()
            .map_err(|e|e.to_string())?;

        a.matrix.blocks.push(block);
    }

    if assigned.len()!=expected {
        return Err(
            "incomplete declared-array inventory".into()
        );
    }

    Ok(result)
}

/// Explicit external code-allocation seam.
///
/// The complete LIN constructor will derive these
/// identifiers and the initial rider's dimensions.
#[derive(Debug, Clone, Copy)]
pub struct RequestCodeAllocation {
    pub first_main:u32,
    pub first_mask:u32,
    pub rider_mask:u32,
    pub rider_rows:u64,
    pub rider_class:u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalStagePolicy {
    pub k:u32,
    pub h:u32,
    pub main_log_n:u32,
    pub mask_log_n:u32,
}

/// Parse the supported terminal REQ stage policy.
///
/// First stage: h, main_log_n, mask_log_n.
/// Subsequent stages: k, h, main_log_n, mask_log_n.
///
/// The first k is supplied by the reduction
/// geometry of the initial terminal stage.
pub fn terminal_stage_policy(
    policy:&[u8],
)->Result<Vec<TerminalStagePolicy>,String> {
    let text=std::str::from_utf8(policy)
        .map_err(|e|e.to_string())?;

    let lines:Vec<Vec<&str>>=text.lines()
        .map(|line| {
            line.split('#')
                .next().unwrap_or("")
                .split_whitespace()
                .collect()
        })
        .filter(|w: &Vec<&str>| {
            w.len()>=2
                && w[0]=="stages"
                && w[1]=="link"
        })
        .collect();

    if lines.len()!=1 {
        return Err(
            "missing or duplicate link stages".into()
        );
    }

    let w=&lines[0];

    if w.len()<3 {
        return Err(
            "missing link stage count".into()
        );
    }

    let n=w[2].parse::<usize>()
        .map_err(|e|e.to_string())?;

    if n==0 || n>16
        || w.len()!=3+3+4*(n-1)
    {
        return Err(
            "invalid link stage policy length".into()
        );
    }

    let number=|i:usize|->Result<u32,String> {
        w[i].parse::<u32>()
            .map_err(|e|e.to_string())
    };

    let first_h=number(3)?;

    // Supported REQ terminal reduction convention:
    // first extension-variable count plus one
    // retained main variable.
    //
    // This is a profile restriction, not yet a
    // general stage-geometry derivation.
    let first_k=first_h.checked_add(1)
        .ok_or("terminal geometry overflow")?;

    let mut result=vec![
        TerminalStagePolicy {
            k:first_k,
            h:first_h,
            main_log_n:number(4)?,
            mask_log_n:number(5)?,
        },
    ];

    let mut at=6;

    for _ in 1..n {
        result.push(TerminalStagePolicy {
            k:number(at)?,
            h:number(at+1)?,
            main_log_n:number(at+2)?,
            mask_log_n:number(at+3)?,
        });

        at+=4;
    }

    for (i,s) in result.iter().enumerate() {
        if s.h>s.k
            || s.k>=32
            || s.main_log_n>=48
            || s.mask_log_n>s.main_log_n
            || (s.k==0)!=(i+1==result.len())
        {
            return Err(
                "invalid terminal stage geometry".into()
            );
        }
    }

    Ok(result)
}

/// Construct the complete bound request.
///
/// Reference request bytes are not accepted.
///
/// Rider allocation and the supported masks_ride
/// convention remain explicit profile assumptions.
pub fn native_bound_request(
    policy:&[u8],
    layout:&LayoutLines,
    allocation:RequestCodeAllocation,
    answers:u32,
)->Result<
    flashprove_iop::req_bound::BoundRequest,
    String
> {
    use flashprove_iop::{
        req_bound::{BoundRequest,Rider},
        shapes::IoppStage,
    };

    let topology=SegmentTopology::from_policy(
        policy
    )?;

    let packed=pack_messages(
        &topology,
        layout,
        allocation.first_main,
        allocation.first_mask,
        answers,
    )?;

    let groups=flashprove_iop::req::groups(
        &packed.shape
    ).map_err(|e|e.to_string())?;

    let final_group=groups.last()
        .ok_or("missing final REQ group")?;

    let mut last=vec![
        IoppStage {
            code:allocation.first_main,
            mask_code:allocation.first_mask,
            k:final_group.k,
            h:final_group.h,
        },
    ];

    let stages=terminal_stage_policy(policy)?;

    for (i,s) in stages.iter().enumerate() {
        let offset=u32::try_from(i+1)
            .map_err(|_|"stage index overflow")?;

        last.push(IoppStage {
            code:allocation.first_main
                .checked_add(offset)
                .ok_or("main code index overflow")?,
            mask_code:allocation.first_mask
                .checked_add(offset)
                .ok_or("mask code index overflow")?,
            k:s.k,
            h:s.h,
        });
    }

    if allocation.rider_rows==0
        || allocation.rider_rows>(1<<20)
    {
        return Err(
            "invalid initial rider allocation".into()
        );
    }

    let riders=vec![
        Rider {
            shape:OracleShape {
                code:None,
                main_rows:0,
                main_deg:1,
                mask_rows:allocation.rider_rows,
                mask_code:Some(allocation.rider_mask),
                answers,
            },
            leaf_class:allocation.rider_class,
        },
    ];

    let result=BoundRequest {
        request:packed.shape,
        riders,
        last,
        masks_ride:true,
    };

    result.validate()
        .map_err(|e|e.to_string())?;

    Ok(result)
}
