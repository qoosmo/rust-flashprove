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
