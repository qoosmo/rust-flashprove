//! Native WF partition and multiplicity geometry.
//!
//! Port of:
//! blocks/frame/wf_frame.h::wf_cut
//! blocks/frame/wf_frame.h::wf_planes_of
//! blocks/iop/wf.h::wf_layout
//!
//! Structural only: no KEY proof is authenticated.

use crate::native_wf_geometry::{
    ceil_log2,
    aligned_blocks,
};

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct WfRun {
    pub first_place:u64,
    pub first_row:u64,
    pub places:u64,
    pub stride:u64,
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct WfPart {
    pub log_places:u32,
    pub runs:Vec<WfRun>,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Planes {
    pub count:u32,
    pub mu:u32,
    pub live:u32,
}

fn power(bits:u32)->Result<u64,String> {
    if bits>=63 {
        return Err("WF dimension overflow".into());
    }

    Ok(1_u64<<bits)
}

fn add(a:u64,b:u64)->Result<u64,String> {
    a.checked_add(b)
        .ok_or_else(||"WF addition overflow".into())
}

fn mul(a:u64,b:u64)->Result<u64,String> {
    a.checked_mul(b)
        .ok_or_else(||"WF multiplication overflow".into())
}

/// Upstream wf_cut, retaining run boundaries and
/// the order of the separated digit blocks.
///
/// first_place on an input entry is ignored,
/// as in upstream wf_cut.
pub fn cut(
    entries:&[WfRun],
    log_places:u32,
    log_rows_apart:u32,
)->Result<Vec<WfPart>,String> {
    if log_rows_apart>log_places
        ||log_places>40
    {
        return Err(
            "WF part smaller than entry or oversized"
                .into()
        );
    }

    let apart=power(log_rows_apart)?;

    // Current model profile uses at most
    // four separated digit blocks.
    if apart>4 {
        return Err(
            "unsupported WF digit separation".into()
        );
    }

    let most=power(
        log_places-log_rows_apart
    )?;

    let total=entries.iter()
        .try_fold(
            0_u64,
            |a,r|add(a,r.places),
        )?;

    if total==0 {
        return Err("empty WF lookup".into());
    }

    let count=1+(total-1)/most;

    if count>256 {
        return Err(
            "WF lookup exceeds 256 parts".into()
        );
    }

    let mut pieces:Vec<Vec<WfRun>>=Vec::new();

    let mut room=0;

    for entry in entries {
        let mut r=*entry;

        if r.places==0 {
            return Err(
                "empty WF entry run".into()
            );
        }

        while r.places>0 {
            if room==0 {
                pieces.push(Vec::new());
                room=most;
            }

            let take=room.min(r.places);

            pieces.last_mut().unwrap().push(
                WfRun {
                    first_place:most-room,
                    first_row:r.first_row,
                    places:take,
                    stride:r.stride,
                }
            );

            r.first_row=add(r.first_row,take)?;
            r.places-=take;
            room-=take;
        }
    }

    let mut result=Vec::new();

    for piece in pieces {
        let mut runs=Vec::new();

        for q in 0..apart {
            for r in &piece {
                runs.push(WfRun {
                    first_place:add(
                        mul(q,most)?,
                        r.first_place,
                    )?,
                    first_row:add(
                        r.first_row,
                        mul(q,r.stride)?,
                    )?,
                    places:r.places,
                    stride:if log_rows_apart>0 {
                        0
                    } else {
                        r.stride
                    },
                });
            }
        }

        result.push(WfPart {
            log_places,
            runs,
        });
    }

    if result.len() as u64!=count {
        return Err(
            "WF partition count mismatch".into()
        );
    }

    Ok(result)
}

/// Validate part ordering, physical row bounds
/// and distinct digit-row intervals.
///
/// Model-profile allocation is validated
/// separately across all lookups.
pub fn validate_parts(
    parts:&[WfPart],
    digits:u64,
    matrix_rows:u64,
)->Result<(),String> {
    if parts.is_empty()
        ||digits==0
        ||digits>4
        ||matrix_rows==0
    {
        return Err(
            "invalid WF part declaration".into()
        );
    }

    for part in parts {
        let capacity=power(part.log_places)?;

        let mut previous_end=0;

        if part.runs.is_empty() {
            return Err(
                "empty WF part".into()
            );
        }

        for r in &part.runs {
            let end=add(r.first_place,r.places)?;

            if r.places==0
                ||r.first_place<previous_end
                ||end>capacity
            {
                return Err(
                    "invalid WF place interval".into()
                );
            }

            let last=add(
                add(r.first_row,r.places)?,
                mul(digits-1,r.stride)?,
            )?;

            if last>matrix_rows {
                return Err(
                    "WF run outside matrix".into()
                );
            }

            if digits>1 && r.stride<r.places {
                return Err(
                    "WF digit intervals overlap".into()
                );
            }

            previous_end=end;
        }
    }

    Ok(())
}

/// Upstream wf_planes_of on the supported
/// non-overflowing parameter profile.
pub fn planes_of(
    parts:&[WfPart],
    column_bits:u32,
)->Result<Planes,String> {
    if parts.is_empty() {
        return Err("empty WF plane input".into());
    }

    let mut count=2_u32;
    let mut keys=0_u64;

    for part in parts {
        let bits=part.log_places
            .checked_add(column_bits)
            .ok_or("WF key dimension overflow")?;

        keys=add(keys,power(bits)?)?;

        count=count.max(
            bits.checked_add(1)
                .ok_or("WF plane overflow")?
        );
    }

    while count<63 && keys>>count!=0 {
        count+=1;
    }

    if count>=63 {
        return Err(
            "unsupported WF multiplicity size".into()
        );
    }

    let mu=ceil_log2(u64::from(count))?
        .max(1);

    Ok(Planes {
        count,
        mu,
        live:if count==1_u32<<mu {
            0
        } else {
            count
        },
    })
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct MultiplicityBlock {
    pub lookup:usize,
    pub first_plane:u64,
    pub plane_bits:u32,
    pub bits:u32,
    pub row:u64,
    pub first_place:u64,
}

/// Stable largest-first placement of the live
/// multiplicity planes, as in wf_layout.
pub fn multiplicity_layout(
    lookups:&[(u32,Planes)],
    ell:u64,
)->Result<Vec<MultiplicityBlock>,String> {
    if lookups.is_empty()
        ||!ell.is_power_of_two()
    {
        return Err(
            "invalid WF multiplicity layout".into()
        );
    }

    let mut blocks=Vec::new();

    for (i,(d,p)) in lookups.iter().enumerate() {
        if *d==0 || *d>40
            ||p.mu==0
            ||p.mu>6
            ||p.count<2
            ||p.count>1_u32<<p.mu
        {
            return Err(
                "invalid WF plane declaration".into()
            );
        }

        let live=if p.live==0 {
            1_u32<<p.mu
        } else {
            p.live
        };

        if live!=p.count {
            return Err(
                "inconsistent WF live planes".into()
            );
        }

        for block in aligned_blocks(
            0,
            u64::from(live),
            p.mu,
        )? {
            let bits=block.bits
                .checked_add(*d)
                .ok_or("WF block size overflow")?;

            if power(bits)?>ell {
                return Err(
                    "WF plane block exceeds main row"
                        .into()
                );
            }

            blocks.push(MultiplicityBlock {
                lookup:i,
                first_plane:block.first,
                plane_bits:block.bits,
                bits,
                row:0,
                first_place:0,
            });
        }
    }

    // Rust's sort_by is stable.
    blocks.sort_by(
        |a,b|b.bits.cmp(&a.bits)
    );

    let mut row=0_u64;
    let mut place=0_u64;

    for block in &mut blocks {
        let size=power(block.bits)?;

        if add(place,size)?>ell {
            row=add(row,1)?;
            place=0;
        }

        block.row=row;
        block.first_place=place;

        place=add(place,size)?;
    }

    Ok(blocks)
}

/// WF leaves one pending claim per part.
/// Each part consumes two index-mask entries.
/// BATT consumes a further 1+2*k_col when
/// more than one claim must be batched.
pub fn index_mask_entries(
    parts:u64,
    column_bits:u32,
)->Result<u64,String> {
    if parts==0 {
        return Err(
            "WF requires pending claims".into()
        );
    }

    let own=mul(2,parts)?;

    if parts==1 {
        Ok(own)
    } else {
        add(
            own,
            add(
                1,
                mul(2,u64::from(column_bits))?,
            )?,
        )
    }
}

pub fn mask_rows(
    entries:u64,
    ell:u64,
    samples:u64,
)->Result<u64,String> {
    if ell==0 || ell<samples {
        return Err("invalid mask capacity".into());
    }

    let per_row=(ell-samples)
        .checked_add(1)
        .ok_or("capacity overflow")?;

    let rows=(entries/per_row)
        .checked_add(1)
        .ok_or("row overflow")?;

    if rows>4096 {
        return Err("mask row limit exceeded".into());
    }

    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(row:u64,n:u64,stride:u64)->WfRun {
        WfRun {
            first_place:0,
            first_row:row,
            places:n,
            stride,
        }
    }

    #[test]
    fn contiguous_cut() {
        let p=cut(&[run(10,10,0)],3,0).unwrap();

        assert_eq!(p.len(),2);

        assert_eq!(p[0].runs,vec![run(10,8,0)]);
        assert_eq!(p[1].runs,vec![run(18,2,0)]);
    }

    #[test]
    fn separated_byte_digits() {
        let p=cut(&[run(100,6,16)],3,1).unwrap();

        assert_eq!(p.len(),2);

        assert_eq!(
            p[0].runs,
            vec![
                run(100,4,0),
                WfRun {
                    first_place:4,
                    first_row:116,
                    places:4,
                    stride:0,
                },
            ],
        );

        assert_eq!(p[1].runs[0].first_row,104);
        assert_eq!(p[1].runs[1].first_row,120);

        validate_parts(&p,1,128).unwrap();
    }

    #[test]
    fn preserves_source_run_boundaries() {
        let p=cut(
            &[run(10,3,8),run(40,5,8)],
            2,0,
        ).unwrap();

        assert_eq!(p.len(),2);
        assert_eq!(p[0].runs.len(),2);
        assert_eq!(p[0].runs[1].first_place,3);
        assert_eq!(p[1].runs[0].first_row,41);
        assert_eq!(p[1].runs[0].stride,8);
    }

    #[test]
    fn two_digit_weight_parts() {
        let p=cut(
            &[run(0,8192,8192)],
            13,0,
        ).unwrap();

        assert_eq!(p.len(),1);

        validate_parts(&p,2,16384).unwrap();
    }

    #[test]
    fn planes_for_four_parts() {
        let p=cut(
            &[run(0,59392,0)],
            14,0,
        ).unwrap();

        let g=planes_of(&p,11).unwrap();

        assert_eq!(p.len(),4);

        assert_eq!(
            g,
            Planes {
                count:28,
                mu:5,
                live:28,
            },
        );
    }

    #[test]
    fn stable_multiplicity_layout() {
        let a=Planes {
            count:28,mu:5,live:28,
        };

        let b=Planes {
            count:27,mu:5,live:27,
        };

        let layout=multiplicity_layout(
            &[(8,a),(13,b)],
            1<<18,
        ).unwrap();

        let sum:u64=layout.iter()
            .map(|x|1_u64<<x.bits)
            .sum();

        assert_eq!(
            sum,
            28*(1<<8)+27*(1<<13),
        );

        assert!(layout.windows(2).all(
            |x|x[0].bits>=x[1].bits
        ));

        for x in layout {
            assert!(
                x.first_place+(1<<x.bits)
                    <=1<<18
            );
        }
    }

    #[test]
    fn mask_capacity_boundaries() {
        assert_eq!(
            index_mask_entries(1,11).unwrap(),2
        );

        assert_eq!(
            index_mask_entries(8,11).unwrap(),39
        );

        assert_eq!(
            mask_rows(39,256,1).unwrap(),1
        );

        assert_eq!(
            mask_rows(255,256,1).unwrap(),1
        );

        assert_eq!(
            mask_rows(256,256,1).unwrap(),2
        );
    }

    #[test]
    fn structural_negative_controls() {
        assert!(
            cut(&[run(0,257,0)],0,0)
                .is_err()
        );

        assert!(
            cut(&[run(0,1,0)],2,3)
                .is_err()
        );

        assert!(
            cut(&[],14,0).is_err()
        );

        let p=cut(
            &[run(10,4,1)],3,0
        ).unwrap();

        assert!(
            validate_parts(&p,2,32).is_err()
        );

        assert!(
            validate_parts(&p,1,12).is_err()
        );

        assert!(
            mask_rows(1,1,2).is_err()
        );
    }
}


#[cfg(test)]
mod exact_capacity_tests {
    use super::*;

    #[test]
    fn multiple_samples() {
        assert_eq!(mask_rows(253,256,3).unwrap(),1);
        assert_eq!(mask_rows(254,256,3).unwrap(),2);
        assert_eq!(mask_rows(507,256,3).unwrap(),2);
        assert_eq!(mask_rows(508,256,3).unwrap(),3);
    }

    #[test]
    fn row_limit() {
        assert_eq!(mask_rows(4095,1,1).unwrap(),4096);
        assert!(mask_rows(4096,1,1).is_err());
    }

    #[test]
    fn capacity_differential() {
        for ell in 1_u64..=32 {
            for samples in 0..=ell {
                for a in 0_u64..=128 {
                    let expected=(1_u64..=4096)
                        .find(|&r| {
                            r*(ell-samples)+r-1>=a
                        });

                    assert_eq!(
                        mask_rows(a,ell,samples).ok(),
                        expected
                    );
                }
            }
        }
    }
}
