//! Elementary structural primitives for WF.
//!
//! This module does not yet construct WfPublic,
//! determine proximity parameters, or verify WF.

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct MatrixGeometry {
    pub rows:u64,
    pub column_bits:u32,
}

impl MatrixGeometry {
    pub fn columns(self)->Result<u64,String> {
        if self.rows==0 || self.column_bits>=48 {
            return Err(
                "unsupported WF matrix".into()
            );
        }

        Ok(1_u64<<self.column_bits)
    }

    pub fn entries(self)->Result<u64,String> {
        self.rows.checked_mul(self.columns()?)
            .ok_or_else(||"WF matrix overflow".into())
    }
}

pub fn ceil_log2(n:u64)->Result<u32,String> {
    if n==0 {
        return Err("empty WF domain".into());
    }

    Ok(64-(n-1).leading_zeros())
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct AlignedBlock {
    pub first:u64,
    pub bits:u32,
}

impl AlignedBlock {
    pub fn len(self)->u64 {
        1_u64<<self.bits
    }
}

/// Decomposes a contiguous interval into
/// maximal aligned power-of-two blocks.
///
/// Used by tensor row-weight construction.
/// Not the complete WF part-cutting algorithm.
pub fn aligned_blocks(
    first:u64,
    count:u64,
    cube_bits:u32,
)->Result<Vec<AlignedBlock>,String> {
    if cube_bits>=63 {
        return Err(
            "unsupported WF cube".into()
        );
    }

    let end=first.checked_add(count)
        .ok_or("WF interval overflow")?;

    let cube=1_u64<<cube_bits;

    if first>cube || end>cube {
        return Err(
            "WF interval outside cube".into()
        );
    }

    let mut out=Vec::new();
    let mut at=first;

    while at<end {
        let remaining=end-at;

        let size_bits=
            63-remaining.leading_zeros();

        let align_bits=if at==0 {
            cube_bits
        } else {
            at.trailing_zeros()
        };

        let bits=size_bits
            .min(align_bits)
            .min(cube_bits);

        let block=AlignedBlock {
            first:at,
            bits,
        };

        at=at.checked_add(block.len())
            .ok_or("WF block overflow")?;

        out.push(block);
    }

    Ok(out)
}

/// Minimum padded Boolean cube containing
/// a specified number of places and columns.
pub fn lookup_cube_bits(
    places:u64,
    column_bits:u32,
)->Result<u32,String> {
    let bits=ceil_log2(places)?
        .checked_add(column_bits)
        .ok_or("WF lookup cube overflow")?;

    if bits>=63 {
        return Err(
            "unsupported WF lookup cube".into()
        );
    }

    Ok(bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_geometry() {
        let m=MatrixGeometry {
            rows:59392,
            column_bits:11,
        };

        assert_eq!(m.columns().unwrap(),2048);
        assert_eq!(m.entries().unwrap(),121634816);
        assert_eq!(ceil_log2(m.rows).unwrap(),16);
    }

    #[test]
    fn aligned_interval() {
        let b=aligned_blocks(3,13,4).unwrap();

        assert_eq!(
            b,
            vec![
                AlignedBlock{first:3,bits:0},
                AlignedBlock{first:4,bits:2},
                AlignedBlock{first:8,bits:3},
            ]
        );
    }

    #[test]
    fn exhaustive_small_intervals() {
        for k in 0..=7 {
            let n=1_u64<<k;

            for a in 0..=n {
                for b in a..=n {
                    let blocks=
                        aligned_blocks(a,b-a,k)
                        .unwrap();

                    let mut at=a;

                    for block in blocks {
                        assert_eq!(block.first,at);

                        assert_eq!(
                            at%block.len(),0
                        );

                        at+=block.len();

                        assert!(at<=b);
                    }

                    assert_eq!(at,b);
                }
            }
        }
    }

    #[test]
    fn invalid_interval_rejected() {
        assert!(aligned_blocks(15,2,4).is_err());
        assert!(aligned_blocks(u64::MAX,2,4).is_err());
        assert!(aligned_blocks(0,1,63).is_err());
    }

    #[test]
    fn lookup_cube_geometry() {
        assert_eq!(
            lookup_cube_bits(1<<14,11).unwrap(),
            25,
        );

        assert_eq!(
            lookup_cube_bits(8193,11).unwrap(),
            25,
        );

        assert!(lookup_cube_bits(0,11).is_err());
    }
}
