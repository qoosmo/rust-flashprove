//! Policy-derived LIN initial structural geometry.
//!
//! Upstream:
//! blocks/frame/parameters.h
//! blocks/frame/derive.h
//! blocks/frame/lin_frame.h
//! blocks/frame/files.h
//!
//! Weight matrix rows and sampled table columns
//! remain explicit inputs at this checkpoint.

use flashprove_iop::{
    code::Code,
    shapes::IoppStage,
    send::free_mask_entries,
};

use flashprove_transcript::first_query::Item;

use crate::{
    native_first_metadata::{
        FirstHeader,
        pending_rows,
    },
    native_shape_plan::StageGeometry,
    native_lin_randomness::Templates,
};

fn fields<'a>(
    text:&'a str,
    prefix:&[&str],
)->Result<Vec<&'a str>,String> {
    let mut found=None;

    for line in text.lines() {
        let w:Vec<_>=line.split('#')
            .next().unwrap_or("")
            .split_whitespace().collect();

        if w.starts_with(prefix) {
            if found.is_some() {
                return Err(format!(
                    "duplicate policy line {prefix:?}"
                ));
            }

            found=Some(w[prefix.len()..].to_vec());
        }
    }

    found.ok_or_else(||format!(
        "missing policy line {prefix:?}"
    ))
}

fn numbers(
    text:&str,
    prefix:&[&str],
    count:usize,
)->Result<Vec<u64>,String> {
    let f=fields(text,prefix)?;

    if f.len()!=count {
        return Err(format!(
            "invalid policy field count {prefix:?}"
        ));
    }

    f.iter()
        .map(|x|x.parse::<u64>()
            .map_err(|e|e.to_string()))
        .collect()
}

fn log(x:u64)->u32 {
    if x<=1 {
        0
    } else {
        u64::BITS-(x-1).leading_zeros()
    }
}

fn pow(k:u32)->Result<u64,String> {
    1_u64.checked_shl(k)
        .ok_or_else(||"power overflow".into())
}

fn add(a:u64,b:u64)->Result<u64,String> {
    a.checked_add(b)
        .ok_or_else(||"geometry overflow".into())
}

fn u32_of(x:u64)->Result<u32,String> {
    u32::try_from(x)
        .map_err(|_|"geometry word overflow".into())
}

fn padded(x:u64)->Result<u64,String> {
    if x==0 {
        Ok(0)
    } else {
        pow(log(x))
    }
}

#[derive(Debug,Clone,Copy)]
pub struct TableGeometry {
    pub code:Code,
    pub v:u32,
    pub k_lo:u32,
    pub k_col:u32,
    pub samples:u32,
    pub salt_bytes:u64,
    pub slots:u64,
}

impl TableGeometry {
    pub fn from_policy(
        policy:&[u8],
    )->Result<Self,String> {
        let text=std::str::from_utf8(policy)
            .map_err(|e|e.to_string())?;

        let h=FirstHeader::from_policy(policy)?;

        let t=numbers(text,&["table"],6)?;

        let v=u32_of(t[0])?;
        let k_col=u32_of(t[5])?;

        if v>k_col || k_col>=48 || t[4]!=0 {
            return Err(
                "unsupported table geometry".into()
            );
        }

        let code=Code {
            log_n:u32_of(t[1])?,
            ell:t[2],
            r:t[3],
        };

        if !code.ok() {
            return Err("invalid table code".into());
        }

        let slots=numbers(
            text,&["slots"],1
        )?[0];

        if slots==0 || log(slots)>48 {
            return Err(
                "invalid binding slots".into()
            );
        }

        Ok(Self {
            code,
            v,
            k_lo:k_col-v,
            k_col,
            samples:u32_of(h.samples)?,
            salt_bytes:h.salt_bytes,
            slots,
        })
    }

    pub fn folded_entries(
        &self,
    )->Result<u64,String> {
        let step=pow(log(self.code.r))?;

        let first=self.code.ell
            .div_ceil(step)
            .checked_mul(step)
            .ok_or("table tail offset overflow")?;

        add(first,self.code.r)
    }

    pub fn binding_item(
        &self,
    )->Result<Item,String> {
        let mut value=Vec::with_capacity(16);

        value.extend_from_slice(
            &u64::from(log(self.slots))
                .to_le_bytes()
        );

        value.extend_from_slice(
            &self.salt_bytes.to_le_bytes()
        );

        crate::BindingShape::from_item(&value)
            .map_err(|e|e.to_string())?;

        Ok(Item {
            name:"binding tree".into(),
            value,
        })
    }
}

#[derive(Debug,Clone,Copy)]
pub struct GroupPolicy {
    pub main:Code,
    pub mask:Code,
}

impl GroupPolicy {
    pub fn from_policy(
        policy:&[u8],
        name:&str,
    )->Result<Self,String> {
        let text=std::str::from_utf8(policy)
            .map_err(|e|e.to_string())?;

        let w=numbers(
            text,&["group",name],5
        )?;

        // Supported group line convention:
        // rule, log_n, log_ell,
        // mask_log_n, mask_log_ell.
        if w[0]!=1 {
            return Err(format!(
                "unsupported group rule {name}"
            ));
        }

        let main=Code {
            log_n:u32_of(w[1])?,
            ell:pow(u32_of(w[2])?)?,
            r:0,
        };

        let mask=Code {
            log_n:u32_of(w[3])?,
            ell:pow(u32_of(w[4])?)?,
            r:0,
        };

        if !main.ok()
            || !mask.ok()
            || mask.log_n>main.log_n
        {
            return Err(format!(
                "invalid group codes {name}"
            ));
        }

        Ok(Self {main,mask})
    }

    pub fn stage(
        &self,
        main_rows:&[u64],
        mask_rows:&[u64],
        code:u32,
        mask_code:u32,
    )->Result<StageGeometry,String> {
        let main=main_rows.iter()
            .try_fold(0_u64,|a,&r| {
                add(a,padded(r)?)
            })?;

        let mask=mask_rows.iter()
            .try_fold(0_u64,|a,&r| {
                add(a,padded(r)?)
            })?;

        let h=log(mask);
        let k=log(main).max(h).max(1);

        Ok(StageGeometry {
            stage:IoppStage {
                code,
                mask_code,
                k,
                h,
            },
            main:self.main,
            mask:self.mask,
        })
    }
}

pub fn rider_mask_rows(
    pending:u64,
    k_col:u32,
    ell:u64,
    answers:u32,
)->Result<(u64,u64),String> {
    if pending==0
        || k_col>=48
        || answers==0
        || ell<=u64::from(answers)
    {
        return Err(
            "invalid rider geometry".into()
        );
    }

    let batt=if pending>1 {
        1+2*u64::from(k_col)
    } else {
        0
    };

    let entries=add(pending,batt)?;

    for rows in 1..=4096 {
        if free_mask_entries(
            rows,ell,answers
        )>=entries {
            return Ok((entries,rows));
        }
    }

    Err("no admitted rider mask allocation".into())
}

#[derive(Debug,Clone)]
pub struct LinGeometry {
    pub table:TableGeometry,
    pub templates:Templates,
    pub matrix_rows:u64,
    pub folded_rows:u64,
    pub omega_rows:u64,
    pub w_rows:u64,
    pub w_mask_rows:u64,
    pub rider_entries:u64,
    pub rider_rows:u64,
    pub split:bool,
}

pub fn derive_lin_geometry(
    policy:&[u8],
    matrix_rows:u64,
)->Result<LinGeometry,String> {
    if matrix_rows==0 {
        return Err("empty weight matrix".into());
    }

    let table=TableGeometry::from_policy(
        policy
    )?;

    let folded=GroupPolicy::from_policy(
        policy,"folded"
    )?;

    let omega=GroupPolicy::from_policy(
        policy,"omega"
    )?;

    let own=GroupPolicy::from_policy(
        policy,"own"
    )?;

    let same=|a:Code,b:Code| {
        a.log_n==b.log_n && a.ell==b.ell
    };

    if !same(omega.main,own.main) {
        return Err(
            "own and Omega main codes differ".into()
        );
    }

    let split=!same(folded.main,omega.main);

    if split && !same(folded.mask,omega.mask) {
        return Err(
            "shared split mask codes differ".into()
        );
    }

    // Initial geometry templates are deliberately
    // independent of final code identifiers.
    // Allocation follows the joint sizing stage.
    let samples=u64::from(table.samples);

    let folded_rows=add(
        table.folded_entries()?,samples
    )?.div_ceil(folded.main.ell);

    let omega_rows=add(
        matrix_rows,samples
    )?.div_ceil(omega.main.ell);

    let columns=pow(table.k_col)?;

    let w_rows=columns.div_ceil(own.main.ell);

    let capacity=w_rows.checked_mul(
        own.main.ell
    ).ok_or("W capacity overflow")?;

    let w_mask_rows=u64::from(
        capacity-columns<samples
    );

    let (rider_entries,rider_rows)=
        rider_mask_rows(
            pending_rows(policy)?,
            table.k_col,
            own.mask.ell,
            table.samples,
        )?;

    let f=if split {
        folded.stage(
            &[folded_rows],&[1],0,0
        )?
    } else {
        folded.stage(
            &[folded_rows,omega_rows],
            &[],0,0,
        )?
    };

    let o=if split {
        Some(omega.stage(
            &[omega_rows],&[1],0,0
        )?)
    } else {
        None
    };

    let w=own.stage(
        &[w_rows,omega_rows],
        &[rider_rows,w_mask_rows],
        0,0,
    )?;

    Ok(LinGeometry {
        table,
        templates:Templates {
            folded:f,
            omega:o,
            own:w,
        },
        matrix_rows,
        folded_rows,
        omega_rows,
        w_rows,
        w_mask_rows,
        rider_entries,
        rider_rows,
        split,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_rider_allocation() {
        assert_eq!(
            rider_mask_rows(3,11,256,1).unwrap(),
            (26,1)
        );
    }

    #[test]
    fn larger_rider_allocation() {
        let (entries,rows)=
            rider_mask_rows(300,11,256,1)
                .unwrap();

        assert_eq!(entries,323);
        assert_eq!(rows,2);
    }

    #[test]
    fn invalid_rider_geometry() {
        assert!(
            rider_mask_rows(3,11,1,1).is_err()
        );

        assert!(
            rider_mask_rows(0,11,256,1).is_err()
        );
    }

    #[test]
    fn padded_geometry() {
        assert_eq!(padded(0).unwrap(),0);
        assert_eq!(padded(1).unwrap(),1);
        assert_eq!(padded(72).unwrap(),128);
    }

    #[test]
    fn duplicate_policy_rejected() {
        assert!(numbers(
            "slots 64\nslots 32",
            &["slots"],1,
        ).is_err());
    }
}
