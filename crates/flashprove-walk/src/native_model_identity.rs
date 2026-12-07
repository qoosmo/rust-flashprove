//! Model commitment identity, not KEY/LINK verification.
//!
//! Source contracts:
//! blocks/frame/heads.h::published_id
//! blocks/iop/foldeq.h::index_name
//! blocks/chain/rounds.h::record_seeds
//! blocks/frame/check_entry.h::read_entry_table_unproved
//!
//! An IdentifiedAnchor is NOT a TestedTable.

use flashprove_iop::shapes::IndexShape;

use flashprove_transcript::{
    Digest,
    Chain,
    RoundKind,
    configuration_digest,
    first_value,
    h,
};

use crate::native_lin_geometry::TableGeometry;

const PUBLISHED_ID:u16=179;
const LABEL_RECORD:u64=1<<32;

const MODULUS:u64=
    18446744069414584321;

fn word(out:&mut Vec<u8>,x:u64) {
    out.extend_from_slice(
        &x.to_le_bytes()
    );
}

fn canonical_elements(
    raw:&[u8],
)->Result<(),String> {
    if raw.len()%24!=0 {
        return Err(
            "invalid extension element length".into()
        );
    }

    for bytes in raw.chunks_exact(8) {
        let x=u64::from_le_bytes(
            bytes.try_into().unwrap()
        );

        if x>=MODULUS {
            return Err(
                "noncanonical record element".into()
            );
        }
    }

    Ok(())
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum TableRole {
    Anchor,
    Leaf,
}

#[derive(Debug,Clone)]
pub struct UnprovedTable {
    role:TableRole,
    root:Digest,
    record:Vec<u8>,
    configuration:Digest,
    shape:IndexShape,
    proof_offset:usize,
}

impl UnprovedTable {
    pub fn role(&self)->TableRole {
        self.role
    }

    pub fn root(&self)->Digest {
        self.root
    }

    pub fn record(&self)->&[u8] {
        &self.record
    }

    pub fn proof_offset(&self)->usize {
        self.proof_offset
    }

    pub fn name(&self)->Vec<u8> {
        index_name(
            &self.root,
            &self.configuration,
            &self.shape,
        )
    }

    pub fn table_item(&self)->Vec<u8> {
        let mut out=Vec::new();

        word(&mut out,32);

        out.extend_from_slice(
            &self.root
        );

        word(
            &mut out,
            (self.record.len()/24) as u64,
        );

        out.extend_from_slice(
            &self.record
        );

        out
    }
}

pub fn index_name(
    root:&Digest,
    configuration:&Digest,
    shape:&IndexShape,
)->Vec<u8> {
    let mut out=Vec::with_capacity(112);

    out.extend_from_slice(root);
    out.extend_from_slice(configuration);

    for x in [
        u64::from(shape.code.log_n),
        shape.code.ell,
        shape.code.r,
        u64::from(shape.v),
        u64::from(shape.answers),
        shape.salt_bytes,
    ] {
        word(&mut out,x);
    }

    out
}

pub fn public_shape(
    policy:&[u8],
)->Result<IndexShape,String> {
    let t=TableGeometry::from_policy(
        policy
    )?;

    Ok(IndexShape {
        code:t.code,
        v:t.v,
        answers:t.samples,
        salt_bytes:t.salt_bytes,
    })
}

pub fn read_unproved_table(
    raw:&[u8],
    role:TableRole,
    configuration:Digest,
    shape:IndexShape,
)->Result<UnprovedTable,String> {

    if !shape.code.ok()
        ||shape.v>20
        ||shape.answers==0
        ||shape.answers>16
    {
        return Err(
            "unsupported table geometry".into()
        );
    }

    // Parse only the file envelope. This does not
    // authenticate the proof body.
    let body=match role {
        TableRole::Anchor=>
            flashprove_format::parse_key(raw)
                .map_err(|e|e.to_string())?
                .unverified_body,

        TableRole::Leaf=>
            flashprove_format::parse_leaf(raw)
                .map_err(|e|e.to_string())?
                .unverified_body,
    };

    let rows=1_u64.checked_shl(shape.v)
        .ok_or("table row overflow")?;

    let elements=rows.checked_mul(
        u64::from(shape.answers)
    ).ok_or("record count overflow")?;

    let record_bytes=usize::try_from(
        elements.checked_mul(24)
            .ok_or("record size overflow")?
    ).map_err(|_|"record size overflow")?;

    let end=32_usize.checked_add(
        record_bytes
    ).ok_or("table prefix overflow")?;

    // Require a proof body, without asserting
    // that this proof body is valid.
    if body.len()<=end {
        return Err(
            "truncated table or absent proof body".into()
        );
    }

    let root:Digest=body[..32]
        .try_into().unwrap();

    let record=body[32..end].to_vec();

    canonical_elements(&record)?;

    let table=UnprovedTable {
        role,
        root,
        record,
        configuration,
        shape,
        proof_offset:8+end,
    };

    // Reuse the existing canonical IndexName
    // parser to validate the structured item.
    flashprove_iop::foldeq::parse_table_item(
        &table.table_item(),
        &table.shape,
    ).map_err(|e|e.to_string())?;

    Ok(table)
}

/// Exact canonical seed bytes, in seed order:
/// z[0], ..., z[cube_bits-1], beta.
pub fn record_seed_bytes(
    table:&UnprovedTable,
)->Result<Vec<u8>,String> {
    let name=table.name();

    let rho0=first_value(
        LABEL_RECORD,
        &[0;32],
        &name,
        None,
    ).map_err(|e|e.to_string())?;

    let mut chain=Chain::new(
        LABEL_RECORD,rho0
    ).map_err(|e|e.to_string())?;

    let mut rd=chain.close_round(
        &[],
        RoundKind::Seed,
        0,
        0,
    ).map_err(|e|e.to_string())?;

    let mut out=Vec::new();

    for _ in 0..table.shape.answers {
        for _ in 0..table.shape.code.log_ell() {
            let x=rd.extension()
                .map_err(|e|e.to_string())?;

            out.extend_from_slice(
                &x.to_le_bytes()
            );
        }

        let x=rd.extension_nonzero()
            .map_err(|e|e.to_string())?;

        out.extend_from_slice(
            &x.to_le_bytes()
        );
    }

    canonical_elements(&out)?;

    Ok(out)
}

/// Canonical R4.11 published-ID payload.
/// No key proof bytes enter this hash.
pub fn published_payload(
    table:&UnprovedTable,
)->Result<Vec<u8>,String> {
    let name=table.name();
    let seeds=record_seed_bytes(table)?;

    let mut out=Vec::new();

    out.extend_from_slice(
        &table.configuration
    );

    word(
        &mut out,
        name.len() as u64,
    );

    out.extend_from_slice(&name);

    word(
        &mut out,
        (seeds.len()/24) as u64,
    );

    out.extend_from_slice(&seeds);

    word(
        &mut out,
        (table.record.len()/24) as u64,
    );

    out.extend_from_slice(
        &table.record
    );

    word(&mut out,0);

    Ok(out)
}

/// Mathematical candidate ID. The caller must
/// establish that this table is really an anchor.
pub fn candidate_id(
    table:&UnprovedTable,
)->Result<Digest,String> {
    let payload=published_payload(table)?;

    h(
        PUBLISHED_ID,
        0,
        0,
        None,
        &payload,
        None,
    ).map_err(|e|e.to_string())?
        .try_into()
        .map_err(|_|"invalid digest length".into())
}

/// Identification only. No KEY proof has been
/// checked and no TestedTable is created.
#[derive(Debug)]
pub struct IdentifiedAnchor {
    table:UnprovedTable,
    id:Digest,
}

impl IdentifiedAnchor {
    pub fn table(&self)->&UnprovedTable {
        &self.table
    }

    pub fn id(&self)->Digest {
        self.id
    }
}

pub fn identify_anchor(
    table:UnprovedTable,
    expected:&Digest,
)->Result<IdentifiedAnchor,String> {
    if table.role!=TableRole::Anchor {
        return Err(
            "leaf cannot authorize an anchor".into()
        );
    }

    let actual=candidate_id(&table)?;

    if &actual!=expected {
        return Err(
            "published model ID mismatch".into()
        );
    }

    Ok(IdentifiedAnchor {
        table,
        id:actual,
    })
}

pub fn configuration(
    policy:&[u8],
    layout:&[u8],
    scales:&[u8],
)->Result<Digest,String> {
    configuration_digest(
        &[policy,layout,scales]
    ).map_err(|e|e.to_string())
}
