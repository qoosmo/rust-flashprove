//! Native first-chain metadata construction.
//!
//! Configuration digest and pending-row geometry
//! do not depend on reference parameters.
//!
//! H821 field/hash/encoding identifiers are explicit
//! supported protocol-profile constants.
//!
//! This module does not authorize a configuration.

use flashprove_transcript::configuration_digest;

use flashprove_transcript::first_query::{
    Item,
    Parameters,
    Round,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstHeader {
    pub field: u64,
    pub hash: u64,
    pub salt_bytes: u64,
    pub nonce_bytes: u64,
    pub position_bytes: u64,
    pub samples: u64,
    pub saved: u64,
}

fn words<'a>(
    policy: &'a str,
    key: &str,
) -> Result<Vec<&'a str>, String> {
    let mut result = None;

    for line in policy.lines() {
        let fields: Vec<_> = line.split('#')
            .next().unwrap_or("")
            .split_whitespace()
            .collect();

        if fields.first() == Some(&key) {
            if result.is_some() {
                return Err(format!(
                    "duplicate policy key {key}"
                ));
            }

            result = Some(fields[1..].to_vec());
        }
    }

    result.ok_or_else(|| {
        format!("missing policy key {key}")
    })
}

fn number(
    policy: &str,
    key: &str,
) -> Result<u64, String> {
    let fields = words(policy,key)?;

    if fields.len() != 1 {
        return Err(format!(
            "invalid policy field {key}"
        ));
    }

    fields[0].parse::<u64>()
        .map_err(|e| e.to_string())
}

impl FirstHeader {
    /// Current supported H821 profile.
    ///
    /// Fixed encoding choices are not inferred
    /// from reference parameter files.
    pub fn from_policy(
        policy: &[u8],
    ) -> Result<Self, String> {
        let text = std::str::from_utf8(policy)
            .map_err(|e| e.to_string())?;

        if words(text,"version")?.as_slice()
            != ["H821"]
        {
            return Err(
                "unsupported protocol version".into()
            );
        }

        let samples = number(text,"answers")?;
        let salt_bytes = number(text,"salt")?;

        if samples != 1 || salt_bytes != 40 {
            return Err(
                "unsupported H821 profile".into()
            );
        }

        Ok(Self {
            field: 2,
            hash: 1,
            salt_bytes,
            nonce_bytes: 8,
            // H821 supported position encoding profile.
            position_bytes: 0,
            samples,
            saved: 1,
        })
    }

    /// Construct typed parameters without
    /// cloning a reference Parameters object.
    ///
    /// Remaining metadata items must be
    /// provided by their own constructors.
    pub fn parameters(
        &self,
        rounds: Vec<Round>,
        items: Vec<Item>,
    ) -> Parameters {
        Parameters {
            field: self.field,
            hash: self.hash,
            salt_bytes: self.salt_bytes,
            nonce_bytes: self.nonce_bytes,
            position_bytes: self.position_bytes,
            samples: self.samples,
            saved: self.saved,
            rounds,
            items,
        }
    }

    pub fn validate_reference(
        &self,
        p: &Parameters,
    ) -> Result<(), String> {
        let expected = [
            p.field,
            p.hash,
            p.salt_bytes,
            p.nonce_bytes,
            p.position_bytes,
            p.samples,
            p.saved,
        ];

        let native = [
            self.field,
            self.hash,
            self.salt_bytes,
            self.nonce_bytes,
            self.position_bytes,
            self.samples,
            self.saved,
        ];

        if native != expected {
            return Err(format!(
                "header mismatch: native={native:?} reference={expected:?}"
            ));
        }

        Ok(())
    }
}

/// Native raw-byte configuration binding.
///
/// Admission of policy/layout/scales and
/// authentication of their origin are
/// separate obligations.
pub fn configuration_item(
    policy: &[u8],
    layout: &[u8],
    scales: &[u8],
) -> Result<Item, String> {
    if policy.is_empty()
        || layout.is_empty()
        || scales.is_empty()
    {
        return Err(
            "empty configuration file".into()
        );
    }

    let digest = configuration_digest(
        &[policy,layout,scales]
    ).map_err(|e| e.to_string())?;

    Ok(Item {
        name: "configuration".into(),
        value: digest.to_vec(),
    })
}

/// One pending claim per ordinary layer
/// group, plus one from the output head.
pub fn pending_rows(
    policy: &[u8],
) -> Result<u64,String> {
    let text = std::str::from_utf8(policy)
        .map_err(|e| e.to_string())?;

    let layers = number(text,"L")?;

    let ll = u32::try_from(
        number(text,"ll")?
    ).map_err(|_|"invalid layer group bits")?;

    let lam = 1_u64.checked_shl(ll)
        .ok_or("layer group overflow")?;

    if layers == 0 || layers % lam != 0 {
        return Err(
            "invalid layer group geometry".into()
        );
    }

    (layers/lam).checked_add(1)
        .ok_or_else(
            ||"pending row overflow".into()
        )
}

pub fn pending_rows_item(
    policy: &[u8],
) -> Result<Item,String> {
    Ok(Item {
        name: "pending rows".into(),
        value: pending_rows(policy)?
            .to_le_bytes().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_profile() {
        let h = FirstHeader::from_policy(
            b"version H821\nanswers 1\nsalt 40\n"
        ).unwrap();

        assert_eq!(h.field,2);
        assert_eq!(h.hash,1);
        assert_eq!(h.samples,1);
        assert_eq!(h.saved,1);
        assert_eq!(h.position_bytes,0);
    }

    #[test]
    fn unsupported_profile_rejected() {
        assert!(FirstHeader::from_policy(
            b"version H820\nanswers 1\nsalt 40\n"
        ).is_err());

        assert!(FirstHeader::from_policy(
            b"version H821\nanswers 2\nsalt 40\n"
        ).is_err());
    }

    #[test]
    fn pending_geometry() {
        assert_eq!(
            pending_rows(b"L 8\nll 2\n").unwrap(),
            3
        );

        assert_eq!(
            pending_rows(b"L 16\nll 2\n").unwrap(),
            5
        );
    }

    #[test]
    fn invalid_pending_geometry_rejected() {
        for p in [
            "L 7\nll 2\n",
            "L 0\nll 2\n",
            "L 8\nll 64\n",
            "L 8\nL 8\nll 2\n",
        ] {
            assert!(
                pending_rows(p.as_bytes()).is_err()
            );
        }
    }

    #[test]
    fn configuration_order_binding() {
        let a = configuration_item(
            b"policy",b"layout",b"scales"
        ).unwrap();

        let b = configuration_item(
            b"layout",b"policy",b"scales"
        ).unwrap();

        assert_ne!(a.value,b.value);
    }

    #[test]
    fn configuration_boundary_binding() {
        let a = configuration_item(
            b"ab",b"c",b"d"
        ).unwrap();

        let b = configuration_item(
            b"a",b"bc",b"d"
        ).unwrap();

        assert_ne!(a.value,b.value);
    }

    #[test]
    fn empty_configuration_rejected() {
        assert!(configuration_item(
            b"",b"layout",b"scales"
        ).is_err());
    }
}
