//! Canonical native construction of H821 statement items.
//!
//! This module does not establish the authority of
//! the initial table commitment or protocol plan.
//! Those remain separate production obligations.

fn sized(
    out: &mut Vec<u8>,
    bytes: &[u8],
) -> Result<(), String> {

    let n = u64::try_from(bytes.len())
        .map_err(|_| "statement length overflow")?;

    out.extend_from_slice(&n.to_le_bytes());

    out.extend_from_slice(bytes);

    Ok(())
}

/// Encode ordered first-query items.
///
/// Each item consists of:
/// name length, name, value length, value.
/// Lengths are unsigned 64-bit little-endian words.
pub fn encode_items(
    items: &[(&str, &[u8])],
) -> Result<Vec<u8>, String> {

    let mut out = Vec::new();

    for &(name, value) in items {

        if name.is_empty()
            || name.len() > 512
            || !name.bytes().all(
                |x| (32..127).contains(&x)
            )
        {
            return Err(
                "invalid statement item name".into()
            );
        }

        let next = out.len()
            .checked_add(16)
            .and_then(|n|n.checked_add(name.len()))
            .and_then(|n|n.checked_add(value.len()))
            .ok_or("statement size overflow")?;

        if next > 16 * 1024 * 1024 {
            return Err(
                "statement exceeds size limit".into()
            );
        }

        sized(&mut out, name.as_bytes())?;

        sized(&mut out, value)?;

    }

    Ok(out)
}

/// Derive the shared statement from the table item
/// and the native binding-tree computation.
pub fn derive_shared(
    table: &[u8],
    binding_root: &[u8; 32],
) -> Result<Vec<u8>, String> {

    encode_items(&[
        ("table", table),
        ("the binding tree's root", binding_root),
    ])
}

/// Derive the second statement from native seals,
/// preserving their protocol-defined order.
pub fn derive_second(
    first_seal: &[u8; 32],
    shared_seal: &[u8; 32],
) -> Result<Vec<u8>, String> {

    encode_items(&[
        ("the seal of an earlier chain", first_seal),
        ("the seal of an earlier chain", shared_seal),
    ])
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn exact_item_serialization() {

        let actual = encode_items(&[
            ("a", &[1, 2]),
        ]).unwrap();

        let expected = [
            1,0,0,0,0,0,0,0,
            b'a',
            2,0,0,0,0,0,0,0,
            1,2,
        ];

        assert_eq!(actual, expected);

    }

    #[test]
    fn shared_root_changes_statement() {

        let a = derive_shared(
            &[1,2,3],
            &[0;32],
        ).unwrap();

        let b = derive_shared(
            &[1,2,3],
            &[1;32],
        ).unwrap();

        assert_ne!(a,b);

    }

    #[test]
    fn second_seal_order_is_binding() {

        let a = derive_second(
            &[1;32],
            &[2;32],
        ).unwrap();

        let b = derive_second(
            &[2;32],
            &[1;32],
        ).unwrap();

        assert_ne!(a,b);

    }

    #[test]
    fn invalid_item_name_rejected() {

        assert!(
            encode_items(&[
                ("", &[0]),
            ]).is_err()
        );

        assert!(
            encode_items(&[
                ("bad\nname", &[0]),
            ]).is_err()
        );

    }

    #[test]
    fn derived_statement_roundtrip() {

        let table = vec![1,2,3,4];

        let root = [7_u8;32];

        let encoded = derive_shared(
            &table,
            &root,
        ).unwrap();

        let parsed = crate::parse_items(
            &encoded,
        ).unwrap();

        assert_eq!(parsed.len(),2);

        assert_eq!(parsed[0].name,"table");

        assert_eq!(parsed[0].value,table);

        assert_eq!(
            parsed[1].name,
            "the binding tree's root"
        );

        assert_eq!(
            parsed[1].value.as_slice(),
            root.as_slice()
        );

    }
}
