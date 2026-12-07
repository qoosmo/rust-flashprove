//! Canonical serialization of H821 protocol parameters.
//!
//! Serialization alone does not establish the authority
//! of a protocol plan. Plans must be constructed from
//! verifier-controlled configuration and protocol rules.

use flashprove_transcript::first_query::{
    Parameters,
    parse_parameters,
};

const MAX_PARAMETERS: usize = 16 * 1024 * 1024;

fn word(out: &mut Vec<u8>, x: u64) {
    out.extend_from_slice(&x.to_le_bytes());
}

fn count(n: usize) -> Result<u64, String> {
    u64::try_from(n)
        .map_err(|_| "parameter length overflow".into())
}

fn sized(
    out: &mut Vec<u8>,
    value: &[u8],
) -> Result<(), String> {

    let end = out.len()
        .checked_add(8)
        .and_then(|n| n.checked_add(value.len()))
        .ok_or("parameter size overflow")?;

    if end > MAX_PARAMETERS {
        return Err("parameter size limit".into());
    }

    word(out, count(value.len())?);

    out.extend_from_slice(value);

    Ok(())
}

fn item(
    out: &mut Vec<u8>,
    name: &str,
    value: &[u8],
) -> Result<(), String> {

    sized(out, name.as_bytes())?;

    sized(out, value)?;

    Ok(())
}

/// Serialize a typed protocol plan in the
/// canonical H821 first-query parameter format.
pub fn encode_parameters(
    p: &Parameters,
) -> Result<Vec<u8>, String> {

    if p.rounds.is_empty()
        || p.rounds.len() > 200_000
        || p.items.len() > 256
    {
        return Err(
            "invalid parameter inventory".into()
        );
    }

    let mut out = Vec::new();

    item(
        &mut out,
        "the format's version",
        b"H821\0\0\0\0",
    )?;

    for v in [
        p.field,
        p.hash,
        p.salt_bytes,
        p.nonce_bytes,
        p.position_bytes,
        p.samples,
        p.saved,
        count(p.rounds.len())?,
    ] {

        word(&mut out, v);

    }

    for r in &p.rounds {

        sized(
            &mut out,
            r.name.as_bytes(),
        )?;

        if out.len()
            .checked_add(11 * 8)
            .ok_or("round size overflow")?
            > MAX_PARAMETERS
        {
            return Err(
                "parameter size limit".into()
            );
        }

        for v in [
            r.count,
            r.work,
            r.message_bytes,
            r.roots,
            r.answers,
            r.draw_e,
            r.nonzero,
            r.positions,
            r.log_n,
            r.trits,
            r.rows,
        ] {

            word(&mut out, v);

        }

    }

    for i in &p.items {

        item(
            &mut out,
            &i.name,
            &i.value,
        )?;

    }

    if out.len() > MAX_PARAMETERS {
        return Err(
            "parameter size limit".into()
        );
    }

    // Reuse the existing canonical parser to
    // enforce all structural invariants.

    let decoded = parse_parameters(&out)
        .map_err(|e| e.to_string())?;

    if decoded != *p {
        return Err(
            "parameter encoding roundtrip mismatch".into()
        );
    }

    Ok(out)
}

#[cfg(test)]
mod tests {

    use super::*;

    use flashprove_transcript::first_query::{
        Item,
        Round,
    };

    fn sample() -> Parameters {

        Parameters {
            field: 2,
            hash: 1,
            salt_bytes: 40,
            nonce_bytes: 8,
            position_bytes: 4,
            samples: 0,
            saved: 0,
            rounds: vec![
                Round {
                    name: "SEND seed".into(),
                    count: 1,
                    work: 0,
                    message_bytes: 32,
                    roots: 1,
                    answers: 0,
                    draw_e: 0,
                    nonzero: 0,
                    positions: 0,
                    log_n: 0,
                    trits: 0,
                    rows: 0,
                },
            ],
            items: vec![
                Item {
                    name: "configuration".into(),
                    value: vec![7; 32],
                },
            ],
        }

    }

    #[test]
    fn canonical_parameter_roundtrip() {

        let p = sample();

        let bytes =
            encode_parameters(&p).unwrap();

        let decoded =
            parse_parameters(&bytes).unwrap();

        assert_eq!(decoded, p);

        assert_eq!(
            encode_parameters(&decoded).unwrap(),
            bytes,
        );

    }

    #[test]
    fn version_encoding_is_exact() {

        let bytes =
            encode_parameters(&sample()).unwrap();

        let mut expected = Vec::new();

        let name = b"the format's version";

        expected.extend_from_slice(
            &(name.len() as u64).to_le_bytes()
        );

        expected.extend_from_slice(name);

        expected.extend_from_slice(
            &8_u64.to_le_bytes()
        );

        expected.extend_from_slice(
            b"H821\0\0\0\0"
        );

        assert_eq!(
            &bytes[..expected.len()],
            expected.as_slice(),
        );

    }

    #[test]
    fn invalid_round_count_rejected() {

        let mut p = sample();

        p.rounds[0].count = 0;

        assert!(
            encode_parameters(&p).is_err()
        );

    }

    #[test]
    fn invalid_challenge_geometry_rejected() {

        let mut p = sample();

        p.rounds[0].draw_e = 1;
        p.rounds[0].nonzero = 2;

        assert!(
            encode_parameters(&p).is_err()
        );

    }

    #[test]
    fn invalid_position_geometry_rejected() {

        let mut p = sample();

        p.rounds[0].positions = 1;
        p.rounds[0].log_n = 64;

        assert!(
            encode_parameters(&p).is_err()
        );

    }

    #[test]
    fn invalid_message_geometry_rejected() {

        let mut p = sample();

        p.rounds[0].message_bytes = 7;

        assert!(
            encode_parameters(&p).is_err()
        );

    }

    #[test]
    fn configuration_changes_encoded_bytes() {

        let a = sample();

        let mut b = a.clone();

        b.items[0].value[0] ^= 1;

        assert_ne!(
            encode_parameters(&a).unwrap(),
            encode_parameters(&b).unwrap(),
        );

    }

}
