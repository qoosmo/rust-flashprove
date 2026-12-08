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

/// H821 model statement construction.
///
/// Source: verifier/src/cp_verify.cpp:
/// polSkeleton, polScan, parseHeader and stNoReplyH.
///
/// Public table digests are read from the admitted policy.
/// Independent validation of every table digest remains
/// a separate production acceptance obligation.
pub fn model_header(
    policy: &[u8],
    scales: &[u8],
    request: &[u8],
) -> Result<Vec<u8>, String> {
    model_header_for_context(policy, scales, request, 6)
}

/// Research construction for the 64- and 1024-token upstream contexts.
/// Full-size byte equivalence must be established against C++ separately.
pub fn model_header_for_context(
    policy: &[u8], scales: &[u8], request: &[u8], log_t: u32,
) -> Result<Vec<u8>, String> {
    if !matches!(log_t, 6 | 10) {
        return Err("unsupported header context".into());
    }

    use flashprove_transcript::earlier_hash::digest;

    let text = std::str::from_utf8(policy)
        .map_err(|e| e.to_string())?;

    let fields = |key: &str| -> Result<Vec<&str>, String> {
        let mut found = None;

        for line in text.lines() {
            let mut w = line.split('#')
                .next().unwrap_or("")
                .split_whitespace();

            if w.next() == Some(key) {
                if found.is_some() {
                    return Err(format!("duplicate policy field {key}"));
                }
                found = Some(w.collect());
            }
        }

        found.ok_or_else(|| format!("missing policy field {key}"))
    };

    let word = |key: &str| -> Result<u32, String> {
        let w = fields(key)?;

        if w.len() != 1 {
            return Err(format!("invalid policy word {key}"));
        }

        w[0].parse::<u32>().map_err(|e| e.to_string())
    };

    let table_digest = |prefix: &str| -> Result<Vec<u32>, String> {
        (0..8)
            .map(|i| word(&format!("{prefix}{i}")))
            .collect()
    };

    let call_digest = |prefix: &str| -> Result<[u32; 8], String> {
        let mut canonical = String::new();

        for line in text.lines() {
            let w: Vec<_> = line.split('#')
                .next().unwrap_or("")
                .split_whitespace().collect();

            if w.first().copied() == Some(prefix) {
                canonical.push_str(&w.join(" "));
                canonical.push('\n');
            }
        }

        if canonical.is_empty() {
            return Err(format!("missing call list {prefix}"));
        }

        let mut bytes = canonical.into_bytes();

        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }

        let words: Vec<u32> = bytes.chunks_exact(4)
            .map(|b| u32::from_le_bytes(
                b.try_into().unwrap()
            ))
            .collect();

        digest(73, &words)
            .map_err(|e| e.to_string())
    };

    if fields("version")?.as_slice() != ["H821"]
        || word("lt")? != log_t
        || word("toksrc")? != 1
    {
        return Err("unsupported model statement profile".into());
    }

    let vocab = word("V")? as usize;

    let decoded =
        crate::model_embedding::RequestTokens::decode_for_context(
            request, vocab, log_t
        )?;

    if scales.len() % 4 != 0 {
        return Err("unaligned scale words".into());
    }

    let scale_words: Vec<u32> = scales.chunks_exact(4)
        .map(|b| u32::from_le_bytes(
            b.try_into().unwrap()
        ))
        .collect();

    let layers = word("L")? as usize;
    let experts = word("NE")? != 0;

    let expected_scales = layers.checked_mul(13)
        .and_then(|n| n.checked_add(
            if experts { 3 * (layers / 2) } else { 0 }
        ))
        .ok_or("scale geometry overflow")?;

    if scale_words.len() != expected_scales {
        return Err("scale geometry mismatch".into());
    }

    let mut h = vec![
        0x4d363100,
        u32::from_le_bytes(*b"H821"),
    ];

    macro_rules! append {
        ($($key:expr),* $(,)?) => {
            $(h.push(word($key)?);)*
        };
    }

    append!(
        "prof", "lt", "L", "ll", "d",
        "H", "G", "dh", "f", "fe", "NE", "V",
        "eps1_lo", "eps1_hi", "eps2_lo", "eps2_hi",
        "cs", "theta0_lo", "theta0_hi",
        "hq", "hv", "ho", "hgD", "huD", "hdD", "hr", "ut"
    );

    if h.len() != 29 {
        return Err("model base prefix geometry".into());
    }

    h.extend(call_digest("call")?);

    append!(
        "la", "nmin", "D", "tau",
        "lmaf", "NAf", "lmad", "NAd",
        "lmar", "lmb", "lmq", "lmx"
    );

    for key in [
        "qk", "v", "o", "g", "u", "gs",
        "us", "gr", "ur", "dn", "dnr", "r"
    ] {
        h.push(word(&format!("wb_{key}"))?);
    }

    for i in 0..8 {
        h.push(word(&format!("iota_{i}"))?);
    }

    append!("seed_lo", "seed_hi");

    if h.len() != 71 {
        return Err("model base geometry".into());
    }

    h.extend(table_digest("tsilu")?);

    if experts {
        h.extend(table_digest("tsig")?);
    } else {
        h.extend([0u32; 8]);
    }

    h.extend(table_digest("trope")?);

    h.extend(
        crate::model_embedding::tree_hash(
            &scale_words
        )?
    );

    append!(
        "lB", "S", "rx", "kFM", "kFD",
        "lmS", "NAs", "lmh", "lmo",
        "lmbA", "iotaA_0"
    );

    h.extend(table_digest("texp")?);
    h.extend(call_digest("callA")?);

    append!(
        "MF", "KF", "epsF_lo", "epsF_hi",
        "toksrc", "lmhf", "NHf", "lmhd",
        "lmhr", "lmbH", "wb_emb", "wb_head",
        "iotaH_0", "iotaH_1", "iotaH_2",
        "iotaH_3", "iotaH_4", "iotaH_5",
        "C", "theta", "cap", "s", "sh", "sT", "F"
    );

    h.extend(call_digest("callH")?);
    h.extend(decoded.digest);

    // The reply is intentionally excluded from this
    // statement and checked inside the proof.
    h.push(0);

    h.push(word("sec")?);

    let t = fields("table")?;

    if t.len() != 6 {
        return Err("invalid table policy geometry".into());
    }

    for i in [5usize, 0, 1, 3] {
        h.push(t[i].parse::<u32>()
            .map_err(|e| e.to_string())?);
    }

    if h.len() != 177 {
        return Err(format!(
            "model header geometry: {}", h.len()
        ));
    }

    Ok(h.iter().flat_map(
        |x| x.to_le_bytes()
    ).collect())
}

/// Construct the first transcript statement from the
/// authenticated table, authorized copy index and
/// public request.
pub fn derive_first(
    leaf: &crate::native_link_public::AuthenticatedLeaf,
    copy: u32,
    proof: &[u8],
    policy: &[u8],
    scales: &[u8],
    request: &[u8],
) -> Result<Vec<u8>, String> {

    let (made_on, _) = crate::read_head(proof)
        .map_err(|e| e.to_string())?;

    if made_on != copy {
        return Err("stored copy mismatch".into());
    }

    // The context is part of the configuration-bound policy, not a proof hint.
    let text = std::str::from_utf8(policy).map_err(|e| e.to_string())?;
    let mut contexts = text.lines().filter_map(|line| {
        let mut words = line.split('#').next().unwrap_or("").split_whitespace();
        if words.next() == Some("lt") {
            Some(words.collect::<Vec<_>>())
        } else { None }
    });
    let context = contexts.next().ok_or("missing context policy")?;
    if context.len()!=1 || contexts.next().is_some() {
        return Err("invalid context policy".into());
    }
    let log_t=context[0].parse::<u32>().map_err(|e|e.to_string())?;
    let header = model_header_for_context(policy, scales, request, log_t)?;

    let mut encoded_header = Vec::new();
    sized(&mut encoded_header, &header)?;

    let mut encoded_request = Vec::new();
    sized(&mut encoded_request, request)?;

    encode_items(&[
        ("table", leaf.table_item()),
        ("stored copy", &u64::from(copy).to_le_bytes()),
        ("request", &encoded_header),
        ("the request file's words", &encoded_request),
    ])
}
