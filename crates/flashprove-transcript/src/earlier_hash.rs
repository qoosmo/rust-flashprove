//! FlashProve's earlier public-configuration hash.
//!
//! Upstream: verifier/src/vf_earlier_hash.h.
//!
//! This is NOT standard BLAKE2b-256.
//! The high counter word contains the domain
//! and the input length in u32 words.

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[inline]
fn g(v: &mut [u64; 16], p: [usize; 4], x: u64, y: u64) {
    let [a, b, c, d] = p;

    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);

    v[d] = (v[d] ^ v[a]).rotate_right(32);

    v[c] = v[c].wrapping_add(v[d]);

    v[b] = (v[b] ^ v[c]).rotate_right(24);

    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);

    v[d] = (v[d] ^ v[a]).rotate_right(16);

    v[c] = v[c].wrapping_add(v[d]);

    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn compress(h: &mut [u64; 8], m: &[u64; 16], t0: u64, t1: u64, last: bool) {
    let mut v = [0_u64; 16];

    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);

    v[12] ^= t0;
    v[13] ^= t1;

    if last {
        v[14] = !v[14];
    }

    for r in 0..12 {
        let s = &SIGMA[r % 10];

        g(&mut v, [0, 4, 8, 12], m[s[0]], m[s[1]]);
        g(&mut v, [1, 5, 9, 13], m[s[2]], m[s[3]]);
        g(&mut v, [2, 6, 10, 14], m[s[4]], m[s[5]]);
        g(&mut v, [3, 7, 11, 15], m[s[6]], m[s[7]]);

        g(&mut v, [0, 5, 10, 15], m[s[8]], m[s[9]]);
        g(&mut v, [1, 6, 11, 12], m[s[10]], m[s[11]]);
        g(&mut v, [2, 7, 8, 13], m[s[12]], m[s[13]]);
        g(&mut v, [3, 4, 9, 14], m[s[14]], m[s[15]]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

fn state(domain: u32, length: u32, words: &[u32]) -> [u64; 8] {
    let mut h = IV;

    h[0] ^= 0x01010040;

    let t1 = u64::from(domain) | (u64::from(length) << 32);

    let blocks = words.len().div_ceil(32).max(1);

    for b in 0..blocks {
        let mut m = [0_u64; 16];

        let first = b * 32;
        let end = (first + 32).min(words.len());

        for (i, &w) in words[first..end].iter().enumerate() {
            m[i / 2] |= u64::from(w) << (32 * (i % 2));
        }

        compress(&mut h, &m, (end as u64) * 4, t1, b + 1 == blocks);
    }

    h
}

pub fn digest(domain: u32, words: &[u32]) -> Result<[u32; 8], &'static str> {
    let length = u32::try_from(words.len()).map_err(|_| "EARLIER_HASH: length overflow")?;

    if domain == 0 || domain & 0xffff >= 160 {
        return Err("EARLIER_HASH: invalid domain");
    }

    let h = state(domain, length, words);

    let mut out = [0_u32; 8];

    for i in 0..4 {
        out[2 * i] = h[i] as u32;
        out[2 * i + 1] = (h[i] >> 32) as u32;
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_blake2b_compression_equivalence() {
        // With both high-counter parameters zero,
        // this is standard BLAKE2b-512.
        for n in 0..=300 {
            let words: Vec<u32> = (0..n).map(|i| (i as u32).wrapping_mul(1234567)).collect();

            let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();

            let actual: Vec<u8> = state(0, 0, &words)
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect();

            let expected = blake2b_simd::Params::new().hash_length(64).hash(&bytes);

            assert_eq!(actual.as_slice(), expected.as_bytes(), "length={n}");
        }
    }

    #[test]
    fn domain_separation() {
        let w = [1, 2, 3, 4];

        assert_ne!(digest(72, &w).unwrap(), digest(73, &w).unwrap());
    }

    #[test]
    fn length_separation() {
        assert_ne!(
            digest(72, &[1, 2]).unwrap(),
            digest(72, &[1, 2, 0]).unwrap()
        );
    }

    #[test]
    fn invalid_domains_rejected() {
        assert!(digest(0, &[]).is_err());
        assert!(digest(160, &[]).is_err());
        assert!(digest(169, &[]).is_err());
    }

    #[test]
    fn exact_block_boundaries() {
        for n in [0, 1, 31, 32, 33, 63, 64, 65] {
            let a = vec![0_u32; n];
            let mut b = a.clone();
            b.push(0);

            assert_ne!(digest(72, &a).unwrap(), digest(72, &b).unwrap());
        }
    }
}
