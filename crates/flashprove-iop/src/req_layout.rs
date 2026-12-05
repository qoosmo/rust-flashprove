//! Canonical request array layout.
//! Upstream: blocks/iop/req_rows.h and laid.h.
//! Revision: 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c.

use std::collections::BTreeSet;

use crate::code::Codes;
use crate::laid::{validate_layout, LaidBlock, LaidMatrix};
use crate::relation::Part;
use crate::req::ReqShape;
use crate::send;

#[derive(Debug, Clone)]
pub struct ReqArray {
    pub name: String,
    pub message: usize,
    pub matrix: LaidMatrix,
}

#[derive(Debug, Clone)]
pub struct ReqLayout {
    pub links: Vec<Vec<ReqArray>>,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self
            .at
            .checked_add(n)
            .ok_or("REQ LAYOUT: length overflow")?;

        let out = self
            .bytes
            .get(self.at..end)
            .ok_or("REQ LAYOUT: truncated input")?;

        self.at = end;

        Ok(out)
    }

    fn word(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| "REQ LAYOUT: word")?,
        ))
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        u32::try_from(self.word()?).map_err(|_| "REQ LAYOUT: u32 overflow")
    }

    fn count(&mut self, max: usize) -> Result<usize, &'static str> {
        let n = usize::try_from(self.word()?).map_err(|_| "REQ LAYOUT: count overflow")?;

        if n > max {
            return Err("REQ LAYOUT: excessive count");
        }

        Ok(n)
    }

    fn string(&mut self) -> Result<String, &'static str> {
        let n = self.count(4096)?;

        if n == 0 {
            return Err("REQ LAYOUT: empty name");
        }

        let s = std::str::from_utf8(self.take(n)?).map_err(|_| "REQ LAYOUT: invalid UTF-8")?;

        Ok(s.to_owned())
    }
}

fn word(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

impl ReqLayout {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let mut r = Reader { bytes, at: 0 };

        let n = r.count(1024)?;
        let mut links = Vec::with_capacity(n);

        let mut total_blocks = 0_usize;

        for _ in 0..n {
            let count = r.count(1 << 16)?;
            let mut arrays = Vec::with_capacity(count);
            let mut names = BTreeSet::new();

            for _ in 0..count {
                let name = r.string()?;

                if !names.insert(name.clone()) {
                    return Err("REQ LAYOUT: duplicate array name");
                }

                let message = usize::try_from(r.word()?).map_err(|_| "REQ LAYOUT: message ID")?;

                let size_i = r.word()?;
                let size_c = r.word()?;

                if size_i == 0 || size_c == 0 || size_i >= (1_u64 << 48) || size_c >= (1_u64 << 48)
                {
                    return Err("REQ LAYOUT: invalid matrix size");
                }

                let count = r.count(1 << 16)?;

                total_blocks = total_blocks
                    .checked_add(count)
                    .ok_or("REQ LAYOUT: block overflow")?;

                if count == 0 || total_blocks > (1 << 20) {
                    return Err("REQ LAYOUT: invalid block count");
                }

                let mut blocks = Vec::with_capacity(count);

                for _ in 0..count {
                    let b = LaidBlock {
                        first_i: r.word()?,
                        first_c: r.word()?,
                        first_row: r.word()?,
                        first_place: r.word()?,
                        bits_i: r.u32()?,
                        bits_c: r.u32()?,
                        row_bits: r.u32()?,
                        place_bits: r.u32()?,
                        i_is_low: match r.word()? {
                            0 => false,
                            1 => true,
                            _ => return Err("REQ LAYOUT: invalid Boolean"),
                        },
                    };

                    b.validate()?;

                    blocks.push(b);
                }

                arrays.push(ReqArray {
                    name,
                    message,
                    matrix: LaidMatrix {
                        size_i,
                        size_c,
                        blocks,
                    },
                });
            }

            links.push(arrays);
        }

        if r.at != bytes.len() {
            return Err("REQ LAYOUT: trailing bytes");
        }

        Ok(Self { links })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();

        word(&mut out, self.links.len() as u64);

        for link in &self.links {
            word(&mut out, link.len() as u64);

            for a in link {
                word(&mut out, a.name.len() as u64);
                out.extend_from_slice(a.name.as_bytes());

                word(&mut out, a.message as u64);
                word(&mut out, a.matrix.size_i);
                word(&mut out, a.matrix.size_c);

                word(&mut out, a.matrix.blocks.len() as u64);

                for b in &a.matrix.blocks {
                    for v in [
                        b.first_i,
                        b.first_c,
                        b.first_row,
                        b.first_place,
                        u64::from(b.bits_i),
                        u64::from(b.bits_c),
                        u64::from(b.row_bits),
                        u64::from(b.place_bits),
                        u64::from(b.i_is_low),
                    ] {
                        word(&mut out, v);
                    }
                }
            }
        }

        out
    }

    pub fn find(&self, link: usize, name: &str) -> Option<&ReqArray> {
        self.links.get(link)?.iter().find(|a| a.name == name)
    }

    /// Check all arrays against the request shape,
    /// physical table boundaries and SEND pads.
    pub fn validate(&self, request: &ReqShape, codes: &Codes) -> Result<(), &'static str> {
        crate::req::validate(request)?;

        if self.links.len() != request.links.len() {
            return Err("REQ LAYOUT: link count mismatch");
        }

        for (l, arrays) in self.links.iter().enumerate() {
            let messages = &request.links[l].messages;

            let mut names = BTreeSet::new();

            for a in arrays {
                if a.name.is_empty() || !names.insert(a.name.as_str()) {
                    return Err("REQ LAYOUT: invalid array name");
                }

                if a.message >= messages.len() {
                    return Err("REQ LAYOUT: unknown message");
                }
            }

            for (m, message) in messages.iter().enumerate() {
                let matrices: Vec<_> = arrays
                    .iter()
                    .filter(|a| a.message == m)
                    .map(|a| a.matrix.clone())
                    .collect();

                if matrices.is_empty() {
                    continue;
                }

                let s = &message.shape;

                if s.main_rows == 0 {
                    return Err("REQ LAYOUT: array in mask-only oracle");
                }

                let id = s.code.ok_or("REQ LAYOUT: missing main code")?;

                let code = codes
                    .base
                    .get(id as usize)
                    .ok_or("REQ LAYOUT: unknown main code")?;

                if !code.ell.is_power_of_two() {
                    return Err("REQ LAYOUT: invalid message length");
                }

                if s.mask_rows > 0 {
                    let mask = s.mask_code.ok_or("REQ LAYOUT: missing mask code")?;

                    if codes.mask.get(mask as usize).is_none() {
                        return Err("REQ LAYOUT: unknown mask code");
                    }
                }

                let pads: Vec<_> = send::pad(codes, s)?
                    .into_iter()
                    .filter(|p| p.part == Part::Main)
                    .map(|p| p.index)
                    .collect();

                validate_layout(&matrices, s.main_rows, code.log_ell(), &pads)?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code::Code;
    use crate::req::{ReqLink, ReqMessage};
    use crate::shapes::OracleShape;

    fn fixture() -> ReqLayout {
        ReqLayout {
            links: vec![vec![ReqArray {
                name: "abc".into(),
                message: 0,
                matrix: LaidMatrix {
                    size_i: 2,
                    size_c: 4,
                    blocks: vec![LaidBlock {
                        first_i: 0,
                        first_c: 0,
                        first_row: 0,
                        first_place: 0,
                        bits_i: 1,
                        bits_c: 2,
                        row_bits: 1,
                        place_bits: 2,
                        i_is_low: true,
                    }],
                },
            }]],
        }
    }

    fn configuration() -> (ReqShape, Codes) {
        let codes = Codes {
            base: vec![Code {
                log_n: 6,
                ell: 8,
                r: 2,
            }],
            mask: vec![Code {
                log_n: 4,
                ell: 4,
                r: 1,
            }],
        };

        let request = ReqShape {
            code: 0,
            mask_code: 0,
            answers: 1,
            links: vec![ReqLink {
                name: "link".into(),
                plain: 0,
                messages: vec![ReqMessage {
                    shape: OracleShape {
                        code: Some(0),
                        main_rows: 2,
                        main_deg: 3,
                        mask_rows: 0,
                        mask_code: None,
                        answers: 1,
                    },
                    leaf_class: 0,
                    moment: 0,
                    life: 0,
                }],
            }],
        };

        (request, codes)
    }

    #[test]
    fn canonical_unaligned_string_round_trip() {
        let b = fixture().to_bytes();

        let l = ReqLayout::parse(&b).unwrap();

        assert_eq!(l.to_bytes(), b);
        assert!(l.find(0, "abc").is_some());
        assert!(l.find(0, "missing").is_none());
    }

    #[test]
    fn every_truncation_rejected() {
        let b = fixture().to_bytes();

        for i in 0..b.len() {
            assert!(ReqLayout::parse(&b[..i]).is_err());
        }
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut b = fixture().to_bytes();
        b.push(0);

        assert!(ReqLayout::parse(&b).is_err());
    }

    #[test]
    fn duplicate_names_rejected() {
        let mut l = fixture();

        let a = l.links[0][0].clone();

        l.links[0].push(a);

        assert!(ReqLayout::parse(&l.to_bytes()).is_err());
    }

    #[test]
    fn invalid_boolean_rejected() {
        let mut b = fixture().to_bytes();

        let at = b.len() - 8;

        b[at..].copy_from_slice(&2_u64.to_le_bytes());

        assert!(ReqLayout::parse(&b).is_err());
    }

    #[test]
    fn actual_shape_validation() {
        let (r, c) = configuration();

        assert!(fixture().validate(&r, &c).is_ok());
    }

    #[test]
    fn unknown_message_rejected() {
        let (r, c) = configuration();

        let mut l = fixture();
        l.links[0][0].message = 1;

        assert!(l.validate(&r, &c).is_err());
    }

    #[test]
    fn sample_pad_overlap_rejected() {
        let (r, c) = configuration();

        let mut l = fixture();

        l.links[0][0].matrix.blocks[0].first_place = 4;

        assert_eq!(l.validate(&r, &c), Err("LAID: block covers SEND pad"));
    }
}
