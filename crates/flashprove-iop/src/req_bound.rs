//! Canonical request configuration.
//! Upstream: blocks/iop/req.h, public_bytes(ReqShape).
//! Revision: 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c.
//!
//! Parsing a bound item does not independently establish
//! that it was correctly derived from policy and layout.

use crate::code::{Codes, MOST_LOG_N};
use crate::req::{self, ReqGroup, ReqLink, ReqMessage, ReqShape};
use crate::shapes::{IoppStage, OracleShape};
use crate::{put, ParseError, Words};

#[derive(Debug, Clone, Copy)]
pub struct Rider {
    pub shape: OracleShape,
    pub leaf_class: u32,
}

#[derive(Debug, Clone)]
pub struct BoundRequest {
    pub request: ReqShape,
    pub riders: Vec<Rider>,
    pub last: Vec<IoppStage>,
    pub masks_ride: bool,
}

impl BoundRequest {
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        let mut w = Words::new(bytes);

        let code = w.u32("request code")?;
        let mask_code = w.u32("request mask code")?;

        let count = w.len(1024, "request links")?;

        let mut links = Vec::with_capacity(count);

        for l in 0..count {
            let plain = w.u32("plain scalars")?;
            let n = w.len(1 << 16, "request messages")?;

            let mut messages = Vec::with_capacity(n);

            for _ in 0..n {
                let main_rows = w.word()?;
                let main_deg = w.word()?;
                let mask_rows = w.word()?;

                let leaf_class = w.u32("leaf class")?;
                let moment = w.u32("commit moment")?;
                let life = w.usize("message life")?;

                if main_rows == 0 && main_deg != 1 {
                    return Err(ParseError::Fault("REQ: noncanonical absent main degree"));
                }

                messages.push(ReqMessage {
                    shape: OracleShape {
                        code: (main_rows > 0).then_some(code),
                        main_rows,
                        main_deg,
                        mask_rows,
                        mask_code: (mask_rows > 0).then_some(mask_code),
                        answers: 0,
                    },
                    leaf_class,
                    moment,
                    life,
                });
            }

            links.push(ReqLink {
                name: format!("link-{l}"),
                messages,
                plain,
            });
        }

        let n = w.len(1024, "request riders")?;

        let mut riders = Vec::with_capacity(n);

        for _ in 0..n {
            riders.push(Rider {
                shape: OracleShape::read(&mut w)?,
                leaf_class: w.u32("rider class")?,
            });
        }

        let answers = w.u32("sample answers")?;

        for link in &mut links {
            for m in &mut link.messages {
                m.shape.answers = answers;
            }
        }

        let request = ReqShape {
            code,
            mask_code,
            answers,
            links,
        };

        let groups = req::groups(&request).map_err(ParseError::Fault)?;

        let last_group = groups
            .last()
            .ok_or(ParseError::Fault("REQ: no final group"))?;

        let n = w.len(64, "final stages")?;

        if n == 0 {
            return Err(ParseError::Fault("REQ: no final proximity reduction"));
        }

        let mut last = vec![IoppStage {
            code,
            mask_code,
            k: last_group.k,
            h: last_group.h,
        }];

        for _ in 0..n {
            let s = IoppStage {
                code: w.u32("stage code")?,
                mask_code: w.u32("stage mask code")?,
                k: w.u32("stage k")?,
                h: w.u32("stage h")?,
            };

            if s.k > MOST_LOG_N || s.h > s.k {
                return Err(ParseError::Fault("REQ: invalid final stage dimensions"));
            }

            last.push(s);
        }

        let masks_ride = w.bool("masks_ride")?;

        w.end()?;

        let out = Self {
            request,
            riders,
            last,
            masks_ride,
        };

        out.validate()?;

        Ok(out)
    }

    pub fn validate(&self) -> Result<(), ParseError> {
        let groups = req::groups(&self.request).map_err(ParseError::Fault)?;

        let most_class = self
            .request
            .links
            .iter()
            .flat_map(|l| &l.messages)
            .map(|m| m.leaf_class)
            .max()
            .unwrap_or(0);

        for r in &self.riders {
            if r.shape.main_rows != 0
                || r.shape.mask_rows == 0
                || r.shape.mask_rows > (1 << 20)
                || r.shape.answers != self.request.answers
                || r.leaf_class <= most_class
            {
                return Err(ParseError::Fault("REQ: invalid initial rider"));
            }
        }

        if groups.iter().any(|g| g.k > MOST_LOG_N) {
            return Err(ParseError::Fault("REQ: too many group variables"));
        }

        if self.last.len() < 2 {
            return Err(ParseError::Fault("REQ: too few final stages"));
        }

        let final_group = groups.last().unwrap();
        let first = &self.last[0];

        if first.code != self.request.code
            || first.mask_code != self.request.mask_code
            || first.k != final_group.k
            || first.h != final_group.h
        {
            return Err(ParseError::Fault("REQ: inconsistent final group"));
        }

        for (i, s) in self.last.iter().enumerate() {
            if s.k > MOST_LOG_N || s.h > s.k {
                return Err(ParseError::Fault("REQ: invalid stage geometry"));
            }

            if i + 1 == self.last.len() {
                if s.k != 0 {
                    return Err(ParseError::Fault("REQ: last stage not folded"));
                }
            } else if s.k == 0 {
                return Err(ParseError::Fault("REQ: premature final stage"));
            }
        }

        Ok(())
    }

    pub fn validate_codes(&self, codes: &Codes) -> Result<(), ParseError> {
        self.validate()?;

        let fault = ParseError::Fault("REQ: missing code");

        let c = codes
            .base
            .get(self.request.code as usize)
            .ok_or_else(|| fault.clone())?;

        let m = codes
            .mask
            .get(self.request.mask_code as usize)
            .ok_or(fault)?;

        let a = u64::from(self.request.answers);

        if a >= c.ell || a >= m.ell {
            return Err(ParseError::Fault("REQ: insufficient sample room"));
        }

        for rider in &self.riders {
            let id = rider
                .shape
                .mask_code
                .ok_or(ParseError::Fault("REQ: rider without mask code"))?;

            let code = codes
                .mask
                .get(id as usize)
                .ok_or(ParseError::Fault("REQ: missing rider code"))?;

            if a >= code.ell {
                return Err(ParseError::Fault("REQ: insufficient rider room"));
            }
        }

        for s in &self.last {
            let c = codes
                .base
                .get(s.code as usize)
                .ok_or(ParseError::Fault("REQ: missing stage code"))?;

            let m = codes
                .mask
                .get(s.mask_code as usize)
                .ok_or(ParseError::Fault("REQ: missing stage mask code"))?;

            if m.log_n > c.log_n || !c.ell.is_power_of_two() || !m.ell.is_power_of_two() {
                return Err(ParseError::Fault("REQ: incompatible stage codes"));
            }
        }

        Ok(())
    }

    pub fn groups(&self) -> Result<Vec<ReqGroup>, ParseError> {
        req::groups(&self.request).map_err(ParseError::Fault)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();

        put(&mut out, u64::from(self.request.code));
        put(&mut out, u64::from(self.request.mask_code));
        put(&mut out, self.request.links.len() as u64);

        for l in &self.request.links {
            put(&mut out, u64::from(l.plain));
            put(&mut out, l.messages.len() as u64);

            for m in &l.messages {
                for x in [
                    m.shape.main_rows,
                    if m.shape.main_rows == 0 {
                        1
                    } else {
                        m.shape.main_deg
                    },
                    m.shape.mask_rows,
                    u64::from(m.leaf_class),
                    u64::from(m.moment),
                    m.life as u64,
                ] {
                    put(&mut out, x);
                }
            }
        }

        put(&mut out, self.riders.len() as u64);

        for r in &self.riders {
            r.shape.write(&mut out);
            put(&mut out, u64::from(r.leaf_class));
        }

        put(&mut out, u64::from(self.request.answers));
        put(&mut out, self.last.len().saturating_sub(1) as u64);

        for s in self.last.iter().skip(1) {
            for x in [s.code, s.mask_code, s.k, s.h] {
                put(&mut out, u64::from(x));
            }
        }

        put(&mut out, u64::from(self.masks_ride));

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        // code, mask code, links
        // plain, messages
        // main rows, degree, mask rows,
        // class, moment, life
        // riders, answers, additional stages
        // stage code, mask code, k, h
        // masks_ride
        let words = [0, 0, 1, 0, 1, 4, 3, 2, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0];

        let mut out = Vec::new();

        for x in words {
            put(&mut out, x);
        }

        out
    }

    #[test]
    fn canonical_request_round_trip() {
        let b = fixture();
        let r = BoundRequest::parse(&b).unwrap();

        assert_eq!(r.to_bytes(), b);

        let g = r.groups().unwrap();

        assert_eq!(g.len(), 2);
        assert_eq!((g[0].k, g[0].h), (2, 1));
        assert_eq!((g[1].k, g[1].h), (1, 0));

        assert_eq!(r.last.len(), 2);
        assert_eq!(r.last[0].k, 1);
        assert_eq!(r.last[1].k, 0);
    }

    #[test]
    fn truncated_request_rejected() {
        let b = fixture();

        for i in 0..b.len() {
            assert!(BoundRequest::parse(&b[..i]).is_err());
        }
    }

    #[test]
    fn trailing_request_rejected() {
        let mut b = fixture();
        put(&mut b, 0);

        assert!(BoundRequest::parse(&b).is_err());
    }

    #[test]
    fn invalid_choice_rejected() {
        let mut b = fixture();

        *b.last_mut().unwrap() = 1;

        assert!(BoundRequest::parse(&b).is_err());
    }

    #[test]
    fn missing_samples_rejected() {
        let mut b = fixture();

        b[12 * 8..13 * 8].fill(0);

        assert!(BoundRequest::parse(&b).is_err());
    }
}
