//! Request segment group planning.
//! Upstream: blocks/iop/req.h, req_groups().
//! Revision: 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c.
//!
//! This module derives group geometry and carried lifetimes.
//! It does not execute the request or verify its commitments.

use crate::shapes::OracleShape;

#[derive(Debug, Clone, Copy)]
pub struct ReqMessage {
    pub shape: OracleShape,
    pub leaf_class: u32,
    pub moment: u32,
    pub life: usize,
}

#[derive(Debug, Clone)]
pub struct ReqLink {
    pub name: String,
    pub messages: Vec<ReqMessage>,
    pub plain: u32,
}

#[derive(Debug, Clone)]
pub struct ReqShape {
    pub code: u32,
    pub mask_code: u32,
    pub answers: u32,
    pub links: Vec<ReqLink>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    pub link: usize,
    pub message: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct KeptTarget {
    pub origin: Origin,
    pub shape: OracleShape,
    pub leaf_class: u32,
    pub kept_again: bool,
}

#[derive(Debug, Clone)]
pub struct ReqGroup {
    pub k: u32,
    pub h: u32,
    pub carrying: Option<OracleShape>,
    pub kept: Vec<KeptTarget>,
    pub main_rows_used: u64,
    pub mask_rows_used: u64,
}

#[derive(Debug, Clone, Copy)]
struct Alive {
    origin: Origin,
    message: ReqMessage,
    left: usize,
}

const MOST_ROWS: u64 = 1 << 20;

fn block(rows: u64) -> Result<u64, &'static str> {
    if rows == 0 {
        return Ok(0);
    }
    rows.checked_next_power_of_two()
        .ok_or("REQ: row block overflow")
}

fn accumulate(total: &mut u64, rows: u64) -> Result<(), &'static str> {
    *total = total
        .checked_add(block(rows)?)
        .ok_or("REQ: group size overflow")?;

    Ok(())
}

pub fn validate(request: &ReqShape) -> Result<(), &'static str> {
    if request.links.is_empty() || request.answers == 0 {
        return Err("REQ: empty request or sample");
    }

    for (l, link) in request.links.iter().enumerate() {
        if link.messages.is_empty() || link.messages[0].moment != 0 {
            return Err("REQ: missing first moment");
        }

        let mut moment = 0_u32;

        for m in &link.messages {
            if m.moment != moment {
                if moment.checked_add(1) != Some(m.moment) {
                    return Err("REQ: inconsistent moments");
                }
                moment = m.moment;
            }

            let s = &m.shape;

            if s.main_rows == 0 && s.mask_rows == 0 {
                return Err("REQ: empty oracle");
            }

            if s.main_rows > MOST_ROWS || s.mask_rows > MOST_ROWS {
                return Err("REQ: excessive oracle rows");
            }

            if s.main_rows > 0 && s.main_deg != 1 && s.main_deg != 3 {
                return Err("REQ: invalid main degree");
            }

            if s.answers != request.answers {
                return Err("REQ: inconsistent sample count");
            }

            if s.main_rows > 0 && s.code != Some(request.code) {
                return Err("REQ: inconsistent base code");
            }

            if s.mask_rows > 0 && s.mask_code != Some(request.mask_code) {
                return Err("REQ: inconsistent mask code");
            }

            if m.life >= request.links.len() - l {
                return Err("REQ: lifetime beyond last link");
            }

            if m.life > 0 && (s.main_rows == 0 || s.mask_rows != 0 || m.moment != 0) {
                return Err("REQ: invalid kept message");
            }
        }

        if l == 0
            && !link
                .messages
                .iter()
                .any(|m| m.shape.main_rows > 0 && m.life == 0)
        {
            return Err("REQ: no foldable main rows");
        }
    }

    Ok(())
}

pub fn groups(request: &ReqShape) -> Result<Vec<ReqGroup>, &'static str> {
    validate(request)?;

    let mut groups = Vec::new();
    let mut alive: Vec<Alive> = Vec::new();

    for l in 0..=request.links.len() {
        let carrying = (l > 0).then_some(OracleShape {
            code: Some(request.code),
            main_rows: 2,
            main_deg: 3,
            mask_rows: 0,
            mask_code: None,
            answers: request.answers,
        });

        let mut main = if carrying.is_some() { 2_u64 } else { 0_u64 };

        let mut mask = 0_u64;
        let mut kept = Vec::new();
        let mut still = Vec::new();

        for a in alive {
            let again = a.left > 1;

            kept.push(KeptTarget {
                origin: a.origin,
                shape: a.message.shape,
                leaf_class: a.message.leaf_class,
                kept_again: again,
            });

            if again {
                still.push(Alive {
                    left: a.left - 1,
                    ..a
                });
            } else {
                accumulate(&mut main, a.message.shape.main_rows)?;
            }
        }

        alive = still;

        if let Some(link) = request.links.get(l) {
            for (i, &m) in link.messages.iter().enumerate() {
                if m.life > 0 {
                    alive.push(Alive {
                        origin: Origin {
                            link: l,
                            message: i,
                        },
                        message: m,
                        left: m.life,
                    });
                } else {
                    accumulate(&mut main, m.shape.main_rows)?;
                }

                accumulate(&mut mask, m.shape.mask_rows)?;
            }
        }

        let h = crate::code::ceil_log2(mask);
        let k = crate::code::ceil_log2(main).max(h).max(1);

        groups.push(ReqGroup {
            k,
            h,
            carrying,
            kept,
            main_rows_used: main,
            mask_rows_used: mask,
        });
    }

    if !alive.is_empty() {
        return Err("REQ: live message after final group");
    }

    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(main_rows: u64, mask_rows: u64, life: usize, moment: u32) -> ReqMessage {
        ReqMessage {
            shape: OracleShape {
                code: (main_rows > 0).then_some(0),
                main_rows,
                main_deg: 3,
                mask_rows,
                mask_code: (mask_rows > 0).then_some(0),
                answers: 1,
            },
            leaf_class: 0,
            moment,
            life,
        }
    }

    fn link(messages: Vec<ReqMessage>) -> ReqLink {
        ReqLink {
            name: "test".into(),
            plain: 0,
            messages,
        }
    }

    fn fixture() -> ReqShape {
        ReqShape {
            code: 0,
            mask_code: 0,
            answers: 1,
            links: vec![
                link(vec![msg(3, 2, 0, 0), msg(5, 0, 2, 0)]),
                link(vec![msg(7, 3, 0, 0)]),
                link(vec![msg(2, 1, 0, 0)]),
            ],
        }
    }

    #[test]
    fn req_group_geometry() {
        let g = groups(&fixture()).unwrap();

        assert_eq!(g.len(), 4);

        let geometry: Vec<_> = g
            .iter()
            .map(|x| (x.k, x.h, x.main_rows_used, x.mask_rows_used))
            .collect();

        assert_eq!(
            geometry,
            [(2, 1, 4, 2), (4, 2, 10, 4), (4, 0, 12, 1), (1, 0, 2, 0),]
        );
    }

    #[test]
    fn req_kept_lifetime() {
        let g = groups(&fixture()).unwrap();

        assert!(g[0].kept.is_empty());
        assert_eq!(g[1].kept.len(), 1);
        assert!(g[1].kept[0].kept_again);

        assert_eq!(
            g[1].kept[0].origin,
            Origin {
                link: 0,
                message: 1
            }
        );

        assert_eq!(g[2].kept.len(), 1);
        assert!(!g[2].kept[0].kept_again);

        assert!(g[3].kept.is_empty());
    }

    #[test]
    fn req_carrying_shape() {
        let g = groups(&fixture()).unwrap();

        assert!(g[0].carrying.is_none());

        for group in &g[1..] {
            let s = group.carrying.unwrap();

            assert_eq!(s.main_rows, 2);
            assert_eq!(s.main_deg, 3);
            assert_eq!(s.mask_rows, 0);
            assert_eq!(s.answers, 1);
        }
    }

    #[test]
    fn req_rejects_bad_lifetime() {
        let mut r = fixture();
        r.links[0].messages[1].life = 3;

        assert!(groups(&r).is_err());
    }

    #[test]
    fn req_rejects_kept_masks() {
        let mut r = fixture();

        r.links[0].messages[1].shape.mask_rows = 1;
        r.links[0].messages[1].shape.mask_code = Some(0);

        assert!(groups(&r).is_err());
    }

    #[test]
    fn req_rejects_missing_moment() {
        let mut r = fixture();

        r.links[1].messages.push(msg(1, 1, 0, 2));

        assert!(groups(&r).is_err());
    }

    #[test]
    fn req_rejects_inconsistent_sampling() {
        let mut r = fixture();

        r.links[0].messages[0].shape.answers = 2;

        assert!(groups(&r).is_err());
    }

    #[test]
    fn req_rejects_first_without_foldable_rows() {
        let mut r = fixture();

        r.links[0].messages[0] = msg(3, 0, 1, 0);

        assert!(groups(&r).is_err());
    }
}
