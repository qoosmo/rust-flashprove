//! Request equations on committed arrays.
//! Upstream: blocks/iop/req_rows.h, ReqRows::row().
//! Revision: 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c.
//!
//! Oracle bindings are supplied by the request frame.
//! They must ultimately be derived from authenticated
//! SEND and CS execution, not from external trace files.

use std::collections::BTreeMap;

use flashprove_field::Ext3 as E;

use crate::laid_tensor::{laid_form, IndexWeights};
use crate::relation::{GroupId, OracleId, Part, Row, RowKind, Statement};
use crate::req::ReqShape;
use crate::req_layout::ReqLayout;

#[derive(Debug, Clone)]
pub struct ReqTerm {
    pub born: usize,
    pub array: String,
    pub scale: E,
    pub on_rows: IndexWeights,
    pub on_columns: IndexWeights,
}

#[derive(Debug, Clone)]
pub struct ReqEquation {
    pub terms: Vec<ReqTerm>,
    pub on_masks: Vec<E>,
    pub target: E,
}

/// Maps a logical origin to its oracle in the
/// current segment, including carried copies.
#[derive(Debug, Default)]
pub struct OracleBindings {
    ids: BTreeMap<(usize, usize), OracleId>,
}

impl OracleBindings {
    pub fn bind(
        &mut self,
        born: usize,
        message: usize,
        oracle: OracleId,
    ) -> Result<(), &'static str> {
        let key = (born, message);

        if self.ids.contains_key(&key) {
            return Err("REQ ROW: duplicate binding");
        }

        if self.ids.values().any(|&o| o == oracle) {
            return Err("REQ ROW: aliased oracle");
        }

        self.ids.insert(key, oracle);

        Ok(())
    }

    pub fn resolve(
        &self,
        request: &ReqShape,
        current: usize,
        born: usize,
        message: usize,
    ) -> Result<OracleId, &'static str> {
        if current >= request.links.len() || born > current {
            return Err("REQ ROW: invalid segment");
        }

        let m = request
            .links
            .get(born)
            .and_then(|l| l.messages.get(message))
            .ok_or("REQ ROW: unknown message")?;

        if current - born > m.life {
            return Err("REQ ROW: expired oracle");
        }

        self.ids
            .get(&(born, message))
            .copied()
            .ok_or("REQ ROW: missing oracle binding")
    }
}

/// A constructed row and the mask allocation
/// that must be consumed before it is admitted.
#[derive(Debug)]
pub struct PreparedEquation {
    pub row: Row,
    pub mask_oracle: Option<OracleId>,
    pub mask_count: usize,
}

/// Construct coefficients without modifying the
/// statement or consuming mask allocations.
///
/// Preconditions:
/// - request and layout have been validated;
/// - bindings correspond to the current frame;
/// - equation originates from the sub-verifier.
pub fn prepare(
    request: &ReqShape,
    layout: &ReqLayout,
    statement: &Statement,
    bindings: &OracleBindings,
    current: usize,
    group: GroupId,
    equation: &ReqEquation,
) -> Result<PreparedEquation, &'static str> {
    let link = request
        .links
        .get(current)
        .ok_or("REQ ROW: unknown segment")?;

    let g = statement.checked_group(group)?;

    if g.in_run {
        return Err("REQ ROW: group already started");
    }

    let mut row = Row::new(format!("equation of {}", link.name), RowKind::Plain);

    for term in &equation.terms {
        let a = layout
            .find(term.born, &term.array)
            .ok_or("REQ ROW: unknown array")?;

        let o = bindings.resolve(request, current, term.born, a.message)?;

        let oracle = statement.checked_oracle(o)?;

        if !oracle.sampled || !g.members.contains(&o) {
            return Err("REQ ROW: inaccessible oracle");
        }

        let expected = &request.links[term.born].messages[a.message].shape;

        if oracle.shape != *expected {
            return Err("REQ ROW: oracle shape mismatch");
        }

        let code_id = oracle.shape.code.ok_or("REQ ROW: missing base code")?;

        let code = statement
            .codes()
            .base
            .get(code_id as usize)
            .ok_or("REQ ROW: invalid base code")?;

        let form = laid_form(
            &a.matrix.blocks,
            oracle.shape.main_rows,
            code.log_ell(),
            &term.on_rows,
            &term.on_columns,
            term.scale,
        )?;

        row.add_form(o, form);
    }

    let mut mask_oracle = None;

    if !equation.on_masks.is_empty() {
        let (m, message) = link
            .messages
            .iter()
            .enumerate()
            .find(|(_, m)| m.shape.mask_rows > 0)
            .ok_or("REQ ROW: missing mask message")?;

        if message.shape.mask_rows != 1 {
            return Err("REQ ROW: expected one mask row");
        }

        let o = bindings.resolve(request, current, current, m)?;

        let oracle = statement.checked_oracle(o)?;

        if !oracle.sampled || !g.members.contains(&o) || oracle.shape != message.shape {
            return Err("REQ ROW: inaccessible mask oracle");
        }

        let code_id = oracle.shape.mask_code.ok_or("REQ ROW: missing mask code")?;

        let code = statement
            .codes()
            .mask
            .get(code_id as usize)
            .ok_or("REQ ROW: invalid mask code")?;

        let answers = u64::from(oracle.shape.answers);

        if answers > code.ell {
            return Err("REQ ROW: invalid mask capacity");
        }

        if equation.on_masks.len() as u64 > code.ell - answers {
            return Err("REQ ROW: insufficient masks");
        }

        for (i, &coefficient) in equation.on_masks.iter().enumerate() {
            row.add_unit(o, Part::Mask, i as u64, coefficient);
        }

        mask_oracle = Some(o);
    }

    row.target = equation.target;

    Ok(PreparedEquation {
        row,
        mask_oracle,
        mask_count: equation.on_masks.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::req::{ReqLink, ReqMessage};
    use crate::shapes::OracleShape;

    fn fixture() -> ReqShape {
        let msg = |life| ReqMessage {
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
            life,
        };

        ReqShape {
            code: 0,
            mask_code: 0,
            answers: 1,
            links: vec![
                ReqLink {
                    name: "first".into(),
                    plain: 0,
                    messages: vec![msg(0), msg(1)],
                },
                ReqLink {
                    name: "second".into(),
                    plain: 0,
                    messages: vec![msg(0)],
                },
                ReqLink {
                    name: "third".into(),
                    plain: 0,
                    messages: vec![msg(0)],
                },
            ],
        }
    }

    #[test]
    fn resolves_current_and_carried_oracles() {
        let r = fixture();
        let mut b = OracleBindings::default();

        b.bind(0, 1, 7).unwrap();
        b.bind(1, 0, 9).unwrap();

        assert_eq!(b.resolve(&r, 1, 0, 1), Ok(7));

        assert_eq!(b.resolve(&r, 1, 1, 0), Ok(9));
    }

    #[test]
    fn expired_oracle_rejected() {
        let r = fixture();
        let mut b = OracleBindings::default();

        b.bind(0, 1, 7).unwrap();

        assert_eq!(b.resolve(&r, 2, 0, 1), Err("REQ ROW: expired oracle"));
    }

    #[test]
    fn future_oracle_rejected() {
        let r = fixture();
        let mut b = OracleBindings::default();

        b.bind(1, 0, 7).unwrap();

        assert!(b.resolve(&r, 0, 1, 0).is_err());
    }

    #[test]
    fn unknown_oracle_rejected() {
        let r = fixture();

        let b = OracleBindings::default();

        assert!(b.resolve(&r, 0, 0, 0).is_err());

        assert!(b.resolve(&r, 0, 0, 99).is_err());
    }

    #[test]
    fn duplicate_and_alias_rejected() {
        let mut b = OracleBindings::default();

        b.bind(0, 1, 7).unwrap();

        assert!(b.bind(0, 1, 9).is_err());
        assert!(b.bind(1, 0, 7).is_err());

        let r = fixture();

        assert_eq!(b.resolve(&r, 1, 0, 1), Ok(7));
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use crate::code::{Code, Codes};
    use crate::laid::{LaidBlock, LaidMatrix};
    use crate::psc_session::PscSession;
    use crate::req::{ReqLink, ReqMessage};
    use crate::req_layout::ReqArray;
    use crate::send::{self, SampleSeed};
    use crate::shapes::OracleShape;
    use flashprove_field::Fp;

    fn e(x: u64) -> E {
        E::from_base(Fp::from_canonical(x).unwrap())
    }

    struct Fixture {
        session: PscSession,
        request: ReqShape,
        layout: ReqLayout,
        bindings: OracleBindings,
        group: GroupId,
        oracle: OracleId,
    }

    fn fixture() -> Fixture {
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

        let shape = OracleShape {
            code: Some(0),
            main_rows: 2,
            main_deg: 3,
            mask_rows: 1,
            mask_code: Some(0),
            answers: 1,
        };

        let request = ReqShape {
            code: 0,
            mask_code: 0,
            answers: 1,
            links: vec![ReqLink {
                name: "test".into(),
                plain: 0,
                messages: vec![ReqMessage {
                    shape,
                    leaf_class: 0,
                    moment: 0,
                    life: 0,
                }],
            }],
        };

        let layout = ReqLayout {
            links: vec![vec![ReqArray {
                name: "A".into(),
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
        };

        layout.validate(&request, &codes).unwrap();

        let mut session = PscSession::new(Statement::new(codes));

        let group = session.new_group("REQ test", 0, 0).unwrap();

        let oracle = session.sent(shape).unwrap();

        let (bits, count) = send::seed_shape(session.statement().codes(), &[shape]);

        assert_eq!(count, 1);

        session
            .admit_send(
                &[oracle],
                &[SampleSeed {
                    z: vec![e(2); bits as usize],
                    beta: e(3),
                }],
                &[e(19)],
            )
            .unwrap();

        assert_eq!(session.admit_send_masks(oracle).unwrap(), 3);

        session.join(group, oracle, false).unwrap();

        let mut bindings = OracleBindings::default();

        bindings.bind(0, 0, oracle).unwrap();

        Fixture {
            session,
            request,
            layout,
            bindings,
            group,
            oracle,
        }
    }

    fn equation() -> ReqEquation {
        ReqEquation {
            terms: vec![ReqTerm {
                born: 0,
                array: "A".into(),
                scale: e(7),
                on_rows: IndexWeights::powers(e(3), 1).unwrap(),
                on_columns: IndexWeights::powers(e(5), 2).unwrap(),
            }],
            on_masks: vec![e(11), e(13)],
            target: e(17),
        }
    }

    fn admit(f: &mut Fixture, eq: &ReqEquation) -> Result<(), &'static str> {
        f.session
            .admit_equation(&f.request, &f.layout, &f.bindings, 0, f.group, eq)
    }

    #[test]
    fn req_admission_exact_coefficients() {
        let mut f = fixture();
        let eq = equation();

        admit(&mut f, &eq).unwrap();

        assert_eq!(f.session.left(f.oracle).unwrap(), 1);

        let g = f.session.statement().group(f.group);

        assert_eq!(g.rows.len(), 1);

        let row = &g.rows[0];

        assert_eq!(row.target, e(17));

        let b = &f.layout.links[0][0].matrix.blocks[0];

        let mut expected = [E::ZERO; 16];

        for i in 0..2 {
            for c in 0..4 {
                let j = b.index(i, c, 2, 3).unwrap();

                expected[j as usize] = e(7)
                    * eq.terms[0].on_rows.at(i).unwrap()
                    * eq.terms[0].on_columns.at(c).unwrap();
            }
        }

        for (j, &want) in expected.iter().enumerate() {
            assert_eq!(row.coefficient(f.oracle, Part::Main, j as u64), want);
        }

        assert_eq!(row.coefficient(f.oracle, Part::Mask, 0), e(11));

        assert_eq!(row.coefficient(f.oracle, Part::Mask, 1), e(13));

        assert_eq!(row.coefficient(f.oracle, Part::Mask, 2), E::ZERO);
    }

    #[test]
    fn req_admission_rejects_repeated_prefix() {
        let mut f = fixture();
        let eq = equation();

        admit(&mut f, &eq).unwrap();

        assert!(admit(&mut f, &eq).is_err());

        assert_eq!(f.session.left(f.oracle).unwrap(), 1);

        assert_eq!(f.session.statement().group(f.group).rows.len(), 1);
    }

    #[test]
    fn req_admission_rejects_prior_allocation() {
        let mut f = fixture();

        f.session.take_masks(f.oracle, 1).unwrap();

        assert!(admit(&mut f, &equation()).is_err());

        assert_eq!(f.session.left(f.oracle).unwrap(), 2);

        assert!(f.session.statement().group(f.group).rows.is_empty());
    }

    #[test]
    fn req_admission_rejects_bad_array_atomically() {
        let mut f = fixture();
        let mut eq = equation();

        eq.terms[0].array = "missing".into();

        assert!(admit(&mut f, &eq).is_err());

        assert_eq!(f.session.left(f.oracle).unwrap(), 3);

        assert!(f.session.statement().group(f.group).rows.is_empty());
    }

    #[test]
    fn req_admission_rejects_excess_masks() {
        let mut f = fixture();
        let mut eq = equation();

        eq.on_masks = vec![E::ONE; 4];

        assert!(admit(&mut f, &eq).is_err());

        assert_eq!(f.session.left(f.oracle).unwrap(), 3);

        assert!(f.session.statement().group(f.group).rows.is_empty());
    }

    #[test]
    fn req_admission_rejects_closed_group() {
        let mut f = fixture();

        f.session.begin_run(f.group).unwrap();

        assert!(admit(&mut f, &equation()).is_err());

        assert_eq!(f.session.left(f.oracle).unwrap(), 0);
    }

    #[test]
    fn req_admission_without_masks() {
        let mut f = fixture();
        let mut eq = equation();

        eq.on_masks.clear();

        admit(&mut f, &eq).unwrap();

        assert_eq!(f.session.left(f.oracle).unwrap(), 3);

        assert_eq!(f.session.statement().group(f.group).rows.len(), 1);
    }
}
