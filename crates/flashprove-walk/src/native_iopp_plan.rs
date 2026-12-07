//! Structural IOPP round planning.
//!
//! The planner constructs canonical round records
//! from explicit stage geometry and query budgets.
//!
//! SECURITY LIMITATION:
//! Query counts, proof-of-work budgets and code
//! dimensions must still be independently sized
//! and authorized. This module does not establish
//! a soundness bound.

use flashprove_transcript::first_query::{
    Item, Parameters, Round,
};

use crate::native_parameters::encode_parameters;

const E_BYTES: u64 = 24;
const ROOT_BYTES: u64 = 32;

fn add(a: u64, b: u64) -> Result<u64, String> {
    a.checked_add(b)
        .ok_or_else(|| "planner addition overflow".into())
}

fn mul(a: u64, b: u64) -> Result<u64, String> {
    a.checked_mul(b)
        .ok_or_else(|| "planner multiplication overflow".into())
}

fn blank(name: &str) -> Round {
    Round {
        name: name.into(),
        count: 1,
        work: 0,
        message_bytes: 0,
        roots: 0,
        answers: 0,
        draw_e: 0,
        nonzero: 0,
        positions: 0,
        log_n: 0,
        trits: 0,
        rows: 0,
    }
}

#[derive(Debug, Clone)]
pub struct FoldStage {
    pub k: u32,
    pub h: u32,

    // Number of additional roots sent during
    // FOLD epsilon, when the mask does not ride.
    pub fresh_mask_roots: u64,

    // Maximum sample-cube dimension of the
    // oracle sent by the code switch.
    pub next_cube_bits: u32,

    pub switch_roots: u64,
    pub switch_answers: u64,

    // Number of folded symbols per position.
    pub switched_symbols: u64,

    // Rows retained in addition to those
    // produced by positions and SEND answers.
    pub carried_rows: u64,

    pub positions: u64,
    pub log_n: u32,
    pub work: u64,
}

#[derive(Debug, Clone)]
pub struct BaseStage {
    pub fresh_mask_roots: u64,

    pub main_ell: u64,
    pub mask_ell: u64,

    pub main_tail: u64,
    pub mask_tail: u64,

    pub positions: u64,
    pub log_n: u32,
    pub work: u64,
}

#[derive(Debug, Clone)]
pub struct IoppPlanSpec {
    pub initial_rows: u64,
    pub samples: u64,
    pub folds: Vec<FoldStage>,
    pub base: BaseStage,
}

#[derive(Debug, Default)]
pub struct Planner {
    rounds: Vec<Round>,
}

impl Planner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn rounds(&self) -> &[Round] {
        &self.rounds
    }

    pub fn bat(&mut self, rows: u64)
        -> Result<(), String>
    {
        if rows == 0 {
            return Err("BAT requires rows".into());
        }

        let mut r = blank("BAT");

        r.draw_e = 1;
        r.rows = rows;

        self.rounds.push(r);

        Ok(())
    }

    pub fn fold(
        &mut self,
        k: u32,
        h: u32,
        fresh_mask_roots: u64,
    ) -> Result<(), String> {

        if k == 0 || k > 32 || h > k {
            return Err("invalid FOLD geometry".into());
        }

        if fresh_mask_roots > 1 {
            return Err("invalid FOLD mask roots".into());
        }

        let mut epsilon = blank("FOLD epsilon");

        epsilon.roots = fresh_mask_roots;

        epsilon.message_bytes = add(
            E_BYTES,
            mul(ROOT_BYTES, fresh_mask_roots)?,
        )?;

        epsilon.draw_e = 1;

        self.rounds.push(epsilon);

        for _ in 0..k {

            let mut r = blank("FOLD round");

            r.message_bytes = 2 * E_BYTES;
            r.draw_e = 1;

            self.rounds.push(r);

        }

        Ok(())
    }

    pub fn send_seed(
        &mut self,
        roots: u64,
        cube_bits: u32,
        samples: u64,
    ) -> Result<(), String> {

        if roots == 0
            || cube_bits > 63
            || samples == 0
        {
            return Err("invalid SEND geometry".into());
        }

        let mut r = blank("SEND seed");

        r.roots = roots;

        r.message_bytes = mul(
            ROOT_BYTES,
            roots,
        )?;

        r.draw_e = mul(
            samples,
            u64::from(cube_bits) + 1,
        )?;

        r.nonzero = samples;

        self.rounds.push(r);

        Ok(())
    }

    pub fn send_answer(
        &mut self,
        answers: u64,
    ) -> Result<(), String> {

        if answers == 0 {
            return Err("missing SEND answers".into());
        }

        let mut r = blank("SEND answer");

        r.answers = answers;

        r.message_bytes = mul(
            E_BYTES,
            answers,
        )?;

        self.rounds.push(r);

        Ok(())
    }

    pub fn cs(
        &mut self,
        answers: u64,
        symbols: u64,
        carried_rows: u64,
        positions: u64,
        log_n: u32,
        work: u64,
    ) -> Result<(), String> {

        if answers == 0
            || symbols == 0
            || positions == 0
            || log_n == 0
            || log_n >= 64
            || work > 64
        {
            return Err("invalid CS geometry".into());
        }

        let mut r = blank("CS");

        r.answers = answers;

        r.message_bytes = mul(
            E_BYTES,
            answers,
        )?;

        r.draw_e = 1;
        r.positions = positions;
        r.log_n = u64::from(log_n);
        r.work = work;

        r.rows = add(
            add(
                mul(symbols, positions)?,
                answers,
            )?,
            carried_rows,
        )?;

        self.rounds.push(r);

        Ok(())
    }

    pub fn base(
        &mut self,
        b: &BaseStage,
    ) -> Result<(), String> {

        if b.main_ell == 0
            || b.mask_ell == 0
            || b.positions == 0
            || b.log_n == 0
            || b.log_n >= 64
            || b.work > 64
            || b.fresh_mask_roots > 1
        {
            return Err("invalid BASE geometry".into());
        }

        let domain = 1_u64 << b.log_n;

        if add(b.main_ell,b.main_tail)? > domain
            || add(b.mask_ell,b.mask_tail)? > domain
        {
            return Err(
                "BASE code exceeds domain".into()
            );
        }

        let mut lambda = blank("BASE lambda");

        lambda.draw_e = 1;

        lambda.roots = b.fresh_mask_roots;

        lambda.message_bytes = add(
            E_BYTES,
            mul(
                ROOT_BYTES,
                b.fresh_mask_roots,
            )?,
        )?;

        self.rounds.push(lambda);

        let elements = add(
            add(b.main_ell,b.mask_ell)?,
            add(b.main_tail,b.mask_tail)?,
        )?;

        let mut r = blank("BASE");

        r.message_bytes = mul(
            E_BYTES,
            elements,
        )?;

        r.positions = b.positions;
        r.log_n = u64::from(b.log_n);
        r.work = b.work;

        self.rounds.push(r);

        Ok(())
    }

    pub fn iopp(
        &mut self,
        spec: &IoppPlanSpec,
    ) -> Result<(), String> {

        if spec.folds.is_empty()
            || spec.samples == 0
        {
            return Err(
                "invalid IOPP specification".into()
            );
        }

        // Build transactionally: an invalid stage
        // cannot leave a partially appended test.

        let mut next = Planner::new();

        next.bat(spec.initial_rows)?;

        for f in &spec.folds {

            next.fold(
                f.k,
                f.h,
                f.fresh_mask_roots,
            )?;

            next.send_seed(
                f.switch_roots,
                f.next_cube_bits,
                spec.samples,
            )?;

            next.cs(
                f.switch_answers,
                f.switched_symbols,
                f.carried_rows,
                f.positions,
                f.log_n,
                f.work,
            )?;

        }

        next.base(&spec.base)?;

        self.rounds.extend(next.rounds);

        Ok(())
    }

    pub fn into_rounds(self) -> Vec<Round> {
        self.rounds
    }
}

/// Construct second-chain parameters from a
/// verifier-supplied structural specification.
///
/// Does not derive the security budgets.
pub fn second_parameters(
    configuration: [u8; 32],
    spec: &IoppPlanSpec,
) -> Result<Parameters, String> {

    let mut planner = Planner::new();

    planner.iopp(spec)?;

    Ok(Parameters {
        field: 2,
        hash: 1,
        salt_bytes: 40,
        nonce_bytes: 8,
        position_bytes: 0,
        samples: spec.samples,
        saved: 1,
        rounds: planner.into_rounds(),
        items: vec![
            Item {
                name: "configuration".into(),
                value: configuration.to_vec(),
            }
        ],
    })
}

pub fn second_parameter_bytes(
    configuration: [u8; 32],
    spec: &IoppPlanSpec,
) -> Result<Vec<u8>, String> {

    encode_parameters(
        &second_parameters(
            configuration,
            spec,
        )?
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small() -> IoppPlanSpec {

        IoppPlanSpec {
            initial_rows: 5,
            samples: 1,
            folds: vec![
                FoldStage {
                    k: 3,
                    h: 0,
                    fresh_mask_roots: 0,
                    next_cube_bits: 15,
                    switch_roots: 1,
                    switch_answers: 1,
                    switched_symbols: 3,
                    carried_rows: 1,
                    positions: 59,
                    log_n: 18,
                    work: 20,
                }
            ],
            base: BaseStage {
                fresh_mask_roots: 0,
                main_ell: 128,
                mask_ell: 4096,
                main_tail: 521,
                mask_tail: 521,
                positions: 73,
                log_n: 15,
                work: 20,
            },
        }

    }

    #[test]
    fn fold_generates_k_plus_one_rounds() {

        let mut p = Planner::new();

        p.fold(4,3,0).unwrap();

        assert_eq!(p.rounds().len(),5);

        assert_eq!(
            p.rounds()[0].message_bytes,
            24
        );

        assert!(p.rounds()[1..].iter()
            .all(|r|r.message_bytes==48));

    }

    #[test]
    fn separate_mask_root_changes_epsilon() {

        let mut p = Planner::new();

        p.fold(2,0,1).unwrap();

        assert_eq!(
            p.rounds()[0].message_bytes,
            56,
        );

        assert_eq!(
            p.rounds()[0].roots,
            1,
        );

    }

    #[test]
    fn seed_geometry_is_derived() {

        let mut p = Planner::new();

        p.send_seed(2,16,1).unwrap();

        assert_eq!(
            p.rounds()[0].message_bytes,
            64
        );

        assert_eq!(
            p.rounds()[0].draw_e,
            17
        );

    }

    #[test]
    fn cs_rows_follow_geometry() {

        let mut p = Planner::new();

        p.cs(1,3,1,59,18,20).unwrap();

        assert_eq!(
            p.rounds()[0].rows,
            179
        );

    }

    #[test]
    fn cs_rows_change_with_positions() {

        let mut p = Planner::new();

        p.cs(1,3,1,60,18,20).unwrap();

        assert_eq!(
            p.rounds()[0].rows,
            182
        );

    }

    #[test]
    fn base_payload_is_derived() {

        let mut p = Planner::new();

        p.base(&small().base).unwrap();

        assert_eq!(
            p.rounds()[1].message_bytes,
            126384,
        );

    }

    #[test]
    fn invalid_fold_rejected_transactionally() {

        let mut s = small();

        s.folds[0].h = 4;

        let mut p = Planner::new();

        assert!(p.iopp(&s).is_err());

        assert!(p.rounds().is_empty());

    }

    #[test]
    fn invalid_base_domain_rejected() {

        let mut s = small();

        s.base.log_n = 7;

        let mut p = Planner::new();

        assert!(p.iopp(&s).is_err());

        assert!(p.rounds().is_empty());

    }

    #[test]
    fn checked_cs_arithmetic() {

        let mut p = Planner::new();

        assert!(
            p.cs(
                1,
                u64::MAX,
                1,
                2,
                18,
                20,
            ).is_err()
        );

        assert!(p.rounds().is_empty());

    }

    #[test]
    fn iopp_generation_is_serializable() {

        let encoded =
            second_parameter_bytes(
                [7;32],
                &small(),
            ).unwrap();

        let parsed =
            flashprove_transcript::first_query
                ::parse_parameters(&encoded)
                .unwrap();

        assert_eq!(parsed.rounds.len(),9);

    }
}
