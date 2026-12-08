//! Native first-chain mathematical planning primitives.
//!
//! Scope: expanded H821 round records, Goldilocks
//! cubic extension, zero FIELD/SAMPLE work budgets.
//!
//! This module does not yet derive the complete REQ
//! plan, subproof inventory, or trusted configuration.

use flashprove_transcript::first_query::Round;

use flashprove_iop::{
    code::Codes,
    shapes::LinShape,
};

use crate::native_iopp_plan::Planner;

use crate::native_shared_plan::oracle_cube_bits;

const E_BYTES:u64=24;

const MAX_ROUNDS:usize=200_000;

fn blank(name:&str)->Round {

    Round {
        name:name.into(),
        count:1,
        work:0,
        message_bytes:0,
        roots:0,
        answers:0,
        draw_e:0,
        nonzero:0,
        positions:0,
        log_n:0,
        trits:0,
        rows:0,
    }

}

fn bytes(elements:u64)->Result<u64,String> {

    elements.checked_mul(E_BYTES)
        .ok_or_else(
            ||"scalar payload overflow".into()
        )

}

#[derive(Debug,Clone)]
pub struct PscSpec {

    // Strict upper bounds on polynomial degree:
    // degree 2 means three coefficients.
    pub degree:Vec<u64>,

    pub degree_y:u64,

    pub values:u64,

    pub with_y:bool,

}

impl PscSpec {

    pub fn product(variables:u32)->Self {

        Self {
            degree:vec![3;variables as usize],
            degree_y:2,
            values:2,
            with_y:true,
        }

    }

    pub fn affine(variables:u32)->Self {

        Self {
            degree:vec![3;variables as usize],
            degree_y:0,
            values:0,
            with_y:false,
        }

    }

}

#[derive(Debug,Clone)]
pub struct FirstPlanner {

    saved:u64,

    rounds:Vec<Round>,

}

impl FirstPlanner {

    pub fn new(saved:bool)->Self {

        Self {
            saved:u64::from(saved),
            rounds:Vec::new(),
        }

    }

    pub fn rounds(&self)->&[Round] {

        &self.rounds

    }

    pub fn into_rounds(self)->Vec<Round> {

        self.rounds

    }

    fn append(
        &mut self,
        rounds:Vec<Round>,
    )->Result<(),String> {

        let n=self.rounds.len()
            .checked_add(rounds.len())
            .ok_or("round count overflow")?;

        if n>MAX_ROUNDS {

            return Err(
                "first-chain round limit".into()
            );

        }

        self.rounds.extend(rounds);

        Ok(())

    }

    pub fn challenge(
        &mut self,
        name:&str,
        draws:u64,
    )->Result<(),String> {

        let mut r=blank(name);

        r.draw_e=draws;

        self.append(vec![r])

    }

    pub fn scalars(
        &mut self,
        name:&str,
        elements:u64,
    )->Result<(),String> {

        let mut r=blank(name);

        r.message_bytes=bytes(elements)?;

        self.append(vec![r])

    }

    pub fn psc(
        &mut self,
        spec:&PscSpec,
    )->Result<(),String> {

        if spec.degree.len()>64
            ||spec.degree.iter()
                .any(|d|*d==0||*d>128)
            ||spec.degree_y>128
            ||spec.values>1_000_000
        {

            return Err(
                "invalid PSC specification".into()
            );

        }

        let mut rounds=Vec::new();

        let mut epsilon=blank("PSC epsilon");

        epsilon.message_bytes=E_BYTES;

        epsilon.draw_e=1;

        rounds.push(epsilon);

        for &degree in &spec.degree {

            let count=degree
                .checked_sub(self.saved)
                .ok_or("invalid saved coefficient")?;

            let mut r=blank("PSC round");

            r.message_bytes=bytes(count)?;

            r.draw_e=1;

            rounds.push(r);

        }

        if spec.with_y {

            let count=spec.degree_y
                .checked_add(1)
                .and_then(
                    |v|v.checked_sub(self.saved)
                )
                .ok_or("PSC Y payload overflow")?;

            let mut r=blank("PSC Y");

            r.message_bytes=bytes(count)?;

            r.draw_e=1;

            r.nonzero=1;

            rounds.push(r);

            let mut values=blank("PSC values");

            values.message_bytes=
                bytes(spec.values)?;

            rounds.push(values);

        } else if spec.values!=0 {

            return Err(
                "affine PSC has final values".into()
            );

        }

        self.append(rounds)

    }

    pub fn line(&mut self)->Result<(),String> {

        self.challenge("LINE",1)

    }

    pub fn zero(
        &mut self,
        variables:u32,
    )->Result<(),String> {

        self.challenge(
            "ZERO",
            u64::from(variables),
        )

    }

    pub fn join(
        &mut self,
        variables:u32,
    )->Result<(),String> {

        self.challenge(
            "JOIN",
            u64::from(variables),
        )

    }

    pub fn lookup_shift(
        &mut self,
    )->Result<(),String> {

        self.challenge("LKP shift",1)

    }

    pub fn lookup_challenge(
        &mut self,
    )->Result<(),String> {

        self.challenge("LKP",1)

    }

    pub fn product_tree(
        &mut self,
        levels:u32,
        extra:u32,
    )->Result<(),String> {

        if levels>64
            ||extra>64
            ||levels.saturating_add(extra)>64
        {

            return Err(
                "invalid product tree geometry".into()
            );

        }

        let mut next=FirstPlanner::new(
            self.saved!=0
        );

        for l in 0..levels {

            next.psc(
                &PscSpec::product(l+extra)
            )?;

            next.line()?;

        }

        self.append(next.into_rounds())

    }

    pub fn batt(
        &mut self,
        rows:u64,
        column_bits:u32,
    )->Result<(),String> {

        if rows<2||column_bits>64 {

            return Err(
                "invalid BATT geometry".into()
            );

        }

        let mut next=FirstPlanner::new(
            self.saved!=0
        );

        let mut sigma=blank("BAT-sigma");

        sigma.draw_e=1;

        sigma.rows=rows;

        next.append(vec![sigma])?;

        next.psc(
            &PscSpec::affine(column_bits)
        )?;

        self.append(next.into_rounds())

    }

    pub fn send(
        &mut self,
        roots:u64,
        cube_bits:u32,
        samples:u64,
        messages:u64,
    )->Result<(),String> {

        if messages==0 {

            return Err(
                "missing SEND messages".into()
            );

        }

        let answers=samples
            .checked_mul(messages)
            .ok_or("SEND answer overflow")?;

        let mut p=Planner::new();

        p.send_seed(
            roots,
            cube_bits,
            samples,
        )?;

        p.send_answer(answers)?;

        self.append(p.into_rounds())

    }

    pub fn seal(&mut self)->Result<(),String> {

        self.append(vec![blank("SEAL")])

    }

    /// First-chain LIN SEND of W.
    ///
    /// One sampled W message (possibly with a pad mask row),
    /// one tree, and the unsampled fresh fold mask rides.
    pub fn lin_first(
        &mut self,
        codes:&Codes,
        shape:&LinShape,
        samples:u64,
    )->Result<(),String> {

        if shape.own_split_needed()
            ||!shape.masks_ahead
            ||!shape.masks_ride
            ||shape.w.main_rows==0
            ||u64::from(shape.w.answers)!=samples
        {

            return Err(
                "unsupported first LIN SEND topology".into()
            );

        }

        let cube=oracle_cube_bits(
            codes,
            &shape.w,
        )?;

        self.send(
            1,cube,samples,1,
        )

    }

}

/// Generate the terminal BATT–LIN–SEAL sequence.
///
/// pending_rows is supplied by the caller until
/// the independent REQ/subproof planner is ready.
pub fn terminal_rounds(
    codes:&Codes,
    shape:&LinShape,
    samples:u64,
    saved:bool,
    pending_rows:u64,
)->Result<Vec<Round>,String> {

    let mut p=FirstPlanner::new(saved);

    p.batt(
        pending_rows,
        shape.k_col(),
    )?;

    p.lin_first(
        codes,
        shape,
        samples,
    )?;

    p.seal()?;

    Ok(p.into_rounds())

}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn quadratic_psc_saved() {

        let mut p=FirstPlanner::new(true);

        p.psc(
            &PscSpec::product(3)
        ).unwrap();

        let r=p.rounds();

        assert_eq!(r.len(),6);

        assert_eq!(r[0].name,"PSC epsilon");

        assert_eq!(r[0].message_bytes,24);

        assert_eq!(r[1].message_bytes,48);

        assert_eq!(r[4].name,"PSC Y");

        assert_eq!(r[4].message_bytes,48);

        assert_eq!(r[4].nonzero,1);

        assert_eq!(r[5].message_bytes,48);

    }

    #[test]
    fn quadratic_psc_unsaved() {

        let mut p=FirstPlanner::new(false);

        p.psc(
            &PscSpec::product(2)
        ).unwrap();

        assert_eq!(
            p.rounds()[1].message_bytes,
            72,
        );

        assert_eq!(
            p.rounds()[3].message_bytes,
            72,
        );

    }

    #[test]
    fn affine_psc_no_y() {

        let mut p=FirstPlanner::new(true);

        p.psc(
            &PscSpec::affine(11)
        ).unwrap();

        assert_eq!(p.rounds().len(),12);

        assert!(
            p.rounds().iter()
                .all(|r|r.name!="PSC Y")
        );

    }

    #[test]
    fn zero_variable_psc() {

        let mut p=FirstPlanner::new(true);

        p.psc(
            &PscSpec::product(0)
        ).unwrap();

        assert_eq!(p.rounds().len(),3);

    }

    #[test]
    fn product_tree_round_count() {

        let mut p=FirstPlanner::new(true);

        p.product_tree(4,2).unwrap();

        // Per level: epsilon, l+2 PSC rounds,
        // Y, values, LINE.
        assert_eq!(
            p.rounds().len(),
            6+7+8+9,
        );

    }

    #[test]
    fn product_tree_line_count() {

        let mut p=FirstPlanner::new(true);

        p.product_tree(7,0).unwrap();

        assert_eq!(
            p.rounds().iter()
                .filter(|r|r.name=="LINE")
                .count(),
            7,
        );

    }

    #[test]
    fn batt_has_no_y() {

        let mut p=FirstPlanner::new(true);

        p.batt(3,11).unwrap();

        assert_eq!(p.rounds().len(),13);

        assert_eq!(p.rounds()[0].rows,3);

        assert!(
            p.rounds().iter()
                .all(|r|r.name!="PSC Y")
        );

    }

    #[test]
    fn terminal_send_geometry() {

        let mut p=FirstPlanner::new(true);

        p.send(1,14,1,1).unwrap();

        p.seal().unwrap();

        assert_eq!(p.rounds().len(),3);

        assert_eq!(
            p.rounds()[0].message_bytes,32
        );

        assert_eq!(
            p.rounds()[0].draw_e,15
        );

        assert_eq!(
            p.rounds()[1].message_bytes,24
        );

        assert_eq!(p.rounds()[2].name,"SEAL");

    }

    #[test]
    fn invalid_psc_rejected_transactionally() {

        let mut p=FirstPlanner::new(true);

        let mut x=PscSpec::product(3);

        x.degree[1]=0;

        assert!(p.psc(&x).is_err());

        assert!(p.rounds().is_empty());

    }

    #[test]
    fn invalid_affine_values_rejected() {

        let mut p=FirstPlanner::new(true);

        let mut x=PscSpec::affine(3);

        x.values=1;

        assert!(p.psc(&x).is_err());

        assert!(p.rounds().is_empty());

    }

    #[test]
    fn invalid_batt_rejected() {

        let mut p=FirstPlanner::new(true);

        assert!(p.batt(0,11).is_err());

        assert!(p.rounds().is_empty());

    }

    #[test]
    fn scalar_overflow_rejected() {

        let mut p=FirstPlanner::new(true);

        assert!(
            p.scalars("test",u64::MAX)
                .is_err()
        );

        assert!(p.rounds().is_empty());

    }

}
