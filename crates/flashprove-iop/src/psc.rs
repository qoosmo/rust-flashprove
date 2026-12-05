//! PSC arithmetic kernel, upstream blocks/iop/{hp,psc}.h at 9e2bdd8.
//! Diagnostic reduction only: caller must authenticate challenges, allocate
//! fresh masks and discharge every resulting linear claim. Not a verdict.
use flashprove_field::Ext3 as E;

#[derive(Debug, Clone)]
pub struct Weight {
    moment: Vec<E>,
    psi: Vec<E>,
    fixed: usize,
    inverse: E,
}

pub fn poly_at(q: &[E], x: E) -> E {
    q.iter().rev().fold(E::ZERO, |a, &c| a * x + c)
}

impl Weight {
    pub fn new(
        moment: Vec<E>,
        psi: Vec<E>,
        fixed: usize,
        inverse: E,
    ) -> Result<Self, &'static str> {
        if moment.len() < 2
            || fixed >= moment.len()
            || psi.len() > moment.len()
            || moment[fixed] * inverse != E::ONE
            || moment
                .iter()
                .zip(&psi)
                .fold(E::ZERO, |a, (&m, &c)| a + m * c)
                != E::ONE
        {
            return Err("PSC: invalid weight");
        }
        Ok(Self {
            moment,
            psi,
            fixed,
            inverse,
        })
    }
    pub fn plain(d: usize) -> Result<Self, &'static str> {
        if d < 2 {
            return Err("PSC: degree");
        }
        let mut moment = vec![E::ONE; d];
        moment[0] += E::ONE;
        Self::new(moment, vec![E::ZERO, E::ONE], 1, E::ONE)
    }
    pub fn equality(z: E, d: usize) -> Result<Self, &'static str> {
        if d < 2 {
            return Err("PSC: degree");
        }
        let mut moment = vec![z; d];
        moment[0] = E::ONE;
        Self::new(moment, vec![E::ONE], 0, E::ONE)
    }
    pub fn complete(&self, sent: &[E], running: E) -> Result<Vec<E>, &'static str> {
        if sent.len() != self.moment.len() - 1 {
            return Err("PSC: wrong round length");
        }
        let mut q = sent.to_vec();
        q.insert(self.fixed, E::ZERO);
        let rest = self
            .moment
            .iter()
            .zip(&q)
            .fold(E::ZERO, |a, (&m, &c)| a + m * c);
        q[self.fixed] = (running - rest) * self.inverse;
        Ok(q)
    }
}

/// Hiding polynomial coefficients, variable-major, no constant except last.
pub fn hp_form(vars: &[Weight], gamma: &[E]) -> Result<Vec<E>, &'static str> {
    if vars.is_empty() || vars.len() != gamma.len() {
        return Err("PSC: challenge shape");
    }
    let mut groups = Vec::with_capacity(vars.len());
    let mut tail = E::ONE;
    for (i, w) in vars.iter().enumerate().rev() {
        let last = i + 1 == vars.len();
        let mut power = if last { tail } else { tail * gamma[i] };
        let mut group = Vec::new();
        for _ in usize::from(!last)..w.moment.len() {
            group.push(power);
            power *= gamma[i];
        }
        groups.push(group);
        tail *= poly_at(&w.psi, gamma[i]);
    }
    Ok(groups.into_iter().rev().flatten().collect())
}

/// Interface for a verifier channel. Implementations must absorb messages
/// before returning the corresponding challenge, and reject malformed input.
pub trait Channel {
    fn hiding_sum(&mut self) -> Result<E, &'static str>;
    fn epsilon(&mut self) -> Result<E, &'static str>;
    fn coefficients(&mut self, count: usize) -> Result<Vec<E>, &'static str>;
    fn challenge(&mut self, is_y: bool) -> Result<E, &'static str>;
    fn end_values(&mut self, count: usize) -> Result<Vec<E>, &'static str>;
}

/// Coefficients of unresolved linear claims, in original mask/map order.
#[derive(Debug, PartialEq, Eq)]
pub struct Reduction {
    pub point: Vec<E>,
    pub fresh_hp: Vec<E>,
    pub old_mask_factor: E,
    pub kept_coefficients: Vec<E>,
    pub row_target: E,
    pub ends: Vec<E>,
    pub end_mask_factor: Option<E>,
}

/// Port of psc_verify and arithmetic of psc_rows. The callback evaluates the
/// public summand coefficients A_0,...,A_kept at the masked end values.
/// It must be fixed by the caller before epsilon. Mask identities and row
/// placement are deliberately left to a later integration stage.
pub fn reduce(
    ch: &mut impl Channel,
    x_vars: &[Weight],
    target: E,
    shown: usize,
    degree_y: usize,
    kept: usize,
    summand: impl FnOnce(&[E], &[E]) -> Result<Vec<E>, &'static str>,
) -> Result<Reduction, &'static str> {
    if (shown == 0) != (degree_y == 0) || (shown == 0 && x_vars.is_empty()) {
        return Err("PSC: invalid shape");
    }
    let mut vars = x_vars.to_vec();
    if shown != 0 {
        vars.push(Weight::equality(
            E::ZERO,
            degree_y.checked_add(1).ok_or("PSC: degree overflow")?,
        )?);
    }
    let mu = ch.hiding_sum()?;
    let eps = ch.epsilon()?;
    let mut running = mu + eps * target;
    let mut gamma = Vec::with_capacity(vars.len());
    for (i, w) in vars.iter().enumerate() {
        let q = w.complete(&ch.coefficients(w.moment.len() - 1)?, running)?;
        let is_y = i == x_vars.len();
        let g = ch.challenge(is_y)?;
        if is_y && g == E::ZERO {
            return Err("PSC: zero Y challenge");
        }
        running = poly_at(&q, g);

        if std::env::var_os("RUSTFLASH_G0_DUMP").is_some() {
            println!(
                "PSC_ROUND_RUST eps={:?} index={} weight={:?} challenge={:?} running={:?}",
                eps, i, w.moment, g, running
            );
        }

        gamma.push(g);
    }
    let ends = if shown == 0 {
        Vec::new()
    } else {
        ch.end_values(shown)?
    };
    if ends.len() != shown {
        return Err("PSC: wrong end count");
    }
    let point = gamma[..x_vars.len()].to_vec();
    let a = summand(&point, &ends)?;
    if a.len().checked_sub(1) != Some(kept) {
        return Err("PSC: wrong summand arity");
    }
    let old_mask_factor = vars
        .iter()
        .zip(&gamma)
        .fold(eps, |s, (w, &g)| s * poly_at(&w.psi, g));

    if std::env::var_os("RUSTFLASH_G0_DUMP").is_some() {
        println!(
            "PSC_OPERANDS vars={} shown={} target={:?} eps={:?} running={:?} summand={:?} old_factor={:?}",
            x_vars.len(),
            shown,
            target,
            eps,
            running,
            a[0],
            old_mask_factor
        );
    }

    Ok(Reduction {
        point,
        fresh_hp: hp_form(&vars, &gamma)?,
        old_mask_factor,
        kept_coefficients: a[1..].iter().map(|&v| eps * v).collect(),
        row_target: running - eps * a[0],
        ends,
        end_mask_factor: if shown == 0 {
            None
        } else {
            gamma.last().copied()
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;
    fn e(x: u64) -> E {
        E::from_base(Fp::from_canonical(x).unwrap())
    }
    #[test]
    fn plain_and_weighted_completion() {
        assert_eq!(
            Weight::plain(3)
                .unwrap()
                .complete(&[e(3), e(5)], e(18))
                .unwrap(),
            [e(3), e(7), e(5)]
        );
        assert_eq!(
            Weight::equality(e(2), 3)
                .unwrap()
                .complete(&[e(3), e(5)], e(20))
                .unwrap(),
            [e(4), e(3), e(5)]
        );
    }
    #[test]
    fn hiding_form_order() {
        let vars = [
            Weight::plain(3).unwrap(),
            Weight::plain(2).unwrap(),
            Weight::equality(E::ZERO, 3).unwrap(),
        ];
        assert_eq!(
            hp_form(&vars, &[e(2), e(3), e(5)]).unwrap(),
            [e(6), e(12), e(3), e(1), e(5), e(25)]
        );
    }
    #[test]
    fn malformed_weight_and_round() {
        assert!(Weight::plain(1).is_err());
        assert!(Weight::new(vec![E::ONE, E::ZERO], vec![E::ONE], 1, E::ONE).is_err());
        assert!(Weight::plain(3)
            .unwrap()
            .complete(&[E::ONE], E::ONE)
            .is_err());
    }
    struct Toy {
        step: usize,
        beta: E,
    }
    impl Channel for Toy {
        fn hiding_sum(&mut self) -> Result<E, &'static str> {
            assert_eq!(self.step, 0);
            self.step += 1;
            Ok(e(7))
        }
        fn epsilon(&mut self) -> Result<E, &'static str> {
            assert_eq!(self.step, 1);
            self.step += 1;
            Ok(e(2))
        }
        fn coefficients(&mut self, n: usize) -> Result<Vec<E>, &'static str> {
            assert!(self.step == 2 || self.step == 4);
            self.step += 1;
            assert_eq!(n, 1);
            Ok(vec![if self.step == 3 { e(3) } else { e(4) }])
        }
        fn challenge(&mut self, is_y: bool) -> Result<E, &'static str> {
            assert_eq!(self.step, if is_y { 5 } else { 3 });
            self.step += 1;
            Ok(if is_y { self.beta } else { e(5) })
        }
        fn end_values(&mut self, n: usize) -> Result<Vec<E>, &'static str> {
            assert_eq!(self.step, 6);
            self.step += 1;
            assert_eq!(n, 1);
            Ok(vec![e(9)])
        }
    }
    #[test]
    fn masked_reduction_and_order() {
        let mut ch = Toy {
            step: 0,
            beta: e(6),
        };
        // running=7+2*5=17; q_X=3+11X; q_X(5)=58;
        // q_Y=58+4Y; q_Y(6)=82; A0=9, A1=8.
        let r = reduce(
            &mut ch,
            &[Weight::plain(2).unwrap()],
            e(5),
            1,
            1,
            1,
            |g, v| {
                assert_eq!(g, [e(5)]);
                assert_eq!(v, [e(9)]);
                Ok(vec![v[0], e(8)])
            },
        )
        .unwrap();
        assert_eq!(ch.step, 7);
        assert_eq!(r.row_target, e(64));
        assert_eq!(r.fresh_hp, [e(5), E::ONE, e(6)]);
        assert_eq!(r.old_mask_factor, e(10));
        assert_eq!(r.kept_coefficients, [e(16)]);
        assert_eq!(r.end_mask_factor, Some(e(6)));
    }
    #[test]
    fn zero_y_is_rejected() {
        let mut ch = Toy {
            step: 0,
            beta: E::ZERO,
        };
        assert!(reduce(
            &mut ch,
            &[Weight::plain(2).unwrap()],
            e(5),
            1,
            1,
            0,
            |_, _| Ok(vec![E::ZERO])
        )
        .is_err());
    }
}
