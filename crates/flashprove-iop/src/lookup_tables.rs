//! Public table arithmetic for the reference model.
//! Upstream: cp_verify.cpp, gateTableEntry(),
//! sigmoidClampTableEntry(), tauFC/tauFS/tauFL.
//!
//! Floating-point table generation follows C++.
//! Policy digest authentication remains external.

use flashprove_field::{Ext3 as E, Fp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableKind {
    R16,
    R8,
    Fc,
    Fs,
    Fl,
}

fn base(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

impl TableKind {
    pub fn bits(self) -> usize {
        match self {
            Self::R8 => 8,
            _ => 16,
        }
    }

    pub fn entry(self, t: u64) -> Result<u64, &'static str> {
        if t >= (1_u64 << self.bits()) {
            return Err("TABLE: index outside domain");
        }

        let value = match self {
            Self::R16 | Self::R8 => t,

            Self::Fc => {
                let c = (t as i64 - 32768).clamp(-2047, 2047);

                t + (((c + 2048) as u64) << 28)
            }

            Self::Fl => {
                let c = (t as i64 - 32768).clamp(-16384, 16383);

                let z = c as f64 / 256.0;

                let v = (64.0 * (z / (1.0 + (-z).exp()))).round() as i64;

                let v = v.clamp(-4095, 4095);

                t + (((v + 4096) as u64) << 28)
            }

            Self::Fs => {
                if t < 32768 {
                    let z = (t as i64 + 16384 - 32768) as f64 / 256.0;

                    let v = 16_u64 * (4096.0 / (1.0 + (-z).exp())).round() as u64;

                    t + (v << 17)
                } else {
                    let c = (t as i64 - 49152).clamp(-127, 127) + 128;

                    t + ((c as u64) << 28) + (1_u64 << 40)
                }
            }
        };

        Ok(value)
    }

    pub fn padding_key(self) -> Result<u64, &'static str> {
        self.entry(match self {
            Self::R16 | Self::R8 => 0,
            _ => 32768,
        })
    }

    pub fn evaluate(self, point: &[E]) -> Result<E, &'static str> {
        if point.len() != self.bits() {
            return Err("TABLE: point shape");
        }

        if matches!(self, Self::R16 | Self::R8) {
            return Ok(point.iter().fold(E::ZERO, |a, &z| a + a + z));
        }

        let values = (0..(1_u64 << self.bits()))
            .map(|t| self.entry(t).map(base))
            .collect::<Result<Vec<_>, _>>()?;

        fold_mle(values, point)
    }

    pub fn evaluate_direct(self, point: &[E]) -> Result<E, &'static str> {
        if point.len() != self.bits() {
            return Err("TABLE: point shape");
        }

        let weights = eq_table(point)?;

        let mut out = E::ZERO;

        for (t, &w) in weights.iter().enumerate() {
            out += w * base(self.entry(t as u64)?);
        }

        Ok(out)
    }
}

/// Values are indexed by the usual binary index.
/// Point coordinates are high-bit first.
pub fn fold_mle(mut values: Vec<E>, point: &[E]) -> Result<E, &'static str> {
    if point.len() > 20 || values.len() != (1_usize << point.len()) {
        return Err("TABLE: invalid folding geometry");
    }

    for &z in point.iter().rev() {
        let half = values.len() / 2;

        for i in 0..half {
            let l = values[2 * i];
            let r = values[2 * i + 1];

            values[i] = l + z * (r - l);
        }

        values.truncate(half);
    }

    Ok(values[0])
}

pub fn eq_table(point: &[E]) -> Result<Vec<E>, &'static str> {
    if point.len() > 20 {
        return Err("TABLE: excessive dimension");
    }

    let mut w = vec![E::ONE];

    for &z in point {
        let mut next = Vec::with_capacity(2 * w.len());

        for &v in &w {
            next.push(v * (E::ONE - z));
            next.push(v * z);
        }

        w = next;
    }

    Ok(w)
}

pub const REFERENCE_CALLS: [TableKind; 8] = [
    TableKind::R16,
    TableKind::R16,
    TableKind::R16,
    TableKind::R8,
    TableKind::Fc,
    TableKind::Fs,
    TableKind::Fl,
    TableKind::R16,
];

#[derive(Debug)]
pub struct TableEvaluation {
    pub tables: Vec<E>,
    pub shifted_row: E,
    pub leaves_a: E,
}

pub fn evaluate_reference(
    point: &[E],
    theta: E,
    alpha: E,
) -> Result<TableEvaluation, &'static str> {
    if point.len() != 24 {
        return Err("TABLE: reference point shape");
    }

    let call_weights = eq_table(&point[16..19])?;

    let mut tables = Vec::with_capacity(8);
    let mut row = E::ZERO;

    for (c, &kind) in REFERENCE_CALLS.iter().enumerate() {
        let z = &point[16 - kind.bits()..16];

        let value = kind.evaluate(z)?;

        // Independent equality-weighted evaluation.
        if value != kind.evaluate_direct(z)? {
            return Err("TABLE: MLE evaluator mismatch");
        }

        tables.push(value);

        row += call_weights[c] * (value + base(c as u64) * theta);
    }

    Ok(TableEvaluation {
        tables,
        shifted_row: row,
        leaves_a: alpha - E::ONE - row,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_padding_keys() {
        assert_eq!(TableKind::R16.padding_key().unwrap(), 0);

        assert_eq!(TableKind::R8.padding_key().unwrap(), 0);

        assert_eq!(TableKind::Fc.padding_key().unwrap(), 549755846656);

        assert_eq!(TableKind::Fs.padding_key().unwrap(), 1099780096000);

        assert_eq!(TableKind::Fl.padding_key().unwrap(), 1099511660544);
    }

    #[test]
    fn packed_clamp_endpoints() {
        assert_eq!(TableKind::Fc.entry(0).unwrap(), 1_u64 << 28);

        assert_eq!(
            TableKind::Fc.entry(65535).unwrap(),
            65535 + (4095_u64 << 28)
        );
    }

    #[test]
    fn folding_matches_direct_small_cube() {
        let point = [base(2), base(3), base(5)];

        let values: Vec<_> = (0..8).map(|i| base(i * i + 7)).collect();

        let weights = eq_table(&point).unwrap();

        let expected = values
            .iter()
            .zip(weights)
            .fold(E::ZERO, |a, (&v, w)| a + v * w);

        assert_eq!(fold_mle(values, &point).unwrap(), expected);
    }

    #[test]
    fn folding_at_boolean_points() {
        let values: Vec<_> = (0..8).map(base).collect();

        for i in 0..8 {
            let point: Vec<_> = (0..3).rev().map(|b| base((i >> b) & 1)).collect();

            assert_eq!(fold_mle(values.clone(), &point).unwrap(), base(i));
        }
    }

    #[test]
    fn identity_table_mle() {
        let p: Vec<_> = (2..10).map(base).collect();

        assert_eq!(
            TableKind::R8.evaluate(&p).unwrap(),
            TableKind::R8.evaluate_direct(&p).unwrap()
        );
    }

    #[test]
    fn nonlinear_mle_matches_direct() {
        let p: Vec<_> = (2..18).map(base).collect();

        for t in [TableKind::Fc, TableKind::Fs, TableKind::Fl] {
            assert_eq!(t.evaluate(&p).unwrap(), t.evaluate_direct(&p).unwrap());
        }
    }

    #[test]
    fn malformed_geometry_rejected() {
        assert!(TableKind::R8.entry(256).is_err());

        assert!(TableKind::Fc.entry(65536).is_err());

        assert!(TableKind::Fs.evaluate(&[E::ONE; 15]).is_err());

        assert!(fold_mle(vec![E::ONE; 3], &[E::ONE; 2]).is_err());
    }

    #[test]
    fn equality_partition_of_unity() {
        let p: Vec<_> = (2..10).map(base).collect();

        let s = eq_table(&p)
            .unwrap()
            .into_iter()
            .fold(E::ZERO, |a, b| a + b);

        assert_eq!(s, E::ONE);
    }
}
