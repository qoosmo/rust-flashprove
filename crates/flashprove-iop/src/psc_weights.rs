//! General PSC weights from upstream blocks/iop/hp.h.
//! Pinned upstream: 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c.

use crate::psc::Weight;
use flashprove_field::{Ext3 as E, Fp};

/// Inversion in F[u]/(u^3-2), using one base-field inverse.
pub fn inverse(a: E) -> Option<E> {
    let [x, y, z] = a.0;
    let two = Fp::TWO;

    let aa = x * x - two * y * z;
    let bb = two * z * z - x * y;
    let cc = y * y - x * z;

    let norm = x * aa + two * (y * cc + z * bb);
    let inv = norm.inverse()?;

    Some(E([aa * inv, bb * inv, cc * inv]))
}

/// phi(g) = sum_i coefficients[i] * g(points[i]).
pub fn combination(points: &[E], coefficients: &[E], d: usize) -> Result<Weight, &'static str> {
    if d < 2 || points.is_empty() || points.len() != coefficients.len() {
        return Err("PSC weight: invalid shape");
    }

    let mut moment = vec![E::ZERO; d];

    for (&x, &c) in points.iter().zip(coefficients) {
        let mut power = c;

        for m in &mut moment {
            *m += power;
            power *= x;
        }
    }

    let inv = inverse(moment[0]).ok_or("PSC weight: zero total weight")?;

    Weight::new(moment, vec![inv], 0, inv)
}

/// phi(g) = sum_{x in D} g(x).
pub fn domain(points: &[E], d: usize) -> Result<Weight, &'static str> {
    combination(points, &vec![E::ONE; points.len()], d)
}

/// Lagrange basis evaluated at z.
/// Duplicate interpolation nodes are rejected.
pub fn lagrange_coefficients(points: &[E], z: E) -> Result<Vec<E>, &'static str> {
    if points.is_empty() {
        return Err("PSC weight: empty domain");
    }

    let mut out = vec![E::ONE; points.len()];

    for (i, &xi) in points.iter().enumerate() {
        for (j, &xj) in points.iter().enumerate() {
            if i != j {
                let inv = inverse(xi - xj).ok_or("PSC weight: duplicate node")?;

                out[i] *= (z - xj) * inv;
            }
        }
    }

    Ok(out)
}

pub fn lagrange(points: &[E], z: E, d: usize) -> Result<Weight, &'static str> {
    let c = lagrange_coefficients(points, z)?;
    combination(points, &c, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::psc::poly_at;

    fn e(x: u64) -> E {
        E::from_base(Fp::from_canonical(x).unwrap())
    }

    #[test]
    fn inverse_extension_elements() {
        assert_eq!(inverse(E::ZERO), None);

        for i in 1_u64..1024 {
            let a = E([
                Fp::from_canonical(i).unwrap(),
                Fp::from_canonical(i * i + 1).unwrap(),
                Fp::from_canonical(3 * i + 7).unwrap(),
            ]);

            assert_eq!(a * inverse(a).unwrap(), E::ONE);
        }
    }

    #[test]
    fn inverse_basis() {
        let u = E::theta(1);
        let u2 = E::theta(2);

        assert_eq!(u * inverse(u).unwrap(), E::ONE);
        assert_eq!(u2 * inverse(u2).unwrap(), E::ONE);
    }

    #[test]
    fn domain_completion() {
        let points = [e(0), e(1), e(2)];

        // q(X) = 3 + 4X + 5X^2.
        // Sum = 3 + 12 + 31 = 46.
        let w = domain(&points, 3).unwrap();
        let q = w.complete(&[e(4), e(5)], e(46)).unwrap();

        assert_eq!(q, [e(3), e(4), e(5)]);

        let sum = points.iter().fold(E::ZERO, |s, &x| s + poly_at(&q, x));

        assert_eq!(sum, e(46));
    }

    #[test]
    fn lagrange_interpolates_polynomial() {
        let points = [e(0), e(1), e(2), e(3)];
        let q = [e(7), e(4), e(3), e(2)];
        let z = e(13) + E::theta(1);

        let c = lagrange_coefficients(&points, z).unwrap();

        let value = points
            .iter()
            .zip(&c)
            .fold(E::ZERO, |s, (&x, &w)| s + w * poly_at(&q, x));

        assert_eq!(value, poly_at(&q, z));

        let w = lagrange(&points, z, 4).unwrap();

        assert_eq!(w.complete(&q[1..], value).unwrap(), q);
    }

    #[test]
    fn lagrange_at_nodes() {
        let points = [e(1), e(3), e(7), e(12)];

        for (i, &z) in points.iter().enumerate() {
            let c = lagrange_coefficients(&points, z).unwrap();

            for (j, &v) in c.iter().enumerate() {
                assert_eq!(v, if i == j { E::ONE } else { E::ZERO });
            }
        }
    }

    #[test]
    fn malformed_weights_rejected() {
        assert!(domain(&[], 3).is_err());
        assert!(domain(&[e(1)], 1).is_err());

        assert!(lagrange(&[e(1), e(1)], e(3), 3).is_err());

        assert!(combination(&[e(1), e(2)], &[E::ONE, E::ZERO - E::ONE], 3).is_err());

        assert!(combination(&[e(1), e(2)], &[E::ONE], 3).is_err());
    }
}
