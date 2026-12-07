//! Conservative nonnegative interval arithmetic.
//!
//! Numerical assumptions:
//! IEEE-754 binary64 round-to-nearest operations,
//! including correctly rounded square root.
//! Each elementary operation is expanded outward.
//!
//! Not an exact port of upstream's 192-bit Real.
//! Ambiguous comparisons must remain unresolved.

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Interval {
    lo: f64,
    hi: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Proven,
    Disproven,
    Undetermined,
}

fn down(x: f64) -> f64 {
    if x == 0.0 {
        0.0
    } else {
        x.next_down().max(0.0)
    }
}

fn up(x: f64) -> f64 {
    x.next_up()
}

impl Interval {
    pub fn new(lo: f64, hi: f64)
        -> Result<Self, String>
    {
        if !lo.is_finite()
            || !hi.is_finite()
            || lo < 0.0
            || lo > hi
        {
            return Err(
                "invalid nonnegative interval".into()
            );
        }

        Ok(Self { lo, hi })
    }

    pub fn exact(x: f64)
        -> Result<Self, String>
    {
        Self::new(x, x)
    }

    pub fn integer(x: u64)
        -> Result<Self, String>
    {
        let y = x as f64;

        // All integers through 2^53 are exact.
        if x <= (1_u64 << 53) {
            return Self::exact(y);
        }

        // For larger integers enclose the
        // rounded binary64 representation.
        Self::new(down(y), up(y))
    }

    pub fn pow2(exponent: i32)
        -> Result<Self, String>
    {
        // Restrict to the normal binary64 range.
        if !(-1022..=1023).contains(&exponent) {
            return Err(
                "power of two outside supported range".into()
            );
        }

        let bits =
            ((exponent + 1023) as u64) << 52;

        Self::exact(f64::from_bits(bits))
    }

    pub fn lower(self) -> f64 {
        self.lo
    }

    pub fn upper(self) -> f64 {
        self.hi
    }

    pub fn contains(self, x: f64) -> bool {
        self.lo <= x && x <= self.hi
    }

    pub fn add(self, rhs: Self)
        -> Result<Self, String>
    {
        Self::new(
            down(self.lo + rhs.lo),
            up(self.hi + rhs.hi),
        )
    }

    pub fn sub(self, rhs: Self)
        -> Result<Self, String>
    {
        if self.lo < rhs.hi {
            return Err(
                "subtraction not proven nonnegative".into()
            );
        }

        Self::new(
            down(self.lo - rhs.hi),
            up(self.hi - rhs.lo),
        )
    }

    pub fn mul(self, rhs: Self)
        -> Result<Self, String>
    {
        Self::new(
            down(self.lo * rhs.lo),
            up(self.hi * rhs.hi),
        )
    }

    pub fn div(self, rhs: Self)
        -> Result<Self, String>
    {
        if rhs.lo <= 0.0 {
            return Err(
                "division interval contains zero".into()
            );
        }

        Self::new(
            down(self.lo / rhs.hi),
            up(self.hi / rhs.lo),
        )
    }

    pub fn sqrt(self)
        -> Result<Self, String>
    {
        Self::new(
            down(self.lo.sqrt()),
            up(self.hi.sqrt()),
        )
    }

    pub fn pow(self, mut n: u64)
        -> Result<Self, String>
    {
        let mut result = Self::exact(1.0)?;
        let mut base = self;

        while n != 0 {
            if n & 1 == 1 {
                result = result.mul(base)?;
            }

            n >>= 1;

            if n != 0 {
                base = base.mul(base)?;
            }
        }

        Ok(result)
    }

    pub fn max(self, rhs: Self)
        -> Result<Self, String>
    {
        Self::new(
            self.lo.max(rhs.lo),
            self.hi.max(rhs.hi),
        )
    }

    pub fn floor_bounds(self)
        -> Result<(u64, u64), String>
    {
        // 2^64 is outside the u64 range.
        if self.hi >= 18446744073709551616.0 {
            return Err(
                "integer extraction overflow".into()
            );
        }

        Ok((
            self.lo.floor() as u64,
            self.hi.floor() as u64,
        ))
    }

    pub fn ceil_bounds(self)
        -> Result<(u64, u64), String>
    {
        if self.hi.ceil()
            >= 18446744073709551616.0
        {
            return Err(
                "integer extraction overflow".into()
            );
        }

        Ok((
            self.lo.ceil() as u64,
            self.hi.ceil() as u64,
        ))
    }

    /// Prove or disprove self <= rhs.
    ///
    /// Overlapping intervals do not establish
    /// a true inequality.
    pub fn le(self, rhs: Self) -> Decision {
        if self.hi <= rhs.lo {
            Decision::Proven
        } else if self.lo > rhs.hi {
            Decision::Disproven
        } else {
            Decision::Undetermined
        }
    }
}

/// Exact Goldilocks field cardinality is
/// enclosed before exponentiation.
pub fn challenge_cardinality()
    -> Result<Interval, String>
{
    Interval::integer(
        18446744069414584321_u64
    )?.pow(3)
}

/// Error target for a particular round.
pub fn error_goal(
    target: u32,
    work: u32,
    instances: u64,
) -> Result<Interval, String> {
    if work > target
        || target > 256
        || instances == 0
    {
        return Err(
            "invalid security target".into()
        );
    }

    Interval::pow2(
        work as i32 - target as i32
    )?.div(
        Interval::integer(instances)?
    )
}

/// Query inequality:
///
/// agree^t + extra <= goal.
///
/// No result is inferred from an
/// overlapping numerical interval.
pub fn query_decision(
    agree: Interval,
    positions: u64,
    extra: Interval,
    goal: Interval,
) -> Result<Decision, String> {
    if agree.upper() >= 1.0
        || positions == 0
    {
        return Err(
            "invalid query geometry".into()
        );
    }

    Ok(
        agree.pow(positions)?
            .add(extra)?
            .le(goal)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn x(v: f64) -> Interval {
        Interval::exact(v).unwrap()
    }

    #[test]
    fn addition_enclosure() {
        let r=x(0.1).add(x(0.2)).unwrap();

        assert!(r.contains(0.3));
        assert!(r.lower()<r.upper());
    }

    #[test]
    fn multiplication_enclosure() {
        let r=x(3.0).mul(x(7.0)).unwrap();

        assert!(r.contains(21.0));
    }

    #[test]
    fn division_enclosure() {
        let r=x(1.0).div(x(3.0)).unwrap();

        assert!(r.contains(1.0/3.0));
    }

    #[test]
    fn square_root_enclosure() {
        let r=x(2.0).sqrt().unwrap();

        assert!(r.lower()*r.lower()<=2.0);
        assert!(r.upper()*r.upper()>=2.0);
    }

    #[test]
    fn power_enclosure() {
        let r=x(0.5).pow(108).unwrap();

        assert!(
            r.contains(2_f64.powi(-108))
        );
    }

    #[test]
    fn zero_divisor_rejected() {
        assert!(x(1.0).div(x(0.0)).is_err());
    }

    #[test]
    fn negative_subtraction_rejected() {
        assert!(x(1.0).sub(x(2.0)).is_err());
    }

    #[test]
    fn overlapping_subtraction_rejected() {
        let a=Interval::new(1.0,3.0).unwrap();
        let b=Interval::new(2.0,4.0).unwrap();

        assert!(a.sub(b).is_err());
    }

    #[test]
    fn conservative_integer_conversion() {
        let r=Interval::integer(
            u64::MAX
        ).unwrap();

        assert!(r.lower()<18446744073709551616.0);
        assert!(r.upper()>=18446744073709551616.0);
    }

    #[test]
    fn exact_small_integer() {
        let r=Interval::integer(3831).unwrap();

        assert_eq!(r.lower(),3831.0);
        assert_eq!(r.upper(),3831.0);
    }

    #[test]
    fn floor_boundary() {
        let r=Interval::new(
            4.99,5.01
        ).unwrap();

        assert_eq!(
            r.floor_bounds().unwrap(),
            (4,5)
        );
    }

    #[test]
    fn ceil_boundary() {
        let r=Interval::new(
            4.99,5.01
        ).unwrap();

        assert_eq!(
            r.ceil_bounds().unwrap(),
            (5,6)
        );
    }

    #[test]
    fn proven_inequality() {
        assert_eq!(
            x(1.0).le(x(2.0)),
            Decision::Proven
        );
    }

    #[test]
    fn disproven_inequality() {
        assert_eq!(
            x(2.0).le(x(1.0)),
            Decision::Disproven
        );
    }

    #[test]
    fn ambiguous_inequality() {
        let a=Interval::new(1.0,2.0).unwrap();
        let b=Interval::new(1.5,3.0).unwrap();

        assert_eq!(
            a.le(b),
            Decision::Undetermined
        );
    }

    #[test]
    fn exact_security_power() {
        let r=Interval::pow2(-128).unwrap();

        assert_eq!(r.lower(),2_f64.powi(-128));
        assert_eq!(r.upper(),2_f64.powi(-128));
    }

    #[test]
    fn challenge_cardinality_enclosed() {
        let q=challenge_cardinality().unwrap();

        let p=18446744069414584321_u64 as f64;

        assert!(q.contains(p*p*p));
        assert!(q.lower()>0.0);
    }

    #[test]
    fn query_boundary_is_conservative() {
        let goal=error_goal(
            128,20,1
        ).unwrap();

        let a=x(0.5);
        let extra=x(0.0);

        assert_eq!(
            query_decision(
                a,107,extra,goal
            ).unwrap(),
            Decision::Disproven
        );

        assert_eq!(
            query_decision(
                a,109,extra,goal
            ).unwrap(),
            Decision::Proven
        );

        assert_ne!(
            query_decision(
                a,108,extra,goal
            ).unwrap(),
            Decision::Disproven
        );
    }

    #[test]
    fn overflow_rejected() {
        assert!(
            x(f64::MAX).mul(x(2.0)).is_err()
        );
    }

    #[test]
    fn invalid_interval_rejected() {
        assert!(
            Interval::new(2.0,1.0).is_err()
        );

        assert!(
            Interval::new(f64::NAN,1.0).is_err()
        );
    }
}
