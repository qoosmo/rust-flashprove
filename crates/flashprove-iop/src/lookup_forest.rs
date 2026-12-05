//! Request lookup forest geometry and public padding.
//! Upstream: verifier/src/vf_lookup_argument.h.
//!
//! The caller must reconstruct CallSpec from the public
//! model configuration before the lookup challenges.

use flashprove_field::{Ext3 as E, Fp};

#[derive(Debug, Clone, Copy)]
pub struct CallSpec {
    pub n: u32,
    pub k: u32,
    pub t0: u64,
    pub padding_key: Fp,
}

#[derive(Debug, Clone)]
pub struct Forest {
    pub dt: u32,
    pub kt: u32,
    pub rk: u32,
    pub ck: u32,
    pub nt: usize,
    pub iota: Vec<u32>,
    pub first: Vec<usize>,
    pub call_of: Vec<usize>,
    pub public: Vec<u64>,
    calls: Vec<CallSpec>,
}

pub fn pow(mut base: E, mut n: u64) -> E {
    let mut out = E::ONE;

    while n != 0 {
        if n & 1 != 0 {
            out *= base;
        }

        base *= base;
        n >>= 1;
    }

    out
}

fn scalar(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

impl Forest {
    pub fn new(calls: &[CallSpec], lid: u32) -> Result<Self, &'static str> {
        if calls.is_empty() || calls.len() > 16 {
            return Err("FOREST: invalid call count");
        }

        let mut dt = lid;
        let mut kt = 0;

        for c in calls {
            if !(10..=62).contains(&c.n) || !(5..=16).contains(&c.k) || c.t0 >= (1_u64 << c.k) {
                return Err("FOREST: invalid call geometry");
            }

            dt = dt.min(c.n);
            kt = kt.max(c.k);
        }

        if dt < 10 {
            return Err("FOREST: insufficient depth");
        }

        let iota: Vec<_> = calls.iter().map(|c| c.n - dt).collect();

        let mut nt = 0_u64;

        for &n in &iota {
            nt = nt
                .checked_add(1_u64 << n)
                .ok_or("FOREST: tree count overflow")?;
        }

        if nt > 256 {
            return Err("FOREST: excessive trees");
        }

        let rk = crate::code::ceil_log2(nt);
        let ck = crate::code::ceil_log2(calls.len() as u64);

        if dt + rk >= 32 {
            return Err("FOREST: too many keys");
        }

        const P: u128 = 18446744069414584321;

        if (1_u128 << (kt + ck + 32)) >= P {
            return Err("FOREST: multiplicity wrap");
        }

        let mut order: Vec<_> = (0..calls.len()).collect();

        // Stable ordering, largest calls first.
        order.sort_by_key(|&c| std::cmp::Reverse(iota[c]));

        let nt = nt as usize;
        let mut first = vec![0; calls.len()];
        let mut call_of = vec![usize::MAX; nt];

        let mut at = 0_usize;

        for c in order {
            let count = 1_usize << iota[c];

            if at % count != 0 {
                return Err("FOREST: unaligned placement");
            }

            first[c] = at;

            call_of[at..at + count].fill(c);

            at += count;
        }

        if at != nt {
            return Err("FOREST: placement mismatch");
        }

        Ok(Self {
            dt,
            kt,
            rk,
            ck,
            nt,
            iota,
            first,
            call_of,
            public: vec![0; nt],
            calls: calls.to_vec(),
        })
    }

    pub fn key_variables(&self) -> u32 {
        self.dt + self.rk
    }

    pub fn table_variables(&self) -> u32 {
        self.kt + self.ck
    }

    pub fn empty_keys(&self) -> u64 {
        ((1_u64 << self.rk) - self.nt as u64) << self.dt
    }

    /// Public padding run in the coordinates of one call.
    pub fn add_padding(
        &mut self,
        call: usize,
        mut first: u64,
        mut count: u64,
    ) -> Result<(), &'static str> {
        let c = self.calls.get(call).ok_or("FOREST: unknown call")?;

        let n = 1_u64 << c.n;
        let d = 1_u64 << self.dt;

        if first > n || count > n - first {
            return Err("FOREST: padding outside call");
        }

        let mut candidate = self.public.clone();

        while count != 0 {
            let b = first >> self.dt;

            let take = count.min((b + 1) * d - first);

            let y = self.first[call] + b as usize;

            let value = candidate[y]
                .checked_add(take)
                .ok_or("FOREST: padding overflow")?;

            if value > d {
                return Err("FOREST: too much padding");
            }

            candidate[y] = value;

            first += take;
            count -= take;
        }

        self.public = candidate;

        Ok(())
    }

    pub fn validate_padding(&self) -> Result<(), &'static str> {
        if self.public.len() != self.nt {
            return Err("FOREST: padding length");
        }

        let d = 1_u64 << self.dt;

        if self.public.iter().any(|&v| v > d) {
            return Err("FOREST: excessive padding");
        }

        for c in 0..self.calls.len() {
            let first = self.first[c];
            let count = 1_usize << self.iota[c];

            let sum: u64 = self.public[first..first + count].iter().sum();

            if sum >= (1_u64 << self.calls[c].n) {
                return Err("FOREST: entirely padded call");
            }
        }

        Ok(())
    }

    pub fn padding_count(&self) -> Result<u64, &'static str> {
        self.validate_padding()?;

        Ok(self.empty_keys() + self.public.iter().sum::<u64>())
    }

    pub fn pad_key(&self, call: usize, theta: E) -> Result<E, &'static str> {
        let c = self.calls.get(call).ok_or("FOREST: unknown call")?;

        Ok(E::from_base(c.padding_key) + scalar(call as u64) * theta)
    }

    pub fn padding_factor(&self, theta: E, alpha: E) -> Result<E, &'static str> {
        self.validate_padding()?;

        let mut a = pow(alpha - self.pad_key(0, theta)?, self.empty_keys());

        for y in 0..self.nt {
            let c = self.call_of[y];

            a *= pow(alpha - self.pad_key(c, theta)?, self.public[y]);
        }

        Ok(a)
    }

    pub fn plane_columns(&self, lm: u32) -> Result<u64, &'static str> {
        if lm < 5 || lm > self.kt + 5 {
            return Err("FOREST: plane geometry");
        }

        Ok((self.calls.len() as u64) << (self.kt + 5 - lm))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(n: u32, k: u32, key: u64) -> CallSpec {
        CallSpec {
            n,
            k,
            t0: 0,
            padding_key: Fp::from_canonical(key).unwrap(),
        }
    }

    fn forest() -> Forest {
        Forest::new(
            &[
                call(10, 8, 7),
                call(11, 7, 9),
                call(10, 6, 11),
                call(10, 5, 13),
            ],
            10,
        )
        .unwrap()
    }

    #[test]
    fn stable_tree_placement() {
        let f = forest();

        assert_eq!(f.dt, 10);
        assert_eq!(f.kt, 8);
        assert_eq!(f.nt, 5);
        assert_eq!(f.rk, 3);
        assert_eq!(f.ck, 2);

        assert_eq!(f.iota, [0, 1, 0, 0]);
        assert_eq!(f.first, [2, 0, 3, 4]);
        assert_eq!(f.call_of, [1, 1, 0, 2, 3]);

        assert_eq!(f.empty_keys(), 3072);
        assert_eq!(f.key_variables(), 13);
        assert_eq!(f.table_variables(), 10);
    }

    #[test]
    fn padding_run_crosses_tree_boundary() {
        let mut f = forest();

        f.add_padding(1, 1000, 50).unwrap();

        assert_eq!(f.public, [24, 26, 0, 0, 0]);

        assert_eq!(f.padding_count().unwrap(), 3122);
    }

    #[test]
    fn padding_factor_matches_direct_product() {
        let mut f = forest();

        f.add_padding(1, 1000, 50).unwrap();
        f.add_padding(2, 7, 15).unwrap();

        let theta = scalar(17);
        let alpha = scalar(31);

        let mut expected = E::ONE;

        let empty_key = scalar(7);

        for _ in 0..3072 {
            expected *= alpha - empty_key;
        }

        for _ in 0..50 {
            expected *= alpha - scalar(9) - theta;
        }

        for _ in 0..15 {
            expected *= alpha - scalar(11) - scalar(2) * theta;
        }

        assert_eq!(f.padding_factor(theta, alpha).unwrap(), expected);
    }

    #[test]
    fn padding_overflow_is_transactional() {
        let mut f = forest();

        f.add_padding(0, 0, 1000).unwrap();

        let before = f.public.clone();

        assert!(f.add_padding(0, 0, 25).is_err());

        assert_eq!(f.public, before);
    }

    #[test]
    fn rejects_entirely_padded_call() {
        let mut f = forest();

        f.add_padding(0, 0, 1024).unwrap();

        assert!(f.validate_padding().is_err());

        assert!(f.padding_factor(scalar(2), scalar(3)).is_err());
    }

    #[test]
    fn rejects_invalid_geometry() {
        assert!(Forest::new(&[], 10).is_err());

        assert!(Forest::new(&[call(9, 8, 7)], 10).is_err());

        assert!(Forest::new(&[call(10, 17, 7)], 10).is_err());

        assert!(Forest::new(&[call(20, 8, 7)], 10).is_err());
    }

    #[test]
    fn plane_geometry() {
        let f = forest();

        assert_eq!(f.plane_columns(5).unwrap(), 1024);

        assert_eq!(f.plane_columns(13).unwrap(), 4);

        assert!(f.plane_columns(4).is_err());
        assert!(f.plane_columns(14).is_err());
    }

    #[test]
    fn exponentiation_boundaries() {
        assert_eq!(pow(E::ZERO, 0), E::ONE);
        assert_eq!(pow(E::ZERO, 1), E::ZERO);

        assert_eq!(pow(scalar(7), 3), scalar(343));
    }
}
