//! Checked mask allocation, following blocks/iop/mask.h.
//! Upstream revision: 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c.
//!
//! The caller must derive the capacity and sample status
//! from the actual committed oracle and SEND protocol.

use crate::psc_relations::MaskId;
use std::collections::BTreeMap;

#[derive(Debug)]
pub struct MaskLedger {
    oracle: u32,
    next: u64,
    left: u32,
    rows: u32,
    log_rows: u32,
    closed: bool,
}

impl MaskLedger {
    fn new(
        oracle: u32,
        first: u32,
        count: u32,
        rows: u32,
        log_rows: u32,
    ) -> Result<Self, &'static str> {
        if log_rows >= 32 || rows == 0 {
            return Err("MASK: invalid row shape");
        }

        let stride = 1_u64 << log_rows;

        if u64::from(rows) > stride {
            return Err("MASK: rows exceed stride");
        }

        if u64::from(rows).next_power_of_two() != stride {
            return Err("MASK: noncanonical row stride");
        }

        Ok(Self {
            oracle,
            next: u64::from(first),
            left: count,
            rows,
            log_rows,
            closed: false,
        })
    }

    pub fn left(&self) -> u32 {
        if self.closed {
            0
        } else {
            self.left
        }
    }

    /// Allocate the exact prefix 0..count.
    /// No earlier allocation is allowed.
    pub fn take_prefix(&mut self, count: usize) -> Result<(), &'static str> {
        if self.closed {
            return Err("MASK: ledger closed");
        }

        if self.rows != 1 || self.log_rows != 0 {
            return Err("MASK: prefix requires one row");
        }

        if self.next != 0 {
            return Err("MASK: prefix already consumed");
        }

        let n = u32::try_from(count).map_err(|_| "MASK: count overflow")?;

        if n > self.left {
            return Err("MASK: capacity exhausted");
        }

        self.next = u64::from(n);
        self.left -= n;

        Ok(())
    }

    pub fn close(&mut self) {
        self.closed = true;
    }

    /// Allocate atomically: a failed request changes no state.
    pub fn take(&mut self, count: usize) -> Result<Vec<MaskId>, &'static str> {
        if self.closed {
            return Err("MASK: ledger closed");
        }

        let count = u32::try_from(count).map_err(|_| "MASK: count overflow")?;

        if count > self.left {
            return Err("MASK: capacity exhausted");
        }

        let stride = 1_u64 << self.log_rows;
        let mut next = self.next;

        let mut out = Vec::new();

        out.try_reserve_exact(count as usize)
            .map_err(|_| "MASK: allocation failed")?;

        for _ in 0..count {
            let b = next & (stride - 1);

            if b >= u64::from(self.rows) {
                next = next.checked_add(stride - b).ok_or("MASK: index overflow")?;
            }

            let index = u32::try_from(next).map_err(|_| "MASK: index overflow")?;

            out.push(MaskId {
                oracle: self.oracle,
                index,
            });

            next += 1;
        }

        self.next = next;
        self.left -= count;

        Ok(out)
    }
}

/// One registry per verifier session.
/// No ledger may be registered twice.
#[derive(Debug, Default)]
pub struct MaskBook {
    ledgers: BTreeMap<u32, MaskLedger>,
}

impl MaskBook {
    /// Integration boundary:
    /// the caller must have verified SEND's sample receipt
    /// and derived the free range independently.
    pub fn admit_sampled(
        &mut self,
        oracle: u32,
        first: u32,
        count: u32,
        rows: u32,
        log_rows: u32,
    ) -> Result<(), &'static str> {
        if self.ledgers.contains_key(&oracle) {
            return Err("MASK: duplicate oracle");
        }

        let ledger = MaskLedger::new(oracle, first, count, rows, log_rows)?;

        self.ledgers.insert(oracle, ledger);

        Ok(())
    }

    pub fn take(&mut self, oracle: u32, count: usize) -> Result<Vec<MaskId>, &'static str> {
        self.ledgers
            .get_mut(&oracle)
            .ok_or("MASK: oracle not admitted")?
            .take(count)
    }

    pub fn take_prefix(&mut self, oracle: u32, count: usize) -> Result<(), &'static str> {
        self.ledgers
            .get_mut(&oracle)
            .ok_or("MASK: oracle not admitted")?
            .take_prefix(count)
    }

    pub fn left(&self, oracle: u32) -> Result<u32, &'static str> {
        Ok(self
            .ledgers
            .get(&oracle)
            .ok_or("MASK: unknown oracle")?
            .left())
    }

    /// Close all ledgers belonging to a proximity group.
    /// Validate every member before changing any state.
    pub fn close_group(&mut self, members: &[u32]) -> Result<(), &'static str> {
        for oracle in members {
            if !self.ledgers.contains_key(oracle) {
                return Err("MASK: unknown group oracle");
            }
        }

        for oracle in members {
            self.ledgers
                .get_mut(oracle)
                .ok_or("MASK: unknown oracle")?
                .close();
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn indices(slots: &[MaskId]) -> Vec<u32> {
        slots.iter().map(|s| s.index).collect()
    }

    #[test]
    fn padded_rows_are_skipped() {
        let mut b = MaskBook::default();

        b.admit_sampled(7, 0, 9, 3, 2).unwrap();

        let a = b.take(7, 4).unwrap();
        let c = b.take(7, 5).unwrap();

        assert_eq!(indices(&a), [0, 1, 2, 4]);
        assert_eq!(indices(&c), [5, 6, 8, 9, 10]);
        assert_eq!(b.left(7).unwrap(), 0);
    }

    #[test]
    fn nonzero_first_index() {
        let mut b = MaskBook::default();

        b.admit_sampled(7, 3, 4, 3, 2).unwrap();

        assert_eq!(indices(&b.take(7, 4).unwrap()), [4, 5, 6, 8]);
    }

    #[test]
    fn allocation_is_transactional() {
        let mut b = MaskBook::default();

        b.admit_sampled(7, 5, 2, 1, 0).unwrap();

        assert!(b.take(7, 3).is_err());
        assert_eq!(b.left(7).unwrap(), 2);

        assert_eq!(indices(&b.take(7, 2).unwrap()), [5, 6]);

        assert!(b.take(7, 1).is_err());
    }

    #[test]
    fn unknown_and_duplicate_oracles() {
        let mut b = MaskBook::default();

        assert!(b.take(9, 1).is_err());

        b.admit_sampled(9, 0, 4, 1, 0).unwrap();

        assert!(b.admit_sampled(9, 0, 4, 1, 0).is_err());

        assert_eq!(indices(&b.take(9, 1).unwrap()), [0]);
    }

    #[test]
    fn group_closure_prevents_allocation() {
        let mut b = MaskBook::default();

        for oracle in [3, 4, 5] {
            b.admit_sampled(oracle, 0, 4, 1, 0).unwrap();
        }

        b.take(3, 1).unwrap();

        assert!(b.close_group(&[3, 99]).is_err());
        assert_eq!(b.left(3).unwrap(), 3);

        b.close_group(&[3, 4]).unwrap();

        assert_eq!(b.left(3).unwrap(), 0);
        assert_eq!(b.left(4).unwrap(), 0);

        assert!(b.take(3, 1).is_err());
        assert!(b.take(4, 1).is_err());

        assert_eq!(b.left(5).unwrap(), 4);
    }

    #[test]
    fn invalid_shapes_rejected() {
        let mut b = MaskBook::default();

        assert!(b.admit_sampled(1, 0, 4, 0, 0).is_err());
        assert!(b.admit_sampled(1, 0, 4, 5, 2).is_err());
        assert!(b.admit_sampled(1, 0, 4, 1, 32).is_err());
        assert!(b.admit_sampled(1, 0, 4, 1, 2).is_err());
    }

    #[test]
    fn index_overflow_is_transactional() {
        let mut b = MaskBook::default();

        b.admit_sampled(7, u32::MAX, 2, 1, 0).unwrap();

        assert!(b.take(7, 2).is_err());
        assert_eq!(b.left(7).unwrap(), 2);

        assert_eq!(indices(&b.take(7, 1).unwrap()), [u32::MAX]);

        assert!(b.take(7, 1).is_err());
        assert_eq!(b.left(7).unwrap(), 1);
    }

    #[test]
    fn oracle_identity_is_preserved() {
        let mut b = MaskBook::default();

        b.admit_sampled(3, 0, 2, 1, 0).unwrap();
        b.admit_sampled(4, 0, 2, 1, 0).unwrap();

        let a = b.take(3, 1).unwrap();
        let c = b.take(4, 1).unwrap();

        assert_eq!(a[0].index, c[0].index);
        assert_ne!(a[0], c[0]);
    }
}
