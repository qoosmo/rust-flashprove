//! Logical matrix placement in committed oracle tables.
//! Upstream: blocks/iop/laid.h.
//! Revision: 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaidBlock {
    pub first_i: u64,
    pub first_c: u64,
    pub first_row: u64,
    pub first_place: u64,
    pub bits_i: u32,
    pub bits_c: u32,
    pub row_bits: u32,
    pub place_bits: u32,
    pub i_is_low: bool,
}

#[derive(Debug, Clone)]
pub struct LaidMatrix {
    pub size_i: u64,
    pub size_c: u64,
    pub blocks: Vec<LaidBlock>,
}

fn aligned(first: u64, bits: u32) -> bool {
    bits < 48 && first < (1_u64 << 48) && ((first >> bits) << bits) == first
}

fn meet(a: u64, ab: u32, b: u64, bb: u32) -> bool {
    a < b + (1_u64 << bb) && b < a + (1_u64 << ab)
}

impl LaidBlock {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !aligned(self.first_i, self.bits_i)
            || !aligned(self.first_c, self.bits_c)
            || !aligned(self.first_row, self.row_bits)
            || !aligned(self.first_place, self.place_bits)
        {
            return Err("LAID: unaligned block");
        }

        if self.bits_i + self.bits_c != self.row_bits + self.place_bits {
            return Err("LAID: incompatible block sizes");
        }

        Ok(())
    }

    pub fn validate_table(
        &self,
        table_rows: u64,
        table_place_bits: u32,
    ) -> Result<(), &'static str> {
        self.validate()?;

        if table_rows == 0 || table_rows >= (1_u64 << 48) || table_place_bits >= 48 {
            return Err("LAID: invalid table geometry");
        }

        let k = crate::code::ceil_log2(table_rows);

        if k + table_place_bits > 63 {
            return Err("LAID: table index overflow");
        }

        if self.first_row + (1_u64 << self.row_bits) > table_rows
            || self.first_place + (1_u64 << self.place_bits) > (1_u64 << table_place_bits)
        {
            return Err("LAID: block outside table");
        }

        Ok(())
    }

    /// Convert a logical matrix coordinate to its
    /// physical committed table index.
    pub fn index(
        &self,
        i: u64,
        c: u64,
        table_rows: u64,
        table_place_bits: u32,
    ) -> Result<u64, &'static str> {
        self.validate_table(table_rows, table_place_bits)?;

        let i = i
            .checked_sub(self.first_i)
            .ok_or("LAID: row outside block")?;

        let c = c
            .checked_sub(self.first_c)
            .ok_or("LAID: column outside block")?;

        if i >= (1_u64 << self.bits_i) || c >= (1_u64 << self.bits_c) {
            return Err("LAID: coordinate outside block");
        }

        let x = if self.i_is_low {
            (c << self.bits_i) | i
        } else {
            (i << self.bits_c) | c
        };

        let row = self.first_row + (x >> self.place_bits);

        let place = self.first_place + (x & ((1_u64 << self.place_bits) - 1));

        let k = crate::code::ceil_log2(table_rows);

        Ok(row | (place << k))
    }

    pub fn contains_logical(&self, i: u64, c: u64) -> bool {
        i >= self.first_i
            && i - self.first_i < (1_u64 << self.bits_i)
            && c >= self.first_c
            && c - self.first_c < (1_u64 << self.bits_c)
    }
}

/// Validate all matrices sharing one committed table.
/// Covers logical disjointness, exact matrix coverage,
/// physical disjointness, actual rows and reserved pads.
pub fn validate_layout(
    matrices: &[LaidMatrix],
    table_rows: u64,
    table_place_bits: u32,
    reserved: &[u64],
) -> Result<(), &'static str> {
    if table_rows == 0 || table_rows >= (1_u64 << 48) || table_place_bits >= 48 {
        return Err("LAID: invalid table geometry");
    }

    let k = crate::code::ceil_log2(table_rows);

    if k + table_place_bits > 63 {
        return Err("LAID: table index overflow");
    }

    let mut all: Vec<&LaidBlock> = Vec::new();

    for m in matrices {
        if m.size_i == 0
            || m.size_c == 0
            || m.size_i >= (1_u64 << 48)
            || m.size_c >= (1_u64 << 48)
            || m.blocks.is_empty()
        {
            return Err("LAID: invalid matrix shape");
        }

        let mut covered = 0_u128;

        for (x, b) in m.blocks.iter().enumerate() {
            b.validate_table(table_rows, table_place_bits)?;

            if b.first_i + (1_u64 << b.bits_i) > m.size_i
                || b.first_c + (1_u64 << b.bits_c) > m.size_c
            {
                return Err("LAID: block outside matrix");
            }

            for a in &m.blocks[..x] {
                if meet(a.first_i, a.bits_i, b.first_i, b.bits_i)
                    && meet(a.first_c, a.bits_c, b.first_c, b.bits_c)
                {
                    return Err("LAID: logical overlap");
                }
            }

            for a in &all {
                if meet(a.first_row, a.row_bits, b.first_row, b.row_bits)
                    && meet(a.first_place, a.place_bits, b.first_place, b.place_bits)
                {
                    return Err("LAID: physical overlap");
                }
            }

            for &pad in reserved {
                let row = pad & ((1_u64 << k) - 1);
                let place = pad >> k;

                if row >= b.first_row
                    && row - b.first_row < (1_u64 << b.row_bits)
                    && place >= b.first_place
                    && place - b.first_place < (1_u64 << b.place_bits)
                {
                    return Err("LAID: block covers SEND pad");
                }
            }

            covered = covered
                .checked_add(1_u128 << (b.bits_i + b.bits_c))
                .ok_or("LAID: coverage overflow")?;

            all.push(b);
        }

        if covered != u128::from(m.size_i) * u128::from(m.size_c) {
            return Err("LAID: incomplete matrix coverage");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn block() -> LaidBlock {
        LaidBlock {
            first_i: 0,
            first_c: 0,
            first_row: 2,
            first_place: 4,
            bits_i: 1,
            bits_c: 2,
            row_bits: 1,
            place_bits: 2,
            i_is_low: true,
        }
    }

    fn matrix() -> LaidMatrix {
        LaidMatrix {
            size_i: 2,
            size_c: 4,
            blocks: vec![block()],
        }
    }

    #[test]
    fn exact_index_mapping() {
        let b = block();

        assert_eq!(b.index(0, 0, 4, 3).unwrap(), 18);
        assert_eq!(b.index(1, 0, 4, 3).unwrap(), 22);
        assert_eq!(b.index(0, 1, 4, 3).unwrap(), 26);
        assert_eq!(b.index(0, 2, 4, 3).unwrap(), 19);

        let mut c = b;
        c.i_is_low = false;

        assert_eq!(c.index(0, 1, 4, 3).unwrap(), 22);
        assert_eq!(c.index(1, 0, 4, 3).unwrap(), 19);
    }

    #[test]
    fn every_element_has_unique_index() {
        for order in [false, true] {
            let mut b = block();
            b.i_is_low = order;

            let mut seen = BTreeSet::new();

            for i in 0..2 {
                for c in 0..4 {
                    assert!(seen.insert(b.index(i, c, 4, 3).unwrap()));
                }
            }

            assert_eq!(seen.len(), 8);
        }
    }

    #[test]
    fn valid_layout_and_send_pad() {
        assert!(validate_layout(&[matrix()], 4, 3, &[0]).is_ok());

        assert_eq!(
            validate_layout(&[matrix()], 4, 3, &[18]),
            Err("LAID: block covers SEND pad")
        );
    }

    #[test]
    fn reject_unaligned_block() {
        let mut b = block();
        b.first_place = 3;

        assert!(b.validate().is_err());
    }

    #[test]
    fn reject_wrong_block_volume() {
        let mut b = block();
        b.place_bits = 1;

        assert!(b.validate().is_err());
    }

    #[test]
    fn reject_missing_coverage() {
        let mut m = matrix();
        m.size_c = 5;

        assert_eq!(
            validate_layout(&[m], 4, 3, &[]),
            Err("LAID: incomplete matrix coverage")
        );
    }

    #[test]
    fn reject_logical_overlap() {
        let mut m = matrix();
        let mut b = block();

        b.first_row = 0;

        m.blocks.push(b);

        assert_eq!(
            validate_layout(&[m], 4, 3, &[]),
            Err("LAID: logical overlap")
        );
    }

    #[test]
    fn reject_physical_overlap() {
        assert_eq!(
            validate_layout(&[matrix(), matrix()], 4, 3, &[]),
            Err("LAID: physical overlap")
        );
    }

    #[test]
    fn reject_unsent_rows() {
        assert_eq!(
            validate_layout(&[matrix()], 3, 3, &[]),
            Err("LAID: block outside table")
        );
    }

    #[test]
    fn reject_coordinate_outside_block() {
        assert!(block().index(2, 0, 4, 3).is_err());
        assert!(block().index(0, 4, 4, 3).is_err());
    }
}
