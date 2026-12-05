//! Structured coefficients for physically placed matrices.
//! Upstream: blocks/iop/laid.h, laid_tensor(), laid_form().
//! Revision: 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c.

use std::sync::Arc;

use flashprove_field::Ext3 as E;

use crate::laid::LaidBlock;
use crate::tensor::{Form, Tensor};

#[derive(Debug, Clone)]
pub enum IndexWeights {
    Product(Vec<(E, E)>),
    Dense(Arc<Vec<E>>),
}

impl IndexWeights {
    pub fn eq(point: &[E]) -> Self {
        Self::Product(point.iter().map(|&z| (E::ONE - z, z)).collect())
    }

    pub fn powers(mut base: E, bits: u32) -> Result<Self, &'static str> {
        if bits > 63 {
            return Err("LAID TENSOR: excessive weights");
        }

        let mut pairs = Vec::new();

        for _ in 0..bits {
            pairs.push((E::ONE, base));
            base *= base;
        }

        Ok(Self::Product(pairs))
    }

    pub fn written(values: Vec<E>) -> Self {
        Self::Dense(Arc::new(values))
    }

    pub fn at(&self, index: u64) -> Result<E, &'static str> {
        match self {
            Self::Product(pairs) => {
                if pairs.len() > 63 || index >> pairs.len() != 0 {
                    return Err("LAID TENSOR: index outside product");
                }

                Ok(pairs.iter().enumerate().fold(E::ONE, |v, (t, &(lo, hi))| {
                    v * if (index >> t) & 1 == 1 { hi } else { lo }
                }))
            }

            Self::Dense(values) => {
                let i = usize::try_from(index).map_err(|_| "LAID TENSOR: index overflow")?;

                values.get(i).copied().ok_or("LAID TENSOR: dense index")
            }
        }
    }

    fn validate_block(&self, first: u64, bits: u32) -> Result<(), &'static str> {
        let end = first
            .checked_add(1_u64 << bits)
            .ok_or("LAID TENSOR: weight overflow")?;

        match self {
            Self::Product(pairs) => {
                if pairs.len() > 63 || end > (1_u64 << pairs.len()) {
                    return Err("LAID TENSOR: insufficient product weights");
                }
            }

            Self::Dense(values) => {
                if end > values.len() as u64 {
                    return Err("LAID TENSOR: insufficient dense weights");
                }
            }
        }

        Ok(())
    }

    fn above(&self, first: u64, bits: u32) -> E {
        match self {
            Self::Dense(_) => E::ONE,

            Self::Product(pairs) => pairs
                .iter()
                .enumerate()
                .skip(bits as usize)
                .fold(E::ONE, |v, (t, &(lo, hi))| {
                    v * if (first >> t) & 1 == 1 { hi } else { lo }
                }),
        }
    }
}

/// Append the variable carrying one bit of the
/// block's logical element number.
fn push_bit(
    t: &mut Tensor,
    dense: &mut [(u32, u32)],
    dense_count: &mut usize,
    block: &LaidBlock,
    weights: [&IndexWeights; 2],
    x_bit: u32,
) {
    let low = if block.i_is_low {
        block.bits_i
    } else {
        block.bits_c
    };

    let of_i = (x_bit < low) == block.i_is_low;

    let bit = if x_bit < low { x_bit } else { x_bit - low };

    let w = weights[if of_i { 0 } else { 1 }];

    match w {
        IndexWeights::Product(pairs) => {
            let (lo, hi) = pairs[bit as usize];
            t.push(lo, hi);
        }

        IndexWeights::Dense(_) => {
            dense[*dense_count] = (bit, t.vars());
            *dense_count += 1;
            t.push(E::ONE, E::ONE);
        }
    }
}

/// Construct one tensor without enumerating the
/// padded table or expanding product weights.
pub fn laid_tensor(
    b: &LaidBlock,
    table_rows: u64,
    table_place_bits: u32,
    on_i: &IndexWeights,
    on_c: &IndexWeights,
    scalar: E,
) -> Result<Tensor, &'static str> {
    b.validate_table(table_rows, table_place_bits)?;

    on_i.validate_block(b.first_i, b.bits_i)?;
    on_c.validate_block(b.first_c, b.bits_c)?;

    if matches!(on_i, IndexWeights::Dense(_)) && matches!(on_c, IndexWeights::Dense(_)) {
        return Err("LAID TENSOR: two dense factors");
    }

    let k = crate::code::ceil_log2(table_rows);

    let mut t = Tensor::default();

    t.scalar = scalar;

    let mut dense = [(0_u32, 0_u32); 63];
    let mut n = 0_usize;

    // Physical row variables carry the high bits
    // of the block-local logical element number.
    for x in b.place_bits..b.place_bits + b.row_bits {
        push_bit(&mut t, &mut dense, &mut n, b, [on_i, on_c], x);
    }

    t.insert_choice(t.vars(), k - b.row_bits, b.first_row >> b.row_bits);

    // Physical place variables carry its low bits.
    for x in 0..b.place_bits {
        push_bit(&mut t, &mut dense, &mut n, b, [on_i, on_c], x);
    }

    t.insert_choice(
        t.vars(),
        table_place_bits - b.place_bits,
        b.first_place >> b.place_bits,
    );

    t.scalar *= on_i.above(b.first_i, b.bits_i);
    t.scalar *= on_c.above(b.first_c, b.bits_c);

    let dense_data = match (on_i, on_c) {
        (IndexWeights::Dense(v), _) => Some((v, b.first_i)),

        (_, IndexWeights::Dense(v)) => Some((v, b.first_c)),

        _ => None,
    };

    if let Some((values, first)) = dense_data {
        if n == 0 {
            t.scalar *= values[first as usize];
        } else {
            dense[..n].sort_unstable_by_key(|&(logical, _)| logical);

            for (i, &(logical, physical)) in dense[..n].iter().enumerate() {
                if logical != i as u32 {
                    return Err("LAID TENSOR: dense permutation");
                }

                t.dense_vars.push(physical);
            }

            t.set_values(Arc::clone(values), first);
        }
    }

    Ok(t)
}

/// Sum the block tensors of one logical matrix.
/// The caller must have validated the full layout.
pub fn laid_form(
    blocks: &[LaidBlock],
    table_rows: u64,
    table_place_bits: u32,
    on_i: &IndexWeights,
    on_c: &IndexWeights,
    scalar: E,
) -> Result<Form, &'static str> {
    let mut f = Form::default();

    for b in blocks {
        f.add(laid_tensor(
            b,
            table_rows,
            table_place_bits,
            on_i,
            on_c,
            scalar,
        )?);
    }

    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(x: u64) -> E {
        E::from_base(Fp::from_canonical(x).unwrap())
    }

    fn block() -> LaidBlock {
        LaidBlock {
            first_i: 2,
            first_c: 4,
            first_row: 2,
            first_place: 4,
            bits_i: 1,
            bits_c: 2,
            row_bits: 1,
            place_bits: 2,
            i_is_low: true,
        }
    }

    /// Independent direct coordinate oracle.
    fn compare(b: &LaidBlock, wi: &IndexWeights, wc: &IndexWeights) {
        let scalar = e(7);

        let t = laid_tensor(b, 4, 3, wi, wc, scalar).unwrap();

        let mut expected = vec![E::ZERO; 32];

        for i in b.first_i..b.first_i + (1_u64 << b.bits_i) {
            for c in b.first_c..b.first_c + (1_u64 << b.bits_c) {
                let j = b.index(i, c, 4, 3).unwrap() as usize;

                expected[j] = scalar * wi.at(i).unwrap() * wc.at(c).unwrap();
            }
        }

        assert_eq!(t.vars(), 5);

        for (j, &want) in expected.iter().enumerate() {
            assert_eq!(t.at(j as u64), want, "physical index {j}, block {b:?}");
        }

        let mut expanded = vec![E::ZERO; 32];

        t.add_to(&mut expanded);

        assert_eq!(expanded, expected);

        // Independent multilinear evaluation.
        let z = vec![e(2), e(3), e(4), e(5), e(6)];

        let eq = IndexWeights::eq(&z);

        let want = expected
            .iter()
            .enumerate()
            .fold(E::ZERO, |s, (j, &v)| s + v * eq.at(j as u64).unwrap());

        assert_eq!(t.mle(&z), want);
    }

    #[test]
    fn product_weights_both_orders() {
        let wi = IndexWeights::eq(&[e(2), e(3)]);
        let wc = IndexWeights::powers(e(5), 3).unwrap();

        for order in [false, true] {
            let mut b = block();

            b.i_is_low = order;

            compare(&b, &wi, &wc);
        }
    }

    #[test]
    fn dense_row_weights_both_orders() {
        let wi = IndexWeights::written((2..6).map(e).collect());

        let wc = IndexWeights::eq(&[e(2), e(3), e(5)]);

        for order in [false, true] {
            let mut b = block();
            b.i_is_low = order;

            compare(&b, &wi, &wc);
        }
    }

    #[test]
    fn dense_column_weights_both_orders() {
        let wi = IndexWeights::powers(e(3), 2).unwrap();

        let wc = IndexWeights::written((2..10).map(e).collect());

        for order in [false, true] {
            let mut b = block();
            b.i_is_low = order;

            compare(&b, &wi, &wc);
        }
    }

    #[test]
    fn dense_permutation_across_row_and_place() {
        let mut b = block();

        b.row_bits = 2;
        b.place_bits = 1;
        b.first_row = 0;

        let wi = IndexWeights::eq(&[e(3), e(4)]);

        let wc = IndexWeights::written((2..10).map(e).collect());

        for order in [false, true] {
            b.i_is_low = order;
            compare(&b, &wi, &wc);
        }
    }

    #[test]
    fn dense_singleton_becomes_scalar() {
        let b = LaidBlock {
            first_i: 3,
            first_c: 2,
            first_row: 1,
            first_place: 2,
            bits_i: 0,
            bits_c: 0,
            row_bits: 0,
            place_bits: 0,
            i_is_low: true,
        };

        let wi = IndexWeights::written((2..6).map(e).collect());

        let wc = IndexWeights::eq(&[e(3), e(4)]);

        compare(&b, &wi, &wc);

        let t = laid_tensor(&b, 4, 3, &wi, &wc, E::ONE).unwrap();

        assert!(!t.has_dense());
    }

    #[test]
    fn rejects_two_dense_factors() {
        let wi = IndexWeights::written(vec![E::ONE; 4]);

        let wc = IndexWeights::written(vec![E::ONE; 8]);

        assert!(laid_tensor(&block(), 4, 3, &wi, &wc, E::ONE).is_err());
    }

    #[test]
    fn rejects_insufficient_weights() {
        let wi = IndexWeights::eq(&[E::ONE]);
        let wc = IndexWeights::eq(&[E::ONE; 3]);

        assert!(laid_tensor(&block(), 4, 3, &wi, &wc, E::ONE).is_err());

        let wi = IndexWeights::written(vec![E::ONE; 3]);

        assert!(laid_tensor(&block(), 4, 3, &wi, &wc, E::ONE).is_err());
    }

    #[test]
    fn large_table_remains_compressed() {
        let b = LaidBlock {
            first_i: 0,
            first_c: 0,
            first_row: 0,
            first_place: 0,
            bits_i: 8,
            bits_c: 17,
            row_bits: 8,
            place_bits: 17,
            i_is_low: false,
        };

        let wi = IndexWeights::powers(e(3), 8).unwrap();

        let wc = IndexWeights::powers(e(5), 17).unwrap();

        let t = laid_tensor(&b, 512, 17, &wi, &wc, e(7)).unwrap();

        assert_eq!(t.vars(), 26);
        assert!(t.values.is_none());

        // The entire upper half is outside the block.
        assert_eq!(t.at(256), E::ZERO);

        let j = b.index(17, 25, 512, 17).unwrap();

        assert_eq!(t.at(j), e(7) * wi.at(17).unwrap() * wc.at(25).unwrap());
    }

    #[test]
    fn form_contains_one_tensor_per_block() {
        let a = block();
        let mut b = a;

        b.first_i = 0;
        b.first_row = 0;

        let wi = IndexWeights::eq(&[e(2), e(3)]);
        let wc = IndexWeights::eq(&[e(4), e(5), e(6)]);

        let f = laid_form(&[a, b], 4, 3, &wi, &wc, E::ONE).unwrap();

        assert_eq!(f.tensors.len(), 2);
        assert!(f.entries.is_empty());

        for j in 0..32_u64 {
            let mut want = E::ZERO;

            for block in [a, b] {
                for i in block.first_i..block.first_i + 2 {
                    for c in block.first_c..block.first_c + 4 {
                        if block.index(i, c, 4, 3).unwrap() == j {
                            want += wi.at(i).unwrap() * wc.at(c).unwrap();
                        }
                    }
                }
            }

            let got = f.tensors.iter().fold(E::ZERO, |s, t| s + t.at(j));

            assert_eq!(got, want);
        }
    }
}
