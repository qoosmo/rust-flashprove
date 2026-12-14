//! Native layer scales and logical tensor reads.
//!
//! Upstream:
//! cp_verify.cpp: KL, kl(), klM()
//! vf_attention_shape.h: TenAt, tenCell()
//! vf_layers_check.inc: shortA(), longA(), U3at()
//!
//! Logical affine forms only. The caller must
//! authenticate public files and bind U3 placement.

use flashprove_field::{Ext3 as E, Fp};

use crate::hidden::Affine;
use crate::lookup_u3::U3Equation;

fn base(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

#[derive(Debug, Clone)]
pub struct LayerScales {
    layers: Vec<[u32; 13]>,
    moe: Vec<[u32; 3]>,
}

impl LayerScales {
    /// Reference policy:
    /// hq=2, hv=ho=hgD=huD=hdD=hr=1.
    pub fn parse_reference(bytes: &[u8]) -> Result<Self, &'static str> {
        Self::parse_for_layers(bytes, 8)
    }

    /// Read the H821 scale layout with one MoE record per odd layer.
    pub fn parse_for_layers(bytes: &[u8], layer_count: usize) -> Result<Self, &'static str> {
        let layer_words = layer_count
            .checked_mul(13)
            .ok_or("KL: layer count overflow")?;
        let moe_words = (layer_count / 2)
            .checked_mul(3)
            .ok_or("KL: MoE count overflow")?;
        let byte_count = layer_words
            .checked_add(moe_words)
            .and_then(|words| words.checked_mul(4))
            .ok_or("KL: scale length overflow")?;
        if layer_count == 0 || bytes.len() != byte_count {
            return Err("KL: invalid byte length");
        }

        let words: Vec<u32> = bytes
            .chunks_exact(4)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
            .collect();

        let layers = words[..layer_words]
            .chunks_exact(13)
            .map(|w| w.try_into().unwrap())
            .collect();

        let moe = words[layer_words..]
            .chunks_exact(3)
            .map(|w| w.try_into().unwrap())
            .collect();

        let out = Self { layers, moe };

        out.validate_reference()?;

        Ok(out)
    }

    fn validate_reference(&self) -> Result<(), &'static str> {
        let limits = [32, 32, 24, 24, 24, 24, 24];

        for layer in &self.layers {
            for (&k, &max) in layer[..7].iter().zip(&limits) {
                if k == 0 || k > max {
                    return Err("KL: shift range");
                }
            }

            if layer[0] != layer[1] && (layer[0] < 16 || layer[1] < 16) {
                return Err("KL: unequal low q/k shifts");
            }

            for (m, k) in [(layer[7], layer[8]), (layer[9], layer[10])] {
                if !(24..=47).contains(&m) || !(17..=32).contains(&k) || k + 14 < m {
                    return Err("KL: norm parameters");
                }
            }

            if layer[12] > 1 {
                return Err("KL: invalid RoPE flag");
            }
        }

        for layer in &self.moe {
            if layer.iter().any(|&k| !(1..=24).contains(&k)) {
                return Err("KL: MoE shift range");
            }
        }

        Ok(())
    }

    pub fn layers(&self) -> usize {
        self.layers.len()
    }

    pub fn moe_layers(&self) -> usize {
        self.moe.len()
    }

    pub fn layer(&self, l: usize) -> Result<&[u32; 13], &'static str> {
        self.layers.get(l).ok_or("KL: invalid layer")
    }

    pub fn kl(&self, l: usize, i: usize) -> Result<u32, &'static str> {
        self.layer(l)?.get(i).copied().ok_or("KL: invalid word")
    }

    pub fn kl_moe(&self, l: usize, i: usize) -> Result<u32, &'static str> {
        if l >= self.layers.len() || l % 2 == 0 {
            return Err("KL: not a MoE layer");
        }

        self.moe
            .get(l / 2)
            .and_then(|w| w.get(i))
            .copied()
            .ok_or("KL: invalid MoE word")
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Tensor {
    pub off: u64,
    pub limbs: u64,
    pub count: u64,
    pub width: u64,
}

impl Tensor {
    pub fn cell(&self, limb: u64, instance: u64, feature: u64) -> Result<u64, &'static str> {
        if limb >= self.limbs || instance >= self.count || feature >= self.width {
            return Err("TENSOR: index outside domain");
        }

        limb.checked_mul(self.count)
            .and_then(|n| n.checked_add(instance))
            .and_then(|n| n.checked_mul(self.width))
            .and_then(|n| n.checked_add(feature))
            .and_then(|n| n.checked_add(self.off))
            .ok_or("TENSOR: index overflow")
    }

    pub fn end(&self) -> Result<u64, &'static str> {
        if self.limbs == 0 || self.count == 0 || self.width == 0 {
            return Err("TENSOR: empty tensor");
        }

        self.cell(self.limbs - 1, self.count - 1, self.width - 1)?
            .checked_add(1)
            .ok_or("TENSOR: end overflow")
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Table {
    pub first: u64,
    pub len: u64,
    pub total: u64,
}

impl Table {
    pub fn new(first: u64, len: u64, total: u64) -> Result<Self, &'static str> {
        if len == 0 || first > total || len > total - first {
            return Err("U3: invalid table");
        }

        Ok(Self { first, len, total })
    }

    pub fn index(&self, i: u64) -> Result<u64, &'static str> {
        if i >= self.len {
            return Err("U3: table index");
        }

        let x = self.first.checked_add(i).ok_or("U3: index overflow")?;

        if x >= self.total {
            return Err("U3: vector index");
        }

        Ok(x)
    }

    pub fn entry(&self, i: u64) -> Result<U3Equation, &'static str> {
        let mut a = U3Equation::new(Affine::default());

        a.add_entry(self.index(i)?, E::ONE);

        Ok(a)
    }
}

/// Upstream shortA(): one feature at a token point.
pub fn short(
    table: &Table,
    tensor: &Tensor,
    instance: u64,
    feature: u64,
) -> Result<U3Equation, &'static str> {
    if tensor.limbs == 0 || tensor.limbs > 8 {
        return Err("TENSOR: invalid limb count");
    }

    let mut a = U3Equation::new(Affine::default());

    let mut scale = E::ONE;

    for l in 0..tensor.limbs {
        let cell = tensor.cell(l, instance, feature)?;

        a.add_entry(table.index(cell)?, scale);

        scale *= base(256);
    }

    Ok(a)
}

/// Upstream longA(): one block of S2 features.
pub fn long(
    table: &Table,
    tensor: &Tensor,
    instance: u64,
    block: u64,
    s2: u64,
) -> Result<U3Equation, &'static str> {
    if s2 == 0
        || !s2.is_power_of_two()
        || tensor.width % s2 != 0
        || tensor.off % s2 != 0
        || block >= tensor.width / s2
        || tensor.limbs == 0
        || tensor.limbs > 8
    {
        return Err("TENSOR: invalid long read");
    }

    let mut a = U3Equation::new(Affine::default());

    let mut scale = E::ONE;

    for l in 0..tensor.limbs {
        let cell = tensor.cell(l, instance, 0)? / s2 + block;

        a.add_entry(table.index(cell)?, scale);

        scale *= base(256);
    }

    Ok(a)
}

/// Upstream SA(): weighted long evaluations.
pub fn weighted_long(
    table: &Table,
    tensor: &Tensor,
    instance: u64,
    weights: &[E],
    s2: u64,
) -> Result<U3Equation, &'static str> {
    if s2 == 0 || weights.len() as u64 != tensor.width / s2 {
        return Err("TENSOR: long weight shape");
    }

    let mut a = U3Equation::new(Affine::default());

    for (j, &w) in weights.iter().enumerate() {
        a.add_scaled(&long(table, tensor, instance, j as u64, s2)?, w);
    }

    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tensor() -> Tensor {
        Tensor {
            off: 32,
            limbs: 3,
            count: 4,
            width: 8,
        }
    }

    fn kl_fixture() -> Vec<u8> {
        let mut words = Vec::new();

        for _ in 0..8 {
            words.extend_from_slice(&[20_u32, 20, 20, 20, 20, 20, 20, 32, 20, 32, 20, 0, 1]);
        }

        words.extend_from_slice(&[20_u32; 12]);

        words.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    #[test]
    fn exact_tensor_indices() {
        let t = tensor();

        assert_eq!(t.cell(0, 0, 0).unwrap(), 32);
        assert_eq!(t.cell(1, 2, 3).unwrap(), 83);
        assert_eq!(t.cell(2, 3, 7).unwrap(), 127);
        assert_eq!(t.end().unwrap(), 128);
    }

    #[test]
    fn invalid_tensor_indices() {
        let t = tensor();

        assert!(t.cell(3, 0, 0).is_err());
        assert!(t.cell(0, 4, 0).is_err());
        assert!(t.cell(0, 0, 8).is_err());

        let t = Tensor { off: u64::MAX, ..t };

        assert!(t.cell(0, 0, 1).is_err());
    }

    #[test]
    fn exact_short_read() {
        let table = Table::new(1000, 128, 2000).unwrap();

        let a = short(&table, &tensor(), 2, 3).unwrap();

        assert_eq!(a.entries.len(), 3);
        assert_eq!(a.entries[&1051], E::ONE);
        assert_eq!(a.entries[&1083], base(256));
        assert_eq!(a.entries[&1115], base(65536));
    }

    #[test]
    fn exact_long_read() {
        let table = Table::new(2000, 32, 3000).unwrap();

        let a = long(&table, &tensor(), 2, 1, 4).unwrap();

        assert_eq!(a.entries.len(), 3);
        assert_eq!(a.entries[&2013], E::ONE);
        assert_eq!(a.entries[&2021], base(256));
        assert_eq!(a.entries[&2029], base(65536));
    }

    #[test]
    fn weighted_long_read() {
        let table = Table::new(2000, 32, 3000).unwrap();

        let a = weighted_long(&table, &tensor(), 2, &[base(7), base(11)], 4).unwrap();

        assert_eq!(a.entries.len(), 6);
        assert_eq!(a.entries[&2012], base(7));
        assert_eq!(a.entries[&2013], base(11));
        assert_eq!(a.entries[&2029], base(65536 * 11));
    }

    #[test]
    fn invalid_table_reads() {
        assert!(Table::new(10, 20, 15).is_err());

        let t = Table::new(100, 10, 200).unwrap();

        assert!(t.index(10).is_err());
        assert!(short(&t, &tensor(), 0, 0).is_err());
        assert!(long(&t, &tensor(), 0, 0, 3).is_err());
        assert!(long(&t, &tensor(), 0, 2, 4).is_err());
    }

    #[test]
    fn exact_kl_decoding() {
        let data = kl_fixture();

        assert_eq!(data.len(), 464);

        let kl = LayerScales::parse_reference(&data).unwrap();

        assert_eq!(kl.layers(), 8);
        assert_eq!(kl.moe_layers(), 4);
        assert_eq!(kl.kl(7, 12).unwrap(), 1);
        assert_eq!(kl.kl_moe(7, 2).unwrap(), 20);

        assert!(kl.kl_moe(6, 0).is_err());
        assert!(kl.kl(8, 0).is_err());
        assert!(kl.kl(0, 13).is_err());
    }

    #[test]
    fn full_size_kl_layer_and_moe_sections() {
        let data = kl_fixture();
        let (layers, moe) = data.split_at(8 * 13 * 4);
        let mut full = layers.repeat(6);
        full.extend(moe.repeat(6));

        let kl = LayerScales::parse_for_layers(&full, 48).unwrap();
        assert_eq!(kl.layers(), 48);
        assert_eq!(kl.moe_layers(), 24);
        assert_eq!(kl.kl(47, 12).unwrap(), 1);
        assert_eq!(kl.kl_moe(47, 2).unwrap(), 20);
        assert!(LayerScales::parse_for_layers(&full[..full.len() - 4], 48).is_err());
    }

    #[test]
    fn malformed_kl_rejected() {
        let data = kl_fixture();

        assert!(LayerScales::parse_reference(&data[..463]).is_err());

        let mut bad = data.clone();

        bad[..4].copy_from_slice(&33_u32.to_le_bytes());

        assert!(LayerScales::parse_reference(&bad).is_err());

        let mut bad = data;

        bad[48..52].copy_from_slice(&2_u32.to_le_bytes());

        assert!(LayerScales::parse_reference(&bad).is_err());
    }
}
