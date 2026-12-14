//! Reference model tensor and U3 allocation plan.
//! Upstream: cp_verify.cpp layout(), readsZ(), readsR();
//! vf_layers_check.inc addFun(), tables().
//!
//! All offsets are logical evaluation-vector offsets.
//! Physical commitment placement is a separate layer.

use std::collections::BTreeMap;

use crate::model_access::{Table, Tensor};

#[derive(Debug, Clone)]
pub struct NamedTensor {
    pub matrix: usize,
    pub tensor: Tensor,
}

#[derive(Debug, Clone, Copy)]
pub struct Matrix {
    pub features: u64,
    pub filled: u64,
    pub parts: u64,
    pub rows: u64,
    pub columns: u64,
}

impl Matrix {
    fn new(features: u64, log_rows: u64, parts: u64, tokens: u64) -> Result<Self, &'static str> {
        if features == 0 || parts == 0 || parts > 64 || !(6..=24).contains(&log_rows) {
            return Err("PLAN: invalid matrix geometry");
        }

        let rows = 1_u64 << log_rows;

        if rows < tokens || rows % tokens != 0 {
            return Err("PLAN: invalid token geometry");
        }

        let unit = parts * (rows / tokens);
        let filled = features.div_ceil(unit) * unit;

        Ok(Self {
            features,
            filled,
            parts,
            rows,
            columns: filled / unit,
        })
    }
}

#[derive(Debug)]
pub struct ModelPlan {
    pub tensors: BTreeMap<String, NamedTensor>,
    pub matrices: [Matrix; 4],
    pub border: Matrix,
    pub xb: Tensor,
    pub tables: BTreeMap<String, Table>,
    pub order: Vec<String>,
    pub total: u64,
    pub s2: u64,
    pub shared_gate_width: usize,
}

fn number(p: &BTreeMap<&str, u64>, k: &str) -> Result<u64, String> {
    p.get(k)
        .copied()
        .ok_or_else(|| format!("PLAN: missing {k}"))
}

impl ModelPlan {
    pub fn reference(policy: &[u8], group: usize) -> Result<Self, String> {
        let text = std::str::from_utf8(policy).map_err(|_| "PLAN: policy encoding")?;

        let mut p = BTreeMap::new();

        for line in text.lines() {
            let w: Vec<_> = line.split_whitespace().collect();

            if w.len() == 2 {
                if let Ok(v) = w[1].parse::<u64>() {
                    if p.insert(w[0], v).is_some() {
                        return Err("PLAN: duplicate parameter".into());
                    }
                }
            }
        }

        let full = match (number(&p, "lt")?, number(&p, "L")?, number(&p, "d")?) {
            (6, 8, 512) => false,
            (10, 48, 5120) => true,
            _ => return Err("PLAN: unsupported model geometry".into()),
        };
        for (k, v) in [
            ("lt", if full { 10 } else { 6 }),
            ("ll", 2),
            ("L", if full { 48 } else { 8 }),
            ("d", if full { 5120 } else { 512 }),
            ("f", if full { 16384 } else { 1024 }),
            ("fe", if full { 8192 } else { 512 }),
            ("H", if full { 40 } else { 4 }),
            ("G", if full { 8 } else { 2 }),
            ("dh", 128),
            ("NE", if full { 128 } else { 4 }),
            ("xl", 5),
            ("la", if full { 16 } else { 8 }),
            ("lmb", if full { 16 } else { 13 }),
            ("gcl", 1),
            ("rcl", 1),
            ("hq", 2),
            ("hv", 1),
            ("ho", 1),
            ("hgD", 1),
            ("huD", 1),
            ("hdD", 1),
            ("hr", 1),
        ] {
            if number(&p, k)? != v {
                return Err(format!("PLAN: unsupported reference parameter {k}"));
            }
        }

        let tokens = 1_u64 << number(&p, "lt")?;
        let lam = 1_u64 << number(&p, "ll")?;
        if group as u64 >= number(&p, "L")? / lam {
            return Err("PLAN: invalid group".into());
        }
        let lamm = lam / 2;
        let s2 = 1_u64 << (number(&p, "la")? - number(&p, "lt")?);

        let d = number(&p, "d")?;
        let f = number(&p, "f")?;
        let ne = number(&p, "NE")?;

        let dq = number(&p, "H")? * number(&p, "dh")?;
        let dkv = number(&p, "G")? * number(&p, "dh")?;
        let nqk = dq + dkv;
        let xl = number(&p, "xl")?;

        let mut tensors = BTreeMap::new();
        let mut off = [0_u64; 4];

        // Same order as upstream layout().
        for (name, mat, nl, cnt, j) in [
            ("g0", 0, 1, lam, f),
            ("gc", 0, 1, lam, f),
            ("s", 0, 2, lam, f),
            ("u", 0, 2, lam, f),
            ("rg", 0, 1, lam, f),
            ("ru", 0, 1, lam, f),
            ("xs", 0, xl, 2 * lam - 1, d),
            ("ro", 0, 1, lam, d),
            ("rd", 0, 1, lam, d),
            ("aw", 0, 2, lam, d),
            ("ra", 0, 2, lam, d),
            ("mw", 0, 2, lam, d),
            ("rm", 0, 2, lam, d),
            ("qkw", 0, 2, lam, nqk),
            ("rqk", 0, 2, lam, nqk),
            ("vw", 0, 2, lam, dkv),
            ("rv", 0, 1, lam, dkv),
            ("gh", 0, 2, lam, f),
            ("a", 1, 2, lam, d),
            ("m", 1, 2, lam, d),
            ("xr", 1, 2, lamm, d),
            ("lr", 2, 2, lamm, ne),
            ("rl", 2, 1, lamm, ne),
            ("sel", 2, 1, lamm, ne),
            ("sc", 2, 3, lamm, 1),
            ("row", 2, 1, 2 * lam, 99),
            ("ly", 2, 2, lamm, ne),
            ("l3", 2, 1, lamm, ne),
            ("q", 3, 2, lam, dq),
            ("kx", 3, 2, lam, dkv),
            ("v", 3, 2, lam, dkv),
            ("o", 3, 2, lam, dq),
        ] {
            let tensor = Tensor {
                off: off[mat],
                limbs: nl,
                count: cnt,
                width: j,
            };

            off[mat] = tensor.end()?;

            if tensors
                .insert(
                    name.to_string(),
                    NamedTensor {
                        matrix: mat,
                        tensor,
                    },
                )
                .is_some()
            {
                return Err("PLAN: duplicate tensor".into());
            }
        }

        let matrices = [
            Matrix::new(off[0], number(&p, "lmaf")?, number(&p, "NAf")?, tokens)?,
            Matrix::new(off[1], number(&p, "lmad")?, number(&p, "NAd")?, tokens)?,
            Matrix::new(off[2], number(&p, "lmar")?, 1, tokens)?,
            Matrix::new(off[3], number(&p, "lmq")?, 1, tokens)?,
        ];

        let border = Matrix::new(xl * d, number(&p, "lmx")?, 1, tokens)?;

        let xb = Tensor {
            off: 0,
            limbs: xl,
            count: 1,
            width: d,
        };

        // Exact point lists for the reference
        // eight-call profile, from readsZ/readsR.
        let mut allocation = Vec::new();

        for z in ["Z", "Z_V", "Y", "Z_a", "Z_b"] {
            allocation.push((format!("af@{z}"), matrices[0].filled / s2));
        }

        allocation.push(("qa@Z".to_string(), matrices[3].filled / s2));

        for z in ["Z", "Z_V", "Y"] {
            allocation.push((format!("xbI@{z}"), border.filled / s2));
        }

        if group == 0 {
            allocation.push(("xbI@Z_E".to_string(), border.filled / s2));
        }

        allocation.push(("xbO@Z".to_string(), border.filled / s2));

        for z in ["zt", "rt"] {
            allocation.push((format!("ad@{z}"), matrices[1].filled));
        }

        for z in ["zt", "P_V", "r_tV", "rt"] {
            allocation.push((format!("ar@{z}"), matrices[2].filled));
        }

        allocation.push(("qa@zt".to_string(), matrices[3].filled));

        let plane_columns = 8_u64 << (16 + 5 - number(&p, "lmb")?);

        for name in ["b-bits-0", "b-bits-1", "b-pin"] {
            allocation.push((name.to_string(), plane_columns));
        }

        let total = allocation.iter().map(|(_, n)| *n).sum::<u64>();

        let mut tables = BTreeMap::new();
        let mut order = Vec::new();
        let mut at = 0_u64;

        for (name, len) in allocation {
            let table = Table::new(at, len, total)?;

            at += len;

            if tables.insert(name.clone(), table).is_some() {
                return Err("PLAN: duplicate table".into());
            }

            order.push(name);
        }

        Ok(Self {
            tensors,
            matrices,
            border,
            xb,
            tables,
            order,
            total,
            s2,
            shared_gate_width: number(&p, "fe")? as usize,
        })
    }

    pub fn tensor(&self, name: &str) -> Result<&NamedTensor, String> {
        self.tensors
            .get(name)
            .ok_or_else(|| format!("PLAN: unknown tensor {name}"))
    }

    pub fn table(&self, name: &str) -> Result<&Table, String> {
        self.tables
            .get(name)
            .ok_or_else(|| format!("PLAN: unknown table {name}"))
    }

    pub fn validate_coverage(&self) -> Result<(), String> {
        for mat in 0..4 {
            let mut intervals = Vec::new();

            for t in self.tensors.values() {
                if t.matrix == mat {
                    intervals.push((t.tensor.off, t.tensor.end()?));
                }
            }

            intervals.sort_unstable();

            let mut at = 0_u64;

            for (first, end) in intervals {
                if first != at || end <= first {
                    return Err("PLAN: tensor gap or overlap".into());
                }

                at = end;
            }

            if at != self.matrices[mat].features {
                return Err("PLAN: incomplete matrix coverage".into());
            }
        }

        let mut at = 0_u64;

        for name in &self.order {
            let t = self.table(name)?;

            if t.first != at || t.total != self.total {
                return Err("PLAN: table gap or overlap".into());
            }

            at += t.len;
        }

        if at != self.total {
            return Err("PLAN: incomplete U3 coverage".into());
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_matrix_padding() {
        let m = Matrix::new(257, 8, 2, 64).unwrap();

        assert_eq!(m.filled, 264);
        assert_eq!(m.columns, 33);
        assert_eq!(m.rows, 256);
    }

    #[test]
    fn rejects_invalid_matrix_shapes() {
        assert!(Matrix::new(0, 8, 1, 64).is_err());

        assert!(Matrix::new(256, 5, 1, 64).is_err());

        assert!(Matrix::new(256, 8, 0, 64).is_err());

        assert!(Matrix::new(256, 25, 1, 64).is_err());
    }

    #[test]
    fn rejects_incomplete_policy() {
        assert!(ModelPlan::reference(b"lt 6\n", 0).is_err());

        assert!(ModelPlan::reference(b"lt 6\nlt 6\n", 0).is_err());

        assert!(ModelPlan::reference(b"", 2).is_err());
    }
}
