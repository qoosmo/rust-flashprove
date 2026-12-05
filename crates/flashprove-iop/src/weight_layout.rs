//! Factorized weight-table layout.
//!
//! Upstream: vf_weights_layout.h.
//! WsLay, wsClaimShape, wsEpsT,
//! wsRowPart and wsGammaAdd.
//!
//! Points are highest-bit first.

use flashprove_field::{Ext3 as E, Fp};

fn e(x: u64) -> E {
    E::from_base(Fp::from_canonical(x).unwrap())
}

fn eq(p: E, x: E) -> E {
    p * x + (E::ONE - p) * (E::ONE - x)
}

fn eq_at(p: &[E], i: usize) -> E {
    p.iter().enumerate().fold(E::ONE, |v, (j, &x)| {
        v * if (i >> (p.len() - 1 - j)) & 1 == 1 {
            x
        } else {
            E::ONE - x
        }
    })
}

fn clog(n: usize) -> usize {
    if n <= 1 {
        0
    } else {
        (usize::BITS - (n - 1).leading_zeros()) as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    E,
    A,
}

#[derive(Debug, Clone)]
pub struct Group {
    pub name: &'static str,
    pub r: usize,
    pub class: Class,
    pub high: bool,
    pub odd: usize,
    pub z: usize,
    pub taken: usize,
    pub cb0: usize,
    pub left: usize,
}

impl Group {
    pub fn new(
        name: &'static str,
        r: usize,
        class: Class,
        high: bool,
    ) -> Result<Self, &'static str> {
        if r == 0 || r > 1 << 24 {
            return Err("WEIGHT: group size");
        }

        let z = if class == Class::E {
            r.trailing_zeros() as usize
        } else {
            0
        };

        Ok(Self {
            name,
            r,
            class,
            high,
            odd: r >> z,
            z,
            taken: 0,
            cb0: 0,
            left: r,
        })
    }

    fn taken_at(&self, i: usize) -> usize {
        if self.high {
            self.z - self.taken + i
        } else {
            i
        }
    }

    fn taken_bit(&self, b: usize) -> bool {
        if self.high {
            b >= self.z - self.taken
        } else {
            b < self.taken
        }
    }
}

#[derive(Debug, Clone)]
pub struct Unit {
    pub x: u32,
    pub layer: u32,
    pub digits: usize,
    pub groups: Vec<Group>,
    pub ncb: usize,
    pub rows: usize,
    pub off: usize,
}

#[derive(Debug)]
pub struct Layout {
    pub lk: usize,
    pub rows: usize,
    pub units: Vec<Unit>,
}

#[derive(Debug, Clone)]
pub struct Shape {
    pub d_align: usize,
    pub layers: usize,
    pub d: usize,
    pub dh: usize,
    pub dkv: usize,
    pub dq: usize,
    pub f: usize,
    pub fe: usize,
    pub ne: usize,
    pub vocab: usize,
    pub embedding: bool,
}

fn eg(name: &'static str, n: usize, high: bool) -> Result<Group, &'static str> {
    Group::new(name, n, Class::E, high)
}

fn ag(name: &'static str, n: usize) -> Result<Group, &'static str> {
    Group::new(name, n, Class::A, false)
}

impl Layout {
    pub fn new(lk: usize) -> Result<Self, &'static str> {
        if !(1..=20).contains(&lk) {
            return Err("WEIGHT: lk");
        }

        Ok(Self {
            lk,
            rows: 0,
            units: Vec::new(),
        })
    }

    pub fn add(
        &mut self,
        x: u32,
        layer: u32,
        digits: usize,
        mut groups: Vec<Group>,
    ) -> Result<(), &'static str> {
        if digits == 0
            || digits > 4
            || groups.is_empty()
            || self.units.iter().any(|u| u.x == x && u.layer == layer)
        {
            return Err("WEIGHT: unit shape");
        }

        let mut cb = 0;
        let mut rows = digits;

        for g in &mut groups {
            let available = self.lk - cb;

            g.taken = match g.class {
                Class::E => g.z.min(available),
                Class::A => {
                    let c = clog(g.r);
                    if c <= available {
                        c
                    } else {
                        0
                    }
                }
            };

            g.cb0 = cb;
            cb += g.taken;

            g.left = match g.class {
                Class::E => g.r >> g.taken,
                Class::A => {
                    if g.taken > 0 {
                        1
                    } else {
                        g.r
                    }
                }
            };

            rows = rows.checked_mul(g.left).ok_or("WEIGHT: rows overflow")?;

            if rows > 1 << 22 {
                return Err("WEIGHT: row limit");
            }
        }

        let next = self
            .rows
            .checked_add(rows)
            .ok_or("WEIGHT: layout overflow")?;

        if next > 1 << 22 {
            return Err("WEIGHT: layout limit");
        }

        self.units.push(Unit {
            x,
            layer,
            digits,
            groups,
            ncb: cb,
            rows,
            off: self.rows,
        });

        self.rows = next;

        Ok(())
    }

    pub fn build(s: &Shape, lk: usize) -> Result<Self, &'static str> {
        if s.layers == 0 || s.layers > 4096 || !matches!(s.d_align, 32 | 2048) {
            return Err("WEIGHT: model shape");
        }

        let mut out = Self::new(lk)?;

        for l in 0..s.layers {
            let l = l as u32;

            out.add(
                0,
                l,
                2,
                vec![ag("hd", 64)?, ag("cd", s.dh)?, eg("kk", s.d, false)?],
            )?;

            out.add(1, l, 2, vec![eg("kk", s.d, false)?, eg("x", s.dkv, true)?])?;

            out.add(2, l, 2, vec![eg("kk", s.dq, false)?, eg("x", s.d, true)?])?;

            let moe = s.ne > 0 && l % 2 == 1;

            if !moe {
                for x in [3, 4] {
                    out.add(x, l, 2, vec![eg("kk", s.d, false)?, eg("x", s.f, true)?])?;
                }

                out.add(9, l, 2, vec![eg("kk", s.f, false)?, eg("x", s.d, true)?])?;
            } else {
                for x in [5, 6] {
                    out.add(x, l, 2, vec![eg("kk", s.d, false)?, eg("x", s.fe, true)?])?;
                }

                for x in [7, 8] {
                    out.add(
                        x,
                        l,
                        2,
                        vec![
                            eg("kk", s.d, false)?,
                            eg("e", s.ne, false)?,
                            eg("x", s.fe, true)?,
                        ],
                    )?;
                }

                out.add(9, l, 2, vec![eg("kk", s.fe, false)?, eg("x", s.d, true)?])?;

                out.add(
                    10,
                    l,
                    2,
                    vec![
                        eg("kk", s.fe, false)?,
                        eg("e", s.ne, false)?,
                        eg("x", s.d, true)?,
                    ],
                )?;

                out.add(11, l, 2, vec![eg("kk", s.d, false)?, eg("x", s.ne, true)?])?;
            }
        }

        if s.embedding {
            out.add(
                12,
                s.layers as u32,
                4,
                vec![ag("v", s.vocab)?, eg("x", s.d, true)?],
            )?;

            out.add(
                13,
                s.layers as u32,
                2,
                vec![ag("x", s.vocab)?, eg("kk", s.d, false)?],
            )?;
        }

        out.rows = out.rows.div_ceil(s.d_align) * s.d_align;

        if out.rows > 1 << 22 {
            return Err("WEIGHT: padded rows");
        }

        Ok(out)
    }

    pub fn unit(&self, x: u32, layer: u32) -> Result<usize, &'static str> {
        self.units
            .iter()
            .position(|u| u.x == x && u.layer == layer)
            .ok_or("WEIGHT: unknown unit")
    }
}

#[derive(Debug, Clone)]
pub enum Factor {
    E { hv: Vec<E>, pt: Vec<E> },
    A(Vec<E>),
}

#[derive(Debug, Clone)]
pub struct Claim {
    pub unit: usize,
    pub factors: Vec<Factor>,
}

#[derive(Debug)]
pub struct Reduced {
    pub unit: usize,
    pub ka: E,
    pub row_factors: Vec<Vec<E>>,
}

impl Claim {
    pub fn validate(&self, lay: &Layout) -> Result<(), &'static str> {
        let u = lay
            .units
            .get(self.unit)
            .ok_or("WEIGHT: invalid claim unit")?;

        if self.factors.len() != u.groups.len() {
            return Err("WEIGHT: factor count");
        }

        for (f, g) in self.factors.iter().zip(&u.groups) {
            match f {
                Factor::E { hv, pt }
                    if g.class == Class::E && hv.len() == g.odd && pt.len() == g.z => {}

                Factor::A(v) if g.class == Class::A && v.len() == g.r => {}

                _ => return Err("WEIGHT: factor shape"),
            }
        }

        Ok(())
    }

    pub fn reduce(&self, lay: &Layout, rm: &[E], rho: E) -> Result<Reduced, &'static str> {
        self.validate(lay)?;

        if rm.len() != lay.lk {
            return Err("WEIGHT: merge point");
        }

        let u = &lay.units[self.unit];

        let col = |b: usize| rm[lay.lk - 1 - b];

        let mut ka = rho;
        let mut row_factors = Vec::new();

        for (g, f) in u.groups.iter().zip(&self.factors) {
            match f {
                Factor::E { hv, pt } => {
                    for i in 0..g.taken {
                        ka *= eq(pt[g.z - 1 - g.taken_at(i)], col(g.cb0 + i));
                    }

                    let pl: Vec<_> = (0..g.z)
                        .rev()
                        .filter(|&b| !g.taken_bit(b))
                        .map(|b| pt[g.z - 1 - b])
                        .collect();

                    let n = 1 << pl.len();

                    let mut rf = Vec::new();

                    for &h in hv {
                        for lo in 0..n {
                            rf.push(h * eq_at(&pl, lo));
                        }
                    }

                    row_factors.push(rf);
                }

                Factor::A(av) => {
                    if g.taken == 0 {
                        row_factors.push(av.clone());
                    } else {
                        let p: Vec<_> = (0..g.taken).rev().map(|i| col(g.cb0 + i)).collect();

                        let v = av
                            .iter()
                            .enumerate()
                            .fold(E::ZERO, |a, (i, &v)| a + v * eq_at(&p, i));

                        ka *= v;

                        row_factors.push(vec![E::ONE]);
                    }
                }
            }
        }

        for b in u.ncb..lay.lk {
            ka *= E::ONE - col(b);
        }

        Ok(Reduced {
            unit: self.unit,
            ka,
            row_factors,
        })
    }
}

impl Reduced {
    pub fn accumulate(&self, lay: &Layout, gamma: &mut [E]) -> Result<(), &'static str> {
        let u = lay.units.get(self.unit).ok_or("WEIGHT: reduced unit")?;

        if gamma.len() != lay.rows
            || self.row_factors.len() != u.groups.len()
            || u.off + u.rows > gamma.len()
        {
            return Err("WEIGHT: gamma geometry");
        }

        let mut v = Vec::new();
        let mut s = self.ka;

        for _ in 0..u.digits {
            v.push(s);
            s *= e(256);
        }

        for (rf, g) in self.row_factors.iter().zip(&u.groups).rev() {
            if rf.len() != g.left {
                return Err("WEIGHT: row factor width");
            }

            let mut next = Vec::new();

            for a in v {
                for &b in rf {
                    next.push(a * b);
                }
            }

            v = next;
        }

        if v.len() != u.rows {
            return Err("WEIGHT: reduced row count");
        }

        for (y, w) in v.into_iter().enumerate() {
            gamma[u.off + y] += w;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_e_split_low() {
        let mut l = Layout::new(2).unwrap();

        l.add(0, 0, 2, vec![eg("kk", 12, false).unwrap()]).unwrap();

        let g = &l.units[0].groups[0];

        assert_eq!(g.odd, 3);
        assert_eq!(g.z, 2);
        assert_eq!(g.taken, 2);
        assert_eq!(g.left, 3);
        assert_eq!(l.rows, 6);
    }

    #[test]
    fn exact_e_split_high() {
        let mut l = Layout::new(1).unwrap();

        l.add(0, 0, 2, vec![eg("x", 12, true).unwrap()]).unwrap();

        let c = Claim {
            unit: 0,
            factors: vec![Factor::E {
                hv: vec![e(2), e(3), e(4)],
                pt: vec![e(5), e(7)],
            }],
        };

        let r = c.reduce(&l, &[e(11)], E::ONE).unwrap();

        assert_eq!(r.ka, eq(e(5), e(11)));

        assert_eq!(r.row_factors[0][1], e(2) * e(7));

        assert_eq!(r.row_factors[0][2], e(3) * (E::ONE - e(7)));
    }

    #[test]
    fn class_a_column_evaluation() {
        let mut l = Layout::new(2).unwrap();

        l.add(0, 0, 2, vec![ag("hd", 3).unwrap()]).unwrap();

        let v = vec![e(3), e(5), e(7)];

        let c = Claim {
            unit: 0,
            factors: vec![Factor::A(v.clone())],
        };

        let p = [e(11), e(13)];

        let r = c.reduce(&l, &p, e(17)).unwrap();

        let expected = v
            .iter()
            .enumerate()
            .fold(E::ZERO, |a, (i, &x)| a + x * eq_at(&p, i));

        assert_eq!(r.ka, e(17) * expected);

        assert_eq!(r.row_factors[0], vec![E::ONE]);
    }

    #[test]
    fn unused_columns_are_zero_padded() {
        let mut l = Layout::new(3).unwrap();

        l.add(0, 0, 2, vec![eg("x", 2, false).unwrap()]).unwrap();

        let c = Claim {
            unit: 0,
            factors: vec![Factor::E {
                hv: vec![E::ONE],
                pt: vec![e(3)],
            }],
        };

        let p = [e(5), e(7), e(11)];

        let r = c.reduce(&l, &p, E::ONE).unwrap();

        assert_eq!(r.ka, eq(e(3), e(11)) * (E::ONE - e(5)) * (E::ONE - e(7)));
    }

    #[test]
    fn exact_digit_and_group_order() {
        let mut l = Layout::new(1).unwrap();

        l.add(
            0,
            0,
            2,
            vec![eg("kk", 2, false).unwrap(), ag("x", 3).unwrap()],
        )
        .unwrap();

        let c = Claim {
            unit: 0,
            factors: vec![
                Factor::E {
                    hv: vec![E::ONE],
                    pt: vec![E::ONE],
                },
                Factor::A(vec![e(2), e(3), e(5)]),
            ],
        };

        let r = c.reduce(&l, &[E::ONE], E::ONE).unwrap();

        let mut g = vec![E::ZERO; l.rows];

        r.accumulate(&l, &mut g).unwrap();

        assert_eq!(g, vec![e(2), e(3), e(5), e(512), e(768), e(1280),]);
    }

    #[test]
    fn reduced_equals_direct_full_columns() {
        let mut l = Layout::new(2).unwrap();

        l.add(
            0,
            0,
            2,
            vec![eg("kk", 4, false).unwrap(), ag("x", 3).unwrap()],
        )
        .unwrap();

        let p = [e(7), e(11)];
        let pt = [e(13), e(17)];
        let av = [e(19), e(23), e(29)];

        let c = Claim {
            unit: 0,
            factors: vec![
                Factor::E {
                    hv: vec![E::ONE],
                    pt: pt.to_vec(),
                },
                Factor::A(av.to_vec()),
            ],
        };

        let r = c.reduce(&l, &p, e(31)).unwrap();

        let mut gamma = vec![E::ZERO; l.rows];

        r.accumulate(&l, &mut gamma).unwrap();

        for y in 0..l.rows {
            let digit = e(256_u64.pow((y / 3) as u32));

            let direct = (0..4)
                .map(|c| e(31) * digit * av[y % 3] * eq_at(&pt, c) * eq_at(&p, c))
                .fold(E::ZERO, |a, b| a + b);

            assert_eq!(gamma[y], direct);
        }
    }

    #[test]
    fn malformed_factors_rejected() {
        let mut l = Layout::new(2).unwrap();

        l.add(0, 0, 2, vec![eg("kk", 4, false).unwrap()]).unwrap();

        let c = Claim {
            unit: 0,
            factors: vec![Factor::A(vec![E::ONE; 4])],
        };

        assert!(c.reduce(&l, &[E::ONE; 2], E::ONE).is_err());
    }
}
