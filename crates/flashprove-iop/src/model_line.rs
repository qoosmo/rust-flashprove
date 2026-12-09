//! Model-specific LINE expressions.
//! Source: pinned vf_layers_check.inc.
//!
//! Reference profile: five residual limbs,
//! GCL=RCL=1, MoE enabled.
//! Includes the five-limb ROW lookup.

use flashprove_field::{Ext3 as E, Fp};

use crate::hidden::Affine;
use crate::lookup_u3::U3Equation as A;
use crate::model_access::{self, LayerScales};
use crate::model_plan::ModelPlan;

fn e(n: u64) -> E {
    E::from_base(Fp::from_canonical(n).unwrap())
}

fn pw(k: u32) -> E {
    e(1_u64 << k)
}

fn constant(x: E) -> A {
    A::new(Affine::constant(x))
}

fn scale(mut a: A, x: E) -> A {
    a.hidden = scaled_hidden(&a.hidden, x);

    for v in a.entries.values_mut() {
        *v *= x;
    }

    a.entries.retain(|_, v| *v != E::ZERO);

    a
}

fn scaled_hidden(a: &Affine, x: E) -> Affine {
    let mut b = Affine::default();
    b.add_scaled(a, x);
    b
}

fn add(mut a: A, b: A) -> A {
    a.add_scaled(&b, E::ONE);
    a
}

fn sub(mut a: A, b: A) -> A {
    a.add_scaled(&b, E::ZERO - E::ONE);
    a
}

fn sum(w: &[E]) -> E {
    w.iter().copied().fold(E::ZERO, |a, b| a + b)
}

pub fn site(w: E, q: A, k: u32, form: u32, r: A) -> Result<A, String> {
    let max = match form {
        0 => 16,
        1 => 24,
        2 => 32,
        _ => return Err("LINE: invalid SITE form".into()),
    };

    if k == 0 || k > max {
        return Err("LINE: invalid SITE shift".into());
    }

    let mut v = scale(
        sub(constant(w * pw(k - 1)), scale(q, pw(k))),
        pw(16_u32.saturating_sub(k)),
    );

    if form != 0 {
        let o = if form == 1 { 128 } else { 32896 };

        v = sub(v, scale(add(constant(e(o) * w), r), pw(16)));
    }

    Ok(v)
}

pub fn high(w: E, r: A, k: u32, form: u32) -> Result<A, String> {
    let (top, o) = match form {
        1 => (24, 128),
        2 => (32, 32896),
        _ => return Err("LINE: invalid HIGH form".into()),
    };

    if k == 0 || k > top {
        return Err("LINE: invalid HIGH shift".into());
    }

    Ok(scale(add(constant(e(o) * w), r), pw(top - k.max(16))))
}

pub struct LineContext<'a> {
    pub plan: &'a ModelPlan,
    pub scales: &'a LayerScales,
    pub group: usize,
}

impl LineContext<'_> {
    fn table_name(&self, x: &str, p: &str) -> Result<String, String> {
        let t = self.plan.tensor(x)?;

        Ok(format!("{}@{}", ["af", "ad", "ar", "qa"][t.matrix], p))
    }

    fn long(&self, x: &str, lam: u64, j: u64) -> Result<A, String> {
        let t = self.plan.tensor(x)?;

        Ok(model_access::long(
            self.plan.table(&self.table_name(x, "Z")?)?,
            &t.tensor,
            lam,
            j,
            self.plan.s2,
        )?)
    }

    fn short(&self, x: &str, lam: u64, j: u64) -> Result<A, String> {
        let t = self.plan.tensor(x)?;

        Ok(model_access::short(
            self.plan.table(&self.table_name(x, "zt")?)?,
            &t.tensor,
            lam,
            j,
        )?)
    }

    fn sl(&self, x: &str, lam: u64, wh: &[E], a: usize, b: usize, x0: usize) -> Result<A, String> {
        let s2 = self.plan.s2 as usize;

        if a > b || a < x0 || a % s2 != 0 || b % s2 != 0 || x0 % s2 != 0 || b / s2 > wh.len() {
            return Err("LINE: slice geometry".into());
        }

        let mut out = constant(E::ZERO);

        for (j, &w) in wh.iter().enumerate().take(b / s2).skip(a / s2) {
            out.add_scaled(&self.long(x, lam, (j - x0 / s2) as u64)?, w);
        }

        Ok(out)
    }

    fn wl(&self, x: &str, lam: u64, wh: &[E]) -> Result<A, String> {
        let t = self.plan.tensor(x)?;

        Ok(model_access::weighted_long(
            self.plan.table(&self.table_name(x, "Z")?)?,
            &t.tensor,
            lam,
            wh,
            self.plan.s2,
        )?)
    }

    fn ws(&self, x: &str, lam: u64, ew: &[E]) -> Result<A, String> {
        let t = self.plan.tensor(x)?;

        if ew.len() as u64 != t.tensor.width {
            return Err("LINE: short weight shape".into());
        }

        let mut out = constant(E::ZERO);

        for (j, &w) in ew.iter().enumerate() {
            out.add_scaled(&self.short(x, lam, j as u64)?, w);
        }

        Ok(out)
    }

    fn stream(&self, sg: u64, wh: &[E]) -> Result<A, String> {
        if sg > 8 {
            return Err("LINE: stream instance".into());
        }

        if sg == 0 || sg == 8 {
            return Ok(model_access::weighted_long(
                self.plan.table(if sg == 0 { "xbI@Z" } else { "xbO@Z" })?,
                &self.plan.xb,
                0,
                wh,
                self.plan.s2,
            )?);
        }

        self.wl("xs", sg - 1, wh)
    }

    pub fn line(&self, sn: &str, lam: u64, ew: &[E], wh: &[E]) -> Result<A, String> {
        if lam >= 4 || self.group >= self.scales.layers() / 4 || ew.is_empty() {
            return Err("LINE: layer geometry".into());
        }

        let l = self.group * 4 + lam as usize;
        let moe = lam % 2 == 1;
        let lm = lam / 2;
        let w = sum(ew);

        let s = |x: &str| self.wl(x, lam, wh);

        let kq = self.scales.kl(l, 0)?;
        let kk = self.scales.kl(l, 1)?;
        let kv = self.scales.kl(l, 2)?;
        let ko = self.scales.kl(l, 3)?;
        let kd = self.scales.kl(l, 6)?;

        let fc = pw(15) + pw(39);

        match sn {
            "G" | "U" | "GH" | "UH" => {
                let up = sn == "U" || sn == "UH";
                let hi = sn == "GH" || sn == "UH";
                let rh = if up { "ru" } else { "rg" };

                let width = self.plan.tensor(rh)?.tensor.width as usize;
                let shared = self.plan.shared_gate_width;
                if ew.len() != width || shared > width {
                    return Err("LINE: gate width".into());
                }

                let mut out = constant(E::ZERO);

                let ranges = if moe {
                    vec![
                        (0, shared, self.scales.kl(l, if up { 5 } else { 4 })?),
                        (
                            shared,
                            width,
                            self.scales.kl_moe(l, if up { 2 } else { 1 })?,
                        ),
                    ]
                } else {
                    vec![(0, width, self.scales.kl(l, if up { 5 } else { 4 })?)]
                };

                for (a, b, k) in ranges {
                    let wb = sum(&ew[a..b]);

                    let r = self.sl(rh, lam, wh, a, b, 0)?;

                    let form = if hi {
                        high(wb, r, k, 1)?
                    } else {
                        let q = if up {
                            self.sl("u", lam, wh, a, b, 0)?
                        } else {
                            add(
                                self.sl("g0", lam, wh, a, b, 0)?,
                                scale(self.sl("gh", lam, wh, a, b, 0)?, e(256)),
                            )
                        };

                        site(wb, q, k, 1, r)?
                    };

                    out.add_scaled(&form, E::ONE);
                }

                Ok(out)
            }

            "UT" => Ok(add(s("u")?, constant(pw(15) * w))),

            "QK" | "QKH" => {
                let query = self.plan.tensor("q")?.tensor.width as usize;
                let total = self.plan.tensor("qkw")?.tensor.width as usize;
                if ew.len() != total {
                    return Err("LINE: QK width".into());
                }

                let mut out = constant(E::ZERO);

                for (a, b, k) in [(0, query, kq), (query, total, kk)] {
                    let wb = sum(&ew[a..b]);

                    let r = self.sl("rqk", lam, wh, a, b, 0)?;

                    let v = if sn == "QK" {
                        site(wb, self.sl("qkw", lam, wh, a, b, 0)?, k, 2, r)?
                    } else {
                        high(wb, r, k, 2)?
                    };

                    out.add_scaled(&v, E::ONE);
                }

                Ok(out)
            }

            "N1" | "N2" => {
                let n1 = sn == "N1";

                site(
                    w,
                    s(if n1 { "aw" } else { "mw" })?,
                    self.scales.kl(l, if n1 { 8 } else { 10 })?,
                    2,
                    s(if n1 { "ra" } else { "rm" })?,
                )
            }

            "N1H" | "N2H" => {
                let n1 = sn == "N1H";

                high(
                    w,
                    s(if n1 { "ra" } else { "rm" })?,
                    self.scales.kl(l, if n1 { 8 } else { 10 })?,
                    2,
                )
            }

            "O" | "D" => {
                let sg = 2 * lam + if sn == "O" { 0 } else { 1 };

                site(
                    w,
                    sub(self.stream(sg + 1, wh)?, self.stream(sg, wh)?),
                    if sn == "O" { ko } else { kd },
                    1,
                    s(if sn == "O" { "ro" } else { "rd" })?,
                )
            }

            "V" => site(w, s("vw")?, kv, 1, s("rv")?),

            "OH" => high(w, s("ro")?, ko, 1),
            "DH" => high(w, s("rd")?, kd, 1),
            "VH" => high(w, s("rv")?, kv, 1),

            "CN1" | "CN2" => {
                let n1 = sn == "CN1";

                Ok(add(
                    add(
                        s(if n1 { "aw" } else { "mw" })?,
                        scale(self.ws(if n1 { "a" } else { "m" }, lam, ew)?, pw(28)),
                    ),
                    constant(w * fc),
                ))
            }

            "CQK" => {
                let query = self.plan.tensor("q")?.tensor.width as usize;
                let total = self.plan.tensor("qkw")?.tensor.width as usize;
                Ok(add(
                    add(
                        s("qkw")?,
                        scale(
                            add(
                                self.sl("q", lam, wh, 0, query, 0)?,
                                self.sl("kx", lam, wh, query, total, query)?,
                            ),
                            pw(28),
                        ),
                    ),
                    constant(w * fc),
                ))
            }

            "CV" => Ok(add(add(s("vw")?, scale(s("v")?, pw(28))), constant(w * fc))),

            "F" => Ok(add(
                add(
                    add(s("g0")?, scale(s("gc")?, e(256))),
                    scale(s("s")?, pw(28)),
                ),
                constant(w * (pw(15) + pw(40))),
            )),

            "G0" => Ok(add(s("g0")?, constant(w * e(128)))),

            "CG" => Ok(add(
                add(s("gh")?, scale(s("gc")?, pw(28))),
                constant(w * (e(49152) + pw(35) + pw(40))),
            )),

            "ROW" => crate::model_norm::row_lookup(self.plan, lam, ew),

            "XR" | "LR" | "LT" | "DD" | "LH" | "SEL" | "MR" | "L3" | "CLR" => {
                if !moe {
                    return Err("LINE: inactive MoE layer".into());
                }

                match sn {
                    "XR" => Ok(sub(
                        constant(w * pw(15)),
                        scale(self.ws("xr", lm, ew)?, pw(16)),
                    )),

                    "LR" => {
                        let q = add(scale(self.ws("ly", lm, ew)?, e(8)), self.ws("l3", lm, ew)?);

                        site(w, q, self.scales.kl_moe(l, 0)?, 1, self.ws("rl", lm, ew)?)
                    }

                    "LT" => Ok(scale(
                        add(self.ws("lr", lm, ew)?, constant(w * pw(14))),
                        e(2),
                    )),

                    "DD" => {
                        if ew.len() as u64 != self.plan.tensor("lr")?.tensor.width {
                            return Err("LINE: DD width".into());
                        }

                        let mut out = constant(E::ZERO);
                        let mut tail = constant(E::ZERO);

                        for (x, &wx) in ew.iter().enumerate().rev() {
                            out.add_scaled(
                                &add(self.short("lr", lm, x as u64)?, tail.clone()),
                                E::ZERO - wx,
                            );

                            tail = add(tail, self.short("sel", lm, x as u64)?);
                        }

                        Ok(out)
                    }

                    "LH" => high(w, self.ws("rl", lm, ew)?, self.scales.kl_moe(l, 0)?, 1),

                    "SEL" => Ok(scale(self.ws("sel", lm, ew)?, e(128))),

                    "MR" => Ok(add(
                        constant(w * pw(14)),
                        scale(self.ws("sc", lm, ew)?, pw(17)),
                    )),

                    "L3" => Ok(scale(self.ws("l3", lm, ew)?, e(32))),

                    "CLR" => Ok(add(
                        add(
                            self.ws("ly", lm, ew)?,
                            scale(sub(self.ws("lr", lm, ew)?, self.ws("l3", lm, ew)?), pw(25)),
                        ),
                        constant(w * fc),
                    )),

                    _ => unreachable!(),
                }
            }

            _ => Err(format!("LINE: unknown segment {sn}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_exact_coefficients() {
        let mut q = constant(E::ZERO);
        q.add_entry(7, E::ONE);

        let mut r = constant(E::ZERO);
        r.add_entry(8, E::ONE);

        let a = site(E::ONE, q, 9, 1, r).unwrap();

        assert_eq!(a.entries[&7], E::ZERO - pw(16));

        assert_eq!(a.entries[&8], E::ZERO - pw(16));

        assert_eq!(a.hidden.constant, pw(15) - e(128) * pw(16));
    }

    #[test]
    fn high_exact_coefficients() {
        let mut r = constant(E::ZERO);
        r.add_entry(8, E::ONE);

        let a = high(E::ONE, r, 29, 2).unwrap();

        assert_eq!(a.entries[&8], e(8));

        assert_eq!(a.hidden.constant, e(32896 * 8));
    }

    #[test]
    fn malformed_shifts_rejected() {
        assert!(site(E::ONE, constant(E::ZERO), 0, 1, constant(E::ZERO)).is_err());

        assert!(high(E::ONE, constant(E::ZERO), 25, 1).is_err());

        assert!(high(E::ONE, constant(E::ZERO), 9, 0).is_err());
    }
}
