//! Attention-specific sparse U3 evaluations.
//!
//! Upstream:
//! verifier/src/vf_attention_check.h:
//! U3at, plane, shV, XL, overG.
//!
//! Revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! These functions construct linear forms.
//! They do not discharge committed evaluations.

use std::collections::BTreeMap;

use flashprove_field::{Ext3 as E, Fp};

use flashprove_iop::hidden::Affine;
use flashprove_iop::lookup_tables::eq_table;
use flashprove_iop::lookup_u3::U3Equation;

use crate::attention_lookup::PublicAttention;
use crate::attention_settlement::A0Settlement;
use crate::attention_smallness::Allocation;

fn e(x: u64) -> E {
    E::from_base(Fp::from_canonical(x).unwrap())
}

fn empty() -> U3Equation {
    U3Equation::new(Affine::default())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Table {
    pub first: usize,
    pub length: usize,
}

#[derive(Debug)]
pub struct Tables {
    entries: BTreeMap<String, Table>,
    pub(crate) total: usize,
    pub(crate) geometry: ProjectionGeometry,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ProjectionGeometry {
    pub(crate) layers: usize,
    pub(crate) heads: usize,
    pub(crate) kv_heads: usize,
    pub(crate) lt: usize,
    pub(crate) lgk: usize,
    pub(crate) ldh: usize,
    pub(crate) lb: usize,
    score_bits: usize,
    feature_bits: usize,
}

impl ProjectionGeometry {
    fn from_attention(public: &PublicAttention) -> Result<Self, String> {
        let g = &public.geometry;
        let feature_bits = public
            .read_bits
            .checked_sub(g.lt as usize)
            .ok_or("A0 U3: feature block width")?;
        if feature_bits > g.ldh as usize {
            return Err("A0 U3: feature block exceeds head".into());
        }
        Ok(Self {
            layers: g.shifts.len(),
            heads: g.heads as usize,
            kv_heads: 1 << g.lgk,
            lt: g.lt as usize,
            lgk: g.lgk as usize,
            ldh: g.ldh as usize,
            lb: g.lb as usize,
            score_bits: public.score_bits,
            feature_bits,
        })
    }

    pub(crate) fn tensors(self) -> [Tensor; 6] {
        let dq = self.heads << self.ldh;
        let dkv = self.kv_heads << self.ldh;
        let q_end = 2 * self.layers * dq;
        let k_end = q_end + 2 * self.layers * dkv;
        let v_end = k_end + 2 * self.layers * dkv;
        [
            Tensor {
                offset: 0,
                limbs: 2,
                features: dq,
            },
            Tensor {
                offset: q_end,
                limbs: 2,
                features: dkv,
            },
            Tensor {
                offset: k_end,
                limbs: 2,
                features: dkv,
            },
            Tensor {
                offset: v_end,
                limbs: 2,
                features: dq,
            },
            Tensor {
                offset: 0,
                limbs: 1,
                features: dq,
            },
            Tensor {
                offset: self.layers * dq,
                limbs: 1,
                features: dq,
            },
        ]
    }
}

impl Tables {
    fn from_allocation(
        allocation: &Allocation,
        geometry: ProjectionGeometry,
    ) -> Result<Self, String> {
        if allocation.functions.is_empty() || allocation.total == 0 {
            return Err("A0 U3: empty allocation".into());
        }

        let mut entries = BTreeMap::new();

        let functions = &allocation.functions;

        let mut next = 0;

        for (i, f) in functions.iter().enumerate() {
            let end = functions.get(i + 1).map_or(allocation.total, |g| g.first);

            if f.first != next || end <= f.first || end > allocation.total {
                return Err("A0 U3: invalid table interval".into());
            }

            let table = Table {
                first: f.first,
                length: end - f.first,
            };

            if entries.insert(f.name.clone(), table).is_some() {
                return Err("A0 U3: duplicate table".into());
            }

            next = end;
        }

        if next != allocation.total {
            return Err("A0 U3: incomplete allocation".into());
        }

        Ok(Self {
            entries,
            total: next,
            geometry,
        })
    }

    pub fn table(&self, name: &str) -> Result<Table, String> {
        self.entries
            .get(name)
            .copied()
            .ok_or_else(|| format!("A0 U3: unknown table {name}"))
    }

    pub fn entry(&self, name: &str, local: usize) -> Result<U3Equation, String> {
        let t = self.table(name)?;

        if local >= t.length {
            return Err(format!(
                "A0 U3: table bounds {name} index={local} length={}",
                t.length,
            ));
        }

        let index = t.first.checked_add(local).ok_or("A0 U3: index overflow")?;

        if index >= self.total {
            return Err("A0 U3: global bounds".into());
        }

        let mut out = empty();

        out.add_entry(index as u64, E::ONE);

        Ok(out)
    }
}

/// Mirrors upstream plane().
pub fn plane(
    tables: &Tables,
    name: &str,
    x: usize,
    layer: usize,
    head: usize,
    point: &[E],
    diagonal: bool,
) -> Result<U3Equation, String> {
    let g = tables.geometry;
    let layers = g.layers;
    let ha = g.heads / g.kv_heads;
    let nm = g.lgk + 2 * g.lt - 1;
    let nd = g.lgk + g.lt + g.lb;
    let lms = g.score_bits;

    let nb = if diagonal { nd } else { nm };

    if x >= 5 || layer >= layers || head >= ha || point.len() != nb || lms > nb {
        return Err("A0 U3: plane geometry".into());
    }

    let offset = if diagonal {
        5 * layers * ha * (1_usize << nm)
    } else {
        0
    };

    let a0 = offset + (((x * layers + layer) * ha + head) << nb);

    let high = eq_table(&point[..nb - lms])?;

    let mut out = empty();

    for (hi, &w) in high.iter().enumerate() {
        let index = (a0 >> lms) + hi;

        out.add_scaled(&tables.entry(name, index)?, w);
    }

    Ok(out)
}

/// Byte-plane reconstruction.
///
/// Mirrors shV(t, OFF, nl, J, lam, j).
pub fn shv(
    tables: &Tables,
    name: &str,
    offset: usize,
    limbs: usize,
    features: usize,
    layer: usize,
    feature: usize,
) -> Result<U3Equation, String> {
    let layers = tables.geometry.layers;

    if !(1..=4).contains(&limbs) || features == 0 || layer >= layers || feature >= features {
        return Err("A0 U3: shV geometry".into());
    }

    let mut out = empty();

    let mut scale = E::ONE;

    for limb in 0..limbs {
        let index = offset + (limb * layers + layer) * features + feature;

        out.add_scaled(&tables.entry(name, index)?, scale);

        scale *= e(256);
    }

    Ok(out)
}

#[derive(Debug, Clone, Copy)]
pub struct Tensor {
    pub offset: usize,
    pub limbs: usize,
    pub features: usize,
}

pub const Q: Tensor = Tensor {
    offset: 0,
    limbs: 2,
    features: 512,
};

pub const K: Tensor = Tensor {
    offset: 4096,
    limbs: 2,
    features: 256,
};

pub const V: Tensor = Tensor {
    offset: 6144,
    limbs: 2,
    features: 256,
};

pub const O: Tensor = Tensor {
    offset: 8192,
    limbs: 2,
    features: 512,
};

pub const RH: Tensor = Tensor {
    offset: 0,
    limbs: 1,
    features: 512,
};

pub const RHP: Tensor = Tensor {
    offset: 2048,
    limbs: 1,
    features: 512,
};

/// Long projection on feature blocks.
///
/// The low feature-block coordinates were
/// already absorbed into the functional phi.
pub fn xl(
    tables: &Tables,
    name: &str,
    tensor: Tensor,
    layer: usize,
    head: usize,
    zc: &[E],
) -> Result<U3Equation, String> {
    let g = tables.geometry;
    let dh = 1 << g.ldh;
    let s2 = 1 << g.feature_bits;
    let layers = g.layers;

    if layer >= layers
        || tensor.limbs == 0
        || tensor.limbs > 2
        || tensor.features == 0
        || tensor.features % dh != 0
        || tensor.offset % s2 != 0
        || head >= tensor.features / dh
        || zc.len() != g.ldh
    {
        return Err("A0 U3: XL geometry".into());
    }

    let high = eq_table(&zc[..g.ldh - g.feature_bits])?;

    let j0 = head * dh;

    let mut out = empty();

    for (ch, &w) in high.iter().enumerate() {
        let mut scale = E::ONE;

        for limb in 0..tensor.limbs {
            let cell = tensor.offset + (limb * layers + layer) * tensor.features + j0;

            let index = cell / s2 + ch;

            out.add_scaled(&tables.entry(name, index)?, w * scale);

            scale *= e(256);
        }
    }

    Ok(out)
}

/// Weighted aggregation over the two
/// key/value heads of this fixture.
pub fn over_g<F>(point: &[E], mut form: F) -> Result<U3Equation, String>
where
    F: FnMut(usize) -> Result<U3Equation, String>,
{
    if point.len() != 1 {
        return Err("A0 U3: head geometry".into());
    }

    let weights = eq_table(point)?;

    let mut out = empty();

    for (g, &w) in weights.iter().enumerate() {
        out.add_scaled(&form(g)?, w);
    }

    Ok(out)
}

pub fn bind(value: &Affine, form: &U3Equation) -> U3Equation {
    let mut out = U3Equation::new(value.clone());

    out.add_scaled(form, E::ZERO - E::ONE);

    out
}

pub struct A0U3 {
    pub settlement: A0Settlement,
    pub tables: Tables,
    pub plane_rows: Vec<U3Equation>,
}

pub fn run(settlement: A0Settlement) -> Result<A0U3, String> {
    let context = settlement
        .bound
        .digits
        .small
        .reads
        .maxima
        .values
        .scores
        .attention
        .lookup
        .context;

    let small = &settlement.bound.digits.small;

    let scores = &small.reads.maxima.values.scores;
    let geometry = ProjectionGeometry::from_attention(&scores.attention.lookup.public)?;
    let tables = Tables::from_allocation(&small.allocation, geometry)?;

    if tables.entries.len() != 24 {
        return Err("A0 U3: reference table inventory".into());
    }

    // Exercise the real record-plane points.
    //
    // Order: RM, RD, FM, FD.
    //
    // Their hidden values were received
    // before the score sumchecks.
    let mut plane_rows = Vec::new();
    let trace_planes = std::env::var_os("FP_MIG01_A0_U3_TRACE").is_some();

    for pc in &scores.planes {
        use flashprove_iop::attention_forest::Segment;

        let diagonal = match pc.segment {
            Segment::RD | Segment::FD => true,
            Segment::RM | Segment::FM => false,
            _ => return Err("A0 U3: unexpected plane segment".into()),
        };

        if pc.pieces.len() != geometry.layers * geometry.heads / geometry.kv_heads {
            return Err("A0 U3: plane piece inventory".into());
        }

        for x in 0..pc.planes {
            let mut row = U3Equation::new(pc.value(x)?);

            for piece in &pc.pieces {
                let form = plane(
                    &tables,
                    "as@zx",
                    x,
                    piece.layer,
                    piece.head as usize,
                    &pc.point,
                    diagonal,
                )?;

                row.add_scaled(&form, E::ZERO - piece.weight);
            }

            if row.entries.is_empty() {
                return Err("A0 U3: empty plane binding".into());
            }

            println!(
                "{}_U3_PLANE segment={:?} plane={} slot={} entries={}",
                context.name(),
                pc.segment,
                x,
                pc.first_slot + x as u32,
                row.entries.len(),
            );

            if trace_planes {
                let slot = pc.first_slot + x as u32;
                println!("{}_U3_TRACE_ROW {slot}", context.name());
                for (&index, value) in &row.entries {
                    println!(
                        "{}_U3_TRACE {slot} {index} {} {} {}",
                        context.name(),
                        value.0[0].value(),
                        value.0[1].value(),
                        value.0[2].value(),
                    );
                }
            }
            plane_rows.push(row);
        }
    }

    if plane_rows.len() != 16 {
        return Err("A0 U3: plane count".into());
    }

    // Validate hidden support of the real
    // plane bindings.
    let state = &scores.attention.lookup.state;

    for row in &plane_rows {
        let mask = row.materialize_masks(&state.slots)?;

        if mask.coefficients.len() != 1 {
            return Err("A0 U3: plane mask support".into());
        }
    }

    // Exercise all short projections with
    // actual A0 table intervals.
    let mut short_checks = 0;

    for name in ["ah@phiM-KFD-M", "ah@phiM-KFD-D", "ah@ti"] {
        for layer in 0..geometry.layers {
            for head in 0..geometry.heads {
                shv(&tables, name, 0, 4, geometry.heads, layer, head)?;

                short_checks += 1;
            }
        }
    }

    for name in ["ah@ziW", "ah@riE"] {
        for layer in 0..geometry.layers {
            for head in 0..geometry.heads {
                shv(
                    &tables,
                    name,
                    4 * geometry.layers * geometry.heads,
                    4,
                    geometry.heads,
                    layer,
                    head,
                )?;

                short_checks += 1;
            }
        }
    }

    let index_features = geometry.lt * geometry.heads;
    for name in ["ah@ziX", "ah@pi", "ah@ri2"] {
        for layer in 0..geometry.layers {
            for feature in 0..index_features {
                shv(
                    &tables,
                    name,
                    8 * geometry.layers * geometry.heads,
                    1,
                    index_features,
                    layer,
                    feature,
                )?;

                short_checks += 1;
            }
        }
    }

    // Exercise long tensors using the
    // actual output feature point.
    let zc = &small.reads.maxima.values.zcw;

    let [q, k, v, o, rh, rhp] = geometry.tensors();
    let mut long_checks = 0;

    for (name, tensor) in [
        ("qa@phiQ-KFD-M", q),
        ("qa@phiK-KFD-M", k),
        ("qa@phiQ-KFD-D", q),
        ("qa@phiK-KFD-D", k),
        ("qa@o", o),
        ("qa@VPM", v),
        ("qa@VPD", v),
        ("qa@f-q", q),
        ("qa@f-kx", k),
        ("ao@zx", rh),
        ("ao@zx", rhp),
    ] {
        for layer in 0..geometry.layers {
            for head in 0..tensor.features >> geometry.ldh {
                let form = xl(&tables, name, tensor, layer, head, zc)?;

                if form.entries.len()
                    != (1 << (geometry.ldh - geometry.feature_bits)) * tensor.limbs
                {
                    return Err("A0 U3: long support".into());
                }

                long_checks += 1;
            }
        }
    }

    // Every functional table must reject
    // its first out-of-bounds index.
    for (name, t) in &tables.entries {
        if tables.entry(name, t.length).is_ok() {
            return Err("A0 U3: cross-table read accepted".into());
        }

        tables.entry(name, t.length - 1)?;
    }

    println!(
        "{}_U3_KERNEL tables={} entries={} plane_rows={} short_checks={} long_checks={}",
        context.name(),
        tables.entries.len(),
        tables.total,
        plane_rows.len(),
        short_checks,
        long_checks,
    );

    println!("{}_U3_TABLE_BOUNDS=PASS", context.name());
    println!("{}_U3_KERNEL_NATIVE=PASS", context.name());
    println!("{}_RECORD_PLANES_NATIVE=PASS", context.name());

    println!("{}_REMAINING_ENDPOINT_TIES=PENDING", context.name());
    println!("{}_KEY_JOIN=PENDING", context.name());
    println!("{}_FINAL_AFFINE_BATCH=PENDING", context.name());

    Ok(A0U3 {
        settlement,
        tables,
        plane_rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tables() -> Tables {
        let mut entries = BTreeMap::new();

        entries.insert(
            "as".into(),
            Table {
                first: 0,
                length: 120,
            },
        );

        entries.insert(
            "ah".into(),
            Table {
                first: 120,
                length: 256,
            },
        );

        entries.insert(
            "qa".into(),
            Table {
                first: 376,
                length: 3072,
            },
        );

        Tables {
            entries,
            total: 3448,
            geometry: ProjectionGeometry {
                layers: 4,
                heads: 4,
                kv_heads: 2,
                lt: 6,
                lgk: 1,
                ldh: 7,
                lb: 4,
                score_bits: 11,
                feature_bits: 2,
            },
        }
    }

    #[test]
    fn exact_table_entry() {
        let t = tables();

        let row = t.entry("ah", 7).unwrap();

        assert_eq!(row.entries[&127], E::ONE,);

        assert!(t.entry("as", 120).is_err());

        assert!(t.entry("unknown", 0).is_err());
    }

    #[test]
    fn exact_off_diagonal_plane() {
        let t = tables();

        let mut z = vec![E::ZERO; 12];

        z[0] = e(7);

        let row = plane(&t, "as", 3, 2, 1, &z, false).unwrap();

        assert_eq!(row.entries[&58], E::ONE - e(7),);

        assert_eq!(row.entries[&59], e(7),);
    }

    #[test]
    fn exact_diagonal_plane() {
        let t = tables();

        let row = plane(&t, "as", 4, 3, 1, &[E::ZERO; 11], true).unwrap();

        assert_eq!(row.entries[&119], E::ONE,);
    }

    #[test]
    fn exact_short_byte_reconstruction() {
        let t = tables();

        let row = shv(&t, "ah", 0, 4, 4, 2, 3).unwrap();

        for limb in 0..4 {
            let at = 120 + limb * 16 + 11;

            assert_eq!(row.entries[&(at as u64)], e(1_u64 << (8 * limb)),);
        }
    }

    #[test]
    fn exact_long_projection_order() {
        let t = tables();

        let mut z = vec![E::ZERO; 7];

        // First five bits select block 3.
        z[3] = E::ONE;
        z[4] = E::ONE;

        let row = xl(&t, "qa", Q, 1, 2, &z).unwrap();

        let local = (512 + 256) / 4 + 3;

        assert_eq!(row.entries[&((376 + local) as u64)], E::ONE,);

        assert_eq!(row.entries[&((376 + local + 512) as u64)], e(256),);

        assert_eq!(row.entries.len(), 2);
    }

    #[test]
    fn exact_head_aggregation() {
        let t = tables();

        let row = over_g(&[e(7)], |g| t.entry("as", 10 + g)).unwrap();

        assert_eq!(row.entries[&10], E::ONE - e(7),);

        assert_eq!(row.entries[&11], e(7),);
    }

    #[test]
    fn exact_endpoint_binding_sign() {
        let t = tables();

        let row = bind(&Affine::slot(17), &t.entry("as", 9).unwrap());

        assert_eq!(row.hidden.slots[&17], E::ONE,);

        assert_eq!(row.entries[&9], E::ZERO - E::ONE,);
    }

    #[test]
    fn malformed_geometry_rejected() {
        let t = tables();

        assert!(plane(&t, "as", 5, 0, 0, &[E::ONE; 12], false,).is_err());

        assert!(shv(&t, "ah", 0, 4, 4, 4, 0,).is_err());

        assert!(xl(&t, "qa", K, 0, 2, &[E::ONE; 7],).is_err());

        assert!(over_g(&[E::ONE; 2], |g| t.entry("as", g),).is_err());
    }
}
