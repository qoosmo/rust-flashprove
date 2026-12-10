//! Ordered ordinary attention relations.
//!
//! Upstream:
//! verifier/src/vf_attention_check.h
//! lines 737-940.
//!
//! Revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! Main join and multiplicity equations remain
//! explicitly unfilled until their own adapter.
//!
//! No final proof acceptance occurs here.

use flashprove_field::{Ext3 as E, Fp};

use flashprove_iop::attention_forest::Segment;
use flashprove_iop::hidden::Affine;
use flashprove_iop::lookup_tables::eq_table;
use flashprove_iop::lookup_u3::U3Equation;

use crate::attention_scores::PieceWeight;
use crate::attention_u3::{bind, plane, shv, xl, Tables, Tensor, A0U3};

fn e(x: u64) -> E {
    E::from_base(Fp::from_canonical(x).unwrap())
}

fn empty() -> U3Equation {
    U3Equation::new(Affine::default())
}

fn affine(a: Affine) -> U3Equation {
    U3Equation::new(a)
}

fn slot(s: u32) -> U3Equation {
    affine(Affine::slot(s))
}

fn constant(x: E) -> U3Equation {
    affine(Affine::constant(x))
}

fn sub(a: &U3Equation, b: &U3Equation) -> U3Equation {
    let mut out = a.clone();

    out.add_scaled(b, E::ZERO - E::ONE);

    out
}

#[derive(Debug)]
pub struct OrderedRows {
    pub rows: Vec<Option<U3Equation>>,
}

impl OrderedRows {
    pub fn new(count: usize) -> Self {
        Self {
            rows: vec![None; count],
        }
    }

    pub fn put(&mut self, index: usize, row: U3Equation) -> Result<(), String> {
        let dst = self.rows.get_mut(index).ok_or("A0 END: claim index")?;

        if dst.is_some() {
            return Err("A0 END: duplicate claim".into());
        }

        *dst = Some(row);

        Ok(())
    }

    pub fn append(&mut self, index: &mut usize, row: U3Equation) -> Result<(), String> {
        self.put(*index, row)?;

        *index += 1;

        Ok(())
    }

    pub fn missing(&self) -> Vec<usize> {
        self.rows
            .iter()
            .enumerate()
            .filter_map(|(j, r)| if r.is_none() { Some(j) } else { None })
            .collect()
    }
}

fn weighted<F>(pieces: &[PieceWeight], mut form: F) -> Result<U3Equation, String>
where
    F: FnMut(&PieceWeight) -> Result<U3Equation, String>,
{
    if pieces.is_empty() {
        return Err("A0 END: piece inventory".into());
    }

    let mut out = empty();

    for w in pieces {
        out.add_scaled(&form(w)?, w.weight);
    }

    Ok(out)
}

fn over_g(
    tables: &Tables,
    point: &[E],
    mut form: impl FnMut(usize) -> Result<U3Equation, String>,
) -> Result<U3Equation, String> {
    if point.len() != tables.geometry.lgk {
        return Err("A0 END: head point width".into());
    }
    let mut row = empty();
    for (g, weight) in eq_table(point)?.into_iter().enumerate() {
        row.add_scaled(&form(g)?, weight);
    }
    Ok(row)
}

fn short_head(
    tables: &Tables,
    name: &str,
    point: &[E],
    offset: usize,
    layer: usize,
    head: usize,
) -> Result<U3Equation, String> {
    over_g(tables, point, |g| {
        shv(
            tables,
            name,
            offset,
            4,
            tables.geometry.heads,
            layer,
            g * (tables.geometry.heads / tables.geometry.kv_heads) + head,
        )
    })
}

fn bit_head(
    tables: &Tables,
    name: &str,
    point: &[E],
    layer: usize,
    head: usize,
    bit: usize,
) -> Result<U3Equation, String> {
    let geo = tables.geometry;
    if bit >= geo.lt {
        return Err("A0 END: invalid bit".into());
    }

    over_g(tables, point, |g| {
        shv(
            tables,
            name,
            8 * geo.layers * geo.heads,
            1,
            geo.lt * geo.heads,
            layer,
            bit * geo.heads + g * (geo.heads / geo.kv_heads) + head,
        )
    })
}

struct LongRead<'a> {
    name: &'a str,
    tensor: Tensor,
    head_point: &'a [E],
    feature_point: &'a [E],
    query_head: bool,
}

impl LongRead<'_> {
    fn form(&self, tables: &Tables, layer: usize, head: usize) -> Result<U3Equation, String> {
        over_g(tables, self.head_point, |g| {
            let hd = if self.query_head {
                g * (tables.geometry.heads / tables.geometry.kv_heads) + head
            } else {
                g
            };

            xl(
                tables,
                self.name,
                self.tensor,
                layer,
                hd,
                self.feature_point,
            )
        })
    }
}

fn check_end(got: usize, expected: usize, section: &str) -> Result<(), String> {
    if got != expected {
        return Err(format!(
            "A0 END: {section} expected={expected} actual={got}"
        ));
    }

    let _ = (section, got);

    Ok(())
}

pub struct A0Endpoints {
    pub u3: A0U3,
    pub ordered: OrderedRows,
}

pub fn run(u3: A0U3) -> Result<A0Endpoints, String> {
    let context = u3
        .settlement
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

    let small = &u3.settlement.bound.digits.small;
    let m = &small.reads.maxima;
    let v = &m.values;
    let s = &v.scores;
    let state = &s.attention.lookup.state;

    let t = &u3.tables;

    let geo = t.geometry;
    let (lt, lgk, ldh, lb, layers) = (geo.lt, geo.lgk, geo.ldh, geo.lb, geo.layers);
    let ha = geo.heads / geo.kv_heads;
    let pairs = layers * ha;
    let lnt = lt - lb;
    let remainder_offset = 4 * layers * geo.heads;
    let [query_tensor, key_tensor, value_tensor, output_tensor, rh, rhp] = geo.tensors();
    let claims = &u3.settlement.claims;
    let end = |section: &str| claims.section(section).map(|s| s.end());
    if s.scores.len() != 2 || u3.plane_rows.len() != 16 || v.wl.pieces.len() != pairs {
        return Err("A0 END: initial inventory".into());
    }
    let mut out = OrderedRows::new(claims.ordinary);

    let mut at = 0_usize;

    // Claims 1 and 2:
    // main lookup forest.
    for row in &state.equations[..end("main-forest")?] {
        out.append(&mut at, affine(row.clone()))?;
    }

    check_end(at, end("main-forest")?, "main-forest")?;

    // Claim 3: KR planes.
    for row in &u3.plane_rows[..6] {
        out.append(&mut at, row.clone())?;
    }

    check_end(at, end("KR-planes")?, "KR-planes")?;

    // Claim 4: KFD score relations.
    for (q, k) in s.scores.iter().enumerate() {
        let suffix = match k.segment {
            Segment::FM => "M",
            Segment::FD => "D",
            _ => return Err("A0 END: unexpected score segment".into()),
        };

        let pc = s
            .planes
            .get(k.plane_claim)
            .ok_or("A0 END: score plane index")?;

        if pc.pieces.len() != pairs
            || pc.planes != 5
            || k.sc.pairs != pairs
            || k.sc.point.len() < lgk + ldh
        {
            return Err("A0 END: KFD inventory".into());
        }

        for row in &u3.plane_rows[6 + q * 5..11 + q * 5] {
            out.append(&mut at, row.clone())?;
        }

        let name = format!("ah@phiM-KFD-{suffix}");

        let maximum = weighted(&pc.pieces, |w| {
            short_head(t, &name, &k.zg, 0, w.layer, w.head as usize)
        })?;

        out.append(&mut at, bind(&Affine::slot(k.first_slot + 5), &maximum))?;

        out.append(&mut at, affine(k.sc.row.clone()))?;

        let rg = &k.sc.point[..lgk];

        let rc = &k.sc.point[k.sc.point.len() - ldh..];

        let q_name = format!("qa@phiQ-KFD-{suffix}");

        let k_name = format!("qa@phiK-KFD-{suffix}");

        let qr = LongRead {
            name: &q_name,
            tensor: query_tensor,
            head_point: rg,
            feature_point: rc,
            query_head: true,
        };

        let kr = LongRead {
            name: &k_name,
            tensor: key_tensor,
            head_point: rg,
            feature_point: rc,
            query_head: false,
        };

        for (b, w) in pc.pieces.iter().enumerate() {
            let a = qr.form(t, w.layer, w.head as usize)?;

            let b_form = kr.form(t, w.layer, w.head as usize)?;

            out.append(&mut at, bind(&k.sc.a(b)?, &a))?;

            out.append(&mut at, bind(&k.sc.b(b)?, &b_form))?;
        }

        let section = if k.segment == Segment::FM {
            "KFD-FM"
        } else {
            "KFD-FD"
        };
        check_end(at, end(section)?, section)?;
    }

    // Claim 5: division and output.
    let zc = weighted(&v.wl.pieces, |w| {
        short_head(
            t,
            "ah@ziW",
            &v.zgw,
            remainder_offset,
            w.layer,
            w.head as usize,
        )
    })?;

    out.append(&mut at, bind(&Affine::slot(v.zc), &zc))?;

    for (s0, tensor) in [(v.rh, rh), (v.rhp, rhp)] {
        let r = LongRead {
            name: "ao@zx",
            tensor,
            head_point: &v.zgw,
            feature_point: &v.zcw,
            query_head: true,
        };

        let form = weighted(&v.wl.pieces, |w| r.form(t, w.layer, w.head as usize))?;

        out.append(&mut at, bind(&Affine::slot(s0), &form))?;
    }

    for bit in 0..lt {
        let form = weighted(&v.ix.pieces, |w| {
            bit_head(t, "ah@ziX", &v.zgx, w.layer, w.head as usize, bit)
        })?;

        out.append(&mut at, bind(&Affine::slot(v.ib + bit as u32), &form))?;
    }

    for (s0, tensor) in [(v.rh2, rh), (v.rhp2, rhp)] {
        let r = LongRead {
            name: "ao@zx",
            tensor,
            head_point: &v.zgh,
            feature_point: &v.zch,
            query_head: true,
        };

        let form = weighted(&v.wh.pieces, |w| r.form(t, w.layer, w.head as usize))?;

        out.append(&mut at, bind(&Affine::slot(s0), &form))?;
    }

    out.append(&mut at, affine(v.output.row.clone()))?;

    let rg_e = &v.output.point[..lgk];

    let output_read = LongRead {
        name: "qa@o",
        tensor: output_tensor,
        head_point: rg_e,
        feature_point: &v.zcw,
        query_head: true,
    };

    for (b, w) in v.wl.pieces.iter().enumerate() {
        let a = short_head(
            t,
            "ah@riE",
            rg_e,
            remainder_offset,
            w.layer,
            w.head as usize,
        )?;

        let b_form = output_read.form(t, w.layer, w.head as usize)?;

        out.append(&mut at, bind(&v.output.a(b)?, &a))?;

        out.append(&mut at, bind(&v.output.b(b)?, &b_form))?;
    }

    check_end(at, end("division-output")?, "division-output")?;

    // Main forest key join.
    // Leave an explicit hole, never a zero row.
    at += 1;

    // Claim 6: accumulator balance.
    let mut balance = slot(v.combined);

    balance.add_scaled(&slot(v.combined + 1), E::ONE);

    balance.add_scaled(&slot(v.acc), E::ZERO - E::ONE);

    balance.add_scaled(&slot(v.zc), E::ZERO - v.gamma);

    out.append(&mut at, balance)?;

    check_end(at, end("value-balance")?, "value-balance")?;

    // Value products VPM and VPD.
    let mut pt_m = v.vpm.point[..lgk + 2 * lnt - 1].to_vec();

    pt_m.extend_from_slice(&v.ziw[lnt..]);
    pt_m.extend_from_slice(&v.vpm.point[v.vpm.point.len() - lb..]);

    let mut pt_d = v.vpd.point[..lgk + lnt].to_vec();

    pt_d.extend_from_slice(&v.ziw[lnt..]);
    pt_d.extend_from_slice(&v.vpd.point[v.vpd.point.len() - lb..]);

    for (q, (sc, point, as_name, qa_name)) in [
        (&v.vpm, pt_m.as_slice(), "as@VPM", "qa@VPM"),
        (&v.vpd, pt_d.as_slice(), "as@VPD", "qa@VPD"),
    ]
    .into_iter()
    .enumerate()
    {
        out.append(&mut at, affine(sc.row.clone()))?;

        let r = LongRead {
            name: qa_name,
            tensor: value_tensor,
            head_point: &sc.point[..lgk],
            feature_point: &v.zcw,
            query_head: false,
        };

        for (b, w) in v.wl.pieces.iter().enumerate() {
            let mut a = plane(t, as_name, 3, w.layer, w.head as usize, point, q == 1)?;

            a.add_scaled(&constant(e(128)), E::ONE);

            a.add_scaled(
                &plane(t, as_name, 4, w.layer, w.head as usize, point, q == 1)?,
                e(256),
            );

            let mut b_form = r.form(t, w.layer, w.head as usize)?;

            b_form.add_scaled(&constant(v.gamma), E::ONE);

            out.append(&mut at, sub(&affine(sc.a(b)?), &a))?;

            out.append(&mut at, sub(&affine(sc.b(b)?), &b_form))?;
        }

        check_end(
            at,
            end(if q == 0 { "value-VPM" } else { "value-VPD" })?,
            if q == 0 { "value-VPM" } else { "value-VPD" },
        )?;
    }

    // Claim 7: maximum values.
    for b in 0..pairs {
        let form = short_head(t, "ah@ti", &m.tg, 0, b / ha, b % ha)?;

        out.append(
            &mut at,
            bind(&Affine::slot(m.maxima_first + b as u32), &form),
        )?;
    }

    check_end(at, end("maximum-values")?, "maximum-values")?;

    // Maximum-attainment SC3.
    out.append(&mut at, affine(m.attained.row.clone()))?;

    let rg = &m.attained.point[lt..lt + lgk];
    let rc = &m.attained.point[lt + lgk..];

    let query = LongRead {
        name: "qa@f-q",
        tensor: query_tensor,
        head_point: rg,
        feature_point: rc,
        query_head: true,
    };

    for b in 0..pairs {
        let form = query.form(t, b / ha, b % ha)?;

        out.append(&mut at, bind(&m.attained.a(b)?, &form))?;
    }

    check_end(at, end("maximum-SC3")?, "maximum-SC3")?;

    // Selected key SCD.
    out.append(&mut at, affine(m.selected.row.clone()))?;

    let pg = &m.selected.point[lt..lt + lgk];

    let key = LongRead {
        name: "qa@f-kx",
        tensor: key_tensor,
        head_point: pg,
        feature_point: rc,
        query_head: false,
    };

    for layer in 0..layers {
        let form = key.form(t, layer, 0)?;

        out.append(&mut at, bind(&m.selected.key(layer, layers)?, &form))?;
    }

    for b in 0..pairs {
        for bit in 0..lt {
            let form = bit_head(t, "ah@pi", pg, b / ha, b % ha, bit)?;

            out.append(
                &mut at,
                bind(&m.selected.index_bit(b, bit, lt, layers)?, &form),
            )?;
        }
    }

    check_end(at, end("selected-key-SCD")?, "selected-key-SCD")?;

    // Claim 8: index Booleanity.
    out.append(&mut at, affine(m.bits.row.clone()))?;

    let rg2 = &m.bits.point[lt..lt + lgk];

    let rk = &m.bits.point[lt + lgk..];

    let ek = eq_table(rk)?;

    if ek.len() != 16 {
        return Err("A0 END: bit-domain shape".into());
    }

    for b in 0..pairs {
        let mut relation = affine(m.bits.b(b)?);

        relation.add_scaled(&affine(m.bits.a(b)?), E::ZERO - E::ONE);

        relation.add_scaled(&constant(E::ONE), E::ONE);

        out.append(&mut at, relation)?;

        let mut form = empty();

        for (bit, &w) in ek.iter().take(lt).enumerate() {
            form.add_scaled(&bit_head(t, "ah@ri2", rg2, b / ha, b % ha, bit)?, w);
        }

        out.append(&mut at, bind(&m.bits.a(b)?, &form))?;
    }

    check_end(at, end("index-Booleanity")?, "index-Booleanity")?;

    // Main multiplicity-plane equations.
    //
    // These are intentionally not populated yet.

    let missing = out.missing();

    if missing
        != [
            claims.section("main-key-join")?.first,
            end("index-Booleanity")?,
            end("index-Booleanity")? + 1,
            end("index-Booleanity")? + 2,
        ]
    {
        return Err(format!("A0 END: missing claim inventory {missing:?}"));
    }

    let mut mask_terms = 0;
    let mut u3_terms = 0;

    for (j, row) in out.rows.iter().enumerate() {
        let Some(row) = row else {
            println!("{}_ENDPOINT_PENDING index={j}", context.name());
            continue;
        };

        if row.entries.keys().any(|&i| i >= t.total as u64) {
            return Err("A0 END: U3 bounds".into());
        }

        let masks = row.materialize_masks(&state.slots)?;

        mask_terms += masks.coefficients.len();

        u3_terms += row.entries.len();

        println!(
            "{}_ENDPOINT_ROW index={} masks={} u3={} constant={:?}",
            context.name(),
            j,
            masks.coefficients.len(),
            row.entries.len(),
            masks.constant,
        );
    }

    println!(
        "{}_ENDPOINT_INVENTORY ordinary={} constructed={} pending={} mask_terms={} u3_terms={}",
        context.name(),
        out.rows.len(),
        out.rows.len() - missing.len(),
        missing.len(),
        mask_terms,
        u3_terms,
    );

    println!("{}_ENDPOINT_ORDER_NATIVE=PASS", context.name());
    println!("{}_SCORE_ENDPOINTS_NATIVE=PASS", context.name());
    println!("{}_DIVISION_ENDPOINTS_NATIVE=PASS", context.name());
    println!("{}_VALUE_ENDPOINTS_NATIVE=PASS", context.name());
    println!("{}_MAXIMUM_ENDPOINTS_NATIVE=PASS", context.name());
    println!("{}_INDEX_ENDPOINTS_NATIVE=PASS", context.name());

    println!("{}_MAIN_JOIN_PENDING=PASS", context.name());
    println!("{}_MULTIPLICITY_BINDINGS=PENDING", context.name());
    println!("{}_FINAL_AFFINE_BATCH=PENDING", context.name());

    Ok(A0Endpoints { u3, ordered: out })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_ordered_insertion() {
        let mut r = OrderedRows::new(3);

        let mut j = 0;

        r.append(&mut j, constant(e(7))).unwrap();

        r.append(&mut j, slot(9)).unwrap();

        assert_eq!(j, 2);
        assert_eq!(r.missing(), [2]);

        assert_eq!(r.rows[0].as_ref().unwrap().hidden.constant, e(7),);
    }

    #[test]
    fn duplicate_claim_rejected() {
        let mut r = OrderedRows::new(2);

        r.put(0, slot(4)).unwrap();

        assert!(r.put(0, slot(5)).is_err());
    }

    #[test]
    fn out_of_range_claim_rejected() {
        let mut r = OrderedRows::new(2);

        assert!(r.put(2, slot(4)).is_err());
    }

    #[test]
    fn missing_claim_is_not_zero_equation() {
        let mut r = OrderedRows::new(3);

        r.put(1, empty()).unwrap();

        assert_eq!(r.missing(), [0, 2]);

        assert!(r.rows[1].is_some());
    }

    #[test]
    fn subtraction_preserves_sign() {
        let a = slot(7);

        let mut b = constant(e(19));

        b.add_entry(123, e(11));

        let r = sub(&a, &b);

        assert_eq!(r.hidden.slots[&7], E::ONE,);

        assert_eq!(r.hidden.constant, E::ZERO - e(19),);

        assert_eq!(r.entries[&123], E::ZERO - e(11),);
    }

    #[test]
    fn exact_pending_positions() {
        let mut r = OrderedRows::new(278);

        for i in 0..278 {
            if ![152, 275, 276, 277].contains(&i) {
                r.put(i, slot(i as u32)).unwrap();
            }
        }

        assert_eq!(r.missing(), [152, 275, 276, 277],);

        assert_eq!(r.rows.iter().filter(|x| x.is_some()).count(), 274,);
    }
}
