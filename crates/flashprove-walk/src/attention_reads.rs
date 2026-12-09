//! Attention-specific functional-read weights.
//!
//! Upstream:
//! verifier/src/vf_attention_check.h, step 8.
//! verifier/src/vf_attention_shape.h.
//!
//! Revision:
//! 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
//!
//! These are the functional weight families,
//! before matrix-part expansion and U3 allocation.

use flashprove_field::Ext3 as E;
use flashprove_iop::attention_forest::Segment;
use flashprove_iop::lookup_tables::eq_table;

use crate::attention_maxima::A0Maxima;
use crate::attention_scores::cover;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatrixFamily {
    As,
    Ah,
    Ao,
    Qa,
    Ba,
}

#[derive(Debug, Clone)]
pub struct WeightFamily {
    pub name: String,
    pub matrix: MatrixFamily,
    pub phi: Vec<E>,
}

pub struct A0Reads {
    pub maxima: A0Maxima,
    pub families: Vec<WeightFamily>,
}

fn last(p: &[E], n: usize) -> Result<&[E], String> {
    let at = p.len().checked_sub(n).ok_or("A0 READS: point length")?;

    Ok(&p[at..])
}

fn sum(p: &[E]) -> E {
    p.iter().copied().fold(E::ZERO, |s, x| s + x)
}

/// Upstream blockRows:
/// feature coordinate outside, token inside.
pub fn block_rows(outer: &[E], inner: &[E]) -> Result<Vec<E>, &'static str> {
    if outer.is_empty() || inner.is_empty() {
        return Err("A0 READS: empty tensor");
    }

    let size = outer
        .len()
        .checked_mul(inner.len())
        .ok_or("A0 READS: tensor size overflow")?;

    let mut out = Vec::with_capacity(size);

    for &a in outer {
        for &b in inner {
            out.push(a * b);
        }
    }

    if sum(&out) != sum(outer) * sum(inner) {
        return Err("A0 READS: tensor partition");
    }

    Ok(out)
}

/// tok(hi, lo) in the upstream verifier.
pub fn token_phi(hi: &[E], lo: &[E]) -> Result<Vec<E>, &'static str> {
    if !hi.len().is_power_of_two() {
        return Err("A0 READS: token geometry");
    }

    let low = eq_table(lo)?;

    block_rows(hi, &low)
}

/// lng(zc, ptk):
/// retain the last ls feature coordinates.
pub fn long_phi(zc: &[E], token: &[E], feature_bits: usize) -> Result<Vec<E>, &'static str> {
    let offset = zc
        .len()
        .checked_sub(feature_bits)
        .ok_or("A0 READS: feature width")?;
    let feature = eq_table(&zc[offset..])?;

    block_rows(&feature, token)
}

/// Off-diagonal row and column marginals.
///
/// The unused sg=nt-1 slot contributes
/// to neither marginal.
pub fn tile_marginals(rp: &[E], rs: &[E]) -> Result<(Vec<E>, Vec<E>), &'static str> {
    if !(2..=16).contains(&rs.len()) || rp.len() + 1 != rs.len() {
        return Err("A0 READS: tile geometry");
    }

    let ep = eq_table(rp)?;
    let es = eq_table(rs)?;

    let tiles = es.len();
    let mut wi = vec![E::ZERO; tiles];
    let mut wj = vec![E::ZERO; tiles];

    for (p, &wp) in ep.iter().enumerate() {
        for (sg, &ws) in es[..tiles - 1].iter().enumerate() {
            let (i, j) = cover(tiles, p, sg)?;

            let w = wp * ws;

            wi[i] += w;
            wj[j] += w;
        }
    }

    let expected = E::ONE - rs.iter().copied().fold(E::ONE, |p, x| p * x);

    if sum(&wi) != expected || sum(&wj) != expected {
        return Err("A0 READS: tile partition");
    }

    Ok((wi, wj))
}

fn push(
    out: &mut Vec<WeightFamily>,
    name: &str,
    matrix: MatrixFamily,
    phi: Vec<E>,
    expected: usize,
) -> Result<(), String> {
    if phi.len() != expected {
        return Err(format!(
            "A0 READS: {name} expected={expected} actual={}",
            phi.len()
        ));
    }

    if out.iter().any(|f| f.name == name) {
        return Err(format!("A0 READS: duplicate family {name}"));
    }

    out.push(WeightFamily {
        name: name.into(),
        matrix,
        phi,
    });

    Ok(())
}

pub fn run(maxima: A0Maxima) -> Result<A0Reads, String> {
    let context = maxima.values.scores.attention.lookup.context;

    use MatrixFamily::*;

    let v = &maxima.values;
    let s = &v.scores;
    let a = &s.attention;

    if s.scores.len() != 2 || s.planes.len() != 4 {
        return Err("A0 READS: initial inventory".into());
    }

    let public = &a.lookup.public;
    let g = &public.geometry;
    let (lt, lb, lgk, ldh) = (g.lt as usize, g.lb as usize, g.lgk as usize, g.ldh as usize);
    let lnt = lt.checked_sub(lb).ok_or("A0 READS: invalid tile width")?;
    let ls = public
        .read_bits
        .checked_sub(lt)
        .ok_or("A0 READS: invalid read width")?;
    if lnt < 2 || ls > ldh {
        return Err("A0 READS: invalid projection geometry".into());
    }
    let lm_s = public.score_bits;
    let width = |bits| {
        1usize
            .checked_shl(bits)
            .ok_or("A0 READS: matrix width overflow")
    };
    let (score_rows, token_rows, block_rows, count_rows) = (
        width(lm_s as u32)?,
        width(g.lt)?,
        width(public.read_bits as u32)?,
        width(public.lmb)?,
    );
    let zx = a
        .lookup
        .key
        .rho
        .get(..public.forest.dt as usize)
        .ok_or("A0 READS: key point width")?;

    let mut functions = Vec::new();
    let mut add = |name: &str, matrix, phi| {
        let expected = match matrix {
            As => score_rows,
            Ah => token_rows,
            Ao | Qa => block_rows,
            Ba => count_rows,
        };
        push(&mut functions, name, matrix, phi, expected)
    };
    let long = |features: &[E], token: &[E]| long_phi(features, token, ls);

    // Construct ptM and ptD:
    // tile/head coordinates from VPM/VPD,
    // query-token low coordinates from ziW,
    // key-token low coordinates from VPM/VPD.
    let mut pt_m = v.vpm.point[..lgk + 2 * lnt - 1].to_vec();

    pt_m.extend_from_slice(&v.ziw[lnt..]);
    pt_m.extend_from_slice(last(&v.vpm.point, lb)?);

    let mut pt_d = v.vpd.point[..lgk + lnt].to_vec();

    pt_d.extend_from_slice(&v.ziw[lnt..]);
    pt_d.extend_from_slice(last(&v.vpd.point, lb)?);

    if pt_m.len() != lgk + 2 * lt - 1 || pt_d.len() != lgk + lnt + 2 * lb {
        return Err("A0 READS: value point shape".into());
    }

    // Shared as@zx projection:
    // every score lookup has the same
    // last lmS coordinates.
    for p in &s.planes {
        if last(&p.point, lm_s)? != last(zx, lm_s)? {
            return Err("A0 READS: merged score point mismatch".into());
        }
    }

    add("as@zx", As, eq_table(last(zx, lm_s)?)?)?;

    add("as@VPM", As, eq_table(last(&pt_m, lm_s)?)?)?;

    add("as@VPD", As, eq_table(last(&pt_d, lm_s)?)?)?;

    // ah: one maximum projection for each
    // KFD score segment.
    for k in &s.scores {
        let name = match k.segment {
            Segment::FM => "ah@phiM-KFD-M",
            Segment::FD => "ah@phiM-KFD-D",
            _ => return Err("A0 READS: invalid KFD segment".into()),
        };

        add(name, Ah, token_phi(&k.wi, &k.zi)?)?;
    }

    let ri_e = &v.output.point[lgk..];

    let ri = &maxima.attained.point[..lt];

    let rc = &maxima.attained.point[lt + lgk..];

    let pj = &maxima.selected.point[..lt];

    let pi = &maxima.selected.point[lt + lgk..];

    let ri2 = &maxima.bits.point[..lt];

    for (name, p) in [
        ("ah@ziW", v.ziw.as_slice()),
        ("ah@ziX", v.zix.as_slice()),
        ("ah@riE", ri_e),
        ("ah@ti", maxima.ti.as_slice()),
        ("ah@pi", pi),
        ("ah@ri2", ri2),
    ] {
        if p.len() != lt {
            return Err("A0 READS: ah point dimension".into());
        }

        add(name, Ah, eq_table(p)?)?;
    }

    // The ao table is shared by WL and WH.
    // Compare the joined vectors explicitly,
    // rather than indexing beyond either slice.
    let mut low_w = v.ziw.clone();

    low_w.extend_from_slice(&v.zcw);

    let mut low_h = v.zih.clone();

    low_h.extend_from_slice(&v.zch);

    if low_w != low_h || low_w.as_slice() != last(zx, lt + ldh)? {
        return Err("A0 READS: merged output point mismatch".into());
    }

    add("ao@zx", Ao, long(&v.zcw, &eq_table(&v.ziw)?)?)?;

    // qa: query and key score projections.
    for k in &s.scores {
        let r = &k.sc.point;

        let rc_k = last(r, ldh)?;

        let (wi, wj, suffix) = match k.segment {
            Segment::FM => {
                let (wi, wj) =
                    tile_marginals(&r[lgk..lgk + lnt - 1], &r[lgk + lnt - 1..lgk + 2 * lnt - 1])?;

                (wi, wj, "M")
            }
            Segment::FD => {
                let w = eq_table(&r[lgk..lgk + lnt])?;

                (w.clone(), w, "D")
            }
            _ => return Err("A0 READS: score projection".into()),
        };

        add(
            &format!("qa@phiQ-KFD-{suffix}"),
            Qa,
            long(rc_k, &token_phi(&wi, &k.zi)?)?,
        )?;

        add(
            &format!("qa@phiK-KFD-{suffix}"),
            Qa,
            long(rc_k, &token_phi(&wj, &k.zj)?)?,
        )?;
    }

    add("qa@o", Qa, long(&v.zcw, &eq_table(ri_e)?)?)?;

    add(
        "qa@VPM",
        Qa,
        long(&v.zcw, &token_phi(&v.wjv, last(&v.vpm.point, lb)?)?)?,
    )?;

    let vd_hi = eq_table(&v.vpd.point[lgk..lgk + lnt])?;

    add(
        "qa@VPD",
        Qa,
        long(&v.zcw, &token_phi(&vd_hi, last(&v.vpd.point, lb)?)?)?,
    )?;

    add("qa@f-q", Qa, long(rc, &eq_table(ri)?)?)?;

    add("qa@f-kx", Qa, long(rc, &eq_table(pj)?)?)?;

    // Multiplicity-plane projections.
    add("bA-bits-0", Ba, a.row_weights.clone())?;

    add("bA-bits-1", Ba, a.bit_row_weights.clone())?;

    add("bA-pin", Ba, a.count_weights.clone())?;

    // Check exact upstream family ordering.
    let expected = [
        "as@zx",
        "as@VPM",
        "as@VPD",
        "ah@phiM-KFD-M",
        "ah@phiM-KFD-D",
        "ah@ziW",
        "ah@ziX",
        "ah@riE",
        "ah@ti",
        "ah@pi",
        "ah@ri2",
        "ao@zx",
        "qa@phiQ-KFD-M",
        "qa@phiK-KFD-M",
        "qa@phiQ-KFD-D",
        "qa@phiK-KFD-D",
        "qa@o",
        "qa@VPM",
        "qa@VPD",
        "qa@f-q",
        "qa@f-kx",
        "bA-bits-0",
        "bA-bits-1",
        "bA-pin",
    ];

    if !functions.iter().map(|f| f.name.as_str()).eq(expected) {
        return Err("A0 READS: functional order mismatch".into());
    }

    let total: usize = functions.iter().map(|f| f.phi.len()).sum();

    if total != 3 * score_rows + 8 * token_rows + 10 * block_rows + 3 * count_rows {
        return Err(format!("A0 READS: coefficient inventory {total}"));
    }

    for (i, f) in functions.iter().enumerate() {
        println!(
            "{}_FUNCTIONAL index={} name={} matrix={:?} length={} sum={:?}",
            context.name(),
            i,
            f.name,
            f.matrix,
            f.phi.len(),
            sum(&f.phi),
        );

        if std::env::var_os(format!("RUSTFLASH_{}_FUNCTIONAL_DUMP", context.name(),)).is_some() {
            for (j, w) in f.phi.iter().enumerate() {
                println!("{}_PHI {} {} {:?}", context.name(), i, j, w);
            }
        }
    }

    println!("{}_MERGED_SCORE_POINT=PASS", context.name());
    println!("{}_MERGED_OUTPUT_POINT=PASS", context.name());

    println!(
        "{}_FUNCTIONAL_WEIGHTS families={} coefficients={}",
        context.name(),
        functions.len(),
        total,
    );

    println!("{}_FUNCTIONAL_WEIGHTS_NATIVE=PASS", context.name());
    println!("{}_U3_ALLOCATION=PENDING", context.name());
    println!("{}_FUNCTIONAL_BINDING=PENDING", context.name());

    Ok(A0Reads {
        maxima,
        families: functions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(n: u64) -> E {
        E::from_base(Fp::from_canonical(n).unwrap())
    }

    #[test]
    fn exact_block_rows_order() {
        let got = block_rows(&[e(2), e(3)], &[e(5), e(7), e(11)]).unwrap();

        assert_eq!(got, [e(10), e(14), e(22), e(15), e(21), e(33),],);
    }

    #[test]
    fn exact_token_phi() {
        let hi = [E::ZERO, E::ONE, E::ZERO, E::ZERO];

        let lo = [E::ONE, E::ZERO, E::ONE, E::ZERO];

        let phi = token_phi(&hi, &lo).unwrap();

        assert_eq!(phi.len(), 64);

        // I=1, x=10: token=26.
        for (i, &w) in phi.iter().enumerate() {
            assert_eq!(w, if i == 26 { E::ONE } else { E::ZERO });
        }
    }

    #[test]
    fn exact_long_phi() {
        let zc = [E::ZERO, E::ZERO, E::ZERO, E::ZERO, E::ZERO, E::ONE, E::ZERO];

        let mut token = vec![E::ZERO; 64];

        token[17] = E::ONE;

        let phi = long_phi(&zc, &token, 2).unwrap();

        for (i, &w) in phi.iter().enumerate() {
            assert_eq!(w, if i == 145 { E::ONE } else { E::ZERO });
        }
    }

    #[test]
    fn exact_long_phi_at_random_point() {
        let zc = [e(2), e(3), e(5), e(7), e(11), e(13), e(17)];

        let token = [e(19), e(23), e(29), e(31), e(37), e(41)];

        let phi = long_phi(&zc, &eq_table(&token).unwrap(), 2).unwrap();

        let mut point = zc[5..].to_vec();

        point.extend_from_slice(&token);

        assert_eq!(phi, eq_table(&point).unwrap());
    }

    #[test]
    fn off_diagonal_marginals_exact() {
        let (wi, wj) = tile_marginals(&[E::ZERO], &[E::ZERO, E::ONE]).unwrap();

        assert_eq!(wi, [E::ZERO, E::ZERO, E::ZERO, E::ONE],);

        assert_eq!(wj, [E::ZERO, E::ONE, E::ZERO, E::ZERO],);
    }

    #[test]
    fn excluded_tile_has_no_projection() {
        let (wi, wj) = tile_marginals(&[e(7)], &[E::ONE, E::ONE]).unwrap();

        assert_eq!(wi, vec![E::ZERO; 4]);
        assert_eq!(wj, vec![E::ZERO; 4]);
    }

    #[test]
    fn malformed_geometry_rejected() {
        assert!(block_rows(&[], &[E::ONE]).is_err());

        assert!(token_phi(&[E::ONE; 3], &[E::ONE; 4],).is_err());

        assert!(long_phi(&[E::ONE; 1], &[E::ONE; 64], 2).is_err());

        assert!(tile_marginals(&[E::ONE; 2], &[E::ONE; 2],).is_err());
    }

    #[test]
    fn invalid_family_rejected() {
        let mut f = Vec::new();

        assert!(push(&mut f, "bad", MatrixFamily::Ah, vec![E::ONE; 63], 64).is_err());

        push(&mut f, "ah@test", MatrixFamily::Ah, vec![E::ONE; 64], 64).unwrap();

        assert!(push(&mut f, "ah@test", MatrixFamily::Ah, vec![E::ONE; 64], 64).is_err());
    }
}
