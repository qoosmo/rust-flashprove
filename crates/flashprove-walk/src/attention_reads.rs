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
    if hi.len() != 4 || lo.len() != 4 {
        return Err("A0 READS: token geometry");
    }

    let low = eq_table(lo)?;

    block_rows(hi, &low)
}

/// lng(zc, ptk):
/// retain the last ls feature coordinates.
pub fn long_phi(zc: &[E], token: &[E]) -> Result<Vec<E>, &'static str> {
    if zc.len() != 7 || token.len() != 64 {
        return Err("A0 READS: long geometry");
    }

    let feature = eq_table(&zc[5..])?;

    block_rows(&feature, token)
}

/// Off-diagonal row and column marginals.
///
/// The unused sg=nt-1 slot contributes
/// to neither marginal.
pub fn tile_marginals(rp: &[E], rs: &[E]) -> Result<(Vec<E>, Vec<E>), &'static str> {
    if rp.len() != 1 || rs.len() != 2 {
        return Err("A0 READS: tile geometry");
    }

    let ep = eq_table(rp)?;
    let es = eq_table(rs)?;

    let mut wi = vec![E::ZERO; 4];
    let mut wj = vec![E::ZERO; 4];

    for (p, &wp) in ep.iter().enumerate() {
        for (sg, &ws) in es[..3].iter().enumerate() {
            let (i, j) = cover(4, p, sg)?;

            let w = wp * ws;

            wi[i] += w;
            wj[j] += w;
        }
    }

    let expected = E::ONE - rs[0] * rs[1];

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
) -> Result<(), String> {
    let expected = match matrix {
        MatrixFamily::As => 2048,
        MatrixFamily::Ah => 64,
        MatrixFamily::Ao | MatrixFamily::Qa => 256,
        MatrixFamily::Ba => 8192,
    };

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

    let state = &a.lookup.state;

    if state.at != context.arithmetic_at(2557)?
        || state.next_slot != 1929
        || s.scores.len() != 2
        || s.planes.len() != 4
    {
        return Err("A0 READS: initial inventory".into());
    }

    let g = &a.lookup.public.geometry;

    if (g.lt, g.lb, g.lgk, g.ldh) != (6, 4, 1, 7) {
        return Err("A0 READS: unsupported geometry".into());
    }

    let zx = &a.lookup.key.rho[..20];

    let mut functions = Vec::new();

    // Construct ptM and ptD:
    // tile/head coordinates from VPM/VPD,
    // query-token low coordinates from ziW,
    // key-token low coordinates from VPM/VPD.
    let mut pt_m = v.vpm.point[..4].to_vec();

    pt_m.extend_from_slice(&v.ziw[2..]);
    pt_m.extend_from_slice(last(&v.vpm.point, 4)?);

    let mut pt_d = v.vpd.point[..3].to_vec();

    pt_d.extend_from_slice(&v.ziw[2..]);
    pt_d.extend_from_slice(last(&v.vpd.point, 4)?);

    if pt_m.len() != 12 || pt_d.len() != 11 {
        return Err("A0 READS: value point shape".into());
    }

    // Shared as@zx projection:
    // every score lookup has the same
    // last lmS coordinates.
    for p in &s.planes {
        if last(&p.point, 11)? != last(zx, 11)? {
            return Err("A0 READS: merged score point mismatch".into());
        }
    }

    push(&mut functions, "as@zx", As, eq_table(last(zx, 11)?)?)?;

    push(&mut functions, "as@VPM", As, eq_table(last(&pt_m, 11)?)?)?;

    push(&mut functions, "as@VPD", As, eq_table(last(&pt_d, 11)?)?)?;

    // ah: one maximum projection for each
    // KFD score segment.
    for k in &s.scores {
        let name = match k.segment {
            Segment::FM => "ah@phiM-KFD-M",
            Segment::FD => "ah@phiM-KFD-D",
            _ => return Err("A0 READS: invalid KFD segment".into()),
        };

        push(&mut functions, name, Ah, token_phi(&k.wi, &k.zi)?)?;
    }

    let ri_e = &v.output.point[1..];

    let ri = &maxima.attained.point[..6];

    let rc = &maxima.attained.point[7..];

    let pj = &maxima.selected.point[..6];

    let pi = &maxima.selected.point[7..];

    let ri2 = &maxima.bits.point[..6];

    for (name, p) in [
        ("ah@ziW", v.ziw.as_slice()),
        ("ah@ziX", v.zix.as_slice()),
        ("ah@riE", ri_e),
        ("ah@ti", maxima.ti.as_slice()),
        ("ah@pi", pi),
        ("ah@ri2", ri2),
    ] {
        if p.len() != 6 {
            return Err("A0 READS: ah point dimension".into());
        }

        push(&mut functions, name, Ah, eq_table(p)?)?;
    }

    // The ao table is shared by WL and WH.
    // Compare the joined vectors explicitly,
    // rather than indexing beyond either slice.
    let mut low_w = v.ziw.clone();

    low_w.extend_from_slice(&v.zcw);

    let mut low_h = v.zih.clone();

    low_h.extend_from_slice(&v.zch);

    if low_w != low_h || low_w.as_slice() != last(zx, 13)? {
        return Err("A0 READS: merged output point mismatch".into());
    }

    push(
        &mut functions,
        "ao@zx",
        Ao,
        long_phi(&v.zcw, &eq_table(&v.ziw)?)?,
    )?;

    // qa: query and key score projections.
    for k in &s.scores {
        let r = &k.sc.point;

        let rc_k = last(r, 7)?;

        let (wi, wj, suffix) = match k.segment {
            Segment::FM => {
                let (wi, wj) = tile_marginals(&r[1..2], &r[2..4])?;

                (wi, wj, "M")
            }
            Segment::FD => {
                let w = eq_table(&r[1..3])?;

                (w.clone(), w, "D")
            }
            _ => return Err("A0 READS: score projection".into()),
        };

        push(
            &mut functions,
            &format!("qa@phiQ-KFD-{suffix}"),
            Qa,
            long_phi(rc_k, &token_phi(&wi, &k.zi)?)?,
        )?;

        push(
            &mut functions,
            &format!("qa@phiK-KFD-{suffix}"),
            Qa,
            long_phi(rc_k, &token_phi(&wj, &k.zj)?)?,
        )?;
    }

    push(
        &mut functions,
        "qa@o",
        Qa,
        long_phi(&v.zcw, &eq_table(ri_e)?)?,
    )?;

    push(
        &mut functions,
        "qa@VPM",
        Qa,
        long_phi(&v.zcw, &token_phi(&v.wjv, last(&v.vpm.point, 4)?)?)?,
    )?;

    let vd_hi = eq_table(&v.vpd.point[1..3])?;

    push(
        &mut functions,
        "qa@VPD",
        Qa,
        long_phi(&v.zcw, &token_phi(&vd_hi, last(&v.vpd.point, 4)?)?)?,
    )?;

    push(&mut functions, "qa@f-q", Qa, long_phi(rc, &eq_table(ri)?)?)?;

    push(&mut functions, "qa@f-kx", Qa, long_phi(rc, &eq_table(pj)?)?)?;

    // Multiplicity-plane projections.
    push(&mut functions, "bA-bits-0", Ba, a.row_weights.clone())?;

    push(&mut functions, "bA-bits-1", Ba, a.bit_row_weights.clone())?;

    push(&mut functions, "bA-pin", Ba, a.count_weights.clone())?;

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

    if total != 33792 {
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

        let phi = long_phi(&zc, &token).unwrap();

        for (i, &w) in phi.iter().enumerate() {
            assert_eq!(w, if i == 145 { E::ONE } else { E::ZERO });
        }
    }

    #[test]
    fn exact_long_phi_at_random_point() {
        let zc = [e(2), e(3), e(5), e(7), e(11), e(13), e(17)];

        let token = [e(19), e(23), e(29), e(31), e(37), e(41)];

        let phi = long_phi(&zc, &eq_table(&token).unwrap()).unwrap();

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

        assert!(long_phi(&[E::ONE; 6], &[E::ONE; 64],).is_err());

        assert!(tile_marginals(&[E::ONE; 2], &[E::ONE; 2],).is_err());
    }

    #[test]
    fn invalid_family_rejected() {
        let mut f = Vec::new();

        assert!(push(&mut f, "bad", MatrixFamily::Ah, vec![E::ONE; 63],).is_err());

        push(&mut f, "ah@test", MatrixFamily::Ah, vec![E::ONE; 64]).unwrap();

        assert!(push(&mut f, "ah@test", MatrixFamily::Ah, vec![E::ONE; 64],).is_err());
    }
}
