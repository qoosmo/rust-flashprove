//! Model-specific WF declarations and capacities.
//! Port of wf_units.h, wf_frame.h, and WF mask counts.
//!
//! Structural only. Does not verify a KEY proof.

use crate::native_wf_partition::{
    cut, index_mask_entries, multiplicity_layout, planes_of, validate_parts, MultiplicityBlock,
    Planes, WfPart, WfRun,
};

use crate::model_weight_factors::policy_layout;

#[derive(Debug, Clone, Copy)]
pub struct Unit {
    pub first_row: u64,
    pub rows: u64,
    pub digits: u64,
    pub embedding: bool,
}

#[derive(Debug, Clone)]
pub struct Lookup {
    pub name: &'static str,
    pub d: u32,
    pub weights: Vec<u64>,
    pub offset: u64,
    pub first_bound: Vec<u32>,
    pub parts: Vec<WfPart>,
    pub planes: Planes,
}

#[derive(Debug)]
pub struct WfModel {
    pub units: Vec<Unit>,
    pub rows: u64,
    pub k_col: u32,
    pub lookups: Vec<Lookup>,
    pub blocks: Vec<MultiplicityBlock>,
    pub pending: u64,
    pub index_masks: u64,
    pub own_masks: u64,
    pub batched_rows: u64,
    pub main_rows: u64,
    pub own_mask_rows: u64,
    pub index_mask_rows: u64,
}

fn number(policy: &str, key: &str) -> Result<u64, String> {
    let mut value = None;
    for line in policy.lines() {
        let w: Vec<_> = line.split_whitespace().collect();
        if w.first() == Some(&key) {
            if w.len() != 2 || value.is_some() {
                return Err(format!("invalid {key}"));
            }
            value = Some(w[1].parse::<u64>().map_err(|e| e.to_string())?);
        }
    }
    value.ok_or_else(|| format!("missing {key}"))
}

fn group(policy: &str, name: &str) -> Result<[u32; 5], String> {
    let mut result = None;
    for line in policy.lines() {
        let w: Vec<_> = line.split_whitespace().collect();
        if w.first() == Some(&"group") && w.get(1) == Some(&name) {
            if w.len() != 7 || result.is_some() {
                return Err(format!("invalid group {name}"));
            }
            let mut a = [0_u32; 5];
            for i in 0..5 {
                a[i] = w[i + 2].parse::<u32>().map_err(|e| e.to_string())?;
            }
            result = Some(a);
        }
    }
    result.ok_or_else(|| format!("missing group {name}"))
}

fn run(row: u64, n: u64, stride: u64) -> WfRun {
    WfRun {
        first_place: 0,
        first_row: row,
        places: n,
        stride,
    }
}

fn pow(k: u32) -> Result<u64, String> {
    if k >= 63 {
        return Err("WF power overflow".into());
    }
    Ok(1_u64 << k)
}

fn mask_rows(entries: u64, ell: u64, s: u64) -> Result<u64, String> {
    crate::native_wf_partition::mask_rows(entries, ell, s)
}

pub fn declarations(
    units: &[Unit],
    rows: u64,
    k_col: u32,
    part_log: u32,
) -> Result<Vec<Lookup>, String> {
    if units.is_empty()
        || rows == 0
        || rows % 2 != 0
        || rows >= 1 << 40
        || part_log == 0
        || part_log > 40
    {
        return Err("invalid WF model geometry".into());
    }

    if part_log > crate::native_wf_geometry::ceil_log2(rows)? {
        return Err("WF part larger than matrix".into());
    }

    let mut end = 0_u64;

    for u in units {
        if u.first_row != end
            || u.rows == 0
            || !matches!(u.digits, 2 | 4)
            || u.rows % u.digits != 0
            || (u.digits == 4) != u.embedding
        {
            return Err("invalid weight unit geometry".into());
        }

        end = end.checked_add(u.rows).ok_or("unit overflow")?;

        if end > rows {
            return Err("unit outside matrix".into());
        }
    }

    let mut weights = Vec::new();

    for u in units {
        if u.digits == 2 {
            weights.push(run(u.first_row, u.rows / 2, u.rows / 2));
        }
    }

    let mut bytes = weights.clone();

    for u in units {
        if u.digits == 4 {
            let h = u.rows / 4;
            bytes.push(run(u.first_row, h, h));
            bytes.push(run(u.first_row + 2 * h, h, h));
        }
    }

    for y in (end..rows).step_by(2) {
        bytes.push(run(y, 1, 1));
    }

    let order = if k_col >= 9 {
        vec![2, 1, 0, 5, 4, 3, 8, 7, 6]
    } else {
        Vec::new()
    };

    let mut out = Vec::new();

    for (name, d, w, offset, entries, log, apart) in [
        ("bytes", 8, vec![1], 128, bytes, part_log, 1),
        ("weights", 13, vec![1, 256], 4096, weights, part_log - 1, 0),
    ] {
        let parts = cut(&entries, log, apart)?;
        validate_parts(&parts, w.len() as u64, rows)?;

        let planes = planes_of(&parts, k_col)?;

        out.push(Lookup {
            name,
            d,
            weights: w,
            offset,
            first_bound: order.clone(),
            parts,
            planes,
        });
    }

    Ok(out)
}

/// Validates physical coverage without relying
/// on a reference list of row indices.
pub fn coverage(lookups: &[Lookup], units: &[Unit], rows: u64) -> Result<(), String> {
    if lookups.len() != 2 || rows > 1 << 24 {
        return Err("unsupported coverage geometry".into());
    }

    let mut expected = vec![false; rows as usize];

    for u in units {
        let end = u.first_row.checked_add(u.rows).ok_or("coverage overflow")?;

        if end > rows {
            return Err("coverage outside matrix".into());
        }

        if u.digits == 2 {
            expected[u.first_row as usize..end as usize].fill(true);
        }
    }

    for (i, l) in lookups.iter().enumerate() {
        let mut seen = vec![false; rows as usize];

        for p in &l.parts {
            for r in &p.runs {
                for q in 0..l.weights.len() as u64 {
                    for j in 0..r.places {
                        let row = r.first_row + j + q * r.stride;

                        let slot = seen.get_mut(row as usize).ok_or("row outside coverage")?;

                        if *slot {
                            return Err("duplicate WF row".into());
                        }

                        *slot = true;
                    }
                }
            }
        }

        if i == 0 && seen.iter().any(|x| !*x) {
            return Err("bytes omit matrix rows".into());
        }

        if i == 1 && seen != expected {
            return Err("weights cover incorrect rows".into());
        }
    }

    Ok(())
}

fn lkp_planes(l: &Lookup) -> u64 {
    u64::from(l.planes.count)
}

pub fn lookup_capacity(l: &Lookup, k_col: u32) -> Result<(u64, u64), String> {
    let planes = lkp_planes(l);
    let j = l.parts.len() as u64;
    let d = u64::from(l.d);
    let mu = u64::from(l.planes.mu);

    if planes < 2 || j == 0 {
        return Err("invalid lookup capacity".into());
    }

    let mut masks = 7 + 6 * (planes - 2) + 5 * (j - 1);
    let mut rows = (planes - 1) + (j - 1) + d + 1 + 2 + 1;

    for part in &l.parts {
        let v = u64::from(part.log_places) + u64::from(k_col);

        masks += v * (v + 4);
        rows += v;
    }

    masks += d * (2 * mu + d + 4);
    masks += 1 + mu + 2 * d;
    masks += 4 + 2 * (mu + d);

    Ok((masks - 2 * j, rows))
}

pub fn derive(policy: &[u8]) -> Result<WfModel, String> {
    let lay = policy_layout(policy)?;

    let mut units = Vec::new();

    for u in &lay.units {
        units.push(Unit {
            first_row: u.off as u64,
            rows: u.rows as u64,
            digits: u.digits as u64,
            embedding: u.x == 12,
        });
    }

    let text = std::str::from_utf8(policy).map_err(|e| e.to_string())?;

    let rows = lay.rows as u64;
    let k_col = lay.lk as u32;

    let part_log = u32::try_from(number(text, "ranges-part")?).map_err(|_| "invalid range part")?;

    let samples = number(text, "answers")?;

    let range_group = group(text, "once-ranges")?;
    let own_group = group(text, "once-own")?;

    let lookups = declarations(&units, rows, k_col, part_log)?;

    coverage(&lookups, &units, rows)?;

    let geometry: Vec<_> = lookups.iter().map(|l| (l.d, l.planes)).collect();

    let blocks = multiplicity_layout(&geometry, pow(range_group[2])?)?;

    let pending = lookups.iter().map(|l| l.parts.len() as u64).sum::<u64>();

    let index_masks = index_mask_entries(pending, k_col)?;

    let mut own_masks = 0;
    let mut batched_rows = samples;

    for l in &lookups {
        let (m, r) = lookup_capacity(l, k_col)?;
        own_masks += m;
        batched_rows += r;
    }

    let main_rows = blocks.last().ok_or("no multiplicities")?.row + 1;

    let own_mask_rows = mask_rows(own_masks, pow(range_group[4])?, samples)?;

    let index_mask_rows = mask_rows(index_masks, pow(own_group[4])?, samples)?;

    Ok(WfModel {
        units,
        rows,
        k_col,
        lookups,
        blocks,
        pending,
        index_masks,
        own_masks,
        batched_rows,
        main_rows,
        own_mask_rows,
        index_mask_rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units() -> Vec<Unit> {
        vec![
            Unit {
                first_row: 0,
                rows: 8,
                digits: 2,
                embedding: false,
            },
            Unit {
                first_row: 8,
                rows: 8,
                digits: 4,
                embedding: true,
            },
            Unit {
                first_row: 16,
                rows: 4,
                digits: 2,
                embedding: false,
            },
        ]
    }

    #[test]
    fn actual_order_and_coverage() {
        let u = units();

        let x = declarations(&u, 24, 3, 4).unwrap();
        coverage(&x, &u, 24).unwrap();

        assert_eq!(x[0].name, "bytes");
        assert_eq!(x[1].name, "weights");

        let r = &x[0].parts[0].runs;

        assert_eq!(r[0].first_row, 0);
        assert_eq!(r[1].first_row, 16);
        assert_eq!(r[2].first_row, 8);

        assert_eq!(x[1].parts.len(), 1);
        assert_eq!(x[1].parts[0].runs.len(), 2);
    }

    #[test]
    fn four_digits_only_embedding() {
        let mut u = units();
        u[1].embedding = false;

        assert!(declarations(&u, 24, 3, 4).is_err());
    }

    #[test]
    fn reject_missing_or_overlapping_units() {
        let mut u = units();
        u[1].first_row = 9;

        assert!(declarations(&u, 24, 3, 4).is_err());

        u[1].first_row = 7;

        assert!(declarations(&u, 24, 3, 4).is_err());
    }

    #[test]
    fn reject_omitted_byte_rows() {
        let u = units();
        let mut x = declarations(&u, 24, 3, 4).unwrap();

        x[0].parts.pop();

        assert!(coverage(&x, &u, 24).is_err());
    }

    #[test]
    fn reject_duplicate_rows() {
        let u = units();
        let mut x = declarations(&u, 24, 3, 4).unwrap();

        let r = x[0].parts[0].runs[0];
        x[0].parts[0].runs.push(r);

        assert!(coverage(&x, &u, 24).is_err());
    }

    #[test]
    fn lookup_capacity_direct_sum() {
        let u = units();
        let x = declarations(&u, 24, 3, 4).unwrap();

        for l in &x {
            let (own, _) = lookup_capacity(l, 3).unwrap();

            let j = l.parts.len() as u64;
            let d = l.d as u64;
            let mu = l.planes.mu as u64;

            let mut n = 7 + 6 * (lkp_planes(l) - 2) + 5 * (j - 1);

            for p in &l.parts {
                for k in 0..p.log_places as u64 + 3 {
                    n += 2 * k + 5;
                }
            }

            for k in 0..d {
                n += 2 * (mu + k) + 5;
            }

            n += 1 + mu + 2 * d;
            n += 1 + 2 * (mu + d) + 2 + 1;

            assert_eq!(own, n - 2 * j);
        }
    }
}
