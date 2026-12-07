//! Native REQ structural security load.
//!
//! Upstream: blocks/iop/req.h, req_load().
//!
//! This derives the maxima over request groups.
//! Randomness tails and reference round records
//! are not inputs to the load arithmetic.
//!
//! The bound request geometry is not independently
//! authorized by this module.

use flashprove_iop::{
    code::{ceil_log2, Codes},
    req_bound::BoundRequest,
    shapes::OracleShape,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReqLoad {

    pub k: u32,

    pub slots: u64,

    pub cube_bits: u32,

    pub rows: u64,

    pub rows_a_draw: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupLoadEntry {

    pub index: usize,

    pub k: u32,

    pub h: u32,

    pub kept_before: u64,

    pub kept_here: u64,

    pub slots: u64,

    pub rows: u64,

    pub rows_a_draw: u64,

    pub cube_bits: u32,
}

fn add(a: u64, b: u64) -> Result<u64, String> {

    a.checked_add(b)
        .ok_or_else(
            || "REQ load addition overflow".into()
        )
}

fn mul(a: u64, b: u64) -> Result<u64, String> {

    a.checked_mul(b)
        .ok_or_else(
            || "REQ load multiplication overflow".into()
        )
}

fn pow2(k: u32) -> Result<u64, String> {

    1_u64.checked_shl(k)
        .ok_or_else(
            || "REQ load shift overflow".into()
        )
}

/// Matches the cube closure in upstream req_load().
///
/// The REQ frame's two message lengths are used
/// here, including for initial riders, as in C++.
///
/// No randomness-tail dimensions enter this function.
pub fn load_cube_bits(
    o: &OracleShape,
    log_ell: u32,
    log_mask_ell: u32,
) -> Result<u32, String> {

    if log_ell > 32 || log_mask_ell > 32 {

        return Err(
            "unsupported REQ message logarithm".into()
        );
    }

    let main = if o.main_rows > 0 {

        ceil_log2(o.main_rows)
            .checked_add(log_ell)
            .ok_or("REQ main cube overflow")?

    } else {

        0
    };

    let mask = if o.mask_rows > 0 {

        ceil_log2(o.mask_rows)
            .checked_add(log_mask_ell)
            .ok_or("REQ mask cube overflow")?

    } else {

        0
    };

    if o.main_rows > 0 && o.mask_rows > 0 {

        main.max(mask)
            .checked_add(1)
            .ok_or_else(
                || "REQ mixed cube overflow".into()
            )

    } else {

        main.checked_add(mask)
            .ok_or_else(
                || "REQ cube overflow".into()
            )
    }
}

pub fn group_slots(
    kept_here: u64,
) -> Result<u64, String> {

    let rows = add(1, kept_here)?;

    pow2(ceil_log2(rows))
}

impl ReqLoad {

    /// Maximum closing relation inventory at a
    /// supplied candidate number of positions.
    pub fn batched_rows(
        &self,
        positions: u64,
    ) -> Result<u64, String> {

        add(
            self.rows,
            mul(
                self.rows_a_draw,
                positions,
            )?,
        )
    }
}

/// Derive the exact structural REQ load.
///
/// open_rows must originate from the model's
/// subproof contract, not a residual subtraction
/// from the reference BAT round.
pub fn derive_req_load(
    request: &BoundRequest,
    log_ell: u32,
    log_mask_ell: u32,
    open_rows: &[u64],
) -> Result<(ReqLoad, Vec<GroupLoadEntry>), String> {

    request.validate()
        .map_err(|e| e.to_string())?;

    let links = &request.request.links;

    if links.is_empty()
        || open_rows.len() != links.len()
    {

        return Err(
            "REQ open-row inventory mismatch".into()
        );
    }

    let groups = request.groups()
        .map_err(|e| e.to_string())?;

    if groups.len() != links.len() + 1 {

        return Err(
            "REQ group inventory mismatch".into()
        );
    }

    let mut load = ReqLoad {

        k: 0,

        slots: 1,

        cube_bits: 0,

        rows: 0,

        rows_a_draw: 0,
    };

    for rider in &request.riders {

        load.cube_bits = load.cube_bits.max(
            load_cube_bits(
                &rider.shape,
                log_ell,
                log_mask_ell,
            )?
        );
    }

    let mut entries = Vec::new();

    for (l, group) in groups.iter()
        .enumerate()
    {

        let mut rows = if l < links.len() {

            open_rows[l]

        } else {

            0
        };

        let mut cube_bits = 0_u32;

        if l > 0 {

            rows = add(
                rows,
                add(
                    1,
                    u64::from(
                        request.request.answers
                    ),
                )?,
            )?;

            let carrying =
                group.carrying.as_ref()
                    .ok_or(
                        "missing carrying oracle"
                    )?;

            cube_bits = cube_bits.max(
                load_cube_bits(
                    carrying,
                    log_ell,
                    log_mask_ell,
                )?
            );
        }

        let mut kept_before = 0_u64;

        for kept in &group.kept {

            rows = add(
                rows,
                mul(
                    2,
                    u64::from(
                        kept.shape.answers
                    ),
                )?,
            )?;

            kept_before = add(
                kept_before,
                kept.shape.main_rows,
            )?;
        }

        if let Some(link) = links.get(l) {

            for m in &link.messages {

                rows = add(
                    rows,
                    u64::from(m.shape.answers),
                )?;

                cube_bits = cube_bits.max(
                    load_cube_bits(
                        &m.shape,
                        log_ell,
                        log_mask_ell,
                    )?
                );
            }
        }

        let mut kept_here = 0_u64;

        if let Some(next) = groups.get(l+1) {

            for kept in &next.kept {

                kept_here = add(
                    kept_here,
                    kept.shape.main_rows,
                )?;
            }
        }

        let slots = group_slots(kept_here)?;

        let rows_a_draw = if l > 0 {

            add(3, kept_before)?

        } else {

            0
        };

        load.k = load.k.max(group.k);

        load.slots = load.slots.max(slots);

        load.cube_bits =
            load.cube_bits.max(cube_bits);

        load.rows = load.rows.max(rows);

        load.rows_a_draw =
            load.rows_a_draw.max(rows_a_draw);

        entries.push(GroupLoadEntry {

            index: l,

            k: group.k,

            h: group.h,

            kept_before,

            kept_here,

            slots,

            rows,

            rows_a_draw,

            cube_bits,
        });
    }

    Ok((load, entries))
}

/// Fixture-independent wrapper using the two
/// bound REQ code message dimensions.
pub fn load_from_bound_codes(
    codes: &Codes,
    request: &BoundRequest,
    open_rows: &[u64],
) -> Result<(ReqLoad, Vec<GroupLoadEntry>), String> {

    request.validate_codes(codes)
        .map_err(|e| e.to_string())?;

    let main = codes.base
        .get(request.request.code as usize)
        .ok_or("missing REQ main code")?;

    let mask = codes.mask
        .get(request.request.mask_code as usize)
        .ok_or("missing REQ mask code")?;

    derive_req_load(
        request,
        ceil_log2(main.ell),
        ceil_log2(mask.ell),
        open_rows,
    )
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn no_kept_rows_one_slot() {

        assert_eq!(
            group_slots(0).unwrap(),
            1,
        );
    }

    #[test]
    fn four_kept_rows_eight_slots() {

        assert_eq!(
            group_slots(4).unwrap(),
            8,
        );
    }

    #[test]
    fn one_kept_row_two_slots() {

        assert_eq!(
            group_slots(1).unwrap(),
            2,
        );
    }

    #[test]
    fn slot_overflow_rejected() {

        assert!(
            group_slots(u64::MAX)
                .is_err()
        );
    }

    #[test]
    fn affine_relation_bound() {

        let l = ReqLoad {

            k:9,

            slots:8,

            cube_bits:24,

            rows:12,

            rows_a_draw:7,
        };

        assert_eq!(
            l.batched_rows(218).unwrap(),
            1538,
        );
    }

    #[test]
    fn relation_overflow_rejected() {

        let l = ReqLoad {

            k:9,

            slots:8,

            cube_bits:24,

            rows:12,

            rows_a_draw:7,
        };

        assert!(
            l.batched_rows(u64::MAX)
                .is_err()
        );
    }

    #[test]
    fn mixed_oracle_cube() {

        let o = OracleShape {

            code:Some(0),

            main_rows:32,

            main_deg:1,

            mask_rows:2,

            mask_code:Some(0),

            answers:1,
        };

        assert_eq!(
            load_cube_bits(&o,17,13)
                .unwrap(),
            23,
        );
    }

    #[test]
    fn mask_only_oracle_cube() {

        let o = OracleShape {

            code:None,

            main_rows:0,

            main_deg:1,

            mask_rows:8,

            mask_code:Some(0),

            answers:1,
        };

        assert_eq!(
            load_cube_bits(&o,17,13)
                .unwrap(),
            16,
        );
    }
}
