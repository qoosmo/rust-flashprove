//! Native lookup argument round planning.
//!
//! Port of blocks/numbers/blocks.h::plan_lookup.
//!
//! Generates physical, non-compact round records.
//! Does not consume reference round records.
//!
//! The caller supplies the lookup dimensions.
//! Deriving actual model forest dimensions and
//! authorizing the complete protocol remain
//! separate responsibilities.

use flashprove_transcript::first_query::Round;

use crate::native_first_plan::{
    FirstPlanner,
    PscSpec,
};

const GOLDILOCKS: u128 =
    (1_u128 << 64) - (1_u128 << 32) + 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupSpec {

    /// Key variables when parts is empty.
    pub v: u32,

    /// Public table variables.
    pub d: u32,

    /// Multiplicity-plane variables.
    pub mu: u32,

    /// Several tables share one shifted union.
    pub shifted: bool,

    /// Zero denotes all 2^mu bit positions.
    pub live: u64,

    /// Optional separate key-product trees.
    pub parts: Vec<u32>,
}

#[derive(Debug, Clone)]
pub struct LookupPlan {

    pub live: u64,

    pub key_parts: Vec<u32>,

    pub keys: u128,

    pub rounds: Vec<Round>,
}

fn add(a: u64, b: u64) -> Result<u64, String> {

    a.checked_add(b)
        .ok_or_else(
            || "lookup count overflow".into()
        )
}

fn mul(a: u64, b: u64) -> Result<u64, String> {

    a.checked_mul(b)
        .ok_or_else(
            || "lookup count overflow".into()
        )
}

fn power(k: u32) -> Result<u128, String> {

    1_u128.checked_shl(k)
        .ok_or_else(
            || "lookup power overflow".into()
        )
}

impl LookupSpec {

    pub fn forest(
        v: u32,
        d: u32,
        shifted: bool,
    ) -> Self {

        Self {
            v,
            d,
            mu: 5,
            shifted,
            live: 0,
            parts: Vec::new(),
        }
    }

    pub fn validate(
        &self,
    ) -> Result<
        (u64, Vec<u32>, u128),
        String
    > {

        if self.mu < 1 || self.mu > 6 {

            return Err(
                "invalid multiplicity-plane dimension"
                    .into()
            );
        }

        // The native planner has deliberately
        // bounded dimensions and inventories.
        if self.d > 63
            || self.v > 63
            || self.parts.len() > 64
        {

            return Err(
                "unsupported lookup dimension".into()
            );
        }

        let slots =
            1_u64 << self.mu;

        let w = if self.live == 0 {

            slots

        } else {

            self.live
        };

        if w < 2 || w > slots {

            return Err(
                "invalid live multiplicity bits"
                    .into()
            );
        }

        let parts = if self.parts.is_empty() {

            vec![self.v]

        } else {

            self.parts.clone()
        };

        let mut keys = 0_u128;

        for &v in &parts {

            if v > 63 {

                return Err(
                    "unsupported key part dimension"
                        .into()
                );
            }

            keys = keys.checked_add(
                power(v)?
            ).ok_or(
                "key count overflow"
            )?;
        }

        let multiplicity_bound =
            power(w as u32)?;

        if keys >= multiplicity_bound {

            return Err(
                "multiplicity cannot count all keys"
                    .into()
            );
        }

        let total_bound =
            power(self.d)?
                .checked_mul(
                    multiplicity_bound - 1
                )
                .ok_or(
                    "multiplicity sum overflow"
                )?;

        if total_bound >= GOLDILOCKS {

            return Err(
                "multiplicity sum can wrap in Goldilocks"
                    .into()
            );
        }

        Ok((w, parts, keys))
    }

    /// Independent closed-form count of the
    /// physical lookup round records.
    pub fn round_count(
        &self,
    ) -> Result<u64, String> {

        let (w, parts, _) =
            self.validate()?;

        // LKP, optional shift, tie PSCs,
        // part-root PSCs, and JOIN.

        let mut n = add(
            2,
            u64::from(self.shifted),
        )?;

        n = add(
            n,
            mul(3,w-1)?,
        )?;

        n = add(
            n,
            mul(
                3,
                parts.len() as u64 - 1,
            )?,
        )?;

        // Each tree level l contributes
        // l + extra + 4 physical rounds:
        // PSC epsilon, l+extra PSC rounds,
        // PSC Y, PSC values, LINE.

        for v in parts {

            let v = u64::from(v);

            n = add(
                n,
                mul(v,add(v,7)?)?/2,
            )?;
        }

        let d = u64::from(self.d);

        let mu = u64::from(self.mu);

        let table =
            mul(
                d,
                add(
                    add(d,7)?,
                    mul(2,mu)?,
                )?,
            )?/2;

        n = add(n,table)?;

        // Leaves:
        // epsilon + d+mu rounds.
        //
        // ZERO:
        // one record.
        //
        // Bits:
        // epsilon + d+mu rounds + Y + values.

        n = add(
            n,
            add(
                mul(2,add(d,mu)?)?,
                5,
            )?,
        )?;

        Ok(n)
    }
}

/// Generate the lookup argument using the
/// already validated first-chain primitives.
///
/// No record depends on a reference transcript.
pub fn plan_lookup(
    spec: &LookupSpec,
    saved: bool,
) -> Result<LookupPlan, String> {

    let (w, parts, keys) =
        spec.validate()?;

    let mut p = FirstPlanner::new(saved);

    if spec.shifted {

        p.challenge("LKP shift",1)?;
    }

    p.challenge("LKP",1)?;

    // Tie the key-product root to the
    // multiplicity-plane roots.

    for j in 0..w-1 {

        p.psc(&PscSpec {

            degree: Vec::new(),

            degree_y: 3,

            values: if j == 0 { 3 } else { 2 },

            with_y: true,
        })?;
    }

    // Separate key-part roots.

    for _ in 1..parts.len() {

        p.psc(&PscSpec {

            degree: Vec::new(),

            degree_y: 2,

            values: 2,

            with_y: true,
        })?;
    }

    p.join(spec.mu)?;

    // Key-product trees.

    for &v in &parts {

        p.product_tree(v, 0)?;
    }

    // Public-table product tree, carrying
    // the multiplicity plane dimensions.

    p.product_tree(spec.d, spec.mu)?;

    // Public-table leaves:
    // degree bounds 3 for table variables
    // and 2 for multiplicity variables.
    // No PSC Y or values records.

    let mut degree =
        vec![3_u64;spec.d as usize];

    degree.extend(
        vec![2_u64;spec.mu as usize]
    );

    p.psc(&PscSpec {

        degree,

        degree_y: 0,

        values: 0,

        with_y: false,
    })?;

    let variables =
        u64::from(spec.d)
        + u64::from(spec.mu);

    p.zero(spec.d.checked_add(spec.mu).ok_or("lookup variable overflow")?)?;

    // Booleanity of all multiplicity bits.

    p.psc(&PscSpec {

        degree: vec![
            3_u64;
            variables as usize
        ],

        degree_y: 2,

        values: 1,

        with_y: true,
    })?;

    let rounds =
        p.into_rounds();

    if rounds.len() as u64
        != spec.round_count()?
    {

        return Err(
            "lookup closed-form count mismatch"
                .into()
        );
    }

    Ok(LookupPlan {

        live: w,

        key_parts: parts,

        keys,

        rounds,
    })
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn forest_dimensions() {

        let s =
            LookupSpec::forest(
                20,16,true,
            );

        let (w,parts,keys) =
            s.validate().unwrap();

        assert_eq!(w,32);

        assert_eq!(parts,vec![20]);

        assert_eq!(keys,1_u128<<20);
    }

    #[test]
    fn first_tie_payload() {

        let plan = plan_lookup(
            &LookupSpec::forest(
                20,16,true,
            ),
            true,
        ).unwrap();

        let r = &plan.rounds;

        assert_eq!(r[0].name,"LKP shift");

        assert_eq!(r[1].name,"LKP");

        assert_eq!(r[2].name,"PSC epsilon");

        assert_eq!(r[3].name,"PSC Y");

        assert_eq!(r[3].message_bytes,72);

        assert_eq!(r[4].name,"PSC values");

        assert_eq!(r[4].message_bytes,72);

        assert_eq!(r[7].message_bytes,48);
    }

    #[test]
    fn forest_round_count() {

        let s =
            LookupSpec::forest(
                20,16,true,
            );

        let plan =
            plan_lookup(&s,true)
                .unwrap();

        assert_eq!(
            s.round_count().unwrap(),
            677,
        );

        assert_eq!(
            plan.rounds.len(),
            677,
        );
    }

    #[test]
    fn shifted_union_adds_one_round() {

        let a=plan_lookup(
            &LookupSpec::forest(
                20,16,false,
            ),
            true,
        ).unwrap();

        let b=plan_lookup(
            &LookupSpec::forest(
                20,16,true,
            ),
            true,
        ).unwrap();

        assert_eq!(
            a.rounds.as_slice(),
            &b.rounds[1..],
        );
    }

    #[test]
    fn separate_key_parts() {

        let s=LookupSpec {

            v:0,
            d:8,
            mu:4,
            shifted:true,
            live:16,
            parts:vec![10,11,12],
        };

        let p=plan_lookup(
            &s,true,
        ).unwrap();

        assert_eq!(
            p.keys,
            1024+2048+4096,
        );

        assert_eq!(
            p.rounds.len() as u64,
            s.round_count().unwrap(),
        );
    }

    #[test]
    fn invalid_mu_rejected() {

        let mut s=
            LookupSpec::forest(
                20,16,true,
            );

        s.mu=0;

        assert!(
            plan_lookup(&s,true)
                .is_err()
        );

        s.mu=7;

        assert!(
            plan_lookup(&s,true)
                .is_err()
        );
    }

    #[test]
    fn insufficient_multiplicity_bits_rejected() {

        let mut s=
            LookupSpec::forest(
                20,16,true,
            );

        s.live=20;

        assert!(
            plan_lookup(&s,true)
                .is_err()
        );
    }

    #[test]
    fn multiplicity_wrap_rejected() {

        let s=
            LookupSpec::forest(
                20,33,true,
            );

        assert!(
            plan_lookup(&s,true)
                .is_err()
        );
    }

    #[test]
    fn too_many_live_bits_rejected() {

        let mut s=
            LookupSpec::forest(
                20,16,true,
            );

        s.live=33;

        assert!(
            plan_lookup(&s,true)
                .is_err()
        );
    }

    #[test]
    fn saved_coefficient_changes_payload() {

        let s=
            LookupSpec::forest(
                20,16,true,
            );

        let a=plan_lookup(
            &s,true,
        ).unwrap();

        let b=plan_lookup(
            &s,false,
        ).unwrap();

        assert_eq!(
            a.rounds.len(),
            b.rounds.len(),
        );

        assert_eq!(
            b.rounds[3].message_bytes,
            a.rounds[3].message_bytes+24,
        );
    }
}

/// Generate the physical lookup plan from
/// an independently constructed model forest.
///
/// The caller remains responsible for the
/// forest's semantic and configuration binding.
pub fn plan_forest(
    forest: &flashprove_iop::lookup_forest::Forest,
    saved: bool,
) -> Result<LookupPlan, String> {

    let calls = forest.iota.len();

    if calls == 0 || calls > 16 {
        return Err(
            "invalid model forest call count".into()
        );
    }

    forest.validate_padding()
        .map_err(|e| e.to_string())?;

    let spec = LookupSpec::forest(
        forest.key_variables(),
        forest.table_variables(),
        calls > 1,
    );

    plan_lookup(&spec, saved)
}

/// Native geometry for all initial lookup
/// forests in the currently supported model.
///
/// The current policy uses the same public
/// feed-forward lookup geometry in both
/// ordinary layer groups.
///
/// No proof or reference parameter records
/// enter this function.
pub fn initial_model_forest(
    policy: &[u8],
    scales: &[u8],
    group: usize,
    groups: usize,
    token: u32,
    vocabulary: u32,
) -> Result<
    flashprove_iop::lookup_forest::Forest,
    String,
> {

    if groups < 3
        || groups % 2 == 0
        || group >= groups
    {
        return Err(
            "unsupported model segment topology".into()
        );
    }

    if group + 1 == groups {

        return Ok(
            crate::head_lookup::reconstruct(
                policy,
                token,
                vocabulary,
            )?.forest
        );
    }

    if group % 2 == 0 {

        return crate::lookup_public::reconstruct(
            policy
        );
    }

    Ok(
        crate::attention_lookup::reconstruct(
            policy,
            scales,
            group / 2,
        )?.forest
    )
}
