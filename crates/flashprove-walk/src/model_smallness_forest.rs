//! Smallness digit forest.
//! Reuses the native PSC, product-level and leaf kernels.
//!
//! Upstream: forestPad(), forestTie(), piecesF().
//! This reconstructs equations; it does not discharge
//! their committed-array evaluations.

use flashprove_field::{Ext3 as E, Fp};
use flashprove_iop::hidden::{reduce_mask_only, Affine};
use flashprove_iop::psc;

use crate::lookup_leaves::LookupLeaves;
use crate::lookup_levels::{
    default_order, draw_point, eq_index, forest_range_order, level, LookupState, ProductClaim,
};
use crate::model_smallness::SmallnessState;
use crate::psc_channel::PscChannel;
use crate::ChainWalk;

fn e(x: u64) -> E {
    E::from_base(Fp::from_canonical(x).unwrap())
}

#[derive(Debug, Clone, Copy)]
pub struct Geometry {
    pub dt: usize,
    pub rk: usize,
    pub kt: usize,
    pub ck: usize,
    pub nt: usize,
    pub v: usize,
    pub d: usize,
    pub real_per_call: usize,
    pub padded_per_call: usize,
    pub padding_per_call: usize,
}

impl Geometry {
    pub fn from_shape(rows: usize, tau: usize, lid: usize) -> Result<Self, String> {
        if rows == 0 || tau == 0 || !tau.is_power_of_two() {
            return Err("DIGIT_FOREST: unsupported shape".into());
        }

        let real_per_call = rows
            .checked_mul(tau)
            .ok_or("DIGIT_FOREST: key count overflow")?;

        let padded_per_call = real_per_call
            .checked_next_power_of_two()
            .ok_or("DIGIT_FOREST: padded key count overflow")?;

        let padding_per_call = padded_per_call - real_per_call;

        let n = padded_per_call.trailing_zeros() as usize;

        let dt = n.min(lid);

        if dt < 10 || n >= 31 || n - dt >= 8 {
            return Err("DIGIT_FOREST: key depth".into());
        }

        let nt = 2_usize << (n - dt);

        if nt > 256 {
            return Err("DIGIT_FOREST: tree count".into());
        }

        let rk = nt.trailing_zeros() as usize;

        Ok(Self {
            dt,
            rk,
            kt: 10,
            ck: 1,
            nt,
            v: dt + rk,
            d: 11,
            real_per_call,
            padded_per_call,
            padding_per_call,
        })
    }

    pub fn equations(&self) -> usize {
        31 + self.v + self.d + 1
    }

    pub fn rounds(&self) -> usize {
        let key_rounds: usize = (0..self.v).map(|level| level + 4).sum();
        let table_rounds: usize = (0..self.d).map(|level| 5 + level + 4).sum();
        let point_width = 5 + self.d;
        let leaves_rounds = point_width + 1;
        let bits_rounds = point_width + 4;

        // Two draws, 31 tie sumchecks, and the table-root join.
        2 + 31 * 3 + 1 + key_rounds + table_rounds + leaves_rounds + bits_rounds
    }

    pub fn slots(&self) -> usize {
        let keys: usize = (0..self.v).map(|mu| 2 * mu + 5).sum();

        let tables: usize = (0..self.d).map(|l| 2 * (5 + l) + 5).sum();

        let leaves = 1 + 2 * self.d + 5;
        let bits = 2 * (5 + self.d) + 4;

        187 + keys + tables + leaves + bits
    }
}

fn power(mut x: E, mut n: usize) -> E {
    let mut out = E::ONE;

    while n != 0 {
        if n & 1 != 0 {
            out *= x;
        }

        x *= x;
        n >>= 1;
    }

    out
}

/// Padding correction for the two identity
/// digit tables, each with padding key zero.
///
/// Shifted key for call 0: 0.
/// Shifted key for call 1: theta.
pub fn padding_factor(geometry: &Geometry, theta: E, alpha: E) -> E {
    power(alpha, geometry.padding_per_call) * power(alpha - theta, geometry.padding_per_call)
}

pub struct DigitForest {
    pub geometry: Geometry,
    pub theta: E,
    pub alpha: E,
    pub key: ProductClaim,
    pub table_point: Vec<E>,
    pub leaves: LookupLeaves,
    pub first_equation: usize,
    pub first_slot: u32,
    pub leaves_a: E,
    pub bit_coefficient: E,
}

impl DigitForest {
    pub(crate) fn trace(&self, group: &str, state: &LookupState) {
        let geometry = self.geometry;
        if std::env::var_os("FP_MIG01_DIGIT_FOREST_TRACE").is_some() {
            println!(
                "{group}_DIGIT_TRACE_GEOMETRY 2 {} {} {} {} {} {} {} {} {} {}",
                geometry.dt,
                geometry.rk,
                geometry.nt,
                geometry.v,
                geometry.d,
                geometry.padding_per_call,
                geometry.padding_per_call,
                self.first_slot,
                state.next_slot,
                geometry.equations(),
            );
            let emit = |kind: &str, row, index, value: flashprove_field::Ext3| {
                let [a, b, c] = value.0.map(flashprove_field::Fp::value);
                println!("{group}_DIGIT_TRACE_VALUE {kind} {row} {index} {a} {b} {c}");
            };
            emit("theta", 0, 0, self.theta);
            emit("alpha", 0, 0, self.alpha);
            emit(
                "padding",
                0,
                0,
                padding_factor(&geometry, self.theta, self.alpha),
            );
            emit("leaves_a", 0, 0, self.leaves_a);
            for (row, point) in [
                &self.key.rho,
                &self.table_point,
                &self.leaves.pending_leaf.point,
                &self.leaves.bit_point,
            ]
            .into_iter()
            .enumerate()
            {
                for (index, &value) in point.iter().enumerate() {
                    emit("point", row, index as u64, value);
                }
            }
            for (row, form) in state.equations[self.first_equation..].iter().enumerate() {
                emit("constant", row, 0, form.constant);
                for (&slot, &value) in &form.slots {
                    emit("slot", row, slot.into(), value);
                }
            }
        }
    }
}

fn policy_lid(policy: &[u8]) -> Result<usize, String> {
    let s = std::str::from_utf8(policy).map_err(|_| "DIGIT_FOREST: policy encoding")?;

    let mut found = None;

    for line in s.lines() {
        let w: Vec<_> = line.split_whitespace().collect();

        if w.first() == Some(&"lidb") {
            if w.len() != 2 || found.is_some() {
                return Err("DIGIT_FOREST: malformed lidb".into());
            }

            found = Some(w[1].parse::<usize>().map_err(|x| x.to_string())?);
        }
    }

    found.ok_or_else(|| "DIGIT_FOREST: missing lidb".into())
}

/// Identity table MLE. The point is high-bit first.
fn identity_table(point: &[E]) -> E {
    point.iter().fold(E::ZERO, |a, &z| a * e(2) + z)
}

/// R10z and R8d are both identity tables.
/// The smaller table ignores the first two
/// table-coordinate bits.
pub fn shifted_row(point: &[E], theta: E) -> Result<E, String> {
    if point.len() != 16 {
        return Err("DIGIT_FOREST: leaf point geometry".into());
    }

    let r10 = identity_table(&point[..10]);
    let r8 = identity_table(&point[2..10]);

    let call = point[10];

    Ok((E::ONE - call) * r10 + call * (r8 + theta))
}

pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    smallness: &SmallnessState,
    policy: &[u8],
) -> Result<DigitForest, String> {
    let g = Geometry::from_shape(
        smallness.plan.matrix_rows,
        smallness.plan.tau,
        policy_lid(policy)?,
    )?;

    // This implementation has two digit calls and one tree-selection bit.
    // Reject layouts requiring multiple trees per call.
    if g.rk != 1
        || g.nt != 2
        || g.d != 11
        || smallness.plan.tau != 128
        || state.next_slot != smallness.first_slot
    {
        return Err("DIGIT_FOREST: unsupported two-call geometry".into());
    }

    let first_slot = state.next_slot;
    let first_equation = state.equations.len();

    let theta = draw_point(chain, state.at, "LKP shift", 1)?[0];

    state.at += 1;

    let alpha = draw_point(chain, state.at, "LKP", 1)?[0];

    state.at += 1;

    // The two digit calls are R10z and R8d.
    // Their identity tables use padding row zero.
    // The shifted padding keys are 0 and theta.
    let padding = padding_factor(&g, theta, alpha);

    println!(
        "DIGIT_FOREST_PADDING real_per_call={} padded_per_call={} padding_per_call={} factor={:?}",
        g.real_per_call, g.padded_per_call, g.padding_per_call, padding,
    );
    let mut previous = 0_u32;
    let mut roots = Vec::with_capacity(32);
    let mut key_root = None;

    for j in 0..31 {
        let start = if j == 0 {
            Affine::constant(E::ZERO)
        } else {
            Affine::slot(previous)
        };

        let target = state.slots.public_part(&start)?;

        let mut ch = PscChannel::new(proof, chain, state.at)?;

        let shown = if j == 0 { 3 } else { 2 };

        let reduction = psc::reduce(&mut ch, &[], target, shown, 3, 0, |_, v| {
            let s = if j == 0 {
                v[0] - padding * v[1] * v[1] * v[2]
            } else {
                v[0] * v[0] * v[1]
            };

            Ok(vec![s])
        })?;

        if reduction.fresh_hp.len() != 4 || reduction.ends.len() != shown {
            return Err("DIGIT_FOREST: tie geometry".into());
        }

        let end = state.next_slot + 4;

        if j == 0 {
            key_root = Some(end);
            previous = end + 1;
        } else {
            previous = end;
        }

        roots.push(previous + 1);

        let (row, next) = reduce_mask_only(&mut state.slots, state.next_slot, &start, &reduction)?;

        state.equations.push(row);
        state.next_slot = next;
        state.at = ch.next_index();
    }

    roots.push(previous);

    if state.next_slot != first_slot + 187 || roots.len() != 32 {
        return Err("DIGIT_FOREST: tie accounting".into());
    }

    println!(
        "MODEL_DIGIT_FOREST_TIES_OK equations=31 slots=187 next_round={}",
        state.at + 1
    );

    let mut point = draw_point(chain, state.at, "JOIN", 5)?;

    state.at += 1;
    point.reverse();

    let mut claim = Affine::default();

    for (j, &slot) in roots.iter().enumerate() {
        claim.add_scaled(&Affine::slot(slot), eq_index(&point, j));
    }

    let mut table = ProductClaim { rho: point, claim };

    let mut key = ProductClaim {
        rho: Vec::new(),
        claim: Affine::slot(key_root.ok_or("DIGIT_FOREST: missing key root")?),
    };

    for mu in 0..g.v {
        let order = if mu + 1 == g.v {
            forest_range_order(mu, g.rk)?
        } else {
            default_order(mu)
        };

        key = level(proof, chain, state, &key, &order)?;
    }

    for l in 0..g.d {
        table = level(proof, chain, state, &table, &default_order(5 + l))?;
    }

    if key.rho.len() != g.v || table.rho.len() != 5 + g.d {
        return Err("DIGIT_FOREST: final product points".into());
    }

    let leaves = crate::lookup_leaves::run_generic(proof, chain, state, &table, g.d)?;

    let leaves_a = alpha - E::ONE - shifted_row(&leaves.pending_leaf.point, theta)?;

    let bit_coefficient = leaves.pending_leaf.array_scale * leaves_a;

    if state.equations.len() != first_equation + g.equations()
        || state.next_slot != first_slot + g.slots() as u32
    {
        return Err(format!(
            "DIGIT_FOREST: accounting slots={} equations={}",
            state.next_slot - first_slot,
            state.equations.len() - first_equation
        ));
    }

    state.slots.require_initialized(state.next_slot as usize)?;

    println!(
        "MODEL_DIGIT_FOREST_OK calls=2 trees={} key_levels={} table_levels={} equations={} slots={}",
        g.nt,g.v,g.d,
        g.equations(),g.slots()
    );

    println!(
        "MODEL_DIGIT_FOREST_POINTS key={} leaves={} bits={}",
        key.rho.len(),
        leaves.pending_leaf.point.len(),
        leaves.bit_point.len()
    );

    println!("MODEL_DIGIT_FOREST_LEAVES_A={leaves_a:?}");

    println!("MODEL_DIGIT_FOREST_BIT_COEFFICIENT={bit_coefficient:?}");

    println!(
        "MODEL_DIGIT_FOREST_READY next_round={} next_slot={}",
        state.at + 1,
        state.next_slot
    );

    println!("MODEL_DIGIT_FOREST_SCOPE=MASK_EQUATIONS_RECONSTRUCTED_ZZ_BZ_BINDINGS_PENDING");

    Ok(DigitForest {
        geometry: g,
        theta,
        alpha,
        key,
        table_point: table.rho,
        leaves,
        first_equation,
        first_slot,
        leaves_a,
        bit_coefficient,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_head_digit_geometry() {
        let g = Geometry::from_shape(40960, 128, 24).unwrap();

        assert_eq!(g.dt, 23);
        assert_eq!(g.rk, 1);
        assert_eq!(g.nt, 2);
        assert_eq!(g.v, 24);
        assert_eq!(g.d, 11);

        assert_eq!(g.real_per_call, 5242880);
        assert_eq!(g.padded_per_call, 8388608);
        assert_eq!(g.padding_per_call, 3145728);

        assert_eq!(g.equations(), 67);
        assert_eq!(g.slots(), 1198);
    }

    #[test]
    fn exact_head_padding_factor() {
        let g = Geometry::from_shape(40960, 128, 24).unwrap();

        let alpha = e(19);
        let theta = e(7);

        // 3145728 = 3 * 2^20.
        let x = alpha * (alpha - theta);

        let mut direct = x * x * x;

        for _ in 0..20 {
            direct *= direct;
        }

        assert_eq!(padding_factor(&g, theta, alpha), direct,);

        assert_ne!(padding_factor(&g, theta + E::ONE, alpha), direct,);
    }

    #[test]
    fn exact_reference_geometry() {
        let g = Geometry::from_shape(65536, 128, 24).unwrap();

        assert_eq!(g.dt, 23);
        assert_eq!(g.rk, 1);
        assert_eq!(g.nt, 2);
        assert_eq!(g.v, 24);
        assert_eq!(g.d, 11);
        assert_eq!(g.equations(), 67);
        assert_eq!(g.slots(), 1198);
    }

    #[test]
    fn exact_identity_table() {
        for n in 0..1024_u64 {
            let point: Vec<_> = (0..10).rev().map(|b| e((n >> b) & 1)).collect();

            assert_eq!(identity_table(&point), e(n));
        }
    }

    #[test]
    fn exact_two_call_shift() {
        let mut p = vec![E::ONE; 16];

        p[10] = E::ZERO;

        assert_eq!(shifted_row(&p, e(7)).unwrap(), e(1023));

        p[10] = E::ONE;

        assert_eq!(shifted_row(&p, e(7)).unwrap(), e(262));
    }

    #[test]
    fn malformed_geometry_rejected() {
        assert!(Geometry::from_shape(0, 128, 24).is_err());

        assert!(Geometry::from_shape(65536, 127, 24).is_err());

        assert!(shifted_row(&[E::ONE; 15], E::ONE).is_err());
    }

    #[test]
    fn exact_attention_digit_geometry() {
        let g = Geometry::from_shape(30720, 128, 24).unwrap();

        assert_eq!(g.dt, 22);
        assert_eq!(g.rk, 1);
        assert_eq!(g.nt, 2);
        assert_eq!(g.v, 23);
        assert_eq!(g.d, 11);

        assert_eq!(g.real_per_call, 3932160);

        assert_eq!(g.padded_per_call, 4194304);

        assert_eq!(g.padding_per_call, 262144);

        assert_eq!(g.equations(), 66);
        assert_eq!(g.slots(), 1147);
    }

    #[test]
    fn g0_padding_is_identity() {
        let g = Geometry::from_shape(65536, 128, 24).unwrap();

        assert_eq!(g.padding_per_call, 0);

        assert_eq!(padding_factor(&g, e(7), e(19)), E::ONE);
    }

    #[test]
    fn exact_attention_padding_factor() {
        let g = Geometry::from_shape(30720, 128, 24).unwrap();

        let theta = e(7);
        let alpha = e(19);

        // Independent repeated-squaring route:
        // exponent 262144 = 2^18.
        let mut direct = alpha * (alpha - theta);

        for _ in 0..18 {
            direct *= direct;
        }

        assert_eq!(padding_factor(&g, theta, alpha), direct);

        assert_ne!(direct, E::ONE);
    }

    #[test]
    fn padding_key_mutation_changes_factor() {
        let g = Geometry::from_shape(30720, 128, 24).unwrap();

        assert_ne!(
            padding_factor(&g, e(7), e(19)),
            padding_factor(&g, e(8), e(19))
        );
    }
}
